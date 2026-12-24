package cashier

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"

	"github.com/TeleCrypt-io/controlplane/internal/config"
	"github.com/TeleCrypt-io/controlplane/internal/httpx"
	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"github.com/TeleCrypt-io/controlplane/internal/synapseadmin"
	"github.com/TeleCrypt-io/controlplane/internal/team"
)

const (
	checkoutRefMaxAge    = 24 * time.Hour
	checkoutRefMaxFuture = 5 * time.Minute
	maxWebhookBodyBytes  = 1 << 20
)

type DodoAPI interface {
	GetSubscription(ctx context.Context, subscriptionID string) (DodoSubscription, error)
	GetPayment(ctx context.Context, paymentID string) (DodoPayment, error)
	ListSubscriptionPayments(ctx context.Context, subscriptionID string) ([]DodoPayment, error)
}

type SynapseAPI interface {
	ReadUser(ctx context.Context, mxid string) (synapseadmin.User, error)
	SetUserType(ctx context.Context, mxid, userType string) error
	ReadGlobalAccountData(ctx context.Context, mxid, dataType string) (map[string]any, error)
	UserByExternalID(ctx context.Context, provider, externalID string) (string, bool, error)
	BindExternalID(ctx context.Context, mxid, provider, externalID string) error
}

type MASAPI interface {
	GetUserByUsername(ctx context.Context, username string) (masadmin.User, error)
	UnlockUser(ctx context.Context, userID string) error
}

type Server struct {
	cfg     *config.CashierConfig
	dodo    DodoAPI
	synapse SynapseAPI
	mas     MASAPI
	webhook *standardwebhooks.Webhook
	now     func() time.Time
}

func NewServer(cfg *config.CashierConfig, dodo DodoAPI, synapse SynapseAPI, mas MASAPI) (*Server, error) {
	wh, err := standardwebhooks.NewWebhook(cfg.DodoWebhookSecret)
	if err != nil {
		return nil, fmt.Errorf("cashier: invalid webhook secret: %w", err)
	}
	return &Server{
		cfg:     cfg,
		dodo:    dodo,
		synapse: synapse,
		mas:     mas,
		webhook: wh,
		now:     time.Now,
	}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("POST "+config.DodoWebhookPath, s.handleDodoWebhook)
	return mux
}

type webhookEnvelope struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type webhookData struct {
	SubscriptionID string `json:"subscription_id"`
	PaymentID      string `json:"payment_id"`
}

func (s *Server) handleDodoWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if s.webhook.Verify(body, r.Header) != nil {
		slog.Warn("dodo webhook rejected", "reason", "invalid_signature")
		http.Error(w, "invalid webhook", http.StatusBadRequest)
		return
	}
	webhookID := strings.TrimSpace(r.Header.Get(standardwebhooks.HeaderWebhookID))
	if webhookID == "" || len(webhookID) > 128 {
		http.Error(w, "invalid webhook", http.StatusBadRequest)
		return
	}
	var env webhookEnvelope
	if err := json.Unmarshal(body, &env); err != nil || env.Type == "" || len(env.Data) == 0 {
		http.Error(w, "invalid webhook", http.StatusBadRequest)
		return
	}
	var data webhookData
	if err := json.Unmarshal(env.Data, &data); err != nil {
		http.Error(w, "invalid webhook", http.StatusBadRequest)
		return
	}

	err = httpx.WithFileLock(r.Context(), s.cfg.LifecycleLockFile, func() error {
		return s.processEvent(r.Context(), env.Type, data)
	})
	if err != nil {
		if errors.Is(err, errMalformedEvent) {
			slog.Warn("dodo webhook rejected", "event_type", env.Type, "error", err.Error())
			http.Error(w, "invalid webhook", http.StatusBadRequest)
			return
		}
		slog.Error("dodo webhook processing failed", "event_type", env.Type, "error", err.Error())
		http.Error(w, "processing failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

var errMalformedEvent = errors.New("malformed provider event")

func (s *Server) processEvent(ctx context.Context, eventType string, data webhookData) error {
	switch {
	case eventType == "payment.succeeded":
		return s.handlePaymentSucceeded(ctx, data)
	case eventType == "refund.succeeded":
		return s.handleRefund(ctx, data)
	case strings.HasPrefix(eventType, "subscription."):
		if strings.TrimSpace(data.SubscriptionID) == "" {
			return fmt.Errorf("%w: missing subscription_id", errMalformedEvent)
		}
		return s.handleSubscriptionEvent(ctx, data.SubscriptionID)
	default:
		// Ignore unrelated provider webhook event types cleanly.
		return nil
	}
}

func (s *Server) resolveSubscriptionID(ctx context.Context, data webhookData) (string, error) {
	subID := strings.TrimSpace(data.SubscriptionID)
	if subID != "" || strings.TrimSpace(data.PaymentID) == "" {
		return subID, nil
	}
	payment, err := s.dodo.GetPayment(ctx, data.PaymentID)
	if errors.Is(err, ErrDodoNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(payment.SubscriptionID), nil
}

func (s *Server) handlePaymentSucceeded(ctx context.Context, data webhookData) error {
	subID, err := s.resolveSubscriptionID(ctx, data)
	if err != nil || subID == "" {
		return err
	}
	return s.handleSubscriptionEvent(ctx, subID)
}

func (s *Server) handleRefund(ctx context.Context, data webhookData) error {
	subID, err := s.resolveSubscriptionID(ctx, data)
	if err != nil || subID == "" {
		return err
	}
	owner, found, err := s.synapse.UserByExternalID(ctx, team.DodoExternalProvider, subID)
	if err != nil || !found {
		return err
	}
	return s.reconcileOwnerEntitlement(ctx, owner, subID, nil, "")
}

func (s *Server) handleSubscriptionEvent(ctx context.Context, subscriptionID string) error {
	sub, err := s.dodo.GetSubscription(ctx, subscriptionID)
	if errors.Is(err, ErrDodoNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	owner, found, err := s.synapse.UserByExternalID(ctx, team.DodoExternalProvider, subscriptionID)
	if err != nil {
		return err
	}
	verifiedPaidSubID := ""
	if !found {
		if sub.Status != "active" {
			return nil
		}
		qualifies, err := s.hasQualifyingPayment(ctx, subscriptionID)
		if err != nil {
			return err
		}
		if !qualifies {
			slog.Info("ignoring unbound subscription without qualifying positive payment")
			return nil
		}
		boundOwner, ok, err := s.bindFromCheckoutReference(ctx, sub)
		if err != nil || !ok {
			return err
		}
		owner = boundOwner
		verifiedPaidSubID = subscriptionID
	}
	if isPaidStatus(sub.Status) {
		if _, ok := s.tierForProduct(sub.ProductID); !ok {
			return fmt.Errorf("%w: unconfigured product_id", errMalformedEvent)
		}
		return s.reconcileOwnerEntitlement(ctx, owner, "", &sub, verifiedPaidSubID)
	}
	if isEndedStatus(sub.Status) {
		return s.reconcileOwnerEntitlement(ctx, owner, "", &sub, "")
	}
	return nil
}

// hasQualifyingPayment checks Dodo's authoritative succeeded payments for subscriptionID.
// A subscription qualifies only when it has a succeeded payment with TotalAmount > 0 whose
// latest such payment is unrefunded (RefundStatus == ""), ensuring zero-amount checkouts never
// grant entitlement and refunds stay durably enforced across subsequent webhooks.
func (s *Server) hasQualifyingPayment(ctx context.Context, subscriptionID string) (bool, error) {
	payments, err := s.dodo.ListSubscriptionPayments(ctx, subscriptionID)
	if errors.Is(err, ErrDodoNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var latest DodoPayment
	found := false
	for _, p := range payments {
		if p.Status != "succeeded" || p.TotalAmount <= 0 {
			continue
		}
		if p.SubscriptionID != "" && p.SubscriptionID != subscriptionID {
			continue
		}
		if !found || !p.CreatedAt.Before(latest.CreatedAt) {
			latest = p
			found = true
		}
	}
	if !found {
		return false, nil
	}
	return strings.TrimSpace(latest.RefundStatus) == "", nil
}

func (s *Server) bindFromCheckoutReference(ctx context.Context, sub DodoSubscription) (string, bool, error) {
	if _, ok := s.tierForProduct(sub.ProductID); !ok {
		slog.Warn("ignoring unbound subscription for unconfigured product")
		return "", false, nil
	}
	claimedMXID := metadataString(sub.Metadata, "user")
	claimedRef := metadataString(sub.Metadata, "checkout_ref")
	if _, ok := team.ParseLocalMXID(claimedMXID, s.cfg.ServerName); !ok || claimedRef == "" {
		slog.Info("ignoring unbound subscription without valid checkout metadata")
		return "", false, nil
	}
	if s.isProtected(claimedMXID) {
		slog.Warn("refusing subscription binding for protected account")
		return "", false, nil
	}
	user, err := s.synapse.ReadUser(ctx, claimedMXID)
	if errors.Is(err, synapseadmin.ErrUserNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if user.Admin || user.Deactivated || user.Erased {
		return "", false, nil
	}
	checkoutData, err := s.synapse.ReadGlobalAccountData(ctx, claimedMXID, team.CheckoutAccountDataType)
	if errors.Is(err, synapseadmin.ErrUserNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !s.checkoutMatches(checkoutData, claimedRef, sub.ProductID) {
		slog.Warn("ignoring subscription whose checkout reference did not match Matrix account data")
		return "", false, nil
	}
	// Enforce single-use checkout references: reject if any already-bound subscription on this
	// user carries the same checkout_ref.
	for i := len(user.ExternalIDs) - 1; i >= 0; i-- {
		ext := user.ExternalIDs[i]
		if ext.AuthProvider != team.DodoExternalProvider || ext.ExternalID == "" || ext.ExternalID == sub.SubscriptionID {
			continue
		}
		existingSub, err := s.dodo.GetSubscription(ctx, ext.ExternalID)
		if errors.Is(err, ErrDodoNotFound) {
			continue
		}
		if err != nil {
			return "", false, err
		}
		existingRef := metadataString(existingSub.Metadata, "checkout_ref")
		if existingRef != "" && subtle.ConstantTimeCompare([]byte(existingRef), []byte(claimedRef)) == 1 {
			slog.Warn("rejecting reused checkout reference")
			return "", false, nil
		}
	}
	if err := s.synapse.BindExternalID(ctx, claimedMXID, team.DodoExternalProvider, sub.SubscriptionID); err != nil {
		if errors.Is(err, synapseadmin.ErrExternalIDConflict) || errors.Is(err, synapseadmin.ErrUserInactive) {
			slog.Warn("refusing conflicting or inactive subscription binding")
			return "", false, nil
		}
		return "", false, err
	}
	return claimedMXID, true, nil
}

func (s *Server) checkoutMatches(accountData map[string]any, claimedRef, productID string) bool {
	if accountData == nil {
		return false
	}
	storedRef, ok := accountData["ref"].(string)
	if !ok || len(storedRef) < 16 || subtle.ConstantTimeCompare([]byte(storedRef), []byte(claimedRef)) != 1 {
		return false
	}
	storedProduct, ok := accountData["product_id"].(string)
	if !ok || storedProduct != productID {
		return false
	}
	createdRaw, ok := accountData["created_at"].(string)
	if !ok {
		return false
	}
	createdAt, err := time.Parse(time.RFC3339, createdRaw)
	if err != nil {
		return false
	}
	now := s.now()
	if createdAt.After(now.Add(checkoutRefMaxFuture)) || now.Sub(createdAt) > checkoutRefMaxAge {
		return false
	}
	return true
}

func (s *Server) applyPaidTier(ctx context.Context, mxid, tier string) error {
	if s.isProtected(mxid) {
		return nil
	}
	user, err := s.synapse.ReadUser(ctx, mxid)
	if errors.Is(err, synapseadmin.ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if user.Admin || user.Deactivated || user.Erased {
		return nil
	}
	// Instant recovery ONLY for TeleCrypt billing locks; never unlock deliberate operator MAS locks.
	// Unlock MAS before updating Synapse user_type so a transient MAS error stays retryable.
	if user.UserType == team.BillingLockedUserType {
		if err := s.unlockMASUser(ctx, mxid); err != nil {
			return err
		}
	}
	if err := s.synapse.SetUserType(ctx, mxid, tier); err != nil {
		if errors.Is(err, synapseadmin.ErrUserInactive) {
			return nil
		}
		return err
	}
	return s.unlockBillingLockedTeamMembers(ctx, mxid, tier)
}

func (s *Server) unlockMASUser(ctx context.Context, mxid string) error {
	localpart, ok := team.ParseLocalMXID(mxid, s.cfg.ServerName)
	if !ok {
		return nil
	}
	masUser, err := s.mas.GetUserByUsername(ctx, localpart)
	if errors.Is(err, masadmin.ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if masUser.LockedAt != nil && masUser.DeactivatedAt == nil {
		return s.mas.UnlockUser(ctx, masUser.ID)
	}
	return nil
}

func (s *Server) unlockBillingLockedTeamMembers(ctx context.Context, ownerMXID, tierName string) error {
	tierDef, ok := team.PaidTier(tierName)
	if !ok {
		return nil
	}
	ownerData, err := s.synapse.ReadGlobalAccountData(ctx, ownerMXID, team.AccountDataType)
	if errors.Is(err, synapseadmin.ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, memberMXID := range team.HonoredOwnerSlots(ownerData, ownerMXID, s.cfg.ServerName, tierDef) {
		if s.isProtected(memberMXID) {
			continue
		}
		memberUser, err := s.synapse.ReadUser(ctx, memberMXID)
		if errors.Is(err, synapseadmin.ErrUserNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if memberUser.Admin || memberUser.Deactivated || memberUser.Erased || memberUser.UserType != team.BillingLockedUserType {
			continue
		}
		memberData, err := s.synapse.ReadGlobalAccountData(ctx, memberMXID, team.AccountDataType)
		if errors.Is(err, synapseadmin.ErrUserNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if !team.MutualMember(memberData, ownerData, memberMXID, ownerMXID, s.cfg.ServerName, tierDef) {
			continue
		}
		// Unlock MAS before clearing billing_locked so a transient MAS error does not strand the member.
		if err := s.unlockMASUser(ctx, memberMXID); err != nil {
			return err
		}
		if err := s.synapse.SetUserType(ctx, memberMXID, team.UserTypeFree); err != nil {
			if errors.Is(err, synapseadmin.ErrUserInactive) {
				continue
			}
			return err
		}
	}
	return nil
}

// reconcileOwnerEntitlement checks bound Dodo subscriptions on owner (newest first, excluding
// refundedSubID when triggered by refund.succeeded), requiring each qualifying active subscription
// to have an unrefunded positive succeeded payment in Dodo.
func (s *Server) reconcileOwnerEntitlement(ctx context.Context, mxid, refundedSubID string, known *DodoSubscription, verifiedPaidSubID string) error {
	if s.isProtected(mxid) {
		return nil
	}
	user, err := s.synapse.ReadUser(ctx, mxid)
	if errors.Is(err, synapseadmin.ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if user.Admin || user.Deactivated || user.Erased {
		return nil
	}
	bestTier := ""
	bestRank := 0
	maxRank := tierRank(team.UserTypeMax)
	for i := len(user.ExternalIDs) - 1; i >= 0; i-- {
		ext := user.ExternalIDs[i]
		if ext.AuthProvider != team.DodoExternalProvider || ext.ExternalID == "" || ext.ExternalID == refundedSubID {
			continue
		}
		var sub DodoSubscription
		if known != nil && ext.ExternalID == known.SubscriptionID {
			sub = *known
		} else {
			sub, err = s.dodo.GetSubscription(ctx, ext.ExternalID)
			if errors.Is(err, ErrDodoNotFound) {
				continue
			}
			if err != nil {
				return err
			}
		}
		if !isPaidStatus(sub.Status) {
			continue
		}
		tier, ok := s.tierForProduct(sub.ProductID)
		if !ok || tierRank(tier) <= bestRank {
			continue
		}
		if ext.ExternalID != verifiedPaidSubID {
			qualifies, err := s.hasQualifyingPayment(ctx, ext.ExternalID)
			if err != nil {
				return err
			}
			if !qualifies {
				continue
			}
		}
		bestTier = tier
		bestRank = tierRank(tier)
		if bestRank == maxRank {
			break
		}
	}
	if bestTier != "" {
		return s.applyPaidTier(ctx, mxid, bestTier)
	}
	// Do not overwrite an existing billing_locked marker back to free on late webhooks.
	if user.UserType == team.BillingLockedUserType || user.UserType == team.UserTypeFree {
		return nil
	}
	if err := s.synapse.SetUserType(ctx, mxid, team.UserTypeFree); err != nil && !errors.Is(err, synapseadmin.ErrUserInactive) {
		return err
	}
	return nil
}

func (s *Server) tierForProduct(productID string) (string, bool) {
	switch productID {
	case s.cfg.DodoProductIDTeam:
		return team.UserTypeTeam, true
	case s.cfg.DodoProductIDBusiness:
		return team.UserTypeBusiness, true
	case s.cfg.DodoProductIDBusinessPlus:
		return team.UserTypeBusinessPlus, true
	case s.cfg.DodoProductIDMax:
		return team.UserTypeMax, true
	default:
		return "", false
	}
}

func (s *Server) isProtected(mxid string) bool {
	return slices.Contains(s.cfg.ProtectedMXIDs, mxid)
}

func isPaidStatus(status string) bool {
	return status == "active" || status == "past_due"
}

func isEndedStatus(status string) bool {
	return status == "on_hold" || status == "cancelled" || status == "expired" || status == "failed"
}

func tierRank(userType string) int {
	switch userType {
	case team.UserTypeTeam:
		return 1
	case team.UserTypeBusiness:
		return 2
	case team.UserTypeBusinessPlus:
		return 3
	case team.UserTypeMax:
		return 4
	default:
		return 0
	}
}

func metadataString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}
