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
	checkoutRefMaxAge    = 48 * time.Hour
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
	BindExternalID(ctx context.Context, mxid, provider, externalID string, prune ...string) error
}

type MASAPI interface {
	GetUserByUsername(ctx context.Context, username string) (masadmin.User, error)
	ListUserEmails(ctx context.Context, userID string) ([]string, error)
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
			slog.Warn("dodo webhook rejected", "webhook_id", webhookID, "event_type", env.Type, "error", err.Error())
			http.Error(w, "invalid webhook", http.StatusBadRequest)
			return
		}
		if errors.Is(err, errRetryableEvent) {
			slog.Info("dodo webhook deferred for retry", "webhook_id", webhookID, "event_type", env.Type, "error", err.Error())
			http.Error(w, "retry later", http.StatusServiceUnavailable)
			return
		}
		slog.Error("dodo webhook processing failed", "webhook_id", webhookID, "event_type", env.Type, "error", err.Error())
		http.Error(w, "processing failed", http.StatusInternalServerError)
		return
	}
	slog.Info("dodo webhook processed", "webhook_id", webhookID, "event_type", env.Type)
	w.WriteHeader(http.StatusOK)
}

var (
	errMalformedEvent = errors.New("malformed provider event")
	errRetryableEvent = errors.New("retryable provider event")
)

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
	// Use the same authoritative entitlement reconciliation across all webhook types so an
	// older payment refund never overrides a newer valid renewal or flips on subsequent events.
	return s.reconcileOwnerEntitlement(ctx, owner, nil, "")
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
		qualifies, hasAnySucceeded, err := s.checkSubscriptionPayment(ctx, subscriptionID)
		if err != nil {
			return err
		}
		if !qualifies {
			if !hasAnySucceeded {
				// Provider can deliver subscription.active slightly before its payment settles;
				// return 503 so Dodo retries cleanly instead of silently dropping a paid checkout.
				return fmt.Errorf("%w: awaiting settled positive payment", errRetryableEvent)
			}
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
		return s.reconcileOwnerEntitlement(ctx, owner, &sub, verifiedPaidSubID)
	}
	if isEndedStatus(sub.Status) {
		return s.reconcileOwnerEntitlement(ctx, owner, &sub, "")
	}
	return nil
}

// checkSubscriptionPayment inspects Dodo's authoritative succeeded payments for subscriptionID.
// A subscription qualifies when its latest positive succeeded payment is not fully refunded
// (goodwill partial refunds do not revoke the active plan). Lookup errors (including HTTP 404)
// are returned as errors so reconciliation never downgrades a paid account on an inconclusive read.
func (s *Server) checkSubscriptionPayment(ctx context.Context, subscriptionID string) (qualifies bool, hasAnySucceeded bool, err error) {
	payments, err := s.dodo.ListSubscriptionPayments(ctx, subscriptionID)
	if err != nil {
		return false, false, err
	}
	var latest DodoPayment
	foundPositive := false
	for _, p := range payments {
		if p.Status != "succeeded" {
			continue
		}
		if p.SubscriptionID != "" && p.SubscriptionID != subscriptionID {
			continue
		}
		hasAnySucceeded = true
		if p.TotalAmount <= 0 {
			continue
		}
		if !foundPositive || !p.CreatedAt.Before(latest.CreatedAt) {
			latest = p
			foundPositive = true
		}
	}
	if !foundPositive {
		return false, hasAnySucceeded, nil
	}
	return !isFullRefund(latest.RefundStatus), true, nil
}

func (s *Server) hasQualifyingPayment(ctx context.Context, subscriptionID string) (bool, error) {
	qualifies, _, err := s.checkSubscriptionPayment(ctx, subscriptionID)
	return qualifies, err
}

func isFullRefund(refundStatus string) bool {
	switch strings.ToLower(strings.TrimSpace(refundStatus)) {
	case "", "none", "partial":
		return false
	default:
		return true
	}
}

func (s *Server) bindFromCheckoutReference(ctx context.Context, sub DodoSubscription) (string, bool, error) {
	if _, ok := s.tierForProduct(sub.ProductID); !ok {
		slog.Warn("ignoring unbound subscription for unconfigured product")
		return "", false, nil
	}
	claimedMXID := metadataString(sub.Metadata, "user")
	claimedRef := metadataString(sub.Metadata, "checkout_ref")
	localpart, ok := team.ParseLocalMXID(claimedMXID, s.cfg.ServerName)
	if !ok {
		slog.Info("ignoring unbound subscription without valid local Matrix user metadata")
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
	if user.Admin || user.Deactivated || user.Erased || user.Suspended {
		return "", false, nil
	}
	const retainedEndedSubscriptions = 5
	var pruneEnded []string
	endedSeen := 0
	if claimedRef != "" {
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
		// user carries the same checkout_ref, and prune excess ended historical bindings to keep
		// webhook reconciliation O(1).
		for i := len(user.ExternalIDs) - 1; i >= 0; i-- {
			ext := user.ExternalIDs[i]
			if ext.AuthProvider != team.DodoExternalProvider || ext.ExternalID == "" || ext.ExternalID == sub.SubscriptionID {
				continue
			}
			existingSub, err := s.dodo.GetSubscription(ctx, ext.ExternalID)
			if errors.Is(err, ErrDodoNotFound) {
				endedSeen++
				if endedSeen > retainedEndedSubscriptions {
					pruneEnded = append(pruneEnded, ext.ExternalID)
				}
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
			if isEndedStatus(existingSub.Status) {
				endedSeen++
				if endedSeen > retainedEndedSubscriptions {
					pruneEnded = append(pruneEnded, ext.ExternalID)
				}
			}
		}
	} else {
		// Signed-out self-service unlock path: permitted ONLY for billing-locked accounts
		// (never active or operator-suspended accounts) when the Dodo customer email matches
		// a verified email address on that user's MAS profile.
		if user.UserType != team.BillingLockedUserType {
			slog.Info("ignoring unbound subscription without checkout_ref for non-billing-locked account")
			return "", false, nil
		}
		matched, err := s.matchesVerifiedBillingLockedEmail(ctx, localpart, sub.Customer.Email)
		if err != nil {
			return "", false, err
		}
		if !matched {
			slog.Warn("ignoring unsigned unlock subscription whose email did not match verified MAS email")
			return "", false, nil
		}
	}
	if err := s.synapse.BindExternalID(ctx, claimedMXID, team.DodoExternalProvider, sub.SubscriptionID, pruneEnded...); err != nil {
		if errors.Is(err, synapseadmin.ErrExternalIDConflict) || errors.Is(err, synapseadmin.ErrUserInactive) {
			slog.Warn("refusing conflicting or inactive subscription binding")
			return "", false, nil
		}
		return "", false, err
	}
	return claimedMXID, true, nil
}

func (s *Server) matchesVerifiedBillingLockedEmail(ctx context.Context, localpart, dodoEmail string) (bool, error) {
	want := strings.ToLower(strings.TrimSpace(dodoEmail))
	if want == "" {
		return false, nil
	}
	masUser, err := s.mas.GetUserByUsername(ctx, localpart)
	if errors.Is(err, masadmin.ErrUserNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if masUser.LockedAt == nil || masUser.DeactivatedAt != nil {
		return false, nil
	}
	emails, err := s.mas.ListUserEmails(ctx, masUser.ID)
	if err != nil {
		return false, err
	}
	for _, verified := range emails {
		if strings.EqualFold(strings.TrimSpace(verified), want) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) checkoutMatches(accountData map[string]any, claimedRef, productID string) bool {
	if accountData == nil {
		return false
	}
	if s.checkoutEntryMatches(accountData, claimedRef, productID) {
		return true
	}
	rawRefs, ok := accountData["refs"].([]any)
	if !ok {
		return false
	}
	for _, item := range rawRefs {
		if entry, ok := item.(map[string]any); ok && s.checkoutEntryMatches(entry, claimedRef, productID) {
			return true
		}
	}
	return false
}

func (s *Server) checkoutEntryMatches(entry map[string]any, claimedRef, productID string) bool {
	storedRef, ok := entry["ref"].(string)
	if !ok || len(storedRef) < 16 || subtle.ConstantTimeCompare([]byte(storedRef), []byte(claimedRef)) != 1 {
		return false
	}
	storedProduct, ok := entry["product_id"].(string)
	if !ok || storedProduct != productID {
		return false
	}
	createdRaw, ok := entry["created_at"].(string)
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
	if user.Admin || user.Deactivated || user.Erased || user.Suspended {
		return nil
	}
	// Instant recovery ONLY for TeleCrypt billing locks; never unlock deliberate operator locks
	// (accounts with Synapse suspended=true or without billing_locked).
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
	if err != nil {
		// Never clear billing_locked on an inconclusive/missing MAS identity lookup.
		return fmt.Errorf("cashier: lookup mas user for unlock %s: %w", mxid, err)
	}
	if masUser.DeactivatedAt != nil {
		return fmt.Errorf("cashier: mas user %s is deactivated; refusing billing unlock", mxid)
	}
	if masUser.LockedAt != nil {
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
		if memberUser.Admin || memberUser.Deactivated || memberUser.Erased || memberUser.Suspended || memberUser.UserType != team.BillingLockedUserType {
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

// reconcileOwnerEntitlement checks bound Dodo subscriptions on owner (newest first), requiring
// each qualifying active subscription to have a latest positive succeeded payment that is not
// fully refunded.
func (s *Server) reconcileOwnerEntitlement(ctx context.Context, mxid string, known *DodoSubscription, verifiedPaidSubID string) error {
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
	if user.Admin || user.Deactivated || user.Erased || user.Suspended {
		return nil
	}
	bestTier := ""
	bestRank := 0
	maxRank := tierRank(team.UserTypeMax)
	for i := len(user.ExternalIDs) - 1; i >= 0; i-- {
		ext := user.ExternalIDs[i]
		if ext.AuthProvider != team.DodoExternalProvider || ext.ExternalID == "" {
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
