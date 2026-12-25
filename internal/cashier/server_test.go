package cashier

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"

	"github.com/TeleCrypt-io/controlplane/internal/config"
	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"github.com/TeleCrypt-io/controlplane/internal/synapseadmin"
	"github.com/TeleCrypt-io/controlplane/internal/team"
)

type fakeDodo struct {
	subs            map[string]DodoSubscription
	payments        map[string]DodoPayment
	subPayments     map[string][]DodoPayment
	failSubPayments map[string]error
}

func (f *fakeDodo) GetSubscription(_ context.Context, id string) (DodoSubscription, error) {
	sub, ok := f.subs[id]
	if !ok {
		return DodoSubscription{}, ErrDodoNotFound
	}
	return sub, nil
}

func (f *fakeDodo) GetPayment(_ context.Context, id string) (DodoPayment, error) {
	p, ok := f.payments[id]
	if !ok {
		return DodoPayment{}, ErrDodoNotFound
	}
	return p, nil
}

func (f *fakeDodo) ListSubscriptionPayments(_ context.Context, subID string) ([]DodoPayment, error) {
	if err := f.failSubPayments[subID]; err != nil {
		return nil, err
	}
	if f.subPayments != nil {
		if list, ok := f.subPayments[subID]; ok {
			return list, nil
		}
	}
	var out []DodoPayment
	for _, p := range f.payments {
		if p.SubscriptionID == subID && p.Status == "succeeded" {
			out = append(out, p)
		}
	}
	return out, nil
}

func paidPayment(paymentID, subID string, at time.Time) DodoPayment {
	return DodoPayment{
		PaymentID:      paymentID,
		SubscriptionID: subID,
		Status:         "succeeded",
		TotalAmount:    2500,
		CreatedAt:      at,
	}
}

type fakeSynapse struct {
	users       map[string]synapseadmin.User
	accountData map[string]map[string]map[string]any
}

func (f *fakeSynapse) ReadUser(_ context.Context, mxid string) (synapseadmin.User, error) {
	u, ok := f.users[mxid]
	if !ok {
		return synapseadmin.User{}, synapseadmin.ErrUserNotFound
	}
	return u, nil
}

func (f *fakeSynapse) SetUserType(_ context.Context, mxid, userType string) error {
	u, ok := f.users[mxid]
	if !ok {
		return synapseadmin.ErrUserNotFound
	}
	u.UserType = userType
	f.users[mxid] = u
	return nil
}

func (f *fakeSynapse) ReadGlobalAccountData(_ context.Context, mxid, dataType string) (map[string]any, error) {
	if _, ok := f.users[mxid]; !ok {
		return nil, synapseadmin.ErrUserNotFound
	}
	if f.accountData[mxid] == nil {
		return nil, nil
	}
	return f.accountData[mxid][dataType], nil
}

func (f *fakeSynapse) UserByExternalID(_ context.Context, provider, externalID string) (string, bool, error) {
	for mxid, u := range f.users {
		for _, ext := range u.ExternalIDs {
			if ext.AuthProvider == provider && ext.ExternalID == externalID {
				return mxid, true, nil
			}
		}
	}
	return "", false, nil
}

func (f *fakeSynapse) BindExternalID(_ context.Context, mxid, provider, externalID string, prune ...string) error {
	if existing, found, _ := f.UserByExternalID(context.Background(), provider, externalID); found && existing != mxid {
		return synapseadmin.ErrExternalIDConflict
	}
	pruneSet := map[string]struct{}{}
	for _, id := range prune {
		if id != "" && id != externalID {
			pruneSet[id] = struct{}{}
		}
	}
	u := f.users[mxid]
	kept := make([]synapseadmin.ExternalID, 0, len(u.ExternalIDs)+1)
	for _, ext := range u.ExternalIDs {
		if ext.AuthProvider == provider {
			if _, drop := pruneSet[ext.ExternalID]; drop {
				continue
			}
		}
		kept = append(kept, ext)
	}
	kept = append(kept, synapseadmin.ExternalID{AuthProvider: provider, ExternalID: externalID})
	u.ExternalIDs = kept
	f.users[mxid] = u
	return nil
}

type fakeMAS struct {
	users      map[string]masadmin.User
	emails     map[string][]string
	unlocked   []string
	failUnlock map[string]error
}

func (f *fakeMAS) GetUserByUsername(_ context.Context, username string) (masadmin.User, error) {
	u, ok := f.users[username]
	if !ok {
		return masadmin.User{}, masadmin.ErrUserNotFound
	}
	return u, nil
}

func (f *fakeMAS) ListUserEmails(_ context.Context, userID string) ([]string, error) {
	if f.emails == nil {
		return nil, nil
	}
	return f.emails[userID], nil
}

func (f *fakeMAS) UnlockUser(_ context.Context, userID string) error {
	if err := f.failUnlock[userID]; err != nil {
		return err
	}
	f.unlocked = append(f.unlocked, userID)
	for k, u := range f.users {
		if u.ID == userID {
			u.LockedAt = nil
			f.users[k] = u
		}
	}
	return nil
}

func testSecret() string {
	return "whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func testConfig() *config.CashierConfig {
	return &config.CashierConfig{
		ListenAddr:                "127.0.0.1:9011",
		ServerName:                "stage.telecrypt.io",
		BillingEnvironment:        "test",
		DodoWebhookSecret:         testSecret(),
		DodoProductIDTeam:         "pdt_team",
		DodoProductIDBusiness:     "pdt_business",
		DodoProductIDBusinessPlus: "pdt_business_plus",
		DodoProductIDMax:          "pdt_max",
		ProtectedMXIDs:            []string{"@cashier-admin:stage.telecrypt.io"},
	}
}

func signedWebhook(t *testing.T, secret, msgID string, payload any) *http.Request {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	wh, err := standardwebhooks.NewWebhook(secret)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now()
	sig, err := wh.Sign(msgID, ts, body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, config.DodoWebhookPath, bytes.NewReader(body))
	req.Header.Set(standardwebhooks.HeaderWebhookID, msgID)
	req.Header.Set(standardwebhooks.HeaderWebhookTimestamp, strconv.FormatInt(ts.Unix(), 10))
	req.Header.Set(standardwebhooks.HeaderWebhookSignature, sig)
	return req
}

func TestWebhookSignatureRejectionAndHealth(t *testing.T) {
	srv, err := NewServer(testConfig(), &fakeDodo{}, &fakeSynapse{}, &fakeMAS{})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/health = %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, config.DodoWebhookPath, bytes.NewReader([]byte(`{"type":"subscription.active","data":{"subscription_id":"sub_1"}}`)))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unsigned webhook = %d, want 400", rec.Code)
	}
}

func TestCheckoutReferenceBindingSpoofRejectionAndLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	alice := "@alice:stage.telecrypt.io"
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			alice: {MXID: alice, UserType: team.UserTypeFree},
		},
		accountData: map[string]map[string]map[string]any{
			alice: {
				team.CheckoutAccountDataType: {
					"ref":        "valid-secret-ref-0123456789abcdef",
					"product_id": "pdt_team",
					"created_at": now.Add(-5 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}
	dodo := &fakeDodo{
		subs: map[string]DodoSubscription{
			"sub_spoof": {
				SubscriptionID: "sub_spoof",
				ProductID:      "pdt_team",
				Status:         "active",
				Metadata:       map[string]any{"user": alice, "checkout_ref": "wrong-ref-0123456789"},
			},
			"sub_real": {
				SubscriptionID: "sub_real",
				ProductID:      "pdt_team",
				Status:         "active",
				Metadata:       map[string]any{"user": alice, "checkout_ref": "valid-secret-ref-0123456789abcdef"},
			},
		},
		payments: map[string]DodoPayment{
			"pay_spoof": paidPayment("pay_spoof", "sub_spoof", now),
			"pay_1":     paidPayment("pay_1", "sub_real", now),
		},
	}
	mas := &fakeMAS{users: map[string]masadmin.User{}}
	cfg := testConfig()
	srv, _ := NewServer(cfg, dodo, syn, mas)
	srv.now = func() time.Time { return now }

	// 1. Spoofed checkout reference must NOT bind or upgrade Alice.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_spoof", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_spoof"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeFree {
		t.Fatalf("spoof altered state: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// 2. Matching checkout reference binds external_id permanently and upgrades Alice to team.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_bind", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_real"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeTeam || len(syn.users[alice].ExternalIDs) != 1 {
		t.Fatalf("bind failed: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// 3. Reusing the same checkout_ref for a second subscription is rejected even before expiry.
	dodo.subs["sub_reuse"] = DodoSubscription{
		SubscriptionID: "sub_reuse",
		ProductID:      "pdt_team",
		Status:         "active",
		Metadata:       map[string]any{"user": alice, "checkout_ref": "valid-secret-ref-0123456789abcdef"},
	}
	dodo.payments["pay_reuse"] = paidPayment("pay_reuse", "sub_reuse", now.Add(time.Minute))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_reuse", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_reuse"},
	}))
	if rec.Code != http.StatusOK || len(syn.users[alice].ExternalIDs) != 1 {
		t.Fatalf("reused checkout_ref was bound: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// 4. Plan upgrade works through permanent binding even after checkout reference is wiped.
	delete(syn.accountData[alice], team.CheckoutAccountDataType)
	dodo.subs["sub_real"] = DodoSubscription{SubscriptionID: "sub_real", ProductID: "pdt_business", Status: "active"}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_upgrade", map[string]any{
		"type": "subscription.plan_changed",
		"data": map[string]any{"subscription_id": "sub_real"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeBusiness {
		t.Fatalf("upgrade failed: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// 5. Refund resolves subscription via Dodo payment lookup and resets Alice to free durably.
	p1 := dodo.payments["pay_1"]
	p1.RefundStatus = "full"
	dodo.payments["pay_1"] = p1
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_refund", map[string]any{
		"type": "refund.succeeded",
		"data": map[string]any{"payment_id": "pay_1"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeFree {
		t.Fatalf("refund failed: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// 6. A subsequent subscription.active webhook for the refunded subscription MUST NOT re-grant.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_after_refund", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_real"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeFree {
		t.Fatalf("refunded subscription re-granted on follow-up webhook: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// 7. A newer unrefunded positive payment on the subscription restores entitlement via payment.succeeded.
	dodo.payments["pay_2"] = paidPayment("pay_2", "sub_real", now.Add(time.Hour))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_pay2", map[string]any{
		"type": "payment.succeeded",
		"data": map[string]any{"payment_id": "pay_2"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeBusiness {
		t.Fatalf("newer positive payment did not restore tier: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// 8. A late refund webhook for older pay_1 MUST NOT revoke entitlement while newer pay_2 is valid.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_old_refund", map[string]any{
		"type": "refund.succeeded",
		"data": map[string]any{"payment_id": "pay_1"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeBusiness {
		t.Fatalf("refund of older payment revoked newer renewal: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// 9. A goodwill partial refund on latest pay_2 MUST NOT revoke the whole paid plan.
	p2 := dodo.payments["pay_2"]
	p2.RefundStatus = "partial"
	dodo.payments["pay_2"] = p2
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_partial_refund", map[string]any{
		"type": "refund.succeeded",
		"data": map[string]any{"payment_id": "pay_2"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeBusiness {
		t.Fatalf("partial refund wrongly revoked paid tier: code=%d user=%+v", rec.Code, syn.users[alice])
	}
}

func TestVerifiedEmailUnlockMultiRefCheckoutRetryAndOperatorSuspension(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	lockedAt := now.Add(-72 * time.Hour)
	locked := "@locked:stage.telecrypt.io"
	suspended := "@suspended:stage.telecrypt.io"
	active := "@active:stage.telecrypt.io"
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			locked:    {MXID: locked, UserType: team.BillingLockedUserType},
			suspended: {MXID: suspended, UserType: team.BillingLockedUserType, Suspended: true},
			active:    {MXID: active, UserType: team.UserTypeFree},
		},
		accountData: map[string]map[string]map[string]any{
			active: {
				team.CheckoutAccountDataType: {
					"ref":        "second-ref-0123456789abcdef01234567",
					"product_id": "pdt_business",
					"created_at": now.Add(-1 * time.Minute).Format(time.RFC3339),
					"refs": []any{
						map[string]any{
							"ref":        "second-ref-0123456789abcdef01234567",
							"product_id": "pdt_business",
							"created_at": now.Add(-1 * time.Minute).Format(time.RFC3339),
						},
						map[string]any{
							"ref":        "first-ref-0123456789abcdef012345678",
							"product_id": "pdt_team",
							"created_at": now.Add(-5 * time.Minute).Format(time.RFC3339),
						},
					},
				},
			},
		},
	}
	mas := &fakeMAS{
		users: map[string]masadmin.User{
			"locked":    {ID: "01J00000000000000000000081", Username: "locked", CreatedAt: lockedAt.Add(-48 * time.Hour), LockedAt: &lockedAt},
			"suspended": {ID: "01J00000000000000000000082", Username: "suspended", CreatedAt: lockedAt.Add(-48 * time.Hour), LockedAt: &lockedAt},
			"active":    {ID: "01J00000000000000000000083", Username: "active", CreatedAt: lockedAt.Add(-48 * time.Hour)},
		},
		emails: map[string][]string{
			"01J00000000000000000000081": {"locked@example.com"},
			"01J00000000000000000000082": {"suspended@example.com"},
			"01J00000000000000000000083": {"active@example.com"},
		},
	}
	dodo := &fakeDodo{
		subs: map[string]DodoSubscription{
			"sub_wrong_email": {SubscriptionID: "sub_wrong_email", ProductID: "pdt_team", Status: "active", Customer: DodoCustomer{Email: "stranger@example.com"}, Metadata: map[string]any{"user": locked}},
			"sub_suspended":   {SubscriptionID: "sub_suspended", ProductID: "pdt_team", Status: "active", Customer: DodoCustomer{Email: "suspended@example.com"}, Metadata: map[string]any{"user": suspended}},
			"sub_active_noref": {SubscriptionID: "sub_active_noref", ProductID: "pdt_team", Status: "active", Customer: DodoCustomer{Email: "active@example.com"}, Metadata: map[string]any{"user": active}},
			"sub_unlock_ok":   {SubscriptionID: "sub_unlock_ok", ProductID: "pdt_team", Status: "active", Customer: DodoCustomer{Email: "LOCKED@EXAMPLE.COM"}, Metadata: map[string]any{"user": locked}},
			"sub_first_ref":   {SubscriptionID: "sub_first_ref", ProductID: "pdt_team", Status: "active", Metadata: map[string]any{"user": active, "checkout_ref": "first-ref-0123456789abcdef012345678"}},
			"sub_unsettled":   {SubscriptionID: "sub_unsettled", ProductID: "pdt_team", Status: "active", Metadata: map[string]any{"user": active, "checkout_ref": "second-ref-0123456789abcdef01234567"}},
		},
		payments: map[string]DodoPayment{
			"pay_w": paidPayment("pay_w", "sub_wrong_email", now),
			"pay_s": paidPayment("pay_s", "sub_suspended", now),
			"pay_a": paidPayment("pay_a", "sub_active_noref", now),
			"pay_u": paidPayment("pay_u", "sub_unlock_ok", now),
			"pay_f": paidPayment("pay_f", "sub_first_ref", now),
		},
	}
	cfg := testConfig()
	srv, _ := NewServer(cfg, dodo, syn, mas)
	srv.now = func() time.Time { return now }

	// Wrong email, operator-suspended, and active-without-ref must all be rejected.
	for _, subID := range []string{"sub_wrong_email", "sub_suspended", "sub_active_noref"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_"+subID, map[string]any{
			"type": "subscription.active",
			"data": map[string]any{"subscription_id": subID},
		}))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned HTTP %d", subID, rec.Code)
		}
	}
	if len(mas.unlocked) != 0 || syn.users[locked].UserType != team.BillingLockedUserType || syn.users[suspended].UserType != team.BillingLockedUserType || syn.users[active].UserType != team.UserTypeFree {
		t.Fatalf("unexpected mutation on rejected unlock cases: unlocked=%v users=%+v", mas.unlocked, syn.users)
	}

	// Exact verified email (case-insensitive) unlocks billing_locked account and binds subscription.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_unlock_ok", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_unlock_ok"},
	}))
	if rec.Code != http.StatusOK || syn.users[locked].UserType != team.UserTypeTeam || len(mas.unlocked) != 1 || mas.unlocked[0] != "01J00000000000000000000081" {
		t.Fatalf("verified-email unlock failed: code=%d user=%+v unlocked=%v", rec.Code, syn.users[locked], mas.unlocked)
	}

	// Earlier checkout ref still matches via refs[] even after a second Buy click overwrote top-level ref.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_first_ref", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_first_ref"},
	}))
	if rec.Code != http.StatusOK || syn.users[active].UserType != team.UserTypeTeam {
		t.Fatalf("multi-ref checkout failed to bind earlier checkout: code=%d user=%+v", rec.Code, syn.users[active])
	}

	// Unbound active subscription whose payment hasn't settled yet returns 503 so Dodo retries.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_unsettled", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_unsettled"},
	}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unsettled unbound subscription code = %d, want 503", rec.Code)
	}
}

func TestPositivePaymentRequiredAndPaymentSucceededActivates(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	alice := "@alice:stage.telecrypt.io"
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			alice: {MXID: alice, UserType: team.UserTypeFree},
		},
		accountData: map[string]map[string]map[string]any{
			alice: {
				team.CheckoutAccountDataType: {
					"ref":        "valid-secret-ref-0123456789abcdef",
					"product_id": "pdt_team",
					"created_at": now.Add(-5 * time.Minute).Format(time.RFC3339),
				},
			},
		},
	}
	dodo := &fakeDodo{
		subs: map[string]DodoSubscription{
			"sub_zero": {
				SubscriptionID: "sub_zero",
				ProductID:      "pdt_team",
				Status:         "active",
				Metadata:       map[string]any{"user": alice, "checkout_ref": "valid-secret-ref-0123456789abcdef"},
			},
		},
		payments: map[string]DodoPayment{
			"pay_zero": {PaymentID: "pay_zero", SubscriptionID: "sub_zero", Status: "succeeded", TotalAmount: 0, CreatedAt: now},
		},
	}
	cfg := testConfig()
	srv, _ := NewServer(cfg, dodo, syn, &fakeMAS{users: map[string]masadmin.User{}})
	srv.now = func() time.Time { return now }

	// Zero-amount payment must not bind or upgrade.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_zero", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_zero"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeFree || len(syn.users[alice].ExternalIDs) != 0 {
		t.Fatalf("zero-amount subscription wrongly activated: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// Once positive payment settles, payment.succeeded binds and activates.
	dodo.payments["pay_pos"] = paidPayment("pay_pos", "sub_zero", now.Add(time.Minute))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_pos", map[string]any{
		"type": "payment.succeeded",
		"data": map[string]any{"subscription_id": "sub_zero", "payment_id": "pay_pos"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeTeam || len(syn.users[alice].ExternalIDs) != 1 {
		t.Fatalf("payment.succeeded failed to activate: code=%d user=%+v", rec.Code, syn.users[alice])
	}
}

func TestInstantMASUnlockOnlyForBillingLockedAndDelayedCancelSafety(t *testing.T) {
	lockedAt := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	alice := "@alice:stage.telecrypt.io"
	bob := "@bob:stage.telecrypt.io"
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			alice: {
				MXID:        alice,
				UserType:    team.BillingLockedUserType,
				ExternalIDs: []synapseadmin.ExternalID{{AuthProvider: team.DodoExternalProvider, ExternalID: "sub_alice_old"}, {AuthProvider: team.DodoExternalProvider, ExternalID: "sub_alice_new"}},
			},
			bob: {
				MXID:        bob,
				UserType:    team.UserTypeFree, // operator-locked in MAS, NOT billing_locked!
				ExternalIDs: []synapseadmin.ExternalID{{AuthProvider: team.DodoExternalProvider, ExternalID: "sub_bob"}},
			},
		},
	}
	dodo := &fakeDodo{
		subs: map[string]DodoSubscription{
			"sub_alice_old": {SubscriptionID: "sub_alice_old", ProductID: "pdt_team", Status: "cancelled"},
			"sub_alice_new": {SubscriptionID: "sub_alice_new", ProductID: "pdt_max", Status: "active"},
			"sub_bob":       {SubscriptionID: "sub_bob", ProductID: "pdt_team", Status: "active"},
		},
		payments: map[string]DodoPayment{
			"pay_a": paidPayment("pay_a", "sub_alice_new", lockedAt),
			"pay_b": paidPayment("pay_b", "sub_bob", lockedAt),
		},
	}
	mas := &fakeMAS{
		users: map[string]masadmin.User{
			"alice": {ID: "01J00000000000000000000001", Username: "alice", CreatedAt: lockedAt.Add(-72 * time.Hour), LockedAt: &lockedAt},
			"bob":   {ID: "01J00000000000000000000002", Username: "bob", CreatedAt: lockedAt.Add(-72 * time.Hour), LockedAt: &lockedAt},
		},
	}
	cfg := testConfig()
	lockPath := filepath.Join(t.TempDir(), "controlplane.lock")
	if err := os.WriteFile(lockPath, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	cfg.LifecycleLockFile = lockPath
	srv, _ := NewServer(cfg, dodo, syn, mas)

	// Billing-locked Alice recovers -> upgrades to max AND unlocks MAS immediately.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_recover", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_alice_new"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeMax || len(mas.unlocked) != 1 || mas.unlocked[0] != "01J00000000000000000000001" {
		t.Fatalf("billing_locked recovery failed: code=%d user=%+v unlocked=%v", rec.Code, syn.users[alice], mas.unlocked)
	}

	// Delayed cancellation from sub_alice_old must NOT downgrade Alice while sub_alice_new is active.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_old_cancel", map[string]any{
		"type": "subscription.cancelled",
		"data": map[string]any{"subscription_id": "sub_alice_old"},
	}))
	if rec.Code != http.StatusOK || syn.users[alice].UserType != team.UserTypeMax {
		t.Fatalf("delayed cancel downgraded active replacement: code=%d user=%+v", rec.Code, syn.users[alice])
	}

	// Operator-locked Bob receives payment webhook -> NEVER unlocks Bob in MAS!
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_bob", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_bob"},
	}))
	if rec.Code != http.StatusOK || len(mas.unlocked) != 1 {
		t.Fatalf("operator MAS lock was unexpectedly unlocked: unlocked=%v", mas.unlocked)
	}
}

func TestPaymentRecoveryUnlocksBillingLockedMutualTeamMembersOnly(t *testing.T) {
	lockedAt := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	owner := "@owner:stage.telecrypt.io"
	mutual := "@mutual:stage.telecrypt.io"
	opLocked := "@oplocked:stage.telecrypt.io"
	unilateral := "@unilateral:stage.telecrypt.io"
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			owner:      {MXID: owner, UserType: team.BillingLockedUserType, ExternalIDs: []synapseadmin.ExternalID{{AuthProvider: team.DodoExternalProvider, ExternalID: "sub_team"}}},
			mutual:     {MXID: mutual, UserType: team.BillingLockedUserType},
			opLocked:   {MXID: opLocked, UserType: team.UserTypeFree},
			unilateral: {MXID: unilateral, UserType: team.BillingLockedUserType},
		},
		accountData: map[string]map[string]map[string]any{
			owner:    {team.AccountDataType: {"members": []any{mutual, opLocked, unilateral}}},
			mutual:   {team.AccountDataType: {"owner": owner}},
			opLocked: {team.AccountDataType: {"owner": owner}},
		},
	}
	dodo := &fakeDodo{
		subs: map[string]DodoSubscription{
			"sub_team": {SubscriptionID: "sub_team", ProductID: "pdt_business", Status: "active"},
		},
		payments: map[string]DodoPayment{
			"pay_team": paidPayment("pay_team", "sub_team", lockedAt),
		},
	}
	mas := &fakeMAS{
		users: map[string]masadmin.User{
			"owner":      {ID: "01J00000000000000000000011", Username: "owner", CreatedAt: lockedAt.Add(-72 * time.Hour), LockedAt: &lockedAt},
			"mutual":     {ID: "01J00000000000000000000012", Username: "mutual", CreatedAt: lockedAt.Add(-72 * time.Hour), LockedAt: &lockedAt},
			"oplocked":   {ID: "01J00000000000000000000013", Username: "oplocked", CreatedAt: lockedAt.Add(-72 * time.Hour), LockedAt: &lockedAt},
			"unilateral": {ID: "01J00000000000000000000014", Username: "unilateral", CreatedAt: lockedAt.Add(-72 * time.Hour), LockedAt: &lockedAt},
		},
	}
	cfg := testConfig()
	srv, _ := NewServer(cfg, dodo, syn, mas)

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_team_recover", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_team"},
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if syn.users[owner].UserType != team.UserTypeBusiness {
		t.Fatalf("owner user_type = %q, want business", syn.users[owner].UserType)
	}
	if syn.users[mutual].UserType != team.UserTypeFree {
		t.Fatalf("mutual member user_type = %q, want free", syn.users[mutual].UserType)
	}
	if syn.users[unilateral].UserType != team.BillingLockedUserType {
		t.Fatalf("unilateral member should stay billing_locked, got %q", syn.users[unilateral].UserType)
	}
	if len(mas.unlocked) != 2 || mas.unlocked[0] != "01J00000000000000000000011" || mas.unlocked[1] != "01J00000000000000000000012" {
		t.Fatalf("expected only owner and mutual billing_locked member unlocked, got %v", mas.unlocked)
	}
}

func TestTransientMASUnlockFailurePreservesBillingLockedAndLowerTierRenewalDoesNotDowngrade(t *testing.T) {
	lockedAt := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	owner := "@owner:stage.telecrypt.io"
	member := "@member:stage.telecrypt.io"
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			owner: {
				MXID:     owner,
				UserType: team.BillingLockedUserType,
				ExternalIDs: []synapseadmin.ExternalID{
					{AuthProvider: team.DodoExternalProvider, ExternalID: "sub_low"},
					{AuthProvider: team.DodoExternalProvider, ExternalID: "sub_high"},
				},
			},
			member: {MXID: member, UserType: team.BillingLockedUserType},
		},
		accountData: map[string]map[string]map[string]any{
			owner:  {team.AccountDataType: {"members": []any{member}}},
			member: {team.AccountDataType: {"owner": owner}},
		},
	}
	dodo := &fakeDodo{
		subs: map[string]DodoSubscription{
			"sub_low":  {SubscriptionID: "sub_low", ProductID: "pdt_team", Status: "active"},
			"sub_high": {SubscriptionID: "sub_high", ProductID: "pdt_max", Status: "active"},
		},
		payments: map[string]DodoPayment{
			"pay_low":  paidPayment("pay_low", "sub_low", lockedAt),
			"pay_high": paidPayment("pay_high", "sub_high", lockedAt),
		},
	}
	mas := &fakeMAS{
		users: map[string]masadmin.User{
			"owner":  {ID: "01J00000000000000000000031", Username: "owner", CreatedAt: lockedAt.Add(-72 * time.Hour), LockedAt: &lockedAt},
			"member": {ID: "01J00000000000000000000032", Username: "member", CreatedAt: lockedAt.Add(-72 * time.Hour), LockedAt: &lockedAt},
		},
		failUnlock: map[string]error{
			"01J00000000000000000000031": errors.New("temporary mas outage"),
		},
	}
	cfg := testConfig()
	srv, _ := NewServer(cfg, dodo, syn, mas)

	// 1. Transient MAS unlock failure on owner leaves owner as billing_locked so retry succeeds.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_fail_owner", map[string]any{
		"type": "subscription.renewed",
		"data": map[string]any{"subscription_id": "sub_low"},
	}))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on MAS failure, got %d", rec.Code)
	}
	if syn.users[owner].UserType != team.BillingLockedUserType {
		t.Fatalf("owner user_type mutated before MAS unlock succeeded: %q", syn.users[owner].UserType)
	}

	// 2. Owner MAS recovers, member MAS fails -> owner becomes max (highest active tier despite sub_low webhook), member stays billing_locked.
	delete(mas.failUnlock, "01J00000000000000000000031")
	mas.failUnlock["01J00000000000000000000032"] = errors.New("temporary member mas outage")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_fail_member", map[string]any{
		"type": "subscription.renewed",
		"data": map[string]any{"subscription_id": "sub_low"},
	}))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on member MAS failure, got %d", rec.Code)
	}
	if syn.users[owner].UserType != team.UserTypeMax {
		t.Fatalf("lower-tier renewal downgraded owner: got %q, want max", syn.users[owner].UserType)
	}
	if syn.users[member].UserType != team.BillingLockedUserType {
		t.Fatalf("member user_type mutated before MAS unlock succeeded: %q", syn.users[member].UserType)
	}

	// 3. Final retry completes member unlock and clears billing_locked while keeping owner on max.
	delete(mas.failUnlock, "01J00000000000000000000032")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_retry_ok", map[string]any{
		"type": "subscription.renewed",
		"data": map[string]any{"subscription_id": "sub_low"},
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("final retry = %d", rec.Code)
	}
	if syn.users[owner].UserType != team.UserTypeMax || syn.users[member].UserType != team.UserTypeFree {
		t.Fatalf("unexpected final user_types: owner=%q member=%q", syn.users[owner].UserType, syn.users[member].UserType)
	}
	if len(mas.unlocked) != 2 {
		t.Fatalf("expected owner and member unlocked, got %v", mas.unlocked)
	}
}

func TestDodoClientListSubscriptionPaymentsHandlesNullRefundStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/payments" || r.URL.Query().Get("subscription_id") != "sub_1" || r.URL.Query().Get("status") != "succeeded" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"payment_id":"pay_1","subscription_id":"sub_1","status":"succeeded","total_amount":2500,"refund_status":null,"created_at":"2026-12-24T12:00:00Z"}]}`))
	}))
	defer srv.Close()

	client := NewDodoClient(srv.URL, "api-key")
	items, err := client.ListSubscriptionPayments(context.Background(), "sub_1")
	if err != nil {
		t.Fatalf("ListSubscriptionPayments: %v", err)
	}
	if len(items) != 1 || items[0].TotalAmount != 2500 || items[0].RefundStatus != "" {
		t.Fatalf("unexpected payments: %+v", items)
	}
}

func TestPaymentListNotFoundAndMissingMASUserStayRetryable(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	alice := "@alice:stage.telecrypt.io"
	bob := "@bob:stage.telecrypt.io"
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			alice: {MXID: alice, UserType: team.UserTypeMax, ExternalIDs: []synapseadmin.ExternalID{{AuthProvider: team.DodoExternalProvider, ExternalID: "sub_alice"}}},
			bob:   {MXID: bob, UserType: team.BillingLockedUserType, ExternalIDs: []synapseadmin.ExternalID{{AuthProvider: team.DodoExternalProvider, ExternalID: "sub_bob"}}},
		},
	}
	dodo := &fakeDodo{
		subs: map[string]DodoSubscription{
			"sub_alice": {SubscriptionID: "sub_alice", ProductID: "pdt_max", Status: "active"},
			"sub_bob":   {SubscriptionID: "sub_bob", ProductID: "pdt_team", Status: "active"},
		},
		payments: map[string]DodoPayment{
			"pay_bob": paidPayment("pay_bob", "sub_bob", now),
		},
		failSubPayments: map[string]error{
			"sub_alice": ErrDodoNotFound,
		},
	}
	// Bob is intentionally absent from MAS to simulate an inconclusive 404 during unlock.
	mas := &fakeMAS{users: map[string]masadmin.User{}}
	cfg := testConfig()
	srv, _ := NewServer(cfg, dodo, syn, mas)

	// 404 from /payments during reconciliation must return 500 and preserve Alice's paid tier.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_404_pay", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_alice"},
	}))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on /payments 404, got %d", rec.Code)
	}
	if syn.users[alice].UserType != team.UserTypeMax {
		t.Fatalf("Alice downgraded on /payments 404: got %q", syn.users[alice].UserType)
	}

	// Missing MAS user on unlock must return 500 and keep Bob's billing_locked marker intact.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, signedWebhook(t, cfg.DodoWebhookSecret, "msg_404_mas", map[string]any{
		"type": "subscription.active",
		"data": map[string]any{"subscription_id": "sub_bob"},
	}))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on missing MAS user during unlock, got %d", rec.Code)
	}
	if syn.users[bob].UserType != team.BillingLockedUserType {
		t.Fatalf("Bob billing_locked cleared despite missing MAS user: got %q", syn.users[bob].UserType)
	}
}
