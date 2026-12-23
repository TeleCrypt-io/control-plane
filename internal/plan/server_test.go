package plan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

type fakeCashier struct {
	checkout      CheckoutRequest
	checkoutLink  string
	checkoutErr   error
	checkoutCalls int
	attachCalls   int
	principal     Principal
	removed       string
	state         PlanState
	planErr       error
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (f *fakeCashier) PlanState(_ context.Context, p Principal) (PlanState, error) {
	f.principal = p
	state := f.state
	if state.MXID == "" {
		state.MXID = "@alice:stage.telecrypt.io"
	}
	return state, f.planErr
}
func (f *fakeCashier) AttachMember(context.Context, Principal, string) error {
	f.attachCalls++
	return nil
}
func (f *fakeCashier) RemoveMember(_ context.Context, p Principal, mxid string) error {
	f.principal, f.removed = p, mxid
	return nil
}
func (f *fakeCashier) LeaveMember(_ context.Context, p Principal) error {
	f.principal, f.removed = p, "@alice:stage.telecrypt.io"
	return nil
}
func testServer() *Server {
	srv := NewServer(Config{
		BillingEnvironment: "test",
		ServerName:         "stage.telecrypt.io",
		BackendPublicURL:   "https://backend.stage.telecrypt.io",
		MASInternalURL:     "http://127.0.0.1:8082",
		PlanPublicURL:      "https://backend.stage.telecrypt.io/plan/overview",
		MASClientID:        "plan",
		MASClientSecret:    "test-secret",
		BillingPortalURL:   "https://billing.example/portal",
	}, &fakeCashier{})
	srv.oidc.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"active":true,"username":"alice","client_id":"plan","token_type":"refresh_token","access_token":"user-token","expires_in":300,"refresh_token":"mas-refresh"}`)), Header: make(http.Header)}, nil
	})
	return srv
}

func TestServerUsesPlanCallbackOutsideOverviewURL(t *testing.T) {
	srv := testServer()
	authorizeURL, err := url.Parse(srv.oidc.AuthorizeURL("state", "challenge"))
	if err != nil {
		t.Fatalf("AuthorizeURL: %v", err)
	}
	if got, want := authorizeURL.Query().Get("redirect_uri"), "https://backend.stage.telecrypt.io/plan/callback"; got != want {
		t.Fatalf("OIDC redirect_uri = %q, want %q", got, want)
	}
}

func TestServerRendersPublicPlanLoginSurface(t *testing.T) {
	srv := testServer()
	req := httptest.NewRequest(http.MethodGet, "/plan/overview", nil)
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if got, want := rec.Code, http.StatusOK; got != want {
		t.Fatalf("GET /plan/overview status = %d, want %d", got, want)
	}
	if got, want := rec.Header().Get("Cache-Control"), "no-store"; got != want {
		t.Fatalf("GET /plan/overview Cache-Control = %q, want %q", got, want)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != planContentSecurityPolicy {
		t.Fatalf("GET /plan/overview Content-Security-Policy = %q, want %q", got, planContentSecurityPolicy)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "/plan/login") {
		t.Fatal("GET /plan/overview does not offer the MAS login route")
	}
	for _, marker := range []string{
		"Create a TeleCrypt account",
		"https://www.telecrypt.io/logo-mark.png",
		"https://www.telecrypt.io/favicon-32x32.png",
		"/plan/assets/plan.css",
		"/plan/assets/plan.css",
		"/plan/assets/plan.js",
		"Sign-in is handled by your TeleCrypt account.",
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("public Plan page is missing %q", marker)
		}
	}
}

func TestServerRendersPersistentSandboxBanner(t *testing.T) {
	srv := testServer()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/plan/overview", nil))
	if !strings.Contains(rec.Body.String(), "TEST / SANDBOX") {
		t.Fatal("GET /plan/overview does not visibly identify the test deployment")
	}
}

func TestPlanLogsRawCashierFailureAndReturnsGatewayError(t *testing.T) {
	const privateDetail = "token=fixture-plan-secret"
	previous := slog.Default()
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	srv := testServer()
	srv.cashier = &fakeCashier{planErr: errors.New(privateDetail)}
	req := authenticatedPlanRequest(t, srv, http.MethodGet, "/plan/overview", "")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if got, want := rec.Code, http.StatusBadGateway; got != want {
		t.Fatalf("GET /plan/overview failure status = %d, want %d", got, want)
	}
	if strings.Contains(rec.Body.String(), privateDetail) {
		t.Fatalf("GET /plan/overview exposed private Cashier detail: %q", rec.Body.String())
	}
	if !strings.Contains(logs.String(), "operation=\"load Cashier plan state\"") {
		t.Fatalf("Cashier operation was not logged: %s", logs.String())
	}
	if strings.Contains(logs.String(), privateDetail) {
		t.Fatalf("Cashier log omitted complete raw diagnostic: %s", logs.String())
	}
}

func TestValidateLocalpartMatchesMatrixUserLocalpartRules(t *testing.T) {
	for _, tt := range []struct {
		localpart string
		valid     bool
	}{
		{localpart: "alice", valid: true},
		{localpart: "user_name-1.2/3=4", valid: true},
		{localpart: "agent+01", valid: true},
		{localpart: "", valid: false},
		{localpart: "Alice", valid: false},
		{localpart: "alice:remote", valid: false},
		{localpart: "alice@example", valid: false},
	} {
		t.Run(tt.localpart, func(t *testing.T) {
			if got := validateLocalpart(tt.localpart); got != tt.valid {
				t.Fatalf("validateLocalpart(%q) = %t, want %t", tt.localpart, got, tt.valid)
			}
		})
	}
}

func TestCallbackRejectsInvalidProviderUsername(t *testing.T) {
	srv := testServer()
	srv.oidc.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := `{"refresh_token":"token"}`
		if req.URL.Path != "/oauth2/token" {
			body = `{"active":true,"username":"invalid:username","client_id":"plan","token_type":"refresh_token"}`
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})
	cookies := httptest.NewRecorder()
	setOAuthCookies(cookies, "state", "verifier")
	req := httptest.NewRequest(http.MethodGet, "/plan/callback?state=state&code=code", nil)
	for _, cookie := range cookies.Result().Cookies() {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if got, want := rec.Code, http.StatusBadGateway; got != want {
		t.Fatalf("callback status = %d, want %d", got, want)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			t.Fatal("callback issued a session for an invalid provider username")
		}
	}
}

func TestCallbackLogsRawOAuthExchangeFailureAndKeepsResponseGeneric(t *testing.T) {
	previous := slog.Default()
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	srv := testServer()
	srv.oidc.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("token=fixture-oauth-secret")
	})
	cookies := httptest.NewRecorder()
	setOAuthCookies(cookies, "state", "verifier")
	req := httptest.NewRequest(http.MethodGet, "/plan/callback?state=state&code=code", nil)
	for _, cookie := range cookies.Result().Cookies() {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if got, want := rec.Code, http.StatusBadGateway; got != want {
		t.Fatalf("OAuth exchange failure status = %d, want %d", got, want)
	}
	if strings.Contains(rec.Body.String(), "fixture-oauth-secret") {
		t.Fatalf("OAuth exchange failure exposed private detail: %q", rec.Body.String())
	}
	if !strings.Contains(logs.String(), "operation=\"exchange OAuth code\"") ||
		strings.Contains(logs.String(), "token=fixture-oauth-secret") {
		t.Fatalf("OAuth exchange log omitted complete raw diagnostic: %s", logs.String())
	}
}

func TestParseOAuthCallbackRequiresExactParameterContract(t *testing.T) {
	for _, raw := range []string{
		"state=state&code=code&unexpected=value",
		"state=state&state=other&code=code",
		"state=state&code=code&error=access_denied",
		"state=state&code=code&error_description=unexpected",
		"state=state&error_description=missing-error",
		"state=state&error=",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := parseOAuthCallback(httptest.NewRequest(http.MethodGet, "/plan/callback?"+raw, nil)); err == nil {
				t.Fatalf("parseOAuthCallback(%q) accepted an invalid callback", raw)
			}
		})
	}
	params, err := parseOAuthCallback(httptest.NewRequest(http.MethodGet, "/plan/callback?state=state&error=access_denied&error_description=cancelled", nil))
	if err != nil || params.state != "state" || params.providerError != "access_denied" || params.code != "" {
		t.Fatalf("provider-error callback = %#v, %v", params, err)
	}
}

func TestCallbackProviderErrorClearsTransientOAuthCookies(t *testing.T) {
	srv := testServer()
	cookies := httptest.NewRecorder()
	setOAuthCookies(cookies, "state", "verifier")
	req := httptest.NewRequest(http.MethodGet, "/plan/callback?state=state&error=access_denied", nil)
	for _, cookie := range cookies.Result().Cookies() {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("provider-error callback status = %d, want 400", rec.Code)
	}
	setCookie := strings.Join(rec.Header()["Set-Cookie"], "\n")
	for _, name := range []string{oauthStateCookie, oauthPKCECookie} {
		if !strings.Contains(setCookie, name+"=;") {
			t.Fatalf("provider-error callback did not clear %s: %q", name, setCookie)
		}
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("callback Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("callback Referrer-Policy = %q, want no-referrer", got)
	}
}

func TestCallbackStateMismatchDoesNotClearNewerLoginAttempt(t *testing.T) {
	srv := testServer()
	cookies := httptest.NewRecorder()
	setOAuthCookies(cookies, "new-state", "new-verifier")
	req := httptest.NewRequest(http.MethodGet, "/plan/callback?state=old-state&code=old-code", nil)
	for _, cookie := range cookies.Result().Cookies() {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("stale callback status = %d, want 400", rec.Code)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == oauthStateCookie || cookie.Name == oauthPKCECookie {
			t.Fatalf("stale callback cleared current OAuth cookie %q", cookie.Name)
		}
	}
}

func TestCallbackMalformedMatchingStateClearsTransientOAuthCookies(t *testing.T) {
	srv := testServer()
	cookies := httptest.NewRecorder()
	setOAuthCookies(cookies, "state", "verifier")
	req := httptest.NewRequest(http.MethodGet, "/plan/callback?state=state&code=code&unexpected=value", nil)
	for _, cookie := range cookies.Result().Cookies() {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed callback status = %d, want 400", rec.Code)
	}
	setCookie := strings.Join(rec.Header()["Set-Cookie"], "\n")
	for _, name := range []string{oauthStateCookie, oauthPKCECookie} {
		if !strings.Contains(setCookie, name+"=;") {
			t.Fatalf("malformed matching callback did not clear %s: %q", name, setCookie)
		}
	}
}

func TestCallbackMissingPKCEConsumesMatchingOAuthAttempt(t *testing.T) {
	srv := testServer()
	cookies := httptest.NewRecorder()
	setOAuthCookies(cookies, "state", "verifier")
	req := httptest.NewRequest(http.MethodGet, "/plan/callback?state=state&code=code", nil)
	for _, cookie := range cookies.Result().Cookies() {
		if cookie.Name != oauthPKCECookie {
			req.AddCookie(cookie)
		}
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing-PKCE callback status = %d, want 400", rec.Code)
	}
	setCookie := strings.Join(rec.Header()["Set-Cookie"], "\n")
	for _, name := range []string{oauthStateCookie, oauthPKCECookie} {
		if !strings.Contains(setCookie, name+"=;") {
			t.Fatalf("missing-PKCE callback did not clear %s", name)
		}
	}
}

func TestOIDCClientRejectsCrossOriginRedirects(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			calls := 0
			client := NewOIDCClient("https://backend.example", "https://mas.example", "client", "secret", "https://plan.example/callback")
			client.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Location": {"https://attacker.example/steal"}},
					Body:       io.NopCloser(strings.NewReader("redirect")),
					Request:    r,
				}, nil
			})
			if _, err := client.ExchangeCode(context.Background(), "code", "verifier"); err == nil {
				t.Fatal("ExchangeCode unexpectedly followed redirect")
			}
			if calls != 1 {
				t.Fatalf("transport calls = %d, want 1", calls)
			}
		})
	}
}

func TestOIDCClientDoesNotUseAmbientProxy(t *testing.T) {
	client := NewOIDCClient("https://backend.example", "http://127.0.0.1:8082", "client", "secret", "https://plan.example/callback")
	transport, ok := client.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("OIDC transport = %T, want *http.Transport", client.httpClient.Transport)
	}
	if transport.Proxy != nil {
		t.Fatalf("OIDC transport proxy is enabled")
	}
}

func TestOIDCClientPreservesResponseCloseFailure(t *testing.T) {
	closeErr := errors.New("OIDC response close failed")
	client := NewOIDCClient("https://backend.example", "https://mas.example", "client", "secret", "https://plan.example/callback")
	client.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       &cashierResponseBody{reader: strings.NewReader(`{"refresh_token":"refresh"}`), closeErr: closeErr},
		}, nil
	})
	if _, err := client.ExchangeCode(context.Background(), "code", "verifier"); !errors.Is(err, closeErr) {
		t.Fatalf("OIDC response error = %v, want close failure", err)
	}
}

func TestOIDCClientStatusDiagnosticRetainsRawBody(t *testing.T) {
	const secret = "oidc-client-secret"
	client := NewOIDCClient("https://backend.example", "https://mas.example", "client", secret, "https://plan.example/callback")
	client.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadGateway,
			Body:       io.NopCloser(strings.NewReader("provider detail " + secret + " tail")),
		}, nil
	})
	_, err := client.ExchangeCode(context.Background(), "authorization-code", "verifier")
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("OIDC status error = %v, want complete raw body", err)
	}
}

func TestPlanApplicationAssetsAreServedLocally(t *testing.T) {
	srv := testServer()

	for _, asset := range []struct {
		path        string
		contentType string
	}{
		{"/plan/assets/plan.css", "text/css; charset=utf-8"},
		{"/plan/assets/plan.js", "text/javascript; charset=utf-8"},
	} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, asset.path, nil))
		if got, want := rec.Code, http.StatusOK; got != want {
			t.Errorf("GET %s status = %d, want %d", asset.path, got, want)
		}
		if got, want := rec.Header().Get("Content-Type"), asset.contentType; got != want {
			t.Errorf("GET %s Content-Type = %q, want %q", asset.path, got, want)
		}
	}
}

func TestPlanSharedAssetsAreHostedByWebsite(t *testing.T) {
	srv := testServer()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/plan/overview", nil))
	body := rec.Body.String()
	for _, marker := range []string{
		`rel="icon" href="https://www.telecrypt.io/favicon-32x32.png" type="image/png"`,
		`class="tc-brand-mark" src="https://www.telecrypt.io/logo-mark.png"`,
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("Plan page is missing shared website asset reference %q", marker)
		}
	}
	for _, localPath := range []string{"/plan/assets/product.css", "/plan/assets/logo-mark.png"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, localPath, nil))
		if got, want := rec.Code, http.StatusNotFound; got != want {
			t.Errorf("GET %s status = %d, want %d", localPath, got, want)
		}
	}
}

func TestServerRoutesNewAndExistingSubscriptionsThroughExpectedBillingFlow(t *testing.T) {
	tests := []struct {
		name    string
		plan    *Plan
		members []Member
		want    []string
		notWant []string
	}{
		{
			name: "existing subscriber",
			plan: &Plan{
				State: "active", CanAttachMember: true,
				AccessStatus: "paid", BillingOwnerMXID: "@alice:stage.telecrypt.io", HasBillingAccount: true, HasManageableSubscription: true,
				DisplayName: "Team", MonthlyCents: 2500, MemberLimit: 3,
			},
			members: []Member{{MXID: "@alice:stage.telecrypt.io"}, {MXID: "@member:stage.telecrypt.io"}},
			want: []string{
				`href="https://billing.example/portal" target="_blank" rel="noopener noreferrer">Open billing portal</a>`,
				"active", "id=\"add-member\"", "data-mxid=\"@member:stage.telecrypt.io\"",
			},
			notWant: []string{"checkout.example", "Choose a fixed plan"},
		},
		{
			name: "new subscriber",
			plan: &Plan{AccessStatus: "free", BillingOwnerMXID: "@alice:stage.telecrypt.io", MemberLimit: 1},
			want: []string{
				`<option value="team">Catalog Team · €25.00/month · 5 GB · 3 members</option>`,
				`data-plan-tier="team"`,
			},
			notWant: []string{"billing.example/portal"},
		},
		{
			name: "cancelled former subscriber can purchase again",
			plan: &Plan{AccessStatus: "free", BillingOwnerMXID: "@alice:stage.telecrypt.io", HasBillingAccount: true, MemberLimit: 1},
			want: []string{
				`href="https://billing.example/portal" target="_blank" rel="noopener noreferrer">Open billing portal</a>`,
				`<option value="team">Catalog Team · €25.00/month · 5 GB · 3 members</option>`,
			},
		},
		{
			name: "refunded former subscriber can purchase again",
			plan: &Plan{AccessStatus: "free", BillingOwnerMXID: "@alice:stage.telecrypt.io", HasBillingAccount: true, MemberLimit: 1},
			want: []string{
				`href="https://billing.example/portal" target="_blank" rel="noopener noreferrer">Open billing portal</a>`,
				`<option value="team">Catalog Team · €25.00/month · 5 GB · 3 members</option>`,
			},
		},
		{
			name:    "past due subscriber can recover in portal",
			plan:    &Plan{AccessStatus: "paid", BillingOwnerMXID: "@alice:stage.telecrypt.io", HasBillingAccount: true, HasManageableSubscription: true, MemberLimit: 1},
			want:    []string{`href="https://billing.example/portal" target="_blank" rel="noopener noreferrer">Open billing portal</a>`},
			notWant: []string{"checkout.example"},
		},
		{
			name:    "on hold subscriber can recover in portal",
			plan:    &Plan{AccessStatus: "free", BillingOwnerMXID: "@alice:stage.telecrypt.io", HasBillingAccount: true, HasManageableSubscription: true, MemberLimit: 1},
			want:    []string{`href="https://billing.example/portal" target="_blank" rel="noopener noreferrer">Open billing portal</a>`},
			notWant: []string{"checkout.example"},
		},
		{
			name:    "team member",
			plan:    &Plan{AccessStatus: "paid", BillingOwnerMXID: "@owner:stage.telecrypt.io", HasBillingAccount: true, MemberLimit: 3},
			members: []Member{{MXID: "@alice:stage.telecrypt.io"}, {MXID: "@owner:stage.telecrypt.io"}},
			want:    []string{"data-leave-team"},
			notWant: []string{"checkout.example", "billing.example/portal", "id=\"add-member\"", "data-remove-member"},
		},
		{
			name:    "owner sees member overage",
			plan:    &Plan{AccessStatus: "paid", BillingOwnerMXID: "@alice:stage.telecrypt.io", HasBillingAccount: true, MemberLimit: 3},
			members: []Member{{MXID: "@alice:stage.telecrypt.io"}, {MXID: "@one:stage.telecrypt.io"}, {MXID: "@two:stage.telecrypt.io"}, {MXID: "@three:stage.telecrypt.io"}},
			want:    []string{"1 more member", "Existing members keep their paid access", "New joins are blocked", "data-remove-member"},
		},
		{
			name:    "missing plan state",
			want:    []string{"Choose your plan"},
			notWant: []string{"checkout.example", "billing.example/portal", "<h1 id=\"plan-title\">Your Plan</h1>"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := renderAuthenticatedPlan(t, PlanState{Plan: tt.plan, Members: tt.members})
			for _, marker := range tt.want {
				if !strings.Contains(body, marker) {
					t.Errorf("rendered Plan page is missing %q", marker)
				}
			}
			for _, marker := range tt.notWant {
				if strings.Contains(body, marker) {
					t.Errorf("rendered Plan page unexpectedly contains %q", marker)
				}
			}
		})
	}
}

func TestServerRendersStablePlanStateAndLimits(t *testing.T) {
	body := renderAuthenticatedPlan(t, PlanState{Plan: &Plan{
		DisplayName:  "Team",
		AccessStatus: "paid_over_quota",
		MonthlyCents: 2500,
		StorageBytes: 5_000_000_000,
		UsageBytes:   1_000_000_000,
		MemberLimit:  3,
	}})
	for _, marker := range []string{"Team", "€25.00/month", "5 GB", "1 GB of 5 GB", "Member limit"} {
		if !strings.Contains(body, marker) {
			t.Errorf("rendered Plan page is missing %q", marker)
		}
	}
}

func renderAuthenticatedPlan(t *testing.T, state PlanState) string {
	t.Helper()
	srv := testServer()
	srv.cashier = &fakeCashier{state: state}
	cookieRecorder := httptest.NewRecorder()
	srv.session.Set(cookieRecorder, OIDCTokens{RefreshToken: "refresh-alice"})
	cookie := cookieRecorder.Result().Cookies()[0]
	req := httptest.NewRequest(http.MethodGet, "/plan/overview", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)
	if got, want := rec.Code, http.StatusOK; got != want {
		t.Fatalf("GET /plan/overview status = %d, want %d; body: %s", got, want, rec.Body.String())
	}
	return rec.Body.String()
}

func TestPlanCommandsRequireAuthenticatedBrowserSession(t *testing.T) {
	for _, command := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/plan/members/add"},
		{http.MethodPost, "/plan/members/leave"},
		{http.MethodPost, "/plan/members/@member:stage.telecrypt.io/remove"},
	} {
		srv := testServer()
		req := httptest.NewRequest(command.method, command.path, nil)
		req.Header.Set("Origin", "https://backend.stage.telecrypt.io")
		rec := httptest.NewRecorder()

		srv.ServeHTTP(rec, req)

		if got, want := rec.Code, http.StatusUnauthorized; got != want {
			t.Errorf("unauthenticated %s %s status = %d, want %d", command.method, command.path, got, want)
		}
	}
}

func TestPlanRejectsSessionForAnotherClient(t *testing.T) {
	srv := testServer()
	cookieRecorder := httptest.NewRecorder()
	srv.session.Set(cookieRecorder, OIDCTokens{RefreshToken: "foreign-refresh"})
	srv.oidc.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`))}, nil
	})
	req := httptest.NewRequest(http.MethodPost, "/plan/members/add", nil)
	req.AddCookie(cookieRecorder.Result().Cookies()[0])
	req.Header.Set("Origin", "https://backend.stage.telecrypt.io")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)
	if got, want := rec.Code, http.StatusUnauthorized; got != want {
		t.Fatalf("foreign session status = %d, want %d", got, want)
	}
}

func TestMemberCanLeaveOnlyWhenCashierShowsTheirMembership(t *testing.T) {
	cashier := &fakeCashier{state: PlanState{Members: []Member{{MXID: "@alice:stage.telecrypt.io"}}}}
	srv := testServer()
	srv.cashier = cashier
	req := authenticatedPlanRequest(t, srv, http.MethodPost, "/plan/members/leave", "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if got, want := rec.Code, http.StatusNoContent; got != want {
		t.Fatalf("member leave status = %d, want %d", got, want)
	}
	if cashier.removed != "@alice:stage.telecrypt.io" {
		t.Fatalf("Cashier removal target = %q, want caller", cashier.removed)
	}

}

func TestRetiredPlanRoutesAreNotExposed(t *testing.T) {
	for _, path := range []string{"/api/team", "/api/team/seats", "/plan", "/plan/", "/plan/api", "/plan/api/seats", "/plan/api/checkout", "/plan/api/portal", "/plan/api/seat-count", "/plan/api/downgrade-request", "/plan/create", "/plan/checkout/start", "/plan/billing-portal/open", "/plan/seats/update"} {
		rec := httptest.NewRecorder()
		testServer().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if got, want := rec.Code, http.StatusNotFound; got != want {
			t.Errorf("POST %s status = %d, want %d", path, got, want)
		}
	}
}

func TestPlanCommandsRejectUnsafeRequestBodies(t *testing.T) {
	for _, tt := range []struct {
		name, path, body string
	}{
		{"unknown field", "/plan/members/add", `{"mxid":"@member:stage.telecrypt.io","unexpected":true}`},
		{"trailing JSON", "/plan/members/add", `{"mxid":"@member:stage.telecrypt.io"}{"mxid":"@other:stage.telecrypt.io"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := testServer()
			srv.cashier = &fakeCashier{}
			req := authenticatedPlanRequest(t, srv, http.MethodPost, tt.path, tt.body)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if got, want := rec.Code, http.StatusBadRequest; got != want {
				t.Fatalf("%s status = %d, want %d", tt.path, got, want)
			}
		})
	}
}

func TestDeleteSeatRejectsNonLocalMXID(t *testing.T) {
	srv := testServer()
	srv.cashier = &fakeCashier{}
	req := authenticatedPlanRequest(t, srv, http.MethodPost, "/plan/members/@member:elsewhere.test/remove", "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if got, want := rec.Code, http.StatusBadRequest; got != want {
		t.Fatalf("POST remote MXID status = %d, want %d", got, want)
	}
}

// errorCashier returns a private Cashier response; Plan maps known outcomes without forwarding its
// arbitrary body.
type errorCashier struct {
	status            int
	message           string
	membershipChanged bool
	stateFailure      bool
}

func (c *errorCashier) PlanState(_ context.Context, _ Principal) (PlanState, error) {
	if c.stateFailure {
		return PlanState{}, &CashierError{StatusCode: c.status, Message: c.message}
	}
	return PlanState{MXID: "@alice:stage.telecrypt.io"}, nil
}
func (c *errorCashier) AttachMember(_ context.Context, _ Principal, _ string) error {
	return &CashierError{StatusCode: c.status, Message: c.message, MembershipChanged: c.membershipChanged}
}
func (c *errorCashier) RemoveMember(_ context.Context, _ Principal, _ string) error {
	return &CashierError{StatusCode: c.status, Message: c.message, MembershipChanged: c.membershipChanged}
}
func (c *errorCashier) LeaveMember(_ context.Context, _ Principal) error {
	return &CashierError{StatusCode: c.status, Message: c.message, MembershipChanged: c.membershipChanged}
}

func TestCashierBusinessStatusesArePreservedWithoutForwardingPrivateBody(t *testing.T) {
	const secret = "database password=super-secret"
	for _, tt := range []struct {
		name, method, path, body string
		status                   int
		message                  string
	}{
		{"attach requires paid plan", http.MethodPost, "/plan/members/add", `{"mxid":"@bot:stage.telecrypt.io"}`, http.StatusForbidden, "active paid plan is required"},
		{"attach target missing", http.MethodPost, "/plan/members/add", `{"mxid":"@bot:stage.telecrypt.io"}`, http.StatusNotFound, "team or account was not found"},
		{"attach", http.MethodPost, "/plan/members/add", `{"mxid":"@bot:stage.telecrypt.io"}`, http.StatusConflict, "team is full or the account is already attached"},
		{"remove", http.MethodPost, "/plan/members/@bot:stage.telecrypt.io/remove", "", http.StatusConflict, "billing owner cannot be removed"},
		{"leave", http.MethodPost, "/plan/members/leave", "", http.StatusConflict, "billing owner cannot leave"},
		{"removed account", http.MethodPost, "/plan/members/add", `{"mxid":"@bot:stage.telecrypt.io"}`, http.StatusGone, "account is no longer available"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := testServer()
			srv.cashier = &errorCashier{status: tt.status, message: secret}
			req := authenticatedPlanRequest(t, srv, tt.method, tt.path, tt.body)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if got, want := rec.Code, tt.status; got != want {
				t.Fatalf("%s status = %d, want %d", tt.name, got, want)
			}
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatalf("%s forwarded private Cashier body: %q", tt.name, rec.Body.String())
			}
			if !strings.Contains(strings.ToLower(rec.Body.String()), tt.message) {
				t.Fatalf("%s response = %q, want safe message containing %q", tt.name, rec.Body.String(), tt.message)
			}
		})
	}
}

func TestCashierServerFailuresKeepServerStatus(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			srv := testServer()
			srv.cashier = &errorCashier{status: status, message: "private detail"}
			req := authenticatedPlanRequest(t, srv, http.MethodPost, "/plan/members/add", `{"mxid":"@bot:stage.telecrypt.io"}`)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != status {
				t.Fatalf("status = %d, want Cashier %d", rec.Code, status)
			}
			if strings.Contains(rec.Body.String(), "private detail") {
				t.Fatalf("response exposed private detail: %q", rec.Body.String())
			}
		})
	}
}

func TestCashierUnexpectedClientStatusBecomesServerError(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusTeapot} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			srv := testServer()
			srv.cashier = &errorCashier{status: status, message: "private detail"}
			req := authenticatedPlanRequest(t, srv, http.MethodPost, "/plan/members/add", `{"mxid":"@bot:stage.telecrypt.io"}`)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502 for unexpected private status %d", rec.Code, status)
			}
		})
	}
}

func TestCashierCommittedMembershipProjectionFailureIsExplicit(t *testing.T) {
	const secret = "private projection detail"
	for _, tt := range []struct {
		name, method, path, body string
	}{
		{"attach", http.MethodPost, "/plan/members/add", `{"mxid":"@bot:stage.telecrypt.io"}`},
		{"remove", http.MethodPost, "/plan/members/@bot:stage.telecrypt.io/remove", ""},
		{"leave", http.MethodPost, "/plan/members/leave", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := testServer()
			srv.cashier = &errorCashier{status: http.StatusInternalServerError, message: secret, membershipChanged: true}
			req := authenticatedPlanRequest(t, srv, tt.method, tt.path, tt.body)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500", rec.Code)
			}
			if got := rec.Header().Get(membershipChangedHeader); got != "true" {
				t.Fatalf("membership change marker = %q, want true", got)
			}
			if !strings.Contains(rec.Body.String(), "Membership changed") || !strings.Contains(rec.Body.String(), "access update failed") {
				t.Fatalf("response does not explain partial change: %q", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatalf("response exposed private Cashier body: %q", rec.Body.String())
			}
		})
	}
}

func TestRemovedAccountPlanStateReturnsGone(t *testing.T) {
	srv := testServer()
	srv.cashier = &errorCashier{stateFailure: true, status: http.StatusGone, message: "private detail"}
	req := authenticatedPlanRequest(t, srv, http.MethodGet, "/plan/overview", "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatalf("GET /plan/overview status = %d, want 410", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "private detail") {
		t.Fatalf("GET /plan/overview exposed private Cashier detail: %q", rec.Body.String())
	}
}

func TestCashierPlanStateServiceFailureKeepsServerStatus(t *testing.T) {
	srv := testServer()
	srv.cashier = &errorCashier{stateFailure: true, status: http.StatusServiceUnavailable, message: "private database detail"}
	req := authenticatedPlanRequest(t, srv, http.MethodGet, "/plan/overview", "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /plan/overview status = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "private database detail") {
		t.Fatalf("GET /plan/overview exposed private Cashier detail: %q", rec.Body.String())
	}
}

func TestCashierDeadlineReturnsGatewayTimeout(t *testing.T) {
	srv := testServer()
	srv.cashier = &fakeCashier{planErr: context.DeadlineExceeded}
	req := authenticatedPlanRequest(t, srv, http.MethodGet, "/plan/overview", "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("GET /plan/overview status = %d, want 504", rec.Code)
	}
}

func TestValidateLocalMXIDBoundsMatrixIdentity(t *testing.T) {
	serverName := "stage.telecrypt.io"
	valid := "@" + strings.Repeat("a", 220) + ":" + serverName
	if !validateLocalMXID(valid, serverName) {
		t.Fatal("validateLocalMXID rejected a bounded Matrix identity")
	}
	if validateLocalMXID("@"+strings.Repeat("a", 240)+":"+serverName, serverName) {
		t.Fatal("validateLocalMXID accepted an oversized Matrix identity")
	}
	if !validateLocalMXID("@agent+01:"+serverName, serverName) {
		t.Fatal("validateLocalMXID rejected canonical plus localpart")
	}
	if validateLocalMXID("@agent+01:other.example", serverName) {
		t.Fatal("validateLocalMXID accepted a foreign server")
	}
}

func authenticatedPlanRequest(t *testing.T, srv *Server, method, path, body string) *http.Request {
	t.Helper()
	cookieRecorder := httptest.NewRecorder()
	srv.session.Set(cookieRecorder, OIDCTokens{RefreshToken: "refresh-alice"})
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.AddCookie(cookieRecorder.Result().Cookies()[0])
	req.Header.Set("Origin", "https://backend.stage.telecrypt.io")
	return req
}

func TestSponsorAccessRoutesAreNotExposed(t *testing.T) {
	for _, path := range []string{
		"/plan/members/@member:stage.telecrypt.io/lock",
		"/plan/members/@member:stage.telecrypt.io/unlock",
	} {
		rec := httptest.NewRecorder()
		testServer().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if got, want := rec.Code, http.StatusNotFound; got != want {
			t.Errorf("POST %s status = %d, want %d", path, got, want)
		}
	}
}

// Probing health must not create an account or call billing services.
func TestHealth(t *testing.T) {
	srv := testServer()
	response := httptest.NewRecorder()
	srv.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/health", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", response.Code)
	}
}

func (f *fakeCashier) CreateCheckout(_ context.Context, principal Principal, request CheckoutRequest) (string, error) {
	f.principal = principal
	f.checkout = request
	f.checkoutCalls++
	return f.checkoutLink, f.checkoutErr
}

func (c *errorCashier) CreateCheckout(context.Context, Principal, CheckoutRequest) (string, error) {
	return "", &CashierError{StatusCode: c.status, Message: c.message}
}

func (f *fakeCashier) Catalog(context.Context) ([]CheckoutPlan, error) {
	return []CheckoutPlan{{Tier: "team", Plan: Plan{TierID: 1, DisplayName: "Catalog Team", MonthlyCents: 2500, StorageBytes: 5000000000, MemberLimit: 3}}}, nil
}
func (c *errorCashier) Catalog(context.Context) ([]CheckoutPlan, error) { return nil, nil }

func TestPublicCatalogRendersCashierPricesAllowancesAndSeats(t *testing.T) {
	server := testServer()
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, httptest.NewRequest("GET", "/plan/overview", nil))
	if rec.Code != 200 {
		t.Fatalf("public catalog status: %d", rec.Code)
	}
	for _, expected := range []string{"Catalog Team", "€25.00/month", "5 GB storage", "3 members"} {
		if !strings.Contains(rec.Body.String(), expected) {
			t.Fatalf("Cashier catalog value missing: %s", expected)
		}
	}
}

func TestSessionIdentityComesFromCashier(t *testing.T) {
	server := testServer()
	server.cashier = &fakeCashier{state: PlanState{MXID: "@bob:stage.telecrypt.io"}}
	req := authenticatedPlanRequest(t, server, "GET", "/plan/overview", "")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Signed in as @bob:stage.telecrypt.io") {
		t.Fatal("Plan did not use Cashier's verified caller")
	}
}

func TestInsufficientTeamStorageHasActionableMessage(t *testing.T) {
	server := testServer()
	server.cashier = &errorCashier{status: http.StatusConflict, message: "insufficient_team_storage\n"}
	req := authenticatedPlanRequest(t, server, http.MethodPost, "/plan/members/add", `{"mxid":"@member:stage.telecrypt.io"}`)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "does not have enough storage") || !strings.Contains(rec.Body.String(), "Free some space") {
		t.Fatal("storage shortage was not actionable")
	}
}

func TestRecoveredSeparateSubscriptionRemainsVisibleAndManageable(t *testing.T) {
	body := renderAuthenticatedPlan(t, PlanState{
		Plan:    &Plan{State: "active", AccessStatus: "paid", BillingOwnerMXID: "@new-owner:stage.telecrypt.io", MemberLimit: 3},
		Billing: BillingState{Status: "active", Ownership: "recovery_conflict", HasBillingAccount: true, HasManageableSubscription: true},
		Members: []Member{{MXID: "@alice:stage.telecrypt.io"}, {MXID: "@new-owner:stage.telecrypt.io"}},
	})
	for _, want := range []string{"data-billing-recovery", "Your membership has been kept", "manage or cancel", `href="https://billing.example/portal"`} {
		if !strings.Contains(body, want) {
			t.Errorf("recovery path missing %q", want)
		}
	}
	if strings.Contains(body, `id="add-member"`) {
		t.Fatal("new team's member offered attach controls")
	}
}

func TestFreeAndGracePlansHaveExplicitStateAndNoAttachmentForm(t *testing.T) {
	for _, state := range []string{"free", "grace"} {
		body := renderAuthenticatedPlan(t, PlanState{Plan: &Plan{State: state, AccessStatus: "paid", BillingOwnerMXID: "@alice:stage.telecrypt.io", MemberLimit: 3}})
		if strings.Contains(body, `id="add-member"`) || !strings.Contains(body, `class="status-pill">`+state+`</span>`) {
			t.Fatal("incorrect plan capabilities", state)
		}
	}
}

func TestNativeFormsPostSafelyWithoutJavaScript(t *testing.T) {
	server := testServer()
	for _, route := range []string{"/plan/checkout", "/plan/members/add"} {
		req := authenticatedPlanRequest(t, server, "POST", route, "email=private%40example.org&country=US&mxid=%40private%3Atest")
		req.Header.Set("Origin", "https://backend.stage.telecrypt.io")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != 400 || rec.Header().Get("Location") != "" {
			t.Fatal("unsafe native submission", rec.Code, rec.Header())
		}
	}
}

func TestPendingCheckoutKeepsItsResumeForm(t *testing.T) {
	body := renderAuthenticatedPlan(t, PlanState{
		Plan:    &Plan{State: "free", BillingOwnerMXID: "@alice:stage.telecrypt.io", MemberLimit: 1},
		Billing: BillingState{Status: "pending", Ownership: "current_team"},
	})
	if !strings.Contains(body, `action="/plan/checkout" data-checkout`) || !strings.Contains(body, `value="team"`) {
		t.Fatal("pending checkout cannot be resumed")
	}
}
