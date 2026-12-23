package plan

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCheckoutAuthenticatesBuyerAndRequiresSameOrigin(t *testing.T) {
	for _, tc := range []struct {
		name, origin, body string
		login              bool
		status, calls      int
	}{
		{"buyer", "https://backend.stage.telecrypt.io", `{"tier":"team","email":"a@example.org","country":"US"}`, true, 200, 1},
		{"anonymous", "https://backend.stage.telecrypt.io", `{}`, false, 401, 0},
		{"cross origin", "https://foreign.test", `{}`, true, 403, 0},
		{"forged buyer", "https://backend.stage.telecrypt.io", `{"owner_mxid":"@victim:test"}`, true, 400, 0},
		{"extra document", "https://backend.stage.telecrypt.io", `{} {}`, true, 400, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := testServer()
			cashier := &fakeCashier{checkoutLink: "https://checkout.dodopayments.com/payment"}
			server.cashier = cashier
			req := httptest.NewRequest("POST", "/plan/checkout", strings.NewReader(tc.body))
			req.Header.Set("Origin", tc.origin)
			if tc.login {
				session := httptest.NewRecorder()
				server.session.Set(session, OIDCTokens{RefreshToken: "refresh"})
				for _, c := range session.Result().Cookies() {
					if c.Name == sessionCookieName {
						req.AddCookie(c)
					}
				}
			}
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, req)
			if rec.Code != tc.status || cashier.checkoutCalls != tc.calls {
				t.Fatalf("status=%d calls=%d", rec.Code, cashier.checkoutCalls)
			}
			if tc.calls > 0 && (cashier.principal.AccessToken != "user-token" || cashier.checkout.Tier != "team" || !strings.Contains(rec.Body.String(), "payment_link")) {
				t.Fatal("buyer or checkout response mismatch")
			}
		})
	}
}

func TestCheckoutHTTPClientUsesPrivateAuthenticatedContract(t *testing.T) {
	cashier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/cashier/checkout" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer user-token" || r.Header.Get("X-TeleCrypt-MXID") != "" {
			t.Error("incorrect private boundary")
		}
		var body CheckoutRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Tier != "team" {
			t.Error("incorrect checkout payload")
		}
		io.WriteString(w, `{"payment_link":"https://checkout.dodopayments.com/payment"}`)
	}))
	defer cashier.Close()
	client, err := NewHTTPCashierClient(cashier.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	link, err := client.CreateCheckout(t.Context(), Principal{MXID: "@buyer:test", AccessToken: "user-token"}, CheckoutRequest{Tier: "team", Email: "a@example.org", Country: "US"})
	if err != nil || link != "https://checkout.dodopayments.com/payment" {
		t.Fatalf("checkout=%q error=%v", link, err)
	}
}

func TestBrowserScopesCookiesAndClearsSession(t *testing.T) {
	server := testServer()
	jar, _ := cookiejar.New(nil)
	origin, _ := url.Parse("https://backend.stage.telecrypt.io/plan/callback")
	rec := httptest.NewRecorder()
	server.session.Set(rec, OIDCTokens{RefreshToken: "new-refresh"})
	setOAuthCookies(rec, "state", "verifier")
	jar.SetCookies(origin, rec.Result().Cookies())
	for _, path := range []string{"/plan", "/plan/callback", "/plan/overview", "/plan/checkout", "/plan/logout", "/_matrix/client/v3/sync", "/auth/oauth2/token", "/register", "/health", "/planner"} {
		u, _ := url.Parse("https://backend.stage.telecrypt.io" + path)
		cookies := jar.Cookies(u)
		if strings.HasPrefix(path, "/plan/") || path == "/plan" {
			if len(cookies) != 3 {
				t.Fatalf("%s cookies=%d", path, len(cookies))
			}
		} else if len(cookies) != 0 {
			t.Fatalf("credentials sent to %s", path)
		}
	}
	callback := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/plan/callback?state=state&error=access_denied", nil)
	for _, c := range jar.Cookies(origin) {
		req.AddCookie(c)
	}
	server.ServeHTTP(callback, req)
	jar.SetCookies(origin, callback.Result().Cookies())
	if len(jar.Cookies(origin)) != 1 {
		t.Fatal("browser retained transient OAuth cookies after callback")
	}
	logout := httptest.NewRecorder()
	server.session.Clear(logout)
	jar.SetCookies(origin, logout.Result().Cookies())
	if len(jar.Cookies(origin)) != 0 {
		t.Fatal("browser retained session after logout")
	}
}

func TestMutationJSONLimit(t *testing.T) {
	for _, route := range []string{"/plan/members/add", "/plan/checkout"} {
		valid := `{"mxid":"@bob:stage.telecrypt.io"}`
		if route == "/plan/checkout" {
			valid = `{"tier":"team","email":"a@example.org","country":"US"}`
		}
		for _, body := range []string{strings.Repeat(" ", 4096) + valid, valid + strings.Repeat(" ", 4096)} {
			t.Run(route, func(t *testing.T) {
				server := testServer()
				cashier := &fakeCashier{}
				server.cashier = cashier
				req := httptest.NewRequest("POST", route, strings.NewReader(body))
				req.Header.Set("Origin", "https://backend.stage.telecrypt.io")
				session := httptest.NewRecorder()
				server.session.Set(session, OIDCTokens{RefreshToken: "refresh"})
				for _, cookie := range session.Result().Cookies() {
					req.AddCookie(cookie)
				}
				rec := httptest.NewRecorder()
				server.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadRequest || cashier.checkoutCalls != 0 || cashier.attachCalls != 0 {
					t.Fatalf("status=%d calls=%d", rec.Code, cashier.checkoutCalls)
				}
			})
		}
	}
}

func TestSignedInVisitorWithoutPlanGetsCheckoutForm(t *testing.T) {
	server := testServer()
	req := authenticatedPlanRequest(t, server, http.MethodGet, "/plan/overview", "")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<form method="post" action="/plan/checkout" data-checkout>`) || !strings.Contains(rec.Body.String(), `value="team"`) {
		t.Fatal("visitor without a plan cannot choose checkout")
	}
}

func TestCheckoutPreservesCashierForbiddenStatus(t *testing.T) {
	server := testServer()
	server.cashier = &fakeCashier{checkoutErr: &CashierError{StatusCode: 403, Message: "private detail"}}
	req := authenticatedPlanRequest(t, server, http.MethodPost, "/plan/checkout", `{"tier":"team","email":"a@example.org","country":"US"}`)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != 403 || strings.Contains(rec.Body.String(), "private detail") {
		t.Fatal("checkout business denial was misreported")
	}
}
