package plan

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sessionRequest(t *testing.T, server *Server, tokens OIDCTokens) *http.Cookie {
	t.Helper()
	response := httptest.NewRecorder()
	if err := server.session.Set(response, tokens); err != nil {
		t.Fatal(err)
	}
	cookie := response.Result().Cookies()[0]
	if cookie.Value == tokens.RefreshToken || cookie.Value == tokens.AccessToken || !cookie.Secure || !cookie.HttpOnly {
		t.Fatal("unsafe session cookie")
	}
	return cookie
}

func TestSessionRefreshIsSerializedAndOriginCheckedFirst(t *testing.T) {
	server := testServer()
	var refreshes atomic.Int32
	server.oidc.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		refreshes.Add(1)
		time.Sleep(10 * time.Millisecond)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"access","refresh_token":"rotated","expires_in":300}`))}, nil
	})
	cookie := sessionRequest(t, server, OIDCTokens{RefreshToken: "initial"})
	request := func(origin string) int {
		req := httptest.NewRequest("POST", "/plan/members/leave", nil)
		req.AddCookie(cookie)
		req.Header.Set("Origin", origin)
		response := httptest.NewRecorder()
		server.ServeHTTP(response, req)
		return response.Code
	}
	if request("https://foreign.test") != 403 || refreshes.Load() != 0 {
		t.Fatal("CSRF touched session")
	}
	// The handler records calls separately; use a read-only route handler to avoid a fake-client data race.
	server.mux.Handle("POST /plan/test-session", server.requireBrowserSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })))
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			req := httptest.NewRequest("POST", "/plan/test-session", nil)
			req.AddCookie(cookie)
			req.Header.Set("Origin", "https://backend.stage.telecrypt.io")
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, req)
			if rec.Code != 204 {
				t.Errorf("session status %d", rec.Code)
			}
		})
	}
	group.Wait()
	if refreshes.Load() != 1 {
		t.Fatal("concurrent requests rotated more than once")
	}
	if request("https://backend.stage.telecrypt.io") != 204 || refreshes.Load() != 1 {
		t.Fatal("valid access token was refreshed")
	}
}

func TestLogoutClearsSessionEvenWhenMASRevocationFails(t *testing.T) {
	server := testServer()
	cookie := sessionRequest(t, server, OIDCTokens{AccessToken: "access", RefreshToken: "refresh", ExpiresAt: time.Now().Add(time.Hour)})
	server.oidc.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(`{"error":"unavailable"}`))}, nil
	})
	req := httptest.NewRequest("POST", "/plan/logout", nil)
	req.AddCookie(cookie)
	req.Header.Set("Origin", "https://backend.stage.telecrypt.io")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != 503 || len(rec.Result().Cookies()) != 1 || rec.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("logout retained browser cookie")
	}
	if _, err := server.session.Get(req); err == nil {
		t.Fatal("logout retained server credentials")
	}
}

func TestExpiredOrUnknownSessionClearsCookie(t *testing.T) {
	server := testServer()
	cookie := sessionRequest(t, server, OIDCTokens{RefreshToken: "refresh"})
	server.session.entries[cookie.Value].expiresAt = time.Now().Add(-time.Second)
	for _, value := range []string{cookie.Value, "unknown"} {
		req := httptest.NewRequest("POST", "/plan/members/leave", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: value})
		req.Header.Set("Origin", "https://backend.stage.telecrypt.io")
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != 401 || rec.Result().Cookies()[0].MaxAge != -1 {
			t.Fatal("expired session retained")
		}
	}
}

func TestOIDCExchangeRetainsAccessAndExpiryWithoutIntrospection(t *testing.T) {
	server := testServer()
	var paths []string
	server.oidc.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"access","refresh_token":"refresh","expires_in":300}`))}, nil
	})
	tokens, err := server.oidc.ExchangeCode(t.Context(), "code", "verifier")
	if err != nil || tokens.AccessToken != "access" || time.Until(tokens.ExpiresAt) < 4*time.Minute {
		t.Fatal("invalid token session")
	}
	encoded, _ := json.Marshal(paths)
	if string(encoded) != `["/oauth2/token"]` {
		t.Fatal("extra login introspection")
	}
}

func TestRevokedCachedAccessTokenClearsSession(t *testing.T) {
	for _, endpoint := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/plan/overview", "", 303},
		{"POST", "/plan/members/add", `{"mxid":"@bot:stage.telecrypt.io"}`, 401},
		{"POST", "/plan/members/leave", "", 401},
		{"POST", "/plan/checkout", `{"tier":"starter"}`, 401},
	} {
		t.Run(endpoint.path, func(t *testing.T) {
			server := testServer()
			server.cashier = &errorCashier{status: 401, message: "private detail", stateFailure: true}
			cookie := sessionRequest(t, server, OIDCTokens{AccessToken: "revoked", RefreshToken: "refresh", ExpiresAt: time.Now().Add(time.Hour)})
			req := httptest.NewRequest(endpoint.method, endpoint.path, strings.NewReader(endpoint.body))
			req.Header.Set("Origin", "https://backend.stage.telecrypt.io")
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			server.ServeHTTP(rec, req)
			if rec.Code != endpoint.status || len(rec.Result().Cookies()) == 0 || rec.Result().Cookies()[0].MaxAge != -1 {
				t.Fatalf("revoked session status=%d; cookie not cleared", rec.Code)
			}
			if _, err := server.session.Get(req); err == nil {
				t.Fatal("revoked session retained")
			}
		})
	}
}
