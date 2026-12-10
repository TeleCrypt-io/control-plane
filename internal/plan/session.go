package plan

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	sessionCookieName = "tc_plan_session"
	oauthStateCookie  = "tc_plan_oauth_state"
	oauthPKCECookie   = "tc_plan_oauth_pkce"
	oauthIntentCookie = "tc_plan_oauth_intent"
	oauthIntentMaxAge = 10 * time.Minute
)

var errUnauthorized = errors.New("unauthorized")

// Session carries only MAS's opaque refresh token. MAS owns its validity and expiry;
// the browser cookie has a seven-day maximum lifetime.
type Session struct{}

func NewSession() *Session { return &Session{} }

func (s *Session) Set(w http.ResponseWriter, refreshToken string) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: refreshToken, Path: "/plan", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 7 * 24 * 60 * 60})
}

func (s *Session) Get(r *http.Request) (string, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || !validOIDCField(cookie.Value, maxOIDCFieldBytes) {
		return "", errUnauthorized
	}
	return cookie.Value, nil
}

func validSessionMXID(mxid, expectedServerName string) bool {
	if len(mxid) == 0 || len(mxid) > 255 || !strings.HasPrefix(mxid, "@") || expectedServerName == "" {
		return false
	}
	parts := strings.SplitN(strings.TrimPrefix(mxid, "@"), ":", 2)
	if len(parts) != 2 || parts[1] != expectedServerName || !validateLocalpart(parts[0]) {
		return false
	}
	for _, r := range parts[1] {
		if r == '/' || r == '?' || r == '#' || r == '@' || r == ' ' || r == '\t' || r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func setOAuthCookies(w http.ResponseWriter, state, verifier string) {
	for _, spec := range []struct{ name, value string }{{oauthStateCookie, state}, {oauthPKCECookie, verifier}, {oauthIntentCookie, fmt.Sprintf("%d", time.Now().Unix())}} {
		http.SetCookie(w, &http.Cookie{Name: spec.name, Value: spec.value, Path: "/plan", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	}
}

func readOAuthCookie(r *http.Request, name string) (string, error) {
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" {
		return "", errUnauthorized
	}
	return c.Value, nil
}

func readOAuthIntent(r *http.Request) error {
	value, err := readOAuthCookie(r, oauthIntentCookie)
	if err != nil {
		return errUnauthorized
	}
	createdAt, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return errUnauthorized
	}
	age := time.Since(time.Unix(createdAt, 0))
	if age < 0 || age > oauthIntentMaxAge {
		return errUnauthorized
	}
	return nil
}

func clearOAuthCookies(w http.ResponseWriter) {
	for _, name := range []string{oauthStateCookie, oauthPKCECookie, oauthIntentCookie} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/plan", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	}
}

func (s *Session) Clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Path: "/plan", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}
