package plan

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "tc_plan_session"
	oauthStateCookie  = "tc_plan_oauth_state"
	oauthPKCECookie   = "tc_plan_oauth_pkce"
	sessionLifetime   = 7 * 24 * time.Hour
)

var errUnauthorized = errors.New("unauthorized")

type browserSession struct {
	mu        sync.Mutex
	tokens    OIDCTokens
	expiresAt time.Time
	closed    bool
}

// Session holds MAS credentials on the server. The browser receives only a random ID.
type Session struct {
	mu      sync.Mutex
	entries map[string]*browserSession
}

func NewSession() *Session { return &Session{entries: make(map[string]*browserSession)} }

func (s *Session) Set(w http.ResponseWriter, tokens OIDCTokens) error {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	id := base64.RawURLEncoding.EncodeToString(random[:])
	now := time.Now()
	s.mu.Lock()
	for key, entry := range s.entries {
		if !entry.expiresAt.After(now) {
			delete(s.entries, key)
		}
	}
	s.entries[id] = &browserSession{tokens: tokens, expiresAt: now.Add(sessionLifetime)}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: id, Path: "/plan", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: int(sessionLifetime.Seconds())})
	return nil
}

func (s *Session) Get(r *http.Request) (*browserSession, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, errUnauthorized
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.entries[cookie.Value]
	if entry == nil {
		return nil, errUnauthorized
	}
	if !entry.expiresAt.After(time.Now()) {
		delete(s.entries, cookie.Value)
		return nil, errUnauthorized
	}
	return entry, nil
}

func (s *Session) Remove(r *http.Request) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return
	}
	s.mu.Lock()
	delete(s.entries, cookie.Value)
	s.mu.Unlock()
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
	for _, spec := range []struct{ name, value string }{{oauthStateCookie, state}, {oauthPKCECookie, verifier}} {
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

func clearOAuthCookies(w http.ResponseWriter) {
	for _, name := range []string{oauthStateCookie, oauthPKCECookie} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/plan", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	}
}

func (s *Session) Clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Path: "/plan", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}
