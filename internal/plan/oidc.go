package plan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/TeleCrypt-io/controlplane/internal/httpdiag"
	"github.com/TeleCrypt-io/controlplane/internal/jsonbody"
)

const (
	maxOIDCFieldBytes    = 8 << 10
	maxOIDCUsernameBytes = 255
)

// OIDCClient is Plan's MAS authorization-code + PKCE client. Browser authorization uses the
// public homeserver URL; token, introspection and revocation calls use MAS's pod-local address.
type OIDCClient struct {
	authorizeURL, tokenURL, revokeURL, clientID, clientSecret, redirectURI string
	httpClient                                                             *http.Client
}

func NewOIDCClient(backendPublicURL, masInternalURL, clientID, clientSecret, redirectURI string) *OIDCClient {
	backendPublicURL, masInternalURL = strings.TrimRight(backendPublicURL, "/"), strings.TrimRight(masInternalURL, "/")
	return &OIDCClient{authorizeURL: backendPublicURL + "/authorize", tokenURL: masInternalURL + "/oauth2/token", revokeURL: masInternalURL + "/oauth2/revoke", clientID: clientID, clientSecret: clientSecret, redirectURI: redirectURI, httpClient: &http.Client{Timeout: 10 * time.Second, Transport: noProxyTransport(), CheckRedirect: rejectRedirects}}
}

func NewPKCEPair() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	verifier := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func (c *OIDCClient) AuthorizeURL(state, challenge string) string {
	v := url.Values{"response_type": {"code"}, "client_id": {c.clientID}, "redirect_uri": {c.redirectURI}, "scope": {"openid"}, "state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	return c.authorizeURL + "?" + v.Encode()
}

type OIDCTokens struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresIn    int       `json:"expires_in"`
	ExpiresAt    time.Time `json:"-"`
}

func (c *OIDCClient) ExchangeCode(ctx context.Context, code, verifier string) (OIDCTokens, error) {
	if !validOIDCField(code, maxOIDCFieldBytes) || !validOIDCField(verifier, maxOIDCFieldBytes) {
		return OIDCTokens{}, errors.New("token exchange: invalid code or verifier")
	}
	return c.requestTokens(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {c.redirectURI}, "code_verifier": {verifier}})
}

func (c *OIDCClient) requestTokens(ctx context.Context, form url.Values) (tokens OIDCTokens, resultErr error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return tokens, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(c.clientID, c.clientSecret)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return tokens, httpdiag.WrapCause("MAS token request", err)
	}
	defer func() { resultErr = errors.Join(resultErr, resp.Body.Close()) }()
	if resp.StatusCode == 400 || resp.StatusCode == 401 {
		return tokens, errUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return tokens, fmt.Errorf("MAS token request returned %d", resp.StatusCode)
	}
	if err := jsonbody.Decode(resp.Body, &tokens); err != nil {
		return tokens, err
	}
	if !validOIDCField(tokens.AccessToken, maxOIDCFieldBytes) || !validOIDCField(tokens.RefreshToken, maxOIDCFieldBytes) || tokens.ExpiresIn <= 0 {
		return tokens, errors.New("invalid MAS token response")
	}
	tokens.ExpiresAt = time.Now().Add(time.Duration(tokens.ExpiresIn) * time.Second)
	return tokens, nil
}

func validOIDCField(value string, maxBytes int) bool {
	if value == "" || len(value) > maxBytes {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func rejectRedirects(*http.Request, []*http.Request) error {
	return errors.New("privileged HTTP redirects are disabled")
}

func (c *OIDCClient) tokenRequest(ctx context.Context, endpoint, token string) (*http.Request, error) {
	form := url.Values{"token": {token}, "token_type_hint": {"refresh_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(c.clientID, c.clientSecret)
	return req, nil
}

func (c *OIDCClient) Revoke(ctx context.Context, token string) error {
	req, err := c.tokenRequest(ctx, c.revokeURL, token)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return httpdiag.WrapCause("token revocation", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr, closeErr := httpdiag.ReadAndClose(resp.Body)
		return httpdiag.NewResponseError("token revocation", resp.StatusCode, body, readErr, closeErr)
	}
	readErr, closeErr := httpdiag.DrainAndClose(resp.Body)
	return errors.Join(readErr, closeErr)
}

// Refresh is serialized by the caller's server-side session mutex.
func (c *OIDCClient) Refresh(ctx context.Context, refresh string) (OIDCTokens, error) {
	return c.requestTokens(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
}
