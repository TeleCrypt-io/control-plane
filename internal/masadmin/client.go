// Package masadmin implements MAS account listing and permanent deactivation for Janitor.
// It uses the native admin API with ordinary client-credentials authentication.
package masadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/TeleCrypt-io/controlplane/internal/httpx"
)

// ErrUserNotFound reports a MAS account that does not exist (404).
var ErrUserNotFound = errors.New("masadmin: user not found")

func appendResponseBodyCloseError(result *error, body io.ReadCloser) {
	if closeErr := body.Close(); closeErr != nil {
		*result = errors.Join(*result, fmt.Errorf("masadmin response body close: %w", closeErr))
	}
}

// listPageSize is the page[first] value used by ListUsers. MAS's own
// default (10, per admin/params.rs) is fine correctness-wise but wasteful for a sweep that always
// wants the full list — a larger page keeps the round-trip count low without guessing at prod
// scale.
const listPageSize = 100

const (
	maxMASIdentifierBytes = 255
	maxMASTokenBytes      = 8 << 10
	maxMASTokenLifetime   = 24 * time.Hour
)

// tokenSafetyMargin keeps a cached token from being handed out so close to its ~300s expiry that
// it might lapse mid-request.
const tokenSafetyMargin = 15 * time.Second

// Client talks to one MAS deployment's admin API, holding a standing client_credentials
// (client_secret_basic) admin credential. Safe for concurrent use.
type Client struct {
	baseURL      string
	clientID     string
	clientSecret string
	httpClient   *http.Client

	mu          sync.Mutex
	cachedToken string
	tokenExpiry time.Time
}

// NewClient targets the MAS admin origin (e.g. http://127.0.0.1:8081, no /auth prefix) with the given
// admin
// client_credentials client_id/client_secret.
func NewClient(baseURL, clientID, clientSecret string) *Client {
	return &Client{
		baseURL:      strings.TrimRight(baseURL, "/"),
		clientID:     clientID,
		clientSecret: clientSecret,
		httpClient:   httpx.NewClient(30*time.Second, "masadmin"),
	}
}

// User is one MAS account, as returned by GET /api/admin/v1/users.
type User struct {
	ID            string // ULID
	Username      string
	CreatedAt     time.Time
	LockedAt      *time.Time
	DeactivatedAt *time.Time
}

// token returns a valid bearer token, fetching a fresh one via client_credentials if the cached
// one is missing or within tokenSafetyMargin of expiry. A one-shot sweep normally fetches one
// token; the cache also keeps retries within that sweep efficient.
func (c *Client) token(ctx context.Context) (token string, resultErr error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.cachedToken != "" && time.Now().Before(c.tokenExpiry.Add(-tokenSafetyMargin)) {
		return c.cachedToken, nil
	}

	form := url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"urn:mas:admin"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/oauth2/token",
		strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(c.clientID, c.clientSecret) // client_secret_basic — see package doc

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", masadminTransportError("masadmin: fetch token", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", responseError("masadmin: fetch token", resp)
	}
	defer func() { appendResponseBodyCloseError(&resultErr, resp.Body) }()

	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := httpx.Decode(resp.Body, &out); err != nil {
		return "", fmt.Errorf("masadmin: decode token response: %w", err)
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("masadmin: token response had no access_token")
	}
	if !validMASField(out.AccessToken, maxMASTokenBytes) {
		return "", fmt.Errorf("masadmin: token response had an invalid access_token")
	}
	if out.ExpiresIn <= 0 || out.ExpiresIn > int(maxMASTokenLifetime/time.Second) {
		return "", fmt.Errorf("masadmin: token response had an invalid expires_in")
	}

	c.cachedToken = out.AccessToken
	c.tokenExpiry = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	return c.cachedToken, nil
}

// resource is one MAS JSON:API resource envelope.
type resource[T any] struct {
	ID         string `json:"id"`
	Attributes T      `json:"attributes"`
}

type paginatedResponse[T any] struct {
	Data  []resource[T] `json:"data"`
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

type userAttrs struct {
	Username      string     `json:"username"`
	CreatedAt     time.Time  `json:"created_at"`
	LockedAt      *time.Time `json:"locked_at"`
	DeactivatedAt *time.Time `json:"deactivated_at"`
}

// ListUsers returns every MAS user account, paging through the full result set via page[after]
// cursors.
func (c *Client) ListUsers(ctx context.Context) ([]User, error) {
	var out []User
	after := ""
	seenCursors := map[string]struct{}{}
	for {
		var page paginatedResponse[userAttrs]
		if err := c.get(ctx, "/api/admin/v1/users?"+listQuery(after), &page); err != nil {
			return nil, fmt.Errorf("masadmin: list users: %w", err)
		}
		for _, r := range page.Data {
			if !ValidULID(r.ID) || !validMASUsername(r.Attributes.Username) || r.Attributes.CreatedAt.IsZero() {
				return nil, fmt.Errorf("masadmin: list users returned an invalid user identity")
			}
			out = append(out, User{
				ID:            r.ID,
				Username:      r.Attributes.Username,
				CreatedAt:     r.Attributes.CreatedAt,
				LockedAt:      r.Attributes.LockedAt,
				DeactivatedAt: r.Attributes.DeactivatedAt,
			})
		}
		if page.Links.Next == "" {
			break
		}
		if len(page.Data) == 0 {
			return nil, fmt.Errorf("masadmin: list users returned a next page without data")
		}
		next := page.Data[len(page.Data)-1].ID
		if next == "" || next == after {
			return nil, fmt.Errorf("masadmin: list users returned a non-progressing cursor")
		}
		if _, seen := seenCursors[next]; seen {
			return nil, fmt.Errorf("masadmin: list users returned a cursor cycle")
		}
		seenCursors[next] = struct{}{}
		after = next
	}
	return out, nil
}

func listQuery(after string) string {
	v := url.Values{}
	v.Set("count", "false")
	v.Set("page[first]", strconv.Itoa(listPageSize))
	if after != "" {
		v.Set("page[after]", after)
	}
	return v.Encode()
}

type userEmailAttrs struct {
	UserID string `json:"user_id"`
	Email  string `json:"email"`
}

// ListUserEmails returns all verified email addresses registered in MAS for userID.
func (c *Client) ListUserEmails(ctx context.Context, userID string) ([]string, error) {
	if !ValidULID(userID) {
		return nil, fmt.Errorf("masadmin: list user emails: invalid user identity")
	}
	var out []string
	after := ""
	seenCursors := map[string]struct{}{}
	for {
		v := url.Values{}
		v.Set("count", "false")
		v.Set("page[first]", strconv.Itoa(listPageSize))
		v.Set("filter[user]", userID)
		if after != "" {
			v.Set("page[after]", after)
		}
		var page paginatedResponse[userEmailAttrs]
		if err := c.get(ctx, "/api/admin/v1/user-emails?"+v.Encode(), &page); err != nil {
			return nil, fmt.Errorf("masadmin: list user emails: %w", err)
		}
		for _, r := range page.Data {
			if r.Attributes.UserID != "" && r.Attributes.UserID != userID {
				continue
			}
			email := strings.ToLower(strings.TrimSpace(r.Attributes.Email))
			if email != "" {
				out = append(out, email)
			}
		}
		if page.Links.Next == "" {
			break
		}
		if len(page.Data) == 0 {
			return nil, fmt.Errorf("masadmin: list user emails returned a next page without data")
		}
		next := page.Data[len(page.Data)-1].ID
		if next == "" || next == after {
			return nil, fmt.Errorf("masadmin: list user emails returned a non-progressing cursor")
		}
		if _, seen := seenCursors[next]; seen {
			return nil, fmt.Errorf("masadmin: list user emails returned a cursor cycle")
		}
		seenCursors[next] = struct{}{}
		after = next
	}
	return out, nil
}

// DeactivateUser permanently removes a MAS account and asks the homeserver to erase its
// account-owned data.
func (c *Client) DeactivateUser(ctx context.Context, userID string) error {
	if !ValidULID(userID) {
		return fmt.Errorf("masadmin: deactivate user: invalid user identity")
	}
	attrs, err := c.changeUserState(ctx, userID, "deactivate", map[string]any{"skip_erase": false})
	if err != nil {
		return err
	}
	if attrs.DeactivatedAt == nil {
		return fmt.Errorf("masadmin: deactivate user: response had no deactivated_at")
	}
	return nil
}

// GetUserByUsername resolves one MAS account by its localpart username.
func (c *Client) GetUserByUsername(ctx context.Context, username string) (User, error) {
	if !validMASUsername(username) {
		return User{}, fmt.Errorf("masadmin: get user by username: invalid username")
	}
	var out struct {
		Data resource[userAttrs] `json:"data"`
	}
	if err := c.get(ctx, "/api/admin/v1/users/by-username/"+url.PathEscape(username), &out); err != nil {
		return User{}, fmt.Errorf("masadmin: get user by username: %w", err)
	}
	if !ValidULID(out.Data.ID) || out.Data.Attributes.Username != username || out.Data.Attributes.CreatedAt.IsZero() {
		return User{}, fmt.Errorf("masadmin: get user by username returned unexpected identity")
	}
	return User{
		ID:            out.Data.ID,
		Username:      out.Data.Attributes.Username,
		CreatedAt:     out.Data.Attributes.CreatedAt,
		LockedAt:      out.Data.Attributes.LockedAt,
		DeactivatedAt: out.Data.Attributes.DeactivatedAt,
	}, nil
}

// LockUser locks a MAS account so locked_at records the billing-suspension start time.
func (c *Client) LockUser(ctx context.Context, userID string) error {
	if !ValidULID(userID) {
		return fmt.Errorf("masadmin: lock user: invalid user identity")
	}
	attrs, err := c.changeUserState(ctx, userID, "lock", map[string]any{})
	if err != nil {
		return err
	}
	if attrs.LockedAt == nil {
		return fmt.Errorf("masadmin: lock user: response had no locked_at")
	}
	return nil
}

// UnlockUser clears a MAS account lock (used by Cashier only for billing_locked recovery).
func (c *Client) UnlockUser(ctx context.Context, userID string) error {
	if !ValidULID(userID) {
		return fmt.Errorf("masadmin: unlock user: invalid user identity")
	}
	attrs, err := c.changeUserState(ctx, userID, "unlock", map[string]any{})
	if err != nil {
		return err
	}
	if attrs.LockedAt != nil {
		return fmt.Errorf("masadmin: unlock user: response still had locked_at")
	}
	return nil
}

func (c *Client) changeUserState(ctx context.Context, userID, action string, body map[string]any) (attrs userAttrs, resultErr error) {
	token, err := c.token(ctx)
	if err != nil {
		return userAttrs{}, err
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return userAttrs{}, fmt.Errorf("masadmin: encode %s user request: %w", action, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/api/admin/v1/users/"+url.PathEscape(userID)+"/"+action, bytes.NewReader(encoded))
	if err != nil {
		return userAttrs{}, errors.New("masadmin: create " + action + " request failed")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return userAttrs{}, masadminTransportError("masadmin: "+action+" user", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		body, readErr, closeErr := httpx.ReadAndClose(resp.Body)
		return userAttrs{}, errors.Join(fmt.Errorf("masadmin: %s user: %w", action, ErrUserNotFound), httpx.NewResponseError("masadmin: "+action+" user not-found response", resp.StatusCode, body, readErr, closeErr))
	}
	if resp.StatusCode != http.StatusOK {
		return userAttrs{}, responseError("masadmin: "+action+" user", resp)
	}
	defer func() { appendResponseBodyCloseError(&resultErr, resp.Body) }()
	var out struct {
		Data resource[userAttrs] `json:"data"`
	}
	if err := httpx.Decode(resp.Body, &out); err != nil {
		return userAttrs{}, fmt.Errorf("masadmin: decode %s user: %w", action, err)
	}
	if out.Data.ID != userID || !validMASUsername(out.Data.Attributes.Username) || out.Data.Attributes.CreatedAt.IsZero() {
		return userAttrs{}, fmt.Errorf("masadmin: %s user response had unexpected identity", action)
	}
	return out.Data.Attributes, nil
}

func validMASField(value string, maxBytes int) bool {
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

var masUsernamePattern = regexp.MustCompile(`^[0-9a-z=_+\-./]+$`)

// ValidULID reports whether value is a canonical 26-character MAS ULID.
func ValidULID(value string) bool {
	if len(value) != 26 || value[0] > '7' {
		return false
	}
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	for i := range value {
		if !strings.ContainsRune(alphabet, rune(value[i])) {
			return false
		}
	}
	return true
}

func validMASUsername(value string) bool {
	return validMASField(value, maxMASIdentifierBytes) && masUsernamePattern.MatchString(value)
}

// ValidMXID verifies the exact local Matrix identity Janitor would derive from a MAS username.
// MAS bounds the username field independently, but Matrix bounds the complete user ID; callers
// must supply the already validated deployment server name so a foreign or oversized identity is
// never used for a mutation or durable verification lookup.
func ValidMXID(username, serverName string) bool {
	return validMASUsername(username) && serverName != "" && len("@"+username+":"+serverName) <= maxMASIdentifierBytes
}

// get issues an authenticated GET against path (relative to baseURL) and decodes a 200 JSON body
// into out.
func (c *Client) get(ctx context.Context, path string, out any) (resultErr error) {
	token, err := c.token(ctx)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return errors.New("masadmin: create request failed")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return masadminTransportError("masadmin: request", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		body, readErr, closeErr := httpx.ReadAndClose(resp.Body)
		return errors.Join(ErrUserNotFound, httpx.NewResponseError("masadmin not-found response", resp.StatusCode, body, readErr, closeErr))
	}
	if resp.StatusCode != http.StatusOK {
		return responseError("masadmin: request", resp)
	}
	defer func() { appendResponseBodyCloseError(&resultErr, resp.Body) }()
	return httpx.Decode(resp.Body, out)
}

func masadminTransportError(prefix string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func responseError(operation string, resp *http.Response) error {
	body, readErr, closeErr := httpx.ReadAndClose(resp.Body)
	return httpx.NewResponseError(operation, resp.StatusCode, body, readErr, closeErr)
}
