// Package synapseadmin is a focused client for Synapse's native Admin API.
package synapseadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/httpx"
	"github.com/TeleCrypt-io/controlplane/internal/team"
)

var (
	// ErrUserNotFound reports a missing Synapse user (404).
	ErrUserNotFound = errors.New("synapseadmin: user not found")
	// ErrUserInactive reports a deactivated or erased Synapse account.
	ErrUserInactive = errors.New("synapseadmin: user is deactivated or erased")
	// ErrExternalIDConflict reports an external_id already owned by another account (409).
	ErrExternalIDConflict = errors.New("synapseadmin: external_id already bound to another user")
)

type ExternalID struct {
	AuthProvider string `json:"auth_provider"`
	ExternalID   string `json:"external_id"`
}

type User struct {
	MXID        string
	Admin       bool
	Deactivated bool
	Erased      bool
	Suspended   bool
	UserType    string
	ExternalIDs []ExternalID
}

type Client struct {
	baseURL         string
	adminToken      string
	httpClient      *http.Client
	mediaHTTPClient *http.Client
}

func NewClient(baseURL, adminToken string) *Client {
	return &Client{
		baseURL:         strings.TrimRight(baseURL, "/"),
		adminToken:      adminToken,
		httpClient:      httpx.NewClient(15*time.Second, "synapseadmin"),
		mediaHTTPClient: httpx.NewClient(120*time.Second, "synapseadmin-media"),
	}
}

func (c *Client) ReadUser(ctx context.Context, mxid string) (User, error) {
	var raw struct {
		Name        string       `json:"name"`
		Admin       any          `json:"admin"`
		Deactivated any          `json:"deactivated"`
		Erased      bool         `json:"erased"`
		Suspended   any          `json:"suspended"`
		UserType    *string      `json:"user_type"`
		ExternalIDs []ExternalID `json:"external_ids"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/_synapse/admin/v2/users/"+url.PathEscape(mxid), nil, &raw)
	if err != nil {
		return User{}, err
	}
	ut := ""
	if raw.UserType != nil {
		ut = *raw.UserType
	}
	return User{
		MXID:        mxid,
		Admin:       truthyFlag(raw.Admin),
		Deactivated: truthyFlag(raw.Deactivated),
		Erased:      raw.Erased,
		Suspended:   truthyFlag(raw.Suspended),
		UserType:    ut,
		ExternalIDs: raw.ExternalIDs,
	}, nil
}

// SetUserType sets Synapse's native user_type after verifying the account is active.
func (c *Client) SetUserType(ctx context.Context, mxid, userType string) error {
	if !team.ValidUserType(userType) {
		return fmt.Errorf("synapseadmin: unknown user_type %q", userType)
	}
	user, err := c.ReadUser(ctx, mxid)
	if err != nil {
		return err
	}
	if user.Deactivated || user.Erased {
		return ErrUserInactive
	}
	if user.UserType == userType {
		return nil
	}
	return c.doJSON(ctx, http.MethodPut, "/_synapse/admin/v2/users/"+url.PathEscape(mxid), map[string]string{
		"user_type": userType,
	}, nil)
}

const (
	defaultJSONLimitBytes int64 = 1 << 20
	accountDataLimitBytes int64 = 16 << 20
	mediaStatsLimit             = 1000
)

// ReadGlobalAccountData reads one global Matrix account_data entry for mxid.
// Returns (nil, nil) if the user exists but has not written that key.
func (c *Client) ReadGlobalAccountData(ctx context.Context, mxid, dataType string) (map[string]any, error) {
	var payload struct {
		AccountData struct {
			Global map[string]map[string]any `json:"global"`
		} `json:"account_data"`
	}
	if err := c.doJSONLimit(ctx, http.MethodGet, "/_synapse/admin/v1/users/"+url.PathEscape(mxid)+"/accountdata", nil, &payload, accountDataLimitBytes); err != nil {
		return nil, err
	}
	if payload.AccountData.Global == nil {
		return nil, nil
	}
	return payload.AccountData.Global[dataType], nil
}

// UserByExternalID resolves the local MXID bound to (provider, externalID).
// Returns ("", false, nil) on 404.
func (c *Client) UserByExternalID(ctx context.Context, provider, externalID string) (string, bool, error) {
	var payload struct {
		UserID string `json:"user_id"`
	}
	path := fmt.Sprintf("/_synapse/admin/v1/auth_providers/%s/users/%s", url.PathEscape(provider), url.PathEscape(externalID))
	err := c.doJSON(ctx, http.MethodGet, path, nil, &payload)
	if errors.Is(err, ErrUserNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if payload.UserID == "" {
		return "", false, errors.New("synapseadmin: external_id lookup returned empty user_id")
	}
	return payload.UserID, true, nil
}

// BindExternalID attaches (provider, externalID) to an active user while preserving
// all non-matching external_ids and optionally pruning obsolete IDs for the same provider.
func (c *Client) BindExternalID(ctx context.Context, mxid, provider, externalID string, prune ...string) error {
	user, err := c.ReadUser(ctx, mxid)
	if err != nil {
		return err
	}
	if user.Deactivated || user.Erased {
		return ErrUserInactive
	}
	pruneSet := make(map[string]struct{}, len(prune))
	for _, id := range prune {
		if id != "" && id != externalID {
			pruneSet[id] = struct{}{}
		}
	}
	alreadyBound := false
	prunedAny := false
	updated := make([]ExternalID, 0, len(user.ExternalIDs)+1)
	for _, existing := range user.ExternalIDs {
		if existing.AuthProvider == provider {
			if existing.ExternalID == externalID {
				alreadyBound = true
			} else if _, drop := pruneSet[existing.ExternalID]; drop {
				prunedAny = true
				continue
			}
		}
		updated = append(updated, existing)
	}
	if alreadyBound && !prunedAny {
		return nil
	}
	if !alreadyBound {
		updated = append(updated, ExternalID{AuthProvider: provider, ExternalID: externalID})
	}
	return c.doJSON(ctx, http.MethodPut, "/_synapse/admin/v2/users/"+url.PathEscape(mxid), map[string]any{
		"external_ids": updated,
	}, nil)
}

// ListUsersWithMedia returns every local user who currently owns at least one local media item,
// mapped to their media count, paging through Synapse's media statistics endpoint.
func (c *Client) ListUsersWithMedia(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	from := ""
	seenTokens := map[string]struct{}{}
	for {
		path := fmt.Sprintf("/_synapse/admin/v1/statistics/users/media?limit=%d", mediaStatsLimit)
		if from != "" {
			path += "&from=" + url.QueryEscape(from)
		}
		var page struct {
			Users []struct {
				UserID     string `json:"user_id"`
				MediaCount int    `json:"media_count"`
			} `json:"users"`
			NextToken any `json:"next_token"`
		}
		if err := c.doJSONLimit(ctx, http.MethodGet, path, nil, &page, accountDataLimitBytes); err != nil {
			return nil, err
		}
		for _, entry := range page.Users {
			if entry.UserID != "" && entry.MediaCount > 0 {
				out[entry.UserID] = entry.MediaCount
			}
		}
		next, hasNext, err := formatPaginationToken(page.NextToken)
		if err != nil {
			return nil, err
		}
		if !hasNext {
			return out, nil
		}
		if next == from {
			return nil, errors.New("synapseadmin: media statistics returned a non-progressing next_token")
		}
		if _, seen := seenTokens[next]; seen {
			return nil, errors.New("synapseadmin: media statistics returned a cyclic next_token")
		}
		seenTokens[next] = struct{}{}
		from = next
	}
}

func formatPaginationToken(raw any) (string, bool, error) {
	if raw == nil {
		return "", false, nil
	}
	switch v := raw.(type) {
	case float64:
		return strconv.FormatInt(int64(v), 10), true, nil
	case string:
		if v == "" {
			return "", false, nil
		}
		return v, true, nil
	default:
		return "", false, errors.New("synapseadmin: unexpected next_token type")
	}
}

// DeleteAllMedia removes all local media owned by mxid via Synapse's paginated admin endpoint,
// using smaller batches and a longer timeout suitable for remote SMB3 Storage Box deletions.
func (c *Client) DeleteAllMedia(ctx context.Context, mxid string) error {
	for {
		var page struct {
			Total   *int     `json:"total"`
			Deleted []string `json:"deleted_media"`
		}
		path := "/_synapse/admin/v1/users/" + url.PathEscape(mxid) + "/media?from=0&limit=25"
		if err := c.doJSONWithClient(ctx, c.mediaHTTPClient, http.MethodDelete, path, nil, &page, defaultJSONLimitBytes); err != nil {
			return err
		}
		if page.Total == nil || *page.Total != len(page.Deleted) {
			return errors.New("synapseadmin: invalid media deletion response")
		}
		if *page.Total == 0 {
			return nil
		}
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	return c.doJSONLimit(ctx, method, path, reqBody, respOut, defaultJSONLimitBytes)
}

func (c *Client) doJSONLimit(ctx context.Context, method, path string, reqBody any, respOut any, maxBytes int64) error {
	return c.doJSONWithClient(ctx, c.httpClient, method, path, reqBody, respOut, maxBytes)
}

func (c *Client) doJSONWithClient(ctx context.Context, client *http.Client, method, path string, reqBody any, respOut any, maxBytes int64) (resultErr error) {
	var bodyReader *bytes.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("synapseadmin: marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	var req *http.Request
	var err error
	if bodyReader != nil {
		req, err = http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
	}
	if err != nil {
		return fmt.Errorf("synapseadmin: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.adminToken)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("synapseadmin %s: %w", method, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		body, readErr, closeErr := httpx.ReadAndClose(resp.Body)
		return errors.Join(ErrUserNotFound, httpx.NewResponseError("synapseadmin "+method, resp.StatusCode, body, readErr, closeErr))
	}
	if resp.StatusCode == http.StatusConflict {
		body, readErr, closeErr := httpx.ReadAndClose(resp.Body)
		return errors.Join(ErrExternalIDConflict, httpx.NewResponseError("synapseadmin "+method, resp.StatusCode, body, readErr, closeErr))
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr, closeErr := httpx.ReadAndClose(resp.Body)
		return httpx.NewResponseError("synapseadmin "+method, resp.StatusCode, body, readErr, closeErr)
	}
	if respOut == nil {
		readErr, closeErr := httpx.DrainAndClose(resp.Body)
		return errors.Join(readErr, closeErr)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("synapseadmin close body: %w", closeErr))
		}
	}()
	return httpx.DecodeLimit(resp.Body, respOut, maxBytes)
}

func truthyFlag(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	default:
		return false
	}
}
