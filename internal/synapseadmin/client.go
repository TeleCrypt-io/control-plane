// Package synapseadmin is a focused client for Synapse's native Admin API.
package synapseadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/httpdiag"
	"github.com/TeleCrypt-io/controlplane/internal/jsonbody"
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
	UserType    string
	ExternalIDs []ExternalID
}

type Client struct {
	baseURL    string
	adminToken string
	httpClient *http.Client
}

func NewClient(baseURL, adminToken string) *Client {
	const timeout = 15 * time.Second
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = timeout
	transport.TLSHandshakeTimeout = timeout
	transport.DialContext = (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		adminToken: adminToken,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("synapseadmin: HTTP redirects are disabled")
			},
		},
	}
}

func (c *Client) ReadUser(ctx context.Context, mxid string) (User, error) {
	var raw struct {
		Name        string       `json:"name"`
		Admin       any          `json:"admin"`
		Deactivated any          `json:"deactivated"`
		Erased      bool         `json:"erased"`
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

// BindExternalID permanently attaches (provider, externalID) to an active user while preserving
// all existing external_ids entries (including authentication provider mappings).
func (c *Client) BindExternalID(ctx context.Context, mxid, provider, externalID string) error {
	user, err := c.ReadUser(ctx, mxid)
	if err != nil {
		return err
	}
	if user.Deactivated || user.Erased {
		return ErrUserInactive
	}
	for _, existing := range user.ExternalIDs {
		if existing.AuthProvider == provider && existing.ExternalID == externalID {
			return nil
		}
	}
	updated := make([]ExternalID, 0, len(user.ExternalIDs)+1)
	updated = append(updated, user.ExternalIDs...)
	updated = append(updated, ExternalID{AuthProvider: provider, ExternalID: externalID})
	return c.doJSON(ctx, http.MethodPut, "/_synapse/admin/v2/users/"+url.PathEscape(mxid), map[string]any{
		"external_ids": updated,
	}, nil)
}

// DeleteAllMedia removes all local media owned by mxid via Synapse's paginated admin endpoint.
func (c *Client) DeleteAllMedia(ctx context.Context, mxid string) error {
	for {
		var page struct {
			Total   *int     `json:"total"`
			Deleted []string `json:"deleted_media"`
		}
		path := "/_synapse/admin/v1/users/" + url.PathEscape(mxid) + "/media?from=0&limit=100"
		if err := c.doJSON(ctx, http.MethodDelete, path, nil, &page); err != nil {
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

func (c *Client) doJSONLimit(ctx context.Context, method, path string, reqBody any, respOut any, maxBytes int64) (resultErr error) {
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
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return httpdiag.WrapCause("synapseadmin "+method, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		body, readErr, closeErr := httpdiag.ReadAndClose(resp.Body)
		return errors.Join(ErrUserNotFound, httpdiag.NewResponseError("synapseadmin "+method, resp.StatusCode, body, readErr, closeErr))
	}
	if resp.StatusCode == http.StatusConflict {
		body, readErr, closeErr := httpdiag.ReadAndClose(resp.Body)
		return errors.Join(ErrExternalIDConflict, httpdiag.NewResponseError("synapseadmin "+method, resp.StatusCode, body, readErr, closeErr))
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr, closeErr := httpdiag.ReadAndClose(resp.Body)
		return httpdiag.NewResponseError("synapseadmin "+method, resp.StatusCode, body, readErr, closeErr)
	}
	if respOut == nil {
		readErr, closeErr := httpdiag.DrainAndClose(resp.Body)
		return errors.Join(readErr, closeErr)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, httpdiag.WrapCause("synapseadmin close body", closeErr))
		}
	}()
	return jsonbody.DecodeLimit(resp.Body, respOut, maxBytes)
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
