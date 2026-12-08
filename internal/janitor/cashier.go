package janitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/httpdiag"
	"github.com/TeleCrypt-io/controlplane/internal/jsonbody"
)

const cashierJanitorAPI = "http://127.0.0.1:9011/internal/cashier/janitor"

type LifecycleAction struct {
	MXID   string    `json:"mxid"`
	Action string    `json:"action"`
	DueAt  time.Time `json:"due_at"`
}

type cashierAPI interface {
	LifecycleActions(context.Context) ([]LifecycleAction, error)
	FinishRemoval(context.Context, string) (bool, error)
}

type CashierClient struct {
	baseURL      string
	serviceToken string
	http         *http.Client
}

func NewCashierClient(serviceToken string) *CashierClient {
	return &CashierClient{
		baseURL:      cashierJanitorAPI,
		serviceToken: serviceToken,
		http: &http.Client{
			Timeout:   75 * time.Second,
			Transport: noProxyTransport(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("Cashier Janitor redirects are disabled")
			},
		},
	}
}

type accountRequest struct {
	MXID string `json:"mxid"`
}

type actionResult struct {
	Applied bool `json:"applied"`
}

func (c *CashierClient) LifecycleActions(ctx context.Context) ([]LifecycleAction, error) {
	var actions []LifecycleAction
	err := c.do(ctx, http.MethodGet, "/actions", nil, &actions)
	return actions, err
}

func (c *CashierClient) FinishRemoval(ctx context.Context, mxid string) (bool, error) {
	var result actionResult
	err := c.do(ctx, http.MethodPost, "/finish-removal", accountRequest{MXID: mxid}, &result)
	return result.Applied, err
}

func (c *CashierClient) do(ctx context.Context, method, path string, input, output any) error {
	var body *bytes.Reader
	if input == nil {
		body = bytes.NewReader(nil)
	} else {
		encoded, err := json.Marshal(input)
		if err != nil {
			return fmt.Errorf("encode Cashier Janitor request: %w", err)
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return fmt.Errorf("create Cashier Janitor request: %w", err)
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.serviceToken)
	resp, err := c.http.Do(req)
	if err != nil {
		return httpdiag.WrapCause("Cashier Janitor request "+path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		responseBody, readErr, closeErr := httpdiag.ReadAndClose(resp.Body)
		return httpdiag.NewResponseError("Cashier Janitor "+path, resp.StatusCode, responseBody, readErr, closeErr)
	}
	if output == nil {
		readErr, closeErr := httpdiag.DrainAndClose(resp.Body)
		if readErr != nil || closeErr != nil {
			return errors.Join(httpdiag.WrapCause("Cashier Janitor response body read", readErr), httpdiag.WrapCause("Cashier Janitor response body close", closeErr))
		}
		return nil
	}
	decodeErr := jsonbody.Decode(resp.Body, output)
	closeErr := resp.Body.Close()
	if decodeErr != nil || closeErr != nil {
		return errors.Join(httpdiag.WrapCause("decode Cashier Janitor response", decodeErr), httpdiag.WrapCause("Cashier Janitor response body close", closeErr))
	}
	return nil
}

func noProxyTransport() http.RoundTripper {
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext}
	}
	transport = transport.Clone()
	transport.Proxy = nil
	return transport
}

var _ cashierAPI = (*CashierClient)(nil)
