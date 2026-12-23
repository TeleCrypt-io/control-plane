package janitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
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

func (c *CashierClient) LifecycleActions(ctx context.Context) ([]LifecycleAction, error) {
	var actions []LifecycleAction
	after := ""
	for {
		var page struct {
			Actions   []LifecycleAction `json:"actions"`
			NextAfter string            `json:"next_after"`
		}
		if err := c.do(ctx, "/actions?limit=100&after="+url.QueryEscape(after), &page); err != nil {
			return nil, err
		}
		actions = append(actions, page.Actions...)
		if page.NextAfter == "" {
			return actions, nil
		}
		if page.NextAfter <= after {
			return nil, errors.New("Cashier removal cursor did not advance")
		}
		after = page.NextAfter
	}
}

func (c *CashierClient) do(ctx context.Context, path string, output any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("create Cashier Janitor request: %w", err)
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
