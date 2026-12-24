// Package cashier implements TeleCrypt's zero-database, webhook-only Dodo billing worker.
package cashier

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/httpdiag"
	"github.com/TeleCrypt-io/controlplane/internal/jsonbody"
)

// ErrDodoNotFound reports a missing Dodo resource (404).
var ErrDodoNotFound = errors.New("dodo: resource not found")

type DodoSubscription struct {
	SubscriptionID string         `json:"subscription_id"`
	ProductID      string         `json:"product_id"`
	Status         string         `json:"status"`
	Metadata       map[string]any `json:"metadata"`
}

type DodoPayment struct {
	PaymentID      string `json:"payment_id"`
	SubscriptionID string `json:"subscription_id"`
	Status         string `json:"status"`
}

type DodoClient struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

func NewDodoClient(baseURL, apiKey string) *DodoClient {
	const timeout = 15 * time.Second
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = timeout
	transport.TLSHandshakeTimeout = timeout
	transport.DialContext = (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext
	return &DodoClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("dodo: HTTP redirects are disabled")
			},
		},
	}
}

func (c *DodoClient) GetSubscription(ctx context.Context, subscriptionID string) (DodoSubscription, error) {
	if strings.TrimSpace(subscriptionID) == "" {
		return DodoSubscription{}, errors.New("dodo: empty subscription_id")
	}
	var out DodoSubscription
	if err := c.get(ctx, "/subscriptions/"+url.PathEscape(subscriptionID), &out); err != nil {
		return DodoSubscription{}, err
	}
	if out.SubscriptionID == "" {
		out.SubscriptionID = subscriptionID
	}
	return out, nil
}

func (c *DodoClient) GetPayment(ctx context.Context, paymentID string) (DodoPayment, error) {
	if strings.TrimSpace(paymentID) == "" {
		return DodoPayment{}, errors.New("dodo: empty payment_id")
	}
	var out DodoPayment
	if err := c.get(ctx, "/payments/"+url.PathEscape(paymentID), &out); err != nil {
		return DodoPayment{}, err
	}
	return out, nil
}

func (c *DodoClient) get(ctx context.Context, path string, out any) (resultErr error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("dodo: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return httpdiag.WrapCause("dodo GET", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		body, readErr, closeErr := httpdiag.ReadAndClose(resp.Body)
		return errors.Join(ErrDodoNotFound, httpdiag.NewResponseError("dodo GET", resp.StatusCode, body, readErr, closeErr))
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr, closeErr := httpdiag.ReadAndClose(resp.Body)
		return httpdiag.NewResponseError("dodo GET", resp.StatusCode, body, readErr, closeErr)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, httpdiag.WrapCause("dodo close body", closeErr))
		}
	}()
	return jsonbody.Decode(resp.Body, out)
}
