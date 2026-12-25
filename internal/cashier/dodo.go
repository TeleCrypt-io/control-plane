// Package cashier implements TeleCrypt's zero-database, webhook-only Dodo billing worker.
package cashier

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/httpx"
)

// ErrDodoNotFound reports a missing Dodo resource (404).
var ErrDodoNotFound = errors.New("dodo: resource not found")

type DodoCustomer struct {
	Email string `json:"email"`
}

type DodoSubscription struct {
	SubscriptionID string         `json:"subscription_id"`
	ProductID      string         `json:"product_id"`
	Status         string         `json:"status"`
	Customer       DodoCustomer   `json:"customer"`
	Metadata       map[string]any `json:"metadata"`
}

type DodoPayment struct {
	PaymentID      string    `json:"payment_id"`
	SubscriptionID string    `json:"subscription_id"`
	Status         string    `json:"status"`
	TotalAmount    int64     `json:"total_amount"`
	RefundStatus   string    `json:"refund_status"`
	CreatedAt      time.Time `json:"created_at"`
}

type DodoClient struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

func NewDodoClient(baseURL, apiKey string) *DodoClient {
	return &DodoClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		apiKey:     apiKey,
		httpClient: httpx.NewClient(15*time.Second, "dodo"),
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

const (
	dodoPaymentsPageSize = 100
	dodoPaymentsMaxPages = 100
)

// ListSubscriptionPayments lists succeeded payments for subscriptionID so Cashier verifies
// authoritative positive payment and durable refund status with zero billing database.
func (c *DodoClient) ListSubscriptionPayments(ctx context.Context, subscriptionID string) ([]DodoPayment, error) {
	if strings.TrimSpace(subscriptionID) == "" {
		return nil, errors.New("dodo: empty subscription_id")
	}
	var all []DodoPayment
	for page := range dodoPaymentsMaxPages {
		q := url.Values{
			"subscription_id": {subscriptionID},
			"status":          {"succeeded"},
			"page_size":       {strconv.Itoa(dodoPaymentsPageSize)},
			"page_number":     {strconv.Itoa(page)},
		}
		var resp struct {
			Items []DodoPayment `json:"items"`
		}
		if err := c.get(ctx, "/payments?"+q.Encode(), &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Items...)
		if len(resp.Items) < dodoPaymentsPageSize {
			return all, nil
		}
	}
	return nil, errors.New("dodo: subscription payments exceeded pagination limit")
}

func (c *DodoClient) get(ctx context.Context, path string, out any) (resultErr error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("dodo: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return httpx.WrapCause("dodo GET", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		body, readErr, closeErr := httpx.ReadAndClose(resp.Body)
		return errors.Join(ErrDodoNotFound, httpx.NewResponseError("dodo GET", resp.StatusCode, body, readErr, closeErr))
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr, closeErr := httpx.ReadAndClose(resp.Body)
		return httpx.NewResponseError("dodo GET", resp.StatusCode, body, readErr, closeErr)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, httpx.WrapCause("dodo close body", closeErr))
		}
	}()
	return httpx.Decode(resp.Body, out)
}
