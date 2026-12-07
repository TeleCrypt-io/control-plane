package janitor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testCashierJanitorToken = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func TestCashierClientRetainsCompleteErrorResponse(t *testing.T) {
	const response = "database query failed: SQLSTATE 42P08 parameter $2\nfull diagnostic text"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(response))
	}))
	defer server.Close()
	client := &CashierClient{
		baseURL:      server.URL + "/internal/cashier/janitor",
		serviceToken: testCashierJanitorToken,
		http:         server.Client(),
	}
	_, err := client.LifecycleActions(context.Background())
	if err == nil || !strings.Contains(err.Error(), "full diagnostic text") || !strings.Contains(err.Error(), "SQLSTATE 42P08") {
		t.Fatalf("error = %v, want complete response body %q", err, response)
	}
}
