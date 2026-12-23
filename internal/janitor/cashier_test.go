package janitor

import (
	"context"
	"encoding/json"
	"fmt"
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
	if err == nil || strings.Contains(err.Error(), response) || !strings.Contains(err.Error(), "503") {
		t.Fatalf("error = %v, want complete response body %q", err, response)
	}
}

func TestCashierClientPagesRemovalFeedBeyondResponseLimit(t *testing.T) {
	const total = 5000
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("limit") != "100" {
			t.Error("unbounded feed request")
		}
		offset := 0
		if after := r.URL.Query().Get("after"); after != "" {
			if _, err := fmt.Sscanf(strings.Split(after, ":")[0], "@user-%05d", &offset); err != nil {
				t.Error(err)
			}
			offset++
		}
		end := offset + 100
		if end > total {
			end = total
		}
		actions := []LifecycleAction{}
		for i := offset; i < end; i++ {
			actions = append(actions, LifecycleAction{MXID: fmt.Sprintf("@user-%05d:%s", i, strings.Repeat("a", 220)), Action: "finish_removal"})
		}
		next := ""
		if end < total {
			next = actions[len(actions)-1].MXID
		}
		if err := json.NewEncoder(w).Encode(struct {
			Actions   []LifecycleAction `json:"actions"`
			NextAfter string            `json:"next_after"`
		}{actions, next}); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	client := &CashierClient{baseURL: server.URL, http: server.Client()}
	actions, err := client.LifecycleActions(t.Context())
	if err != nil || len(actions) != total || calls != 50 {
		t.Fatal(len(actions), calls, err)
	}
	for i := 1; i < len(actions); i++ {
		if actions[i].MXID <= actions[i-1].MXID {
			t.Fatal("duplicate or skipped cursor")
		}
	}
}

func TestCashierClientRejectsNonAdvancingRemovalCursor(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"actions":[],"next_after":"@same:test"}`))
	}))
	defer server.Close()
	client := &CashierClient{baseURL: server.URL, http: server.Client()}
	if _, err := client.LifecycleActions(t.Context()); err == nil {
		t.Fatal("cursor loop accepted")
	}
}
