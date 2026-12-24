package synapseadmin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TeleCrypt-io/controlplane/internal/team"
)

func TestBindExternalIDPreservesExistingEntries(t *testing.T) {
	var putBody struct {
		ExternalIDs []ExternalID `json:"external_ids"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/_synapse/admin/v2/users/@alice:stage.telecrypt.io":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":        "@alice:stage.telecrypt.io",
				"admin":       false,
				"deactivated": 0,
				"erased":      false,
				"user_type":   "free",
				"external_ids": []ExternalID{
					{AuthProvider: "oidc-mas", ExternalID: "01JEXISTING"},
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/_synapse/admin/v2/users/@alice:stage.telecrypt.io":
			if err := json.NewDecoder(r.Body).Decode(&putBody); err != nil {
				t.Fatalf("decode PUT: %v", err)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "tok")
	if err := client.BindExternalID(context.Background(), "@alice:stage.telecrypt.io", team.DodoExternalProvider, "sub_123"); err != nil {
		t.Fatalf("BindExternalID: %v", err)
	}
	if len(putBody.ExternalIDs) != 2 || putBody.ExternalIDs[0].AuthProvider != "oidc-mas" || putBody.ExternalIDs[1].ExternalID != "sub_123" {
		t.Fatalf("unexpected external_ids written: %+v", putBody.ExternalIDs)
	}
}

func TestReadGlobalAccountDataAndExternalLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_synapse/admin/v1/users/@alice:stage.telecrypt.io/accountdata":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account_data": map[string]any{
					"global": map[string]any{
						team.CheckoutAccountDataType: map[string]any{"ref": "abc123", "product_id": "pdt_team"},
					},
					"rooms": map[string]any{},
				},
			})
		case "/_synapse/admin/v1/auth_providers/dodo-subscription/users/sub_123":
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": "@alice:stage.telecrypt.io"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "tok")
	data, err := client.ReadGlobalAccountData(context.Background(), "@alice:stage.telecrypt.io", team.CheckoutAccountDataType)
	if err != nil || data["ref"] != "abc123" {
		t.Fatalf("ReadGlobalAccountData = %v, %v", data, err)
	}
	mxid, found, err := client.UserByExternalID(context.Background(), team.DodoExternalProvider, "sub_123")
	if err != nil || !found || mxid != "@alice:stage.telecrypt.io" {
		t.Fatalf("UserByExternalID = %q, %v, %v", mxid, found, err)
	}
	_, found, err = client.UserByExternalID(context.Background(), team.DodoExternalProvider, "sub_missing")
	if err != nil || found {
		t.Fatalf("expected not found, got found=%v err=%v", found, err)
	}
}

func TestSetUserTypeRejectsDeactivatedAndInvalidType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":        "@gone:stage.telecrypt.io",
			"deactivated": 1,
			"erased":      false,
			"user_type":   "free",
		})
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "tok")
	if err := client.SetUserType(context.Background(), "@gone:stage.telecrypt.io", "invalid_tier"); err == nil {
		t.Fatal("expected unknown user_type error")
	}
	if err := client.SetUserType(context.Background(), "@gone:stage.telecrypt.io", team.UserTypeTeam); !errors.Is(err, ErrUserInactive) {
		t.Fatalf("expected ErrUserInactive, got %v", err)
	}
}

func TestReadGlobalAccountDataAcceptsOverOneMiBResponse(t *testing.T) {
	padding := strings.Repeat("a", (1<<20)+1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"account_data": map[string]any{
				"global": map[string]any{
					team.AccountDataType: map[string]any{"owner": "@owner:stage.telecrypt.io"},
				},
				"rooms": map[string]any{
					"!bigroom:stage.telecrypt.io": map[string]any{
						"m.fully_read": map[string]any{"padding": padding},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "tok")
	data, err := client.ReadGlobalAccountData(context.Background(), "@alice:stage.telecrypt.io", team.AccountDataType)
	if err != nil {
		t.Fatalf("ReadGlobalAccountData over 1 MiB failed: %v", err)
	}
	if data["owner"] != "@owner:stage.telecrypt.io" {
		t.Fatalf("unexpected account data: %+v", data)
	}
}

func TestListUsersWithMediaPagination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_synapse/admin/v1/statistics/users/media" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.URL.Query().Get("from") {
		case "":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"users": []map[string]any{
					{"user_id": "@alice:stage.telecrypt.io", "media_count": 3},
					{"user_id": "@empty:stage.telecrypt.io", "media_count": 0},
				},
				"next_token": 2,
				"total":      3,
			})
		case "2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"users": []map[string]any{
					{"user_id": "@bob:stage.telecrypt.io", "media_count": 1},
				},
				"total": 3,
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "tok")
	got, err := client.ListUsersWithMedia(context.Background())
	if err != nil {
		t.Fatalf("ListUsersWithMedia: %v", err)
	}
	if len(got) != 2 || got["@alice:stage.telecrypt.io"] != 3 || got["@bob:stage.telecrypt.io"] != 1 {
		t.Fatalf("ListUsersWithMedia = %v", got)
	}
}
