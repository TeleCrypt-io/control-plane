package registrationhttp

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TeleCrypt-io/controlplane/internal/agent"
	"github.com/TeleCrypt-io/controlplane/internal/masreg"
)

func TestMalformedMASResponseThroughRegistrationNeverLogsTokens(t *testing.T) {
	for _, payload := range []string{
		`{"access_token":"synthetic-access-secret","refresh_token":"synthetic-refresh-secret","expires_in":0}`,
		`{"access_token":"synthetic-access-secret","refresh_token":"synthetic-refresh-secret","expires_in":"bad"}`,
		`{"access_token":"synthetic-access-secret","refresh_token":"synthetic-refresh-secret",`,
	} {
		t.Run(payload, func(t *testing.T) {
			displayDone := false
			tokenCalls := 0
			mas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/register":
					http.Redirect(w, r, "/register/password", 303)
				case "/register/password":
					if r.Method == "POST" {
						http.Redirect(w, r, "/register/steps/account/finish", 303)
					} else {
						io.WriteString(w, `<input name="csrf" value="csrf">`)
					}
				case "/register/steps/account/finish":
					if displayDone {
						http.Redirect(w, r, "/welcome", 303)
					} else {
						http.Redirect(w, r, "/register/steps/account/display-name", 303)
					}
				case "/register/steps/account/display-name":
					if r.Method == "POST" {
						displayDone = true
						http.Redirect(w, r, "/register/steps/account/finish", 303)
					} else {
						io.WriteString(w, `<input name="csrf" value="csrf">`)
					}
				case "/welcome":
					io.WriteString(w, "welcome")
				case "/oauth2/registration":
					w.WriteHeader(201)
					io.WriteString(w, `{"client_id":"client"}`)
				case "/oauth2/device":
					io.WriteString(w, `{"device_code":"device","user_code":"code","expires_in":60,"interval":1}`)
				case "/link":
					if r.Method == "POST" {
						http.Redirect(w, r, "/device/device", 303)
					} else {
						io.WriteString(w, `<input name="csrf" value="csrf">`)
					}
				case "/device/device":
					io.WriteString(w, `<input name="csrf" value="csrf">`)
				case "/oauth2/token":
					tokenCalls++
					io.WriteString(w, payload)
				default:
					http.NotFound(w, r)
				}
			}))
			defer mas.Close()
			provisioner, err := agent.NewProvisioner(masreg.NewClient(mas.URL), mas.URL, "example.test")
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			defer slog.SetDefault(old)
			rec := httptest.NewRecorder()
			New(provisioner, "https://backend.example.test/plan/overview").ServeHTTP(rec, httptest.NewRequest("POST", "/register", nil))
			if tokenCalls != 1 || rec.Code != 500 || rec.Header().Get(registrationErrorHeader) != "device_token/protocol" {
				t.Fatalf("unexpected registration result: calls=%d status=%d code=%q logs=%s", tokenCalls, rec.Code, rec.Header().Get(registrationErrorHeader), logs.String())
			}
			for _, output := range []string{logs.String(), rec.Body.String()} {
				if strings.Contains(output, "synthetic-access-secret") || strings.Contains(output, "synthetic-refresh-secret") {
					t.Fatal("credential leaked")
				}
			}
			if !strings.Contains(logs.String(), "upstream_status=200") || !strings.Contains(logs.String(), "MAS token response") {
				t.Fatal("safe upstream context missing")
			}
		})
	}
}
