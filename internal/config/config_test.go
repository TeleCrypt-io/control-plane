package config

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

func testWebhookSecret() string {
	return "whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func setCashierEnv(t *testing.T) {
	t.Helper()
	t.Setenv("SERVER_NAME", "stage.telecrypt.io")
	t.Setenv("BILLING_ENVIRONMENT", "test")
	t.Setenv("SYNAPSE_ADMIN_URL", "http://127.0.0.1:8008")
	t.Setenv("SYNAPSE_ADMIN_TOKEN", "syt_admin_token")
	t.Setenv("MAS_ADMIN_URL", "http://127.0.0.1:8081")
	t.Setenv("MAS_ADMIN_CLIENT_ID", "01J00000000000000000000000")
	t.Setenv("MAS_ADMIN_CLIENT_SECRET", "mas-secret")
	t.Setenv("DODO_API_KEY", "dodo-key")
	t.Setenv("DODO_WEBHOOK_SECRET", testWebhookSecret())
	t.Setenv("DODO_PRODUCT_ID_TEAM", "pdt_team")
	t.Setenv("DODO_PRODUCT_ID_BUSINESS", "pdt_business")
	t.Setenv("DODO_PRODUCT_ID_BUSINESS_PLUS", "pdt_business_plus")
	t.Setenv("DODO_PRODUCT_ID_MAX", "pdt_max")
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("PROTECTED_LOCALPARTS", "cashier,janitor")
	t.Setenv("LIFECYCLE_LOCK_FILE", "/run/controlplane.lock")
}

func TestLoadCashierValidAndProfileDefaults(t *testing.T) {
	setCashierEnv(t)
	cfg, err := LoadCashier()
	if err != nil {
		t.Fatalf("LoadCashier: %v", err)
	}
	if cfg.ListenAddr != DefaultCashierAddr {
		t.Fatalf("ListenAddr = %q", cfg.ListenAddr)
	}
	if cfg.DodoAPIBaseURL != "https://test.dodopayments.com" {
		t.Fatalf("DodoAPIBaseURL = %q", cfg.DodoAPIBaseURL)
	}
	if cfg.LifecycleLockFile != "/run/controlplane.lock" {
		t.Fatalf("LifecycleLockFile = %q", cfg.LifecycleLockFile)
	}
	wantProtected := []string{"@cashier:stage.telecrypt.io", "@janitor:stage.telecrypt.io"}
	if !slices.Equal(cfg.ProtectedMXIDs, wantProtected) {
		t.Fatalf("ProtectedMXIDs = %v, want %v", cfg.ProtectedMXIDs, wantProtected)
	}

	t.Setenv("SERVER_NAME", "telecrypt.io")
	t.Setenv("BILLING_ENVIRONMENT", "test")
	cfg, err = LoadCashier()
	if err != nil {
		t.Fatalf("LoadCashier production test: %v", err)
	}
	if cfg.DodoAPIBaseURL != "https://test.dodopayments.com" {
		t.Fatalf("DodoAPIBaseURL production test = %q", cfg.DodoAPIBaseURL)
	}
	t.Setenv("BILLING_ENVIRONMENT", "live")
	cfg, err = LoadCashier()
	if err != nil {
		t.Fatalf("LoadCashier live: %v", err)
	}
	if cfg.DodoAPIBaseURL != "https://live.dodopayments.com" {
		t.Fatalf("DodoAPIBaseURL live = %q", cfg.DodoAPIBaseURL)
	}
}

func TestLoadCashierRejectsInvalidInputs(t *testing.T) {
	setCashierEnv(t)
	t.Setenv("DODO_PRODUCT_ID_MAX", "pdt_team")
	if _, err := LoadCashier(); err == nil || !strings.Contains(err.Error(), "unique") {
		t.Fatalf("expected duplicate product error, got %v", err)
	}
	setCashierEnv(t)
	t.Setenv("DODO_WEBHOOK_SECRET", "not-base64!")
	if _, err := LoadCashier(); err == nil {
		t.Fatal("expected invalid webhook secret error")
	}
	setCashierEnv(t)
	t.Setenv("BILLING_ENVIRONMENT", "staging")
	if _, err := LoadCashier(); err == nil {
		t.Fatal("expected invalid billing environment error")
	}
	setCashierEnv(t)
	t.Setenv("SERVER_NAME", "stage.telecrypt.io")
	t.Setenv("BILLING_ENVIRONMENT", "live")
	if _, err := LoadCashier(); err == nil || !strings.Contains(err.Error(), "deployment profile") {
		t.Fatalf("expected stage+live profile error, got %v", err)
	}
	setCashierEnv(t)
	t.Setenv("SERVER_NAME", "example.invalid")
	t.Setenv("BILLING_ENVIRONMENT", "test")
	if _, err := LoadCashier(); err == nil || !strings.Contains(err.Error(), "deployment profile") {
		t.Fatalf("expected unsupported server profile error, got %v", err)
	}
	setCashierEnv(t)
	t.Setenv("LIFECYCLE_LOCK_FILE", "/run/bad path")
	if _, err := LoadCashier(); err == nil {
		t.Fatal("expected whitespace LIFECYCLE_LOCK_FILE error")
	}
}

func TestLoadJanitorValidAndOptionalMail(t *testing.T) {
	t.Setenv("SERVER_NAME", "stage.telecrypt.io")
	t.Setenv("MAS_ADMIN_URL", "http://127.0.0.1:8081")
	t.Setenv("MAS_ADMIN_CLIENT_ID", "01J00000000000000000000000")
	t.Setenv("MAS_ADMIN_CLIENT_SECRET", "mas-secret")
	t.Setenv("SYNAPSE_ADMIN_URL", "http://127.0.0.1:8008")
	t.Setenv("SYNAPSE_ADMIN_TOKEN", "syt_admin_token")
	t.Setenv("PROTECTED_LOCALPARTS", "cashier,janitor,_livekit_jwt")
	t.Setenv("LIFECYCLE_LOCK_FILE", "/run/controlplane.lock")
	t.Setenv("OPERATOR_EMAIL", "")
	t.Setenv("SMTP_HOST", "")
	t.Setenv("SMTP_USERNAME", "")
	t.Setenv("SMTP_PASSWORD", "")
	t.Setenv("SMTP_FROM", "")

	cfg, err := LoadJanitor()
	if err != nil {
		t.Fatalf("LoadJanitor without mail: %v", err)
	}
	if len(cfg.ProtectedMXIDs) != 3 || cfg.LifecycleLockFile != "/run/controlplane.lock" {
		t.Fatalf("unexpected janitor config: protected=%v lock=%q", cfg.ProtectedMXIDs, cfg.LifecycleLockFile)
	}
	t.Setenv("OPERATOR_EMAIL", "ops@telecrypt.io")
	if _, err := LoadJanitor(); err == nil {
		t.Fatal("expected partial mail config rejection")
	}
	t.Setenv("SMTP_HOST", "mail.example.com")
	t.Setenv("SMTP_USERNAME", "smtp-user")
	t.Setenv("SMTP_PASSWORD", "smtp-pass")
	t.Setenv("SMTP_FROM", "noreply@telecrypt.io")
	if _, err := LoadJanitor(); err != nil {
		t.Fatalf("LoadJanitor with mail: %v", err)
	}
}
