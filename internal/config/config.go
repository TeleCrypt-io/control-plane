// Package config loads environment-variable configuration for Cashier and Janitor.
package config

import (
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"strings"
	"unicode"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"

	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
)

const (
	// DodoWebhookPath is Cashier's sole external route behind Matrix HAProxy.
	DodoWebhookPath    = "/webhooks/dodo"
	DefaultCashierAddr = "127.0.0.1:9011"
)

// CashierConfig holds Cashier's zero-database webhook runtime configuration.
type CashierConfig struct {
	ListenAddr                string
	ServerName                string
	BillingEnvironment        string // test or live
	DodoAPIBaseURL            string
	SynapseAdminURL           string
	SynapseAdminToken         string
	MASAdminURL               string
	MASAdminClientID          string
	MASAdminClientSecret      string
	DodoAPIKey                string
	DodoWebhookSecret         string
	DodoProductIDTeam         string
	DodoProductIDBusiness     string
	DodoProductIDBusinessPlus string
	DodoProductIDMax          string
	ProtectedMXIDs            []string
	LifecycleLockFile         string
}

// JanitorConfig holds Janitor's one-shot lifecycle cleanup and digest configuration.
type JanitorConfig struct {
	ServerName           string
	MASAdminURL          string
	MASAdminClientID     string
	MASAdminClientSecret string
	SynapseAdminURL      string
	SynapseAdminToken    string
	ProtectedMXIDs       []string
	LifecycleLockFile    string
	OperatorEmail        string
	SMTPHost             string
	SMTPUsername         string
	SMTPPassword         string
	SMTPFrom             string
}

func LoadCashier() (*CashierConfig, error) {
	serverName, err := loadServerName()
	if err != nil {
		return nil, err
	}
	billingEnv := os.Getenv("BILLING_ENVIRONMENT")
	if err := requireNonEmptyNoWhitespace("BILLING_ENVIRONMENT", billingEnv); err != nil {
		return nil, err
	}
	if billingEnv != "test" && billingEnv != "live" {
		return nil, fmt.Errorf("BILLING_ENVIRONMENT must be exactly test or live")
	}
	if !validDeploymentProfile(serverName, billingEnv) {
		return nil, fmt.Errorf("unsupported deployment profile (%s, %s); allowed: telecrypt.io+test, telecrypt.io+live, stage.telecrypt.io+test", serverName, billingEnv)
	}
	synapseAdminURL, err := loadHTTPServiceURL("SYNAPSE_ADMIN_URL")
	if err != nil {
		return nil, err
	}
	masAdminURL, err := loadHTTPServiceURL("MAS_ADMIN_URL")
	if err != nil {
		return nil, err
	}
	dodoBaseURL := "https://test.dodopayments.com"
	if billingEnv == "live" {
		dodoBaseURL = "https://live.dodopayments.com"
	}
	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = DefaultCashierAddr
	} else if err := requireNonEmptyNoWhitespace("LISTEN_ADDR", listenAddr); err != nil {
		return nil, err
	}
	lockFile := os.Getenv("LIFECYCLE_LOCK_FILE")
	if lockFile != "" {
		if err := requireNonEmptyNoWhitespace("LIFECYCLE_LOCK_FILE", lockFile); err != nil {
			return nil, err
		}
	}

	c := &CashierConfig{
		ListenAddr:                listenAddr,
		ServerName:                serverName,
		BillingEnvironment:        billingEnv,
		DodoAPIBaseURL:            dodoBaseURL,
		SynapseAdminURL:           strings.TrimRight(synapseAdminURL, "/"),
		SynapseAdminToken:         os.Getenv("SYNAPSE_ADMIN_TOKEN"),
		MASAdminURL:               strings.TrimRight(masAdminURL, "/"),
		MASAdminClientID:          os.Getenv("MAS_ADMIN_CLIENT_ID"),
		MASAdminClientSecret:      os.Getenv("MAS_ADMIN_CLIENT_SECRET"),
		DodoAPIKey:                os.Getenv("DODO_API_KEY"),
		DodoWebhookSecret:         os.Getenv("DODO_WEBHOOK_SECRET"),
		DodoProductIDTeam:         os.Getenv("DODO_PRODUCT_ID_TEAM"),
		DodoProductIDBusiness:     os.Getenv("DODO_PRODUCT_ID_BUSINESS"),
		DodoProductIDBusinessPlus: os.Getenv("DODO_PRODUCT_ID_BUSINESS_PLUS"),
		DodoProductIDMax:          os.Getenv("DODO_PRODUCT_ID_MAX"),
		ProtectedMXIDs:            loadProtectedMXIDs(serverName),
		LifecycleLockFile:         lockFile,
	}

	required := []envValue{
		{"SYNAPSE_ADMIN_TOKEN", c.SynapseAdminToken},
		{"MAS_ADMIN_CLIENT_ID", c.MASAdminClientID},
		{"MAS_ADMIN_CLIENT_SECRET", c.MASAdminClientSecret},
		{"DODO_API_KEY", c.DodoAPIKey},
		{"DODO_WEBHOOK_SECRET", c.DodoWebhookSecret},
		{"DODO_PRODUCT_ID_TEAM", c.DodoProductIDTeam},
		{"DODO_PRODUCT_ID_BUSINESS", c.DodoProductIDBusiness},
		{"DODO_PRODUCT_ID_BUSINESS_PLUS", c.DodoProductIDBusinessPlus},
		{"DODO_PRODUCT_ID_MAX", c.DodoProductIDMax},
	}
	if err := requireEnvValues(required, "missing required env vars"); err != nil {
		return nil, err
	}
	if !masadmin.ValidULID(c.MASAdminClientID) {
		return nil, fmt.Errorf("MAS_ADMIN_CLIENT_ID must be a canonical 26-character MAS ULID")
	}
	products := map[string]struct{}{
		c.DodoProductIDTeam:         {},
		c.DodoProductIDBusiness:     {},
		c.DodoProductIDBusinessPlus: {},
		c.DodoProductIDMax:          {},
	}
	if len(products) != 4 {
		return nil, fmt.Errorf("Dodo product IDs must be unique")
	}
	if _, err := standardwebhooks.NewWebhook(c.DodoWebhookSecret); err != nil {
		return nil, fmt.Errorf("DODO_WEBHOOK_SECRET must be a valid webhook signing secret")
	}
	return c, nil
}

func LoadJanitor() (*JanitorConfig, error) {
	serverName, err := loadServerName()
	if err != nil {
		return nil, err
	}
	masAdminURL, err := loadHTTPServiceURL("MAS_ADMIN_URL")
	if err != nil {
		return nil, err
	}
	synapseAdminURL, err := loadHTTPServiceURL("SYNAPSE_ADMIN_URL")
	if err != nil {
		return nil, err
	}
	lockFile := os.Getenv("LIFECYCLE_LOCK_FILE")
	if lockFile != "" {
		if err := requireNonEmptyNoWhitespace("LIFECYCLE_LOCK_FILE", lockFile); err != nil {
			return nil, err
		}
	}
	c := &JanitorConfig{
		ServerName:           serverName,
		MASAdminURL:          strings.TrimRight(masAdminURL, "/"),
		MASAdminClientID:     os.Getenv("MAS_ADMIN_CLIENT_ID"),
		MASAdminClientSecret: os.Getenv("MAS_ADMIN_CLIENT_SECRET"),
		SynapseAdminURL:      strings.TrimRight(synapseAdminURL, "/"),
		SynapseAdminToken:    os.Getenv("SYNAPSE_ADMIN_TOKEN"),
		ProtectedMXIDs:       loadProtectedMXIDs(serverName),
		LifecycleLockFile:    lockFile,
		OperatorEmail:        os.Getenv("OPERATOR_EMAIL"),
		SMTPHost:             os.Getenv("SMTP_HOST"),
		SMTPUsername:         os.Getenv("SMTP_USERNAME"),
		SMTPPassword:         os.Getenv("SMTP_PASSWORD"),
		SMTPFrom:             os.Getenv("SMTP_FROM"),
	}
	required := []envValue{
		{"MAS_ADMIN_CLIENT_ID", c.MASAdminClientID},
		{"MAS_ADMIN_CLIENT_SECRET", c.MASAdminClientSecret},
		{"SYNAPSE_ADMIN_TOKEN", c.SynapseAdminToken},
	}
	if err := requireEnvValues(required, "missing required env vars"); err != nil {
		return nil, err
	}
	if !masadmin.ValidULID(c.MASAdminClientID) {
		return nil, fmt.Errorf("MAS_ADMIN_CLIENT_ID must be a canonical 26-character MAS ULID")
	}
	optional := []envValue{
		{"OPERATOR_EMAIL", c.OperatorEmail},
		{"SMTP_HOST", c.SMTPHost},
		{"SMTP_USERNAME", c.SMTPUsername},
		{"SMTP_PASSWORD", c.SMTPPassword},
		{"SMTP_FROM", c.SMTPFrom},
	}
	if err := rejectWhitespace(optional); err != nil {
		return nil, err
	}
	mailConfigured := false
	for _, v := range optional {
		if v.value != "" {
			mailConfigured = true
			break
		}
	}
	if mailConfigured {
		if err := requireEnvValues(optional, "missing required Janitor mail env vars"); err != nil {
			return nil, err
		}
		if c.OperatorEmail, err = parseMailbox("OPERATOR_EMAIL", c.OperatorEmail); err != nil {
			return nil, err
		}
		if c.SMTPFrom, err = parseMailbox("SMTP_FROM", c.SMTPFrom); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// loadProtectedMXIDs parses PROTECTED_LOCALPARTS (the single authoritative list owned by Salt Pillar).
func loadProtectedMXIDs(serverName string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, item := range strings.Split(os.Getenv("PROTECTED_LOCALPARTS"), ",") {
		mxid := strings.TrimSpace(item)
		if mxid == "" {
			continue
		}
		if !strings.HasPrefix(mxid, "@") {
			mxid = "@" + mxid + ":" + serverName
		}
		if _, ok := seen[mxid]; ok {
			continue
		}
		seen[mxid] = struct{}{}
		out = append(out, mxid)
	}
	return out
}

type envValue struct {
	name  string
	value string
}

func validDeploymentProfile(serverName, billingEnv string) bool {
	return (serverName == "telecrypt.io" && (billingEnv == "test" || billingEnv == "live")) ||
		(serverName == "stage.telecrypt.io" && billingEnv == "test")
}

func requireEnvValues(values []envValue, missingPrefix string) error {
	var missing []string
	for _, v := range values {
		if v.value == "" {
			missing = append(missing, v.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s: %s", missingPrefix, strings.Join(missing, ", "))
	}
	return rejectWhitespace(values)
}

func rejectWhitespace(values []envValue) error {
	for _, v := range values {
		if v.value != "" {
			if err := requireNonEmptyNoWhitespace(v.name, v.value); err != nil {
				return err
			}
		}
	}
	return nil
}

func loadServerName() (string, error) {
	serverName := os.Getenv("SERVER_NAME")
	if serverName == "" {
		return "", fmt.Errorf("missing required env var: SERVER_NAME")
	}
	if err := validateServerName(serverName); err != nil {
		return "", err
	}
	return serverName, nil
}

func validateServerName(serverName string) error {
	if len(serverName) == 0 || len(serverName) > 253 || strings.TrimSpace(serverName) != serverName {
		return fmt.Errorf("SERVER_NAME must be a valid hostname")
	}
	for _, label := range strings.Split(serverName, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("SERVER_NAME must be a valid hostname")
		}
		for i := range label {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("SERVER_NAME must be a valid hostname")
			}
		}
	}
	return nil
}

func requireNonEmptyNoWhitespace(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s must be non-empty", name)
	}
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%s must not contain whitespace or control characters", name)
		}
	}
	return nil
}

func parseMailbox(name, value string) (string, error) {
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address == "" {
		return "", fmt.Errorf("%s must be a valid email address", name)
	}
	return address.Address, nil
}

func loadHTTPServiceURL(name string) (string, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return "", fmt.Errorf("missing required env var: %s", name)
	}
	return validateHTTPServiceURL(name, raw)
}

func validateHTTPServiceURL(name, raw string) (string, error) {
	if err := requireNonEmptyNoWhitespace(name, raw); err != nil {
		return "", err
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("%s must be an absolute HTTP or HTTPS URL", name)
	}
	return raw, nil
}
