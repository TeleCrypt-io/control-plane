package plan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Config is Plan's browser-facing configuration. It deliberately excludes every Dodo,
// Synapse-admin, and database setting.
type Config struct {
	Transport          http.RoundTripper
	BillingEnvironment string
	ServerName         string
	BackendPublicURL   string
	MASInternalURL     string
	PlanPublicURL      string
	MASClientID        string
	MASClientSecret    string
	BillingPortalURL   string
}

var errCashierUnavailable = errors.New("cashier client is not configured")

const (
	planContentSecurityPolicy = "default-src 'self'; base-uri 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'self'; img-src 'self' https://www.telecrypt.io; object-src 'none'; script-src 'self'; style-src 'self'"
)

// Server owns all public Plan routes. Cashier provides billing and team ownership.
type Server struct {
	cfg     Config
	cashier CashierClient
	oidc    *OIDCClient
	session *Session
	mux     *http.ServeMux
}

func NewServer(cfg Config, cashier CashierClient) *Server {
	s := &Server{cfg: cfg, cashier: cashier, session: NewSession(), mux: http.NewServeMux()}
	s.oidc = NewOIDCClient(cfg.BackendPublicURL, cfg.MASInternalURL, cfg.MASClientID, cfg.MASClientSecret, strings.TrimRight(cfg.BackendPublicURL, "/")+"/plan/callback")
	if cfg.Transport != nil {
		s.oidc.httpClient.Transport = cfg.Transport
	}
	s.mux.HandleFunc("GET /plan/overview", s.handlePlan)
	s.mux.HandleFunc("GET /plan/assets/plan.css", s.handlePlanCSS)
	s.mux.HandleFunc("GET /plan/assets/plan.js", s.handlePlanJS)
	s.mux.HandleFunc("GET /plan/login", s.handleLogin)
	s.mux.HandleFunc("POST /plan/logout", s.handleLogout)
	s.mux.HandleFunc("GET /plan/callback", s.handleCallback)
	s.mux.Handle("POST /plan/checkout", s.requireBrowserSession(http.HandlerFunc(s.handleCheckout)))
	s.mux.Handle("POST /plan/members/add", s.requireBrowserSession(http.HandlerFunc(s.handleAddMember)))
	s.mux.Handle("POST /plan/members/leave", s.requireBrowserSession(http.HandlerFunc(s.handleLeaveTeam)))
	s.mux.Handle("POST /plan/members/{mxid}/remove", s.requireBrowserSession(http.HandlerFunc(s.handleRemoveMember)))
	s.mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", planContentSecurityPolicy)
	s.mux.ServeHTTP(w, r)
}

func (s *Server) requireBrowserSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isPlanOrigin(r.Header.Get("Origin")) {
			http.Error(w, "invalid request origin", http.StatusForbidden)
			return
		}
		principal, err := s.sessionPrincipal(w, r)
		if err != nil {
			s.writeSessionError(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalContextKey{}, principal)))
	})
}

func (s *Server) isPlanOrigin(origin string) bool {
	if origin == "" || origin == "null" {
		return false
	}
	planURL, err := url.Parse(s.cfg.PlanPublicURL)
	if err != nil || planURL.Scheme == "" || planURL.Host == "" {
		return false
	}
	originURL, err := url.Parse(origin)
	if err != nil || originURL.Scheme == "" || originURL.Host == "" || originURL.Path != "" || originURL.RawQuery != "" || originURL.Fragment != "" || originURL.User != nil {
		return false
	}
	return originURL.Scheme == planURL.Scheme && originURL.Host == planURL.Host
}

type principalContextKey struct{}

func principalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	return p, ok
}

func (s *Server) client() (CashierClient, error) {
	if s.cashier == nil {
		return nil, errCashierUnavailable
	}
	return s.cashier, nil
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, err := s.sessionPrincipal(w, r)
	mxid := principal.MXID
	if err != nil && !errors.Is(err, errUnauthorized) {
		s.writeSessionError(w, err)
		return
	}
	data := pageData{
		LoggedIn:    err == nil,
		TestMode:    s.cfg.BillingEnvironment == "test",
		MXID:        mxid,
		RegisterURL: strings.TrimRight(s.cfg.BackendPublicURL, "/") + "/register",
	}
	client, err := s.client()
	if err != nil {
		commandUnavailable(w)
		return
	}
	data.Catalog, err = client.Catalog(r.Context())
	if err != nil {
		writeCashierPlanStateError(w, err)
		return
	}
	if data.LoggedIn {
		state, err := client.PlanState(r.Context(), principal)
		if err != nil {
			if !s.rejectRevokedSession(w, r, err) {
				writeCashierPlanStateError(w, err)
			}
			return
		}
		if !validSessionMXID(state.MXID, s.cfg.ServerName) {
			commandUnavailable(w)
			return
		}
		mxid = state.MXID
		data.MXID = mxid
		data.Plan, data.Members = state.Plan, state.Members
		data.BillingRecovery = state.Billing.Ownership == "recovery_conflict"
		if state.Billing.HasBillingAccount {
			data.BillingPortalURL = s.cfg.BillingPortalURL
		}
		if state.Plan == nil {
			for _, tier := range data.Catalog {
				if tier.TierID > 0 {
					data.CheckoutPlans = append(data.CheckoutPlans, tier)
				}
			}
		}
		if state.Plan != nil && state.Plan.BillingOwnerMXID == mxid {
			data.IsBillingOwner = true
			data.MemberExcess = len(state.Members) - state.Plan.MemberLimit
			if state.Plan.HasBillingAccount {
				data.BillingPortalURL = s.cfg.BillingPortalURL
			}
			if !state.Billing.HasManageableSubscription && !state.Plan.HasManageableSubscription {
				for _, tier := range data.Catalog {
					if tier.TierID > 0 {
						data.CheckoutPlans = append(data.CheckoutPlans, tier)
					}
				}
			}
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := planTmpl.Execute(w, data); err != nil {
		logPlanFailure("render plan page", err)
		http.Error(w, "Plan is temporarily unavailable", http.StatusInternalServerError)
	}
}

func (s *Server) handlePlanCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write(planCSS); err != nil {
		logPlanFailure("write plan stylesheet", err)
	}
}

func (s *Server) handlePlanJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write(planJS); err != nil {
		logPlanFailure("write plan JavaScript", err)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	verifier, challenge, err := NewPKCEPair()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	state := uuid.NewString()
	setOAuthCookies(w, state, verifier)
	http.Redirect(w, r, s.oidc.AuthorizeURL(state, challenge), http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	params, err := parseOAuthCallback(r)
	if err != nil {
		if callbackMatchesOAuthState(r) {
			clearOAuthCookies(w)
		}
		http.Error(w, "invalid oauth callback", http.StatusBadRequest)
		return
	}
	state, err := readOAuthCookie(r, oauthStateCookie)
	if err != nil || params.state != state {
		http.Error(w, "invalid oauth state", http.StatusBadRequest)
		return
	}
	// Do not let a stale or malformed callback from another tab erase a newer login attempt.
	// Once the callback proves ownership of the current state cookie, all later failures consume
	// that attempt's transient state.
	clearOAuthCookies(w)
	if params.providerError != "" {
		http.Error(w, "oauth authorization was not completed", http.StatusBadRequest)
		return
	}
	verifier, err := readOAuthCookie(r, oauthPKCECookie)
	if err != nil {
		http.Error(w, "invalid oauth session", http.StatusBadRequest)
		return
	}
	token, err := s.oidc.ExchangeCode(r.Context(), params.code, verifier)
	if err != nil {
		logPlanFailure("exchange OAuth code", err)
		http.Error(w, "login failed", http.StatusBadGateway)
		return
	}
	if err := s.session.Set(w, token); err != nil {
		commandUnavailable(w)
		return
	}
	http.Redirect(w, r, s.cfg.PlanPublicURL, http.StatusFound)
}

// callbackMatchesOAuthState proves ownership before consuming transient cookies on a malformed
// callback. A stale callback from another tab must not erase the newer tab's attempt.
func callbackMatchesOAuthState(r *http.Request) bool {
	current, err := readOAuthCookie(r, oauthStateCookie)
	if err != nil {
		return false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return false
	}
	entries := values["state"]
	return len(entries) == 1 && entries[0] != "" && entries[0] == current
}

type oauthCallbackParams struct {
	state         string
	code          string
	providerError string
}

func parseOAuthCallback(r *http.Request) (oauthCallbackParams, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return oauthCallbackParams{}, err
	}
	allowed := map[string]bool{
		"code": true, "state": true, "error": true, "error_description": true, "error_uri": true,
	}
	for name, entries := range values {
		if !allowed[name] || len(entries) != 1 {
			return oauthCallbackParams{}, errors.New("invalid oauth callback parameters")
		}
		if name != "error_description" && name != "error_uri" && !validOAuthCallbackToken(entries[0]) {
			return oauthCallbackParams{}, errors.New("invalid oauth callback parameter value")
		}
	}
	state, ok := singleOAuthParam(values, "state")
	if !ok || state == "" {
		return oauthCallbackParams{}, errors.New("oauth callback has no unique state")
	}
	providerError, hasError := singleOAuthParam(values, "error")
	if hasError {
		if providerError == "" {
			return oauthCallbackParams{}, errors.New("oauth callback has an empty error")
		}
		if _, hasCode := values["code"]; hasCode {
			return oauthCallbackParams{}, errors.New("oauth callback has both code and error")
		}
		return oauthCallbackParams{state: state, providerError: providerError}, nil
	}
	code, ok := singleOAuthParam(values, "code")
	if !ok || code == "" {
		return oauthCallbackParams{}, errors.New("oauth callback has no unique code")
	}
	if _, present := values["error_description"]; present {
		return oauthCallbackParams{}, errors.New("oauth callback error fields require error")
	}
	if _, present := values["error_uri"]; present {
		return oauthCallbackParams{}, errors.New("oauth callback error fields require error")
	}
	return oauthCallbackParams{state: state, code: code}, nil
}

func validOAuthCallbackToken(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func singleOAuthParam(values url.Values, name string) (string, bool) {
	entries, ok := values[name]
	if !ok || len(entries) != 1 {
		return "", false
	}
	return entries[0], true
}

func (s *Server) command(r *http.Request) (CashierClient, Principal, bool) {
	client, err := s.client()
	if err != nil {
		logPlanFailure("load Cashier client for command", err)
		return nil, Principal{}, false
	}
	p, ok := principalFromContext(r.Context())
	if !ok {
		return nil, Principal{}, false
	}
	return client, p, true
}
func commandUnavailable(w http.ResponseWriter) {
	http.Error(w, "Plan is temporarily unavailable", http.StatusServiceUnavailable)
}

type memberRequest struct {
	MXID string `json:"mxid"`
}

var matrixLocalpart = regexp.MustCompile(`^[0-9a-z=_+\-./]+$`)

const maxMatrixIDBytes = 255

func validateLocalpart(localpart string) bool {
	return matrixLocalpart.MatchString(localpart)
}

func validateLocalMXID(mxid, serverName string) bool {
	if len(mxid) == 0 || len(mxid) > maxMatrixIDBytes || !strings.HasPrefix(mxid, "@") || serverName == "" {
		return false
	}
	parts := strings.SplitN(strings.TrimPrefix(mxid, "@"), ":", 2)
	return len(parts) == 2 && parts[1] == serverName && validateLocalpart(parts[0])
}
func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	client, p, ok := s.command(r)
	if !ok {
		commandUnavailable(w)
		return
	}
	var req memberRequest
	if err := decodePlanJSON(w, r, &req); err != nil || !validateLocalMXID(req.MXID, s.cfg.ServerName) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := client.AttachMember(r.Context(), p, req.MXID); err != nil {
		if !s.rejectRevokedSession(w, r, err) {
			writeCashierActionError(w, err, cashierActionAttach)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	client, p, ok := s.command(r)
	if !ok {
		commandUnavailable(w)
		return
	}
	mxid := r.PathValue("mxid")
	if !validateLocalMXID(mxid, s.cfg.ServerName) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := client.RemoveMember(r.Context(), p, mxid); err != nil {
		if !s.rejectRevokedSession(w, r, err) {
			writeCashierActionError(w, err, cashierActionRemove)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleLeaveTeam lets an attached member request removal of their own membership. Cashier
// verifies membership, enforces the billing-owner rule, and applies the lifecycle transition.
func (s *Server) handleLeaveTeam(w http.ResponseWriter, r *http.Request) {
	client, p, ok := s.command(r)
	if !ok {
		commandUnavailable(w)
		return
	}
	if err := client.LeaveMember(r.Context(), p); err != nil {
		if !s.rejectRevokedSession(w, r, err) {
			writeCashierActionError(w, err, cashierActionLeave)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodePlanJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("request body must contain exactly one JSON value")
		}
		return err
	}
	return nil
}

type cashierAction string

const (
	cashierActionAttach cashierAction = "attach"
	cashierActionRemove cashierAction = "remove"
	cashierActionLeave  cashierAction = "leave"
)

func (action cashierAction) failureMessage() string {
	switch action {
	case cashierActionAttach:
		return "could not attach member"
	case cashierActionRemove:
		return "could not remove member"
	case cashierActionLeave:
		return "could not leave team"
	default:
		return "Plan is temporarily unavailable"
	}
}

// writeCashierActionError keeps private Cashier response bodies at the Plan boundary while
// preserving known business outcomes and genuine server failures.
func writeCashierActionError(w http.ResponseWriter, err error, action cashierAction) {
	logPlanFailure("Cashier action", err)
	fallback := action.failureMessage()
	var cashierErr *CashierError
	if errors.As(err, &cashierErr) {
		if cashierErr.MembershipChanged && cashierErr.StatusCode == http.StatusInternalServerError {
			w.Header().Set(membershipChangedHeader, "true")
			http.Error(w, "Membership changed, but the access update failed. The team view will refresh; check it before retrying.", http.StatusInternalServerError)
			return
		}
		switch cashierErr.StatusCode {
		case http.StatusForbidden:
			http.Error(w, "An active paid plan is required for this action.", http.StatusForbidden)
		case http.StatusNotFound:
			message := "The team or account was not found."
			if action != cashierActionAttach {
				message = "The team or membership was not found."
			}
			http.Error(w, message, http.StatusNotFound)
		case http.StatusConflict:
			if cashierErr.Message == "insufficient_team_storage\n" {
				http.Error(w, "The team does not have enough storage for this account's retained files. Free some space or choose a larger plan.", http.StatusConflict)
				return
			}
			message := "This membership change conflicts with the current team state."
			if action == cashierActionAttach {
				message = "The team is full or the account is already attached."
			} else if action == cashierActionRemove {
				message = "The billing owner cannot be removed from the team."
			} else if action == cashierActionLeave {
				message = "The billing owner cannot leave the team."
			}
			http.Error(w, message, http.StatusConflict)
		case http.StatusGone:
			http.Error(w, "This account is no longer available.", http.StatusGone)
		default:
			if cashierErr.StatusCode >= 500 && cashierErr.StatusCode <= 599 {
				http.Error(w, fallback, cashierErr.StatusCode)
				return
			}
			http.Error(w, fallback, http.StatusBadGateway)
		}
		return
	}
	status := http.StatusBadGateway
	if errors.Is(err, context.DeadlineExceeded) {
		status = http.StatusGatewayTimeout
	}
	http.Error(w, fallback, status)
}

// writeCashierPlanStateError maps the only expected non-success Plan-state result, a removed
// account, to its public status. Other Cashier 4xx responses indicate a broken private call.
func writeCashierPlanStateError(w http.ResponseWriter, err error) {
	logPlanFailure("load Cashier plan state", err)
	var cashierErr *CashierError
	if errors.As(err, &cashierErr) {
		if cashierErr.StatusCode == http.StatusGone {
			http.Error(w, "This account is no longer available.", http.StatusGone)
			return
		}
		if cashierErr.StatusCode >= 500 && cashierErr.StatusCode <= 599 {
			http.Error(w, "Plan is temporarily unavailable", cashierErr.StatusCode)
			return
		}
	}
	status := http.StatusBadGateway
	if errors.Is(err, context.DeadlineExceeded) {
		status = http.StatusGatewayTimeout
	}
	http.Error(w, "Plan is temporarily unavailable", status)
}
func logPlanFailure(operation string, err error) {
	if err == nil {
		return
	}
	slog.Error("plan operation failed", "operation", operation, "error_type", fmt.Sprintf("%T", err))
}

type pageData struct {
	LoggedIn, TestMode bool
	MXID, RegisterURL  string
	Plan               *Plan
	Members            []Member
	CheckoutPlans      []CheckoutPlan
	Catalog            []CheckoutPlan
	BillingPortalURL   string
	IsBillingOwner     bool
	BillingRecovery    bool
	MemberExcess       int
}

func (s *Server) handleCheckout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var request CheckoutRequest
	if err := decodePlanJSON(w, r, &request); err != nil {
		http.Error(w, "invalid checkout request", http.StatusBadRequest)
		return
	}
	principal, _ := principalFromContext(r.Context())
	client, err := s.client()
	if err != nil {
		http.Error(w, "Billing is temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	link, err := client.CreateCheckout(r.Context(), principal, request)
	if err != nil {
		if s.rejectRevokedSession(w, r, err) {
			return
		}
		var upstream *CashierError
		if errors.As(err, &upstream) && (upstream.StatusCode == 400 || upstream.StatusCode == 403 || upstream.StatusCode == 409 || upstream.StatusCode == 410) {
			http.Error(w, "Checkout unavailable for this account or billing details", upstream.StatusCode)
			return
		}
		http.Error(w, "Billing is temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"payment_link": link})
}

func (s *Server) sessionPrincipal(w http.ResponseWriter, r *http.Request) (Principal, error) {
	entry, err := s.session.Get(r)
	if err != nil {
		s.session.Clear(w)
		return Principal{}, errUnauthorized
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if entry.closed {
		s.session.Clear(w)
		return Principal{}, errUnauthorized
	}
	if time.Until(entry.tokens.ExpiresAt) < 30*time.Second {
		tokens, err := s.oidc.Refresh(r.Context(), entry.tokens.RefreshToken)
		if err != nil {
			if errors.Is(err, errUnauthorized) {
				entry.closed = true
				entry.tokens = OIDCTokens{}
				s.session.Remove(r)
				s.session.Clear(w)
			}
			return Principal{}, err
		}
		entry.tokens = tokens
	}
	return Principal{AccessToken: entry.tokens.AccessToken}, nil
}

// Cashier validates the cached access token with MAS on every authenticated operation.
func (s *Server) rejectRevokedSession(w http.ResponseWriter, r *http.Request, err error) bool {
	var upstream *CashierError
	if !errors.As(err, &upstream) || upstream.StatusCode != http.StatusUnauthorized {
		return false
	}
	if entry, lookupErr := s.session.Get(r); lookupErr == nil {
		entry.mu.Lock()
		entry.closed = true
		entry.tokens = OIDCTokens{}
		entry.mu.Unlock()
	}
	s.session.Remove(r)
	s.session.Clear(w)
	if r.Method == http.MethodGet {
		http.Redirect(w, r, s.cfg.PlanPublicURL, http.StatusSeeOther)
	} else {
		http.Error(w, "login required", http.StatusUnauthorized)
	}
	return true
}

func (s *Server) writeSessionError(w http.ResponseWriter, err error) {
	if errors.Is(err, errUnauthorized) {
		http.Error(w, "login required", http.StatusUnauthorized)
		return
	}
	logPlanFailure("validate MAS session", err)
	http.Error(w, "Account service is temporarily unavailable", http.StatusServiceUnavailable)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.isPlanOrigin(r.Header.Get("Origin")) {
		http.Error(w, "invalid request origin", http.StatusForbidden)
		return
	}
	entry, err := s.session.Get(r)
	s.session.Remove(r)
	s.session.Clear(w)
	if err == nil {
		entry.mu.Lock()
		defer entry.mu.Unlock()
		entry.closed = true
		token := entry.tokens.RefreshToken
		entry.tokens = OIDCTokens{}
		if err := s.oidc.Revoke(r.Context(), token); err != nil {
			s.writeSessionError(w, err)
			return
		}
	}
	http.Redirect(w, r, s.cfg.PlanPublicURL, http.StatusSeeOther)
}
