// Package janitor implements one scheduled lifecycle-maintenance run. It has no HTTP server.
// Cashier owns entitlement and lifecycle state; Janitor performs the external maintenance work.
package janitor

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/httpdiag"
	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
)

type Config struct {
	ServerName     string
	OperatorEmail  string
	ProtectedMXIDs []string
}

type masAdminClient interface {
	ListUsers(context.Context) ([]masadmin.User, error)
	ListUserEmails(context.Context) ([]masadmin.UserEmail, error)
}

type masRemovalClient interface {
	DeactivateUser(context.Context, string) error
}

type Mailer interface {
	Send(context.Context, string, string, string) error
}

type Sweeper struct {
	mas     masAdminClient
	cashier cashierAPI
	mailer  Mailer
	cfg     Config
}

func NewLifecycleSweeper(mas masAdminClient, cashier cashierAPI, mailer Mailer, cfg Config) *Sweeper {
	return &Sweeper{mas: mas, cashier: cashier, mailer: mailer, cfg: cfg}
}

// Sweep completes pending MAS deactivations and sends the signup digest.
func (s *Sweeper) Sweep(ctx context.Context) error {
	var failures error
	users, err := s.mas.ListUsers(ctx)
	if err != nil {
		failures = errors.Join(failures, httpdiag.WrapCause("janitor: list users failed", err))
	} else {
		failures = errors.Join(failures, s.sweepAuthoritativeLifecycle(ctx, users))
	}
	if err == nil && s.cfg.OperatorEmail != "" {
		emails, emailErr := s.mas.ListUserEmails(ctx)
		if emailErr != nil {
			failures = errors.Join(failures, httpdiag.WrapCause("janitor: list user emails failed", emailErr))
		} else {
			failures = errors.Join(failures, s.sweepDigest(ctx, users, emails))
		}
	}
	return failures
}

func (s *Sweeper) sweepAuthoritativeLifecycle(ctx context.Context, users []masadmin.User) error {
	var failures error
	actions, err := s.cashier.LifecycleActions(ctx)
	if err != nil {
		return errors.Join(failures, httpdiag.WrapCause("janitor: read lifecycle actions", err))
	}
	usersByUsername := make(map[string]masadmin.User, len(users))
	for _, user := range users {
		usersByUsername[user.Username] = user
	}
	for _, action := range actions {
		if ctx.Err() != nil {
			return errors.Join(failures, ctx.Err())
		}
		if err := s.executeLifecycleAction(ctx, action, usersByUsername); err != nil {
			failures = errors.Join(failures, fmt.Errorf("janitor: %s %s: %w", action.Action, action.MXID, err))
		}
	}
	return failures
}

func (s *Sweeper) executeLifecycleAction(ctx context.Context, action LifecycleAction, users map[string]masadmin.User) error {
	if s.protected(action.MXID) {
		return nil
	}
	if action.Action != "finish_removal" {
		return fmt.Errorf("unknown MAS cleanup action %q", action.Action)
	}
	if err := s.finishExternalRemoval(ctx, action.MXID, users); err != nil {
		return err
	}
	_, err := s.cashier.FinishRemoval(ctx, action.MXID)
	return err
}

func (s *Sweeper) finishExternalRemoval(ctx context.Context, mxid string, users map[string]masadmin.User) error {
	remover, ok := s.mas.(masRemovalClient)
	if !ok {
		return errors.New("MAS client does not support account deactivation")
	}
	localpart := strings.TrimPrefix(mxid, "@")
	parts := strings.SplitN(localpart, ":", 2)
	if len(parts) != 2 {
		return fmt.Errorf("janitor: invalid lifecycle MXID %q", mxid)
	}
	user, ok := users[parts[0]]
	if !ok {
		return fmt.Errorf("janitor: MAS user for lifecycle MXID %q is unavailable", mxid)
	}
	if user.DeactivatedAt == nil {
		if err := remover.DeactivateUser(ctx, user.ID); err != nil {
			return httpdiag.WrapCause("janitor: deactivate MAS account", err)
		}
	}
	return nil
}

func (s *Sweeper) mxid(username string) string {
	if !masadmin.ValidMXID(username, s.cfg.ServerName) {
		return ""
	}
	return fmt.Sprintf("@%s:%s", username, s.cfg.ServerName)
}

func (s *Sweeper) sweepDigest(ctx context.Context, users []masadmin.User, emails []masadmin.UserEmail) error {
	if s.cfg.OperatorEmail == "" {
		return nil
	}
	cursor, found, err := s.cashier.JanitorDigestCursor(ctx)
	if err != nil {
		return httpdiag.WrapCause("digest cursor read failed", err)
	}
	if !found {
		cursor = DigestCursor{CreatedAt: time.Unix(0, 0).UTC()}
	} else if !cursor.Valid() {
		return fmt.Errorf("digest cursor is invalid")
	}
	usersByID := make(map[string]masadmin.User, len(users))
	for _, user := range users {
		if !validEventID(user.ID) || user.Username == "" || user.CreatedAt.IsZero() {
			return fmt.Errorf("digest user snapshot is invalid")
		}
		usersByID[user.ID] = user
	}
	after := func(at time.Time, id string) bool {
		return at.After(cursor.CreatedAt) || (at.Equal(cursor.CreatedAt) && id > cursor.EmailID)
	}
	before := func(a, b masadmin.UserEmail) bool {
		return a.CreatedAt.Before(b.CreatedAt) || (a.CreatedAt.Equal(b.CreatedAt) && a.ID < b.ID)
	}
	first := make(map[string]masadmin.UserEmail)
	var high masadmin.UserEmail
	for _, email := range emails {
		if !validEventID(email.ID) || !validEventID(email.UserID) || email.CreatedAt.IsZero() {
			return fmt.Errorf("digest email snapshot is invalid")
		}
		if after(email.CreatedAt, email.ID) {
			if _, ok := usersByID[email.UserID]; !ok {
				return fmt.Errorf("digest snapshots disagree")
			}
			if high.ID == "" || before(high, email) {
				high = email
			}
		}
		if old, ok := first[email.UserID]; !ok || before(email, old) {
			first[email.UserID] = email
		}
	}
	type candidate struct {
		mxid          string
		userCreatedAt time.Time
		email         masadmin.UserEmail
	}
	candidates := make([]candidate, 0)
	for userID, email := range first {
		if !after(email.CreatedAt, email.ID) {
			continue
		}
		user, ok := usersByID[userID]
		if !ok {
			return fmt.Errorf("digest snapshots disagree")
		}
		mxid := s.mxid(user.Username)
		if mxid == "" {
			return fmt.Errorf("digest user identity is invalid")
		}
		candidates = append(candidates, candidate{mxid: mxid, userCreatedAt: user.CreatedAt, email: email})
	}
	if len(candidates) == 0 {
		if high.ID != "" {
			if err := s.cashier.SetJanitorDigestCursor(ctx, DigestCursor{CreatedAt: high.CreatedAt, EmailID: high.ID}); err != nil {
				return httpdiag.WrapCause("digest cursor advance failed", err)
			}
		}
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool { return before(candidates[i].email, candidates[j].email) })
	var body strings.Builder
	fmt.Fprintf(&body, "%d new human sign-up(s) awaiting review:\r\n\r\n", len(candidates))
	for _, candidate := range candidates {
		fmt.Fprintf(&body, "%s  created %s\r\n", candidate.mxid, candidate.userCreatedAt.Format(time.RFC3339))
	}
	if err := s.mailer.Send(ctx, s.cfg.OperatorEmail, fmt.Sprintf("TeleCrypt.io: %d new sign-up(s) awaiting review", len(candidates)), body.String()); err != nil {
		return httpdiag.WrapCause("notification delivery failed", err)
	}
	if high.ID != "" {
		if err := s.cashier.SetJanitorDigestCursor(ctx, DigestCursor{CreatedAt: high.CreatedAt, EmailID: high.ID}); err != nil {
			return httpdiag.WrapCause("digest cursor advance failed", err)
		}
	}
	return nil
}

func validEventID(value string) bool {
	if len(value) != 26 || value[0] > '7' {
		return false
	}
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	for _, r := range value {
		if !strings.ContainsRune(alphabet, r) {
			return false
		}
	}
	return true
}

// Managed identities are configured by exact environment MXID, independent of billing state.
func (s *Sweeper) protected(mxid string) bool {
	if mxid == "@cashier-admin:"+s.cfg.ServerName {
		return true
	}
	for _, protected := range s.cfg.ProtectedMXIDs {
		if mxid == protected {
			return true
		}
	}
	return false
}
