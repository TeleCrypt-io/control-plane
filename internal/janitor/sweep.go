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
		failures = errors.Join(failures, s.sweepDigest(ctx, users))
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

// The daily schedule owns delivery. Every run reports all accounts created in the
// last 24 hours, including accounts without any email address.
func (s *Sweeper) sweepDigest(ctx context.Context, users []masadmin.User) error {
	now := time.Now()
	var candidates []masadmin.User
	for _, user := range users {
		if !user.CreatedAt.Before(now.Add(-24*time.Hour)) && !user.CreatedAt.After(now) {
			candidates = append(candidates, user)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].CreatedAt.Before(candidates[j].CreatedAt) })
	var body strings.Builder
	fmt.Fprintf(&body, "%d new sign-up(s) in the last 24 hours:\r\n\r\n", len(candidates))
	for _, user := range candidates {
		fmt.Fprintf(&body, "%s  created %s\r\n", s.mxid(user.Username), user.CreatedAt.Format(time.RFC3339))
	}
	if err := s.mailer.Send(ctx, s.cfg.OperatorEmail, fmt.Sprintf("TeleCrypt.io: %d new sign-up(s)", len(candidates)), body.String()); err != nil {
		return httpdiag.WrapCause("notification delivery failed", err)
	}
	return nil
}

// Managed identities are configured by exact environment MXID, independent of billing state.
func (s *Sweeper) protected(mxid string) bool {
	for _, protected := range s.cfg.ProtectedMXIDs {
		if mxid == protected {
			return true
		}
	}
	return false
}
