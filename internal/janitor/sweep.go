// Package janitor implements one scheduled lifecycle-maintenance run with zero custom database.
// Suspension age derives from MAS created_at and locked_at; billing locks are marked by
// Synapse user_type == "billing_locked" so deliberate operator MAS locks are never touched.
package janitor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/httpx"
	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"github.com/TeleCrypt-io/controlplane/internal/synapseadmin"
	"github.com/TeleCrypt-io/controlplane/internal/team"
)

const (
	unpaidLockDelay  = 48 * time.Hour
	removalLockDelay = 90 * 24 * time.Hour
)

type Config struct {
	ServerName        string
	OperatorEmail     string
	ProtectedMXIDs    []string
	LifecycleLockFile string
}

type MASClient interface {
	ListUsers(context.Context) ([]masadmin.User, error)
	GetUserByUsername(context.Context, string) (masadmin.User, error)
	LockUser(context.Context, string) error
	UnlockUser(context.Context, string) error
	DeactivateUser(context.Context, string) error
}

type SynapseClient interface {
	ReadUser(context.Context, string) (synapseadmin.User, error)
	SetUserType(context.Context, string, string) error
	ReadGlobalAccountData(context.Context, string, string) (map[string]any, error)
	ListUsersWithMedia(context.Context) (map[string]int, error)
	DeleteAllMedia(context.Context, string) error
}

type Mailer interface {
	Send(context.Context, string, string, string) error
}

type Sweeper struct {
	mas     MASClient
	synapse SynapseClient
	mailer  Mailer
	cfg     Config
	now     func() time.Time
}

func NewLifecycleSweeper(mas MASClient, synapse SynapseClient, mailer Mailer, cfg Config) *Sweeper {
	return &Sweeper{
		mas:     mas,
		synapse: synapse,
		mailer:  mailer,
		cfg:     cfg,
		now:     time.Now,
	}
}

// Sweep applies due unpaid billing locks (48h), due permanent removals (90d continuous
// billing_locked), purges leftover media owned by deactivated non-protected accounts,
// and sends the rolling 24-hour signup digest when configured.
func (s *Sweeper) Sweep(ctx context.Context) error {
	users, err := s.mas.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("janitor: list users failed: %w", err)
	}
	var failures error
	failures = errors.Join(failures, s.sweepLifecycle(ctx, users))
	if s.cfg.OperatorEmail != "" && s.mailer != nil {
		failures = errors.Join(failures, s.sweepDigest(ctx, users))
	}
	return failures
}

func (s *Sweeper) sweepLifecycle(ctx context.Context, users []masadmin.User) error {
	now := s.now()
	var failures error
	mediaUsers, err := s.synapse.ListUsersWithMedia(ctx)
	if err != nil {
		failures = errors.Join(failures, fmt.Errorf("janitor: list users with media: %w", err))
		mediaUsers = nil
	}
	checkedMXIDs := make(map[string]struct{}, len(users))
	for _, user := range users {
		if ctx.Err() != nil {
			return errors.Join(failures, ctx.Err())
		}
		mxid := s.mxid(user.Username)
		if mxid == "" || slices.Contains(s.cfg.ProtectedMXIDs, mxid) {
			continue
		}
		checkedMXIDs[mxid] = struct{}{}
		hasMedia := mediaUsers[mxid] > 0

		if user.DeactivatedAt != nil {
			if hasMedia {
				failures = errors.Join(failures, s.reconcileUserLocked(ctx, user.Username, mxid, true))
			}
			continue
		}
		synUser, err := s.synapse.ReadUser(ctx, mxid)
		if errors.Is(err, synapseadmin.ErrUserNotFound) {
			continue
		}
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("janitor: read synapse user %s: %w", mxid, err))
			continue
		}
		if synUser.Admin {
			continue
		}
		if synUser.Deactivated {
			if hasMedia {
				failures = errors.Join(failures, s.reconcileUserLocked(ctx, user.Username, mxid, true))
			}
			continue
		}
		if synUser.Erased {
			continue
		}
		needsReconcile := synUser.UserType == team.BillingLockedUserType ||
			(user.LockedAt == nil && !now.Before(user.CreatedAt.Add(unpaidLockDelay)) && isUnpaidFreeUserType(synUser.UserType))
		if needsReconcile {
			failures = errors.Join(failures, s.reconcileUserLocked(ctx, user.Username, mxid, hasMedia))
		}
	}

	// Purge leftover media for any deactivated Synapse account not returned by MAS ListUsers.
	for mxid, count := range mediaUsers {
		if ctx.Err() != nil {
			return errors.Join(failures, ctx.Err())
		}
		if count <= 0 || slices.Contains(s.cfg.ProtectedMXIDs, mxid) {
			continue
		}
		if _, seen := checkedMXIDs[mxid]; seen {
			continue
		}
		synUser, err := s.synapse.ReadUser(ctx, mxid)
		if errors.Is(err, synapseadmin.ErrUserNotFound) {
			continue
		}
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("janitor: read synapse user %s: %w", mxid, err))
			continue
		}
		if !synUser.Deactivated || synUser.Admin {
			continue
		}
		failures = errors.Join(failures, s.purgeDeactivatedMediaLocked(ctx, mxid))
	}
	return failures
}

// reconcileUserLocked acquires the shared Cashier/Janitor lifecycle lock only for eligibility
// re-reads and state transitions, releasing the lock before slow terminal media purging so
// unrelated billing webhooks are never starved.
func (s *Sweeper) reconcileUserLocked(ctx context.Context, username, mxid string, hasOrphanMedia bool) error {
	purgeMedia := false
	err := httpx.WithFileLock(ctx, s.cfg.LifecycleLockFile, func() error {
		user, err := s.mas.GetUserByUsername(ctx, username)
		if errors.Is(err, masadmin.ErrUserNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("janitor: reread mas user %s: %w", mxid, err)
		}
		synUser, err := s.synapse.ReadUser(ctx, mxid)
		if errors.Is(err, synapseadmin.ErrUserNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("janitor: reread synapse user %s: %w", mxid, err)
		}
		if synUser.Admin {
			return nil
		}
		if user.DeactivatedAt != nil || synUser.Deactivated {
			purgeMedia = hasOrphanMedia
			return nil
		}
		if synUser.Erased || synUser.Suspended {
			// Never alter accounts suspended deliberately by an operator for security/abuse.
			return nil
		}

		now := s.now()
		// Case 1: Accounts currently marked billing_locked.
		if synUser.UserType == team.BillingLockedUserType {
			inPaidTeam, err := s.isMutualPaidTeamMember(ctx, mxid)
			if err != nil {
				return fmt.Errorf("janitor: check team %s: %w", mxid, err)
			}
			if inPaidTeam {
				// Unlock MAS before clearing billing_locked; require confirmed unlock (never
				// swallow 404) so an inconclusive lookup preserves the durable retry marker.
				if user.LockedAt != nil {
					if err := s.mas.UnlockUser(ctx, user.ID); err != nil {
						return fmt.Errorf("janitor: unlock %s: %w", mxid, err)
					}
				}
				if err := s.synapse.SetUserType(ctx, mxid, team.UserTypeFree); err != nil {
					return fmt.Errorf("janitor: clear billing_locked %s: %w", mxid, err)
				}
				return nil
			}
			if user.LockedAt != nil && !now.Before(user.LockedAt.Add(removalLockDelay)) {
				// Require confirmed MAS deactivation FIRST so permanent removal is irreversible
				// before any media deletion occurs. Never treat 404 from DeactivateUser as
				// confirmed deactivation without terminal status.
				if err := s.mas.DeactivateUser(ctx, user.ID); err != nil {
					return fmt.Errorf("janitor: deactivate %s: %w", mxid, err)
				}
				purgeMedia = true
				return nil
			}
			// Retry an interrupted MAS lock when billing_locked was set in Synapse but LockedAt is nil.
			if user.LockedAt == nil && !now.Before(user.CreatedAt.Add(unpaidLockDelay)) {
				if err := s.mas.LockUser(ctx, user.ID); err != nil {
					return fmt.Errorf("janitor: lock %s: %w", mxid, err)
				}
			}
			return nil
		}

		// Case 2: 48h unpaid account (not paid owner, not mutual-consent team member) -> billing_locked + MAS lock.
		if user.LockedAt == nil && !now.Before(user.CreatedAt.Add(unpaidLockDelay)) && isUnpaidFreeUserType(synUser.UserType) {
			inPaidTeam, err := s.isMutualPaidTeamMember(ctx, mxid)
			if err != nil {
				return fmt.Errorf("janitor: check team %s: %w", mxid, err)
			}
			if inPaidTeam {
				return nil
			}
			// Mark billing_locked in Synapse first so MAS lock is unambiguously billing-owned.
			if err := s.synapse.SetUserType(ctx, mxid, team.BillingLockedUserType); err != nil {
				return fmt.Errorf("janitor: mark billing_locked %s: %w", mxid, err)
			}
			if err := s.mas.LockUser(ctx, user.ID); err != nil {
				return fmt.Errorf("janitor: lock %s: %w", mxid, err)
			}
		}
		return nil
	})
	if err != nil || !purgeMedia {
		return err
	}
	// Identity is irreversibly deactivated; purge media outside the global webhook lock.
	if err := s.synapse.DeleteAllMedia(ctx, mxid); err != nil {
		return fmt.Errorf("janitor: delete media %s: %w", mxid, err)
	}
	return nil
}

func (s *Sweeper) purgeDeactivatedMediaLocked(ctx context.Context, mxid string) error {
	confirmedDeactivated := false
	err := httpx.WithFileLock(ctx, s.cfg.LifecycleLockFile, func() error {
		synUser, err := s.synapse.ReadUser(ctx, mxid)
		if errors.Is(err, synapseadmin.ErrUserNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("janitor: reread synapse user %s: %w", mxid, err)
		}
		confirmedDeactivated = synUser.Deactivated && !synUser.Admin
		return nil
	})
	if err != nil || !confirmedDeactivated {
		return err
	}
	if err := s.synapse.DeleteAllMedia(ctx, mxid); err != nil {
		return fmt.Errorf("janitor: purge deactivated media %s: %w", mxid, err)
	}
	return nil
}

func (s *Sweeper) isMutualPaidTeamMember(ctx context.Context, memberMXID string) (bool, error) {
	memberData, err := s.synapse.ReadGlobalAccountData(ctx, memberMXID, team.AccountDataType)
	if err != nil {
		return false, err
	}
	ownerMXID, ok := team.OwnerClaimedByMember(memberData, memberMXID, s.cfg.ServerName)
	if !ok {
		return false, nil
	}
	owner, err := s.synapse.ReadUser(ctx, ownerMXID)
	if errors.Is(err, synapseadmin.ErrUserNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if owner.Deactivated || owner.Erased || owner.Suspended {
		return false, nil
	}
	tier, paid := team.PaidTier(owner.UserType)
	if !paid {
		return false, nil
	}
	ownerLocalpart, ok := team.ParseLocalMXID(ownerMXID, s.cfg.ServerName)
	if !ok {
		return false, nil
	}
	masOwner, err := s.mas.GetUserByUsername(ctx, ownerLocalpart)
	if errors.Is(err, masadmin.ErrUserNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if masOwner.LockedAt != nil || masOwner.DeactivatedAt != nil {
		return false, nil
	}
	ownerData, err := s.synapse.ReadGlobalAccountData(ctx, ownerMXID, team.AccountDataType)
	if errors.Is(err, synapseadmin.ErrUserNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return team.MutualMember(memberData, ownerData, memberMXID, ownerMXID, s.cfg.ServerName, tier), nil
}

func isUnpaidFreeUserType(userType string) bool {
	return userType == "" || userType == team.UserTypeFree
}

func (s *Sweeper) mxid(username string) string {
	if !masadmin.ValidMXID(username, s.cfg.ServerName) {
		return ""
	}
	return fmt.Sprintf("@%s:%s", username, s.cfg.ServerName)
}

func (s *Sweeper) sweepDigest(ctx context.Context, users []masadmin.User) error {
	now := s.now()
	var candidates []masadmin.User
	for _, user := range users {
		mxid := s.mxid(user.Username)
		if mxid == "" || slices.Contains(s.cfg.ProtectedMXIDs, mxid) {
			continue
		}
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
		return fmt.Errorf("notification delivery failed: %w", err)
	}
	return nil
}
