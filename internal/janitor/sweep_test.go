package janitor

import (
	"context"
	"testing"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"github.com/TeleCrypt-io/controlplane/internal/synapseadmin"
	"github.com/TeleCrypt-io/controlplane/internal/team"
)

type fakeMAS struct {
	users       []masadmin.User
	locked      []string
	unlocked    []string
	deactivated []string
}

func (f *fakeMAS) ListUsers(context.Context) ([]masadmin.User, error) { return f.users, nil }
func (f *fakeMAS) LockUser(_ context.Context, id string) error {
	f.locked = append(f.locked, id)
	return nil
}
func (f *fakeMAS) UnlockUser(_ context.Context, id string) error {
	f.unlocked = append(f.unlocked, id)
	return nil
}
func (f *fakeMAS) DeactivateUser(_ context.Context, id string) error {
	f.deactivated = append(f.deactivated, id)
	return nil
}

type fakeSynapse struct {
	users       map[string]synapseadmin.User
	accountData map[string]map[string]map[string]any
	deleted     []string
}

func (f *fakeSynapse) ReadUser(_ context.Context, mxid string) (synapseadmin.User, error) {
	u, ok := f.users[mxid]
	if !ok {
		return synapseadmin.User{}, synapseadmin.ErrUserNotFound
	}
	return u, nil
}
func (f *fakeSynapse) SetUserType(_ context.Context, mxid, userType string) error {
	u := f.users[mxid]
	u.UserType = userType
	f.users[mxid] = u
	return nil
}
func (f *fakeSynapse) ReadGlobalAccountData(_ context.Context, mxid, dataType string) (map[string]any, error) {
	if f.accountData[mxid] == nil {
		return nil, nil
	}
	return f.accountData[mxid][dataType], nil
}
func (f *fakeSynapse) DeleteAllMedia(_ context.Context, mxid string) error {
	f.deleted = append(f.deleted, mxid)
	return nil
}

type fakeMailer struct {
	sent int
}

func (f *fakeMailer) Send(_ context.Context, _, _, _ string) error {
	f.sent++
	return nil
}

func TestSweepLifecycleAndOperatorLockProtection(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	oldLock := now.Add(-91 * 24 * time.Hour)
	mas := &fakeMAS{
		users: []masadmin.User{
			{ID: "01J00000000000000000000001", Username: "owner", CreatedAt: now.Add(-100 * time.Hour)},
			{ID: "01J00000000000000000000002", Username: "member", CreatedAt: now.Add(-100 * time.Hour)},
			{ID: "01J00000000000000000000003", Username: "unpaid", CreatedAt: now.Add(-49 * time.Hour)},
			{ID: "01J00000000000000000000004", Username: "fresh", CreatedAt: now.Add(-2 * time.Hour)},
			{ID: "01J00000000000000000000005", Username: "expired", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: &oldLock},
			{ID: "01J00000000000000000000006", Username: "oplocked", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: &oldLock},
		},
	}
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			"@owner:stage.telecrypt.io":    {MXID: "@owner:stage.telecrypt.io", UserType: team.UserTypeTeam},
			"@member:stage.telecrypt.io":   {MXID: "@member:stage.telecrypt.io", UserType: team.UserTypeFree},
			"@unpaid:stage.telecrypt.io":   {MXID: "@unpaid:stage.telecrypt.io", UserType: team.UserTypeFree},
			"@fresh:stage.telecrypt.io":    {MXID: "@fresh:stage.telecrypt.io", UserType: team.UserTypeFree},
			"@expired:stage.telecrypt.io":  {MXID: "@expired:stage.telecrypt.io", UserType: team.BillingLockedUserType},
			"@oplocked:stage.telecrypt.io": {MXID: "@oplocked:stage.telecrypt.io", UserType: team.UserTypeFree},
		},
		accountData: map[string]map[string]map[string]any{
			"@owner:stage.telecrypt.io":  {team.AccountDataType: {"members": []any{"@member:stage.telecrypt.io"}}},
			"@member:stage.telecrypt.io": {team.AccountDataType: {"owner": "@owner:stage.telecrypt.io"}},
		},
	}
	mailer := &fakeMailer{}
	sw := NewLifecycleSweeper(mas, syn, mailer, Config{
		ServerName:    "stage.telecrypt.io",
		OperatorEmail: "ops@telecrypt.io",
	})
	sw.now = func() time.Time { return now }

	if err := sw.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	// Only @unpaid should be billing_locked + MAS locked (owner is paid, member is mutual-consent, fresh < 48h).
	if len(mas.locked) != 1 || mas.locked[0] != "01J00000000000000000000003" || syn.users["@unpaid:stage.telecrypt.io"].UserType != team.BillingLockedUserType {
		t.Fatalf("unexpected locks: locked=%v unpaidType=%q", mas.locked, syn.users["@unpaid:stage.telecrypt.io"].UserType)
	}
	// Only @expired should be deactivated + media deleted (NOT @oplocked whose user_type != billing_locked!).
	if len(mas.deactivated) != 1 || mas.deactivated[0] != "01J00000000000000000000005" {
		t.Fatalf("unexpected deactivations: %v", mas.deactivated)
	}
	if len(syn.deleted) != 1 || syn.deleted[0] != "@expired:stage.telecrypt.io" {
		t.Fatalf("unexpected media deletions: %v", syn.deleted)
	}
	// @fresh signed up 2h ago -> daily digest sent.
	if mailer.sent != 1 {
		t.Fatalf("expected 1 digest email, got %d", mailer.sent)
	}
}

func TestSweepRecoversBillingLockedTeamMembersAndInterruptedLocks(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	oldLock := now.Add(-95 * 24 * time.Hour)
	mas := &fakeMAS{
		users: []masadmin.User{
			{ID: "01J00000000000000000000021", Username: "owner", CreatedAt: now.Add(-120 * 24 * time.Hour)},
			{ID: "01J00000000000000000000022", Username: "recovered", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: &oldLock},
			{ID: "01J00000000000000000000023", Username: "interrupted_joined", CreatedAt: now.Add(-72 * time.Hour)},
			{ID: "01J00000000000000000000024", Username: "interrupted_unpaid", CreatedAt: now.Add(-72 * time.Hour)},
		},
	}
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			"@owner:stage.telecrypt.io":              {MXID: "@owner:stage.telecrypt.io", UserType: team.UserTypeBusiness},
			"@recovered:stage.telecrypt.io":          {MXID: "@recovered:stage.telecrypt.io", UserType: team.BillingLockedUserType},
			"@interrupted_joined:stage.telecrypt.io": {MXID: "@interrupted_joined:stage.telecrypt.io", UserType: team.BillingLockedUserType},
			"@interrupted_unpaid:stage.telecrypt.io": {MXID: "@interrupted_unpaid:stage.telecrypt.io", UserType: team.BillingLockedUserType},
		},
		accountData: map[string]map[string]map[string]any{
			"@owner:stage.telecrypt.io":              {team.AccountDataType: {"members": []any{"@recovered:stage.telecrypt.io", "@interrupted_joined:stage.telecrypt.io"}}},
			"@recovered:stage.telecrypt.io":          {team.AccountDataType: {"owner": "@owner:stage.telecrypt.io"}},
			"@interrupted_joined:stage.telecrypt.io": {team.AccountDataType: {"owner": "@owner:stage.telecrypt.io"}},
		},
	}
	sw := NewLifecycleSweeper(mas, syn, nil, Config{ServerName: "stage.telecrypt.io"})
	sw.now = func() time.Time { return now }

	if err := sw.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	// @recovered (even past 90d!) must be unlocked and restored to free, NOT deactivated/deleted.
	if len(mas.deactivated) != 0 || len(syn.deleted) != 0 {
		t.Fatalf("active paid team member was wrongly deactivated/deleted: deactivated=%v deleted=%v", mas.deactivated, syn.deleted)
	}
	if len(mas.unlocked) != 1 || mas.unlocked[0] != "01J00000000000000000000022" {
		t.Fatalf("expected @recovered unlocked, got %v", mas.unlocked)
	}
	if syn.users["@recovered:stage.telecrypt.io"].UserType != team.UserTypeFree {
		t.Fatalf("@recovered user_type = %q, want free", syn.users["@recovered:stage.telecrypt.io"].UserType)
	}
	// @interrupted_joined joined a paid team before MAS lock completed -> restored to free, never locked.
	if syn.users["@interrupted_joined:stage.telecrypt.io"].UserType != team.UserTypeFree {
		t.Fatalf("@interrupted_joined user_type = %q, want free", syn.users["@interrupted_joined:stage.telecrypt.io"].UserType)
	}
	// Only @interrupted_unpaid should complete its interrupted MAS lock.
	if len(mas.locked) != 1 || mas.locked[0] != "01J00000000000000000000024" {
		t.Fatalf("expected only @interrupted_unpaid locked, got %v", mas.locked)
	}
}
