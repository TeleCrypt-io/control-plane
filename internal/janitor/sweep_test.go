package janitor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"github.com/TeleCrypt-io/controlplane/internal/synapseadmin"
	"github.com/TeleCrypt-io/controlplane/internal/team"
)

type fakeMAS struct {
	users          []masadmin.User
	liveByName     map[string]masadmin.User
	locked         []string
	unlocked       []string
	deactivated    []string
	failUnlock     error
	failDeactivate error
	events         *[]string
	onGetUser      func(username string)
}

func (f *fakeMAS) ListUsers(context.Context) ([]masadmin.User, error) { return f.users, nil }
func (f *fakeMAS) GetUserByUsername(_ context.Context, username string) (masadmin.User, error) {
	if f.onGetUser != nil {
		f.onGetUser(username)
	}
	if f.liveByName != nil {
		if u, ok := f.liveByName[username]; ok {
			return u, nil
		}
	}
	for _, u := range f.users {
		if u.Username == username {
			return u, nil
		}
	}
	return masadmin.User{}, masadmin.ErrUserNotFound
}
func (f *fakeMAS) LockUser(_ context.Context, id string) error {
	f.locked = append(f.locked, id)
	return nil
}
func (f *fakeMAS) UnlockUser(_ context.Context, id string) error {
	if f.failUnlock != nil {
		return f.failUnlock
	}
	if f.events != nil {
		*f.events = append(*f.events, "mas:unlock:"+id)
	}
	f.unlocked = append(f.unlocked, id)
	return nil
}
func (f *fakeMAS) DeactivateUser(_ context.Context, id string) error {
	if f.failDeactivate != nil {
		return f.failDeactivate
	}
	if f.events != nil {
		*f.events = append(*f.events, "mas:deactivate:"+id)
	}
	f.deactivated = append(f.deactivated, id)
	return nil
}

type fakeSynapse struct {
	users           map[string]synapseadmin.User
	accountData     map[string]map[string]map[string]any
	mediaUsers      map[string]int
	deleted         []string
	failDeleteMedia error
	events          *[]string
}

func (f *fakeSynapse) ReadUser(_ context.Context, mxid string) (synapseadmin.User, error) {
	u, ok := f.users[mxid]
	if !ok {
		return synapseadmin.User{}, synapseadmin.ErrUserNotFound
	}
	return u, nil
}
func (f *fakeSynapse) SetUserType(_ context.Context, mxid, userType string) error {
	if f.events != nil {
		*f.events = append(*f.events, "synapse:set_user_type:"+mxid+":"+userType)
	}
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
func (f *fakeSynapse) ListUsersWithMedia(context.Context) (map[string]int, error) {
	if f.mediaUsers == nil {
		return map[string]int{}, nil
	}
	return f.mediaUsers, nil
}
func (f *fakeSynapse) DeleteAllMedia(_ context.Context, mxid string) error {
	if f.failDeleteMedia != nil {
		return f.failDeleteMedia
	}
	if f.events != nil {
		*f.events = append(*f.events, "synapse:delete_media:"+mxid)
	}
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
	if len(mas.locked) != 1 || mas.locked[0] != "01J00000000000000000000003" || syn.users["@unpaid:stage.telecrypt.io"].UserType != team.BillingLockedUserType {
		t.Fatalf("unexpected locks: locked=%v unpaidType=%q", mas.locked, syn.users["@unpaid:stage.telecrypt.io"].UserType)
	}
	if len(mas.deactivated) != 1 || mas.deactivated[0] != "01J00000000000000000000005" {
		t.Fatalf("unexpected deactivations: %v", mas.deactivated)
	}
	if len(syn.deleted) != 1 || syn.deleted[0] != "@expired:stage.telecrypt.io" {
		t.Fatalf("unexpected media deletions: %v", syn.deleted)
	}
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
	if len(mas.deactivated) != 0 || len(syn.deleted) != 0 {
		t.Fatalf("active paid team member was wrongly deactivated/deleted: deactivated=%v deleted=%v", mas.deactivated, syn.deleted)
	}
	if len(mas.unlocked) != 1 || mas.unlocked[0] != "01J00000000000000000000022" {
		t.Fatalf("expected @recovered unlocked, got %v", mas.unlocked)
	}
	if syn.users["@recovered:stage.telecrypt.io"].UserType != team.UserTypeFree {
		t.Fatalf("@recovered user_type = %q, want free", syn.users["@recovered:stage.telecrypt.io"].UserType)
	}
	if syn.users["@interrupted_joined:stage.telecrypt.io"].UserType != team.UserTypeFree {
		t.Fatalf("@interrupted_joined user_type = %q, want free", syn.users["@interrupted_joined:stage.telecrypt.io"].UserType)
	}
	if len(mas.locked) != 1 || mas.locked[0] != "01J00000000000000000000024" {
		t.Fatalf("expected only @interrupted_unpaid locked, got %v", mas.locked)
	}
}

func TestSweepFailureOrderingPreservesRetryability(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	oldLock := now.Add(-95 * 24 * time.Hour)
	var events []string
	mas := &fakeMAS{
		users: []masadmin.User{
			{ID: "01J00000000000000000000041", Username: "owner", CreatedAt: now.Add(-120 * 24 * time.Hour)},
			{ID: "01J00000000000000000000042", Username: "recovered", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: &oldLock},
			{ID: "01J00000000000000000000043", Username: "expired", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: &oldLock},
		},
		failUnlock: errors.New("temporary mas unlock error"),
		events:     &events,
	}
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			"@owner:stage.telecrypt.io":     {MXID: "@owner:stage.telecrypt.io", UserType: team.UserTypeBusiness},
			"@recovered:stage.telecrypt.io": {MXID: "@recovered:stage.telecrypt.io", UserType: team.BillingLockedUserType},
			"@expired:stage.telecrypt.io":   {MXID: "@expired:stage.telecrypt.io", UserType: team.BillingLockedUserType},
		},
		accountData: map[string]map[string]map[string]any{
			"@owner:stage.telecrypt.io":     {team.AccountDataType: {"members": []any{"@recovered:stage.telecrypt.io"}}},
			"@recovered:stage.telecrypt.io": {team.AccountDataType: {"owner": "@owner:stage.telecrypt.io"}},
		},
		failDeleteMedia: errors.New("temporary synapse media error"),
		events:          &events,
	}
	sw := NewLifecycleSweeper(mas, syn, nil, Config{ServerName: "stage.telecrypt.io"})
	sw.now = func() time.Time { return now }

	if err := sw.Sweep(context.Background()); err == nil {
		t.Fatal("expected errors on first sweep")
	}
	if syn.users["@recovered:stage.telecrypt.io"].UserType != team.BillingLockedUserType {
		t.Fatalf("@recovered user_type cleared before MAS unlock: %q", syn.users["@recovered:stage.telecrypt.io"].UserType)
	}
	// Deactivation must occur before media deletion so Cashier can never resurrect a media-wiped account;
	// on the retry sweep the deactivated-media purge cleans up the remaining media.
	if len(mas.deactivated) != 1 || mas.deactivated[0] != "01J00000000000000000000043" {
		t.Fatalf("@expired was not deactivated irreversibly before media deletion: %v", mas.deactivated)
	}
	deactAt := now
	mas.users[2].DeactivatedAt = &deactAt
	syn.mediaUsers = map[string]int{"@expired:stage.telecrypt.io": 2}

	mas.failUnlock = nil
	syn.failDeleteMedia = nil
	if err := sw.Sweep(context.Background()); err != nil {
		t.Fatalf("second sweep failed: %v", err)
	}
	want := []string{
		"mas:deactivate:01J00000000000000000000043",
		"mas:unlock:01J00000000000000000000042",
		"synapse:set_user_type:@recovered:stage.telecrypt.io:free",
		"synapse:delete_media:@expired:stage.telecrypt.io",
	}
	if !slices.Equal(events, want) {
		t.Fatalf("event order = %v, want %v", events, want)
	}
}

func TestSweepNeverTouchesOperatorSuspendedAccounts(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	oldLock := now.Add(-95 * 24 * time.Hour)
	mas := &fakeMAS{
		users: []masadmin.User{
			{ID: "01J00000000000000000000071", Username: "owner", CreatedAt: now.Add(-120 * 24 * time.Hour)},
			{ID: "01J00000000000000000000072", Username: "abuser", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: &oldLock},
		},
	}
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			"@owner:stage.telecrypt.io":  {MXID: "@owner:stage.telecrypt.io", UserType: team.UserTypeBusiness},
			"@abuser:stage.telecrypt.io": {MXID: "@abuser:stage.telecrypt.io", UserType: team.BillingLockedUserType, Suspended: true},
		},
		accountData: map[string]map[string]map[string]any{
			"@owner:stage.telecrypt.io":  {team.AccountDataType: {"members": []any{"@abuser:stage.telecrypt.io"}}},
			"@abuser:stage.telecrypt.io": {team.AccountDataType: {"owner": "@owner:stage.telecrypt.io"}},
		},
	}
	sw := NewLifecycleSweeper(mas, syn, nil, Config{ServerName: "stage.telecrypt.io"})
	sw.now = func() time.Time { return now }

	if err := sw.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(mas.unlocked) != 0 || len(mas.deactivated) != 0 || len(syn.deleted) != 0 {
		t.Fatalf("operator-suspended account was mutated: unlocked=%v deactivated=%v deleted=%v", mas.unlocked, mas.deactivated, syn.deleted)
	}
}

func TestSweepPurgesOrphanedMediaOfDeactivatedAccounts(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	deact := now.Add(-1 * time.Hour)
	mas := &fakeMAS{
		users: []masadmin.User{
			{ID: "01J00000000000000000000051", Username: "burner", CreatedAt: now.Add(-10 * time.Hour), DeactivatedAt: &deact},
			{ID: "01J00000000000000000000052", Username: "clean", CreatedAt: now.Add(-10 * time.Hour), DeactivatedAt: &deact},
			{ID: "01J00000000000000000000053", Username: "cashier", CreatedAt: now.Add(-10 * time.Hour), DeactivatedAt: &deact},
		},
	}
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			"@burner:stage.telecrypt.io":     {MXID: "@burner:stage.telecrypt.io", Deactivated: true},
			"@clean:stage.telecrypt.io":      {MXID: "@clean:stage.telecrypt.io", Deactivated: true},
			"@cashier:stage.telecrypt.io":    {MXID: "@cashier:stage.telecrypt.io", Deactivated: true},
			"@synonly:stage.telecrypt.io":    {MXID: "@synonly:stage.telecrypt.io", Deactivated: true},
			"@adminuser:stage.telecrypt.io":  {MXID: "@adminuser:stage.telecrypt.io", Admin: true, Deactivated: true},
		},
		mediaUsers: map[string]int{
			"@burner:stage.telecrypt.io":    4,
			"@cashier:stage.telecrypt.io":   2,
			"@synonly:stage.telecrypt.io":   1,
			"@adminuser:stage.telecrypt.io": 1,
		},
	}
	sw := NewLifecycleSweeper(mas, syn, nil, Config{
		ServerName:     "stage.telecrypt.io",
		ProtectedMXIDs: []string{"@cashier:stage.telecrypt.io"},
	})
	sw.now = func() time.Time { return now }

	if err := sw.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	slices.Sort(syn.deleted)
	want := []string{"@burner:stage.telecrypt.io", "@synonly:stage.telecrypt.io"}
	if !slices.Equal(syn.deleted, want) {
		t.Fatalf("deleted media users = %v, want %v", syn.deleted, want)
	}
}

func TestSweepRereadsInsideLockSoConcurrentCashierRecoveryPreventsDeletionAndLocking(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	oldLock := now.Add(-91 * 24 * time.Hour)
	lockPath := filepath.Join(t.TempDir(), "controlplane.lock")
	if err := os.WriteFile(lockPath, nil, 0o444); err != nil {
		t.Fatal(err)
	}

	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			"@recovering90d:stage.telecrypt.io": {MXID: "@recovering90d:stage.telecrypt.io", UserType: team.BillingLockedUserType},
			"@paying48h:stage.telecrypt.io":     {MXID: "@paying48h:stage.telecrypt.io", UserType: team.UserTypeFree},
		},
	}
	mas := &fakeMAS{
		// Initial ListUsers snapshot looks eligible for 90d deletion and 48h lock.
		users: []masadmin.User{
			{ID: "01J00000000000000000000061", Username: "recovering90d", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: &oldLock},
			{ID: "01J00000000000000000000062", Username: "paying48h", CreatedAt: now.Add(-50 * time.Hour)},
		},
		liveByName: map[string]masadmin.User{
			"recovering90d": {ID: "01J00000000000000000000061", Username: "recovering90d", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: nil},
			"paying48h":     {ID: "01J00000000000000000000062", Username: "paying48h", CreatedAt: now.Add(-50 * time.Hour), LockedAt: nil},
		},
		// Simulate Cashier completing recovery right before Janitor acquires the per-user lock.
		onGetUser: func(username string) {
			if username == "recovering90d" {
				syn.users["@recovering90d:stage.telecrypt.io"] = synapseadmin.User{
					MXID: "@recovering90d:stage.telecrypt.io", UserType: team.UserTypeTeam,
				}
			}
			if username == "paying48h" {
				syn.users["@paying48h:stage.telecrypt.io"] = synapseadmin.User{
					MXID: "@paying48h:stage.telecrypt.io", UserType: team.UserTypeTeam,
				}
			}
		},
	}
	sw := NewLifecycleSweeper(mas, syn, nil, Config{
		ServerName:        "stage.telecrypt.io",
		LifecycleLockFile: lockPath,
	})
	sw.now = func() time.Time { return now }

	if err := sw.Sweep(context.Background()); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if len(mas.deactivated) != 0 || len(syn.deleted) != 0 || len(mas.locked) != 0 {
		t.Fatalf("concurrently recovered users were mutated: deactivated=%v deleted=%v locked=%v", mas.deactivated, syn.deleted, mas.locked)
	}
	if syn.users["@recovering90d:stage.telecrypt.io"].UserType != team.UserTypeTeam || syn.users["@paying48h:stage.telecrypt.io"].UserType != team.UserTypeTeam {
		t.Fatalf("recovered paid user_types overwritten: %+v", syn.users)
	}
}

func TestSweepRequiresConfirmedDeactivationAndExcludesSuspendedOwnerAndProtectedDigest(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	oldLock := now.Add(-95 * 24 * time.Hour)
	mas := &fakeMAS{
		users: []masadmin.User{
			{ID: "01J00000000000000000000081", Username: "susowner", CreatedAt: now.Add(-120 * 24 * time.Hour)},
			{ID: "01J00000000000000000000082", Username: "teammate", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: &oldLock},
			{ID: "01J00000000000000000000083", Username: "ambiguous", CreatedAt: now.Add(-120 * 24 * time.Hour), LockedAt: &oldLock},
			{ID: "01J00000000000000000000084", Username: "cashier", CreatedAt: now.Add(-2 * time.Hour)},
		},
		failDeactivate: masadmin.ErrUserNotFound,
	}
	syn := &fakeSynapse{
		users: map[string]synapseadmin.User{
			"@susowner:stage.telecrypt.io":  {MXID: "@susowner:stage.telecrypt.io", UserType: team.UserTypeBusiness, Suspended: true},
			"@teammate:stage.telecrypt.io":  {MXID: "@teammate:stage.telecrypt.io", UserType: team.BillingLockedUserType},
			"@ambiguous:stage.telecrypt.io": {MXID: "@ambiguous:stage.telecrypt.io", UserType: team.BillingLockedUserType},
		},
		accountData: map[string]map[string]map[string]any{
			"@susowner:stage.telecrypt.io": {team.AccountDataType: {"members": []any{"@teammate:stage.telecrypt.io"}}},
			"@teammate:stage.telecrypt.io": {team.AccountDataType: {"owner": "@susowner:stage.telecrypt.io"}},
		},
	}
	mailer := &fakeMailer{}
	sw := NewLifecycleSweeper(mas, syn, mailer, Config{
		ServerName:     "stage.telecrypt.io",
		OperatorEmail:  "ops@telecrypt.io",
		ProtectedMXIDs: []string{"@cashier:stage.telecrypt.io"},
	})
	sw.now = func() time.Time { return now }

	if err := sw.Sweep(context.Background()); err == nil {
		t.Fatal("expected error when DeactivateUser returns ErrUserNotFound")
	}
	// Member of suspended owner must NOT be unlocked, and ambiguous deactivation must NOT wipe media.
	if len(mas.unlocked) != 0 {
		t.Fatalf("member of suspended owner was unlocked: %v", mas.unlocked)
	}
	if len(syn.deleted) != 0 {
		t.Fatalf("media deleted without confirmed deactivation: %v", syn.deleted)
	}
	// Protected account created within 24h must not trigger signup digest.
	if mailer.sent != 0 {
		t.Fatalf("expected 0 digest emails for protected-only signup, got %d", mailer.sent)
	}
}
