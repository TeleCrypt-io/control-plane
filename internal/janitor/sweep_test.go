package janitor

import (
	"context"
	"errors"
	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"strings"
	"testing"
	"time"
)

type fakeMAS struct {
	users  []masadmin.User
	emails []masadmin.UserEmail
	calls  int
	fail   bool
}

func (m *fakeMAS) ListUsers(context.Context) ([]masadmin.User, error)           { return m.users, nil }
func (m *fakeMAS) ListUserEmails(context.Context) ([]masadmin.UserEmail, error) { return m.emails, nil }
func (m *fakeMAS) DeactivateUser(_ context.Context, id string) error {
	m.calls++
	if m.fail {
		return errors.New("deactivation failed")
	}
	for i := range m.users {
		if m.users[i].ID == id {
			now := time.Now()
			m.users[i].DeactivatedAt = &now
		}
	}
	return nil
}

type fakeCashier struct {
	actions []LifecycleAction
	calls   int
	fail    bool
	cursor  DigestCursor
	found   bool
}

func (c *fakeCashier) LifecycleActions(context.Context) ([]LifecycleAction, error) {
	return c.actions, nil
}
func (c *fakeCashier) FinishRemoval(context.Context, string) (bool, error) {
	c.calls++
	if c.fail {
		return false, errors.New("completion failed")
	}
	c.actions = nil
	return true, nil
}
func (c *fakeCashier) JanitorDigestCursor(context.Context) (DigestCursor, bool, error) {
	return c.cursor, c.found, nil
}
func (c *fakeCashier) SetJanitorDigestCursor(_ context.Context, cursor DigestCursor) error {
	c.cursor = cursor
	c.found = true
	return nil
}

type fakeMailer struct {
	subject, body string
	calls         int
	fail          bool
}

func (m *fakeMailer) Send(_ context.Context, _ string, subject, body string) error {
	m.calls++
	if m.fail {
		return errors.New("mail failed")
	}
	m.subject = subject
	m.body = body
	return nil
}

func TestRemovalRetriesDeactivationAndCompletion(t *testing.T) {
	mas := &fakeMAS{users: []masadmin.User{{ID: "01J00000000000000000000001", Username: "expired", CreatedAt: time.Now()}}, fail: true}
	cashier := &fakeCashier{actions: []LifecycleAction{{MXID: "@expired:test", Action: "finish_removal"}}}
	sweeper := NewLifecycleSweeper(mas, cashier, &fakeMailer{}, Config{ServerName: "test"})
	if sweeper.Sweep(context.Background()) == nil || cashier.calls != 0 {
		t.Fatal("deactivation failure must preserve pending completion")
	}
	mas.fail = false
	cashier.fail = true
	if sweeper.Sweep(context.Background()) == nil || mas.calls != 2 {
		t.Fatal("completion failure must be retryable")
	}
	cashier.fail = false
	if err := sweeper.Sweep(context.Background()); err != nil || mas.calls != 2 || len(cashier.actions) != 0 {
		t.Fatalf("retry failed: %v", err)
	}
}
func TestCashierAdminAlwaysProtected(t *testing.T) {
	mas := &fakeMAS{users: []masadmin.User{{ID: "01J00000000000000000000001", Username: "cashier-admin", CreatedAt: time.Now()}}}
	cashier := &fakeCashier{actions: []LifecycleAction{{MXID: "@cashier-admin:test", Action: "finish_removal"}}}
	if err := NewLifecycleSweeper(mas, cashier, &fakeMailer{}, Config{ServerName: "test"}).Sweep(context.Background()); err != nil || mas.calls != 0 || cashier.calls != 0 {
		t.Fatal("Cashier admin was not protected")
	}
}
func TestDigestAdvancesOnlyAfterDelivery(t *testing.T) {
	now := time.Now()
	mas := &fakeMAS{users: []masadmin.User{{ID: "01J00000000000000000000001", Username: "new", CreatedAt: now}}, emails: []masadmin.UserEmail{{ID: "01J00000000000000000000002", UserID: "01J00000000000000000000001", CreatedAt: now}}}
	cashier := &fakeCashier{}
	mail := &fakeMailer{fail: true}
	s := NewLifecycleSweeper(mas, cashier, mail, Config{ServerName: "test", OperatorEmail: "operator@test"})
	if s.Sweep(context.Background()) == nil || cashier.found {
		t.Fatal("failed digest advanced cursor")
	}
	mail.fail = false
	if err := s.Sweep(context.Background()); err != nil || !cashier.found || !strings.Contains(mail.body, "@new:test") {
		t.Fatalf("digest failed: %v", err)
	}
	if err := s.Sweep(context.Background()); err != nil || mail.calls != 2 {
		t.Fatal("digest was repeated")
	}
}
