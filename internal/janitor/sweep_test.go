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
	users []masadmin.User
	calls int
	fail  bool
}

func (m *fakeMAS) ListUsers(context.Context) ([]masadmin.User, error) { return m.users, nil }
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
}

func (c *fakeCashier) LifecycleActions(context.Context) ([]LifecycleAction, error) {
	return c.actions, nil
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

func TestRemovalRetriesDeactivationWithoutWritingCashier(t *testing.T) {
	mas := &fakeMAS{users: []masadmin.User{{ID: "01J00000000000000000000001", Username: "expired", CreatedAt: time.Now()}}, fail: true}
	cashier := &fakeCashier{actions: []LifecycleAction{{MXID: "@expired:test", Action: "finish_removal"}}}
	sweeper := NewLifecycleSweeper(mas, cashier, &fakeMailer{}, Config{ServerName: "test"})
	if sweeper.Sweep(context.Background()) == nil {
		t.Fatal("deactivation failure hidden")
	}
	mas.fail = false
	for range 2 {
		if err := sweeper.Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if mas.calls != 2 || len(cashier.actions) != 1 {
		t.Fatal("deactivation retry or read-only Cashier contract broken")
	}
}
func TestDigestCountsAllRecentAccountsAndRetriesDelivery(t *testing.T) {
	now := time.Now()
	mas := &fakeMAS{users: []masadmin.User{{Username: "email-less", CreatedAt: now}, {Username: "old", CreatedAt: now.Add(-25 * time.Hour)}}}
	mail := &fakeMailer{fail: true}
	sweeper := NewLifecycleSweeper(mas, &fakeCashier{}, mail, Config{ServerName: "test", OperatorEmail: "operator@test"})
	if sweeper.Sweep(context.Background()) == nil {
		t.Fatal("delivery failure hidden")
	}
	mail.fail = false
	if err := sweeper.Sweep(context.Background()); err != nil || !strings.Contains(mail.body, "@email-less:test") || strings.Contains(mail.body, "@old:test") || mail.calls != 2 {
		t.Fatal("wrong digest", err)
	}
}

type missingMAS struct{ fakeMAS }

func (m *missingMAS) DeactivateUser(context.Context, string) error {
	m.calls++
	return masadmin.ErrUserNotFound
}
func TestAlreadyAbsentMASAccountReportsUnresolvedSynapseState(t *testing.T) {
	for _, listed := range []bool{false, true} {
		mas := &missingMAS{}
		if listed {
			mas.users = []masadmin.User{{ID: "gone", Username: "expired"}}
		}
		sweeper := NewLifecycleSweeper(mas, &fakeCashier{actions: []LifecycleAction{{MXID: "@expired:test", Action: "finish_removal"}}}, &fakeMailer{}, Config{ServerName: "test"})
		for range 2 {
			if err := sweeper.Sweep(t.Context()); err == nil || !strings.Contains(err.Error(), "Synapse deactivation is unresolved") {
				t.Fatal(err)
			}
		}
		if !listed && mas.calls != 0 {
			t.Fatal("attempted removal without MAS identity")
		}
	}
}

func TestForeignAndMalformedMXIDsNeverDeactivateMASUser(t *testing.T) {
	for _, mxid := range []string{"@expired:other", "expired:test", "@@expired:test", "@expired:test:other", "@:test", "@expired:test/"} {
		t.Run(mxid, func(t *testing.T) {
			mas := &fakeMAS{users: []masadmin.User{{ID: "id", Username: "expired"}}}
			sweeper := NewLifecycleSweeper(mas, &fakeCashier{}, &fakeMailer{}, Config{ServerName: "test"})
			if err := sweeper.finishExternalRemoval(t.Context(), mxid, map[string]masadmin.User{"expired": mas.users[0]}); err == nil || mas.calls != 0 {
				t.Fatal("invalid identity reached MAS deactivation")
			}
		})
	}
}
