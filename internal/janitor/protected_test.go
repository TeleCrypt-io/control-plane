package janitor

import (
	"github.com/TeleCrypt-io/controlplane/internal/masadmin"
	"testing"
)

func TestProtectedAccountsSkipSchedulingAndAllQueuedLifecycleActions(t *testing.T) {
	for _, action := range []string{"suspend", "start_removal", "finish_removal"} {
		t.Run(action, func(t *testing.T) {
			protected := "@cashier:stage.telecrypt.io"
			mas := &recoveryMAS{fakeMAS: fakeMAS{users: []masadmin.User{oldUser("cashier"), oldUser("normal")}}, deactivated: map[string]bool{}}
			media := &recoveryMedia{deleted: map[string]bool{}}
			cashier := &recoveryCashier{fakeCashier: fakeCashier{schedule: map[string]bool{protected: true, "@normal:stage.telecrypt.io": true}, actions: []LifecycleAction{{MXID: protected, Action: action}}}}
			sweeper := NewLifecycleSweeper(mas, media, cashier, &fakeMailer{}, nil, Config{ServerName: "stage.telecrypt.io", ProtectedMXIDs: []string{protected}})
			if err := sweeper.Sweep(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(cashier.actions) != 1 || cashier.actions[0].Action != action || len(cashier.suspended) != 1 || cashier.suspended[0] != "@normal:stage.telecrypt.io" || len(cashier.startCalls) != 0 || len(cashier.finishCalls) != 0 || len(mas.deactivated) != 0 || len(media.deleted) != 0 {
				t.Fatalf("protected account changed: %+v %+v %+v", cashier, mas, media)
			}
		})
	}
}
