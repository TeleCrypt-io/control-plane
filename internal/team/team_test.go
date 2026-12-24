package team

import "testing"

func TestPaidTierAndUserTypes(t *testing.T) {
	for _, tc := range []struct {
		userType string
		seats    int
		bytes    int64
	}{
		{"team", 3, 5_000_000_000},
		{"business", 10, 25_000_000_000},
		{"business_plus", 25, 100_000_000_000},
		{"max", 100, 1_000_000_000_000},
	} {
		tier, ok := PaidTier(tc.userType)
		if !ok || tier.SeatLimit != tc.seats || tier.StorageBytes != tc.bytes {
			t.Fatalf("PaidTier(%q) = %+v, %v", tc.userType, tier, ok)
		}
		if !ValidUserType(tc.userType) {
			t.Fatalf("ValidUserType(%q) = false", tc.userType)
		}
	}
	if _, ok := PaidTier("free"); ok {
		t.Fatal("free must not be a paid tier")
	}
	if _, ok := PaidTier("billing_locked"); ok {
		t.Fatal("billing_locked must not be a paid tier")
	}
	if !ValidUserType("free") || !ValidUserType("billing_locked") || ValidUserType("paid") {
		t.Fatal("unexpected ValidUserType result")
	}
}

func TestMutualMemberAndSeatCap(t *testing.T) {
	tier, _ := PaidTier("team") // 3 seats total => owner + 2 members
	ownerData := map[string]any{
		"members": []any{
			"@alice:telecrypt.io", // self ignored
			"@bob:telecrypt.io",
			"@bob:telecrypt.io", // duplicate ignored
			"@remote:other.example",
			"@carol:telecrypt.io",
			"@dave:telecrypt.io", // exceeds seat cap
		},
	}
	slots := HonoredOwnerSlots(ownerData, "@alice:telecrypt.io", "telecrypt.io", tier)
	if len(slots) != 2 || slots[0] != "@bob:telecrypt.io" || slots[1] != "@carol:telecrypt.io" {
		t.Fatalf("HonoredOwnerSlots = %v", slots)
	}
	if !MutualMember(map[string]any{"owner": "@alice:telecrypt.io"}, ownerData, "@bob:telecrypt.io", "@alice:telecrypt.io", "telecrypt.io", tier) {
		t.Fatal("expected @bob to be mutual member")
	}
	if MutualMember(map[string]any{"owner": "@alice:telecrypt.io"}, ownerData, "@dave:telecrypt.io", "@alice:telecrypt.io", "telecrypt.io", tier) {
		t.Fatal("expected @dave over seat cap to be rejected")
	}
	if MutualMember(map[string]any{"owner": "@other:telecrypt.io"}, ownerData, "@bob:telecrypt.io", "@alice:telecrypt.io", "telecrypt.io", tier) {
		t.Fatal("expected non-mutual owner claim to be rejected")
	}
}
