// Package team defines TeleCrypt plan tiers, seat limits, and mutual-consent team rules.
package team

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
)

//go:embed plans.json
var plansCatalogJSON []byte

const (
	// AccountDataType stores mutual-consent team membership in Matrix global account_data.
	// Owners write {"members": ["@bob:domain", ...]}; members write {"owner": "@alice:domain"}.
	AccountDataType = "io.telecrypt.team"

	// CheckoutAccountDataType stores a signed-in owner's pending one-time checkout reference
	// in private Matrix global account_data before opening a static Dodo Payment Link.
	CheckoutAccountDataType = "io.telecrypt.checkout"

	// DodoExternalProvider is the Synapse external_ids auth_provider key used to permanently
	// bind a Dodo subscription ID to its owning Matrix account.
	DodoExternalProvider = "dodo-subscription"

	// BillingLockedUserType distinguishes Cashier/Janitor billing locks from deliberate
	// operator MAS security locks without a custom billing database.
	BillingLockedUserType = "billing_locked"

	UserTypeFree         = "free"
	UserTypeTeam         = "team"
	UserTypeBusiness     = "business"
	UserTypeBusinessPlus = "business_plus"
	UserTypeMax          = "max"
)

// Tier describes one fixed plan's seat limit and shared storage allowance.
type Tier struct {
	UserType     string `json:"key"`
	SeatLimit    int    `json:"seatLimit"`
	StorageBytes int64  `json:"storageBytes"`
}

var paidTiers = loadPaidTiers()

func loadPaidTiers() map[string]Tier {
	var list []Tier
	if err := json.Unmarshal(plansCatalogJSON, &list); err != nil {
		panic("team: invalid embedded plans.json: " + err.Error())
	}
	out := make(map[string]Tier, len(list))
	for _, t := range list {
		out[t.UserType] = t
	}
	return out
}

// PaidTier returns the tier definition when userType is an active paid tier.
func PaidTier(userType string) (Tier, bool) {
	t, ok := paidTiers[userType]
	return t, ok
}

// ValidUserType reports whether userType is one of TeleCrypt's configured Synapse user_types.
func ValidUserType(userType string) bool {
	if userType == UserTypeFree || userType == BillingLockedUserType {
		return true
	}
	_, ok := paidTiers[userType]
	return ok
}

// ParseLocalMXID validates that mxid is a well-formed local Matrix user ID for serverName
// and returns its localpart.
func ParseLocalMXID(mxid, serverName string) (localpart string, ok bool) {
	if serverName == "" || len(mxid) > 255 || !strings.HasPrefix(mxid, "@") {
		return "", false
	}
	local, domain, found := strings.Cut(strings.TrimPrefix(mxid, "@"), ":")
	if !found || local == "" || domain != serverName {
		return "", false
	}
	for i := range local {
		c := local[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '=' || c == '_' || c == '+' || c == '-' || c == '.' || c == '/') {
			return "", false
		}
	}
	return local, true
}

// OwnerClaimedByMember extracts the single valid local owner MXID declared in a member's
// io.telecrypt.team account_data payload.
func OwnerClaimedByMember(accountData map[string]any, memberMXID, serverName string) (string, bool) {
	if accountData == nil {
		return "", false
	}
	raw, ok := accountData["owner"].(string)
	if !ok || raw == "" || raw == memberMXID {
		return "", false
	}
	if _, valid := ParseLocalMXID(raw, serverName); !valid {
		return "", false
	}
	return raw, true
}

// HonoredOwnerSlots returns the deduplicated, ordered list of local member MXIDs listed in an
// owner's io.telecrypt.team account_data, truncated to the tier's non-owner seat capacity
// (SeatLimit - 1, since the owner occupies seat 1).
func HonoredOwnerSlots(ownerAccountData map[string]any, ownerMXID, serverName string, tier Tier) []string {
	if ownerAccountData == nil || tier.SeatLimit <= 1 {
		return nil
	}
	rawList, ok := ownerAccountData["members"].([]any)
	if !ok {
		return nil
	}
	maxMembers := tier.SeatLimit - 1
	slots := make([]string, 0, min(len(rawList), maxMembers))
	for _, entry := range rawList {
		candidate, ok := entry.(string)
		if !ok || candidate == ownerMXID {
			continue
		}
		if _, valid := ParseLocalMXID(candidate, serverName); !valid {
			continue
		}
		if slices.Contains(slots, candidate) {
			continue
		}
		slots = append(slots, candidate)
		if len(slots) == maxMembers {
			break
		}
	}
	return slots
}

// MutualMember reports whether memberMXID is both claiming ownerMXID and included within
// ownerMXID's honored seat slots for tier.
func MutualMember(memberData, ownerData map[string]any, memberMXID, ownerMXID, serverName string, tier Tier) bool {
	claimedOwner, ok := OwnerClaimedByMember(memberData, memberMXID, serverName)
	if !ok || claimedOwner != ownerMXID {
		return false
	}
	return slices.Contains(HonoredOwnerSlots(ownerData, ownerMXID, serverName, tier), memberMXID)
}
