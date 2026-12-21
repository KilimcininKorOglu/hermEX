package objectstore

import (
	"testing"

	"hermex/internal/mapi"
)

func TestAutoMapEligibleAndOptOut(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)

	if err := st.SetStoreOwners([]string{"owner@hermex.test"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDelegates([]string{"del@hermex.test"}); err != nil {
		t.Fatal(err)
	}
	if err := st.ModifyPermissions(int64(mapi.PrivateFIDInbox), false, []PermissionChange{
		{Op: PermAdd, Username: "aclonly@hermex.test", Rights: mapi.RightsReviewer},
	}); err != nil {
		t.Fatal(err)
	}

	assertAutoMapState(t, st, "owner@hermex.test", true, true)
	assertAutoMapState(t, st, "DEL@hermex.test", true, true)
	assertAutoMapState(t, st, "aclonly@hermex.test", false, false)
	assertAutoMapState(t, st, "stranger@hermex.test", false, false)

	disabled := false
	if err := st.SetDelegateSettings(DelegateSettings{
		DeliverMeetingRequests: DeliverDelegatesAndMe,
		Flags: map[string]DelegateFlags{
			"del@hermex.test":   {AutoMap: &disabled},
			"owner@hermex.test": {AutoMap: &disabled},
		},
	}); err != nil {
		t.Fatal(err)
	}
	assertAutoMapState(t, st, "del@hermex.test", true, false)
	assertAutoMapState(t, st, "owner@hermex.test", true, false)
}

func assertAutoMapState(t *testing.T, st *Store, addr string, wantEligible, wantAutoMap bool) {
	t.Helper()
	eligible, autoMap, err := st.AutoMapEligible(addr)
	if err != nil {
		t.Fatalf("AutoMapEligible(%q): %v", addr, err)
	}
	if eligible != wantEligible || autoMap != wantAutoMap {
		t.Fatalf("AutoMapEligible(%q) = (eligible=%t, autoMap=%t), want (%t, %t)", addr, eligible, autoMap, wantEligible, wantAutoMap)
	}
}
