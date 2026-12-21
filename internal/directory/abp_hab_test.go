package directory

import (
	"path/filepath"
	"slices"
	"testing"
)

func seedABPHABFixture(t *testing.T) (*SQLDirectory, int64, int64) {
	t.Helper()
	d := freshSQL(t)
	root := t.TempDir()
	orgID, err := d.CreateOrg("corp", "ABP/HAB test org")
	mustNoErr(t, "create org", err)
	domID, err := d.CreateDomain("corp.test", filepath.Join(root, "corp.test"))
	mustNoErr(t, "create domain", err)
	assigned, err := d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "assign domain", err)
	wantEq(t, "domain assigned to org", assigned, true)

	seedABPUser(t, d, root, "alice@corp.test", "Engineering", "HQ")
	seedABPUser(t, d, root, "bob@corp.test", "Engineering", "HQ")
	seedABPUser(t, d, root, "carol@corp.test", "Security", "Remote")
	engRoomID, err := d.CreateRoom("room-eng@corp.test", "Eng Room", filepath.Join(root, "room-eng"), 8, false)
	mustNoErr(t, "create eng room", err)
	wantEq(t, "eng room id > 0", engRoomID > 0, true)
	engRoomExisted, err := d.SetUserProperties("room-eng@corp.test", map[uint32]string{0x3A18001F: "Engineering", 0x3A19001F: "HQ"})
	mustNoErr(t, "props eng room", err)
	wantEq(t, "eng room existed", engRoomExisted, true)
	secRoomID, err := d.CreateRoom("room-sec@corp.test", "Sec Room", filepath.Join(root, "room-sec"), 4, false)
	mustNoErr(t, "create sec room", err)
	wantEq(t, "sec room id > 0", secRoomID > 0, true)
	secRoomExisted, err := d.SetUserProperties("room-sec@corp.test", map[uint32]string{0x3A18001F: "Security", 0x3A19001F: "Remote"})
	mustNoErr(t, "props sec room", err)
	wantEq(t, "sec room existed", secRoomExisted, true)
	return d, orgID, domID
}

func seedABPUser(t *testing.T, d *SQLDirectory, root, email, dept, office string) {
	t.Helper()
	uid, err := d.CreateUser(email, "StrongPass!123", filepath.Join(root, email))
	mustNoErr(t, "create "+email, err)
	wantEq(t, "created user id > 0 for "+email, uid > 0, true)
	existed, err := d.SetUserProperties(email, map[uint32]string{
		0x3A18001F: dept,
		0x3A19001F: office,
		0x3A17001F: dept + " Specialist",
	})
	mustNoErr(t, "props "+email, err)
	wantEq(t, "user existed for "+email, existed, true)
}

func TestABPSegmentsGALRoomsOABAndFreeBusy(t *testing.T) {
	d, _, domID := seedABPHABFixture(t)
	engID, err := d.CreateAddressBookPolicy(AddressBookPolicyInput{
		Name: "Eng ABP", ScopeType: RuleScopeDomain, ScopeID: domID, Enabled: true,
		GALDepartments: []string{"Engineering"}, RoomDepartments: []string{"Engineering"},
		BlockCrossABPFreeBusy: true,
	})
	mustNoErr(t, "create eng abp", err)
	secID, err := d.CreateAddressBookPolicy(AddressBookPolicyInput{
		Name: "Sec ABP", ScopeType: RuleScopeDomain, ScopeID: domID, Enabled: true,
		GALDepartments: []string{"Security"}, RoomDepartments: []string{"Security"},
		BlockCrossABPFreeBusy: true,
	})
	mustNoErr(t, "create sec abp", err)

	// Domain default Eng ABP applies unless user has an explicit override.
	mustNoErr(t, "set domain default", d.SetDomainDefaultABP(domID, engID))
	mustNoErr(t, "assign carol override", d.AssignUserABP("carol@corp.test", secID))

	assertABPGALVisible(t, d, "alice@corp.test", []string{"alice@corp.test", "bob@corp.test"}, []string{"carol@corp.test"})
	assertABPGALVisible(t, d, "carol@corp.test", []string{"carol@corp.test"}, []string{"alice@corp.test", "bob@corp.test"})
	assertABPRoomsAndOAB(t, d, engID, secID)
	assertABPFreeBusyAndHostile(t, d, domID)
}

func assertABPGALVisible(t *testing.T, d *SQLDirectory, caller string, wantPresent, wantAbsent []string) {
	t.Helper()
	entries, err := d.SearchGAL(caller, "", 50, HideFromGAL)
	mustNoErr(t, "SearchGAL "+caller, err)
	addrs := make([]string, 0, len(entries))
	for _, e := range entries {
		addrs = append(addrs, e.Address)
	}
	for _, addr := range wantPresent {
		if !slices.Contains(addrs, addr) {
			t.Errorf("%s GAL missing %s: %v", caller, addr, addrs)
		}
	}
	for _, addr := range wantAbsent {
		if slices.Contains(addrs, addr) {
			t.Errorf("%s GAL leaked %s: %v", caller, addr, addrs)
		}
	}
}

func assertABPRoomsAndOAB(t *testing.T, d *SQLDirectory, engID, secID int64) {
	t.Helper()
	rooms, err := d.ListRooms("carol@corp.test")
	mustNoErr(t, "ListRooms carol", err)
	if len(rooms) != 1 || rooms[0].Address != "room-sec@corp.test" {
		t.Fatalf("carol rooms = %+v, want only room-sec@corp.test", rooms)
	}
	assertUserOABScope(t, d, "carol@corp.test", secID)
	assertUserOABScope(t, d, "alice@corp.test", engID)
	recs, err := d.ListOABRecordsForScope(RuleScopeABP, secID)
	mustNoErr(t, "ListOABRecordsForScope sec", err)
	for _, r := range recs {
		if r.Address == "alice@corp.test" {
			t.Fatalf("sec ABP OAB leaked alice@corp.test")
		}
	}
}

func assertUserOABScope(t *testing.T, d *SQLDirectory, user string, wantID int64) {
	t.Helper()
	st, sid, ok, err := d.ResolveUserOABScope(user)
	mustNoErr(t, "ResolveUserOABScope "+user, err)
	if !ok || st != RuleScopeABP || sid != wantID {
		t.Fatalf("%s OAB scope = (%q, %d, %v), want (%q, %d, true)", user, st, sid, ok, RuleScopeABP, wantID)
	}
}

func assertABPFreeBusyAndHostile(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	same, err := d.SameScope("alice@corp.test", "carol@corp.test")
	mustNoErr(t, "SameScope cross-abp", err)
	if same {
		t.Fatalf("SameScope allowed cross-ABP users with block_cross_abp_freebusy=true")
	}
	sameEng, err := d.SameScope("alice@corp.test", "bob@corp.test")
	mustNoErr(t, "SameScope same-abp", err)
	if !sameEng {
		t.Fatalf("SameScope denied users inside the same ABP")
	}
	bad := AddressBookPolicyInput{Name: "Bad", ScopeType: RuleScopeDomain, ScopeID: domID, GALFilterExpr: "(department =="}
	if err := ValidateAddressBookPolicy(&bad); err == nil {
		t.Fatalf("ValidateAddressBookPolicy accepted malformed filter expression")
	}
}

func TestHABTreeHierarchyCyclesAndABPFiltering(t *testing.T) {
	d, _, domID := seedABPHABFixture(t)
	rootID, err := d.CreateHABGroup(HABGroupInput{
		ScopeType: RuleScopeDomain, ScopeID: domID, Name: "Corp Root", SeniorityIndex: 100, Enabled: true,
	})
	mustNoErr(t, "create root hab", err)
	engGrpID, err := d.CreateHABGroup(HABGroupInput{
		ScopeType: RuleScopeDomain, ScopeID: domID, ParentID: &rootID, Name: "Engineering",
		AutoDepartment: "Engineering", SeniorityIndex: 80, Enabled: true,
	})
	mustNoErr(t, "create eng hab", err)
	mustNoErr(t, "set members", d.SetHABGroupMembers(engGrpID, []HABMemberInput{
		{Email: "alice@corp.test", SeniorityIndex: 90},
		{Email: "carol@corp.test", SeniorityIndex: 40},
	}))

	// Self-parent and cycle must fail.
	if _, err := d.UpdateHABGroup(rootID, HABGroupInput{
		ScopeType: RuleScopeDomain, ScopeID: domID, ParentID: &engGrpID, Name: "Corp Root", Enabled: true,
	}); err == nil {
		t.Fatalf("UpdateHABGroup accepted cycle")
	}
	mustNoErr(t, "set bob manager", d.SetUserHierarchy("bob@corp.test", "alice@corp.test", 50))
	if err := d.SetUserHierarchy("alice@corp.test", "bob@corp.test", 90); err == nil {
		t.Fatalf("SetUserHierarchy accepted manager cycle")
	}
	meta, ok, err := d.GetUserHABMeta("bob@corp.test")
	mustNoErr(t, "GetUserHABMeta bob", err)
	if !ok || meta.ManagerEmail != "alice@corp.test" || meta.SeniorityIndex != 50 {
		t.Fatalf("bob HAB meta = %+v (ok=%v)", meta, ok)
	}
	secID, err := d.CreateAddressBookPolicy(AddressBookPolicyInput{
		Name: "Sec Only", ScopeType: RuleScopeDomain, ScopeID: domID, Enabled: true,
		GALDepartments: []string{"Security"},
	})
	mustNoErr(t, "create sec abp", err)
	mustNoErr(t, "assign carol", d.AssignUserABP("carol@corp.test", secID))

	tree, err := d.BuildHABTree("carol@corp.test")
	mustNoErr(t, "BuildHABTree carol", err)
	if len(tree.Departments) != 1 || len(tree.Departments[0].Children) != 1 {
		t.Fatalf("unexpected HAB tree shape: %+v", tree.Departments)
	}
	for _, m := range tree.Departments[0].Children[0].Members {
		if m.Email == "alice@corp.test" {
			t.Fatalf("ABP-filtered HAB tree leaked alice@corp.test to carol")
		}
	}
}
