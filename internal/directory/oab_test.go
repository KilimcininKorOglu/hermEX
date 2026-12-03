package directory

import (
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestOABSettingsValidationAndCRUD(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)

	_, found, err := d.GetOABSettings()
	mustNoErr(t, "GetOABSettings empty", err)
	wantEq(t, "initial found", found, false)

	bad := []OABSettings{
		{Enabled: true, RefreshMinutes: 4, DiffRetention: 7},
		{Enabled: true, RefreshMinutes: 1441, DiffRetention: 7},
		{Enabled: true, RefreshMinutes: 60, DiffRetention: -1},
		{Enabled: true, RefreshMinutes: 60, DiffRetention: 31},
	}
	for i := range bad {
		if err := d.SetOABSettings(bad[i]); err == nil {
			t.Fatalf("SetOABSettings(%+v) succeeded, want validation error", bad[i])
		}
	}

	want := OABSettings{Enabled: false, RefreshMinutes: 15, DiffRetention: 5}
	mustNoErr(t, "SetOABSettings valid", d.SetOABSettings(want))

	got, found, err := d.GetOABSettings()
	mustNoErr(t, "GetOABSettings stored", err)
	wantEq(t, "stored found", found, true)
	wantEq(t, "enabled", got.Enabled, false)
	wantEq(t, "refresh", got.RefreshMinutes, 15)
	wantEq(t, "diff retention", got.DiffRetention, 5)
	if got.UpdatedAt <= 0 {
		t.Fatalf("UpdatedAt = %d, want > 0", got.UpdatedAt)
	}
}

func TestOABTenantScopingAndIsolation(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()

	orgID, dSolo := seedOABScopeFixture(t, d, root)

	st, si, ok, err := d.ResolveUserOABScope("bob@acme-eu.example")
	mustNoErr(t, "ResolveUserOABScope org user", err)
	wantEq(t, "org scope found", ok, true)
	wantEq(t, "org scope type", st, RuleScopeOrg)
	wantEq(t, "org scope id", si, orgID)

	stSolo, siSolo, ok, err := d.ResolveUserOABScope("carol@solo.example")
	mustNoErr(t, "ResolveUserOABScope solo user", err)
	wantEq(t, "solo scope found", ok, true)
	wantEq(t, "solo scope type", stSolo, RuleScopeDomain)
	wantEq(t, "solo scope id", siSolo, dSolo)

	_, _, okGhost, err := d.ResolveUserOABScope("nobody@missing.example")
	mustNoErr(t, "ResolveUserOABScope missing", err)
	wantEq(t, "ghost scope found", okGhost, false)

	orgRecs, err := d.ListOABRecordsForScope(RuleScopeOrg, orgID)
	mustNoErr(t, "ListOABRecordsForScope org", err)
	assertOrgOABRecords(t, orgRecs)

	soloRecs, err := d.ListOABRecordsForScope(RuleScopeDomain, dSolo)
	mustNoErr(t, "ListOABRecordsForScope solo", err)
	wantEq(t, "solo record count", len(soloRecs), 1)
	wantEq(t, "solo record addr", soloRecs[0].Address, "carol@solo.example")
}

func seedOABScopeFixture(t *testing.T, d *SQLDirectory, root string) (orgID, soloDomID int64) {
	t.Helper()
	orgID, err := d.CreateOrg("Acme Corp", "Acme")
	mustNoErr(t, "CreateOrg", err)
	d1 := mustCreateDomain(t, d, root, "acme.example")
	d2 := mustCreateDomain(t, d, root, "acme-eu.example")
	soloDomID = mustCreateDomain(t, d, root, "solo.example")

	mustAssignDomainOrg(t, d, d1, orgID)
	mustAssignDomainOrg(t, d, d2, orgID)

	seedUser(t, d, root, "alice@acme.example", "alice-pw1")
	seedUser(t, d, root, "bob@acme-eu.example", "bob-pw123")
	seedUser(t, d, root, "carol@solo.example", "carol-pw1")
	ok, err := d.SetUserProperties("alice@acme.example", map[uint32]string{
		PropDisplayName:    "Alice Kaya",
		PropGivenName:      "Alice",
		PropSurname:        "Kaya",
		uint32(0x3A17001F): "Lead Engineer",
		PropAttrHiddenMask: "1",
	})
	mustNoErr(t, "SetUserProperties alice", err)
	wantEq(t, "alice props updated", ok, true)
	mustNoErr(t, "CreateAlias alice", d.CreateAlias("info@acme.example", "alice@acme.example"))
	if _, err := d.CreateMList("eng@acme.example", 0, 1); err != nil {
		t.Fatalf("CreateMList: %v", err)
	}
	if ok, err := d.SetMListOwner("eng@acme.example", "alice@acme.example"); err != nil || !ok {
		t.Fatalf("SetMListOwner: ok=%v err=%v", ok, err)
	}
	if _, err := d.CreateContact("vendor@external.example", "Vendor Support", "acme-eu.example"); err != nil {
		t.Fatalf("CreateContact: %v", err)
	}
	if _, err := d.CreateRoom("boardroom@acme.example", "Boardroom", root+"/room", 12, false); err != nil {
		t.Fatalf("CreateRoom: %v", err)
	}
	scopes, err := d.ListOABTenantScopes()
	mustNoErr(t, "ListOABTenantScopes", err)
	wantEq(t, "scope count", len(scopes), 2)
	return orgID, soloDomID
}

func mustAssignDomainOrg(t *testing.T, d *SQLDirectory, domID, orgID int64) {
	t.Helper()
	if ok, err := d.AssignDomainToOrg(domID, orgID); err != nil || !ok {
		t.Fatalf("AssignDomainToOrg dom=%d org=%d: ok=%v err=%v", domID, orgID, ok, err)
	}
}

func assertOrgOABRecords(t *testing.T, orgRecs []OABRecord) {
	t.Helper()
	orgAddrs := make([]string, 0, len(orgRecs))
	var aliceRec, engRec OABRecord
	for i := range orgRecs {
		orgAddrs = append(orgAddrs, orgRecs[i].Address)
		if orgRecs[i].Address == "alice@acme.example" {
			aliceRec = orgRecs[i]
		}
		if orgRecs[i].Address == "eng@acme.example" {
			engRec = orgRecs[i]
		}
	}
	if slices.Contains(orgAddrs, "carol@solo.example") {
		t.Fatalf("cross-tenant leak: org records contained carol@solo.example: %v", orgAddrs)
	}
	for _, want := range []string{"bob@acme-eu.example", "vendor@external.example", "boardroom@acme.example"} {
		if !slices.Contains(orgAddrs, want) {
			t.Fatalf("missing expected org GAL record %s in %v", want, orgAddrs)
		}
	}
	wantEq(t, "alice display name", aliceRec.DisplayName, "Alice Kaya")
	wantEq(t, "alice hidden mask", aliceRec.HiddenFrom, HideFromGAL)
	wantEq(t, "alice title prop", aliceRec.Props[0x3A17001F], "Lead Engineer")
	if !slices.Contains(aliceRec.Aliases, "info@acme.example") {
		t.Fatalf("alice aliases = %v, want info@acme.example", aliceRec.Aliases)
	}
	wantEq(t, "mlist owner", engRec.Owner, "alice@acme.example")
}

func TestOABTenantStateAndCascadeCleanup(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()

	orgID, err := d.CreateOrg("Tenant Org", "OAB org")
	mustNoErr(t, "CreateOrg", err)
	domID := mustCreateDomain(t, d, root, "solo-cascade.example")

	const workers = 6
	guids := make([]string, workers)
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := d.EnsureOABTenant(RuleScopeOrg, orgID)
			guids[idx] = st.OABGUID
			errs[idx] = err
		}(i)
	}
	wg.Wait()
	for i := range workers {
		mustNoErr(t, "concurrent EnsureOABTenant", errs[i])
		if guids[i] == "" || guids[i] != guids[0] {
			t.Fatalf("EnsureOABTenant mismatch: guids[%d]=%q guids[0]=%q", i, guids[i], guids[0])
		}
	}

	domTenant, err := d.EnsureOABTenant(RuleScopeDomain, domID)
	mustNoErr(t, "EnsureOABTenant domain", err)
	oal, err := d.EnsureOABOAL(domTenant.OABGUID, "gal")
	mustNoErr(t, "EnsureOABOAL", err)
	oal.Seq = 3
	oal.RecordCount = 12
	oal.ContentHash = strings.Repeat("a", 64)
	oal.FullSize = 2048
	oal.UncompressedSize = 4096
	oal.DiffCount = 2
	oal.UpdatedAt = 1700000000
	mustNoErr(t, "SaveOABOAL", d.SaveOABOAL(oal))
	mustNoErr(t, "UpdateOABTenantBuild", d.UpdateOABTenantBuild(domTenant.OABGUID, 1700000000, ""))

	byGUID, ok, err := d.GetOABTenantByGUID(domTenant.OABGUID)
	mustNoErr(t, "GetOABTenantByGUID", err)
	wantEq(t, "byGUID ok", ok, true)
	wantEq(t, "byGUID last built", byGUID.LastBuiltAt, int64(1700000000))
	wantEq(t, "byGUID oal count", len(byGUID.OALs), 1)
	wantEq(t, "byGUID oal seq", byGUID.OALs[0].Seq, 3)

	orgOAL, err := d.EnsureOABOAL(guids[0], "gal")
	mustNoErr(t, "EnsureOABOAL org", err)
	if orgOAL.OALGUID == "" || orgOAL.OALGUID == oal.OALGUID {
		t.Fatalf("unexpected org OALGUID %q", orgOAL.OALGUID)
	}

	deleted, err := d.DeleteOrg(orgID)
	mustNoErr(t, "DeleteOrg", err)
	wantEq(t, "DeleteOrg ok", deleted, true)
	_, ok, err = d.GetOABTenantByGUID(guids[0])
	mustNoErr(t, "GetOABTenantByGUID after DeleteOrg", err)
	wantEq(t, "org tenant purged", ok, false)

	purged, err := d.PurgeDomain(domID, true)
	mustNoErr(t, "PurgeDomain", err)
	wantEq(t, "PurgeDomain ok", purged, true)
	_, ok, err = d.GetOABTenantByGUID(domTenant.OABGUID)
	mustNoErr(t, "GetOABTenantByGUID after PurgeDomain", err)
	wantEq(t, "domain tenant purged", ok, false)
}
