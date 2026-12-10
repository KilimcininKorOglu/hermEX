package directory

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestEgressIPPoolsCRUDAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	assertEgressPoolValidationRejects(t, d)
	p1, p2 := assertEgressPoolLifecycle(t, d)
	assertEgressIPValidationAndCRUD(t, d, p1, p2)
}

func assertEgressPoolValidationRejects(t *testing.T, d *SQLDirectory) {
	t.Helper()
	badPools := []EgressIPPool{
		{Name: "   ", Enabled: true},
		{Name: "bad\nname", Enabled: true},
		{Name: "overflow-missing", OverflowPoolID: int64Ptr(99999), Enabled: true},
	}
	for i := range badPools {
		if id, err := d.CreateEgressIPPool(badPools[i]); err == nil || id != 0 {
			t.Errorf("CreateEgressIPPool(%+v) = (%d, nil), want error", badPools[i], id)
		}
	}
}

func assertEgressPoolLifecycle(t *testing.T, d *SQLDirectory) (int64, int64) {
	t.Helper()
	p1, err := d.CreateEgressIPPool(EgressIPPool{
		Name: "primary-pool", Description: "Main outbound IPs", IsDefault: true, StrictLocal: false, Enabled: true,
	})
	mustNoErr(t, "create primary pool", err)

	p2, err := d.CreateEgressIPPool(EgressIPPool{
		Name: "overflow-pool", Description: "Fallback pool", IsDefault: true, OverflowPoolID: &p1, StrictLocal: true, Enabled: true,
	})
	mustNoErr(t, "create overflow pool", err)

	got1, ok1, err := d.GetEgressIPPool(p1)
	mustNoErr(t, "get pool 1", err)
	wantEq(t, "pool 1 found", ok1, true)
	wantEq(t, "pool 1 lost default flag", got1.Pool.IsDefault, false)

	// Self reference and cycle A -> B -> A must be rejected.
	if found, err := d.UpdateEgressIPPool(EgressIPPool{ID: p1, Name: "primary-pool", OverflowPoolID: &p1, Enabled: true}); err == nil || found {
		t.Fatal("self overflow pool reference succeeded, want error")
	}
	if found, err := d.UpdateEgressIPPool(EgressIPPool{ID: p1, Name: "primary-pool", OverflowPoolID: &p2, Enabled: true}); err == nil || found {
		t.Fatal("cyclic overflow pool reference succeeded, want error")
	}

	deleted, err := d.DeleteEgressIPPool(p1)
	mustNoErr(t, "delete pool 1", err)
	wantEq(t, "pool 1 deleted", deleted, true)

	got2, ok2, err := d.GetEgressIPPool(p2)
	mustNoErr(t, "get pool 2 after delete p1", err)
	wantEq(t, "pool 2 exists", ok2, true)
	if got2.Pool.OverflowPoolID != nil {
		t.Fatalf("pool 2 overflow_pool_id = %v, want nil after deleting target", *got2.Pool.OverflowPoolID)
	}

	// Recreate p1 for remaining tests.
	p1New, err := d.CreateEgressIPPool(EgressIPPool{Name: "dedicated-a", IsDefault: true, Enabled: true})
	mustNoErr(t, "create dedicated-a pool", err)
	return p1New, p2
}

func assertEgressIPValidationAndCRUD(t *testing.T, d *SQLDirectory, p1, p2 int64) {
	t.Helper()
	badIPs := []EgressIP{
		{PoolID: p1, IP: "not-an-ip", Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "0.0.0.0", Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "::", Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "224.0.0.1", Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "198.51.100.10/24", Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "198.51.100.10", HeloName: "barehost", Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "198.51.100.10", HeloName: "198.51.100.10", Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "198.51.100.10", HeloName: "bad\r\n.example.com", Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "198.51.100.10", Weight: 0, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "198.51.100.10", Weight: 100, WarmupProfile: "extreme", WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "198.51.100.10", Weight: 100, WarmupProfile: WarmupProfileCustom, WarmupScheduleJSON: "[0]", WarmupErrorThresholdPct: 25},
		{PoolID: p1, IP: "198.51.100.10", Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 101},
		{PoolID: p1, IP: "198.51.100.10", ServerID: intPtr(77), Weight: 100, WarmupProfile: WarmupProfileStandard, WarmupErrorThresholdPct: 25},
	}
	for i := range badIPs {
		if id, err := d.AddEgressIP(badIPs[i]); err == nil || id != 0 {
			t.Errorf("AddEgressIP bad case %d = (%d, nil), want error", i, id)
		}
	}

	id, err := d.AddEgressIP(EgressIP{
		PoolID: p1, IP: "::ffff:198.51.100.10", HeloName: "MTA1.Example.COM.", PTRHost: "mta1.example.com",
		Weight: 200, Enabled: true, WarmupEnabled: true, WarmupProfile: WarmupProfileCustom,
		WarmupScheduleJSON: "[10, 20, 40]", WarmupHourlyPacing: true, WarmupAutoPause: true, WarmupErrorThresholdPct: 15,
	})
	mustNoErr(t, "add egress IP", err)
	got, ok, err := d.GetEgressIP(id)
	mustNoErr(t, "get egress IP", err)
	wantEq(t, "found IP", ok, true)
	wantEq(t, "normalized IPv4-mapped IP", got.IP, "198.51.100.10")
	wantEq(t, "normalized helo_name", got.HeloName, "mta1.example.com")

	pOK, err := d.SetEgressIPPaused(id, true, "4xx rate exceeded")
	mustNoErr(t, "pause IP", err)
	wantEq(t, "paused updated", pOK, true)
	rOK, err := d.ResetEgressIPWarmup(id)
	mustNoErr(t, "reset warmup", err)
	wantEq(t, "reset updated", rOK, true)
	gotReset, foundReset, err := d.GetEgressIP(id)
	mustNoErr(t, "get after reset", err)
	wantEq(t, "found after reset", foundReset, true)
	wantEq(t, "paused cleared by reset", gotReset.Paused, false)
	if p2 <= 0 {
		t.Fatal("expected valid overflow pool id")
	}
}

func TestEgressAssignmentsPrecedenceCascadesAndServerGuard(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()

	orgID, err := d.CreateOrg("AcmeOrg", "Tenant")
	mustNoErr(t, "create org", err)
	domID, err := d.CreateDomain("acme.test", filepath.Join(root, "acme.test"))
	mustNoErr(t, "create domain", err)
	mustNoErr(t, "assign domain org", func() error {
		okAssign, e := d.AssignDomainToOrg(domID, orgID)
		if e != nil {
			return e
		}
		wantEq(t, "assign domain org ok", okAssign, true)
		return nil
	}())

	if err := d.UpsertServer(Server{ID: 3, Name: "pod3", Enabled: true, Weight: 100}); err != nil {
		t.Fatalf("UpsertServer: %v", err)
	}
	defPool, err := d.CreateEgressIPPool(EgressIPPool{Name: "def-pool", IsDefault: true, Enabled: true})
	mustNoErr(t, "create default pool", err)
	orgPool, err := d.CreateEgressIPPool(EgressIPPool{Name: "org-pool", Enabled: true})
	mustNoErr(t, "create org pool", err)
	domPool, err := d.CreateEgressIPPool(EgressIPPool{Name: "dom-pool", Enabled: true})
	mustNoErr(t, "create dom pool", err)

	srv3 := 3
	defIPID, err := d.AddEgressIP(EgressIP{PoolID: defPool, IP: "198.51.100.1", HeloName: "def.mail.test", ServerID: &srv3, Weight: 100, Enabled: true, WarmupErrorThresholdPct: 25})
	mustNoErr(t, "add def ip", err)
	orgIPID, err := d.AddEgressIP(EgressIP{PoolID: orgPool, IP: "198.51.100.2", HeloName: "org.mail.test", Weight: 100, Enabled: true, WarmupErrorThresholdPct: 25})
	mustNoErr(t, "add org ip", err)
	domIPID, err := d.AddEgressIP(EgressIP{PoolID: domPool, IP: "198.51.100.3", HeloName: "dom.mail.test", Weight: 100, Enabled: true, WarmupErrorThresholdPct: 25})
	mustNoErr(t, "add dom ip", err)
	if defIPID <= 0 || orgIPID <= 0 || domIPID <= 0 {
		t.Fatalf("unexpected IP ids (%d, %d, %d)", defIPID, orgIPID, domIPID)
	}

	// Hostile assignments rejected.
	if err := d.SetEgressPoolAssignment("user", domID, domPool); err == nil {
		t.Fatal("invalid scope_type accepted")
	}
	if err := d.SetEgressPoolAssignment(EgressScopeDomain, domID, 999999); err == nil {
		t.Fatal("unknown pool accepted")
	}

	assertPrecedenceOrder(t, d, domID, orgID, orgPool, domPool)
	assertServerGuardAndPurgeCascades(t, d, domID, orgID, orgPool)
}

func assertPrecedenceOrder(t *testing.T, d *SQLDirectory, domID, orgID, orgPool, domPool int64) {
	t.Helper()
	name, ips, err := d.ResolveDomainEgressIPs("acme.test")
	mustNoErr(t, "resolve default", err)
	wantEq(t, "default pool selected", name, "def-pool")
	wantEq(t, "default ip", ips[0].IP, "198.51.100.1")

	mustNoErr(t, "assign org pool", d.SetEgressPoolAssignment(EgressScopeOrg, orgID, orgPool))
	name, ips, err = d.ResolveDomainEgressIPs("acme.test")
	mustNoErr(t, "resolve org", err)
	wantEq(t, "org pool selected", name, "org-pool")
	wantEq(t, "org ip", ips[0].IP, "198.51.100.2")

	mustNoErr(t, "assign domain pool", d.SetEgressPoolAssignment(EgressScopeDomain, domID, domPool))
	name, ips, err = d.ResolveDomainEgressIPs("acme.test")
	mustNoErr(t, "resolve domain", err)
	wantEq(t, "domain pool selected", name, "dom-pool")
	wantEq(t, "domain ip", ips[0].IP, "198.51.100.3")

	snap, err := d.LoadEgressRuntimeSnapshot()
	mustNoErr(t, "load snapshot", err)
	wantEq(t, "snapshot domain pool", snap.DomainPool["acme.test"], domPool)
	wantEq(t, "snapshot org pool", snap.OrgPool[orgID], orgPool)
	wantEq(t, "snapshot domain org", snap.DomainOrg["acme.test"], orgID)
}

func assertServerGuardAndPurgeCascades(t *testing.T, d *SQLDirectory, domID, orgID, orgPool int64) {
	t.Helper()
	if del, err := d.DeleteServer(3); del || !errors.Is(err, ErrServerInUse) {
		t.Fatalf("DeleteServer(3) = (%v, %v), want ErrServerInUse", del, err)
	}
	mustNoErr(t, "assign org before purge", d.SetEgressPoolAssignment(EgressScopeOrg, orgID, orgPool))
	purged, err := d.PurgeDomain(domID, false)
	mustNoErr(t, "purge domain", err)
	wantEq(t, "domain purged", purged, true)
	domPoolVal, hasDom, err := d.GetEgressPoolAssignment(EgressScopeDomain, domID)
	mustNoErr(t, "get purged domain assign", err)
	wantEq(t, "domain assign cleared", hasDom, false)
	wantEq(t, "domain assign id", domPoolVal, int64(0))

	delOrg, err := d.DeleteOrg(orgID)
	mustNoErr(t, "delete org", err)
	wantEq(t, "org deleted", delOrg, true)
	orgPoolVal, hasOrg, err := d.GetEgressPoolAssignment(EgressScopeOrg, orgID)
	mustNoErr(t, "get deleted org assign", err)
	wantEq(t, "org assign cleared", hasOrg, false)
	wantEq(t, "org assign id", orgPoolVal, int64(0))
}

func TestEgressWarmupQuotaAndOutcome(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)

	now := time.Date(2026, 12, 10, 14, 15, 0, 0, time.UTC)
	// EvaluateWarmupCap verification.
	ip := EgressIP{
		WarmupEnabled: true, WarmupProfile: WarmupProfileCustom,
		WarmupScheduleJSON: "[25, 100]", WarmupStartedAt: now.Unix(),
		WarmupHourlyPacing: true,
	}
	day, dCap, hCap, active := EvaluateWarmupCap(ip, now)
	wantEq(t, "warmup day", day, 1)
	wantEq(t, "warmup dailyCap", dCap, 25)
	wantEq(t, "warmup hourlyCap ceil(25/24)", hCap, 2)
	wantEq(t, "warmup active", active, true)

	// Consume 2 hourly slots -> 3rd triggers hourly defer to 15:00 UTC.
	ok1, slot1, err := d.TryConsumeEgressQuota("198.51.100.55", now, 3, 2)
	mustNoErr(t, "consume 1", err)
	ok2, slot2, err := d.TryConsumeEgressQuota("198.51.100.55", now, 3, 2)
	mustNoErr(t, "consume 2", err)
	ok3, slot3, err := d.TryConsumeEgressQuota("198.51.100.55", now, 3, 2)
	mustNoErr(t, "consume 3", err)
	wantEq(t, "slot 1 allowed", ok1, true)
	wantEq(t, "slot 2 allowed", ok2, true)
	wantEq(t, "slot 1 zero time", slot1.IsZero(), true)
	wantEq(t, "slot 2 zero time", slot2.IsZero(), true)
	wantEq(t, "slot 3 blocked", ok3, false)
	wantEq(t, "hourly defer target", slot3, time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC))

	// Next hour allows 1 more up to daily cap 3, then 5th triggers next UTC day.
	nextHr := now.Add(time.Hour)
	ok4, slot4, err := d.TryConsumeEgressQuota("198.51.100.55", nextHr, 3, 2)
	mustNoErr(t, "consume 4", err)
	ok5, slot5, err := d.TryConsumeEgressQuota("198.51.100.55", nextHr, 3, 2)
	mustNoErr(t, "consume 5", err)
	wantEq(t, "slot 4 allowed", ok4, true)
	wantEq(t, "slot 4 zero time", slot4.IsZero(), true)
	wantEq(t, "slot 5 blocked", ok5, false)
	wantEq(t, "daily defer target", slot5, time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))

	daySent, dayTemp, dayPerm, err := d.RecordEgressOutcome("198.51.100.55", nextHr, -1, true, true)
	mustNoErr(t, "record outcome", err)
	wantEq(t, "daySent", daySent, 2)
	wantEq(t, "dayTemp", dayTemp, 1)
	wantEq(t, "dayPerm", dayPerm, 1)

	usageMap, err := d.GetEgressIPUsageToday(nextHr)
	mustNoErr(t, "get usage today", err)
	wantEq(t, "usage SentToday", usageMap["198.51.100.55"].SentToday, 2)
	wantEq(t, "usage SentHour", usageMap["198.51.100.55"].SentHour, 0)

	mustNoErr(t, "prune future day removes", d.PruneEgressUsage("2026-12-11"))
	usageAfter, err := d.GetEgressIPUsageToday(nextHr)
	mustNoErr(t, "get usage after prune", err)
	wantEq(t, "usage pruned", len(usageAfter), 0)
}

func int64Ptr(v int64) *int64 { return &v }
func intPtr(v int) *int       { return &v }
