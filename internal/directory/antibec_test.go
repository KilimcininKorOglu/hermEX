package directory

import (
	"errors"
	"testing"
)

func TestAntiBECPolicyHierarchyAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	def, err := d.EffectiveAntiBECPolicy(0, 0)
	if err != nil || !def.ExternalTagEnabled || !def.BECEnabled || def.VIPAction != AntiBECActionTag {
		t.Fatalf("unexpected default Anti-BEC policy: %+v err=%v", def, err)
	}
	assertAntiBECRejectsInvalid(t, d)
	assertAntiBECScopePrecedence(t, d)
}

func assertAntiBECRejectsInvalid(t *testing.T, d *SQLDirectory) {
	t.Helper()
	bad := []AntiBECPolicy{
		{ScopeType: "global", ScopeID: 1, VIPAction: "tag", LookalikeAction: "tag", LookalikeMaxDistance: 1},
		{ScopeType: "domain", ScopeID: 0, VIPAction: "tag", LookalikeAction: "tag", LookalikeMaxDistance: 1},
		{ScopeType: "domain", ScopeID: 1, VIPAction: "drop_all", LookalikeAction: "tag", LookalikeMaxDistance: 1},
		{ScopeType: "domain", ScopeID: 1, VIPAction: "tag", LookalikeAction: "tag", LookalikeMaxDistance: 3},
		{ScopeType: "domain", ScopeID: 1, ExternalSubjectPrefix: "bad\r\nheader", VIPAction: "tag", LookalikeAction: "tag", LookalikeMaxDistance: 1},
		{ScopeType: "domain", ScopeID: 1, Allowlist: []string{"invalid"}, VIPAction: "tag", LookalikeAction: "tag", LookalikeMaxDistance: 1},
	}
	for i := range bad {
		if saved, err := d.SetAntiBECPolicy(bad[i]); !errors.Is(err, ErrInvalidAntiBECPolicy) {
			t.Fatalf("expected ErrInvalidAntiBECPolicy for %+v, got saved=%+v err=%v", bad[i], saved, err)
		}
	}
}

func assertAntiBECScopePrecedence(t *testing.T, d *SQLDirectory) {
	t.Helper()
	orgID, err := d.CreateOrg("AcmeCorp", "Test organization")
	if err != nil {
		t.Fatal(err)
	}
	domID := mustCreateDomain(t, d, t.TempDir(), "bec-dom.test")
	if assigned, aErr := d.AssignDomainToOrg(domID, orgID); aErr != nil || !assigned {
		t.Fatalf("assign domain to org: assigned=%t err=%v", assigned, aErr)
	}
	assertAntiBECOrgPolicy(t, d, domID, orgID)
	assertAntiBECDomainPolicy(t, d, domID, orgID)
}

func assertAntiBECOrgPolicy(t *testing.T, d *SQLDirectory, domID, orgID int64) {
	t.Helper()
	if saved, err := d.SetAntiBECPolicy(AntiBECPolicy{
		ScopeType: AntiBECScopeOrg, ScopeID: orgID, ExternalTagEnabled: true,
		BECEnabled: true, VIPAction: AntiBECActionJunk, LookalikeAction: AntiBECActionTag,
		LookalikeMaxDistance: 1, Allowlist: []string{"*.partner.test"},
	}); err != nil || saved.VIPAction != AntiBECActionJunk {
		t.Fatalf("save org policy: %+v err=%v", saved, err)
	}
	effOrg, err := d.EffectiveAntiBECPolicy(domID, orgID)
	if err != nil || effOrg.VIPAction != AntiBECActionJunk {
		t.Fatalf("expected org policy fallback: %+v err=%v", effOrg, err)
	}
}

func assertAntiBECDomainPolicy(t *testing.T, d *SQLDirectory, domID, orgID int64) {
	t.Helper()
	if saved, err := d.SetAntiBECPolicy(AntiBECPolicy{
		ScopeType: AntiBECScopeDomain, ScopeID: domID, ExternalTagEnabled: true,
		BECEnabled: true, VIPAction: AntiBECActionQuarantine, LookalikeAction: AntiBECActionReject,
		LookalikeMaxDistance: 2,
	}); err != nil || saved.VIPAction != AntiBECActionQuarantine {
		t.Fatalf("save domain policy: %+v err=%v", saved, err)
	}
	effDom, err := d.EffectiveAntiBECPolicy(domID, orgID)
	if err != nil || effDom.VIPAction != AntiBECActionQuarantine || effDom.LookalikeAction != AntiBECActionReject {
		t.Fatalf("expected domain override: %+v err=%v", effDom, err)
	}
	if deleted, dErr := d.DeleteAntiBECPolicy(AntiBECScopeGlobal, 0); dErr == nil || deleted {
		t.Fatalf("global policy delete must fail: deleted=%t err=%v", deleted, dErr)
	}
}

func TestAntiBECVIPsAndEventsFailClosed(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	domA := mustCreateDomain(t, d, t.TempDir(), "vipa.test")
	domB := mustCreateDomain(t, d, t.TempDir(), "vipb.test")
	vGlobal, err := d.CreateAntiBECVIP(AntiBECVIP{ScopeType: AntiBECScopeGlobal, DisplayName: "Global CEO", Email: "ceo@vipa.test", Aliases: []string{"Chief Exec"}})
	if err != nil || vGlobal <= 0 {
		t.Fatalf("create global vip: id=%d err=%v", vGlobal, err)
	}
	vDomA, err := d.CreateAntiBECVIP(AntiBECVIP{ScopeType: AntiBECScopeDomain, ScopeID: domA, DisplayName: "Alice CFO", Email: "cfo@vipa.test"})
	if err != nil || vDomA <= 0 {
		t.Fatalf("create domA vip: id=%d err=%v", vDomA, err)
	}
	effA, err := d.EffectiveAntiBECVIPs(domA, 0)
	if err != nil || len(effA) != 2 {
		t.Fatalf("expected 2 VIPs for domA, got %+v err=%v", effA, err)
	}
	effB, err := d.EffectiveAntiBECVIPs(domB, 0)
	if err != nil || len(effB) != 1 {
		t.Fatalf("expected 1 global VIP for domB, got %+v err=%v", effB, err)
	}
	assertAntiBECEventsScope(t, d, domA, domB)
}

func assertAntiBECEventsScope(t *testing.T, d *SQLDirectory, domA, domB int64) {
	t.Helper()
	if id, err := d.RecordAntiBECEvent(AntiBECEvent{
		DomainID: domA, Recipient: "alice@vipa.test", SenderEmail: "x@evil.test",
		MatchType: "vip_impersonation", ActionTaken: AntiBECActionTag,
	}); err != nil || id <= 0 {
		t.Fatalf("record domA event: id=%d err=%v", id, err)
	}
	if id, err := d.RecordAntiBECEvent(AntiBECEvent{
		DomainID: domB, Recipient: "bob@vipb.test", SenderEmail: "y@evil.test",
		MatchType: "lookalike_domain", ActionTaken: AntiBECActionQuarantine,
	}); err != nil || id <= 0 {
		t.Fatalf("record domB event: id=%d err=%v", id, err)
	}
	empty, err := d.ListAntiBECEvents(AntiBECEventFilter{})
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty scope must fail closed: len=%d err=%v", len(empty), err)
	}
	scoped, err := d.ListAntiBECEvents(AntiBECEventFilter{DomainIDs: []int64{domA}})
	if err != nil || len(scoped) != 1 || scoped[0].DomainID != domA {
		t.Fatalf("scoped events mismatch: %+v err=%v", scoped, err)
	}
}
