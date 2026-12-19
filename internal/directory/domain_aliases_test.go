package directory

import (
	"slices"
	"strings"
	"testing"
)

func seedAliasWorld(t *testing.T, d *SQLDirectory) (int64, int64, int64) {
	t.Helper()
	domID, err := d.CreateDomain("primary.test", t.TempDir())
	mustNoErr(t, "CreateDomain primary.test", err)
	updated, err := d.UpdateDomain(domID, DomainUpdate{PlusAddressing: true})
	mustNoErr(t, "UpdateDomain primary.test", err)
	if !updated {
		t.Fatal("UpdateDomain returned false")
	}
	mustNoErr(t, "SetDomainAVScan", d.SetDomainAVScan("primary.test", true, true))
	th := 7
	mustNoErr(t, "SetDomainSpamThreshold", d.SetDomainSpamThreshold("primary.test", &th))
	mustNoErr(t, "SetSplitRelayHost", d.SetSplitRelayHost("primary.test", "legacy.primary.test"))
	mustNoErr(t, "SetDomainBranding", d.SetDomainBranding("primary.test", DomainBranding{AppName: "Primary Mail"}))
	mustNoErr(t, "SetDomainNameTemplates", d.SetDomainNameTemplates("primary.test", "{name}", "{name} ({company})"))
	mustNoErr(t, "SetSMTPGateway", d.SetSMTPGateway("primary.test", SMTPGateway{Enabled: true, Host: "relay.primary.test", Port: 587, Encryption: GatewaySTARTTLS}))

	userDir := t.TempDir()
	uid, err := d.CreateUser("alice@primary.test", "StrongPass123!", userDir)
	mustNoErr(t, "CreateUser alice", err)
	mustNoErr(t, "CreateAlias support", d.CreateAlias("support@primary.test", "alice@primary.test"))
	fwdOK, err := d.SetForward("alice@primary.test", ForwardCC, "ext@example.org")
	mustNoErr(t, "SetForward", err)
	if !fwdOK {
		t.Fatal("SetForward returned false")
	}
	mustNoErr(t, "SetDomainCatchAll", d.SetDomainCatchAll("primary.test", "alice@primary.test"))
	listID, err := d.CreateMList("team@primary.test", MListTypeNormal, mlistPrivDomain)
	mustNoErr(t, "CreateMList team", err)
	if listID <= 0 {
		t.Fatalf("CreateMList returned invalid id %d", listID)
	}
	setOK, err := d.SetMembers("team@primary.test", []string{"alice@primary.test"})
	mustNoErr(t, "SetMembers team", err)
	if !setOK {
		t.Fatal("SetMembers returned false")
	}

	aliasID, err := d.CreateDomainAlias("mirror.test", domID, true, true, true, true)
	mustNoErr(t, "CreateDomainAlias mirror.test", err)
	return domID, uid, aliasID
}

func TestDomainAliasCRUDAndCollisions(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "EnsureSchema", d.EnsureSchema())
	cleanTables(t, db)
	domID, _, aliasID := seedAliasWorld(t, d)

	if _, err := d.CreateDomain("mirror.test", t.TempDir()); err == nil {
		t.Fatal("CreateDomain allowed name already used as domain alias")
	}
	if _, err := d.CreateDomainAlias("primary.test", domID, true, false, false, false); err == nil {
		t.Fatal("CreateDomainAlias allowed existing primary domain")
	}
	if _, err := d.CreateDomainAlias("mirror.test", domID, true, false, false, false); err == nil {
		t.Fatal("CreateDomainAlias allowed duplicate alias domain")
	}
	if _, err := d.CreateDomainAlias("chain.test", aliasID+999, true, false, false, false); err == nil {
		t.Fatal("CreateDomainAlias allowed nonexistent target domain")
	}
	assertAliasLookupAndLists(t, d, domID, aliasID)
}

func assertAliasLookupAndLists(t *testing.T, d *SQLDirectory, domID, aliasID int64) {
	t.Helper()
	got, ok, err := d.GetDomainAliasByName("MIRROR.TEST")
	mustNoErr(t, "GetDomainAliasByName", err)
	if !ok || got.ID != aliasID || got.TargetDomainID != domID || !got.AllowSendAs {
		t.Fatalf("GetDomainAliasByName = (%+v, %v)", got, ok)
	}
	all, err := d.ListDomainAliases()
	mustNoErr(t, "ListDomainAliases", err)
	forDom, err := d.ListDomainAliasesForDomain(domID)
	mustNoErr(t, "ListDomainAliasesForDomain", err)
	if len(all) != 1 || len(forDom) != 1 {
		t.Fatalf("unexpected list counts: all=%d forDom=%d", len(all), len(forDom))
	}
}

func TestDomainAliasAuthResolutionAndInheritance(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "EnsureSchema", d.EnsureSchema())
	cleanTables(t, db)
	domID, uid, aliasID := seedAliasWorld(t, d)

	assertAliasMailAndAuth(t, d, uid, aliasID)
	assertAliasDomainPolicyInheritance(t, d, domID)
	assertAliasSuspendAndDeleteDKIM(t, d, domID, aliasID)
}

func assertAliasMailAndAuth(t *testing.T, d *SQLDirectory, uid, aliasID int64) {
	t.Helper()
	assertAliasLoginAndPrivileges(t, d, uid)
	assertAliasRoutingAndLists(t, d)
	assertAliasSendAsToggle(t, d, aliasID)
}

func assertAliasLoginAndPrivileges(t *testing.T, d *SQLDirectory, uid int64) {
	t.Helper()
	if _, ok := d.Authenticate("alice@mirror.test", "StrongPass123!"); !ok {
		t.Fatal("Authenticate failed for alias login alice@mirror.test")
	}
	if canon, ok := d.CanonicalAccount("alice@mirror.test"); !ok || canon != "alice@primary.test" {
		t.Fatalf("CanonicalAccount(alice@mirror.test) = (%q, %v), want (alice@primary.test, true)", canon, ok)
	}
	mustNoErr(t, "GrantAdminRole", d.GrantAdminRole(uid, "system", 0))
	priv, ok := d.Privileges("alice@mirror.test")
	if !ok || (!priv.SMTP && !priv.POP3IMAP) {
		t.Fatalf("Privileges(alice@mirror.test) = (%+v, %v), expected inherited privileges", priv, ok)
	}
}

func assertAliasRoutingAndLists(t *testing.T, d *SQLDirectory) {
	t.Helper()
	isLocal, err := d.IsLocalDomain("mirror.test")
	mustNoErr(t, "IsLocalDomain(mirror.test)", err)
	if !isLocal {
		t.Fatal("IsLocalDomain(mirror.test) = false, want true")
	}
	for _, addr := range []string{"alice@mirror.test", "support@mirror.test", "alice+tag@mirror.test"} {
		if _, ok := d.Resolve(addr); !ok {
			t.Errorf("Resolve(%q) = false, want true", addr)
		}
	}
	catchPath, found := d.ResolveCatchAll("nobody@mirror.test")
	if !found || catchPath == "" {
		t.Fatalf("ResolveCatchAll = (%q, %v), want non-empty mailbox path", catchPath, found)
	}
	fwd, ok, err := d.GetForward("alice@mirror.test")
	mustNoErr(t, "GetForward", err)
	if !ok || fwd.Destination != "ext@example.org" {
		t.Fatalf("GetForward = (%+v, %v), want ext@example.org", fwd, ok)
	}
	expanded, mRes, err := d.ExpandMList("team@mirror.test", "bob@mirror.test")
	mustNoErr(t, "ExpandMList via alias domain", err)
	if mRes != MListOK || !slices.Equal(expanded, []string{"alice@primary.test"}) {
		t.Fatalf("ExpandMList(team@mirror.test) = (%v, %v), want ([alice@primary.test], MListOK)", expanded, mRes)
	}
}

func assertAliasSendAsToggle(t *testing.T, d *SQLDirectory, aliasID int64) {
	t.Helper()
	idents, err := d.Identities("alice@primary.test")
	mustNoErr(t, "Identities with allow_send_as", err)
	if !slices.Contains(idents, "alice@mirror.test") || !slices.Contains(idents, "support@mirror.test") {
		t.Fatalf("Identities missing alias identities: %v", idents)
	}
	updated, err := d.UpdateDomainAlias(aliasID, DomainAliasUpdate{Status: 0, AllowSendAs: false})
	mustNoErr(t, "UpdateDomainAlias allow_send_as=false", err)
	if !updated {
		t.Fatal("UpdateDomainAlias returned false")
	}
	identsOff, err := d.Identities("alice@primary.test")
	mustNoErr(t, "Identities with allow_send_as=false", err)
	if slices.Contains(identsOff, "alice@mirror.test") {
		t.Fatalf("Identities leaked mirror identity when allow_send_as=false: %v", identsOff)
	}
}

func assertAliasDomainPolicyInheritance(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	assertAliasSecurityPolicies(t, d, domID)
	assertAliasPresentationAndGateway(t, d)
}

func assertAliasSecurityPolicies(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	gotDomID, _, found, err := d.DomainScope("mirror.test")
	mustNoErr(t, "DomainScope(mirror.test)", err)
	if !found || gotDomID != domID {
		t.Fatalf("DomainScope(mirror.test) = (%d, %v), want (%d, true)", gotDomID, found, domID)
	}
	inScan, outScan, err := d.GetDomainAVScan("mirror.test")
	mustNoErr(t, "GetDomainAVScan", err)
	if !inScan || !outScan {
		t.Fatalf("GetDomainAVScan(mirror.test) = (%v, %v), want (true, true)", inScan, outScan)
	}
	th, err := d.GetDomainSpamThreshold("mirror.test")
	mustNoErr(t, "GetDomainSpamThreshold", err)
	if th == nil || *th != 7 {
		t.Fatalf("GetDomainSpamThreshold(mirror.test) = %v, want 7", th)
	}
	split, err := d.SplitRelayHost("mirror.test")
	mustNoErr(t, "SplitRelayHost", err)
	if split != "legacy.primary.test" {
		t.Fatalf("SplitRelayHost(mirror.test) = %q, want legacy.primary.test", split)
	}
}

func assertAliasPresentationAndGateway(t *testing.T, d *SQLDirectory) {
	t.Helper()
	br, ok, err := d.GetDomainBranding("mirror.test")
	mustNoErr(t, "GetDomainBranding", err)
	if !ok || br.AppName != "Primary Mail" {
		t.Fatalf("GetDomainBranding(mirror.test) = (%+v, %v)", br, ok)
	}
	internalTpl, externalTpl, err := d.GetDomainNameTemplates("mirror.test")
	mustNoErr(t, "GetDomainNameTemplates", err)
	if internalTpl != "{name}" || externalTpl != "{name} ({company})" {
		t.Fatalf("GetDomainNameTemplates(mirror.test) = (%q, %q)", internalTpl, externalTpl)
	}
	gw, ok, err := d.GetSMTPGateway("mirror.test")
	mustNoErr(t, "GetSMTPGateway", err)
	if !ok || gw.Host != "relay.primary.test" {
		t.Fatalf("GetSMTPGateway(mirror.test) = (%+v, %v)", gw, ok)
	}
	gws, err := d.ListSMTPGateways()
	mustNoErr(t, "ListSMTPGateways", err)
	if gwMirror, exists := gws["mirror.test"]; !exists || gwMirror.Host != "relay.primary.test" {
		t.Fatalf("ListSMTPGateways missing mirror.test: %+v", gws)
	}
}

func assertAliasSuspendAndDeleteDKIM(t *testing.T, d *SQLDirectory, domID, aliasID int64) {
	t.Helper()
	assertAliasSuspendBlocksLookup(t, d, aliasID)
	assertAliasDeleteAndPurgeDKIM(t, d, domID, aliasID)
}

func assertAliasSuspendBlocksLookup(t *testing.T, d *SQLDirectory, aliasID int64) {
	t.Helper()
	mustNoErr(t, "SetDKIMKey alias", d.SetDKIMKey("mirror.test", "sel1", []byte("key-pem"), "v=DKIM1; p=abc"))
	updated, err := d.UpdateDomainAlias(aliasID, DomainAliasUpdate{Status: 1, AllowSendAs: true})
	mustNoErr(t, "suspend alias", err)
	if !updated {
		t.Fatal("suspend UpdateDomainAlias returned false")
	}
	if _, ok := d.Resolve("alice@mirror.test"); ok {
		t.Fatal("suspended alias still resolved alice@mirror.test")
	}
	if isLocal, lErr := d.IsLocalDomain("mirror.test"); lErr != nil || isLocal {
		t.Fatalf("suspended alias IsLocalDomain = (%v, %v), want (false, nil)", isLocal, lErr)
	}
}

func assertAliasDeleteAndPurgeDKIM(t *testing.T, d *SQLDirectory, domID, aliasID int64) {
	t.Helper()
	removed, err := d.DeleteDomainAlias(aliasID)
	mustNoErr(t, "DeleteDomainAlias", err)
	if !removed {
		t.Fatal("DeleteDomainAlias returned false")
	}
	keys, err := d.ListDKIMKeys("mirror.test")
	mustNoErr(t, "ListDKIMKeys after delete", err)
	if len(keys) != 0 {
		t.Fatalf("DeleteDomainAlias left DKIM keys: %+v", keys)
	}
	alias2, err := d.CreateDomainAlias("mirror2.test", domID, true, false, false, false)
	mustNoErr(t, "CreateDomainAlias mirror2", err)
	if alias2 <= 0 {
		t.Fatalf("invalid alias2 id %d", alias2)
	}
	mustNoErr(t, "SetDKIMKey mirror2", d.SetDKIMKey("mirror2.test", "sel1", []byte("key2-pem"), "v=DKIM1; p=xyz"))
	purged, err := d.PurgeDomain(domID, false)
	if err != nil && !strings.Contains(err.Error(), "not found") {
		t.Fatalf("PurgeDomain(%d): %v", domID, err)
	}
	if !purged && err == nil {
		t.Fatalf("PurgeDomain(%d) returned purged=false", domID)
	}
	keys2, err := d.ListDKIMKeys("mirror2.test")
	mustNoErr(t, "ListDKIMKeys mirror2 after PurgeDomain", err)
	if len(keys2) != 0 {
		t.Fatalf("PurgeDomain left cascading alias DKIM keys: %+v", keys2)
	}
}
