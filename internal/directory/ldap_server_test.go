package directory

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
)

func assertLDAPServerSettingsValidation(t *testing.T, d *SQLDirectory) {
	t.Helper()
	def, hasRow, err := d.GetLDAPServerSettings()
	mustNoErr(t, "get default ldap server settings", err)
	wantEq(t, "default row absent after cleanTables", hasRow, false)
	wantEq(t, "default enabled", def.Enabled, false)
	wantEq(t, "default require_tls", def.RequireTLS, true)
	wantEq(t, "default allow_user_bind", def.AllowUserBind, false)
	wantEq(t, "default allow_anonymous", def.AllowAnonymous, false)
	wantEq(t, "default max_results", def.MaxResults, 500)
	wantEq(t, "default max_search_seconds", def.MaxSearchSeconds, 15)

	bad := def
	bad.MaxResults = 9999
	wantErr(t, "max_results > 5000", d.SetLDAPServerSettings(bad))
	bad = def
	bad.MaxSearchSeconds = 0
	wantErr(t, "max_search_seconds = 0", d.SetLDAPServerSettings(bad))

	after, ok, err := d.GetLDAPServerSettings()
	mustNoErr(t, "re-read settings after refusal", err)
	if ok || after != def {
		t.Fatalf("refusal mutated ldap_server_settings: got=(%+v, %t) want=(%+v, false)", after, ok, def)
	}

	want := LDAPServerSettings{Enabled: true, RequireTLS: true, AllowUserBind: true, AllowAnonymous: false, MaxResults: 250, MaxSearchSeconds: 20}
	mustNoErr(t, "set ldap server settings", d.SetLDAPServerSettings(want))
	got, ok, err := d.GetLDAPServerSettings()
	mustNoErr(t, "get updated ldap server settings", err)
	if !ok || got != want {
		t.Fatalf("settings round-trip = (%+v, %t), want %+v", got, ok, want)
	}
}

func assertEmptyLDAPBindsJSON(t *testing.T, d *SQLDirectory) {
	t.Helper()
	binds, err := d.ListLDAPServiceBinds(nil, nil)
	mustNoErr(t, "list empty ldap binds", err)
	if binds == nil || len(binds) != 0 {
		t.Fatalf("empty ListLDAPServiceBinds = %#v, want non-nil empty slice", binds)
	}
	raw, err := json.Marshal(binds)
	mustNoErr(t, "marshal empty ldap binds", err)
	if string(raw) != "[]" {
		t.Fatalf("empty ListLDAPServiceBinds JSON = %s, want []", raw)
	}
}

func assertLDAPBindBadInputs(t *testing.T, d *SQLDirectory, domA int64) {
	t.Helper()
	if _, _, err := d.CreateLDAPServiceBind(LDAPServiceBindInput{Name: "bad/name", DomainID: domA, Enabled: true}); err == nil {
		t.Fatal("expected error for invalid bind name")
	}
	if _, _, err := d.CreateLDAPServiceBind(LDAPServiceBindInput{Name: "short", DomainID: domA, Password: "123", Enabled: true}); err == nil {
		t.Fatal("expected error for short bind password")
	}
	if _, _, err := d.CreateLDAPServiceBind(LDAPServiceBindInput{Name: "missing", DomainID: 99999, Enabled: true}); err == nil {
		t.Fatal("expected error for missing domain_id")
	}
}

func assertLDAPBindValidationAndAuth(t *testing.T, d *SQLDirectory, domA int64) (LDAPServiceBind, string) {
	t.Helper()
	assertLDAPBindBadInputs(t, d, domA)

	created, secret, err := d.CreateLDAPServiceBind(LDAPServiceBindInput{
		Name: "PBX-1", DomainID: domA, Description: "Office PBX",
		Enabled: true, IncludeContacts: true, IncludeRooms: true, IncludeGroups: true,
	})
	mustNoErr(t, "create domA bind", err)
	wantEq(t, "bind dn", created.BindDN, "cn=pbx-1,ou=services,dc=alpha,dc=test")
	if secret == "" {
		t.Fatal("expected generated secret")
	}
	if _, ok, err := d.AuthenticateLDAPServiceBind(created.BindDN, "wrong-secret"); err != nil || ok {
		t.Fatalf("wrong secret auth = (%t, %v), want false", ok, err)
	}
	if _, ok, err := d.AuthenticateLDAPServiceBind("cn=nobody,ou=services,dc=alpha,dc=test", secret); err != nil || ok {
		t.Fatalf("missing bind auth = (%t, %v), want false", ok, err)
	}
	authed, ok, err := d.AuthenticateLDAPServiceBind(created.BindDN, secret)
	mustNoErr(t, "valid bind auth", err)
	if !ok || authed.ID != created.ID || authed.LastBindAt == 0 {
		t.Fatalf("valid auth = (%+v, %t)", authed, ok)
	}
	return created, secret
}

func assertLDAPBindLifecycle(t *testing.T, d *SQLDirectory, created LDAPServiceBind, oldSecret string) {
	t.Helper()
	newSecret, ok, err := d.RotateLDAPServiceBindPassword(created.ID, "")
	mustNoErr(t, "rotate bind secret", err)
	wantEq(t, "rotate ok", ok, true)
	if _, authed, aerr := d.AuthenticateLDAPServiceBind(created.BindDN, oldSecret); aerr != nil || authed {
		t.Fatalf("old secret still worked: (%t, %v)", authed, aerr)
	}
	if _, authed, aerr := d.AuthenticateLDAPServiceBind(created.BindDN, newSecret); aerr != nil || !authed {
		t.Fatalf("new secret failed: (%t, %v)", authed, aerr)
	}

	upd, ok, err := d.UpdateLDAPServiceBind(created.ID, LDAPServiceBindInput{
		Description: "Disabled PBX", Enabled: false, IncludeContacts: false, IncludeRooms: false, IncludeGroups: false,
	})
	mustNoErr(t, "disable bind", err)
	wantEq(t, "update ok", ok, true)
	wantEq(t, "bind disabled", upd.Enabled, false)
	if _, authed, aerr := d.AuthenticateLDAPServiceBind(created.BindDN, newSecret); aerr != nil || authed {
		t.Fatalf("disabled bind authenticated: (%t, %v)", authed, aerr)
	}
	del, err := d.DeleteLDAPServiceBind(created.ID)
	mustNoErr(t, "delete bind", err)
	wantEq(t, "deleted", del, true)
}

func seedLDAPExportFixtures(t *testing.T, d *SQLDirectory, root string) {
	t.Helper()
	aliceID, err := d.CreateUser("alice@alpha.test", "StrongPass!1", filepath.Join(root, "alice-dir"))
	mustNoErr(t, "create alice", err)
	hiddenID, err := d.CreateUser("hidden@alpha.test", "StrongPass!1", filepath.Join(root, "hidden-dir"))
	mustNoErr(t, "create hidden", err)
	hidFound, err := d.HideUserFromGAL("hidden@alpha.test", HideFromGAL)
	mustNoErr(t, "hide user from GAL", err)
	wantEq(t, "hide user found", hidFound, true)
	bobID, err := d.CreateUser("bob@beta.test", "StrongPass!1", filepath.Join(root, "bob-dir"))
	mustNoErr(t, "create bob", err)
	wantEq(t, "users created", aliceID > 0 && hiddenID > 0 && bobID > 0, true)
	c1ID, err := d.CreateContact("ext@partner.test", "Partner", "alpha.test")
	mustNoErr(t, "add contact A", err)
	c2ID, err := d.CreateContact("secret@other.test", "Other", "beta.test")
	mustNoErr(t, "add contact B", err)
	mlID, err := d.CreateMList("team@alpha.test", MListTypeNormal, 0)
	mustNoErr(t, "create mlist A", err)
	existed, err := d.SetMembers("team@alpha.test", []string{"alice@alpha.test"})
	mustNoErr(t, "set mlist members", err)
	wantEq(t, "contacts and list created", c1ID > 0 && c2ID > 0 && mlID > 0 && existed, true)
}

func assertLDAPExportIsolation(t *testing.T, d *SQLDirectory, root string, bindA LDAPServiceBind) {
	t.Helper()
	seedLDAPExportFixtures(t, d, root)

	entries, err := d.ListLDAPExportEntries(bindA, 100)
	mustNoErr(t, "export domA entries", err)
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		seen[e.Email] = true
	}
	if !seen["alice@alpha.test"] || !seen["ext@partner.test"] || !seen["team@alpha.test"] {
		t.Fatalf("missing expected domA entries: %v", seen)
	}
	if seen["hidden@alpha.test"] || seen["bob@beta.test"] || seen["secret@other.test"] {
		t.Fatalf("scope leak in domA export: %v", seen)
	}
}

func TestLDAPServerSettingsBindsAndScopeIsolation(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	root := t.TempDir()
	domA := mustCreateDomain(t, d, root, "alpha.test")
	domB := mustCreateDomain(t, d, root, "beta.test")
	if domB == 0 {
		t.Fatal("expected non-zero domB")
	}

	assertEmptyLDAPBindsJSON(t, d)
	assertLDAPServerSettingsValidation(t, d)
	created, secret := assertLDAPBindValidationAndAuth(t, d, domA)
	assertLDAPExportIsolation(t, d, root, created)
	assertLDAPBindLifecycle(t, d, created, secret)
}

func TestLDAPOrgScopeCrossDomainGroupMemberResolution(t *testing.T) {
	// Source: org-scoped LDAP exports must resolve group members across all domains inside the org,
	// without leaking unrelated orgs.
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()
	orgID, domA, domB := seedMultiDomainOrg(t, d, root)
	wantEq(t, "org domains assigned", domA > 0 && domB > 0, true)
	seedCrossDomainGroupUsers(t, d, root)
	bind, secret, err := d.CreateLDAPServiceBind(LDAPServiceBindInput{
		Name: "org-pbx", OrgID: orgID, Enabled: true,
		IncludeContacts: true, IncludeRooms: true, IncludeGroups: true,
	})
	mustNoErr(t, "create org bind", err)
	wantEq(t, "generated org secret", secret != "", true)
	entries, err := d.ListLDAPExportEntries(bind, 100)
	mustNoErr(t, "export org entries", err)
	assertCrossDomainGroupMembers(t, entries)
}

func seedMultiDomainOrg(t *testing.T, d *SQLDirectory, root string) (orgID, domA, domB int64) {
	t.Helper()
	var err error
	orgID, err = d.CreateOrg("AcmeCorp", "Shared org")
	mustNoErr(t, "create org", err)
	domA = mustCreateDomain(t, d, root, "alpha.test")
	domB = mustCreateDomain(t, d, root, "beta.test")
	domC := mustCreateDomain(t, d, root, "gamma.test")
	wantEq(t, "domC created", domC > 0, true)
	okA, err := d.AssignDomainToOrg(domA, orgID)
	mustNoErr(t, "assign domA", err)
	okB, err := d.AssignDomainToOrg(domB, orgID)
	mustNoErr(t, "assign domB", err)
	wantEq(t, "org domains assigned", okA && okB, true)
	return orgID, domA, domB
}

func seedCrossDomainGroupUsers(t *testing.T, d *SQLDirectory, root string) {
	t.Helper()
	aID, err := d.CreateUser("alice@alpha.test", "StrongPass!1", filepath.Join(root, "a"))
	mustNoErr(t, "create alice", err)
	bID, err := d.CreateUser("bob@beta.test", "StrongPass!1", filepath.Join(root, "b"))
	mustNoErr(t, "create bob", err)
	cID, err := d.CreateUser("carol@gamma.test", "StrongPass!1", filepath.Join(root, "c"))
	mustNoErr(t, "create carol", err)
	mlID, err := d.CreateMList("team@alpha.test", MListTypeNormal, 0)
	mustNoErr(t, "create team", err)
	existed, err := d.SetMembers("team@alpha.test", []string{"alice@alpha.test", "bob@beta.test", "carol@gamma.test"})
	mustNoErr(t, "set cross-domain members", err)
	wantEq(t, "seeded ids valid", aID > 0 && bID > 0 && cID > 0 && mlID > 0 && existed, true)
}

func assertCrossDomainGroupMembers(t *testing.T, entries []LDAPDirectoryEntry) {
	t.Helper()
	var members []string
	for _, e := range entries {
		if e.Email == "carol@gamma.test" {
			t.Fatalf("unrelated org user leaked into org export: %+v", e)
		}
		if e.Kind == "group" && e.Email == "team@alpha.test" {
			members = e.Members
		}
	}
	wantBob := "uid=bob,ou=people,dc=beta,dc=test"
	if !slices.Contains(members, wantBob) {
		t.Fatalf("cross-domain member %q not resolved to real DN; got %v", wantBob, members)
	}
	wantCarolExt := "mail=carol@gamma.test,ou=external,dc=alpha,dc=test"
	if !slices.Contains(members, wantCarolExt) {
		t.Fatalf("out-of-org member %q expected as external DN; got %v", wantCarolExt, members)
	}
}
