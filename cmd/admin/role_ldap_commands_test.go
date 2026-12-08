package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestRoleAndLDAPCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-roles", "list-role-permissions", "show-role", "create-role", "update-role", "delete-role",
		"list-ldap-connections", "create-ldap-connection", "update-ldap-connection", "delete-ldap-connection",
		"list-ldap-bindings", "bind-ldap-domain", "update-ldap-binding", "reset-ldap-binding", "delete-ldap-binding",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseRolePermSpec(t *testing.T) {
	p, err := parseRolePermSpec("domain_admin:12")
	if err != nil || p.Name != "domain_admin" || p.Params != "12" {
		t.Errorf("parseRolePermSpec = (%+v, %v)", p, err)
	}
	p2, err := parseRolePermSpec("system_admin")
	if err != nil || p2.Name != "system_admin" || p2.Params != "" {
		t.Errorf("parseRolePermSpec unscoped = (%+v, %v)", p2, err)
	}
	if bad, err := parseRolePermSpec(":12"); err == nil {
		t.Errorf("expected error for empty perm name, got %+v", bad)
	}
}

func TestParseLDAPConnFlag(t *testing.T) {
	var lc directory.LDAPConnection
	for idx, arg := range []string{"--name=CorpAD", "--uri=ldaps://ad.local:636", "--starttls", "--base-dn=dc=ad,dc=local", "--user-attr=sAMAccountName"} {
		if err := parseLDAPConnFlag(arg, &lc); err != nil {
			t.Fatalf("parseLDAPConnFlag[%d](%q) failed: %v", idx, arg, err)
		}
	}
	if lc.Name != "CorpAD" || lc.URI != "ldaps://ad.local:636" || !lc.StartTLS || lc.UsernameAttr != "sAMAccountName" {
		t.Errorf("unexpected LDAPConnection: %+v", lc)
	}
}

func TestParseLDAPBindingFlag(t *testing.T) {
	var m directory.LDAPMapping
	if err := parseLDAPBindingFlag("--base-dn=ou=staff,dc=ad,dc=local", &m); err != nil || m.BaseDN != "ou=staff,dc=ad,dc=local" {
		t.Errorf("parseLDAPBindingFlag base-dn failed: %v", err)
	}
	if err := parseLDAPBindingFlag("--sync-groups=on", &m); err != nil || !m.SyncGroups {
		t.Errorf("parseLDAPBindingFlag sync-groups failed: %v", err)
	}
}

func TestRoleClearFlagsAndBindingConnID(t *testing.T) {
	rf, err := parseRoleArgs(nil, []string{"--clear-perms", "--clear-users"})
	if err != nil {
		t.Fatalf("parseRoleArgs clear failed: %v", err)
	}
	existing := directory.RoleDetail{
		RoleInfo:    directory.RoleInfo{Name: "Ops"},
		Permissions: []directory.Permission{{Name: directory.PermSystemAdmin}},
		UserIDs:     []int64{42},
	}
	name, desc, perms, users := mergeRoleUpdates(existing, rf)
	if name != "Ops" || desc != "" || len(perms) != 0 || len(users) != 0 {
		t.Errorf("mergeRoleUpdates clear = (%q, %q, %v, %v)", name, desc, perms, users)
	}

	b := directory.LDAPBinding{ConnectionID: 1}
	if err := applyLDAPBindingOpt("--conn-id=7", &b); err != nil || b.ConnectionID != 7 {
		t.Errorf("applyLDAPBindingOpt conn-id = (%d, %v), want 7", b.ConnectionID, err)
	}
	if err := applyLDAPBindingOpt("--conn-id=0", &b); err == nil {
		t.Error("applyLDAPBindingOpt --conn-id=0 should fail")
	}
}

func TestLDAPSyncIntervalAndHideMissingFlags(t *testing.T) {
	var b directory.LDAPBinding
	if err := applyLDAPBindingOpt("--sync-interval=15", &b); err != nil || b.SyncIntervalMinutes != 15 {
		t.Errorf("applyLDAPBindingOpt --sync-interval=15 = (%d, %v), want 15", b.SyncIntervalMinutes, err)
	}
	if err := applyLDAPBindingOpt("--sync-interval=4", &b); err == nil {
		t.Error("applyLDAPBindingOpt --sync-interval=4 should fail")
	}
	if err := applyLDAPBindingOpt("--hide-missing=on", &b); err != nil || !b.Mapping.HideMissingUsers {
		t.Errorf("applyLDAPBindingOpt --hide-missing=on = (%v, %v), want true", b.Mapping.HideMissingUsers, err)
	}
	var bound directory.LDAPBinding
	opts, err := parseBindLDAPDomainOpts([]string{"--preset=ad", "--sync-interval=30", "--hide-missing=off"}, &bound)
	if err != nil || bound.SyncIntervalMinutes != 30 || !opts.hideMissingSet || opts.hideMissing {
		t.Errorf("parseBindLDAPDomainOpts = (%+v, %+v, %v)", opts, bound, err)
	}
}

func TestAssignableRolePermsIncludesFineGrained(t *testing.T) {
	want := map[string]string{
		directory.PermSystemAdmin:         "none",
		directory.PermSystemAdminRO:       "none",
		directory.PermOrgAdmin:            "org-id or *",
		directory.PermDomainAdmin:         "domain-id or *",
		directory.PermDomainAdminRO:       "domain-id or *",
		directory.PermDomainPurge:         "none",
		directory.PermResetPasswd:         "none",
		directory.PermDiscoveryManagement: "none",
		directory.PermComplianceAdmin:     "none",
		directory.PermAuditReader:         "none",
		directory.PermQueueOperator:       "none",
		directory.PermQuarantineOperator:  "none",
		directory.PermBackupOperator:      "none",
		directory.PermImpersonation:       "domain-id or *",
	}
	if len(assignableRolePerms) != len(want) {
		t.Fatalf("assignableRolePerms count = %d, want %d", len(assignableRolePerms), len(want))
	}
	for idx := range assignableRolePerms {
		p := assignableRolePerms[idx]
		expScope, ok := want[p.name]
		if !ok {
			t.Errorf("unexpected permission %q in assignableRolePerms", p.name)
			continue
		}
		if p.scope != expScope {
			t.Errorf("permission %q scope = %q, want %q", p.name, p.scope, expScope)
		}
	}
}
