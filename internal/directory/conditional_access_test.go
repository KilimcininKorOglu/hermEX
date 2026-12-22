package directory

import (
	"errors"
	"testing"
)

func TestConditionalAccessCRUDValidationAndEnforcement(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	t.Cleanup(func() { cleanTables(t, db) })

	empty, err := d.ListConditionalAccessPolicies()
	mustNoErr(t, "list empty policies", err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ListConditionalAccessPolicies() = %#v, want non-nil empty slice", empty)
	}

	orgID, err := d.CreateOrg("CAOrg", "CA")
	mustNoErr(t, "create org", err)
	domID, err := d.CreateDomain("ca.test", "/tmp/ca")
	mustNoErr(t, "create domain", err)
	_, err = d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "assign domain", err)
	aliceID, err := d.CreateUser("alice@ca.test", "StrongPass!123", "/tmp/ca/alice")
	mustNoErr(t, "create alice", err)
	listID, err := d.CreateMList("sec@ca.test", 0, 1)
	mustNoErr(t, "create mlist", err)
	existed, err := d.SetMembers("sec@ca.test", []string{"alice@ca.test"})
	mustNoErr(t, "set mlist members", err)
	wantEq(t, "mlist existed", existed, true)

	assertCAInvalidRejected(t, d, domID)
	assertCAOrgDomainGroupAND(t, d, orgID, domID, listID, aliceID)
	assertCARequirementsAndExempt(t, d, domID, aliceID)
}

func assertCAInvalidRejected(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	badCases := []ConditionalAccessPolicy{
		{Name: "bad-cidr", ScopeType: ConditionalAccessScopeDomain, ScopeID: domID, AllowedCIDRs: []string{"999.0.0.1/24"}},
		{Name: "bad-country", ScopeType: ConditionalAccessScopeDomain, ScopeID: domID, BlockedCountries: []string{"TUR"}},
		{Name: "bad-proto", ScopeType: ConditionalAccessScopeDomain, ScopeID: domID, Protocols: []string{"telnet"}},
		{Name: "bad-basic-proto", ScopeType: ConditionalAccessScopeDomain, ScopeID: domID, BlockBasicProtocols: []string{"webmail"}},
		{Name: "bad-scope", ScopeType: ConditionalAccessScopeDomain, ScopeID: 999999},
	}
	for _, tc := range badCases {
		if _, err := d.CreateConditionalAccessPolicy(tc); !errors.Is(err, ErrInvalidConditionalAccessPolicy) {
			t.Fatalf("case %s expected ErrInvalidConditionalAccessPolicy, got %v", tc.Name, err)
		}
	}
}

func assertCAOrgDomainGroupAND(t *testing.T, d *SQLDirectory, orgID, domID, listID, _ int64) {
	t.Helper()
	_, err := d.CreateConditionalAccessPolicy(ConditionalAccessPolicy{
		Name: "OrgAllow", ScopeType: ConditionalAccessScopeOrg, ScopeID: orgID,
		Enabled: true, AllowedCIDRs: []string{"198.51.100.0/24"},
	})
	mustNoErr(t, "create org policy", err)
	_, err = d.CreateConditionalAccessPolicy(ConditionalAccessPolicy{
		Name: "DomainBlock", ScopeType: ConditionalAccessScopeDomain, ScopeID: domID,
		Enabled: true, BlockedCIDRs: []string{"198.51.100.55/32"},
	})
	mustNoErr(t, "create domain policy", err)
	_, err = d.CreateConditionalAccessPolicy(ConditionalAccessPolicy{
		Name: "GroupBasicOff", ScopeType: ConditionalAccessScopeGroup, ScopeID: listID,
		Enabled: true, BlockBasicProtocols: []string{"imap", "pop3"},
	})
	mustNoErr(t, "create group policy", err)

	// Allowed CIDR but blocked exact IP -> denied (AND semantics).
	dec, err := d.EvaluateConditionalAccess(ConditionalAccessInput{User: "alice@ca.test", Protocol: "webmail", AuthMethod: "password", ClientIP: "198.51.100.55"})
	mustNoErr(t, "eval blocked ip", err)
	wantEq(t, "blocked ip allowed", dec.Allowed, false)
	wantEq(t, "blocked ip reason", dec.Reason, "ip_blocked")

	// Outside allowed CIDR -> denied.
	dec, err = d.EvaluateConditionalAccess(ConditionalAccessInput{User: "alice@ca.test", Protocol: "webmail", AuthMethod: "password", ClientIP: "203.0.113.10"})
	mustNoErr(t, "eval outside ip", err)
	wantEq(t, "outside ip allowed", dec.Allowed, false)
	wantEq(t, "outside ip reason", dec.Reason, "ip_not_allowed")

	// Allowed IP on IMAP with basic auth -> denied; with OAuth2 -> allowed.
	dec, err = d.EvaluateConditionalAccess(ConditionalAccessInput{User: "alice@ca.test", Protocol: "imap", AuthMethod: "app_password", ClientIP: "198.51.100.10"})
	mustNoErr(t, "eval imap basic", err)
	wantEq(t, "imap basic allowed", dec.Allowed, false)
	wantEq(t, "imap basic reason", dec.Reason, "basic_auth_blocked")

	dec, err = d.EvaluateConditionalAccess(ConditionalAccessInput{User: "alice@ca.test", Protocol: "imap", AuthMethod: "oauth2", ClientIP: "198.51.100.10"})
	mustNoErr(t, "eval imap oauth2", err)
	wantEq(t, "imap oauth2 allowed", dec.Allowed, true)
	// Missing MMDB on public IP fails open cleanly.
	wantEq(t, "geoip fail opened", dec.GeoIPFailOpened, true)
}

func assertCARequirementsAndExempt(t *testing.T, d *SQLDirectory, domID, aliceID int64) {
	t.Helper()
	p2fa, err := d.CreateConditionalAccessPolicy(ConditionalAccessPolicy{
		Name: "Require2FA", ScopeType: ConditionalAccessScopeDomain, ScopeID: domID,
		Enabled: true, Require2FA: true, Protocols: []string{"webmail", "imap"},
		ExemptSystemAdmin: true,
	})
	mustNoErr(t, "create 2fa policy", err)
	// Alice has no 2FA -> webmail denied, imap raw password denied, imap app_password allowed.
	dec, err := d.EvaluateConditionalAccess(ConditionalAccessInput{User: "alice@ca.test", Protocol: "webmail", AuthMethod: "password", ClientIP: "198.51.100.10", Stage: "password_precheck"})
	mustNoErr(t, "eval 2fa webmail", err)
	wantEq(t, "2fa webmail allowed", dec.Allowed, false)
	wantEq(t, "2fa webmail reason", dec.Reason, "2fa_required")

	dec, err = d.EvaluateConditionalAccess(ConditionalAccessInput{User: "alice@ca.test", Protocol: "imap", AuthMethod: "password", ClientIP: "198.51.100.10"})
	mustNoErr(t, "eval 2fa imap raw", err)
	wantEq(t, "2fa imap raw allowed", dec.Allowed, false)

	// Toggle exempt_system_admin check with admin grant.
	mustNoErr(t, "grant sysadmin", d.GrantAdminRole(aliceID, AdminSystem, 0))
	dec, err = d.EvaluateConditionalAccess(ConditionalAccessInput{User: "alice@ca.test", Protocol: "webmail", AuthMethod: "password", ClientIP: "198.51.100.10", Stage: "password_precheck"})
	mustNoErr(t, "eval exempt sysadmin", err)
	wantEq(t, "exempt sysadmin allowed", dec.Allowed, true)

	_, err = d.SetConditionalAccessPolicyEnabled(p2fa.ID, false)
	mustNoErr(t, "disable 2fa policy", err)
	deleted, err := d.DeleteConditionalAccessPolicy(p2fa.ID)
	mustNoErr(t, "delete 2fa policy", err)
	wantEq(t, "deleted ok", deleted, true)
}
