package directory

import (
	"strings"
	"testing"
)

func TestMailTipValidationAndPersistence(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil db")
	}
	setupMailTipDomains(t, d)
	assertMailTipValidators(t)
	assertUserMailTip(t, d)
	assertMListMailTipAndModeration(t, d)
	assertMailTipTenantScope(t, d)
}

func setupMailTipDomains(t *testing.T, d *SQLDirectory) {
	t.Helper()
	root := t.TempDir()
	seedDomain(t, d, root, "acme.test")
	seedDomain(t, d, root, "other.test")
	mustAssignMailTipOrg(t, d, "acme.test", "OrgA")
	mustAssignMailTipOrg(t, d, "other.test", "OrgB")
}

func mustAssignMailTipOrg(t *testing.T, d *SQLDirectory, domain, orgName string) {
	t.Helper()
	orgID, err := d.CreateOrg(orgName, "")
	mustNoErr(t, "CreateOrg "+orgName, err)
	domID, ok, err := d.DomainID(domain)
	if err != nil || !ok {
		t.Fatalf("DomainID %s: ok=%t err=%v", domain, ok, err)
	}
	if assigned, aErr := d.AssignDomainToOrg(domID, orgID); aErr != nil || !assigned {
		t.Fatalf("AssignDomainToOrg %s: ok=%t err=%v", domain, assigned, aErr)
	}
}

func assertMailTipValidators(t *testing.T) {
	t.Helper()
	if _, err := ValidateCustomMailTip(strings.Repeat("a", MaxCustomMailTipRunes+1)); err == nil {
		t.Fatalf("expected error for oversized custom mail tip")
	}
	if _, err := ValidateCustomMailTip("bad\x00tip"); err == nil {
		t.Fatalf("expected error for NUL control character in custom mail tip")
	}
}

func assertUserMailTip(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.CreateUser("alice@acme.test", "StrongPass!123", t.TempDir()); err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	u, found, err := d.GetUser("alice@acme.test")
	if err != nil || !found {
		t.Fatalf("GetUser alice: found=%t err=%v", found, err)
	}
	upd := UserUpdate{
		Status: u.Status, Lang: u.Lang, Timezone: u.Timezone,
		DisplayType: u.DisplayType, Homeserver: u.Homeserver,
		POP3IMAP: u.POP3IMAP, SMTP: u.SMTP, Web: u.Web,
		CustomMailTip: "Replies may be delayed 24h",
	}
	if ok, uErr := d.UpdateUser("alice@acme.test", upd); uErr != nil || !ok {
		t.Fatalf("UpdateUser custom tip: ok=%t err=%v", ok, uErr)
	}
	u2, found, err := d.GetUser("alice@acme.test")
	if err != nil || !found || u2.CustomMailTip != "Replies may be delayed 24h" {
		t.Fatalf("GetUser custom tip = %q found=%t err=%v", u2.CustomMailTip, found, err)
	}
}

func assertMListMailTipAndModeration(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.CreateMList("eng@acme.test", MListTypeNormal, 0); err != nil {
		t.Fatalf("CreateMList eng: %v", err)
	}
	if ok, err := d.SetMListMailTip("eng@acme.test", "Use Jira first"); err != nil || !ok {
		t.Fatalf("SetMListMailTip: ok=%t err=%v", ok, err)
	}
	if ok, err := d.SetMListModeration("eng@acme.test", true, []string{"alice@acme.test"}); err != nil || !ok {
		t.Fatalf("SetMListModeration: ok=%t err=%v", ok, err)
	}
	assertMListTargetFields(t, d, "eng@acme.test")
}

func assertMListTargetFields(t *testing.T, d *SQLDirectory, addr string) {
	t.Helper()
	tgt, err := d.LookupMailTipTarget(addr)
	if err != nil {
		t.Fatalf("LookupMailTipTarget %s: %v", addr, err)
	}
	if tgt.Kind != MailTipKindMList || tgt.CustomMailTip != "Use Jira first" || !tgt.ModerationEnabled || len(tgt.Moderators) != 1 {
		t.Fatalf("unexpected mlist MailTipTarget: %+v", tgt)
	}
}

func assertMailTipTenantScope(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.CreateUser("bob@other.test", "StrongPass!123", t.TempDir()); err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	inAcme, err := d.DomainInCallerScope("alice@acme.test", "acme.test")
	if err != nil || !inAcme {
		t.Fatalf("DomainInCallerScope same org = %t err=%v, want true", inAcme, err)
	}
	inOther, err := d.DomainInCallerScope("alice@acme.test", "other.test")
	if err != nil || inOther {
		t.Fatalf("DomainInCallerScope foreign org = %t err=%v, want false", inOther, err)
	}
}
