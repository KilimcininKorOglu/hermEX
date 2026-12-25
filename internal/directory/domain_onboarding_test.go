package directory

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDomainOnboardingSettingsValidation(t *testing.T) {
	d := freshSQL(t)
	st, found, err := d.GetDomainOnboardingSettings()
	mustNoErr(t, "default settings", err)
	wantEq(t, "default saved", found, false)
	wantEq(t, "default public disabled", st.PublicSignupEnabled, false)
	wantEq(t, "default enabled", st.Enabled, true)

	bad := st
	bad.CheckIntervalMinutes = 0
	wantErr(t, "zero interval rejected", d.SetDomainOnboardingSettings(bad))

	bad = st
	bad.DefaultDNSSyncMode = "disabled"
	wantErr(t, "invalid sync mode rejected", d.SetDomainOnboardingSettings(bad))

	st.PublicSignupEnabled = true
	st.CheckIntervalMinutes = 10
	st.TokenTTLHours = 48
	st.AutoDKIM = false
	st.AutoDNSSync = true
	st.AutoACME = false
	st.DefaultDNSSyncMode = DNSSyncModeDetectOnly
	mustNoErr(t, "save settings", d.SetDomainOnboardingSettings(st))

	got, found, err := d.GetDomainOnboardingSettings()
	mustNoErr(t, "reload settings", err)
	wantEq(t, "settings saved", found, true)
	wantEq(t, "public enabled", got.PublicSignupEnabled, true)
	wantEq(t, "interval persisted", got.CheckIntervalMinutes, 10)
	wantEq(t, "ttl persisted", got.TokenTTLHours, 48)
	wantEq(t, "auto_dkim persisted", got.AutoDKIM, false)
	wantEq(t, "auto_acme persisted", got.AutoACME, false)
	wantEq(t, "sync mode persisted", got.DefaultDNSSyncMode, DNSSyncModeDetectOnly)
}

func TestDomainOnboardingCreateVerifyAndActivateNewOrg(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	mustNoErr(t, "min password policy", d.SetMinPasswordLength(10))

	_, _, err := d.CreateDomainOnboardingRequest(DomainOnboardingCreateInput{
		DomainName: "127.0.0.1", CreateOrg: true, OrgName: "BadIP",
	})
	wantErr(t, "IP literal rejected", err)

	_, _, err = d.CreateDomainOnboardingRequest(DomainOnboardingCreateInput{
		DomainName: "short.test", CreateOrg: true, OrgName: "ShortPW",
		AdminLocalPart: "admin", AdminPassword: "short",
	})
	if !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short password err = %v, want ErrPasswordTooShort", err)
	}

	req, statusTok, err := d.CreateDomainOnboardingRequest(DomainOnboardingCreateInput{
		DomainName: "TenantA.Test", CreateOrg: true, OrgName: "Tenant A",
		OrgDescription: "self-service org", AdminLocalPart: "owner", AdminPassword: "StrongPass!Onboarding1",
		RequestedBy: "public-signup", RequestedIP: "203.0.113.10",
	})
	mustNoErr(t, "create request", err)
	wantEq(t, "domain normalized", req.DomainName, "tenanta.test")
	wantEq(t, "verify record name", req.VerifyRecordName, "_hermex-verify.tenanta.test")
	if !strings.HasPrefix(req.VerifyRecordValue, OnboardingVerifyValuePrefix) {
		t.Fatalf("unexpected verify value %q", req.VerifyRecordValue)
	}
	if !VerifyOnboardingTXTRecord([]string{`"` + req.VerifyRecordValue + `"`}, req.VerifyToken) {
		t.Fatal("expected exact TXT token match")
	}
	if VerifyOnboardingTXTRecord([]string{req.VerifyRecordValue + "x"}, req.VerifyToken) {
		t.Fatal("mismatched TXT token must be rejected")
	}

	assertOnboardingHashAndStatusToken(t, d, req, statusTok)

	// Competing unverified claim for the same domain is allowed and superseded on winner activation.
	rival, _, err := d.CreateDomainOnboardingRequest(DomainOnboardingCreateInput{
		DomainName: "tenanta.test", CreateOrg: true, OrgName: "Rival Org",
	})
	mustNoErr(t, "create rival claim", err)

	maildirFor := func(addr string) string { return filepath.Join(root, "mbox", addr) }
	activated, err := d.ActivateDomainOnboardingRequest(req.ID, filepath.Join(root, "dom", "tenanta.test"), maildirFor)
	mustNoErr(t, "activate request", err)
	wantEq(t, "status active", activated.Status, OnboardingStatusActive)
	if activated.DomainID <= 0 || activated.ActivatedOrgID <= 0 || activated.AdminUserID <= 0 {
		t.Fatalf("expected created entity IDs, got %+v", activated)
	}
	wantLocalDomain(t, d, "tenanta.test", true)
	_, authOK := d.Authenticate("owner@tenanta.test", "StrongPass!Onboarding1")
	wantEq(t, "created admin authenticates", authOK, true)
	roles, err := d.AdminRoles(activated.AdminUserID)
	mustNoErr(t, "read admin roles", err)
	wantEq(t, "admin role count", len(roles), 1)
	wantEq(t, "admin role is org", roles[0].Role, "org")
	wantEq(t, "admin role scope", roles[0].ScopeID, activated.ActivatedOrgID)

	rivalAfter, _, err := d.GetDomainOnboardingRequest(rival.ID)
	mustNoErr(t, "reload rival claim", err)
	wantEq(t, "rival claim superseded", rivalAfter.Status, OnboardingStatusSuperseded)

	// Existing domain is rejected immediately.
	_, _, err = d.CreateDomainOnboardingRequest(DomainOnboardingCreateInput{
		DomainName: "tenanta.test", CreateOrg: true, OrgName: "Dup",
	})
	if !errors.Is(err, ErrOnboardingDomainExists) {
		t.Fatalf("duplicate domain err = %v, want ErrOnboardingDomainExists", err)
	}
}

func TestDomainOnboardingOrgQuotaCancelAndExpiry(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, domID := seedQuotaOrg(t, d, root, "CappedOrg", "first.test")
	if domID <= 0 {
		t.Fatal("expected seeded domain id")
	}
	_, err := d.SetOrgQuotas(orgID, OrgQuotas{MaxDomains: 1})
	mustNoErr(t, "set max_domains=1", err)

	req, _, err := d.CreateDomainOnboardingRequest(DomainOnboardingCreateInput{
		DomainName: "second.test", OrgID: orgID,
	})
	mustNoErr(t, "create capped request", err)
	_, err = d.ActivateDomainOnboardingRequest(req.ID, filepath.Join(root, "second.test"), nil)
	if !errors.Is(err, ErrOrgQuotaExceeded) {
		t.Fatalf("quota overflow err = %v, want ErrOrgQuotaExceeded", err)
	}
	wantLocalDomain(t, d, "second.test", false)

	// Mark activation failed after verification, raise quota, and retry activation cleanly.
	mustNoErr(t, "mark failed", d.MarkDomainOnboardingActivationFailed(req.ID, time.Now().UnixMilli(), err.Error()))
	_, err = d.SetOrgQuotas(orgID, OrgQuotas{MaxDomains: 2})
	mustNoErr(t, "raise max_domains=2", err)
	retried, err := d.ActivateDomainOnboardingRequest(req.ID, filepath.Join(root, "second.test"), nil)
	mustNoErr(t, "retry activation", err)
	wantEq(t, "retry active", retried.Status, OnboardingStatusActive)
	wantLocalDomain(t, d, "second.test", true)

	// Cancel & expire paths.
	cancelReq, _, err := d.CreateDomainOnboardingRequest(DomainOnboardingCreateInput{DomainName: "cancel.test"})
	mustNoErr(t, "create cancel req", err)
	ok, err := d.CancelDomainOnboardingRequest(cancelReq.ID)
	mustNoErr(t, "cancel req", err)
	wantEq(t, "cancelled", ok, true)
	_, err = d.CancelDomainOnboardingRequest(cancelReq.ID)
	if !errors.Is(err, ErrOnboardingConflict) {
		t.Fatalf("re-cancel err = %v, want ErrOnboardingConflict", err)
	}

	expReq, _, err := d.CreateDomainOnboardingRequest(DomainOnboardingCreateInput{DomainName: "expire.test"})
	mustNoErr(t, "create exp req", err)
	_, err = d.db.Exec(`UPDATE domain_onboarding_requests SET expires_at = 100 WHERE id = ?`, expReq.ID)
	mustNoErr(t, "force expiry", err)
	n, err := d.ExpireStaleDomainOnboardingRequests(time.Now().UnixMilli())
	mustNoErr(t, "expire stale", err)
	wantEq(t, "expired count", n, int64(1))
	gotExp, _, err := d.GetDomainOnboardingRequest(expReq.ID)
	mustNoErr(t, "read expired req", err)
	wantEq(t, "expired status", gotExp.Status, OnboardingStatusExpired)
}

func wantLocalDomain(t *testing.T, d *SQLDirectory, domain string, want bool) {
	t.Helper()
	got, err := d.IsLocalDomain(domain)
	mustNoErr(t, "IsLocalDomain "+domain, err)
	wantEq(t, "IsLocalDomain "+domain, got, want)
}

func assertOnboardingHashAndStatusToken(t *testing.T, d *SQLDirectory, req DomainOnboardingRequest, statusTok string) {
	t.Helper()
	var storedHash string
	mustNoErr(t, "read stored hash", d.db.QueryRow(`SELECT admin_password_hash FROM domain_onboarding_requests WHERE id = ?`, req.ID).Scan(&storedHash))
	if strings.Contains(storedHash, "StrongPass!Onboarding1") || !strings.HasPrefix(storedHash, "$6$") {
		t.Fatalf("unexpected stored password hash: %q", storedHash)
	}
	byTok, found, err := d.GetDomainOnboardingRequestByStatusToken(statusTok)
	mustNoErr(t, "lookup by status token", err)
	wantEq(t, "status token found", found, true)
	wantEq(t, "status token matches id", byTok.ID, req.ID)
	_, foundBad, err := d.GetDomainOnboardingRequestByStatusToken("wrong-token")
	mustNoErr(t, "lookup bad status token", err)
	wantEq(t, "bad status token not found", foundBad, false)
}
