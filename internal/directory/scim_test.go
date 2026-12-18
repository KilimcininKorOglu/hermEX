package directory

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type scimSeed struct {
	d       *SQLDirectory
	orgA    int64
	orgB    int64
	domA    int64
	domB    int64
	aliceID int64
	bobID   int64
}

func seedSCIMDirectory(t *testing.T) scimSeed {
	t.Helper()
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	orgA, err := d.CreateOrg("SCIM Org A", "")
	if err != nil {
		t.Fatalf("CreateOrg A: %v", err)
	}
	orgB, err := d.CreateOrg("SCIM Org B", "")
	if err != nil {
		t.Fatalf("CreateOrg B: %v", err)
	}
	domA := mustCreateDomain(t, d, t.TempDir(), "scim-a.test")
	domB := mustCreateDomain(t, d, t.TempDir(), "scim-b.test")
	if _, err := d.AssignDomainToOrg(domA, orgA); err != nil {
		t.Fatalf("AssignDomainToOrg A: %v", err)
	}
	if _, err := d.AssignDomainToOrg(domB, orgB); err != nil {
		t.Fatalf("AssignDomainToOrg B: %v", err)
	}
	aliceID, err := d.CreateUser("alice@scim-a.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	bobID, err := d.CreateUser("bob@scim-b.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	return scimSeed{d: d, orgA: orgA, orgB: orgB, domA: domA, domB: domB, aliceID: aliceID, bobID: bobID}
}

func TestSCIMTokenValidationAndScopes(t *testing.T) {
	s := seedSCIMDirectory(t)
	if _, _, err := s.d.CreateSCIMToken(SCIMTokenCreateInput{Name: "bad", ScopeType: "bad"}); !errors.Is(err, ErrInvalidSCIMToken) {
		t.Fatalf("want ErrInvalidSCIMToken for bad scope, got %v", err)
	}
	if _, _, err := s.d.CreateSCIMToken(SCIMTokenCreateInput{Name: "bad-dom", ScopeType: SCIMScopeOrg, ScopeID: s.orgA, DefaultDomainID: s.domB}); !errors.Is(err, ErrInvalidSCIMToken) {
		t.Fatalf("want ErrInvalidSCIMToken for cross-org default domain, got %v", err)
	}
	raw, info, err := s.d.CreateSCIMToken(SCIMTokenCreateInput{
		Name: "Entra Domain A", ScopeType: SCIMScopeDomain, ScopeID: s.domA, CreatedBy: "postmaster@scim-a.test",
	})
	if err != nil {
		t.Fatalf("CreateSCIMToken domain: %v", err)
	}
	if !strings.HasPrefix(raw, SCIMTokenPrefix) || info.DefaultDomainID != s.domA || info.DeleteMode != SCIMDeleteModeSuspend {
		t.Fatalf("unexpected domain token info: raw=%q info=%+v", raw, info)
	}
	assertSCIMAuthDomain(t, s.d, raw, s.domA, s.domB)
}

func assertSCIMAuthDomain(t *testing.T, d *SQLDirectory, raw string, allowDom, denyDom int64) {
	t.Helper()
	auth, ok, err := d.AuthenticateSCIMToken(raw)
	if err != nil || !ok {
		t.Fatalf("AuthenticateSCIMToken failed: ok=%v err=%v", ok, err)
	}
	if !auth.AllowsDomain(allowDom) || auth.AllowsDomain(denyDom) {
		t.Fatalf("unexpected scope permissions: %+v", auth)
	}
}

func requireSCIMRejected(t *testing.T, d *SQLDirectory, raw, reason string) {
	t.Helper()
	if _, valid, err := d.AuthenticateSCIMToken(raw); err != nil || valid {
		t.Fatalf("%s token must be rejected: valid=%v err=%v", reason, valid, err)
	}
}

func TestSCIMTokenDisableExpiryAndRevoke(t *testing.T) {
	s := seedSCIMDirectory(t)
	raw, info, err := s.d.CreateSCIMToken(SCIMTokenCreateInput{
		Name: "Okta Org A", ScopeType: SCIMScopeOrg, ScopeID: s.orgA, DefaultDomainID: s.domA,
		DeleteMode: SCIMDeleteModeHardDelete, ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("CreateSCIMToken org: %v", err)
	}
	if ok, sErr := s.d.SetSCIMTokenEnabled(info.ID, false); sErr != nil || !ok {
		t.Fatalf("SetSCIMTokenEnabled(false): ok=%v err=%v", ok, sErr)
	}
	requireSCIMRejected(t, s.d, raw, "disabled")
	assertSCIMExpiryAndRevoke(t, s.d, info.ID)
}

func assertSCIMExpiryAndRevoke(t *testing.T, d *SQLDirectory, tokenID int64) {
	t.Helper()
	if _, _, err := d.CreateSCIMToken(SCIMTokenCreateInput{Name: "expired", ScopeType: SCIMScopeSystem, ExpiresAt: -1}); !errors.Is(err, ErrInvalidSCIMToken) {
		t.Fatalf("negative expires_at must fail: %v", err)
	}
	expRaw, _, err := d.CreateSCIMToken(SCIMTokenCreateInput{
		Name: "Past", ScopeType: SCIMScopeSystem, ExpiresAt: time.Now().Add(-time.Second).Unix(),
	})
	if err != nil {
		t.Fatalf("CreateSCIMToken past: %v", err)
	}
	requireSCIMRejected(t, d, expRaw, "expired")
	if ok, dErr := d.DeleteSCIMToken(tokenID); dErr != nil || !ok {
		t.Fatalf("DeleteSCIMToken: ok=%v err=%v", ok, dErr)
	}
	if _, found, gErr := d.GetSCIMToken(tokenID); gErr != nil || found {
		t.Fatalf("revoked token still found: found=%v err=%v", found, gErr)
	}
}

func TestSCIMUserAndGroupLinksKeepLDAPExternIDIntact(t *testing.T) {
	s := seedSCIMDirectory(t)
	assertSCIMUserLinkLifecycle(t, s)
	assertSCIMGroupLinkLifecycle(t, s)
}

func assertSCIMUserLinkLifecycle(t *testing.T, s scimSeed) {
	t.Helper()
	link, err := s.d.EnsureSCIMUserLink(s.aliceID, "ext-alice-1")
	if err != nil || link.SCIMID == "" || link.Version != 1 || link.ExternalID != "ext-alice-1" {
		t.Fatalf("unexpected user link: %+v err=%v", link, err)
	}
	assertSCIMUserLinkTouchAndLookup(t, s.d, s.aliceID, link.SCIMID)
}

func assertSCIMUserLinkTouchAndLookup(t *testing.T, d *SQLDirectory, userID int64, scimID string) {
	t.Helper()
	touched, err := d.TouchSCIMUserLink(userID, "ext-alice-2", true)
	if err != nil || touched.SCIMID != scimID || touched.Version != 2 || touched.ExternalID != "ext-alice-2" {
		t.Fatalf("unexpected touched link: %+v err=%v", touched, err)
	}
	u, got, found, err := d.LookupSCIMUserBySCIMID(scimID)
	if err != nil || !found || u.Username != "alice@scim-a.test" || u.LDAP || got.SCIMID != scimID {
		t.Fatalf("LookupSCIMUserBySCIMID failed: u=%+v got=%+v found=%v err=%v", u, got, found, err)
	}
}

func assertSCIMGroupLinkLifecycle(t *testing.T, s scimSeed) {
	t.Helper()
	mlID, err := s.d.CreateMList("eng@scim-a.test", 0, 0)
	if err != nil {
		t.Fatalf("CreateMList: %v", err)
	}
	glink, err := s.d.EnsureSCIMGroupLink(mlID, "grp-1", "Engineering")
	if err != nil || glink.DisplayName != "Engineering" || glink.Version != 1 {
		t.Fatalf("EnsureSCIMGroupLink failed: %+v err=%v", glink, err)
	}
	ml, domID, foundLink, found, err := s.d.LookupSCIMGroupBySCIMID(glink.SCIMID)
	if err != nil || !found || domID != s.domA || ml.LDAPMastered || foundLink.DisplayName != "Engineering" {
		t.Fatalf("LookupSCIMGroupBySCIMID failed: ml=%+v dom=%d link=%+v found=%v err=%v", ml, domID, foundLink, found, err)
	}
}
