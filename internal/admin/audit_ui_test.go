package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAuditUIPageVerifyAndRetention(t *testing.T) {
	d := systemAdminDir()
	id1, err := d.RecordAuditEvent(directory.AuditEvent{
		Source: directory.AuditSourceMCP, Category: "user", Action: "user.create",
		Actor: "admin@acme.test", AuthTokenID: 9, AuthTokenName: "Deploy Agent",
		RemoteIP: "198.51.100.99", CorrelationID: "corr-ui-1", Target: "new@acme.test",
	})
	if err != nil || id1 <= 0 {
		t.Fatalf("seed audit event: id=%d err=%v", id1, err)
	}
	ts, sink := loggingAdminServer(t, d)
	if sink == nil {
		t.Fatal("expected sink")
	}
	session, csrf := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/audit?token_id=9", session), http.StatusOK, "GET /admin/ui/audit")
	if !strings.Contains(page, "Deploy Agent") || !strings.Contains(page, "198.51.100.99") || !strings.Contains(page, "corr-ui-1") {
		t.Fatalf("audit page missing correlation metadata:\n%s", page)
	}

	verifyResp := htmxPOST(t, ts, "/admin/ui/audit/verify", session, csrf, url.Values{})
	verifyBody := wantBody(t, verifyResp, http.StatusOK, "POST /admin/ui/audit/verify")
	if !strings.Contains(verifyBody, "Audit hash chain is intact") {
		t.Fatalf("unexpected verify UI panel: %s", verifyBody)
	}

	retResp := htmxPOST(t, ts, "/admin/ui/audit-retention", session, csrf, url.Values{"audit_retention_days": {"45"}})
	retBody := wantBody(t, retResp, http.StatusOK, "POST /admin/ui/audit-retention")
	if !strings.Contains(retBody, "Audit retention saved") {
		t.Fatalf("unexpected retention UI panel: %s", retBody)
	}
	wantEq(t, d.auditSettings.RetentionDays, 45, "stored audit retention")
}

func TestAuditUIRefusesUnauthorizedAndDomainRetention(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 15,
		perms:   []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
		domains: []directory.DomainInfo{{ID: 1, Name: "acme.test"}},
	}
	id2, err := d.RecordAuditEvent(directory.AuditEvent{
		Source: directory.AuditSourceAdminAPI, Category: "user", Action: "user.create",
		Actor: "adm@acme.test", Target: "a@acme.test", DomainID: 1,
	})
	if err != nil || id2 <= 0 {
		t.Fatalf("seed dom1 event: id=%d err=%v", id2, err)
	}
	id3, err := d.RecordAuditEvent(directory.AuditEvent{
		Source: directory.AuditSourceAdminAPI, Category: "user", Action: "user.create",
		Actor: "adm@other.test", Target: "b@other.test", DomainID: 2,
	})
	if err != nil || id3 <= 0 {
		t.Fatalf("seed dom2 event: id=%d err=%v", id3, err)
	}

	ts, sink := loggingAdminServer(t, d)
	if sink == nil {
		t.Fatal("expected sink")
	}
	session, csrf := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/audit", session), http.StatusOK, "domain admin UI audit")
	if !strings.Contains(page, "a@acme.test") || strings.Contains(page, "b@other.test") {
		t.Fatalf("domain admin UI showed foreign domain event")
	}

	wantStatus(t, htmxPOST(t, ts, "/admin/ui/audit/verify", session, csrf, url.Values{}), http.StatusForbidden, "domain admin UI verify")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/audit-retention", session, csrf, url.Values{"audit_retention_days": {"30"}}), http.StatusForbidden, "domain admin UI retention")
}
