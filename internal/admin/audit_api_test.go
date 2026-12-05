package admin

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func mustJSONRequest(t *testing.T, tsURL, method, path, session, csrf, remoteIP, body string) *http.Response {
	t.Helper()
	var bodyReader *strings.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	} else {
		bodyReader = strings.NewReader("")
	}
	req, err := http.NewRequest(method, tsURL+path, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, path, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set(csrfHeader, csrf)
	}
	if remoteIP != "" {
		req.Header.Set("X-Forwarded-For", remoteIP)
	}
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, path, err)
	}
	return resp
}

func TestAuditMiddlewareCapturesSourcesAndRedactsSecrets(t *testing.T) {
	d := systemAdminDir()
	d.domains = []directory.DomainInfo{{ID: 1, Name: "acme.test"}}
	d.domainDetail = directory.DomainDetail{ID: 1, Name: "acme.test"}
	ts, sink := loggingAdminServer(t, d)
	if sink == nil {
		t.Fatal("expected sink")
	}
	session, csrf := loginCookies(t, ts)

	resp := mustJSONRequest(t, ts.URL, http.MethodPost, "/admin/users", session, csrf, "203.0.113.44",
		`{"email":"bob@acme.test","password":"SuperSecretPassword!123","displayname":"Bob"}`)
	wantStatus(t, resp, http.StatusCreated, "POST /admin/users")

	listResp := mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit?action=user.create", session, "", "", "")
	body := wantBody(t, listResp, http.StatusOK, "GET /admin/audit")

	var out struct {
		Events []directory.AuditEvent `json:"events"`
		Total  int                    `json:"total"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode audit response: %v", err)
	}
	if out.Total != 1 || len(out.Events) != 1 {
		t.Fatalf("expected 1 user.create audit event, got total=%d len=%d", out.Total, len(out.Events))
	}
	ev := out.Events[0]
	wantEq(t, ev.Source, directory.AuditSourceAdminAPI, "source")
	wantEq(t, ev.Target, "bob@acme.test", "target")
	wantEq(t, ev.DomainID, int64(1), "domain_id")
	wantEq(t, ev.Actor, "admin@hermex.test", "actor")
	wantEq(t, ev.RemoteIP, "203.0.113.44", "remote_ip")
	if strings.Contains(ev.DetailsJSON, "SuperSecretPassword") {
		t.Fatalf("audit details leaked plaintext password: %s", ev.DetailsJSON)
	}
	if ev.CorrelationID == "" || ev.EventHash == "" {
		t.Fatalf("missing correlation_id or event_hash: %+v", ev)
	}
}

func TestAuditRBACTenantIsolationAndROEnforcement(t *testing.T) {
	d := &fakeDir{
		authOK:       true,
		uid:          20,
		perms:        []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}},
		domains:      []directory.DomainInfo{{ID: 1, Name: "acme.test"}, {ID: 2, Name: "other.test"}},
		domainDetail: directory.DomainDetail{ID: 1, Name: "acme.test"},
	}
	ev1ID, err := d.RecordAuditEvent(directory.AuditEvent{
		Source: directory.AuditSourceAdminAPI, Category: "user", Action: "user.create",
		Actor: "adm@acme.test", Target: "u1@acme.test", DomainID: 1,
	})
	if err != nil {
		t.Fatalf("seed ev1: %v", err)
	}
	ev2ID, err := d.RecordAuditEvent(directory.AuditEvent{
		Source: directory.AuditSourceMCP, Category: "user", Action: "user.delete",
		Actor: "sys@other.test", Target: "u2@other.test", DomainID: 2,
	})
	if err != nil {
		t.Fatalf("seed ev2: %v", err)
	}

	ts, sink := loggingAdminServer(t, d)
	if sink == nil {
		t.Fatal("expected sink")
	}
	session, csrf := loginCookies(t, ts)

	listBody := wantBody(t, mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit", session, "", "", ""), http.StatusOK, "domain admin list audit")
	if !strings.Contains(listBody, "u1@acme.test") || strings.Contains(listBody, "u2@other.test") {
		t.Fatalf("domain admin saw wrong tenant events: %s", listBody)
	}

	wantStatus(t, mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit/"+jsonIntStr(ev1ID), session, "", "", ""), http.StatusOK, "own domain audit event")
	wantStatus(t, mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit/"+jsonIntStr(ev2ID), session, "", "", ""), http.StatusForbidden, "foreign domain audit event")
	wantStatus(t, mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit/verify", session, "", "", ""), http.StatusForbidden, "domain admin verify audit")
	wantStatus(t, mustJSONRequest(t, ts.URL, http.MethodPut, "/admin/audit/settings", session, csrf, "", `{"retention_days":30}`), http.StatusForbidden, "domain admin audit retention")
}

func jsonIntStr(v int64) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "0"
	}
	return string(b)
}

func TestAuditExportCSVFormulaInjectionAndSelfAudit(t *testing.T) {
	d := systemAdminDir()
	id1, err := d.RecordAuditEvent(directory.AuditEvent{
		Source: directory.AuditSourceAdminAPI, Category: "user", Action: "user.update",
		Actor: "=CMD|' /C calc'!A0", Target: "@evil.test", DetailsJSON: `{"note":"+1+1"}`,
	})
	if err != nil || id1 <= 0 {
		t.Fatalf("seed formula event: id=%d err=%v", id1, err)
	}

	ts, sink := loggingAdminServer(t, d)
	if sink == nil {
		t.Fatal("expected sink")
	}
	session, csrf := loginCookies(t, ts)
	if csrf == "" {
		t.Fatal("expected csrf")
	}

	csvBody := wantBody(t, mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit/export?format=csv&action=user.update", session, "", "", ""), http.StatusOK, "export csv")
	r := csv.NewReader(bytes.NewBufferString(csvBody))
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("parse RFC 4180 csv: %v", err)
	}
	if len(rows) < 2 {
		t.Fatalf("expected header + data rows, got %d", len(rows))
	}
	joined := strings.Join(rows[1], ",")
	if !strings.Contains(joined, "'=CMD") || !strings.Contains(joined, "'@evil.test") {
		t.Fatalf("formula injection not neutralized in CSV row: %q", joined)
	}

	ndjsonBody := wantBody(t, mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit/export?format=ndjson", session, "", "", ""), http.StatusOK, "export ndjson")
	if !strings.Contains(ndjsonBody, `"action":"audit.export"`) {
		t.Fatalf("expected audit.export self-audit event in subsequent export: %s", ndjsonBody)
	}

	wantStatus(t, mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit/export?format=xml", session, "", "", ""), http.StatusBadRequest, "invalid export format")
}

func TestAuditVerifyAndRetentionAPI(t *testing.T) {
	d := systemAdminDir()
	id2, err := d.RecordAuditEvent(directory.AuditEvent{
		Source: directory.AuditSourceCLI, Category: "system", Action: "system.test", Actor: "cli:root",
	})
	if err != nil || id2 <= 0 {
		t.Fatalf("seed audit event: id=%d err=%v", id2, err)
	}
	ts, sink := loggingAdminServer(t, d)
	if sink == nil {
		t.Fatal("expected sink")
	}
	session, csrf := loginCookies(t, ts)

	verBody := wantBody(t, mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit/verify", session, "", "", ""), http.StatusOK, "verify chain")
	var ver directory.AuditVerifyResult
	if uErr := json.Unmarshal([]byte(verBody), &ver); uErr != nil || !ver.Valid || ver.Checked == 0 {
		t.Fatalf("unexpected verify result err=%v res=%+v", uErr, ver)
	}

	wantStatus(t, mustJSONRequest(t, ts.URL, http.MethodPut, "/admin/audit/settings", session, csrf, "", `{"retention_days":-5}`), http.StatusBadRequest, "negative retention")
	setBody := wantBody(t, mustJSONRequest(t, ts.URL, http.MethodPut, "/admin/audit/settings", session, csrf, "", `{"retention_days":180}`), http.StatusOK, "set retention")
	if !strings.Contains(setBody, `"retention_days":180`) {
		t.Fatalf("unexpected audit settings response: %s", setBody)
	}

	// Tamper stored record and prove verify detects corruption.
	d.auditEvents[0].Target = "corrupted"
	badBody := wantBody(t, mustJSONRequest(t, ts.URL, http.MethodGet, "/admin/audit/verify", session, "", "", ""), http.StatusOK, "verify broken chain")
	if !strings.Contains(badBody, `"valid":false`) {
		t.Fatalf("expected valid=false after tamper, got: %s", badBody)
	}
}
