package admin

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/dmarctools"
	"hermex/internal/mailreport"
)

func sampleRUFEML(subject, ip string) string {
	return "From: dmarc@reporter.example\r\n" +
		"To: postmaster@scima.test\r\n" +
		"Subject: Report Domain: scima.test Submitter: reporter.example\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/report; report-type=feedback-report; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: text/plain\r\n\r\nFailure report.\r\n" +
		"--b1\r\nContent-Type: message/feedback-report\r\n\r\n" +
		"Feedback-Type: auth-failure\r\n" +
		"User-Agent: Reporter/1.0\r\n" +
		"Version: 1\r\n" +
		"Original-Mail-From: bad@scima.test\r\n" +
		"Original-Rcpt-To: victim@example.org\r\n" +
		"Source-IP: " + ip + "\r\n" +
		"Authentication-Results: mx.example.org; dmarc=fail\r\n" +
		"Auth-Failure: dmarc\r\n" +
		"Identity-Alignment: none\r\n" +
		"DKIM-Domain: scima.test\r\n" +
		"Delivery-Result: reject\r\n" +
		"--b1\r\nContent-Type: text/rfc822-headers\r\n\r\n" +
		"From: bad@scima.test\r\n" +
		"To: victim@example.org\r\n" +
		"Subject: " + subject + "\r\n" +
		"Authorization: Bearer secret-tok\r\n\r\n" +
		"--b1--\r\n"
}

func TestDMARCSPFRESTAndRBAC(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	env.srv.resolver = fakeResolver{
		txt: map[string][]string{
			"scima.test":       {"v=spf1 include:_spf.vendor.test -all"},
			"_spf.vendor.test": {"v=spf1 ip4:198.51.100.10 -all"},
		},
		mx:   map[string][]*net.MX{},
		host: map[string][]string{},
	}
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@scima.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@scima.test", "StrongPass123!")
	assertDMARCPolicyREST(t, env, sysSess, sysCSRF, domSess, domCSRF)
	assertSPFFlattenerAndDriftREST(t, env, sysSess, sysCSRF, domSess, domCSRF)
	assertDMARCSimulatorREST(t, env, sysSess, sysCSRF)
	assertDMARCSPFUIPages(t, env, sysSess)
}

func assertDMARCPolicyREST(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	domA := "/admin/domains/" + itoa64(env.domA)
	domB := "/admin/domains/" + itoa64(env.domB)
	badPol := map[string]any{"p": "invalid", "pct": 100}
	goodPol := map[string]any{
		"p": "quarantine", "sp": "reject", "pct": 50, "adkim": "s", "aspf": "r",
		"rua_uri": "mailto:postmaster@scima.test", "ruf_enabled": true,
		"ruf_uri": "mailto:ruf@scima.test", "fo": "1:d", "redact_ruf_pii": true,
	}
	assertRESTStatus(t, env, http.MethodPut, domA+"/dmarc-policy", sysSess, "", goodPol, http.StatusForbidden, "missing CSRF")
	assertRESTStatus(t, env, http.MethodPut, domB+"/dmarc-policy", domSess, domCSRF, goodPol, http.StatusForbidden, "cross-domain write")
	assertRESTStatus(t, env, http.MethodPut, domA+"/dmarc-policy", sysSess, sysCSRF, badPol, http.StatusBadRequest, "invalid policy p")
	assertRESTStatus(t, env, http.MethodPut, domA+"/dmarc-policy", domSess, domCSRF, goodPol, http.StatusOK, "domain admin save policy")
	resp := doAliasAdminJSON(t, env.ts, http.MethodGet, domA+"/dmarc-policy", domSess, domCSRF, nil)
	defer closeRespBody(t, resp)
	var out struct {
		Record string `json:"record"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Record, "ruf=mailto:ruf@scima.test") || !strings.Contains(out.Record, "pct=50") {
		t.Fatalf("unexpected DMARC record: %q", out.Record)
	}
}

func assertSPFFlattenerAndDriftREST(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	domA := "/admin/domains/" + itoa64(env.domA)
	domB := "/admin/domains/" + itoa64(env.domB)
	assertRESTStatus(t, env, http.MethodPost, domA+"/spf-validate", sysSess, sysCSRF, map[string]any{
		"record": strings.Repeat("a", 5000),
	}, http.StatusBadRequest, "oversized SPF record")
	assertRESTStatus(t, env, http.MethodPut, domB+"/spf-flattener", domSess, domCSRF, map[string]any{
		"enabled": true, "source_record": "v=spf1 include:_spf.vendor.test -all",
	}, http.StatusForbidden, "cross-domain flattener write")
	resp := doAliasAdminJSON(t, env.ts, http.MethodPut, domA+"/spf-flattener", sysSess, sysCSRF, map[string]any{
		"enabled": true, "source_record": "v=spf1 include:_spf.vendor.test -all", "refresh_interval_s": 600,
	})
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save flattener status=%d want 200", resp.StatusCode)
	}
	env.srv.resolver = fakeResolver{
		txt: map[string][]string{
			"scima.test":       {"v=spf1 include:_spf.vendor.test -all"},
			"_spf.vendor.test": {"v=spf1 ip4:198.51.100.20 -all"},
		},
		mx:   map[string][]*net.MX{},
		host: map[string][]string{},
	}
	refResp := doAliasAdminJSON(t, env.ts, http.MethodPost, domA+"/spf-flattener/refresh", sysSess, sysCSRF, map[string]any{})
	defer closeRespBody(t, refResp)
	var refOut struct {
		DriftDetected bool                         `json:"drift_detected"`
		Flattener     directory.DomainSPFFlattener `json:"flattener"`
	}
	if err := json.NewDecoder(refResp.Body).Decode(&refOut); err != nil {
		t.Fatal(err)
	}
	if !refOut.DriftDetected || !strings.Contains(refOut.Flattener.FlattenedRecord, "198.51.100.20") {
		t.Fatalf("expected drift detection and updated IP, got %+v", refOut)
	}
}

func assertDMARCSimulatorREST(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF string) {
	t.Helper()
	now := time.Now().UTC()
	src := directory.ReportSource{DomainID: env.domA, ReceivedAt: now.Unix(), Via: directory.ViaMail}
	agg := &mailreport.Aggregate{
		OrgName: "SimOrg", ReportID: "sim-1", Domain: "scima.test",
		Begin: now.Add(-time.Hour), End: now,
		Records: []mailreport.Record{
			{SourceIP: "198.51.100.1", Count: 10, Disposition: "none", DKIM: "pass", SPF: "pass", HeaderFrom: "scima.test", EnvelopeFrom: "scima.test", DKIMResults: []mailreport.AuthResult{{Domain: "scima.test", Result: "pass"}}},
			{SourceIP: "203.0.113.5", Count: 5, Disposition: "none", DKIM: "fail", SPF: "fail", HeaderFrom: "scima.test", EnvelopeFrom: "other.example"},
		},
	}
	if id, err := env.dir.StoreDMARCAggregate(src, agg); err != nil || id <= 0 {
		t.Fatalf("StoreDMARCAggregate: id=%d err=%v", id, err)
	}
	domA := "/admin/domains/" + itoa64(env.domA)
	badPct := 150
	assertRESTStatus(t, env, http.MethodPost, domA+"/dmarc-simulate", sysSess, sysCSRF, map[string]any{"pct": badPct}, http.StatusBadRequest, "pct > 100")
	assertRESTStatus(t, env, http.MethodPost, domA+"/dmarc-simulate", sysSess, sysCSRF, map[string]any{"adkim": "x"}, http.StatusBadRequest, "invalid adkim")
	resp := doAliasAdminJSON(t, env.ts, http.MethodPost, domA+"/dmarc-simulate", sysSess, sysCSRF, map[string]any{"adkim": "s", "aspf": "r", "pct": 100})
	defer closeRespBody(t, resp)
	var sim dmarctools.SimulationResult
	if err := json.NewDecoder(resp.Body).Decode(&sim); err != nil {
		t.Fatal(err)
	}
	if sim.TotalMessages != 15 || len(sim.RiskySenders) != 1 {
		t.Fatalf("unexpected simulation result: %+v", sim)
	}
}

func assertDMARCSPFUIPages(t *testing.T, env *scimIntegrationEnv, sysSess string) {
	t.Helper()
	for _, path := range []string{
		"/admin/ui/dmarc-spf?domain_id=" + itoa64(env.domA),
		"/admin/ui/reports?kind=failure",
	} {
		req, err := http.NewRequest(http.MethodGet, env.ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sysSess})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer closeRespBody(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("UI %s status=%d want 200", path, resp.StatusCode)
		}
	}
}

func TestDMARCSPFPIIRedactionAndExport(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@scima.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@scima.test", "StrongPass123!")
	compID := seedComplianceAdminUser(t, env)
	if compID <= 0 {
		t.Fatal("failed to seed compliance admin")
	}
	compSess, _ := adminLoginAs(t, env.ts, "comp@scima.test", "StrongPass123!")
	repID := ingestTestRUF(t, env, sysSess, sysCSRF)
	assertPIIRedactionMatrix(t, env, repID, sysSess, domSess, compSess)
	assertRUFExportAndDeleteGuards(t, env, repID, sysSess, sysCSRF, domSess, domCSRF)
}

func seedComplianceAdminUser(t *testing.T, env *scimIntegrationEnv) int64 {
	t.Helper()
	uid, err := env.dir.CreateUser("comp@scima.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.dir.CreateRole("ComplianceOnly", "Compliance role", []directory.Permission{{Name: directory.PermComplianceAdmin}}, []int64{uid}); err != nil {
		t.Fatal(err)
	}
	return uid
}

func ingestTestRUF(t *testing.T, env *scimIntegrationEnv, sysSess, sysCSRF string) int64 {
	t.Helper()
	assertRESTStatus(t, env, http.MethodPost, "/admin/reports/failures/ingest", sysSess, sysCSRF, map[string]any{
		"domain_id": env.domA, "raw_eml": "not a report",
	}, http.StatusBadRequest, "invalid ruf rejected")
	resp := doAliasAdminJSON(t, env.ts, http.MethodPost, "/admin/reports/failures/ingest", sysSess, sysCSRF, map[string]any{
		"domain_id": env.domA, "raw_eml": sampleRUFEML("Private Payroll", "198.51.100.77"),
	})
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ingest ruf status=%d want 201", resp.StatusCode)
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.ID <= 0 {
		t.Fatalf("decode ingest id: %+v err=%v", out, err)
	}
	return out.ID
}

func assertPIIRedactionMatrix(t *testing.T, env *scimIntegrationEnv, repID int64, sysSess, domSess, compSess string) {
	t.Helper()
	path := "/admin/reports/failures/" + itoa64(repID)
	redacted := fetchFailureHeaders(t, env, path, sysSess)
	if strings.Contains(redacted, "Private Payroll") || strings.Contains(redacted, "secret-tok") {
		t.Fatalf("default response leaked PII headers: %s", redacted)
	}
	domRaw := fetchFailureHeaders(t, env, path+"?raw=1", domSess)
	if strings.Contains(domRaw, "Private Payroll") || strings.Contains(domRaw, "secret-tok") {
		t.Fatalf("domain admin bypassed PII redaction with raw=1: %s", domRaw)
	}
	compRaw := fetchFailureHeaders(t, env, path+"?raw=1", compSess)
	if !strings.Contains(compRaw, "Private Payroll") {
		t.Fatalf("ComplianceAdmin with raw=1 expected unredacted headers, got: %s", compRaw)
	}
	sysRaw := fetchFailureHeaders(t, env, path+"?raw=1", sysSess)
	if !strings.Contains(sysRaw, "Private Payroll") {
		t.Fatalf("SystemAdmin with raw=1 expected unredacted headers, got: %s", sysRaw)
	}
}

func fetchFailureHeaders(t *testing.T, env *scimIntegrationEnv, path, sess string) string {
	t.Helper()
	resp := doAliasAdminJSON(t, env.ts, http.MethodGet, path, sess, "", nil)
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status=%d want 200", path, resp.StatusCode)
	}
	var f directory.DMARCFailure
	if err := json.NewDecoder(resp.Body).Decode(&f); err != nil {
		t.Fatal(err)
	}
	return f.OriginalHeaders
}

func assertRUFExportAndDeleteGuards(t *testing.T, env *scimIntegrationEnv, repID int64, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	csvResp := doAliasAdminJSON(t, env.ts, http.MethodGet, "/admin/reports/failures/export?format=csv&source_ip=198.51.100.77", domSess, "", nil)
	defer closeRespBody(t, csvResp)
	if csvResp.StatusCode != http.StatusOK || !strings.Contains(csvResp.Header.Get("Content-Type"), "text/csv") {
		t.Fatalf("CSV export status=%d type=%q", csvResp.StatusCode, csvResp.Header.Get("Content-Type"))
	}
	domBRepID, err := env.dir.StoreDMARCFailure(directory.ReportSource{DomainID: env.domB, ReceivedAt: time.Now().UTC().Unix(), Via: directory.ViaMail}, &mailreport.Failure{
		ArrivalDate: time.Now().UTC(), SourceIP: "203.0.113.99", ReportedDomain: "scimb.test", AuthFailure: "dmarc",
	})
	if err != nil {
		t.Fatal(err)
	}
	assertRESTStatus(t, env, http.MethodDelete, "/admin/reports/failures/"+itoa64(domBRepID), domSess, domCSRF, nil, http.StatusNotFound, "cross-domain delete returns 404")
	assertRESTStatus(t, env, http.MethodDelete, "/admin/reports/failures/"+itoa64(repID), sysSess, sysCSRF, nil, http.StatusNoContent, "sysadmin delete succeeds")
}

func TestDMARCSPFMCPReadOnlyToken(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	tok := createReadOnlyMCPToken(t, env, env.sysID, "DMARCSPFRO")
	sess := connectMCPClient(t, env.ts.URL+"/admin/mcp", tok)
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_dmarc_failures", Arguments: map[string]any{}})
	if err != nil || res.IsError || !strings.Contains(mcpFirstContentText(res), "[") {
		t.Fatalf("list_dmarc_failures failed: err=%v isErr=%v", err, res.IsError)
	}
	wRes, wErr := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "set_domain_dmarc_policy",
		Arguments: map[string]any{"domain": "scima.test", "p": "reject", "pct": 100},
	})
	if wErr == nil && wRes != nil && !wRes.IsError {
		t.Fatal("read-only MCP token must not update DMARC policy")
	}
}
