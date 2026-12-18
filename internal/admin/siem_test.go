package admin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func newSIEMAPIFakeDir() *multiRoleWebhookDir {
	d := newWebhookAPIFakeDir()
	d.permsByUser[4] = []directory.Permission{{Name: directory.PermAuditReader}}
	return d
}

func TestAdminSIEMRBACSSRFAndCEFLEEFExports(t *testing.T) {
	d := newSIEMAPIFakeDir()
	if _, err := d.RecordAuditEvent(directory.AuditEvent{
		Source: directory.AuditSourceAdminAPI, Category: "role", Action: "role.grant",
		Outcome: directory.AuditOutcomeSuccess, Actor: "sys@a.test", Target: "bob@a.test", DomainID: 1,
	}); err != nil {
		t.Fatal(err)
	}
	srv, ts := newWebhookTestServer(t, d)
	sessSys, csrfSys := makeObsAdminSession(t, srv, "sys@a.test", 1)
	sessRO, csrfRO := makeObsAdminSession(t, srv, "ro@a.test", 2)
	sessDom, _ := makeObsAdminSession(t, srv, "dom@a.test", 3)
	sessAud, csrfAud := makeObsAdminSession(t, srv, "aud@a.test", 4)

	// SSRF refusal without allow_internal
	stSSRF, bodySSRF := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/siem/sinks", sessSys, csrfSys, map[string]any{
		"name": "SSRF", "kind": "syslog_tls", "endpoint": "127.0.0.1:6514", "allow_internal": false,
	})
	if stSSRF != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF syslog endpoint, got %d (%s)", stSSRF, bodySSRF)
	}

	assertSIEMRBACMatrix(t, ts.URL, sessRO, csrfRO, sessDom, sessAud, csrfAud)
	assertAuditCEFAndLEEFExports(t, ts.URL, sessAud)
}

func assertSIEMRBACMatrix(t *testing.T, baseURL, sessRO, csrfRO, sessDom, sessAud, csrfAud string) {
	t.Helper()
	cROGet, _ := doAdminWebhookJSONReq(t, http.MethodGet, baseURL+"/admin/siem/sinks", sessRO, "", nil)
	cROPost, _ := doAdminWebhookJSONReq(t, http.MethodPost, baseURL+"/admin/siem/flush", sessRO, csrfRO, map[string]any{})
	cDomGet, _ := doAdminWebhookJSONReq(t, http.MethodGet, baseURL+"/admin/siem/sinks", sessDom, "", nil)
	cAudGet, _ := doAdminWebhookJSONReq(t, http.MethodGet, baseURL+"/admin/siem/sinks", sessAud, "", nil)
	cAudPost, _ := doAdminWebhookJSONReq(t, http.MethodPost, baseURL+"/admin/siem/flush", sessAud, csrfAud, map[string]any{})
	if cROGet != http.StatusOK || cROPost != http.StatusForbidden || cDomGet != http.StatusForbidden || cAudGet != http.StatusOK || cAudPost != http.StatusForbidden {
		t.Fatalf("SIEM RBAC mismatch: roGet=%d roPost=%d domGet=%d audGet=%d audPost=%d", cROGet, cROPost, cDomGet, cAudGet, cAudPost)
	}
}

func assertAuditCEFAndLEEFExports(t *testing.T, baseURL, sessAud string) {
	t.Helper()
	cefCode, cefBody := doAdminWebhookJSONReq(t, http.MethodGet, baseURL+"/admin/audit/export?format=cef", sessAud, "", nil)
	if cefCode != http.StatusOK || !strings.Contains(cefBody, "CEF:0|hermEX|hermEX|1.0|role.grant|") {
		t.Fatalf("CEF export failed (%d): %s", cefCode, cefBody)
	}
	leefCode, leefBody := doAdminWebhookJSONReq(t, http.MethodGet, baseURL+"/admin/audit/export?format=leef", sessAud, "", nil)
	if leefCode != http.StatusOK || !strings.Contains(leefBody, "LEEF:2.0|hermEX|hermEX|1.0|role.grant|") {
		t.Fatalf("LEEF export failed (%d): %s", leefCode, leefBody)
	}
}

func newFakeAdminSplunkServer(t *testing.T) *httptest.Server {
	t.Helper()
	hec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"text":"Success","code":0}`); err != nil {
			return
		}
	}))
	t.Cleanup(hec.Close)
	return hec
}

func assertUISIEMPageContains(t *testing.T, baseURL, sess, want string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/admin/ui/siem", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readRespBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `id="siem-panel"`) || !strings.Contains(body, want) {
		t.Fatalf("UI siem GET = %d, unexpected body", resp.StatusCode)
	}
}

func TestAdminSIEMSinkLifecycleFlushAndUIPage(t *testing.T) {
	d := newSIEMAPIFakeDir()
	if _, err := d.RecordAuditEvent(directory.AuditEvent{
		Source: directory.AuditSourceMCP, Category: "user", Action: "user.create", Outcome: directory.AuditOutcomeSuccess,
	}); err != nil {
		t.Fatal(err)
	}
	hec := newFakeAdminSplunkServer(t)
	srv, ts := newWebhookTestServer(t, d)
	sessSys, csrfSys := makeObsAdminSession(t, srv, "sys@a.test", 1)

	cCode, cRaw := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/siem/sinks", sessSys, csrfSys, map[string]any{
		"name": "Splunk Live", "kind": "splunk_hec", "format": "splunk_json",
		"endpoint": hec.URL + "/services/collector/event", "hec_token": "super-secret-hec-tok",
		"allow_internal": true, "start_from": "beginning",
	})
	if cCode != http.StatusCreated || strings.Contains(cRaw, "super-secret-hec-tok") || !strings.Contains(cRaw, `"hec_token_set":true`) {
		t.Fatalf("create siem failed (%d): %s", cCode, cRaw)
	}
	created := mustUnmarshalJSON[directory.SIEMSink](t, cRaw)
	sinkURL := ts.URL + "/admin/siem/sinks/" + strconv.FormatInt(created.ID, 10)

	tCode, tRaw := doAdminWebhookJSONReq(t, http.MethodPost, sinkURL+"/test", sessSys, csrfSys, map[string]any{})
	fCode, fRaw := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/siem/flush", sessSys, csrfSys, map[string]any{})
	if tCode != http.StatusOK || fCode != http.StatusOK || !strings.Contains(fRaw, `"sinks_processed":1`) {
		t.Fatalf("test=%d (%s) flush=%d (%s)", tCode, tRaw, fCode, fRaw)
	}
	assertUISIEMPageContains(t, ts.URL, sessSys, "Splunk Live")
}
