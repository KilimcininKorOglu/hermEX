package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/inboundroute"
)

func TestInboundRoutesRESTScopeAndUI(t *testing.T) {
	dir := newWebhookAPIFakeDir()
	dir.inboundSigningKey = []byte("0123456789abcdef0123456789abcdef")
	_, ts := newWebhookTestServer(t, dir)
	sysSess := signToken([]byte("webhook-test-admin-secret-key-32b"), claims{
		Login: "sys@a.test", UserID: 1, Expiry: time.Now().Add(time.Hour).Unix(),
	})
	domSess := signToken([]byte("webhook-test-admin-secret-key-32b"), claims{
		Login: "dom@a.test", UserID: 3, Expiry: time.Now().Add(time.Hour).Unix(),
	})
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(hookSrv.Close)

	assertInboundRouteScopeGuards(t, ts, domSess, hookSrv.URL)
	routeID := assertInboundRouteRESTLifecycle(t, ts, sysSess, domSess, hookSrv.URL)
	assertInboundRouteUIAuth(t, ts, sysSess, domSess)
	assertInboundAttachmentDownload(t, ts, dir, routeID)
}

func assertInboundRouteScopeGuards(t *testing.T, ts *httptest.Server, domSess, hookURL string) {
	t.Helper()
	code, crossBody := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/inbound-routes", domSess, "csrf-1", map[string]any{
		"domain_id": 2, "name": "OtherDom", "recipient_pattern": "a@b.test", "target_url": "https://api.example.com",
	})
	if code != http.StatusForbidden {
		t.Fatalf("cross-domain POST = %d body=%s, want 403", code, crossBody)
	}
	code, internalBody := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/inbound-routes", domSess, "csrf-1", map[string]any{
		"domain_id": 1, "name": "InternalBypass", "recipient_pattern": "a@a.test", "target_url": hookURL, "allow_internal": true,
	})
	if code != http.StatusForbidden {
		t.Fatalf("domain-admin allow_internal = %d body=%s, want 403", code, internalBody)
	}
}

func assertInboundRouteRESTLifecycle(t *testing.T, ts *httptest.Server, sysSess, domSess, hookURL string) int64 {
	t.Helper()
	code, raw := doAdminWebhookJSONReq(t, http.MethodPost, ts.URL+"/admin/inbound-routes", sysSess, "csrf-1", map[string]any{
		"domain_id": 1, "name": "Support Hook", "recipient_pattern": "support+ticket@a.test",
		"delivery_mode": "consume", "target_url": hookURL, "template": "jira_issue",
		"template_config": `{"project_key":"SUP"}`, "allow_internal": true, "auth_header": "Authorization: Bearer tok",
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /admin/inbound-routes = %d body=%s", code, raw)
	}
	var created struct {
		Route  directory.InboundRoute `json:"route"`
		Secret string                 `json:"secret"`
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.Route.ID <= 0 || created.Secret == "" {
		t.Fatalf("decode created = %s err=%v", raw, err)
	}
	if created.Route.AuthHeader != "" || !created.Route.AuthHeaderSet {
		t.Fatalf("auth header not redacted: %+v", created.Route)
	}
	simCode, simBody := doAdminWebhookJSONReq(t, http.MethodPost, fmt.Sprintf("%s/admin/inbound-routes/%d/simulate", ts.URL, created.Route.ID), domSess, "csrf-1", map[string]any{
		"raw_eml": "From: c@ext.test\r\nTo: support+ticket@a.test\r\nSubject: Broken\r\n\r\nFix please",
	})
	if simCode != http.StatusOK || !strings.Contains(simBody, `"matched":true`) || strings.Contains(simBody, "Bearer tok") {
		t.Fatalf("simulate = %d body=%s", simCode, simBody)
	}
	return created.Route.ID
}

func assertInboundRouteUIAuth(t *testing.T, ts *httptest.Server, sysSess, domSess string) {
	t.Helper()
	unauthResp, unauthBody := wsUIGet(t, ts.URL+"/admin/ui/inbound-routes", "")
	if unauthResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauth GET = %d body=%s, want 303", unauthResp.StatusCode, unauthBody)
	}
	sysResp, sysBody := wsUIGet(t, ts.URL+"/admin/ui/inbound-routes", sysSess)
	if sysResp.StatusCode != http.StatusOK || !strings.Contains(sysBody, `id="inbound-routes-panel"`) {
		t.Fatalf("sys GET = %d body=%s", sysResp.StatusCode, sysBody)
	}
	domResp, domBody := wsUIGet(t, ts.URL+"/admin/ui/inbound-routes", domSess)
	if domResp.StatusCode != http.StatusOK {
		t.Fatalf("dom GET = %d body=%s, want 200", domResp.StatusCode, domBody)
	}
	noCSRFCode, noCSRFBody := wsUIFormPost(t, ts.URL+"/admin/ui/inbound-routes", domSess, false, url.Values{"domain_id": {"1"}})
	if noCSRFCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF = %d body=%s, want 403", noCSRFCode, noCSRFBody)
	}
}

func assertInboundAttachmentDownload(t *testing.T, ts *httptest.Server, dir *multiRoleWebhookDir, routeID int64) {
	t.Helper()
	now := time.Now().Unix()
	exp := now + 300
	if err := dir.StoreInboundRouteAttachment(directory.InboundRouteAttachment{
		UID: "iatt_dl", RouteID: routeID, DeliveryUID: "inb_dl",
		Filename: "inv.pdf", ContentType: "application/pdf", SizeBytes: 4,
		SHA256Hex: "00", Data: []byte("PDF!"), ExpiresAt: exp, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	sig, err := inboundroute.SignAttachmentToken(dir.inboundSigningKey, "iatt_dl", exp)
	if err != nil {
		t.Fatal(err)
	}
	badResp, badBody := wsUIGet(t, ts.URL+"/inbound-attachments/iatt_dl?exp="+strconv.FormatInt(exp, 10)+"&sig=deadbeef", "")
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad sig download = %d body=%s, want 403", badResp.StatusCode, badBody)
	}
	expOld := now - 5
	oldSig, err := inboundroute.SignAttachmentToken(dir.inboundSigningKey, "iatt_dl", expOld)
	if err != nil {
		t.Fatal(err)
	}
	oldResp, oldBody := wsUIGet(t, ts.URL+"/inbound-attachments/iatt_dl?exp="+strconv.FormatInt(expOld, 10)+"&sig="+oldSig, "")
	if oldResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired sig download = %d body=%s, want 403", oldResp.StatusCode, oldBody)
	}
	okResp, okBody := wsUIGet(t, ts.URL+"/inbound-attachments/iatt_dl?exp="+strconv.FormatInt(exp, 10)+"&sig="+sig, "")
	if okResp.StatusCode != http.StatusOK || okBody != "PDF!" || okResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("valid download = %d body=%q headers=%v", okResp.StatusCode, okBody, okResp.Header)
	}
}
