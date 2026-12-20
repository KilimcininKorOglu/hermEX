package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestSpamTrapAPIAndUISecurity(t *testing.T) {
	env := newAdminAntiBECEnv(t)
	sysSess, sysCSRF := adminLoginAs(t, env.ts, "sys@zapa.test", "StrongPass123!")
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@zapa.test", "StrongPass123!")

	assertSpamTrapSysSettingsRBAC(t, env.ts, sysSess, sysCSRF, domSess, domCSRF)
	trapID := assertSpamTrapCRUDAndScope(t, env.ts, sysSess, sysCSRF, domSess, domCSRF)
	assertSpamTrapIPBlockAndUI(t, env.ts, sysSess, sysCSRF, trapID)
}

func assertSpamTrapSysSettingsRBAC(t *testing.T, ts *httptest.Server, sysSess, sysCSRF, domSess, domCSRF string) {
	t.Helper()
	wantStatus(t, authedGET(t, ts, "/admin/spam-traps/settings", domSess), http.StatusForbidden, "domain admin read settings")
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPut, "/admin/spam-traps/settings", domSess, domCSRF, map[string]any{"enabled": false}), http.StatusForbidden, "domain admin write settings")
	wantStatus(t, authedGET(t, ts, "/admin/spam-traps/settings", sysSess), http.StatusOK, "sys read settings")
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPut, "/admin/spam-traps/settings", sysSess, sysCSRF, map[string]any{"bayes_weight": 99}), http.StatusBadRequest, "bad bayes weight")
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPut, "/admin/spam-traps/settings", sysSess, sysCSRF, map[string]any{"enabled": true, "bayes_weight": 3}), http.StatusOK, "sys update settings")
}

func assertSpamTrapCRUDAndScope(t *testing.T, ts *httptest.Server, sysSess, sysCSRF, domSess, domCSRF string) int64 {
	t.Helper()
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPost, "/admin/spam-traps", domSess, domCSRF, map[string]any{"address": "trap@zapb.test"}), http.StatusForbidden, "cross-domain create trap")
	resp := spamTrapJSONReq(t, ts, http.MethodPost, "/admin/spam-traps", domSess, domCSRF, map[string]any{"address": "domtrap@zapa.test", "trap_type": "pristine"})
	body := wantBody(t, resp, http.StatusCreated, "domain admin create own trap")
	var created directory.SpamTrap
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.ID == 0 {
		t.Fatalf("decode created trap: %v %s", err, body)
	}
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPost, "/admin/spam-traps/test", domSess, domCSRF, map[string]any{"address": "domtrap@zapa.test", "mail_from": "x@gmail.com"}), http.StatusOK, "dry-run test")
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPut, "/admin/spam-traps/"+int64Str(created.ID), sysSess, sysCSRF, map[string]any{"smtp_action": "reject"}), http.StatusOK, "update trap")
	return created.ID
}

func assertSpamTrapIPBlockAndUI(t *testing.T, ts *httptest.Server, sysSess, sysCSRF string, trapID int64) {
	t.Helper()
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPost, "/admin/spam-traps/blocked-ips", sysSess, sysCSRF, map[string]any{"ip": "127.0.0.1"}), http.StatusBadRequest, "refuse loopback block")
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodPost, "/admin/spam-traps/blocked-ips", sysSess, sysCSRF, map[string]any{"ip": "198.51.100.10", "ttl_hours": 2}), http.StatusCreated, "block public IP")
	wantStatus(t, spamTrapJSONReq(t, ts, http.MethodDelete, "/admin/spam-traps/blocked-ips/198.51.100.10", sysSess, sysCSRF, nil), http.StatusOK, "unblock IP")
	page := wantBody(t, authedGET(t, ts, "/admin/ui/spam-traps", sysSess), http.StatusOK, "ui spam traps page")
	if !strings.Contains(page, "domtrap@zapa.test") {
		t.Fatalf("ui page missing created trap")
	}
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/spam-traps/"+int64Str(trapID)+"/delete", sysSess, "", url.Values{}), http.StatusForbidden, "missing csrf rejected")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/spam-traps/"+int64Str(trapID)+"/delete", sysSess, sysCSRF, url.Values{"_csrf": {sysCSRF}}), http.StatusOK, "ui delete trap")
}

func spamTrapJSONReq(t *testing.T, ts *httptest.Server, method, path, sess, csrf string, body any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, ts.URL+path, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set(csrfHeader, csrf)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func int64Str(v int64) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}
