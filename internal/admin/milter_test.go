package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestMilterSettingsAPIRBACEmptyAndUI(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	raw := wantBody(t, authedGET(t, ts, "/admin/milter/settings", session), http.StatusOK, "GET milter settings")
	if !strings.Contains(raw, `"allowed_cidrs":[]`) {
		t.Fatalf("empty allowed_cidrs JSON = %s, want []", raw)
	}
	badResp := authedPUT(t, ts, "/admin/milter/settings", session, csrf, `{"enabled":true,"allowed_cidrs":["bad"]}`)
	closeBody(t, badResp.Body)
	wantStatus(t, badResp, http.StatusBadRequest, "invalid cidr rejected")

	unkResp := authedPUT(t, ts, "/admin/milter/settings", session, csrf, `{"unknown_field":true}`)
	closeBody(t, unkResp.Body)
	wantStatus(t, unkResp, http.StatusBadRequest, "unknown field rejected")

	okJSON := `{"enabled":true,"allowed_cidrs":["127.0.0.1/32"],"run_antispam":true,"run_antivirus":false,"run_dlp":true,"run_antibec":true,"run_transport_rules":true}`
	okResp := authedPUT(t, ts, "/admin/milter/settings", session, csrf, okJSON)
	closeBody(t, okResp.Body)
	wantStatus(t, okResp, http.StatusOK, "valid milter settings saved")

	panel := wantBody(t, htmxPOST(t, ts, "/admin/ui/milter/settings", session, csrf, url.Values{
		"enabled": {"1"}, "run_antispam": {"1"}, "run_dlp": {"1"}, "allowed_cidrs": {"127.0.0.1/32, 10.0.0.0/8"},
	}), http.StatusOK, "UI save milter settings")
	wantContains(t, panel, "Milter server settings saved", "UI confirmation shown")

	dDom := &fakeDir{authOK: true, uid: 9, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	tsDom := adminServer(t, dDom)
	domSess, domCSRF := loginCookies(t, tsDom)
	domResp := authedPUT(t, tsDom, "/admin/milter/settings", domSess, domCSRF, okJSON)
	closeBody(t, domResp.Body)
	wantStatus(t, domResp, http.StatusForbidden, "domain admin denied")

	domUI := htmxPOST(t, tsDom, "/admin/ui/milter/settings", domSess, domCSRF, url.Values{"enabled": {"1"}})
	closeBody(t, domUI.Body)
	wantStatus(t, domUI, http.StatusForbidden, "domain admin UI denied")
}

func TestMilterFiltersCRUDAndUI(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	emptyRaw := wantBody(t, authedGET(t, ts, "/admin/milter/filters", session), http.StatusOK, "list empty filters")
	if !strings.Contains(emptyRaw, `"filters":[]`) {
		t.Fatalf("empty filters JSON = %s, want []", emptyRaw)
	}
	bad := authedPOST(t, ts, "/admin/milter/filters", session, csrf, `{"name":"bad!","network":"tcp","address":"127.0.0.1:11332"}`)
	closeBody(t, bad.Body)
	wantStatus(t, bad, http.StatusBadRequest, "invalid filter name")

	createdRaw := wantBody(t, authedPOST(t, ts, "/admin/milter/filters", session, csrf,
		`{"name":"rspamd","network":"tcp","address":"127.0.0.1:11332","priority":10,"timeout_ms":4000,"fail_mode":"tempfail","apply_inbound":true,"enabled":true,"allowed_actions":["add_header","quarantine"]}`),
		http.StatusCreated, "create filter")
	var created directory.MilterFilter
	if err := json.Unmarshal([]byte(createdRaw), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	idStr := strconv.FormatInt(created.ID, 10)
	gotRaw := wantBody(t, authedGET(t, ts, "/admin/milter/filters/"+idStr, session), http.StatusOK, "get filter")
	wantContains(t, gotRaw, `"name":"rspamd"`, "created filter readable")

	updResp := authedPUT(t, ts, "/admin/milter/filters/"+idStr, session, csrf,
		`{"name":"rspamd-2","network":"unix","address":"/run/rspamd.sock","priority":20,"timeout_ms":5000,"fail_mode":"closed","apply_inbound":true,"apply_submission":true,"enabled":false,"allowed_actions":["add_header"]}`)
	closeBody(t, updResp.Body)
	wantStatus(t, updResp, http.StatusOK, "update filter")

	assertMilterUIFilterActions(t, ts, session, csrf, idStr)

	delResp := authedDELETE(t, ts, "/admin/milter/filters/"+idStr, session, csrf, "")
	closeBody(t, delResp.Body)
	wantStatus(t, delResp, http.StatusNoContent, "delete filter")
	missResp := authedGET(t, ts, "/admin/milter/filters/"+idStr, session)
	closeBody(t, missResp.Body)
	wantStatus(t, missResp, http.StatusNotFound, "deleted filter gone")
}

func assertMilterUIFilterActions(t *testing.T, ts *httptest.Server, session, csrf, idStr string) {
	t.Helper()
	page := wantBody(t, authedGET(t, ts, "/admin/ui/milter", session), http.StatusOK, "GET milter UI")
	wantContains(t, page, "rspamd-2", "filter shown in UI")
	tog := wantBody(t, htmxPOST(t, ts, "/admin/ui/milter/filters/"+idStr+"/toggle", session, csrf, url.Values{}), http.StatusOK, "toggle filter UI")
	wantContains(t, tog, "Milter filter updated", "toggle confirmation")
	cr := wantBody(t, htmxPOST(t, ts, "/admin/ui/milter/filters", session, csrf, url.Values{
		"name": {"opendmarc"}, "network": {"tcp"}, "address": {"127.0.0.1:8893"},
		"priority": {"50"}, "timeout_ms": {"3000"}, "fail_mode": {"open"},
		"apply_inbound": {"1"}, "enabled": {"1"}, "allowed_actions_csv": {"add_header"},
	}), http.StatusOK, "create filter UI")
	wantContains(t, cr, "opendmarc", "UI created filter visible")
}
