package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestAdminSieveAndJMAPSettingsAPI(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	wantStatus(t, authedGET(t, ts, "/admin/sieve-settings", "bad"), http.StatusUnauthorized, "unauth sieve GET")
	wantStatus(t, authedGET(t, ts, "/admin/jmap-settings", "bad"), http.StatusUnauthorized, "unauth jmap GET")

	verifySieveSettingsAPI(t, ts, session, csrf)
	verifyJMAPSettingsAPI(t, ts, session, csrf)
}

func verifySieveSettingsAPI(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	defBody := wantBody(t, authedGET(t, ts, "/admin/sieve-settings", session), http.StatusOK, "default sieve GET")
	var def directory.SieveSettings
	mustNoErr(t, json.Unmarshal([]byte(defBody), &def), "unmarshal default sieve settings")
	wantEq(t, def.RuleMode, directory.DefaultSieveRuleMode, "default sieve rule_mode")
	wantEq(t, def.MaxScripts, directory.DefaultSieveMaxScripts, "default max_scripts")

	wantStatus(t, authedPUT(t, ts, "/admin/sieve-settings", session, csrf, `{"RuleMode":"bogus"}`),
		http.StatusBadRequest, "invalid sieve rule_mode")
	wantStatus(t, authedPUT(t, ts, "/admin/sieve-settings", session, csrf, `{"MaxScriptBytes":0}`),
		http.StatusBadRequest, "zero max_script_bytes")

	putBody := `{"RuleMode":"rules_first","MaxScriptBytes":131072,"MaxScripts":30,"MinVacationSeconds":30,"MaxVacationSeconds":86400,"DefaultIMAPSieveScript":"common"}`
	wantStatus(t, authedPUT(t, ts, "/admin/sieve-settings", session, csrf, putBody), http.StatusNoContent, "put sieve")

	gotBody := wantBody(t, authedGET(t, ts, "/admin/sieve-settings", session), http.StatusOK, "updated sieve GET")
	var got directory.SieveSettings
	mustNoErr(t, json.Unmarshal([]byte(gotBody), &got), "unmarshal updated sieve settings")
	wantEq(t, got.RuleMode, directory.SieveRuleModeRulesFirst, "updated rule_mode")
	wantEq(t, got.MaxScriptBytes, int64(131072), "updated max_script_bytes")
	wantEq(t, got.MaxScripts, 30, "updated max_scripts")
	wantEq(t, got.MaxActions, directory.DefaultSieveMaxActions, "preserved default max_actions")
	wantEq(t, got.MinVacationSeconds, 30, "updated min_vacation_seconds")
	wantEq(t, got.MaxVacationSeconds, 86400, "updated max_vacation_seconds")
	wantEq(t, got.DefaultIMAPSieveScript, "common", "updated default_imapsieve_script")
}

func verifyJMAPSettingsAPI(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	defBody := wantBody(t, authedGET(t, ts, "/admin/jmap-settings", session), http.StatusOK, "default jmap GET")
	var def directory.JMAPSettings
	mustNoErr(t, json.Unmarshal([]byte(defBody), &def), "unmarshal default jmap settings")
	wantEq(t, def.MaxRequestBytes, directory.DefaultJMAPMaxRequestBytes, "default max_request_bytes")

	wantStatus(t, authedPUT(t, ts, "/admin/jmap-settings", session, csrf, `{"MaxRequestBytes":0}`),
		http.StatusBadRequest, "zero jmap max_request_bytes")
	wantStatus(t, authedPUT(t, ts, "/admin/jmap-settings", session, csrf, `{"MaxConcurrentRequests":-1}`),
		http.StatusBadRequest, "negative jmap concurrent")

	putBody := `{"MaxRequestBytes":20971520,"MaxConcurrentRequests":8,"MaxObjectsInGet":250,"PushEnabled":false,"WebSocketEnabled":true,"MaxSizeBlobSet":67108864,"MaxPushSubscriptions":32}`
	wantStatus(t, authedPUT(t, ts, "/admin/jmap-settings", session, csrf, putBody), http.StatusNoContent, "put jmap")

	gotBody := wantBody(t, authedGET(t, ts, "/admin/jmap-settings", session), http.StatusOK, "updated jmap GET")
	var got directory.JMAPSettings
	mustNoErr(t, json.Unmarshal([]byte(gotBody), &got), "unmarshal updated jmap settings")
	wantEq(t, got.MaxRequestBytes, int64(20971520), "updated max_request_bytes")
	wantEq(t, got.MaxConcurrentRequests, 8, "updated max_concurrent")
	wantEq(t, got.MaxObjectsInGet, 250, "updated max_objects_in_get")
	wantEq(t, got.MaxUploadBytes, directory.DefaultJMAPMaxUploadBytes, "preserved default max_upload_bytes")
	wantEq(t, got.PushEnabled, false, "updated push_enabled")
	wantEq(t, got.WebSocketEnabled, true, "updated websocket_enabled")
	wantEq(t, got.MaxSizeBlobSet, int64(67108864), "updated max_size_blob_set")
	wantEq(t, got.MaxPushSubscriptions, 32, "updated max_push_subscriptions")
}

func TestUISieveAndJMAPSettings(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	for _, path := range []string{"/admin/ui/limits", "/admin/ui/settings"} {
		body := wantBody(t, authedGET(t, ts, path, session), http.StatusOK, "render "+path)
		for _, want := range []string{`id="sieve-panel"`, `/admin/ui/limits/sieve`, `id="jmap-panel"`, `/admin/ui/limits/jmap`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
	}

	badSieve := wantBody(t, htmxPOST(t, ts, "/admin/ui/limits/sieve", session, csrf, url.Values{
		"sieve_rule_mode": {"bogus"}, "sieve_max_script_kb": {"64"}, "sieve_max_scripts": {"20"}, "sieve_max_actions": {"32"}, "sieve_max_redirects": {"4"},
	}), http.StatusOK, "invalid sieve UI form")
	wantContains(t, badSieve, `class="error"`, "invalid sieve rule_mode shows error")

	okSieve := wantBody(t, htmxPOST(t, ts, "/admin/ui/limits/sieve", session, csrf, url.Values{
		"sieve_rule_mode": {"sieve_only"}, "sieve_max_script_kb": {"128"}, "sieve_max_scripts": {"25"}, "sieve_max_actions": {"40"}, "sieve_max_redirects": {"6"},
	}), http.StatusOK, "save sieve UI form")
	wantContains(t, okSieve, `class="ok"`, "save sieve UI form acknowledged")

	okJMAP := wantBody(t, htmxPOST(t, ts, "/admin/ui/limits/jmap", session, csrf, url.Values{
		"jmap_max_request_mb": {"16"}, "jmap_max_upload_mb": {"64"}, "jmap_max_concurrent": {"6"}, "jmap_max_calls": {"24"}, "jmap_max_get": {"400"}, "jmap_max_set": {"300"},
		"jmap_max_blob_set_mb": {"48"}, "jmap_max_push_subs": {"12"}, "jmap_push_enabled": {"1"}, "jmap_websocket_enabled": {"1"},
	}), http.StatusOK, "save jmap UI form")
	wantContains(t, okJMAP, `class="ok"`, "save jmap UI form acknowledged")
	wantEq(t, d.jmapSettings.MaxPushSubscriptions, 12, "UI jmap max_push_subs")
	wantEq(t, d.jmapSettings.PushEnabled, true, "UI jmap push_enabled")
	wantEq(t, d.jmapSettings.WebSocketEnabled, true, "UI jmap websocket_enabled")
}

func TestAdminUserSieveAndJMAPPrivilegesAPI(t *testing.T) {
	d := &fakeDir{
		authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		userDetail: directory.UserDetail{ID: 5, Username: "alice@hermex.test", Sieve: true, JMAP: true, Web: true},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	resp := authedPUT(t, ts, "/admin/users/alice@hermex.test", session, csrf, `{"sieve":false}`)
	wantStatus(t, resp, http.StatusNoContent, "update user sieve=false")
	wantEq(t, d.updateUser.Sieve, false, "Sieve toggled false")
	wantEq(t, d.updateUser.JMAP, true, "JMAP preserved via read-merge")
}
