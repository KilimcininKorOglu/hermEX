package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestOABAdminSettingsStatusRebuildAndUI(t *testing.T) {
	dom1 := directory.DomainInfo{ID: 1, Name: "acme.test", OrgID: 10}
	dom2 := directory.DomainInfo{ID: 2, Name: "solo.test", OrgID: 0}
	srv, dir, unusedMod, tok := setupAdminRuleTestServer(t, []directory.Permission{
		{Name: directory.PermSystemAdmin},
	}, dom1, dom2)
	if unusedMod == nil || dir == nil {
		t.Fatal("unexpected nil setup")
	}
	dir.orgs = map[int64]directory.OrgInfo{
		10: {ID: 10, Name: "Acme", DomainCount: 1},
	}
	dir.users = []directory.UserInfo{
		{ID: 1, Username: "alice@acme.test"},
		{ID: 2, Username: "carol@solo.test"},
	}

	assertOABSettingsAPI(t, srv, tok)
	assertOABRebuildAndStatusAPI(t, srv, tok)
	assertOABAdminUIFlow(t, srv, dir, tok)
}

func assertOABSettingsAPI(t *testing.T, srv *Server, tok string) {
	t.Helper()
	getRec := adminAPICall(srv, tok, http.MethodGet, "/admin/oab/settings", nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /admin/oab/settings = %d (%s)", getRec.Code, getRec.Body.String())
	}
	var st directory.OABSettings
	mustNoErr(t, json.Unmarshal(getRec.Body.Bytes(), &st), "decode default oab settings")
	if !st.Enabled || st.RefreshMinutes != directory.DefaultOABRefreshMinutes {
		t.Fatalf("default settings = %+v", st)
	}

	badRec := adminAPICall(srv, tok, http.MethodPut, "/admin/oab/settings", map[string]any{
		"enabled": true, "refresh_minutes": 2, "diff_retention": 5,
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid refresh_minutes = %d, want 400", badRec.Code)
	}

	putRec := adminAPICall(srv, tok, http.MethodPut, "/admin/oab/settings", map[string]any{
		"enabled": true, "refresh_minutes": 30, "diff_retention": 4,
	})
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /admin/oab/settings = %d (%s)", putRec.Code, putRec.Body.String())
	}
}

func assertOABRebuildAndStatusAPI(t *testing.T, srv *Server, tok string) {
	t.Helper()
	rebRec := adminAPICall(srv, tok, http.MethodPost, "/admin/oab/rebuild", map[string]any{"force": true})
	if rebRec.Code != http.StatusOK {
		t.Fatalf("POST /admin/oab/rebuild = %d (%s)", rebRec.Code, rebRec.Body.String())
	}
	var rebPayload struct {
		Tenants []directory.OABTenantState `json:"tenants"`
	}
	mustNoErr(t, json.Unmarshal(rebRec.Body.Bytes(), &rebPayload), "decode rebuild response")
	if len(rebPayload.Tenants) != 2 {
		t.Fatalf("rebuild tenants = %d, want 2", len(rebPayload.Tenants))
	}
	for i := range rebPayload.Tenants {
		tn := rebPayload.Tenants[i]
		manifestPath := filepath.Join(srv.paths.OABDir(), tn.OABGUID, "oab.xml")
		if _, err := os.Stat(manifestPath); err != nil {
			t.Fatalf("missing oab.xml for %s: %v", tn.OABGUID, err)
		}
		if !strings.HasPrefix(tn.OABURL, "https://mail.hermex.test/oab/"+tn.OABGUID+"/") {
			t.Fatalf("unexpected OABURL %q", tn.OABURL)
		}
	}

	statRec := adminAPICall(srv, tok, http.MethodGet, "/admin/oab/status?scope_type=domain&scope_id=2", nil)
	if statRec.Code != http.StatusOK {
		t.Fatalf("GET /admin/oab/status = %d (%s)", statRec.Code, statRec.Body.String())
	}
	var stPayload struct {
		Tenants []directory.OABTenantState `json:"tenants"`
	}
	mustNoErr(t, json.Unmarshal(statRec.Body.Bytes(), &stPayload), "decode filtered status")
	if len(stPayload.Tenants) != 1 || stPayload.Tenants[0].ScopeID != 2 {
		t.Fatalf("filtered tenants = %+v", stPayload.Tenants)
	}
}

func assertOABAdminUIFlow(t *testing.T, srv *Server, dir *fakeDir, tok string) {
	t.Helper()
	uiPage := adminUIGet(srv, tok, "/admin/ui/oab")
	if uiPage.Code != http.StatusOK || !strings.Contains(uiPage.Body.String(), "Offline Address Book") {
		t.Fatalf("GET /admin/ui/oab = %d\n%s", uiPage.Code, uiPage.Body.String())
	}
	form := url.Values{
		"enabled":         {"on"},
		"refresh_minutes": {"45"},
		"diff_retention":  {"3"},
	}
	saveUI := adminUIPostForm(srv, tok, "csrf-tok", "/admin/ui/oab/settings", form)
	if saveUI.Code != http.StatusOK || dir.oabSettings.RefreshMinutes != 45 || dir.oabSettings.DiffRetention != 3 {
		t.Fatalf("POST /admin/ui/oab/settings status=%d settings=%+v", saveUI.Code, dir.oabSettings)
	}
	rebUI := adminUIPostForm(srv, tok, "csrf-tok", "/admin/ui/oab/rebuild", url.Values{"force": {"true"}})
	if rebUI.Code != http.StatusOK || !strings.Contains(rebUI.Body.String(), "solo.test") {
		t.Fatalf("POST /admin/ui/oab/rebuild status=%d body=%s", rebUI.Code, rebUI.Body.String())
	}
}

func TestOABAdminRBACIsolation(t *testing.T) {
	dom1 := directory.DomainInfo{ID: 1, Name: "acme.test", OrgID: 0}
	dom2 := directory.DomainInfo{ID: 2, Name: "other.test", OrgID: 0}
	assertOABDomainAdminRBAC(t, dom1, dom2)
	assertOABReadOnlyAdminRBAC(t, dom1, dom2)
}

func assertOABDomainAdminRBAC(t *testing.T, dom1, dom2 directory.DomainInfo) {
	t.Helper()
	domSrv, dir, unusedMod, domTok := setupAdminRuleTestServer(t, []directory.Permission{
		{Name: directory.PermDomainAdmin, Params: "1"},
	}, dom1, dom2)
	if unusedMod == nil {
		t.Fatal("nil mod")
	}
	mustNoErr(t, func() error { _, err := dir.EnsureOABTenant(directory.RuleScopeDomain, 1); return err }(), "ensure domain 1")
	mustNoErr(t, func() error { _, err := dir.EnsureOABTenant(directory.RuleScopeDomain, 2); return err }(), "ensure domain 2")

	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/admin/oab/settings", nil},
		{http.MethodPut, "/admin/oab/settings", map[string]any{"enabled": true, "refresh_minutes": 60, "diff_retention": 5}},
		{http.MethodPost, "/admin/oab/rebuild", nil},
	} {
		if rec := adminAPICall(domSrv, domTok, c.method, c.path, c.body); rec.Code != http.StatusForbidden {
			t.Fatalf("domain admin %s %s = %d, want 403", c.method, c.path, rec.Code)
		}
	}
	statRec := adminAPICall(domSrv, domTok, http.MethodGet, "/admin/oab/status", nil)
	if statRec.Code != http.StatusOK || strings.Contains(statRec.Body.String(), "other.test") || !strings.Contains(statRec.Body.String(), "acme.test") {
		t.Fatalf("domain admin status = %d %s", statRec.Code, statRec.Body.String())
	}
}

func assertOABReadOnlyAdminRBAC(t *testing.T, dom1, dom2 directory.DomainInfo) {
	t.Helper()
	roSrv, _, unusedMod2, roTok := setupAdminRuleTestServer(t, []directory.Permission{
		{Name: directory.PermSystemAdminRO},
	}, dom1, dom2)
	if unusedMod2 == nil {
		t.Fatal("nil mod2")
	}
	if rec := adminAPICall(roSrv, roTok, http.MethodGet, "/admin/oab/settings", nil); rec.Code != http.StatusOK {
		t.Fatalf("RO system admin GET settings = %d, want 200", rec.Code)
	}
	if rec := adminAPICall(roSrv, roTok, http.MethodPut, "/admin/oab/settings", map[string]any{"enabled": false, "refresh_minutes": 60, "diff_retention": 5}); rec.Code != http.StatusForbidden {
		t.Fatalf("RO system admin PUT settings = %d, want 403", rec.Code)
	}
	if rec := adminAPICall(roSrv, roTok, http.MethodPost, "/admin/oab/rebuild", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("RO system admin POST rebuild = %d, want 403", rec.Code)
	}
}
