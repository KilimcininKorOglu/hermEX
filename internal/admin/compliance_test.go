package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func TestComplianceJournalRuleAPIRBACAndUI(t *testing.T) {
	dom1 := directory.DomainInfo{ID: 1, Name: "acme.test", OrgID: 10}
	dom2 := directory.DomainInfo{ID: 2, Name: "other.test", OrgID: 20}
	srv, dir, unusedMod, tok := setupAdminRuleTestServer(t, []directory.Permission{
		{Name: directory.PermDomainAdmin, Params: "1"},
	}, dom1, dom2)
	if unusedMod == nil || dir == nil {
		t.Fatal("unexpected nil setup")
	}

	assertJournalRuleRBAC(t, srv, dir, tok)
	assertJournalRuleLifecycleAndUI(t, srv, tok)
}

func assertJournalRuleRBAC(t *testing.T, srv *Server, dir *fakeDir, tok string) {
	t.Helper()
	rec := adminAPICall(srv, tok, http.MethodPost, "/admin/journal-rules", map[string]any{
		"name": "Forbidden Global", "scope_type": "global", "journal_email": "arch@acme.test",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("create global rule by domain admin status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}

	rec = adminAPICall(srv, tok, http.MethodPost, "/admin/journal-rules", map[string]any{
		"name": "Dom1 Archive", "scope_type": "domain", "scope_id": 1,
		"journal_email": "arch@acme.test", "journal_scope": "external",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create dom1 journal rule status = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	var created directory.JournalRule
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created rule: %v", err)
	}

	if _, err := dir.CreateJournalRule(directory.JournalRule{
		Name: "Global Archive", ScopeType: directory.RuleScopeGlobal, Enabled: true,
		JournalEmail: "global-arch@other.test", JournalScope: directory.JournalScopeAll,
	}); err != nil {
		t.Fatalf("seed global rule: %v", err)
	}
	listRec := adminAPICall(srv, tok, http.MethodGet, "/admin/journal-rules", nil)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "Dom1 Archive") || strings.Contains(listRec.Body.String(), "Global Archive") {
		t.Errorf("scoped list mismatch (%d): %s", listRec.Code, listRec.Body.String())
	}
}

func assertJournalRuleLifecycleAndUI(t *testing.T, srv *Server, tok string) {
	t.Helper()
	updRec := adminAPICall(srv, tok, http.MethodPut, "/admin/journal-rules/1", map[string]any{
		"name": "Dom1 Archive Updated", "scope_type": "domain", "scope_id": 1,
		"enabled": false, "journal_email": "arch@acme.test", "journal_scope": "all",
	})
	if updRec.Code != http.StatusOK || !strings.Contains(updRec.Body.String(), "Dom1 Archive Updated") {
		t.Fatalf("update journal rule status=%d body=%s", updRec.Code, updRec.Body.String())
	}

	uiPage := adminUIGet(srv, tok, "/admin/ui/journaling")
	if uiPage.Code != http.StatusOK || !strings.Contains(uiPage.Body.String(), "Dom1 Archive Updated") {
		t.Fatalf("UI /admin/ui/journaling status=%d body=%s", uiPage.Code, uiPage.Body.String())
	}
	toggleRec := adminUIPostForm(srv, tok, "csrf-tok", "/admin/ui/journaling/1/toggle", nil)
	if toggleRec.Code != http.StatusOK || !strings.Contains(toggleRec.Body.String(), "enabled") {
		t.Fatalf("UI toggle status=%d body=%s", toggleRec.Code, toggleRec.Body.String())
	}

	delRec := adminAPICall(srv, tok, http.MethodDelete, "/admin/journal-rules/1", nil)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete journal rule status=%d, want 204", delRec.Code)
	}
}

func TestComplianceLitigationHold409AndEDiscovery(t *testing.T) {
	dom1 := directory.DomainInfo{ID: 1, Name: "acme.test", OrgID: 10}
	alice := directory.UserDetail{ID: 2, Username: "alice@acme.test", DomainID: 1, Maildir: "/mb/alice"}
	srv, dir, st := setupComplianceSystemAdminServer(t, dom1, alice)
	dir.orgs = map[int64]directory.OrgInfo{10: {ID: 10, Name: "AcmeOrg"}}
	st.heldItems["/mb/alice"] = []objectstore.HeldItem{
		{
			MessageID: 77, FolderID: 1, State: objectstore.DeletedStatePurgedHeld,
			Subject: "Evidence Subject", Sender: "bob@partner.test", Size: 512,
		},
	}
	st.heldExport["/mb/alice"] = map[int64][]byte{
		77: []byte("From: bob@partner.test\r\nSubject: Evidence Subject\r\n\r\npreserved bytes\r\n"),
	}
	tok := loginAdminSession(t, srv)

	assertHoldConflictProtection(t, srv, tok)
	assertEDiscoveryAPIAndUI(t, srv, tok)
}

func assertHoldConflictProtection(t *testing.T, srv *Server, tok string) {
	t.Helper()
	mustCreateHoldAPI(t, srv, tok, map[string]any{
		"target_type": "user", "target_label": "alice@acme.test", "reason": "Audit 2026",
	})
	chk := adminAPICall(srv, tok, http.MethodGet, "/admin/litigation-holds/check?email=alice@acme.test", nil)
	if chk.Code != http.StatusOK || !strings.Contains(chk.Body.String(), `"under_hold":true`) {
		t.Fatalf("check hold status=%d body=%s", chk.Code, chk.Body.String())
	}

	delUser := adminAPICall(srv, tok, http.MethodDelete, "/admin/users/alice@acme.test?deleteFiles=true", nil)
	if delUser.Code != http.StatusConflict {
		t.Fatalf("delete held user status=%d, want 409 (%s)", delUser.Code, delUser.Body.String())
	}

	mustCreateHoldAPI(t, srv, tok, map[string]any{
		"target_type": "domain", "target_id": 1, "reason": "Domain Hold",
	})
	purgeDom := adminAPICall(srv, tok, http.MethodDelete, "/admin/domains/1?deleteFiles=true", nil)
	if purgeDom.Code != http.StatusConflict {
		t.Fatalf("purge held domain status=%d, want 409", purgeDom.Code)
	}
	uiPurge := adminUIPostForm(srv, tok, "csrf-tok", "/admin/ui/domains/1/purge", url.Values{"deleteFiles": {"true"}})
	if uiPurge.Code != http.StatusOK || !strings.Contains(uiPurge.Body.String(), "litigation hold") {
		t.Fatalf("UI purge domain under hold status=%d body=%s", uiPurge.Code, uiPurge.Body.String())
	}

	mustCreateHoldAPI(t, srv, tok, map[string]any{
		"target_type": "org", "target_id": 10, "reason": "Org Hold",
	})
	delOrg := adminAPICall(srv, tok, http.MethodDelete, "/admin/orgs/10", nil)
	if delOrg.Code != http.StatusConflict {
		t.Fatalf("delete held org status=%d, want 409", delOrg.Code)
	}
}

func mustCreateHoldAPI(t *testing.T, srv *Server, tok string, payload map[string]any) {
	t.Helper()
	rec := adminAPICall(srv, tok, http.MethodPost, "/admin/litigation-holds", payload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create hold %v status=%d body=%s", payload["target_type"], rec.Code, rec.Body.String())
	}
}

func assertEDiscoveryAPIAndUI(t *testing.T, srv *Server, tok string) {
	t.Helper()
	assertEDiscoveryAPI(t, srv, tok)
	assertEDiscoveryUI(t, srv, tok)
}

func assertEDiscoveryAPI(t *testing.T, srv *Server, tok string) {
	t.Helper()
	edList := adminAPICall(srv, tok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items?limit=10", nil)
	if edList.Code != http.StatusOK || !strings.Contains(edList.Body.String(), "Evidence Subject") {
		t.Fatalf("ediscovery list status=%d body=%s", edList.Code, edList.Body.String())
	}
	edExp := adminAPICall(srv, tok, http.MethodGet, "/admin/ediscovery/alice@acme.test/items/77/export", nil)
	if edExp.Code != http.StatusOK || edExp.Header().Get("Content-Type") != "message/rfc822" || !strings.Contains(edExp.Body.String(), "preserved bytes") {
		t.Fatalf("ediscovery export status=%d ct=%q body=%s", edExp.Code, edExp.Header().Get("Content-Type"), edExp.Body.String())
	}
}

func assertEDiscoveryUI(t *testing.T, srv *Server, tok string) {
	t.Helper()
	uiHolds := adminUIGet(srv, tok, "/admin/ui/litigation-holds")
	if uiHolds.Code != http.StatusOK || !strings.Contains(uiHolds.Body.String(), "Audit 2026") {
		t.Fatalf("UI /admin/ui/litigation-holds status=%d body=%s", uiHolds.Code, uiHolds.Body.String())
	}
	uiED := adminUIGet(srv, tok, "/admin/ui/litigation-holds/ediscovery?email=alice@acme.test")
	if uiED.Code != http.StatusOK || !strings.Contains(uiED.Body.String(), "Evidence Subject") {
		t.Fatalf("UI ediscovery status=%d body=%s", uiED.Code, uiED.Body.String())
	}
	uiExp := adminUIGet(srv, tok, "/admin/ui/litigation-holds/ediscovery/export?email=alice@acme.test&mid=77")
	if uiExp.Code != http.StatusOK || !strings.Contains(uiExp.Body.String(), "preserved bytes") {
		t.Fatalf("UI ediscovery export status=%d body=%s", uiExp.Code, uiExp.Body.String())
	}
}

func setupComplianceSystemAdminServer(t *testing.T, dom directory.DomainInfo, user directory.UserDetail) (*Server, *fakeDir, *fakeStore) {
	t.Helper()
	dir := &fakeDir{
		authOK:        true,
		uid:           1,
		perms:         []directory.Permission{{Name: directory.PermSystemAdmin}, {Name: directory.PermDomainPurge, Params: "*"}},
		domains:       []directory.DomainInfo{dom},
		userDetail:    user,
		knownUsers:    map[string]directory.UserDetail{user.Username: user},
		heldMailboxes: map[string]bool{},
	}
	st := &fakeStore{
		heldItems:  map[string][]objectstore.HeldItem{},
		heldExport: map[string]map[int64][]byte{},
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("admin-test-secret"))
	srv.store = st
	return srv, dir, st
}

func loginAdminSession(t *testing.T, srv *Server) string {
	t.Helper()
	form := url.Values{"login": {"sys@acme.test"}, "password": {"pw"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/ui/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	cookies := rec.Result().Cookies()
	for i := range cookies {
		if cookies[i].Name == sessionCookie {
			return cookies[i].Value
		}
	}
	t.Fatal("admin login did not issue session cookie")
	return ""
}

func adminAPICall(srv *Server, tok, method, path string, payload any) *httptest.ResponseRecorder {
	var bodyReader *bytes.Reader
	if payload != nil {
		b, mErr := json.Marshal(payload)
		if mErr != nil {
			panic(mErr)
		}
		bodyReader = bytes.NewReader(b)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: "csrf-tok"})
	req.Header.Set(csrfHeader, "csrf-tok")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func adminUIGet(srv *Server, tok, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func adminUIPostForm(srv *Server, tok, csrf string, path string, vals url.Values) *httptest.ResponseRecorder {
	encoded := ""
	if vals != nil {
		encoded = vals.Encode()
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(encoded))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	req.Header.Set(csrfHeader, csrf)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestComplianceHoldExpiryHelper(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	h := directory.LitigationHold{Enabled: true, ExpiresAt: now.Add(time.Minute).Unix()}
	if !h.IsActive(now) {
		t.Fatal("hold should be active before expiry")
	}
	if h.IsActive(now.Add(2 * time.Minute)) {
		t.Fatal("hold should be inactive after expiry")
	}
}
