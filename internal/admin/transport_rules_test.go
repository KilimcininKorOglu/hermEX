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

type fakeModExec struct {
	approvedIDs []int64
	rejectedIDs []int64
	lastReason  string
	err         error
}

func (m *fakeModExec) Approve(id int64, actor, reason string) error {
	if m.err != nil {
		return m.err
	}
	m.approvedIDs = append(m.approvedIDs, id)
	m.lastReason = reason
	return nil
}

func (m *fakeModExec) Reject(id int64, actor, reason string) error {
	if m.err != nil {
		return m.err
	}
	m.rejectedIDs = append(m.rejectedIDs, id)
	m.lastReason = reason
	return nil
}

func (m *fakeModExec) Preview(id int64) (string, error) {
	return "From: alice@dom1.test\r\nSubject: Hold\r\n\r\npreview body", nil
}

func setupAdminRuleTestServer(t *testing.T, perms []directory.Permission, orgDoms ...directory.DomainInfo) (*Server, *fakeDir, *fakeModExec, string) {
	t.Helper()
	dir := &fakeDir{
		authOK:  true,
		uid:     10,
		perms:   perms,
		domains: orgDoms,
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("admin-test-secret"))
	modExec := &fakeModExec{}
	srv.SetModerationExecutor(modExec)
	form := url.Values{"login": {"admin@acme.test"}, "password": {"pw"}}
	loginReq := httptest.NewRequest(http.MethodPost, "/admin/ui/login", strings.NewReader(form.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	tok := ""
	cookies := loginRec.Result().Cookies()
	for i := range cookies {
		if cookies[i].Name == sessionCookie {
			tok = cookies[i].Value
		}
	}
	if tok == "" {
		t.Fatalf("failed to extract session cookie from login (%d)", loginRec.Code)
	}
	return srv, dir, modExec, tok
}

func doAdminJSON(t *testing.T, h http.Handler, tok, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(csrfHeader, "tok123")
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: "tok123"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTransportRulesAndModerationRBACAndLifecycle(t *testing.T) {
	domains := []directory.DomainInfo{
		{ID: 1, Name: "acme.test", OrgID: 10},
		{ID: 2, Name: "other.test", OrgID: 20},
	}

	srv, dir, modExec, tok := setupAdminRuleTestServer(t,
		[]directory.Permission{{Name: directory.PermOrgAdmin, Params: "10"}},
		domains...,
	)
	seedRBACModerationItems(dir)
	h := srv.Handler()
	assertOrgRuleRBAC(t, h, tok)
	assertOrgModerationRBAC(t, h, tok, modExec)
}

func seedRBACModerationItems(dir *fakeDir) {
	dir.moderationItems = []directory.ModerationRecord{
		{
			ID: 55,
			ModerationEntry: directory.ModerationEntry{
				RuleID: 1, RuleName: "Hold Org", ScopeType: directory.RuleScopeOrg, ScopeID: 10,
				DomainID: 1, OrgID: 10, Direction: directory.RuleDirOutbound,
				MailFrom: "alice@acme.test", Recipients: []string{"ext@far.test"}, Subject: "Check",
				CreatedAt: 1000, ExpiresAt: 2000,
			},
			Status: directory.ModStatusPending,
		},
		{
			ID: 56,
			ModerationEntry: directory.ModerationEntry{
				RuleID: 2, RuleName: "Hold Other", ScopeType: directory.RuleScopeDomain, ScopeID: 2,
				DomainID: 2, OrgID: 20, Direction: directory.RuleDirInbound,
				MailFrom: "ext@far.test", Recipients: []string{"bob@other.test"}, Subject: "Other",
				CreatedAt: 1000, ExpiresAt: 2000,
			},
			Status: directory.ModStatusPending,
		},
	}
}

func assertOrgRuleRBAC(t *testing.T, h http.Handler, tok string) {
	t.Helper()
	rec1 := doAdminJSON(t, h, tok, http.MethodPost, "/admin/transport-rules", directory.TransportRule{
		Name: "Dom1 Block", ScopeType: directory.RuleScopeDomain, ScopeID: 1,
		Priority: 10, Enabled: true, Direction: directory.RuleDirOutbound,
		Actions: directory.TransportRuleActions{Block: true},
	})
	if rec1.Code != http.StatusCreated {
		t.Fatalf("orgadmin create dom1 rule = %d (%s), want 201", rec1.Code, rec1.Body.String())
	}
	recGlobal := doAdminJSON(t, h, tok, http.MethodPost, "/admin/transport-rules", directory.TransportRule{
		Name: "Global Attempt", ScopeType: directory.RuleScopeGlobal, ScopeID: 0,
		Actions: directory.TransportRuleActions{Drop: true},
	})
	if recGlobal.Code != http.StatusForbidden {
		t.Errorf("orgadmin global create = %d, want 403", recGlobal.Code)
	}
	recOther := doAdminJSON(t, h, tok, http.MethodPost, "/admin/transport-rules", directory.TransportRule{
		Name: "Dom2 Attempt", ScopeType: directory.RuleScopeDomain, ScopeID: 2,
		Actions: directory.TransportRuleActions{Drop: true},
	})
	if recOther.Code != http.StatusForbidden {
		t.Errorf("orgadmin dom2 create = %d, want 403", recOther.Code)
	}
}

func assertOrgModerationRBAC(t *testing.T, h http.Handler, tok string, modExec *fakeModExec) {
	t.Helper()
	if got := doAdminJSON(t, h, tok, http.MethodGet, "/admin/moderation", nil); got.Code != http.StatusOK || strings.Contains(got.Body.String(), "Hold Other") {
		t.Errorf("list moderation = %d body=%s", got.Code, got.Body.String())
	}
	if got := doAdminJSON(t, h, tok, http.MethodPost, "/admin/moderation/55/approve", map[string]string{"reason": "looks good"}); got.Code != http.StatusOK {
		t.Fatalf("approve 55 = %d (%s)", got.Code, got.Body.String())
	}
	if len(modExec.approvedIDs) != 1 || modExec.approvedIDs[0] != 55 {
		t.Errorf("approvedIDs = %v, want [55]", modExec.approvedIDs)
	}
	if got := doAdminJSON(t, h, tok, http.MethodPost, "/admin/moderation/56/reject", map[string]string{"reason": "nope"}); got.Code != http.StatusForbidden {
		t.Errorf("cross-tenant reject 56 = %d, want 403", got.Code)
	}
	if got := doAdminJSON(t, h, tok, http.MethodPut, "/admin/moderation/settings", directory.ModerationSettings{DefaultExpireHours: 12}); got.Code != http.StatusForbidden {
		t.Errorf("non-system admin set moderation settings = %d, want 403", got.Code)
	}
}

func TestTransportRulesAndModerationUIRenderAndActions(t *testing.T) {
	srv, dir, modExec, tok := setupAdminRuleTestServer(t,
		[]directory.Permission{{Name: directory.PermSystemAdmin}},
		directory.DomainInfo{ID: 1, Name: "acme.test", OrgID: 0},
	)
	dir.moderationItems = []directory.ModerationRecord{
		{
			ID: 7,
			ModerationEntry: directory.ModerationEntry{
				RuleID: 1, RuleName: "Hold UI", ScopeType: directory.RuleScopeGlobal,
				DomainID: 1, Direction: directory.RuleDirInbound,
				MailFrom: "ext@far.test", Recipients: []string{"alice@acme.test"}, Subject: "Invoice",
				CreatedAt: 1000, ExpiresAt: 2000,
			},
			Status: directory.ModStatusPending,
		},
	}
	h := srv.Handler()

	// Render transport rules page.
	reqRules := httptest.NewRequest(http.MethodGet, "/admin/ui/transport-rules", nil)
	reqRules.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	recRules := httptest.NewRecorder()
	h.ServeHTTP(recRules, reqRules)
	if recRules.Code != http.StatusOK || !strings.Contains(recRules.Body.String(), "transport-rules-panel") {
		t.Fatalf("UI transport-rules GET = %d", recRules.Code)
	}

	// UI create form POST (requires CSRF).
	form := url.Values{
		"name": {"Block exe"}, "scope": {"global:0"}, "priority": {"10"},
		"direction": {"inbound"}, "attachment_extensions": {"exe"}, "action_kind": {"block"}, "reject_reason": {"no exe"},
	}
	reqPost := httptest.NewRequest(http.MethodPost, "/admin/ui/transport-rules", strings.NewReader(form.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.Header.Set(csrfHeader, "csrf-val")
	reqPost.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	reqPost.AddCookie(&http.Cookie{Name: csrfCookie, Value: "csrf-val"})
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusOK || len(dir.transportRules) != 1 {
		t.Fatalf("UI create rule = %d len=%d body=%s", recPost.Code, len(dir.transportRules), recPost.Body.String())
	}

	// Render moderation UI + detail + approve POST.
	reqMod := httptest.NewRequest(http.MethodGet, "/admin/ui/moderation/7", nil)
	reqMod.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	recMod := httptest.NewRecorder()
	h.ServeHTTP(recMod, reqMod)
	if recMod.Code != http.StatusOK || !strings.Contains(recMod.Body.String(), "preview body") {
		t.Fatalf("UI moderation detail GET = %d", recMod.Code)
	}

	reqRej := httptest.NewRequest(http.MethodPost, "/admin/ui/moderation/7/reject", strings.NewReader("reason=blocked"))
	reqRej.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRej.Header.Set(csrfHeader, "csrf-val")
	reqRej.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	reqRej.AddCookie(&http.Cookie{Name: csrfCookie, Value: "csrf-val"})
	recRej := httptest.NewRecorder()
	h.ServeHTTP(recRej, reqRej)
	if recRej.Code != http.StatusOK || len(modExec.rejectedIDs) != 1 || modExec.rejectedIDs[0] != 7 {
		t.Fatalf("UI moderation reject = %d rejected=%v", recRej.Code, modExec.rejectedIDs)
	}
}

func TestTransportRuleDisclaimerAPIUIAndHostileInputs(t *testing.T) {
	domains := []directory.DomainInfo{
		{ID: 1, Name: "acme.test", OrgID: 10},
		{ID: 2, Name: "other.test", OrgID: 20},
	}
	srv, dir, modExec, tok := setupAdminRuleTestServer(t,
		[]directory.Permission{{Name: directory.PermOrgAdmin, Params: "10"}},
		domains...,
	)
	if modExec == nil {
		t.Fatal("missing modExec")
	}
	h := srv.Handler()

	// OrgAdmin can create disclaimer rule via REST API on own domain.
	okRec := doAdminJSON(t, h, tok, http.MethodPost, "/admin/transport-rules", directory.TransportRule{
		Name: "Legal REST", ScopeType: directory.RuleScopeDomain, ScopeID: 1,
		Priority: 5, Enabled: true, Direction: directory.RuleDirOutbound,
		Actions: directory.TransportRuleActions{
			Disclaimer: &directory.DisclaimerOp{
				Location: directory.DisclaimerAppend, HTML: "<p>{name} - {company}</p>", FallbackAction: directory.DisclaimerFallbackWrap,
			},
		},
	})
	if okRec.Code != http.StatusCreated || len(dir.transportRules) != 1 {
		t.Fatalf("API create disclaimer = %d len=%d body=%s", okRec.Code, len(dir.transportRules), okRec.Body.String())
	}

	// Hostile XSS and invalid fallback must be refused with 400 leaving DB count unchanged.
	badCases := []directory.TransportRule{
		{
			Name: "XSS Attempt", ScopeType: directory.RuleScopeDomain, ScopeID: 1,
			Actions: directory.TransportRuleActions{Disclaimer: &directory.DisclaimerOp{HTML: "<script>alert(1)</script>"}},
		},
		{
			Name: "Invalid Fallback", ScopeType: directory.RuleScopeDomain, ScopeID: 1,
			Actions: directory.TransportRuleActions{Disclaimer: &directory.DisclaimerOp{HTML: "<p>ok</p>", FallbackAction: "bounce"}},
		},
	}
	for i := range badCases {
		badRec := doAdminJSON(t, h, tok, http.MethodPost, "/admin/transport-rules", badCases[i])
		if badRec.Code != http.StatusBadRequest {
			t.Errorf("%s: code = %d, want 400", badCases[i].Name, badRec.Code)
		}
	}
	if len(dir.transportRules) != 1 {
		t.Fatalf("refused disclaimer writes mutated rule count to %d, want 1", len(dir.transportRules))
	}

	// OrgAdmin UI form creates disclaimer rule and checks cross-tenant isolation.
	assertUIDisclaimerAndCrossTenant(t, h, dir, tok)
}

func assertUIDisclaimerAndCrossTenant(t *testing.T, h http.Handler, dir *fakeDir, tok string) {
	t.Helper()
	form := url.Values{
		"name": {"UI Footer"}, "scope": {"domain:1"}, "priority": {"15"}, "direction": {"outbound"},
		"action_kind": {"disclaimer"}, "disclaimer_location": {"prepend"}, "disclaimer_fallback": {"reject"},
		"disclaimer_html": {"<p>CAUTION {email}</p>"}, "disclaimer_text": {"CAUTION {email}"},
	}
	reqUI := httptest.NewRequest(http.MethodPost, "/admin/ui/transport-rules", strings.NewReader(form.Encode()))
	reqUI.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqUI.Header.Set(csrfHeader, "csrf-val")
	reqUI.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	reqUI.AddCookie(&http.Cookie{Name: csrfCookie, Value: "csrf-val"})
	recUI := httptest.NewRecorder()
	h.ServeHTTP(recUI, reqUI)
	if recUI.Code != http.StatusOK || !strings.Contains(recUI.Body.String(), "disclaimer:prepend(reject)") || len(dir.transportRules) != 2 {
		t.Fatalf("UI disclaimer form = %d len=%d body=%s", recUI.Code, len(dir.transportRules), recUI.Body.String())
	}

	otherRec := doAdminJSON(t, h, tok, http.MethodPost, "/admin/transport-rules", directory.TransportRule{
		Name: "Cross Domain", ScopeType: directory.RuleScopeDomain, ScopeID: 2,
		Actions: directory.TransportRuleActions{Disclaimer: &directory.DisclaimerOp{HTML: "<p>x</p>"}},
	})
	if otherRec.Code != http.StatusForbidden {
		t.Errorf("cross-domain disclaimer create = %d, want 403", otherRec.Code)
	}
}
