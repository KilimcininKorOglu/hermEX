package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/ruleconv"
)

func mustMarshalJSONString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func newRuleConvTestServer(t *testing.T, perms []directory.Permission, st *fakeStore) *httptest.Server {
	t.Helper()
	d := &fakeDir{
		authOK:     true,
		uid:        1,
		perms:      perms,
		userDetail: directory.UserDetail{ID: 2, Username: "alice@example.com", Maildir: "/mail/alice", DomainID: 1},
	}
	return adminServerStore(t, d, st)
}

func TestAdminRuleConverterRESTAndStrictError(t *testing.T) {
	st := &fakeStore{
		rulesToSieveResp: map[string]ruleconv.MailboxRulesToSieveResp{
			"/mail/alice": {Script: "require [\"fileinto\"];\n", RuleCount: 1},
		},
		sieveToRulesResp: map[string]ruleconv.MailboxSieveToRulesResp{
			"/mail/alice": {RuleCount: 1, Applied: true, WebmailSynced: true},
		},
	}
	ts := newRuleConvTestServer(t, []directory.Permission{{Name: directory.PermSystemAdmin}}, st)
	session, csrf := loginCookies(t, ts)

	resp := authedReq(t, ts, http.MethodPost, "/admin/users/alice@example.com/rules/to-sieve", session, csrf, mustMarshalJSONString(t, map[string]any{
		"dryRun": true,
	}))
	wantStatus(t, resp, http.StatusOK, "POST to-sieve")
	if !st.lastRulesToSieveReq.DryRun || len(st.lastRulesToSieveReq.OwnerAddrs) == 0 {
		t.Fatalf("expected DryRun=true and OwnerAddrs populated, got %+v", st.lastRulesToSieveReq)
	}

	resp2 := authedReq(t, ts, http.MethodPost, "/admin/users/alice@example.com/sieve/to-rules", session, csrf, mustMarshalJSONString(t, map[string]any{
		"script": `if header :contains "Subject" "hi" { discard; }`,
		"mode":   "bad-mode",
	}))
	wantStatus(t, resp2, http.StatusBadRequest, "POST sieve to-rules bad-mode")

	st.convErr = ruleconv.ErrStrictConversion
	st.rulesToSieveResp["/mail/alice"] = ruleconv.MailboxRulesToSieveResp{
		Warnings: []ruleconv.Warning{{Code: "unsupported", Severity: ruleconv.SeverityUnsupported, Message: "warn"}},
	}
	resp3 := authedReq(t, ts, http.MethodPost, "/admin/users/alice@example.com/rules/to-sieve", session, csrf, mustMarshalJSONString(t, map[string]any{
		"strict": true,
	}))
	body3 := wantBody(t, resp3, http.StatusUnprocessableEntity, "strict conversion")
	if !strings.Contains(body3, "unsupported") {
		t.Fatalf("expected structured warning JSON on 422, got %s", body3)
	}
}

func TestAdminRuleConverterAuthzCSRFAndUI(t *testing.T) {
	st := &fakeStore{
		rulesToSieveResp: map[string]ruleconv.MailboxRulesToSieveResp{
			"/mail/alice": {Script: "keep;\n", RuleCount: 1},
		},
		sieveToRulesResp: map[string]ruleconv.MailboxSieveToRulesResp{
			"/mail/alice": {RuleCount: 1, Applied: true, Rules: []ruleconv.RuleSummary{{Name: "S1", Enabled: true}}},
		},
	}
	roTS := newRuleConvTestServer(t, []directory.Permission{{Name: directory.PermSystemAdminRO}}, st)
	roSess, roCSRF := loginCookies(t, roTS)
	roResp := authedReq(t, roTS, http.MethodPost, "/admin/users/alice@example.com/rules/to-sieve", roSess, roCSRF, "{}")
	wantStatus(t, roResp, http.StatusForbidden, "SystemAdminRO POST rules to-sieve")

	sysTS := newRuleConvTestServer(t, []directory.Permission{{Name: directory.PermSystemAdmin}}, st)
	sess, csrf := loginCookies(t, sysTS)
	noCSRF := authedReq(t, sysTS, http.MethodPost, "/admin/users/alice@example.com/sieve/to-rules", sess, "", "{}")
	wantStatus(t, noCSRF, http.StatusForbidden, "missing CSRF POST sieve to-rules")

	uiToSieve := htmxPOST(t, sysTS, "/admin/ui/users/alice@example.com/rules/to-sieve", sess, csrf, url.Values{"dry_run": {"1"}})
	bodyUI1 := wantBody(t, uiToSieve, http.StatusOK, "UI rules to-sieve")
	if !strings.Contains(bodyUI1, "keep;") {
		t.Fatalf("UI to-sieve fragment missing script: %s", bodyUI1)
	}

	uiToRules := htmxPOST(t, sysTS, "/admin/ui/users/alice@example.com/sieve/to-rules", sess, csrf, url.Values{
		"script": {`if header :contains "Subject" "hi" { discard; }`},
		"apply":  {"1"},
	})
	bodyUI2 := wantBody(t, uiToRules, http.StatusOK, "UI sieve to-rules")
	if !strings.Contains(bodyUI2, "S1") {
		t.Fatalf("UI to-rules fragment missing rule summary: %s", bodyUI2)
	}
}
