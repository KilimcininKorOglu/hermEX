package webmailapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/ruleconv"
)

func TestWebmailRuleConverterAuthAndPrivilege(t *testing.T) {
	srv, tok := newSieveTestEnv(t, directory.ServicePrivileges{Web: true, Sieve: false}, directory.SieveSettings{}, "")
	for _, path := range []string{"/api/v1/filters/to-sieve", "/api/v1/sieve/to-filters"} {
		if rec := doSieveReq(t, srv, http.MethodPost, path, "", `{}`); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated POST %s = %d, want 401", path, rec.Code)
		}
		if rec := doSieveReq(t, srv, http.MethodPost, path, tok, `{}`); rec.Code != http.StatusForbidden {
			t.Fatalf("no-sieve POST %s = %d, want 403", path, rec.Code)
		}
	}
}

func seedWebmailSettingAndFilter(t *testing.T, srv *Server, tok string) {
	t.Helper()
	putSet := doSieveReq(t, srv, http.MethodPut, "/api/v1/settings/appearance", tok, `{"theme":"dark","locale":"en"}`)
	if putSet.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/settings/appearance = %d (%s)", putSet.Code, putSet.Body.String())
	}
	postFilter := doSieveReq(t, srv, http.MethodPost, "/api/v1/filters", tok,
		`{"name":"Move Invoices","enabled":true,"conditions":[{"field":"subject","operator":"contains","value":"Invoice"}],"actions":[{"type":"moveToFolder","target":"archive"}]}`)
	if postFilter.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/filters = %d (%s)", postFilter.Code, postFilter.Body.String())
	}
}

func TestWebmailRuleConverterRoundTripAndStrictMode(t *testing.T) {
	cfg := directory.SieveSettings{RuleMode: directory.SieveRuleModeSieveFirst, MaxScripts: 5, MaxScriptBytes: 65536}
	srv, tok := newSieveTestEnv(t, directory.ServicePrivileges{Web: true, Sieve: true}, cfg, directory.SieveRuleModeSieveFirst)
	seedWebmailSettingAndFilter(t, srv, tok)

	preview := doSieveReq(t, srv, http.MethodPost, "/api/v1/filters/to-sieve", tok, `{"scriptName":"conv","dryRun":true}`)
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "Invoice") {
		t.Fatalf("preview to-sieve = %d (%s)", preview.Code, preview.Body.String())
	}
	if getMissing := doSieveReq(t, srv, http.MethodGet, "/api/v1/sieve/scripts/conv", tok, ""); getMissing.Code != http.StatusNotFound {
		t.Fatalf("dryRun wrote script unexpectedly: %d", getMissing.Code)
	}

	apply := doSieveReq(t, srv, http.MethodPost, "/api/v1/filters/to-sieve", tok, `{"scriptName":"conv","activate":true}`)
	if apply.Code != http.StatusOK {
		t.Fatalf("apply to-sieve = %d (%s)", apply.Code, apply.Body.String())
	}
	assertSieveToFiltersPaths(t, srv, tok)
}

func assertSieveToFiltersPaths(t *testing.T, srv *Server, tok string) {
	t.Helper()
	badMode := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/to-filters", tok, `{"mode":"invalid"}`)
	if badMode.Code != http.StatusBadRequest {
		t.Fatalf("bad mode = %d, want 400", badMode.Code)
	}
	strictRec := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/to-filters", tok, `{"script":"require [\"reject\"]; reject \"No\";","strict":true,"dryRun":true}`)
	if strictRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("strict reject = %d (%s), want 422", strictRec.Code, strictRec.Body.String())
	}
	var strictResp ruleconv.MailboxSieveToRulesResp
	mustNoErr(t, "decode strict", json.Unmarshal(strictRec.Body.Bytes(), &strictResp))
	if len(strictResp.Warnings) == 0 {
		t.Fatalf("expected warnings in 422 strict payload: %+v", strictResp)
	}

	okRec := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/to-filters", tok, `{"scriptName":"conv","mode":"replace"}`)
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), `"webmailSynced":true`) {
		t.Fatalf("apply to-filters = %d (%s)", okRec.Code, okRec.Body.String())
	}
	settingsRec := doSieveReq(t, srv, http.MethodGet, "/api/v1/settings/appearance", tok, "")
	if settingsRec.Code != http.StatusOK || !strings.Contains(settingsRec.Body.String(), `"theme":"dark"`) {
		t.Fatalf("GET /api/v1/settings/appearance lost theme key: %s", settingsRec.Body.String())
	}
	filtersRec := doSieveReq(t, srv, http.MethodGet, "/api/v1/filters", tok, "")
	if filtersRec.Code != http.StatusOK || !strings.Contains(filtersRec.Body.String(), `"Invoice"`) {
		t.Fatalf("GET /api/v1/filters missing synced rule: %s", filtersRec.Body.String())
	}
}
