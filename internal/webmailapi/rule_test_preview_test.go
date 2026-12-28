package webmailapi

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedRuleTestMailbox(t *testing.T) (string, string, int64) {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	inbox := int64(mapi.PrivateFIDInbox)
	_, err = st.AppendMessage(inbox, []byte("From: bill@vendor.test\r\nSubject: INV-2026-42 END\r\n\r\nAmount due\r\n"), time.Now().UTC(), 0)
	mustNoErr(t, "append invoice", err)
	_, err = st.AppendMessage(inbox, []byte("From: bob@acme.test\r\nSubject: Lunch plan\r\n\r\nNoon?\r\n"), time.Now().UTC().Add(-time.Minute), 0)
	mustNoErr(t, "append lunch", err)
	customID, err := st.CreateFolder(nil, "Receipts")
	mustNoErr(t, "create Receipts", err)
	mustClose(t, st)
	return dir, slugOf(customID), customID
}

func TestFilterDryRunPreviewOperatorsAndReadOnly(t *testing.T) {
	dir, customSlug, customID := seedRuleTestMailbox(t)
	do := apiHarnessFor(t, dir)

	srvNoAuth, envTok := newSieveTestEnv(t, directory.ServicePrivileges{Web: true, Sieve: true}, directory.SieveSettings{}, "")
	if envTok == "" {
		t.Fatal("expected session token from test env")
	}
	if rec := doSieveReq(t, srvNoAuth, http.MethodPost, "/api/v1/filters/test", "", `{"filter":{}}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /filters/test = %d, want 401", rec.Code)
	}
	assertFilterTestHostileInputs(t, do)
	assertFilterTestOperatorMatches(t, do, customSlug)
	assertFilterTestReadOnly(t, dir, customID)
}

func assertFilterTestHostileInputs(t *testing.T, do requestFunc) {
	t.Helper()
	wantStatus(t, "bad json", do(http.MethodPost, "/api/v1/filters/test", `{`), http.StatusBadRequest)
	wantStatus(t, "negative limit", do(http.MethodPost, "/api/v1/filters/test", `{"limit":-1,"filter":{"conditions":[{"field":"subject","operator":"contains","value":"x"}]}}`), http.StatusBadRequest)
	wantStatus(t, "oversized limit", do(http.MethodPost, "/api/v1/filters/test", `{"limit":101,"filter":{"conditions":[{"field":"subject","operator":"contains","value":"x"}]}}`), http.StatusBadRequest)
	wantStatus(t, "empty conditions", do(http.MethodPost, "/api/v1/filters/test", `{"filter":{"name":"empty"}}`), http.StatusBadRequest)
	wantStatus(t, "bad regex", do(http.MethodPost, "/api/v1/filters/test", `{"filter":{"conditions":[{"field":"subject","operator":"matches","value":"[bad"}]}}`), http.StatusBadRequest)
	wantStatus(t, "unknown operator", do(http.MethodPost, "/api/v1/filters/test", `{"filter":{"conditions":[{"field":"subject","operator":"bogus","value":"x"}]}}`), http.StatusBadRequest)
	wantStatus(t, "unknown folder", do(http.MethodPost, "/api/v1/filters/test", `{"folder":"no-such-folder","filter":{"conditions":[{"field":"subject","operator":"contains","value":"x"}]}}`), http.StatusNotFound)
}

func assertFilterTestOperatorMatches(t *testing.T, do requestFunc, customSlug string) {
	t.Helper()
	cases := []struct{ op, val string }{
		{"equals", "inv-2026-42 end"},
		{"startsWith", "INV-2026"},
		{"endsWith", "END"},
		{"matches", `^INV-\\d{4}-\\d+\\s+END$`},
	}
	for _, tc := range cases {
		body := `{"folder":"inbox","limit":100,"filter":{"enabled":false,"matchAll":true,"conditions":[{"field":"subject","operator":"` + tc.op + `","value":"` + tc.val + `"}],"actions":[{"type":"markRead"},{"type":"moveToFolder","target":"` + customSlug + `"}]}}`
		rec := do(http.MethodPost, "/api/v1/filters/test", body)
		res := okBody[ruleTestResponse](t, tc.op, rec)
		if res.Evaluated != 2 || res.Matched != 1 || len(res.Matches) != 1 || res.Matches[0].Subject != "INV-2026-42 END" {
			t.Fatalf("op %s unexpected result: %+v", tc.op, res)
		}
		if res.Matches[0].TargetFolder != "Receipts" {
			t.Fatalf("op %s targetFolder = %q, want Receipts", tc.op, res.Matches[0].TargetFolder)
		}
	}
	emptyRec := do(http.MethodPost, "/api/v1/filters/test", `{"folder":"`+customSlug+`","filter":{"conditions":[{"field":"subject","operator":"contains","value":"x"}]}}`)
	if !strings.Contains(emptyRec.Body.String(), `"matches":[]`) {
		t.Fatalf("empty custom folder test must return matches:[], got %s", emptyRec.Body.String())
	}
}

func assertFilterTestReadOnly(t *testing.T, dir string, customID int64) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "reopen", err)
	defer mustClose(t, st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list inbox", err)
	if len(msgs) != 2 {
		t.Fatalf("inbox count changed to %d, want 2", len(msgs))
	}
	for i := range msgs {
		if msgs[i].Flags&objectstore.FlagSeen != 0 {
			t.Fatalf("dry-run mutated seen flag on %q", msgs[i].Subject)
		}
	}
	moved, err := st.ListMessages(customID)
	mustNoErr(t, "list custom", err)
	if len(moved) != 0 {
		t.Fatalf("dry-run moved %d messages into custom folder", len(moved))
	}
}

func TestSieveDryRunPreviewPrivilegeAndReadOnly(t *testing.T) {
	cfg := directory.SieveSettings{MaxScripts: 5, MaxScriptBytes: 256, MaxActions: 8, MaxRedirects: 2}
	srvNoPriv, tokNoPriv := newSieveTestEnv(t, directory.ServicePrivileges{Web: true, Sieve: false}, cfg, "")
	if rec := doSieveReq(t, srvNoPriv, http.MethodPost, "/api/v1/sieve/test", "", `{"script":"keep;"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /sieve/test = %d, want 401", rec.Code)
	}
	if rec := doSieveReq(t, srvNoPriv, http.MethodPost, "/api/v1/sieve/test", tokNoPriv, `{"script":"keep;"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("no-priv /sieve/test = %d, want 403", rec.Code)
	}

	dir, customSlug, customID := seedRuleTestMailbox(t)
	if customID <= 0 {
		t.Fatal("expected seeded custom folder id")
	}
	removeEMLCache(t, dir)
	srv, tok := newSieveTestEnvForDir(t, dir, directory.ServicePrivileges{Web: true, Sieve: true}, cfg)
	assertSieveTestHostileInputs(t, srv, tok)
	emptyRec := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/test", tok, `{"folder":"`+customSlug+`","script":"keep;"}`)
	if emptyRec.Code != http.StatusOK || !strings.Contains(emptyRec.Body.String(), `"matches":[]`) {
		t.Fatalf("empty custom folder sieve test = %d (%s), want 200 matches:[]", emptyRec.Code, emptyRec.Body.String())
	}

	script := `{"folder":"inbox","limit":100,"script":"require \"fileinto\";\nif header :contains \"Subject\" \"INV-2026\" { fileinto \"Archive\"; stop; }\n"}`
	rec := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/test", tok, script)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /sieve/test = %d (%s)", rec.Code, rec.Body.String())
	}
	var out ruleTestResponse
	mustNoErr(t, "decode sieve test", json.Unmarshal(rec.Body.Bytes(), &out))
	if out.Evaluated != 2 || out.Matched != 1 || out.Matches[0].TargetFolder != "Archive" {
		t.Fatalf("unexpected sieve test output: %+v", out)
	}
	assertEMLCacheStillEmpty(t, dir)
}

func newSieveTestEnvForDir(t *testing.T, mbox string, privs directory.ServicePrivileges, cfg directory.SieveSettings) (*Server, string) {
	t.Helper()
	d := &sieveTestDir{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {MailboxPath: mbox}},
		privs:          map[string]directory.ServicePrivileges{"alice@hermex.test": privs},
		sieveCfg:       cfg,
		sieveFound:     true,
	}
	secret := []byte("webmail-sieve-dryrun-secret")
	srv := NewServer(d, d, nil, "mail.hermex.test", secret, "", false)
	tok, err := mintToken(secret, sessionClaims{Email: "alice@hermex.test", Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix()})
	mustNoErr(t, "mint token", err)
	return srv, tok
}

func assertSieveTestHostileInputs(t *testing.T, srv *Server, tok string) {
	t.Helper()
	if rec := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/test", tok, `{`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json = %d, want 400", rec.Code)
	}
	if rec := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/test", tok, `{"script":"   "}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty script = %d, want 400", rec.Code)
	}
	oversized := `{"script":"` + strings.Repeat("#", 300) + `"}`
	if rec := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/test", tok, oversized); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized script = %d, want 400", rec.Code)
	}
	if rec := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/test", tok, `{"script":"bad_cmd;"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("syntax error = %d, want 400", rec.Code)
	}
	if rec := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/test", tok, `{"folder":"missing","script":"keep;"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown folder = %d, want 404", rec.Code)
	}
}

func removeEMLCache(t *testing.T, dir string) {
	t.Helper()
	emlDir := filepath.Join(dir, "eml")
	entries, err := os.ReadDir(emlDir)
	if os.IsNotExist(err) {
		return
	}
	mustNoErr(t, "read eml dir", err)
	for _, e := range entries {
		mustNoErr(t, "remove cached eml", os.RemoveAll(filepath.Join(emlDir, e.Name())))
	}
}

func assertEMLCacheStillEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "eml"))
	if os.IsNotExist(err) {
		return
	}
	mustNoErr(t, "read eml dir", err)
	if len(entries) != 0 {
		t.Fatalf("sieve dry-run wrote %d eml cache entries", len(entries))
	}
}
