package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type sieveTestDir struct {
	directory.StaticAccounts
	privs         map[string]directory.ServicePrivileges
	sieveCfg      directory.SieveSettings
	sieveFound    bool
	ruleMode      string
	globalScripts []string
}

func (d *sieveTestDir) Privileges(user string) (directory.ServicePrivileges, bool) {
	p, ok := d.privs[user]
	return p, ok
}

func (d *sieveTestDir) GetSieveSettings() (directory.SieveSettings, bool, error) {
	return d.sieveCfg, d.sieveFound, nil
}

func (d *sieveTestDir) EffectiveSieveRuleMode(_ string) (string, error) {
	if d.ruleMode != "" {
		return d.ruleMode, nil
	}
	return directory.DefaultSieveRuleMode, nil
}

func (d *sieveTestDir) ListEffectiveGlobalScriptNames(_ string) ([]string, error) {
	return d.globalScripts, nil
}

func newSieveTestEnv(t *testing.T, privs directory.ServicePrivileges, cfg directory.SieveSettings, mode string) (*Server, string) {
	t.Helper()
	mbox := t.TempDir()
	st, err := objectstore.Open(mbox)
	mustNoErr(t, "open store", err)
	mustClose(t, st)

	dir := &sieveTestDir{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {MailboxPath: mbox}},
		privs:          map[string]directory.ServicePrivileges{"alice@hermex.test": privs},
		sieveCfg:       cfg,
		sieveFound:     cfg.MaxScripts > 0 || cfg.MaxScriptBytes > 0,
		ruleMode:       mode,
		globalScripts:  []string{"common", "spam-filter"},
	}
	secret := []byte("webmail-sieve-test-secret")
	srv := NewServer(dir, dir, nil, "mail.hermex.test", secret, "", false)
	tok, err := mintToken(secret, sessionClaims{Email: "alice@hermex.test", Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix()})
	mustNoErr(t, "mint token", err)
	return srv, tok
}

func doSieveReq(t *testing.T, srv *Server, method, path, tok, body string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestWebmailSieveAuthAndPrivilege(t *testing.T) {
	srvNoPriv, tokNoPriv := newSieveTestEnv(t, directory.ServicePrivileges{Web: true, Sieve: false}, directory.SieveSettings{}, "")
	unauth := doSieveReq(t, srvNoPriv, http.MethodGet, "/api/v1/sieve/scripts", "", "")
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET scripts = %d, want 401", unauth.Code)
	}
	forbidden := doSieveReq(t, srvNoPriv, http.MethodGet, "/api/v1/sieve/scripts", tokNoPriv, "")
	if forbidden.Code != http.StatusForbidden {
		t.Fatalf("GET scripts without Sieve privilege = %d, want 403 (body=%s)", forbidden.Code, forbidden.Body.String())
	}
}

func TestWebmailSieveScriptLifecycle(t *testing.T) {
	cfg := directory.SieveSettings{RuleMode: directory.SieveRuleModeSieveFirst, MaxScripts: 2, MaxScriptBytes: 256, MaxActions: 8, MaxRedirects: 2}
	srv, tok := newSieveTestEnv(t, directory.ServicePrivileges{Web: true, Sieve: true}, cfg, directory.SieveRuleModeSieveOnly)

	assertInitialSieveList(t, srv, tok)
	assertSieveValidationEndpoint(t, srv, tok)
	assertSievePutActivateAndQuota(t, srv, tok)
	assertSieveDeleteGuards(t, srv, tok)
}

func assertInitialSieveList(t *testing.T, srv *Server, tok string) {
	t.Helper()
	rec := doSieveReq(t, srv, http.MethodGet, "/api/v1/sieve/scripts", tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/sieve/scripts = %d, want 200", rec.Code)
	}
	var out struct {
		Scripts                []any  `json:"scripts"`
		Active                 string `json:"active"`
		RuleMode               string `json:"ruleMode"`
		MaxScripts             int    `json:"maxScripts"`
		MaxScriptBytes         int64  `json:"maxScriptBytes"`
		MinVacationSeconds     int    `json:"minVacationSeconds"`
		MaxVacationSeconds     int    `json:"maxVacationSeconds"`
		DefaultIMAPSieveScript string `json:"defaultImapsieveScript"`
	}
	mustNoErr(t, "decode list", json.Unmarshal(rec.Body.Bytes(), &out))
	if out.RuleMode != directory.SieveRuleModeSieveOnly || out.MaxScripts != 2 || out.MaxScriptBytes != 256 {
		t.Fatalf("list metadata = %+v, want sieve_only/2/256", out)
	}
	if out.MinVacationSeconds <= 0 || out.MaxVacationSeconds <= 0 {
		t.Fatalf("expected positive vacation seconds bounds, got %+v", out)
	}
	globRec := doSieveReq(t, srv, http.MethodGet, "/api/v1/sieve/global-scripts", tok, "")
	if globRec.Code != http.StatusOK || !strings.Contains(globRec.Body.String(), "common") {
		t.Fatalf("GET /api/v1/sieve/global-scripts = %d %s", globRec.Code, globRec.Body.String())
	}
}

func assertSieveValidationEndpoint(t *testing.T, srv *Server, tok string) {
	t.Helper()
	bad := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/validate", tok, `{"script":"not_a_cmd \"x\";"}`)
	if bad.Code != http.StatusOK {
		t.Fatalf("POST /validate bad = %d, want 200", bad.Code)
	}
	var res struct {
		Valid bool   `json:"valid"`
		Error string `json:"error"`
	}
	mustNoErr(t, "decode invalid", json.Unmarshal(bad.Body.Bytes(), &res))
	if res.Valid || res.Error == "" {
		t.Fatalf("invalid script validated as %+v, want valid=false + error", res)
	}

	good := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/validate", tok, `{"script":"require \"fileinto\"; fileinto \"Archive\";"}`)
	mustNoErr(t, "decode valid", json.Unmarshal(good.Body.Bytes(), &res))
	if !res.Valid {
		t.Fatalf("valid script returned error: %+v", res)
	}
}

func assertSievePutActivateAndQuota(t *testing.T, srv *Server, tok string) {
	t.Helper()
	badPut := doSieveReq(t, srv, http.MethodPut, "/api/v1/sieve/scripts/main", tok, `{"script":"unknowncmd;","activate":true}`)
	if badPut.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid script = %d, want 400", badPut.Code)
	}
	okPut := doSieveReq(t, srv, http.MethodPut, "/api/v1/sieve/scripts/main", tok, `{"script":"require \"fileinto\"; fileinto \"Work\";","activate":true}`)
	if okPut.Code != http.StatusOK {
		t.Fatalf("PUT valid script = %d, want 200 (%s)", okPut.Code, okPut.Body.String())
	}
	getOne := doSieveReq(t, srv, http.MethodGet, "/api/v1/sieve/scripts/main", tok, "")
	if getOne.Code != http.StatusOK {
		t.Fatalf("GET script/main = %d (%s)", getOne.Code, getOne.Body.String())
	}
	var detail sieveScriptDetail
	mustNoErr(t, "decode detail", json.Unmarshal(getOne.Body.Bytes(), &detail))
	if detail.Script != `require "fileinto"; fileinto "Work";` || !detail.IsActive {
		t.Fatalf("GET detail = %+v, want active script targeting Work", detail)
	}
	oversized := `{"script":"` + strings.Repeat("a", 300) + `"}`
	if rec := doSieveReq(t, srv, http.MethodPut, "/api/v1/sieve/scripts/big", tok, oversized); rec.Code == http.StatusOK {
		t.Fatalf("PUT oversized script succeeded (%s), want error", rec.Body.String())
	}
}

func assertSieveDeleteGuards(t *testing.T, srv *Server, tok string) {
	t.Helper()
	delActive := doSieveReq(t, srv, http.MethodDelete, "/api/v1/sieve/scripts/main", tok, "")
	if delActive.Code != http.StatusConflict {
		t.Fatalf("DELETE active script = %d, want 409", delActive.Code)
	}
	deact := doSieveReq(t, srv, http.MethodPost, "/api/v1/sieve/deactivate", tok, `{}`)
	if deact.Code != http.StatusOK {
		t.Fatalf("POST /deactivate = %d, want 200", deact.Code)
	}
	delInactive := doSieveReq(t, srv, http.MethodDelete, "/api/v1/sieve/scripts/main", tok, "")
	if delInactive.Code != http.StatusOK {
		t.Fatalf("DELETE inactive script = %d, want 200 (%s)", delInactive.Code, delInactive.Body.String())
	}
}
