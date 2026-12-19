package admin

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
	"hermex/internal/scim"
)

type scimIntegrationEnv struct {
	t      *testing.T
	dir    *directory.SQLDirectory
	srv    *Server
	ts     *httptest.Server
	domA   int64
	domB   int64
	sysID  int64
	domUID int64
}

func openSCIMTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN unset")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_scim"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, boot, "CREATE DATABASE IF NOT EXISTS `"+dbName+"`")
	closeCloser(t, "boot", boot)
	cfg.DBName = dbName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeCloser(t, "db", db) })
	return db
}

func newSCIMIntegrationEnv(t *testing.T) *scimIntegrationEnv {
	t.Helper()
	db := openSCIMTestDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	truncateSCIMTables(t, db)
	domA, err := dir.CreateDomain("scima.test", t.TempDir())
	if err != nil {
		t.Fatalf("CreateDomain A: %v", err)
	}
	domB, err := dir.CreateDomain("scimb.test", t.TempDir())
	if err != nil {
		t.Fatalf("CreateDomain B: %v", err)
	}
	sysID, err := dir.CreateUser("sys@scima.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatalf("CreateUser sys: %v", err)
	}
	if err := dir.GrantAdminRole(sysID, "system", 0); err != nil {
		t.Fatalf("GrantAdminRole sys: %v", err)
	}
	domUID, err := dir.CreateUser("domadmin@scima.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatalf("CreateUser domadmin: %v", err)
	}
	if err := dir.GrantAdminRole(domUID, "domain", domA); err != nil {
		t.Fatalf("GrantAdminRole dom: %v", err)
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("scim-admin-secret-0123456789"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &scimIntegrationEnv{t: t, dir: dir, srv: srv, ts: ts, domA: domA, domB: domB, sysID: sysID, domUID: domUID}
}

func truncateSCIMTables(t *testing.T, db *sql.DB) {
	t.Helper()
	tables := listContractTables(t, db)
	mustExec(t, db, "SET FOREIGN_KEY_CHECKS = 0")
	for idx := range tables {
		if tables[idx] == "schema_migrations" {
			continue
		}
		if tables[idx] == "phishing_sim_templates" {
			mustExec(t, db, "DELETE FROM `phishing_sim_templates` WHERE is_builtin = 0")
			continue
		}
		mustExec(t, db, "DELETE FROM `"+tables[idx]+"`")
	}
	for table, seed := range contractSeedSQL {
		mustExec(t, db, seed)
		if table == "" {
			t.Fatal("empty seed table")
		}
	}
	mustExec(t, db, "SET FOREIGN_KEY_CHECKS = 1")
}

func adminLoginAs(t *testing.T, ts *httptest.Server, user, pass string) (sess, csrf string) {
	t.Helper()
	resp, err := http.Post(ts.URL+"/admin/login", "application/json", strings.NewReader(fmt.Sprintf(`{"login":%q,"password":%q}`, user, pass)))
	if err != nil {
		t.Fatal(err)
	}
	defer closeRespBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s = %d", user, resp.StatusCode)
	}
	for idx := range resp.Cookies() {
		ck := resp.Cookies()[idx]
		if ck.Name == sessionCookie {
			sess = ck.Value
		}
		if ck.Name == csrfCookie {
			csrf = ck.Value
		}
	}
	return sess, csrf
}

func closeRespBody(t *testing.T, resp *http.Response) {
	t.Helper()
	if err := resp.Body.Close(); err != nil {
		t.Errorf("close body: %v", err)
	}
}

func doSCIMHTTP(t *testing.T, ts *httptest.Server, method, path, tok, body string, hdrs map[string]string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if body != "" {
		req.Header.Set("Content-Type", scim.ContentType)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRespBody(t, resp)
	raw, rErr := io.ReadAll(resp.Body)
	if rErr != nil {
		t.Fatal(rErr)
	}
	return resp.StatusCode, resp.Header, string(raw)
}

func TestSCIMAdminTokenRBACAndUI(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@scima.test", "StrongPass123!")

	badSys := authedReq(t, env.ts, http.MethodPost, "/admin/scim/tokens", domSess, domCSRF, `{"name":"bad-sys","scope_type":"system"}`)
	wantStatus(t, badSys, http.StatusForbidden, "domain admin cannot create system token")

	badCross := authedReq(t, env.ts, http.MethodPost, "/admin/scim/tokens", domSess, domCSRF, fmt.Sprintf(`{"name":"bad-b","scope_type":"domain","scope_id":%d}`, env.domB))
	wantStatus(t, badCross, http.StatusForbidden, "domain admin cannot create cross-domain token")

	okResp := authedReq(t, env.ts, http.MethodPost, "/admin/scim/tokens", domSess, domCSRF, fmt.Sprintf(`{"name":"dom-a","scope_type":"domain","scope_id":%d}`, env.domA))
	wantStatus(t, okResp, http.StatusCreated, "domain admin creates own domain token")

	uiPage := authedGET(t, env.ts, "/admin/ui/scim", domSess)
	body := wantBody(t, uiPage, http.StatusOK, "render scim ui page")
	if !strings.Contains(body, "SCIM 2.0") || !strings.Contains(body, "dom-a") {
		t.Fatalf("scim UI missing expected content: %s", body)
	}

	uiCreate := htmxPOST(t, env.ts, "/admin/ui/scim/tokens", domSess, domCSRF, url.Values{
		"name": {"ui-tok"}, "scope_type": {"domain"}, "domain_id": {fmt.Sprintf("%d", env.domA)},
		"delete_mode": {"suspend"}, "expires_days": {"30"},
	})
	uiBody := wantBody(t, uiCreate, http.StatusOK, "ui create scim token")
	if !strings.Contains(uiBody, directory.SCIMTokenPrefix) {
		t.Fatalf("ui create did not show raw token once: %s", uiBody)
	}
}

func TestSCIMEndToEndUserGroupScopeAndAudit(t *testing.T) {
	env := newSCIMIntegrationEnv(t)
	raw, _, err := env.dir.CreateSCIMToken(directory.SCIMTokenCreateInput{
		Name: "entra-dom-a", ScopeType: directory.SCIMScopeDomain, ScopeID: env.domA, DeleteMode: directory.SCIMDeleteModeSuspend,
	})
	if err != nil {
		t.Fatal(err)
	}
	userID, etag := assertSCIMCreateAndScope(t, env, raw)
	assertSCIMUserNameImmutable(t, env, raw, userID, etag)
	assertSCIMGroupFlow(t, env, raw, userID)
	assertSCIMSuspendAndAudit(t, env, raw, userID, etag)
}

func assertSCIMUserNameImmutable(t *testing.T, env *scimIntegrationEnv, tok, userID, etag string) {
	t.Helper()
	st, _, body := doSCIMHTTP(t, env.ts, http.MethodPut, "/scim/v2/Users/"+userID, tok,
		`{"userName":"renamed@scima.test","displayName":"Renamed"}`, map[string]string{"If-Match": etag})
	if st != http.StatusBadRequest || !strings.Contains(body, `"mutability"`) {
		t.Fatalf("rename userName = %d (%s), want 400 mutability", st, body)
	}
}

func assertSCIMCreateAndScope(t *testing.T, env *scimIntegrationEnv, tok string) (string, string) {
	t.Helper()
	st, _, body := doSCIMHTTP(t, env.ts, http.MethodPost, "/scim/v2/Users", tok,
		`{"userName":"bad@scimb.test","displayName":"Cross"}`, nil)
	if st != http.StatusForbidden {
		t.Fatalf("cross-domain user create = %d (%s), want 403", st, body)
	}
	st, hdr, body := doSCIMHTTP(t, env.ts, http.MethodPost, "/scim/v2/Users", tok,
		`{"userName":"newbie@scima.test","name":{"givenName":"New","familyName":"Bie"},"title":"Engineer","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"R&D"}}`, nil)
	if st != http.StatusCreated {
		t.Fatalf("create user = %d (%s), want 201", st, body)
	}
	var created scim.User
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.ID == "" || !created.Active {
		t.Fatalf("unexpected created user: err=%v user=%+v", err, created)
	}
	u, ok, gErr := env.dir.GetUser("newbie@scima.test")
	if gErr != nil || !ok || u.MustChangePassword {
		t.Fatalf("passwordless SCIM user must exist with must_change_password=false: ok=%v u=%+v err=%v", ok, u, gErr)
	}
	return created.ID, hdr.Get("ETag")
}

func assertSCIMGroupFlow(t *testing.T, env *scimIntegrationEnv, tok, userID string) {
	t.Helper()
	bodyIn := fmt.Sprintf(`{"displayName":"Engineering","members":[{"value":%q}]}`, userID)
	st, _, body := doSCIMHTTP(t, env.ts, http.MethodPost, "/scim/v2/Groups", tok, bodyIn, nil)
	if st != http.StatusCreated {
		t.Fatalf("create group = %d (%s), want 201", st, body)
	}
	var grp scim.Group
	if err := json.Unmarshal([]byte(body), &grp); err != nil || grp.ID == "" || len(grp.Members) != 1 {
		t.Fatalf("unexpected group: err=%v grp=%+v", err, grp)
	}
	members, mErr := env.dir.ListMembers("engineering@scima.test")
	if mErr != nil || len(members) != 1 || members[0] != "newbie@scima.test" {
		t.Fatalf("mlist members mismatch: %v err=%v", members, mErr)
	}
	delSt, _, delBody := doSCIMHTTP(t, env.ts, http.MethodDelete, "/scim/v2/Groups/"+grp.ID, tok, "", nil)
	if delSt != http.StatusNoContent {
		t.Fatalf("delete group = %d (%s), want 204", delSt, delBody)
	}
}

func assertSCIMSuspendAndAudit(t *testing.T, env *scimIntegrationEnv, tok, userID, etag string) {
	t.Helper()
	delSt, _, delBody := doSCIMHTTP(t, env.ts, http.MethodDelete, "/scim/v2/Users/"+userID, tok, "", map[string]string{"If-Match": etag})
	if delSt != http.StatusNoContent {
		t.Fatalf("delete (suspend) user = %d (%s), want 204", delSt, delBody)
	}
	u, ok, err := env.dir.GetUser("newbie@scima.test")
	if err != nil || !ok || u.Status != directory.UserStatusSuspended {
		t.Fatalf("expected suspended user preserved, got ok=%v status=%d err=%v", ok, u.Status, err)
	}
	events, _, err := env.dir.ListAuditEvents(directory.AuditFilter{Source: "scim", Limit: 20, AllScopes: true})
	if err != nil || len(events) < 3 {
		t.Fatalf("expected SCIM audit events, got len=%d err=%v", len(events), err)
	}
}
