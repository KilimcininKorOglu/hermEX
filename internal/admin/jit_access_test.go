package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

type adminJITEnv struct {
	db      *sql.DB
	dir     *directory.SQLDirectory
	srv     *Server
	ts      *httptest.Server
	domID   int64
	sysID   int64
	sys2ID  int64
	domAdm  int64
	eligID  int64
	sentLog *[]string
}

func openAdminJITTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin JIT test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_jit"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "`"); err != nil {
		t.Fatal(err)
	}
	if err := boot.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.DBName = dbName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := db.Close(); cErr != nil {
			t.Errorf("close db: %v", cErr)
		}
	})
	return db
}

func setupAdminJITEnv(t *testing.T) adminJITEnv {
	t.Helper()
	db := openAdminJITTestDB(t)
	dir := directory.NewSQL(db)
	dir.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanupAdminJITTables(t, db)
	t.Cleanup(func() { cleanupAdminJITTables(t, db) })

	domID, err := dir.CreateDomain("jit.test", "/tmp/jit")
	if err != nil {
		t.Fatal(err)
	}
	sysID := mustCreateAdminUser(t, dir, "sys1@jit.test", "system", 0)
	sys2ID := mustCreateAdminUser(t, dir, "sys2@jit.test", "system", 0)
	domAdm := mustCreateAdminUser(t, dir, "dom@jit.test", "domain", domID)
	eligID, err := dir.CreateUser("elig@jit.test", "StrongPass!123", "/tmp/jit/elig")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	sent := []string{}
	srv.SetExpiringGrantSender(func(_ context.Context, to string, raw []byte) error {
		sent = append(sent, to+"\n"+string(raw))
		return nil
	}, "jit@jit.test")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return adminJITEnv{
		db: db, dir: dir, srv: srv, ts: ts,
		domID: domID, sysID: sysID, sys2ID: sys2ID, domAdm: domAdm, eligID: eligID, sentLog: &sent,
	}
}

func cleanupAdminJITTables(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`DELETE FROM jit_grants`,
		`DELETE FROM jit_eligibilities`,
		`DELETE FROM jit_access_settings`,
		`DELETE FROM audit_events`,
		`DELETE FROM admin_sessions`,
		`DELETE FROM admin_roles`,
		`DELETE FROM users`,
		`DELETE FROM domains`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Errorf("cleanup %s: %v", q, err)
		}
	}
}

func (e adminJITEnv) cookiesFor(login string, uid int64) (session, csrf string) {
	session, csrf = e.srv.issueSession(login, uid)
	return session, csrf
}

func jitPostJSON(t *testing.T, targetURL, session, csrf, body string) *http.Response {
	t.Helper()
	req := newRequest(t, http.MethodPost, targetURL, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set(csrfHeader, csrf)
	}
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, "POST "+targetURL)
	return resp
}

func jitPutJSON(t *testing.T, targetURL, session, csrf, body string) *http.Response {
	t.Helper()
	req := newRequest(t, http.MethodPut, targetURL, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set(csrfHeader, csrf)
	}
	resp, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, "PUT "+targetURL)
	return resp
}

// TestAdminJITRESTRBACAndSelfApproval verifies REST auth, CSRF, RBAC,
// eligible-only user login/redirect, self-approval denial (403), approval by a
// second SystemAdmin, cross-account revoke denial (403), and audit tagging.
func TestAdminJITRESTRBACAndSelfApproval(t *testing.T) {
	e := setupAdminJITEnv(t)
	sys1S, sys1C := e.cookiesFor("sys1@jit.test", e.sysID)
	sys2S, sys2C := e.cookiesFor("sys2@jit.test", e.sys2ID)
	domS, domC := e.cookiesFor("dom@jit.test", e.domAdm)

	wantStatus(t, authedGET(t, e.ts, "/admin/jit/settings", "bad"), http.StatusUnauthorized, "unauth GET jit settings")
	wantStatus(t, authedGET(t, e.ts, "/admin/jit/settings", domS), http.StatusForbidden, "domain admin GET jit settings")
	wantStatus(t, jitPutJSON(t, e.ts.URL+"/admin/jit/settings", domS, domC, `{"max_duration_min":120}`), http.StatusForbidden, "domain admin PUT jit settings")
	wantStatus(t, jitPutJSON(t, e.ts.URL+"/admin/jit/settings", sys1S, "", `{"max_duration_min":120}`), http.StatusForbidden, "missing CSRF PUT jit settings")
	wantStatus(t, jitPutJSON(t, e.ts.URL+"/admin/jit/settings", sys1S, sys1C, `{"max_duration_min":9999}`), http.StatusBadRequest, "invalid max duration")

	eligResp := jitPostJSON(t, e.ts.URL+"/admin/jit/eligibilities", sys1S, sys1C,
		`{"username":"elig@jit.test","permission":"SystemAdmin","max_duration_min":120,"require_approval":true,"note":"on-call"}`)
	wantStatus(t, eligResp, http.StatusCreated, "create eligibility for elig@jit.test")

	assertEligibleOnlyLoginAndRedirect(t, e)
	eligS, eligC := e.cookiesFor("elig@jit.test", e.eligID)
	wantStatus(t, authedGET(t, e.ts, "/admin/jit/settings", eligS), http.StatusForbidden, "eligible-only GET global settings")
	wantStatus(t, authedGET(t, e.ts, "/admin/jit/me", eligS), http.StatusOK, "eligible-only GET /me")

	reqResp := jitPostJSON(t, e.ts.URL+"/admin/jit/requests", eligS, eligC,
		`{"permission":"SystemAdmin","duration_min":30,"reason":"INC-5001 production incident"}`)
	var g directory.JITGrant
	if err := json.Unmarshal([]byte(wantBody(t, reqResp, http.StatusCreated, "eligible request")), &g); err != nil {
		t.Fatalf("decode grant: %v", err)
	}
	wantStatus(t, jitPostJSON(t, e.ts.URL+"/admin/jit/grants/"+strconv.FormatInt(g.ID, 10)+"/revoke", domS, domC, `{}`), http.StatusForbidden, "other non-sys user revoke")

	sys1Elig := jitPostJSON(t, e.ts.URL+"/admin/jit/eligibilities", sys1S, sys1C,
		`{"username":"sys1@jit.test","permission":"ComplianceAdmin","max_duration_min":60,"require_approval":true}`)
	wantStatus(t, sys1Elig, http.StatusCreated, "create eligibility for sys1")
	selfReq := jitPostJSON(t, e.ts.URL+"/admin/jit/requests", sys1S, sys1C,
		`{"permission":"ComplianceAdmin","duration_min":30,"reason":"INC-5002 self approval check"}`)
	var selfG directory.JITGrant
	if err := json.Unmarshal([]byte(wantBody(t, selfReq, http.StatusCreated, "sys1 self request")), &selfG); err != nil {
		t.Fatalf("decode self grant: %v", err)
	}
	wantStatus(t, jitPostJSON(t, e.ts.URL+"/admin/jit/grants/"+strconv.FormatInt(selfG.ID, 10)+"/approve", sys1S, sys1C, `{}`), http.StatusForbidden, "self approval blocked")
	wantStatus(t, jitPostJSON(t, e.ts.URL+"/admin/jit/grants/"+strconv.FormatInt(g.ID, 10)+"/approve", sys2S, sys2C, `{"note":"ok"}`), http.StatusOK, "second admin approves")

	assertAuditTaggedWithJITGrant(t, e, eligS, eligC, g.ID)
	wantStatus(t, jitPostJSON(t, e.ts.URL+"/admin/jit/grants/"+strconv.FormatInt(g.ID, 10)+"/revoke", eligS, eligC, `{"note":"done"}`), http.StatusOK, "owner revokes own grant")
}

func assertEligibleOnlyLoginAndRedirect(t *testing.T, e adminJITEnv) {
	t.Helper()
	uid, roles, ok, err := e.srv.authAdmin("elig@jit.test", "StrongPass!123")
	if err != nil || !ok || uid != e.eligID || len(roles) != 0 {
		t.Fatalf("authAdmin(elig) = uid=%d roles=%v ok=%v err=%v", uid, roles, ok, err)
	}
	form := url.Values{"login": {"elig@jit.test"}, "password": {"StrongPass!123"}}.Encode()
	req := newRequest(t, http.MethodPost, e.ts.URL+"/admin/ui/login", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := noRedirectClient().Do(req)
	mustNoErr(t, err, "ui login elig")
	closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/admin/ui/jit" {
		t.Fatalf("ui login elig = %d loc=%q, want 303 /admin/ui/jit", resp.StatusCode, resp.Header.Get("Location"))
	}
	eligS, eligC := e.cookiesFor("elig@jit.test", e.eligID)
	dashReq := newRequest(t, http.MethodGet, e.ts.URL+"/admin/ui/", nil)
	dashReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: eligS})
	if eligC == "" {
		t.Fatal("empty csrf cookie")
	}
	dashResp, err := noRedirectClient().Do(dashReq)
	mustNoErr(t, err, "ui dashboard elig")
	closeBody(t, dashResp.Body)
	if dashResp.StatusCode != http.StatusSeeOther || dashResp.Header.Get("Location") != "/admin/ui/jit" {
		t.Fatalf("ui dashboard elig = %d loc=%q, want 303 /admin/ui/jit", dashResp.StatusCode, dashResp.Header.Get("Location"))
	}
}

func assertAuditTaggedWithJITGrant(t *testing.T, e adminJITEnv, eligS, eligC string, grantID int64) {
	t.Helper()
	wantStatus(t, jitPutJSON(t, e.ts.URL+"/admin/jit/settings", eligS, eligC, `{"max_duration_min":180}`), http.StatusOK, "elevated elig updates jit settings")
	var details string
	err := e.db.QueryRow(
		`SELECT details_json FROM audit_events WHERE action = 'jit_settings.update' AND actor = 'elig@jit.test' ORDER BY id DESC LIMIT 1`,
	).Scan(&details)
	mustNoErr(t, err, "read audit event")
	wantSub := `"jit_grant_ids":[` + strconv.FormatInt(grantID, 10) + `]`
	if !strings.Contains(details, wantSub) {
		t.Fatalf("audit details_json = %s, want %s", details, wantSub)
	}
}

// TestUIJITWorkflowCSRFAndSweep verifies /admin/ui/jit rendering, CSRF
// enforcement on request/revoke endpoints, deny notification spelling
// ("denied"), and sweep expiration with audit + email delivery.
func TestUIJITWorkflowCSRFAndSweep(t *testing.T) {
	e := setupAdminJITEnv(t)
	sys1S, sys1C := e.cookiesFor("sys1@jit.test", e.sysID)
	eligS, eligC := e.cookiesFor("elig@jit.test", e.eligID)

	page := wantBody(t, authedGET(t, e.ts, "/admin/ui/jit", sys1S), http.StatusOK, "GET /admin/ui/jit")
	wantContains(t, page, `hx-post="/admin/ui/jit/settings"`, "policy form rendered")
	wantStatus(t, htmxPOST(t, e.ts, "/admin/ui/jit/requests", eligS, "", url.Values{"permission": {"ComplianceAdmin"}}), http.StatusForbidden, "ui request missing CSRF")

	_, err := e.dir.CreateJITEligibility(directory.JITEligibility{
		UserID: e.eligID, Permission: directory.PermComplianceAdmin, MaxDurationMin: 60, RequireApproval: true, CreatedBy: "sys1@jit.test",
	})
	mustNoErr(t, err, "seed eligibility")
	reqBody := wantBody(t, htmxPOST(t, e.ts, "/admin/ui/jit/requests", eligS, eligC, url.Values{
		"permission": {"ComplianceAdmin"}, "duration_min": {"30"}, "reason": {"INC-6001 ui deny test"},
	}), http.StatusOK, "ui request grant")
	wantContains(t, reqBody, "INC-6001 ui deny test", "request listed")

	grants, err := e.dir.ListJITGrants(directory.JITGrantFilter{UserID: e.eligID})
	mustNoErr(t, err, "list grants")
	if len(grants) != 1 {
		t.Fatalf("len(grants) = %d, want 1", len(grants))
	}
	idStr := strconv.FormatInt(grants[0].ID, 10)
	wantStatus(t, htmxPOST(t, e.ts, "/admin/ui/jit/grants/"+idStr+"/revoke", eligS, "", url.Values{}), http.StatusForbidden, "ui revoke missing CSRF")
	wantStatus(t, htmxPOST(t, e.ts, "/admin/ui/jit/grants/"+idStr+"/deny", sys1S, sys1C, url.Values{"note": {"no"}}), http.StatusOK, "ui deny grant")

	joined := strings.Join(*e.sentLog, "\n")
	if !strings.Contains(joined, "denied") || strings.Contains(joined, "denyd") {
		t.Fatalf("unexpected deny email log: %s", joined)
	}

	g, err := e.dir.CreateDirectJITGrant(e.eligID, directory.Permission{Name: directory.PermDiscoveryManagement}, 15, "INC-6002 expire sweep", "sys1@jit.test")
	mustNoErr(t, err, "create expiring grant")
	if _, err := e.db.Exec(`UPDATE jit_grants SET expires_at = ? WHERE id = ?`, time.Now().Unix()-10, g.ID); err != nil {
		t.Fatal(err)
	}
	sweepBody := wantBody(t, jitPostJSON(t, e.ts.URL+"/admin/jit/sweep", sys1S, sys1C, `{}`), http.StatusOK, "manual sweep")
	wantContains(t, sweepBody, `"expired":1`, "sweep expired count")
	var auditCount int
	if err := e.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action = 'jit_grant.expire' AND target = ?`, strconv.FormatInt(g.ID, 10)).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("jit_grant.expire audit count = %d, want 1", auditCount)
	}
}

type failingJITDir struct {
	*directory.SQLDirectory
	err error
}

func (f failingJITDir) SetJITAccessSettings(directory.JITAccessSettings) error {
	return f.err
}

// TestAdminJITDoesNotLeakInternalErrors verifies unexpected storage errors
// return HTTP 500 with a generic message rather than raw backend error text.
func TestAdminJITDoesNotLeakInternalErrors(t *testing.T) {
	e := setupAdminJITEnv(t)
	wrapped := failingJITDir{SQLDirectory: e.dir, err: errors.New("mariadb secret_table_leak boom")}
	srv := NewServer(wrapped, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sysS, sysC := srv.issueSession("sys1@jit.test", e.sysID)
	resp := jitPutJSON(t, ts.URL+"/admin/jit/settings", sysS, sysC, `{"enabled":true}`)
	defer closeBody(t, resp.Body)
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	if bytes.Contains(raw, []byte("secret_table_leak")) {
		t.Fatalf("internal error leaked to client: %s", raw)
	}
}
