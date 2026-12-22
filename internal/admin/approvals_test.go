package admin

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
)

func openAdminApprovalDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin approval test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_appr"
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

func cleanupAdminApprovalTables(t *testing.T, db *sql.DB) {
	t.Helper()
	tables := []string{
		"admin_approval_requests", "jit_grants", "jit_eligibilities",
		"ediscovery_exports", "ediscovery_searches", "ediscovery_hold_targets", "ediscovery_holds", "ediscovery_cases",
		"litigation_holds", "audit_events", "admin_sessions", "admin_roles",
		"user_roles", "role_permissions", "roles", "users", "domains", "orgs",
	}
	for _, tbl := range tables {
		if _, err := db.Exec("DELETE FROM " + tbl); err != nil {
			t.Errorf("cleanup %s: %v", tbl, err)
		}
	}
	if _, err := db.Exec("UPDATE admin_approval_settings SET enabled = 0, ttl_hours = 24, min_reason_len = 0, required_actions = 'ediscovery_export,system_admin_grant,domain_delete,archive_purge,litigation_hold_remove' WHERE id = 1"); err != nil {
		t.Errorf("reset approval settings: %v", err)
	}
}

type apprTestEnv struct {
	t      *testing.T
	dir    *directory.SQLDirectory
	ts     *httptest.Server
	domAID int64
	domBID int64
	sys1S  string
	sys1C  string
	sys2S  string
	sys2C  string
	compS  string
	compC  string
	discS  string
	discC  string
	alice  int64
}

func (e *apprTestEnv) doJSON(method, path, sess, csrf string, body any) (int, string) {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, reader)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set("X-CSRF-Token", csrf)
	}
	req.Header.Set("X-Approval-Reason", "audit ticket 42")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	raw, rErr := io.ReadAll(resp.Body)
	cErr := resp.Body.Close()
	if rErr != nil || cErr != nil {
		e.t.Fatalf("read/close failed: read=%v close=%v", rErr, cErr)
	}
	return resp.StatusCode, string(raw)
}

func (e *apprTestEnv) expectQueued(method, path, sess, csrf string, body any) int64 {
	e.t.Helper()
	status, raw := e.doJSON(method, path, sess, csrf, body)
	if status != http.StatusAccepted {
		e.t.Fatalf("want 202 Accepted for %s %s, got %d body=%s", method, path, status, raw)
	}
	var env struct {
		Status   string                    `json:"status"`
		Approval directory.ApprovalRequest `json:"approval"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil || env.Status != "pending_approval" || env.Approval.ID <= 0 {
		e.t.Fatalf("invalid queued payload: err=%v raw=%s", err, raw)
	}
	return env.Approval.ID
}

func newApprTestEnv(t *testing.T) *apprTestEnv {
	t.Helper()
	db := openAdminApprovalDB(t)
	dir := directory.NewSQL(db)
	dir.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanupAdminApprovalTables(t, db)
	t.Cleanup(func() { cleanupAdminApprovalTables(t, db) })

	domAID, err := dir.CreateDomain("ap1.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	domBID, err := dir.CreateDomain("ap2.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	aliceID, err := dir.CreateUser("alice@ap1.test", "StrongPass!123", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sys1ID := mustCreateAdminUser(t, dir, "sys1@ap1.test", "system", 0)
	sys2ID := mustCreateAdminUser(t, dir, "sys2@ap1.test", "system", 0)
	compID, err := dir.CreateUser("comp@ap1.test", "StrongPass!123", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateRole("CompOnly", "Compliance", []directory.Permission{{Name: directory.PermComplianceAdmin}}, []int64{compID}); err != nil {
		t.Fatal(err)
	}
	discID, err := dir.CreateUser("disc@ap1.test", "StrongPass!123", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dir.CreateRole("DiscOnly", "Discovery", []directory.Permission{{Name: directory.PermDiscoveryManagement}}, []int64{discID}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("0123456789abcdef0123456789abcdef"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sys1S, sys1C := srv.issueSession("sys1@ap1.test", sys1ID)
	sys2S, sys2C := srv.issueSession("sys2@ap1.test", sys2ID)
	compS, compC := srv.issueSession("comp@ap1.test", compID)
	discS, discC := srv.issueSession("disc@ap1.test", discID)
	return &apprTestEnv{
		t: t, dir: dir, ts: ts, domAID: domAID, domBID: domBID, alice: aliceID,
		sys1S: sys1S, sys1C: sys1C, sys2S: sys2S, sys2C: sys2C,
		compS: compS, compC: compC, discS: discS, discC: discC,
	}
}

func TestFourEyesSystemAdminAndBypassPaths(t *testing.T) {
	// Source: dual-control spec covering SystemAdmin grant, RBAC role escalation, and direct JIT bypass.
	e := newApprTestEnv(t)
	st, raw := e.doJSON(http.MethodGet, "/admin/approvals", "", "", nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("unauth list = %d %s", st, raw)
	}
	st, raw = e.doJSON(http.MethodPut, "/admin/approvals/settings", e.sys1S, e.sys1C, map[string]any{"enabled": true, "ttl_hours": 24})
	if st != http.StatusOK {
		t.Fatalf("enable approvals = %d %s", st, raw)
	}
	st, raw = e.doJSON(http.MethodGet, "/admin/ui/approvals", e.sys1S, "", nil)
	if st != http.StatusOK || !strings.Contains(raw, "/admin/ui/approvals/settings") {
		t.Fatalf("ui approvals = %d", st)
	}
	qID := e.expectQueued(http.MethodPost, "/admin/users/alice@ap1.test/roles", e.sys1S, e.sys1C, map[string]any{"role": "system", "scopeID": 0})
	if code, body := e.doJSON(http.MethodPost, "/admin/approvals/"+strconv.FormatInt(qID, 10)+"/approve", e.sys1S, e.sys1C, map[string]string{"note": "self"}); code != http.StatusForbidden {
		t.Fatalf("self-approve must fail 403, got %d %s", code, body)
	}
	if code, body := e.doJSON(http.MethodPost, "/admin/approvals/"+strconv.FormatInt(qID, 10)+"/approve", e.compS, e.compC, map[string]string{"note": "wrong role"}); code != http.StatusForbidden {
		t.Fatalf("compliance approving sysadmin must fail 403, got %d %s", code, body)
	}
	if code, body := e.doJSON(http.MethodPost, "/admin/approvals/"+strconv.FormatInt(qID, 10)+"/approve", e.sys2S, e.sys2C, map[string]string{"note": "ok"}); code != http.StatusOK || !strings.Contains(body, `"executed"`) {
		t.Fatalf("second sysadmin approve failed: %d %s", code, body)
	}
	assertSysAdminRoleGranted(t, e.dir, e.alice)
	assertRoleAndJITBypassQueued(e)
}

func assertSysAdminRoleGranted(t *testing.T, dir *directory.SQLDirectory, uid int64) {
	t.Helper()
	roles, err := dir.AdminRoles(uid)
	if err != nil || len(roles) != 1 || roles[0].Role != directory.AdminSystem {
		t.Fatalf("expected system role granted after approval, got %+v err=%v", roles, err)
	}
}

func assertRoleAndJITBypassQueued(e *apprTestEnv) {
	e.t.Helper()
	e.expectQueued(http.MethodPost, "/admin/roles", e.sys1S, e.sys1C, map[string]any{
		"name": "RootRole", "permissions": []directory.Permission{{Name: directory.PermSystemAdmin}},
	})
	rid, err := e.dir.CreateRole("ExistingRoot", "", []directory.Permission{{Name: directory.PermSystemAdmin}}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.expectQueued(http.MethodPut, "/admin/roles/"+strconv.FormatInt(rid, 10), e.sys1S, e.sys1C, map[string]any{
		"name": "ExistingRoot", "permissions": []directory.Permission{{Name: directory.PermSystemAdmin}}, "userIDs": []int64{e.alice},
	})
	e.expectQueued(http.MethodPost, "/admin/jit/grants", e.sys1S, e.sys1C, map[string]any{
		"username": "alice@ap1.test", "permission": directory.PermSystemAdmin, "duration_min": 30, "reason": "incident response",
	})
}

func TestFourEyesDomainArchiveHoldAndEDiscovery(t *testing.T) {
	// Source: dual-control spec covering domain delete, archive purge, hold removal/weakening, and eDiscovery exports.
	e := newApprTestEnv(t)
	if st, raw := e.doJSON(http.MethodPut, "/admin/approvals/settings", e.sys1S, e.sys1C, map[string]any{"enabled": true}); st != http.StatusOK {
		t.Fatalf("enable = %d %s", st, raw)
	}
	domQ := e.expectQueued(http.MethodDelete, "/admin/domains/"+strconv.FormatInt(e.domBID, 10), e.sys1S, e.sys1C, nil)
	if code, body := e.doJSON(http.MethodPost, "/admin/approvals/"+strconv.FormatInt(domQ, 10)+"/approve", e.sys2S, e.sys2C, nil); code != http.StatusOK || !strings.Contains(body, `"executed"`) {
		t.Fatalf("approve domain delete = %d %s", code, body)
	}
	if _, found, err := e.dir.GetDomain(e.domBID); err != nil || found {
		t.Fatalf("expected domain deleted after approval, found=%v err=%v", found, err)
	}
	archQ := e.expectQueued(http.MethodDelete, "/admin/users/alice@ap1.test/archive/purge", e.sys1S, e.sys1C, nil)
	if code, body := e.doJSON(http.MethodPost, "/admin/approvals/"+strconv.FormatInt(archQ, 10)+"/deny", e.compS, e.compC, map[string]string{"note": "hold"}); code != http.StatusOK || !strings.Contains(body, `"denied"`) {
		t.Fatalf("compliance deny archive purge = %d %s", code, body)
	}
	assertHoldsAndExportsQueued(e)
}

func assertHoldsAndExportsQueued(e *apprTestEnv) {
	e.t.Helper()
	hid, err := e.dir.CreateLitigationHold(directory.LitigationHold{TargetType: "user", TargetLabel: "alice@ap1.test", Enabled: true, Reason: "case", CreatedBy: "sys1@ap1.test"})
	if err != nil {
		e.t.Fatal(err)
	}
	e.expectQueued(http.MethodPut, "/admin/litigation-holds/"+strconv.FormatInt(hid, 10), e.sys1S, e.sys1C, map[string]any{"enabled": false})
	holdQ := e.expectQueued(http.MethodDelete, "/admin/litigation-holds/"+strconv.FormatInt(hid, 10), e.sys1S, e.sys1C, nil)
	if code, body := e.doJSON(http.MethodPost, "/admin/approvals/"+strconv.FormatInt(holdQ, 10)+"/approve", e.compS, e.compC, nil); code != http.StatusOK || !strings.Contains(body, `"executed"`) {
		e.t.Fatalf("compliance approve hold delete = %d %s", code, body)
	}
	assertEDiscoveryHoldsAndExportsQueued(e)
}

func assertEDiscoveryHoldsAndExportsQueued(e *apprTestEnv) {
	e.t.Helper()
	cid, err := e.dir.CreateEDiscoveryCase(directory.EDiscoveryCase{Name: "Case1", CreatedBy: "sys1@ap1.test"})
	if err != nil {
		e.t.Fatal(err)
	}
	ehid, err := e.dir.CreateEDiscoveryHold(directory.EDiscoveryHold{CaseID: &cid, Name: "EH1", Enabled: true, CreatedBy: "sys1@ap1.test", Targets: []directory.EDiscoveryHoldTarget{{TargetType: "user", TargetLabel: "alice@ap1.test"}}})
	if err != nil {
		e.t.Fatal(err)
	}
	ehQ := e.expectQueued(http.MethodDelete, "/admin/ediscovery/holds/"+strconv.FormatInt(ehid, 10), e.sys1S, e.sys1C, nil)
	if code, body := e.doJSON(http.MethodPost, "/admin/approvals/"+strconv.FormatInt(ehQ, 10)+"/approve", e.discS, e.discC, nil); code != http.StatusOK || !strings.Contains(body, `"executed"`) {
		e.t.Fatalf("discovery approve ediscovery hold delete = %d %s", code, body)
	}
	sid, err := e.dir.CreateEDiscoverySearch(directory.EDiscoverySearch{CaseID: &cid, Name: "S1", ScopeType: "all", CreatedBy: "sys1@ap1.test"})
	if err != nil {
		e.t.Fatal(err)
	}
	expQ := e.expectQueued(http.MethodPost, "/admin/ediscovery/cases/"+strconv.FormatInt(cid, 10)+"/exports", e.sys1S, e.sys1C, map[string]any{"search_id": sid, "name": "Exp1", "format": "zip_eml"})
	if code, body := e.doJSON(http.MethodPost, "/admin/approvals/"+strconv.FormatInt(expQ, 10)+"/approve", e.discS, e.discC, nil); code != http.StatusOK || !strings.Contains(body, `"executed"`) {
		e.t.Fatalf("discovery approve export = %d %s", code, body)
	}
	itemQ := e.expectQueued(http.MethodGet, "/admin/ediscovery/alice@ap1.test/items/1/export", e.sys1S, e.sys1C, nil)
	if code, body := e.doJSON(http.MethodPost, "/admin/approvals/"+strconv.FormatInt(itemQ, 10)+"/approve", e.discS, e.discC, nil); code != http.StatusOK || !strings.Contains(body, "download_path") {
		e.t.Fatalf("discovery approve held item export = %d %s", code, body)
	}
}
