package admin

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func openAdminOffboardDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB admin offboarding test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_offboard"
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

func cleanupAdminOffboardTables(t *testing.T, db *sql.DB) {
	t.Helper()
	tables := []string{
		"mobile_push_devices", "user_totp_recovery", "user_totp", "user_webauthn_credentials",
		"webmail_sessions", "admin_sessions", "oauth_grants", "app_passwords", "user_mcp_tokens",
		"jit_grants", "jit_eligibilities", "user_roles", "role_permissions", "roles", "admin_roles",
		"team_workspace_members", "team_workspaces", "specifieds", "associations", "mlists",
		"litigation_holds", "audit_events", "user_properties", "users", "domains", "orgs",
	}
	for _, tbl := range tables {
		if _, err := db.Exec("DELETE FROM " + tbl); err != nil {
			t.Errorf("cleanup %s: %v", tbl, err)
		}
	}
}

type offboardTestEnv struct {
	t         *testing.T
	dir       *directory.SQLDirectory
	db        *sql.DB
	store     MailboxStore
	ts        *httptest.Server
	root      string
	domAID    int64
	domBID    int64
	sysS      string
	sysC      string
	domAdminS string
	domAdminC string
	aliceDir  string
	aliceID   int64
	mgrDir    string
	wsID      string
}

func newOffboardTestEnv(t *testing.T) *offboardTestEnv {
	t.Helper()
	db := openAdminOffboardDB(t)
	dir := directory.NewSQL(db)
	dir.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanupAdminOffboardTables(t, db)
	t.Cleanup(func() { cleanupAdminOffboardTables(t, db) })

	root := t.TempDir()
	domAID, err := dir.CreateDomain("offa.test", filepath.Join(root, "offa.test"))
	if err != nil {
		t.Fatal(err)
	}
	domBID, err := dir.CreateDomain("offb.test", filepath.Join(root, "offb.test"))
	if err != nil {
		t.Fatal(err)
	}
	sysID := mustCreateAdminUser(t, dir, "sys@offa.test", "system", 0)
	domAdminID := mustCreateAdminUser(t, dir, "domadmin@offa.test", "domain", domAID)
	store := NewMailboxStore()
	srv := NewServer(dir, fakePaths{root: filepath.Join(root, "paths")}, []byte("0123456789abcdef0123456789abcdef"))
	srv.store = store
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sysS, sysC := srv.issueSession("sys@offa.test", sysID)
	domS, domC := srv.issueSession("domadmin@offa.test", domAdminID)
	env := &offboardTestEnv{
		t: t, dir: dir, db: db, store: store, ts: ts, root: root,
		domAID: domAID, domBID: domBID, sysS: sysS, sysC: sysC, domAdminS: domS, domAdminC: domC,
	}
	env.seedAccountsAndFixtures()
	return env
}

func (e *offboardTestEnv) seedAccountsAndFixtures() {
	e.t.Helper()
	e.aliceDir = filepath.Join(e.root, "alice")
	e.mgrDir = filepath.Join(e.root, "mgr")
	uid, err := e.dir.CreateUser("alice@offa.test", "OldPass!12345", e.aliceDir)
	if err != nil {
		e.t.Fatal(err)
	}
	e.aliceID = uid
	if _, err := e.dir.CreateUser("mgr@offa.test", "MgrPass!12345", e.mgrDir); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.dir.CreateUser("other@offb.test", "OthPass!12345", filepath.Join(e.root, "other")); err != nil {
		e.t.Fatal(err)
	}
	st, err := objectstore.Open(e.aliceDir)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		e.t.Fatal(err)
	}
	e.seedListsAndWorkspace()
}

func (e *offboardTestEnv) seedListsAndWorkspace() {
	e.t.Helper()
	if _, err := e.dir.CreateMList("eng@offa.test", 0, 3); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.dir.SetMembers("eng@offa.test", []string{"alice@offa.test", "mgr@offa.test"}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.dir.SetSpecifieds("eng@offa.test", []string{"alice@offa.test"}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.dir.SetMListOwner("eng@offa.test", "alice@offa.test"); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.dir.CreateMList("all@offa.test", 2, 0); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.dir.UpsertLDAPGroup("ldapgrp@offa.test", []byte("ext-1"), "alice@offa.test", []string{"alice@offa.test"}); err != nil {
		e.t.Fatal(err)
	}
	wsDir := filepath.Join(e.root, "proj")
	if _, err := e.dir.CreateUser("proj@offa.test", "WsPass!12345", wsDir); err != nil {
		e.t.Fatal(err)
	}
	ws, err := e.dir.CreateTeamWorkspaceRecord(directory.TeamWorkspace{
		DomainID: e.domAID, DomainName: "offa.test", Address: "proj@offa.test", Name: "Proj", Slug: "proj",
		CreatedBy: "sys@offa.test",
		Members:   []directory.TeamWorkspaceMember{{Email: "alice@offa.test", Role: directory.WorkspaceRoleOwner, CopyInbox: true}},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.wsID = ws.ID
	now := time.Now().Unix()
	if _, err := e.db.Exec(`INSERT INTO webmail_sessions (jti, email, created_at, expires_at, last_active) VALUES ('jti1', 'alice@offa.test', ?, ?, ?)`, now, now+3600, now); err != nil {
		e.t.Fatal(err)
	}
}

func (e *offboardTestEnv) postJSON(sess, csrf, path string, body any) (int, string) {
	e.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		e.t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, e.ts.URL+path, bytes.NewReader(raw))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	b, rErr := io.ReadAll(resp.Body)
	if cErr := resp.Body.Close(); cErr != nil {
		e.t.Fatal(cErr)
	}
	if rErr != nil {
		e.t.Fatal(rErr)
	}
	return resp.StatusCode, string(b)
}

func TestOffboardingValidationAndAuthz(t *testing.T) {
	// Source: security rules forbidding unauth, self-offboard, cross-domain, and domain-admin-on-SystemAdmin offboarding.
	e := newOffboardTestEnv(t)
	cases := []struct {
		sess, csrf, target string
		body               map[string]any
		want               int
	}{
		{"", "", "alice@offa.test", map[string]any{"dry_run": true}, http.StatusUnauthorized},
		{e.sysS, e.sysC, "sys@offa.test", map[string]any{"dry_run": true}, http.StatusBadRequest},
		{e.domAdminS, e.domAdminC, "sys@offa.test", map[string]any{"dry_run": true}, http.StatusForbidden},
		{e.domAdminS, e.domAdminC, "other@offb.test", map[string]any{"dry_run": true}, http.StatusForbidden},
		{e.sysS, e.sysC, "alice@offa.test", map[string]any{"manager": "other@offb.test", "dry_run": true}, http.StatusForbidden},
		{e.sysS, e.sysC, "alice@offa.test", map[string]any{"eas_action": "bogus"}, http.StatusBadRequest},
	}
	for _, tc := range cases {
		if st, body := e.postJSON(tc.sess, tc.csrf, "/admin/users/"+tc.target+"/offboard", tc.body); st != tc.want {
			t.Fatalf("target=%s body=%v status=%d want=%d resp=%s", tc.target, tc.body, st, tc.want, body)
		}
	}
	e.assertOffboardUIGET()
}

func (e *offboardTestEnv) assertOffboardUIGET() {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.ts.URL+"/admin/ui/offboarding?email=alice@offa.test", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.sysS})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	if cErr := resp.Body.Close(); cErr != nil {
		e.t.Fatal(cErr)
	}
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("UI page status = %d, want 200", resp.StatusCode)
	}
}

func TestOffboardingDryRunAndExecution(t *testing.T) {
	// Source: approved offboarding design requiring dry-run non-mutation, full deprovision, transfers, holds, and idempotency.
	e := newOffboardTestEnv(t)
	payload := map[string]any{
		"manager": "mgr@offa.test", "dry_run": true, "oof_enabled": true,
		"oof_internal": "Left company", "forward_to": "mgr@offa.test",
		"forward_type": "redirect", "enable_archive": true, "archive_quota_mb": 1024,
	}
	st, dryBody := e.postJSON(e.sysS, e.sysC, "/admin/users/alice@offa.test/offboard", payload)
	if st != http.StatusOK || !strings.Contains(dryBody, `"dry_run":true`) {
		t.Fatalf("dry-run failed: status=%d body=%s", st, dryBody)
	}
	uBefore, _, err := e.dir.GetUser("alice@offa.test")
	if err != nil || uBefore.Status != directory.UserStatusActive {
		t.Fatalf("dry-run mutated user status: %+v err=%v", uBefore, err)
	}
	payload["dry_run"] = false
	st, execBody := e.postJSON(e.sysS, e.sysC, "/admin/users/alice@offa.test/offboard", payload)
	if st != http.StatusOK {
		t.Fatalf("execute failed: status=%d body=%s", st, execBody)
	}
	e.assertOffboardOutcome(execBody)
	st2, againBody := e.postJSON(e.sysS, e.sysC, "/admin/users/alice@offa.test/offboard", payload)
	if st2 != http.StatusOK || !strings.Contains(againBody, `"failed":0`) {
		t.Fatalf("idempotent rerun failed: status=%d body=%s", st2, againBody)
	}
}

func (e *offboardTestEnv) assertOffboardOutcome(execBody string) {
	e.t.Helper()
	if !strings.Contains(execBody, "skipped_ldap=ldapgrp@offa.test") || !strings.Contains(execBody, "skipped_computed=all@offa.test") {
		e.t.Fatalf("expected LDAP and computed list warnings in body: %s", execBody)
	}
	e.assertOffboardUserLocked()
	e.assertListsRemoved()
	e.assertWorkspaceAndHold()
}

func (e *offboardTestEnv) assertOffboardUserLocked() {
	e.t.Helper()
	u, found, err := e.dir.GetUser("alice@offa.test")
	if err != nil || !found || u.Status != directory.UserStatusShared || !u.ArchiveEnabled {
		e.t.Fatalf("unexpected post-offboard user state: %+v err=%v", u, err)
	}
	if u.POP3IMAP || u.SMTP || u.Web || u.EAS {
		e.t.Fatalf("protocols remained enabled: %+v", u)
	}
	if _, ok := e.dir.Authenticate("alice@offa.test", "OldPass!12345"); ok {
		e.t.Fatal("old password must fail after offboarding")
	}
	e.assertOffboardStoreOwners()
}

func (e *offboardTestEnv) assertOffboardStoreOwners() {
	e.t.Helper()
	owners, err := e.store.GetStoreOwners(e.aliceDir)
	if err != nil || len(owners) != 1 || owners[0] != "mgr@offa.test" {
		e.t.Fatalf("store_owners = %v err=%v", owners, err)
	}
}

func (e *offboardTestEnv) assertListsRemoved() {
	e.t.Helper()
	members, err := e.dir.ListMembers("eng@offa.test")
	if err != nil || len(members) != 1 || members[0] != "mgr@offa.test" {
		e.t.Fatalf("eng members = %v err=%v", members, err)
	}
	specs, err := e.dir.ListSpecifieds("eng@offa.test")
	if err != nil || len(specs) != 0 {
		e.t.Fatalf("eng specifieds = %v err=%v", specs, err)
	}
}

func (e *offboardTestEnv) assertWorkspaceAndHold() {
	e.t.Helper()
	ws, found, err := e.dir.GetTeamWorkspace(e.wsID)
	if err != nil || !found || len(ws.Members) != 1 || ws.Members[0].Email != "mgr@offa.test" {
		e.t.Fatalf("workspace members after transfer = %+v err=%v", ws.Members, err)
	}
	if ws.Members[0].Role != directory.WorkspaceRoleOwner {
		e.t.Fatalf("workspace manager role = %s, want owner", ws.Members[0].Role)
	}
	hold, hFound, hErr := e.dir.GetLitigationHoldByTarget(directory.HoldTargetUser, e.aliceID)
	if hErr != nil || !hFound || !hold.IsActive(time.Now()) {
		e.t.Fatalf("expected active litigation hold, found=%v hold=%+v err=%v", hFound, hold, hErr)
	}
}
