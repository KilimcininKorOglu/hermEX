package admin

import (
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
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/zap"
)

type adminZAPTestEnv struct {
	t        *testing.T
	dir      *directory.SQLDirectory
	ts       *httptest.Server
	domA     int64
	domB     int64
	aliceDir string
	bobDir   string
}

func openAdminZAPTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN unset")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_zap"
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

func newAdminZAPEnv(t *testing.T) *adminZAPTestEnv {
	t.Helper()
	db := openAdminZAPTestDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	truncateSCIMTables(t, db)
	domA := mustCreateDomain(t, dir, fakePaths{root: t.TempDir()}, "zapa.test")
	domB := mustCreateDomain(t, dir, fakePaths{root: t.TempDir()}, "zapb.test")
	sysID, err := dir.CreateUser("sys@zapa.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mustGrantRole(t, dir, sysID, "system", 0)
	domUID, err := dir.CreateUser("domadmin@zapa.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mustGrantRole(t, dir, domUID, "domain", domA)
	seedRoleUser(t, dir, "helpdesk@zapa.test", "ZAP_Helpdesk", directory.PermResetPasswd)
	seedRoleUser(t, dir, "auditor@zapa.test", "ZAP_Auditor", directory.PermAuditReader)
	seedRoleUser(t, dir, "quarop@zapa.test", "ZAP_QuarOp", directory.PermQuarantineOperator)
	aliceDir := t.TempDir()
	bobDir := t.TempDir()
	aliceID, err := dir.CreateUser("alice@zapa.test", "StrongPass123!", aliceDir)
	if err != nil || aliceID <= 0 {
		t.Fatalf("create alice: id=%d err=%v", aliceID, err)
	}
	bobID, err := dir.CreateUser("bob@zapb.test", "StrongPass123!", bobDir)
	if err != nil || bobID <= 0 {
		t.Fatalf("create bob: id=%d err=%v", bobID, err)
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("zap-admin-test-secret-0123456789"))
	srv.SetZAPManager(zap.NewManager(dir, nil, nil, 0, nil))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &adminZAPTestEnv{t: t, dir: dir, ts: ts, domA: domA, domB: domB, aliceDir: aliceDir, bobDir: bobDir}
}

func seedAdminZAPMail(t *testing.T, maildir, msgID, sender, rcpt, subj, body string) {
	t.Helper()
	st, err := objectstore.Open(maildir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeCloser(t, "store", st)
	raw := fmt.Sprintf("Message-ID: %s\r\nFrom: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s\r\n", msgID, sender, rcpt, subj, body)
	info, err := st.AppendMessage(mapi.PrivateFIDInbox, []byte(raw), time.Now().UTC(), 0)
	if err != nil || info.ID <= 0 {
		t.Fatalf("append msg: info=%+v err=%v", info, err)
	}
}

func TestAdminZAPRBACMatrix(t *testing.T) {
	env := newAdminZAPEnv(t)
	unauth, err := http.Get(env.ts.URL + "/admin/zap/jobs")
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, unauth, http.StatusUnauthorized, "unauth zap jobs")

	hdSess, hdCSRF := adminLoginAs(t, env.ts, "helpdesk@zapa.test", "StrongPass123!")
	wantStatus(t, authedGET(t, env.ts, "/admin/zap/jobs", hdSess), http.StatusForbidden, "helpdesk list")
	wantStatus(t, authedGET(t, env.ts, "/admin/ui/zap", hdSess), http.StatusForbidden, "helpdesk ui")
	wantStatus(t, authedReq(t, env.ts, http.MethodPost, "/admin/zap/jobs", hdSess, hdCSRF, `{"scope_type":"all","senders":["x@bad.test"]}`), http.StatusForbidden, "helpdesk run")

	audSess, audCSRF := adminLoginAs(t, env.ts, "auditor@zapa.test", "StrongPass123!")
	wantStatus(t, authedGET(t, env.ts, "/admin/zap/jobs", audSess), http.StatusOK, "auditor list")
	wantStatus(t, authedGET(t, env.ts, "/admin/zap/settings", audSess), http.StatusOK, "auditor settings read")
	wantStatus(t, authedReq(t, env.ts, http.MethodPost, "/admin/zap/jobs", audSess, audCSRF, `{"scope_type":"all","senders":["x@bad.test"]}`), http.StatusForbidden, "auditor run")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/zap/settings", audSess, audCSRF, `{"enabled":true,"auto_clamav_enabled":true,"default_action":"quarantine","lookback_hours":48,"poll_interval_seconds":300}`), http.StatusForbidden, "auditor settings write")

	assertAdminZAPDomainAndQuarOpScope(t, env)
}

func assertAdminZAPDomainAndQuarOpScope(t *testing.T, env *adminZAPTestEnv) {
	t.Helper()
	domSess, domCSRF := adminLoginAs(t, env.ts, "domadmin@zapa.test", "StrongPass123!")
	wantStatus(t, authedReq(t, env.ts, http.MethodPost, "/admin/zap/jobs", domSess, domCSRF, fmt.Sprintf(`{"scope_type":"domain","scope_domain_id":%d,"senders":["bad.test"]}`, env.domB)), http.StatusForbidden, "domain admin cross-domain run")
	wantStatus(t, authedReq(t, env.ts, http.MethodPost, "/admin/zap/jobs", domSess, domCSRF, `{"scope_type":"all","senders":["bad.test"]}`), http.StatusForbidden, "domain admin global run")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/zap/settings", domSess, domCSRF, `{"enabled":true,"auto_clamav_enabled":true,"default_action":"quarantine","lookback_hours":48,"poll_interval_seconds":300}`), http.StatusForbidden, "domain admin settings write")
	// Mailbox-scoped run inside own domain must succeed and record ScopeDomainID.
	mbBody := wantBody(t, authedReq(t, env.ts, http.MethodPost, "/admin/zap/jobs", domSess, domCSRF, `{"scope_type":"mailbox","scope_mailbox":"alice@zapa.test","senders":["bad.test"],"dry_run":true}`), http.StatusOK, "domain admin mailbox dry-run")
	var mbResp struct {
		Job directory.ZAPJob `json:"job"`
	}
	if err := json.Unmarshal([]byte(mbBody), &mbResp); err != nil || mbResp.Job.ScopeDomainID != env.domA {
		t.Fatalf("expected mailbox job to record domA=%d: err=%v resp=%s", env.domA, err, mbBody)
	}
	wantStatus(t, authedGET(t, env.ts, fmt.Sprintf("/admin/zap/jobs/%d", mbResp.Job.ID), domSess), http.StatusOK, "domain admin reads own mailbox job")

	qSess, qCSRF := adminLoginAs(t, env.ts, "quarop@zapa.test", "StrongPass123!")
	wantStatus(t, authedReq(t, env.ts, http.MethodPost, "/admin/zap/jobs", qSess, qCSRF, `{"scope_type":"all","senders":["bad.test"],"dry_run":true}`), http.StatusOK, "quarop all-scope dry-run")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/zap/settings", qSess, qCSRF, `{"enabled":true,"auto_clamav_enabled":true,"default_action":"quarantine","lookback_hours":48,"poll_interval_seconds":300}`), http.StatusForbidden, "quarop settings write forbidden")
}

func TestAdminZAPActionsPhishingAndUI(t *testing.T) {
	env := newAdminZAPEnv(t)
	seedAdminZAPMail(t, env.aliceDir, "<phish-1@bad.test>", "attacker@bad.test", "alice@zapa.test", "Urgent Wire", "Visit https://evil.test/steal")
	seedAdminZAPMail(t, env.bobDir, "<phish-2@bad.test>", "attacker@bad.test", "bob@zapb.test", "Urgent Wire", "Visit https://evil.test/steal")
	sess, csrf := adminLoginAs(t, env.ts, "sys@zapa.test", "StrongPass123!")

	runAndRollbackZAPAction(t, env, sess, csrf, "quarantine", env.domA, 1)
	runAndRollbackZAPAction(t, env, sess, csrf, "soft_delete", env.domA, 1)
	runAndRollbackZAPAction(t, env, sess, csrf, "move_to_junk", env.domA, 1)

	assertPhishingTriggerZAP(t, env, sess, csrf)
	assertAdminZAPUIAndSettings(t, env, sess, csrf)
}

func runAndRollbackZAPAction(t *testing.T, env *adminZAPTestEnv, sess, csrf, action string, domID int64, wantPurged int) {
	t.Helper()
	payload := fmt.Sprintf(`{"action":"%s","scope_type":"domain","scope_domain_id":%d,"urls":["evil.test"],"reason":"test %s"}`, action, domID, action)
	body := wantBody(t, authedReq(t, env.ts, http.MethodPost, "/admin/zap/jobs", sess, csrf, payload), http.StatusOK, "run "+action)
	var resp struct {
		Job directory.ZAPJob `json:"job"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil || resp.Job.MessagesPurged != wantPurged {
		t.Fatalf("run %s mismatch: err=%v body=%s", action, err, body)
	}
	rbBody := wantBody(t, authedReq(t, env.ts, http.MethodPost, fmt.Sprintf("/admin/zap/jobs/%d/rollback", resp.Job.ID), sess, csrf, `{}`), http.StatusOK, "rollback "+action)
	if !strings.Contains(rbBody, `"restored":1`) {
		t.Fatalf("rollback %s did not restore 1: %s", action, rbBody)
	}
}

func assertPhishingTriggerZAP(t *testing.T, env *adminZAPTestEnv, sess, csrf string) {
	t.Helper()
	repID, err := env.dir.CreatePhishingReport(directory.PhishingReport{
		DomainID: env.domA, Reporter: "alice@zapa.test", ReportType: "phishing",
		MessageIDHdr: "<phish-1@bad.test>", MailFrom: "attacker@bad.test", Subject: "Urgent Wire",
		CreatedAt: time.Now().Unix(),
	}, []byte("Message-ID: <phish-1@bad.test>\r\nFrom: attacker@bad.test\r\nSubject: Urgent Wire\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	decBody := wantBody(t, authedReq(t, env.ts, http.MethodPost, fmt.Sprintf("/admin/phishing-reports/%d/decide", repID), sess, csrf,
		`{"status":"confirmed_phishing","trigger_zap":true,"zap_action":"quarantine","zap_scope":"domain"}`), http.StatusOK, "decide phishing with zap")
	var dec struct {
		ZAPJobID int64 `json:"zap_job_id"`
		ZAPItems int   `json:"zap_items"`
	}
	if err := json.Unmarshal([]byte(decBody), &dec); err != nil || dec.ZAPJobID <= 0 || dec.ZAPItems != 1 {
		t.Fatalf("expected zap job from phishing report: err=%v body=%s", err, decBody)
	}
	uiPrefill := wantBody(t, authedGET(t, env.ts, fmt.Sprintf("/admin/ui/zap?from_report=%d", repID), sess), http.StatusOK, "ui zap prefill")
	if !strings.Contains(uiPrefill, "phish-1@bad.test") {
		t.Fatalf("UI prefill missing message-id: %s", uiPrefill)
	}
}

func assertAdminZAPUIAndSettings(t *testing.T, env *adminZAPTestEnv, sess, csrf string) {
	t.Helper()
	badSet := authedReq(t, env.ts, http.MethodPut, "/admin/zap/settings", sess, csrf, `{"enabled":true,"auto_clamav_enabled":true,"default_action":"bad","lookback_hours":48,"poll_interval_seconds":300}`)
	wantStatus(t, badSet, http.StatusBadRequest, "invalid zap action settings")
	okSet := wantBody(t, authedReq(t, env.ts, http.MethodPut, "/admin/zap/settings", sess, csrf, `{"enabled":true,"auto_clamav_enabled":false,"default_action":"soft_delete","lookback_hours":24,"poll_interval_seconds":120}`), http.StatusOK, "save zap settings")
	if !strings.Contains(okSet, `"lookback_hours":24`) {
		t.Fatalf("unexpected settings body: %s", okSet)
	}
	uiPage := wantBody(t, authedGET(t, env.ts, "/admin/ui/zap", sess), http.StatusOK, "ui zap page")
	if !strings.Contains(uiPage, "Zero-Hour Auto Purge") {
		t.Fatalf("UI zap page missing title")
	}
	uiSave := htmxPOST(t, env.ts, "/admin/ui/zap/settings", sess, csrf, url.Values{
		"_csrf": {csrf}, "enabled": {"1"}, "default_action": {"quarantine"},
		"lookback_hours": {"72"}, "poll_interval_seconds": {"180"},
	})
	defer closeBodyReader(t, uiSave.Body)
	raw, rErr := io.ReadAll(uiSave.Body)
	if rErr != nil || uiSave.StatusCode != http.StatusOK || !strings.Contains(string(raw), "ZAP settings saved") {
		t.Fatalf("UI save zap settings status=%d err=%v body=%s", uiSave.StatusCode, rErr, string(raw))
	}
}
