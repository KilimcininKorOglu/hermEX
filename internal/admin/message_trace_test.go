package admin

import (
	"database/sql"
	"encoding/json"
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
)

type msgTraceTestEnv struct {
	t        *testing.T
	dir      *directory.SQLDirectory
	ts       *httptest.Server
	domA     int64
	domB     int64
	traceAID string
	traceBID string
}

func openMessageTraceTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN unset")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_admin_msgtrace"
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

func seedRoleUser(t *testing.T, dir *directory.SQLDirectory, email, roleName, permName string) int64 {
	t.Helper()
	uid, err := dir.CreateUser(email, "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatalf("CreateUser %s: %v", email, err)
	}
	if _, rErr := dir.CreateRole(roleName, roleName, []directory.Permission{{Name: permName}}, []int64{uid}); rErr != nil {
		t.Fatalf("CreateRole %s: %v", roleName, rErr)
	}
	return uid
}

func seedSampleTrace(t *testing.T, dir *directory.SQLDirectory, msgID, sender, rcpt, subj string) string {
	t.Helper()
	tid, err := dir.RecordMessageTrace(directory.MessageTrace{
		MessageID:  msgID,
		Direction:  directory.TraceDirectionInbound,
		Source:     "smtp",
		Sender:     sender,
		Recipient:  rcpt,
		Subject:    subj,
		SizeBytes:  1024,
		RemoteIP:   "198.51.100.10",
		TLSVersion: "TLS 1.3",
		TLSCipher:  "TLS_AES_256_GCM_SHA384",
		Status:     directory.TraceStatusReceived,
		StartedAt:  time.Now().Unix(),
	})
	if err != nil || tid == "" {
		t.Fatalf("RecordMessageTrace %s: id=%q err=%v", msgID, tid, err)
	}
	status := directory.TraceStatusDelivered
	if aErr := dir.AppendMessageTraceEvent(tid, directory.MessageTraceEvent{
		Stage:   directory.TraceStageDelivery,
		Status:  directory.TraceStatusDelivered,
		Summary: "delivered to Inbox",
	}, directory.MessageTracePatch{Status: &status}); aErr != nil {
		t.Fatalf("AppendMessageTraceEvent %s: %v", tid, aErr)
	}
	return tid
}

func newMessageTraceIntegrationEnv(t *testing.T) *msgTraceTestEnv {
	t.Helper()
	db := openMessageTraceTestDB(t)
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	truncateSCIMTables(t, db)
	domA := mustCreateDomain(t, dir, fakePaths{root: t.TempDir()}, "tracea.test")
	domB := mustCreateDomain(t, dir, fakePaths{root: t.TempDir()}, "traceb.test")
	sysID, err := dir.CreateUser("sys@tracea.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mustGrantRole(t, dir, sysID, "system", 0)
	domUID, err := dir.CreateUser("domadmin@tracea.test", "StrongPass123!", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mustGrantRole(t, dir, domUID, "domain", domA)
	seedRoleUser(t, dir, "helpdesk@tracea.test", "MT_Helpdesk", directory.PermResetPasswd)
	seedRoleUser(t, dir, "queueop@tracea.test", "MT_QueueOp", directory.PermQueueOperator)
	seedRoleUser(t, dir, "auditor@tracea.test", "MT_Auditor", directory.PermAuditReader)
	tidA := seedSampleTrace(t, dir, "<ta@tracea.test>", "ext@outside.test", "alice@tracea.test", "Alpha Trace")
	tidB := seedSampleTrace(t, dir, "<tb@traceb.test>", "ext@outside.test", "bob@traceb.test", "Beta Trace")
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("msgtrace-admin-secret-0123456789"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &msgTraceTestEnv{t: t, dir: dir, ts: ts, domA: domA, domB: domB, traceAID: tidA, traceBID: tidB}
}

func TestMessageTraceRBACAndDomainIsolation(t *testing.T) {
	env := newMessageTraceIntegrationEnv(t)

	unauth, err := http.Get(env.ts.URL + "/admin/message-trace")
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, unauth, http.StatusUnauthorized, "unauthenticated message trace list")

	hdSess, hdCSRF := adminLoginAs(t, env.ts, "helpdesk@tracea.test", "StrongPass123!")
	wantStatus(t, authedGET(t, env.ts, "/admin/message-trace", hdSess), http.StatusForbidden, "helpdesk API list")
	wantStatus(t, authedGET(t, env.ts, "/admin/ui/message-trace", hdSess), http.StatusForbidden, "helpdesk UI list")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/message-trace/settings", hdSess, hdCSRF, `{"enabled":true,"retention_days":30}`), http.StatusForbidden, "helpdesk settings write")

	assertDomainAdminTraceScope(t, env)
	assertOperatorReadOnlyTraceScope(t, env, "queueop@tracea.test")
	assertOperatorReadOnlyTraceScope(t, env, "auditor@tracea.test")
}

func assertDomainAdminTraceScope(t *testing.T, env *msgTraceTestEnv) {
	t.Helper()
	sess, csrf := adminLoginAs(t, env.ts, "domadmin@tracea.test", "StrongPass123!")
	body := wantBody(t, authedGET(t, env.ts, "/admin/message-trace", sess), http.StatusOK, "domain admin list")
	if !strings.Contains(body, env.traceAID) || strings.Contains(body, env.traceBID) {
		t.Fatalf("domain admin scope leak: body=%s", body)
	}
	wantStatus(t, authedGET(t, env.ts, "/admin/message-trace/"+env.traceBID, sess), http.StatusForbidden, "domain admin cross-domain detail")
	wantStatus(t, authedGET(t, env.ts, "/admin/ui/message-trace/"+env.traceBID, sess), http.StatusForbidden, "domain admin cross-domain UI detail")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/message-trace/settings", sess, csrf, `{"enabled":false,"retention_days":10}`), http.StatusForbidden, "domain admin settings write")
}

func assertOperatorReadOnlyTraceScope(t *testing.T, env *msgTraceTestEnv, email string) {
	t.Helper()
	sess, csrf := adminLoginAs(t, env.ts, email, "StrongPass123!")
	body := wantBody(t, authedGET(t, env.ts, "/admin/message-trace", sess), http.StatusOK, email+" full trace list")
	if !strings.Contains(body, env.traceAID) || !strings.Contains(body, env.traceBID) {
		t.Fatalf("%s expected both traces, got %s", email, body)
	}
	wantStatus(t, authedGET(t, env.ts, "/admin/message-trace/settings", sess), http.StatusOK, email+" settings read")
	wantStatus(t, authedReq(t, env.ts, http.MethodPut, "/admin/message-trace/settings", sess, csrf, `{"enabled":false,"retention_days":10}`), http.StatusForbidden, email+" settings write")
}

func TestMessageTraceSettingsExportAndUI(t *testing.T) {
	env := newMessageTraceIntegrationEnv(t)
	sess, csrf := adminLoginAs(t, env.ts, "sys@tracea.test", "StrongPass123!")

	badResp := authedReq(t, env.ts, http.MethodPut, "/admin/message-trace/settings", sess, csrf, `{"enabled":true,"retention_days":0}`)
	wantStatus(t, badResp, http.StatusBadRequest, "zero retention_days rejected")

	okResp := authedReq(t, env.ts, http.MethodPut, "/admin/message-trace/settings", sess, csrf, `{"enabled":true,"retention_days":60}`)
	raw := wantBody(t, okResp, http.StatusOK, "system admin update settings")
	var st directory.MessageTraceSettings
	if err := json.Unmarshal([]byte(raw), &st); err != nil || !st.Enabled || st.RetentionDays != 60 {
		t.Fatalf("settings update mismatch: err=%v raw=%s", err, raw)
	}
	assertTraceSettingsAudited(t, env.dir)
	assertTraceExports(t, env, sess)
	assertTraceUI(t, env, sess, csrf)
}

func assertTraceSettingsAudited(t *testing.T, dir *directory.SQLDirectory) {
	t.Helper()
	events, total, err := dir.ListAuditEvents(directory.AuditFilter{Action: "message_trace_settings.update", AllScopes: true, Limit: 10})
	if err != nil || total < 1 || len(events) < 1 {
		t.Fatalf("expected message_trace_settings.update audit event: total=%d err=%v", total, err)
	}
}

func assertTraceExports(t *testing.T, env *msgTraceTestEnv, sess string) {
	t.Helper()
	csvResp := authedGET(t, env.ts, "/admin/message-trace/export?format=csv", sess)
	if ct := csvResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("csv content-type = %q", ct)
	}
	csvBody := wantBody(t, csvResp, http.StatusOK, "export csv")
	if !strings.Contains(csvBody, "trace_id") || !strings.Contains(csvBody, env.traceAID) {
		t.Fatalf("csv export missing rows: %s", csvBody)
	}

	jsonBody := wantBody(t, authedGET(t, env.ts, "/admin/message-trace/export?format=json", sess), http.StatusOK, "export json")
	if !strings.Contains(jsonBody, env.traceBID) {
		t.Fatalf("json export missing traceB: %s", jsonBody)
	}
}

func assertTraceUI(t *testing.T, env *msgTraceTestEnv, sess, csrf string) {
	t.Helper()
	uiList := wantBody(t, authedGET(t, env.ts, "/admin/ui/message-trace", sess), http.StatusOK, "UI list")
	if !strings.Contains(uiList, "Alpha Trace") || !strings.Contains(uiList, env.traceAID) {
		t.Fatalf("UI list missing traceA: %s", uiList)
	}
	uiDetail := wantBody(t, authedGET(t, env.ts, "/admin/ui/message-trace/"+env.traceAID, sess), http.StatusOK, "UI detail")
	if !strings.Contains(uiDetail, "delivered to Inbox") {
		t.Fatalf("UI detail missing timeline event: %s", uiDetail)
	}

	uiSave := htmxPOST(t, env.ts, "/admin/ui/message-trace/settings", sess, csrf, url.Values{
		"csrf": {csrf}, "enabled": {"1"}, "retention_days": {"90"},
	})
	defer closeBodyReader(t, uiSave.Body)
	rawBytes, rErr := io.ReadAll(uiSave.Body)
	if rErr != nil {
		t.Fatal(rErr)
	}
	if uiSave.StatusCode != http.StatusOK || !strings.Contains(string(rawBytes), "Message trace settings saved") {
		t.Fatalf("UI save settings status=%d body=%s", uiSave.StatusCode, string(rawBytes))
	}
	got, gErr := env.dir.GetMessageTraceSettings()
	if gErr != nil || !got.Enabled || got.RetentionDays != 90 {
		t.Fatalf("settings after UI save: %+v err=%v", got, gErr)
	}
}

func closeBodyReader(t *testing.T, rc io.Closer) {
	t.Helper()
	if err := rc.Close(); err != nil {
		t.Errorf("close body: %v", err)
	}
}
