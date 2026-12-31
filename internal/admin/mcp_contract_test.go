package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/backup"
	"hermex/internal/cluster"
	"hermex/internal/contactdedup"
	"hermex/internal/directory"
	"hermex/internal/doctor"
	"hermex/internal/easpolicy"
	"hermex/internal/ediscovery"
	"hermex/internal/ldapauth"
	"hermex/internal/logging"
	"hermex/internal/mailreport"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	pgplib "hermex/internal/openpgp"
	"hermex/internal/oxcmail"
	"hermex/internal/quarantine"
	"hermex/internal/relay"
	"hermex/internal/sso"
	"hermex/internal/tlsrpt"
	"hermex/internal/zap"
)

type contractLogReader struct{}

func (contractLogReader) Recent(ctx context.Context, subsystem string, limit int64) ([]logging.LogEntry, error) {
	return []logging.LogEntry{{Subsystem: subsystem, Name: "contract.test"}}, nil
}

func (contractLogReader) RecentByEvent(ctx context.Context, event string, limit int64) ([]logging.LogEntry, error) {
	return []logging.LogEntry{{Name: event}}, nil
}

type emptyLogReader struct{}

func (emptyLogReader) Recent(ctx context.Context, subsystem string, limit int64) ([]logging.LogEntry, error) {
	return nil, nil
}

func (emptyLogReader) RecentByEvent(ctx context.Context, event string, limit int64) ([]logging.LogEntry, error) {
	return nil, nil
}

type contractLDAPSyncer struct{}

func (contractLDAPSyncer) Sync(cfg directory.LDAPConfig) ([]ldapauth.SyncedUser, error) {
	return nil, nil
}

func (contractLDAPSyncer) SyncGroups(cfg directory.LDAPConfig) ([]ldapauth.SyncedGroup, error) {
	return nil, nil
}

func (contractLDAPSyncer) SyncContacts(cfg directory.LDAPConfig) ([]ldapauth.SyncedContact, error) {
	return nil, nil
}

type contractEnv struct {
	t        *testing.T
	dir      *directory.SQLDirectory
	srv      *Server
	ts       *httptest.Server
	paths    fakePaths
	dom1ID   int64
	dom2ID   int64
	sysID    int64
	domAdmID int64
	aliceDir string
	opsHits  map[string]int
	covered  map[string]bool
	sess     *mcp.ClientSession
}

func openContractDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB MCP contract test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse HERMEX_TEST_MYSQL_DSN: %v", err)
	}
	dbName := cfg.DBName + "_admin_mcp"
	cfg.DBName = ""
	bootDB, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, bootDB, "CREATE DATABASE IF NOT EXISTS `"+dbName+"`")
	closeCloser(t, "bootDB", bootDB)
	cfg.DBName = dbName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeCloser(t, "db", db) })
	return db
}

func mustExec(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	res, err := db.Exec(query)
	if err != nil || res == nil {
		t.Fatalf("exec %q: err=%v res=%v", query, err, res)
	}
}

func listContractTables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query("SHOW TABLES")
	if err != nil {
		t.Fatalf("show tables: %v", err)
	}
	defer closeCloser(t, "rows", rows)
	var tables []string
	for rows.Next() {
		var name string
		if scanErr := rows.Scan(&name); scanErr != nil {
			t.Fatalf("scan table: %v", scanErr)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	return tables
}

var contractSeedSQL = map[string]string{
	"servers":                 `INSERT IGNORE INTO servers (id, name, hostname, enabled, is_default, weight, notes, updated_at) VALUES (0, 'primary', 'localhost', 1, 1, 100, 'Default local pod', UNIX_TIMESTAMP())`,
	"moderation_settings":     `INSERT IGNORE INTO moderation_settings (id, default_expire_hours, updated_at) VALUES (1, 48, 0)`,
	"audit_settings":          `INSERT IGNORE INTO audit_settings (id) VALUES (1)`,
	"mrm_settings":            `INSERT IGNORE INTO mrm_settings (id, enabled, interval_minutes, batch_size, dry_run, updated_at) VALUES (1, 1, 60, 500, 0, 0)`,
	"av_quarantine_settings":  `INSERT IGNORE INTO av_quarantine_settings (id, retain_days, user_av_policy, phishing_reporting_mailbox, phishing_arf_enabled, updated_at) VALUES (1, 30, 'request_release', '', 1, 0)`,
	"archive_policy_settings": `INSERT IGNORE INTO archive_policy_settings (id, enabled, encrypted_action, bomb_action, max_ratio, max_uncompressed_bytes, max_entries, max_depth, exempt_office_encrypted, updated_at) VALUES (1, 1, 'warn', 'warn', 100, 104857600, 1000, 3, 0, 0)`,
}

var contractSchemaOnce sync.Once

func resetContractDB(t *testing.T, db *sql.DB) *directory.SQLDirectory {
	t.Helper()
	dir := directory.NewSQL(db)
	var initErr error
	var firstRun bool
	contractSchemaOnce.Do(func() {
		firstRun = true
		mustExec(t, db, "SET FOREIGN_KEY_CHECKS=0")
		tables := listContractTables(t, db)
		for i := range tables {
			mustExec(t, db, "DROP TABLE IF EXISTS `"+tables[i]+"`")
		}
		mustExec(t, db, "SET FOREIGN_KEY_CHECKS=1")
		initErr = dir.EnsureSchema()
	})
	if initErr != nil {
		t.Fatalf("EnsureSchema: %v", initErr)
	}
	if !firstRun {
		truncateDirtyContractTables(t, db)
	}
	return dir
}

func truncateDirtyContractTables(t *testing.T, db *sql.DB) {
	t.Helper()
	tables := listContractTables(t, db)
	dirty := dirtyContractTables(t, db, tables)
	if len(dirty) == 0 {
		return
	}
	mustExec(t, db, "SET FOREIGN_KEY_CHECKS=0")
	for _, tbl := range dirty {
		if tbl == "phishing_sim_templates" || tbl == "sensitivity_labels" {
			mustExec(t, db, "DELETE FROM `"+tbl+"` WHERE is_builtin = 0")
			continue
		}
		if tbl == "holiday_packs" {
			mustExec(t, db, "DELETE FROM `holiday_packs` WHERE source <> 'builtin'")
			continue
		}
		if tbl == "holiday_pack_events" {
			continue
		}
		mustExec(t, db, "TRUNCATE TABLE `"+tbl+"`")
	}
	mustExec(t, db, "SET FOREIGN_KEY_CHECKS=1")
	reseedContractDefaults(t, db, dirty)
}

func reseedContractDefaults(t *testing.T, db *sql.DB, truncated []string) {
	t.Helper()
	for _, tbl := range truncated {
		if stmt, ok := contractSeedSQL[tbl]; ok {
			mustExec(t, db, stmt)
		}
	}
}

func dirtyContractTables(t *testing.T, db *sql.DB, tables []string) []string {
	t.Helper()
	var dataTables []string
	for _, tbl := range tables {
		if tbl != "schema_migrations" {
			dataTables = append(dataTables, tbl)
		}
	}
	if len(dataTables) == 0 {
		return nil
	}
	counts := make([]int64, len(dataTables))
	ptrs := make([]any, len(dataTables))
	parts := make([]string, len(dataTables))
	for i, tbl := range dataTables {
		ptrs[i] = &counts[i]
		parts[i] = "(SELECT COUNT(*) FROM `" + tbl + "`)"
	}
	if err := db.QueryRow("SELECT " + strings.Join(parts, ", ")).Scan(ptrs...); err != nil {
		t.Fatalf("count contract tables: %v", err)
	}
	autoInc := readContractAutoIncTables(t, db)
	var dirty []string
	for i, tbl := range dataTables {
		if counts[i] > 0 || autoInc[tbl] {
			dirty = append(dirty, tbl)
		}
	}
	return dirty
}

func readContractAutoIncTables(t *testing.T, db *sql.DB) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME != 'schema_migrations' AND AUTO_INCREMENT > 1`)
	if err != nil {
		t.Fatalf("query auto_increment tables: %v", err)
	}
	defer closeCloser(t, "auto_inc rows", rows)
	out := make(map[string]bool)
	for rows.Next() {
		var name string
		if sErr := rows.Scan(&name); sErr != nil {
			t.Fatalf("scan auto_inc table: %v", sErr)
		}
		out[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("auto_inc rows err: %v", err)
	}
	return out
}

func mustCreateDomain(t *testing.T, dir *directory.SQLDirectory, paths fakePaths, name string) int64 {
	t.Helper()
	id, err := dir.CreateDomain(name, paths.HomedirFor(name))
	if err != nil {
		t.Fatalf("CreateDomain %s: %v", name, err)
	}
	return id
}

func mustCreateUser(t *testing.T, dir *directory.SQLDirectory, email, maildir string) int64 {
	t.Helper()
	id, err := dir.CreateUser(email, "StrongPass!1", maildir)
	if err != nil || id == 0 {
		t.Fatalf("CreateUser %s: err=%v id=%d", email, err, id)
	}
	return id
}

func mustGrantRole(t *testing.T, dir *directory.SQLDirectory, uid int64, role string, scopeID int64) {
	t.Helper()
	if err := dir.GrantAdminRole(uid, role, scopeID); err != nil {
		t.Fatalf("GrantAdminRole %d %s: %v", uid, role, err)
	}
}

func newContractEnvBase(t *testing.T, logs LogReader) *contractEnv {
	t.Helper()
	db := openContractDB(t)
	dir := resetContractDB(t, db)
	paths := fakePaths{root: t.TempDir()}

	dom1ID := mustCreateDomain(t, dir, paths, "contract.test")
	dom2ID := mustCreateDomain(t, dir, paths, "other.test")
	sysID := mustCreateUser(t, dir, "sys@contract.test", paths.MaildirFor("sys@contract.test"))
	mustGrantRole(t, dir, sysID, directory.AdminSystem, 0)
	domAdmID := mustCreateUser(t, dir, "domadmin@contract.test", paths.MaildirFor("domadmin@contract.test"))
	mustGrantRole(t, dir, domAdmID, directory.AdminDomain, dom1ID)
	aliceDir := paths.MaildirFor("alice@contract.test")
	mustCreateUser(t, dir, "alice@contract.test", aliceDir)
	mustCreateUser(t, dir, "bob@other.test", paths.MaildirFor("bob@other.test"))

	srv := NewServer(dir, paths, []byte("contract-secret"))
	srv.resolver = fakeResolver{}
	srv.SetLogReader(logs)
	srv.SetLDAPSyncer(contractLDAPSyncer{})
	srv.SetModerationExecutor(contractModExecutor{dir: dir})
	srv.SetAVQuarantineExecutor(&contractAVExecutor{dir: dir, root: paths.root})
	srv.SetZAPManager(zap.NewManager(dir, nil, nil, 0, nil))
	hits := map[string]int{}
	srv.SetOperatorHooks(buildContractHooks(hits))
	srv.SetBackupExecutor(&contractBackupExec{dir: dir, db: db})
	router := cluster.NewRouter(0, false, dir, dir, nil)
	router.SetProbeFunc(func(ctx context.Context, srv directory.Server, secret []byte) cluster.ProbeResult {
		if ctx.Err() != nil || srv.ID < 0 || len(secret) == 0 {
			return cluster.ProbeResult{OK: true, LatencyMS: 2}
		}
		return cluster.ProbeResult{OK: true, LatencyMS: 2}
	})
	router.SetHealthProber([]byte("0123456789abcdef0123456789abcdef"), dir)
	srv.SetClusterRouter(router)
	srv.SetReplicationEngine(&fakeReplController{})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &contractEnv{
		t: t, dir: dir, srv: srv, ts: ts, paths: paths,
		dom1ID: dom1ID, dom2ID: dom2ID, sysID: sysID, domAdmID: domAdmID,
		aliceDir: aliceDir, opsHits: hits, covered: map[string]bool{},
	}
}

func newContractEnv(t *testing.T) *contractEnv {
	t.Helper()
	env := newContractEnvBase(t, contractLogReader{})
	env.seedFixtures()
	return env
}

func buildContractHooks(hits map[string]int) OperatorHooks {
	return OperatorHooks{
		EnsureSchema: func() error { hits["ensure_schema"]++; return nil },
		ExportDKIM:   func(domain string) (string, error) { hits["export_dkim"]++; return "PEM-" + domain, nil },
		ProvisionMailboxes: func() (int, error) {
			hits["provision_mailboxes"]++
			return 1, nil
		},
		CheckMailbox: func(target string, repair, recover bool) (string, error) {
			hits["check_mailbox"]++
			return "ok:" + target, nil
		},
		SweepContent: func(email string) (string, error) { hits["sweep_content"]++; return "swept:" + email, nil },
		PruneEML: func(target string, days int) (string, error) {
			hits["prune_eml"]++
			return fmt.Sprintf("pruned:%s:%d", target, days), nil
		},
		BackfillPreviews: func(target string) (string, error) {
			hits["backfill_previews"]++
			return "backfilled:" + target, nil
		},
		BackfillSearch: func(target string, rebuild bool) (string, error) {
			hits["backfill_search"]++
			return fmt.Sprintf("indexed:%s:%t", target, rebuild), nil
		},
		MoveMail: func(email, src, dst string, uids []uint32, copyOnly bool) (string, error) {
			hits["move_mail"]++
			return fmt.Sprintf("moved:%s:%s->%s", email, src, dst), nil
		},
		BackupMail: func(target, destDir string) (string, error) {
			hits["backup_mail"]++
			return "backedup:" + target, nil
		},
		BackupDB: func(includeLogs bool, output string) (string, error) {
			hits["backup_db"]++
			return fmt.Sprintf("backedup-db:%t:%s", includeLogs, output), nil
		},
		RunMRM: func(actor string, dryRun *bool) (directory.MRMRun, error) {
			hits["run_mrm"]++
			return directory.MRMRun{ID: 1, TriggerType: "manual", TriggeredBy: actor, DryRun: dryRun != nil && *dryRun, Status: "succeeded"}, nil
		},
		Doctor: func(_ context.Context, opts doctor.Options, _ doctor.DNSCheckFunc) (doctor.Report, error) {
			hits["run_doctor"]++
			return doctor.Report{OK: true, Checks: []doctor.Check{{Name: "config.permissions", Category: "config", Status: doctor.StatusPass, Detail: "mode 0600"}}, Summary: doctor.Summary{Pass: 1}}, nil
		},
	}
}

func (e *contractEnv) seedFixtures() {
	e.t.Helper()
	e.seedAliceMailbox()
	e.seedSpool()
	e.seedReports()
}

func (e *contractEnv) seedAliceMailbox() {
	e.t.Helper()
	st, err := objectstore.Open(e.aliceDir)
	if err != nil {
		e.t.Fatalf("objectstore.Open alice: %v", err)
	}
	defer closeCloser(e.t, "alice store", st)

	rawMsg := []byte("From: spam@evil.test\r\nSubject: Junk Item\r\n\r\nspam\r\n")
	if info, aErr := st.AppendMessage(int64(mapi.PrivateFIDJunk), rawMsg, time.Now(), 0); aErr != nil || info.UID == 0 {
		e.t.Fatalf("AppendMessage junk: err=%v uid=%d", aErr, info.UID)
	}
	devJSON := `{"devices":{"dev-contract-1":{"deviceType":"iPhone","wipeStatus":1}}}`
	if sErr := st.SetActiveSyncDevices(devJSON); sErr != nil {
		e.t.Fatalf("SetActiveSyncDevices: %v", sErr)
	}
}

func (e *contractEnv) seedSpool() {
	e.t.Helper()
	sp, err := relay.Open(e.paths.RelaySpoolPath())
	if err != nil {
		e.t.Fatalf("relay.Open: %v", err)
	}
	defer closeCloser(e.t, "spool", sp)
	for i := range 2 {
		rcpt := fmt.Sprintf("ext%d@example.net", i)
		if enqErr := sp.Enqueue("sys@contract.test", []string{rcpt}, []byte("Subject: q\r\n\r\nhi\r\n"), time.Now()); enqErr != nil {
			e.t.Fatalf("sp.Enqueue: %v", enqErr)
		}
	}
}

func (e *contractEnv) seedReports() {
	e.t.Helper()
	now := time.Now()
	src := directory.ReportSource{DomainID: e.dom1ID, ReceivedAt: now.Unix(), Via: directory.ViaMail, MailFrom: "rep@example.net"}
	agg := &mailreport.Aggregate{
		OrgName: "ExampleOrg", ReportID: "rep-1", Domain: "contract.test",
		Begin: now.Add(-time.Hour), End: now,
		Records: []mailreport.Record{{SourceIP: "192.0.2.1", Count: 1, Disposition: "none", DKIM: "pass", SPF: "pass"}},
	}
	if id, err := e.dir.StoreDMARCAggregate(src, agg); err != nil || id == 0 {
		e.t.Fatalf("StoreDMARCAggregate: %v", err)
	}
	tr := &tlsrpt.Report{
		OrganizationName: "ExampleOrg", ReportID: "tls-1",
		DateRange: tlsrpt.DateRange{Start: now.Add(-time.Hour), End: now},
		Policies: []tlsrpt.PolicyResult{{
			Policy:  tlsrpt.PolicyDescriptor{PolicyType: tlsrpt.PolicyTypeSTS, PolicyDomain: "contract.test"},
			Summary: tlsrpt.Summary{TotalSuccessful: 1},
		}},
	}
	if id, err := e.dir.StoreTLSReport(src, tr); err != nil || id == 0 {
		e.t.Fatalf("StoreTLSReport: %v", err)
	}
	fail := &mailreport.Failure{
		ArrivalDate: now, SourceIP: "192.0.2.2",
		ReportedDomain: "contract.test", AuthFailure: "dmarc", OriginalMailFrom: "a@contract.test",
	}
	if id, err := e.dir.StoreDMARCFailure(src, fail); err != nil || id == 0 {
		e.t.Fatalf("StoreDMARCFailure: %v", err)
	}
}

func (e *contractEnv) callOK(name string, args map[string]any) string {
	e.t.Helper()
	e.covered[name] = true
	res, err := e.sess.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		e.t.Fatalf("CallTool %s error: %v", name, err)
	}
	txt := extractToolText(res)
	if res.IsError {
		e.t.Fatalf("CallTool %s returned IsError: %s", name, txt)
	}
	return txt
}

func callSessOK(t *testing.T, sess *mcp.ClientSession, name string, args map[string]any) string {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool %s error: %v", name, err)
	}
	txt := extractToolText(res)
	if res.IsError {
		t.Fatalf("CallTool %s returned IsError: %s", name, txt)
	}
	return txt
}

func extractToolText(res *mcp.CallToolResult) string {
	var parts []string
	for i := range res.Content {
		if tc, ok := res.Content[i].(*mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func unmarshalJSONID(t *testing.T, raw, label string) int64 {
	t.Helper()
	var obj struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj.ID == 0 {
		t.Fatalf("%s unexpected JSON id: err=%v body=%s", label, err, raw)
	}
	return obj.ID
}

func assertInt64Ptr(t *testing.T, name string, got *int64, want int64) {
	t.Helper()
	if got == nil || *got != want {
		t.Fatalf("%s mismatch: got=%v want=%d", name, got, want)
	}
}

func assertJSONHasKeys(t *testing.T, label, raw string, keys ...string) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("%s invalid json: %v body=%s", label, err, raw)
	}
	for i := range keys {
		if m[keys[i]] == nil {
			t.Fatalf("%s missing key %q in %s", label, keys[i], raw)
		}
	}
}

func assertMCPLangTemplates(e *contractEnv, orgID int64) {
	e.t.Helper()
	e.callOK("set_system_email_template", map[string]any{"scope_type": "org", "scope_id": orgID, "kind": "security_alert", "lang": "tr", "enabled": true, "subject_template": "TR Güvenlik {{.Reason}}", "html_template": "<p>TR {{.Reason}}</p>", "text_template": "TR {{.Reason}}"})
	e.callOK("set_system_email_template", map[string]any{"scope_type": "org", "scope_id": orgID, "kind": "security_alert", "lang": "en", "enabled": true, "subject_template": "EN Security {{.Reason}}", "html_template": "<p>EN {{.Reason}}</p>", "text_template": "EN {{.Reason}}"})
	listTR := e.callOK("list_system_email_templates", map[string]any{"scope_type": "org", "scope_id": orgID, "lang": "tr"})
	if !strings.Contains(listTR, "TR Güvenlik") || strings.Contains(listTR, "EN Security") {
		e.t.Fatalf("unexpected MCP TR template list: %s", listTR)
	}
	e.callOK("show_system_email_template", map[string]any{"scope_type": "org", "scope_id": orgID, "kind": "security_alert", "lang": "tr"})
	prevTR := e.callOK("preview_system_email_template", map[string]any{"domain": "contract.test", "kind": "security_alert", "lang": "tr"})
	if !strings.Contains(prevTR, "Güvenlik uyarısı:") || !strings.Contains(prevTR, "Yeni cihazdan giriş") {
		e.t.Fatalf("unexpected MCP TR preview: %s", prevTR)
	}
	e.callOK("delete_system_email_template", map[string]any{"scope_type": "org", "scope_id": orgID, "kind": "security_alert", "lang": "tr"})
	e.callOK("delete_system_email_template", map[string]any{"scope_type": "org", "scope_id": orgID, "kind": "security_alert", "lang": "en"})
}

func TestMCPContractAllTools(t *testing.T) {
	env := newContractEnv(t)
	tok, meta, err := env.dir.CreateMCPToken(env.sysID, "ContractRW", directory.MCPScopeReadWrite, 0)
	if err != nil || meta.ID == 0 {
		t.Fatalf("CreateMCPToken: err=%v id=%d", err, meta.ID)
	}
	env.sess = connectMCPClient(t, env.ts.URL+"/admin/mcp", tok)

	listRes, err := env.sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	env.runDomainToolContracts()
	env.runUserToolContracts()
	env.runDirectoryToolContracts()
	env.runTransportToolContracts()
	env.runComplianceToolContracts()
	env.runEDiscoveryToolContracts()
	env.runMRMAndArchiveToolContracts()
	env.runSystemToolContracts()
	env.runServerToolContracts()
	env.runEgressToolContracts()
	env.runAuditToolContracts()
	env.runOpsToolContracts()
	env.runMigrationToolContracts()
	env.runOAuthToolContracts()
	env.runSSOToolContracts()
	env.runObservabilityToolContracts()
	env.runWebhookToolContracts()
	env.runInboundRouteToolContracts()
	env.runSIEMToolContracts()
	env.runBackupToolContracts()
	env.runCalendarToolContracts()
	env.runUnsubscribeToolContracts()
	env.runRSSToolContracts()
	env.runTeamOOOToolContracts()
	env.runKanbanToolContracts()
	env.runPrivacyProxyToolContracts()
	env.runDocumentPreviewToolContracts()
	env.runRecurringMailToolContracts()
	env.runStructuredCardToolContracts()
	env.runMeetingPollToolContracts()
	env.runVotingButtonToolContracts()
	env.runMaskedEmailToolContracts()
	env.runCentralSignatureToolContracts()
	env.runClusterHAToolContracts()
	env.runMessageTraceToolContracts()
	env.runZAPToolContracts()
	env.runAntiBECToolContracts()
	env.runDynamicGroupAndDomainAliasToolContracts()
	env.runMailFlowSimulatorToolContracts()
	env.runExecutiveBriefToolContracts()
	env.runPhishingSimToolContracts()
	env.runWORMToolContracts()
	env.runExpiringGrantToolContracts()
	env.runDMARCSPFToolContracts()
	env.runWorkspaceToolContracts()
	env.runContactDedupToolContracts()
	env.runStorageAnalyticsToolContracts()
	env.runDNSSyncToolContracts()
	env.runDomainOnboardingToolContracts()
	env.runStatusPageToolContracts()
	env.runMobileConfigToolContracts()
	env.runMobilePushToolContracts()
	env.runSMIMEGatewayToolContracts()
	env.runFederationToolContracts()
	env.runABPHABToolContracts()
	env.runOutlookSyncToolContracts()
	env.runTransactionalToolContracts()
	env.runConditionalAccessToolContracts()
	env.runApprovalToolContracts()
	env.runOffboardingToolContracts()
	env.runMailboxAuditToolContracts()
	env.runIPDefenseToolContracts()
	env.runSensitivityLabelToolContracts()
	env.runVERPToolContracts()
	env.runLDAPServerToolContracts()
	env.runLMTPToolContracts()
	env.runMilterToolContracts()
	env.runSMTPConnectorToolContracts()
	env.runSQLiteMaintenanceToolContracts()
	env.runSecurityTxtToolContracts()

	for i := range listRes.Tools {
		tl := listRes.Tools[i]
		if !env.covered[tl.Name] {
			t.Errorf("registered MCP tool %q was NOT covered by TestMCPContractAllTools", tl.Name)
		}
	}
}

func assertDomainUpdated(t *testing.T, dir *directory.SQLDirectory, domID, wantOrgID int64) {
	t.Helper()
	dd, ok, err := dir.GetDomain(domID)
	if err != nil || !ok {
		t.Fatalf("GetDomain(%d): ok=%v err=%v", domID, ok, err)
	}
	if dd.MaxUser != 25 || !dd.PlusAddressing || !dd.MTASTSEnabled || !dd.WKDEnabled || !dd.DANEEnabled || dd.OrgID != wantOrgID || dd.SieveRuleMode != directory.SieveRuleModeSieveOnly {
		t.Fatalf("update_domain persistence mismatch: %+v wantOrg=%d", dd, wantOrgID)
	}
}

func assertBoolPtr(t *testing.T, name string, got *bool, want bool) {
	t.Helper()
	if got == nil || *got != want {
		t.Fatalf("%s mismatch: got=%v want=%t", name, got, want)
	}
}

func assertDomainDefaults(t *testing.T, dir *directory.SQLDirectory, domID int64) {
	t.Helper()
	cd, hasCD, err := dir.GetCreateDefaults(domID)
	if err != nil || !hasCD {
		t.Fatalf("GetCreateDefaults(%d): has=%v err=%v", domID, hasCD, err)
	}
	if cd.User.Lang == nil || *cd.User.Lang != "tr" {
		t.Fatalf("Lang mismatch: %v", cd.User.Lang)
	}
	assertBoolPtr(t, "ChgPasswd", cd.User.ChgPasswd, false)
	assertBoolPtr(t, "Sieve", cd.User.Sieve, false)
	assertBoolPtr(t, "JMAP", cd.User.JMAP, true)
	assertInt64Ptr(t, "StorageKB", cd.User.StorageKB, 512*1024)
	assertInt64Ptr(t, "ReceiveKB", cd.User.ReceiveKB, 25*1024)
	assertInt64Ptr(t, "SendKB", cd.User.SendKB, 10*1024)
}

func (e *contractEnv) runDomainToolContracts() {
	e.t.Helper()
	orgID := unmarshalJSONID(e.t, e.callOK("create_org", map[string]any{"name": "DomLinkOrg"}), "create_org")
	e.callOK("list_domains", nil)
	createRaw := e.callOK("create_domain", map[string]any{"domain": "temp.contract.test", "max_users": 15})
	tempDomID := unmarshalJSONID(e.t, createRaw, "create_domain")
	e.callOK("update_domain", map[string]any{
		"domain": "temp.contract.test", "max_users": 25,
		"plus_addressing": true, "mta_sts_enabled": true, "wkd_enabled": true, "dane_enabled": true, "sieve_rule_mode": "sieve_only", "org_id": orgID,
	})
	assertDomainUpdated(e.t, e.dir, tempDomID, orgID)
	e.callOK("show_user_openpgp", map[string]any{"email": "alice@contract.test"})
	e.callOK("clear_user_openpgp", map[string]any{"email": "alice@contract.test"})
	credID, waErr := e.dir.CreateWebAuthnCredential("alice@contract.test", directory.WebAuthnCredential{
		CredentialID: []byte("contract-cred-1"), PublicKey: []byte{0xa1}, Alg: -7, Name: "Contract Key", RPID: "contract.test",
	})
	mustNoErr(e.t, waErr, "seed contract webauthn")
	e.callOK("list_user_webauthn", map[string]any{"email": "alice@contract.test"})
	e.callOK("delete_user_webauthn", map[string]any{"email": "alice@contract.test", "id": credID})
	e.callOK("clear_user_2fa", map[string]any{"email": "alice@contract.test"})

	e.callOK("set_domain_defaults", map[string]any{"domain": "contract.test", "lang": "tr", "chgpasswd": false, "sieve": false, "jmap": true, "storage_mb": 512, "receive_mb": 25, "send_mb": 10})
	assertDomainDefaults(e.t, e.dir, e.dom1ID)
	e.callOK("delete_domain_defaults", map[string]any{"domain": "contract.test"})

	e.callOK("set_catchall", map[string]any{"domain": "contract.test", "address": "alice@contract.test"})
	e.callOK("set_split_domain", map[string]any{"domain": "contract.test", "host": "relay.other"})
	e.callOK("set_domain_gateway", map[string]any{"domain": "contract.test", "enabled": true, "host": "gw.other", "port": 587, "encryption": "starttls"})
	e.callOK("set_domain_branding", map[string]any{"domain": "contract.test", "app_name": "ContractMail"})
	e.callOK("set_domain_sendername", map[string]any{"domain": "contract.test", "internal": "{displayName}"})
	e.callOK("set_domain_syncpolicy", map[string]any{
		"domain": "contract.test",
		"policy": map[string]any{
			"DevicePasswordEnabled":                       1,
			easpolicy.FieldApprovedApplicationList:        []string{"a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"},
			easpolicy.FieldUnapprovedInROMApplicationList: []string{"calc.exe"},
		},
	})
	e.callOK("set_domain_spam_threshold", map[string]any{"domain": "contract.test", "threshold": 9})
	e.callOK("set_av_scan", map[string]any{"domain": "contract.test", "inbound": true, "outbound": true})

	e.callOK("generate_dkim", map[string]any{"domain": "contract.test", "selector": "sel1", "key_type": "ed25519"})
	e.callOK("list_dkim", map[string]any{"domain": "contract.test"})
	e.callOK("activate_dkim", map[string]any{"domain": "contract.test", "selector": "sel1"})
	e.callOK("enable_dkim", map[string]any{"domain": "contract.test", "selector": "sel1", "enabled": true})
	domRaw := e.callOK("show_domain", map[string]any{"domain": "contract.test"})
	assertJSONHasKeys(e.t, "show_domain", domRaw, "catchall", "split_relay_host", "gateway", "av_scan", "branding", "sender_name", "sync_policy")
	e.callOK("dns_records", map[string]any{"domain": "contract.test"})
	e.callOK("check_dns", map[string]any{"domain": "contract.test"})
	e.callOK("export_dkim", map[string]any{"domain": "contract.test"})
	e.runDKIMRotationContracts()
	e.callOK("delete_dkim", map[string]any{"domain": "contract.test"})
	crRaw := e.callOK("create_canned_response", map[string]any{
		"domain": "contract.test", "name": "Support Greeting", "category": "Support",
		"shortcut": "sup", "subject": "Hello {first_name}", "body": "Hi {company} on {date}",
		"default_to": []string{"help@contract.test"}, "default_cc": []string{"mgr@contract.test"},
	})
	crID := unmarshalJSONID(e.t, crRaw, "create_canned_response")
	e.callOK("list_canned_responses", map[string]any{"domain": "contract.test"})
	attRaw := e.callOK("add_canned_response_attachment", map[string]any{
		"domain": "contract.test", "id": crID, "filename": "guide.txt",
		"content_base64": base64.StdEncoding.EncodeToString([]byte("welcome guide")),
	})
	attID := unmarshalJSONID(e.t, attRaw, "add_canned_response_attachment")
	e.callOK("list_canned_response_attachments", map[string]any{"domain": "contract.test", "id": crID})
	e.callOK("delete_canned_response_attachment", map[string]any{"domain": "contract.test", "id": crID, "attachment_id": attID})
	e.callOK("update_canned_response", map[string]any{"domain": "contract.test", "id": crID, "name": "Support Greeting v2", "body": "Hello again"})
	e.callOK("delete_canned_response", map[string]any{"domain": "contract.test", "id": crID})
	e.callOK("delete_domain", map[string]any{"domain": "temp.contract.test"})
	e.callOK("delete_org", map[string]any{"id": orgID})
}

func assertAliceQuota(t *testing.T, store MailboxStore, maildir string) {
	t.Helper()
	limits, usedBytes, err := store.GetQuota(maildir)
	if err != nil {
		t.Fatalf("GetQuota: %v", err)
	}
	if limits.StorageKB != 200*1024 || limits.SendKB != 20*1024 || limits.ReceiveKB != 30*1024 {
		t.Fatalf("set_quota persistence mismatch: %+v (used=%d)", limits, usedBytes)
	}
}

func assertFilteredUsersDomain(t *testing.T, raw string, wantDomID int64) {
	t.Helper()
	var users []directory.UserInfo
	if err := json.Unmarshal([]byte(raw), &users); err != nil || len(users) == 0 {
		t.Fatalf("list_users(domain) unexpected: err=%v body=%s", err, raw)
	}
	for i := range users {
		if users[i].DomainID != wantDomID {
			t.Fatalf("list_users leaked cross-domain user: %+v", users[i])
		}
	}
}

func assertUserProps(t *testing.T, props map[uint32]string, want map[uint32]string) {
	t.Helper()
	for tag, val := range want {
		if props[tag] != val {
			t.Fatalf("property %#x = %q, want %q (all=%v)", tag, props[tag], val, props)
		}
	}
}

func assertCreatedUserState(t *testing.T, dir *directory.SQLDirectory, email string) {
	t.Helper()
	u, ok, err := dir.GetUser(email)
	if err != nil || !ok {
		t.Fatalf("GetUser(%s): ok=%v err=%v", email, ok, err)
	}
	if u.Status != 1 || u.Lang != "tr" || u.Timezone != "Europe/Istanbul" {
		t.Fatalf("create_user persistence mismatch: %+v", u)
	}
	props, err := dir.GetUserProperties(email)
	if err != nil {
		t.Fatalf("GetUserProperties(%s): %v", email, err)
	}
	assertUserProps(t, props, map[uint32]string{
		directory.PropDisplayName: "Temp User",
		directory.PropGivenName:   "Temp",
		directory.PropSurname:     "User",
		directory.PropCompanyName: "ContractCo",
	})
}

func assertUpdatedUserAndPassword(t *testing.T, dir *directory.SQLDirectory, email string, wantForce bool) {
	t.Helper()
	u, ok, err := dir.GetUser(email)
	if err != nil || !ok {
		t.Fatalf("GetUser(%s): ok=%v err=%v", email, ok, err)
	}
	if u.Web || u.Sieve || u.Status != 0 || u.MustChangePassword != wantForce {
		t.Fatalf("user state mismatch: %+v wantForce=%v", u, wantForce)
	}
	props, err := dir.GetUserProperties(email)
	if err != nil || props[uint32(mapi.PrDisplayName)] != "Temp Updated" {
		t.Fatalf("update_user displayname mismatch: err=%v props=%v", err, props)
	}
}

func (e *contractEnv) runUserToolContracts() {
	e.t.Helper()
	e.callOK("update_domain", map[string]any{"domain": "contract.test", "title": "ContractCo"})
	usersRaw := e.callOK("list_users", map[string]any{"domain": "contract.test"})
	assertFilteredUsersDomain(e.t, usersRaw, e.dom1ID)
	callMustFailContaining(e.t, e.sess, "create_user", map[string]any{
		"email": "noname@contract.test", "password": "StrongPass!1",
	}, "displayname or both givenname and surname are required")
	callMustFailContaining(e.t, e.sess, "create_user", map[string]any{
		"email": "partial@contract.test", "password": "StrongPass!1", "givenname": "OnlyFirst",
	}, "displayname or both givenname and surname are required")
	if _, found, gErr := e.dir.GetUser("noname@contract.test"); gErr != nil || found {
		e.t.Fatalf("refused create_user persisted user: found=%v err=%v", found, gErr)
	}
	e.callOK("create_user", map[string]any{
		"email": "tempuser@contract.test", "password": "StrongPass!1",
		"givenname": "Temp", "surname": "User", "status": 1, "lang": "tr", "timezone": "Europe/Istanbul",
	})
	assertCreatedUserState(e.t, e.dir, "tempuser@contract.test")
	e.callOK("update_user", map[string]any{"email": "tempuser@contract.test", "displayname": "Temp Updated", "web": false, "sieve": false, "jmap": true})
	e.callOK("set_user_status", map[string]any{"email": "tempuser@contract.test", "status": 0})
	e.callOK("set_password", map[string]any{"email": "tempuser@contract.test", "password": "StrongPass!2", "no_force_change": true, "keep_sessions": true})
	assertUpdatedUserAndPassword(e.t, e.dir, "tempuser@contract.test", false)
	e.callOK("set_password", map[string]any{"email": "tempuser@contract.test", "password": "StrongPass!3"})
	assertUpdatedUserAndPassword(e.t, e.dir, "tempuser@contract.test", true)

	e.callOK("set_user_aliases", map[string]any{"email": "alice@contract.test", "values": []string{"ali@contract.test"}})
	e.callOK("set_altnames", map[string]any{"email": "alice@contract.test", "values": []string{"alice.alt"}})
	e.callOK("set_quota", map[string]any{"email": "alice@contract.test", "storage_mb": 200, "send_mb": 20, "receive_mb": 30})
	assertAliceQuota(e.t, e.srv.store, e.aliceDir)
	e.callOK("set_forward", map[string]any{"email": "alice@contract.test", "forward_type": 1, "destination": "sys@contract.test"})
	e.callOK("set_oof", map[string]any{"email": "alice@contract.test", "enabled": true, "external_enabled": true, "known_only": true, "internal_subject": "OOF", "internal_reply": "Away"})
	oof, err := e.srv.store.GetOOFSettings(e.aliceDir)
	if err != nil || oof.ExternalAudience != objectstore.OOFExternalKnown {
		e.t.Fatalf("set_oof known_only mismatch: err=%v oof=%+v", err, oof)
	}
	e.callOK("set_user_spam_threshold", map[string]any{"email": "alice@contract.test", "threshold": 7})
	e.callOK("set_user_syncpolicy", map[string]any{
		"email": "alice@contract.test",
		"policy": map[string]any{
			"DevicePasswordEnabled":                       1,
			easpolicy.FieldApprovedApplicationList:        []string{"2jmj7l5rSw0yVb/vlWAYkK/YBwk="},
			easpolicy.FieldUnapprovedInROMApplicationList: []string{},
		},
	})
	e.callOK("set_user_hide", map[string]any{"email": "alice@contract.test", "gal": true})

	e.runUserDelegationAndFolderContracts()
	aliceRaw := e.callOK("show_user", map[string]any{"email": "alice@contract.test"})
	assertJSONHasKeys(e.t, "show_user", aliceRaw, "aliases", "altnames", "forward", "quota", "oof", "send_as", "sent_copy", "meeting_config", "sync_policy")
	e.callOK("delete_user", map[string]any{"email": "tempuser@contract.test"})
}

func (e *contractEnv) runUserDelegationAndFolderContracts() {
	e.t.Helper()
	e.callOK("set_send_as", map[string]any{"email": "alice@contract.test", "values": []string{"sys@contract.test"}})
	e.callOK("set_send_on_behalf", map[string]any{"email": "alice@contract.test", "values": []string{"sys@contract.test"}})
	e.callOK("set_store_owners", map[string]any{"email": "alice@contract.test", "values": []string{"sys@contract.test"}})
	e.callOK("set_delegates", map[string]any{"email": "alice@contract.test", "values": []string{"sys@contract.test"}})
	e.callOK("set_delegate_access", map[string]any{"email": "alice@contract.test", "grantee": "sys@contract.test", "access": "read"})
	e.callOK("set_delegate_settings", map[string]any{
		"email":                              "alice@contract.test",
		"deliver_meeting_requests":           "DelegatesAndMe",
		"grantee":                            "sys@contract.test",
		"receive_copies_of_meeting_messages": true,
		"view_private_items":                 true,
	})
	e.callOK("list_delegates", map[string]any{"email": "alice@contract.test"})
	pngB64 := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	e.callOK("set_user_photo", map[string]any{"email": "alice@contract.test", "content_base64": pngB64})
	e.callOK("delete_user_photo", map[string]any{"email": "alice@contract.test"})
	e.callOK("set_sent_copy", map[string]any{"email": "alice@contract.test", "for_send_as": true, "for_send_on_behalf": true, "exclusive": false})
	e.callOK("set_meeting_config", map[string]any{
		"email":                           "alice@contract.test",
		"auto_accept":                     true,
		"decline_recurring":               false,
		"decline_conflict":                false,
		"remove_request_on_response":      true,
		"leave_cancellations_unprocessed": false,
		"allow_partial_series_accept":     true,
		"max_conflict_instances":          3,
		"max_conflict_percent":            50,
		"conflict_horizon_days":           180,
	})
	e.callOK("set_user_contact", map[string]any{"email": "alice@contract.test", "fields": map[string]string{"title": "Engineer", "office": "Istanbul HQ", "phonetic_display_name": "Arisu"}})
	showContact := e.callOK("show_user_contact", map[string]any{"email": "alice@contract.test"})
	if !strings.Contains(showContact, `"phonetic_display_name":"Arisu"`) || !strings.Contains(showContact, `"office":"Istanbul HQ"`) {
		e.t.Fatalf("show_user_contact missing expected fields: %s", showContact)
	}

	e.callOK("list_user_folders", map[string]any{"email": "alice@contract.test"})
	e.callOK("set_folder_perm", map[string]any{"email": "alice@contract.test", "folder_id": int64(mapi.PrivateFIDInbox), "grantee": "sys@contract.test", "rights": "reviewer"})
	e.callOK("list_folder_perms", map[string]any{"email": "alice@contract.test", "folder_id": int64(mapi.PrivateFIDInbox)})
	e.callOK("remove_folder_perm", map[string]any{"email": "alice@contract.test", "folder_id": int64(mapi.PrivateFIDInbox), "grantee": "sys@contract.test"})

	e.callOK("list_devices", map[string]any{"email": "alice@contract.test"})
	e.callOK("wipe_device", map[string]any{"email": "alice@contract.test", "device_id": "dev-contract-1", "action": "resync"})
	qList := e.callOK("list_user_quarantine", map[string]any{"email": "alice@contract.test"})
	var msgs []objectstore.MessageInfo
	if err := json.Unmarshal([]byte(qList), &msgs); err != nil || len(msgs) == 0 {
		e.t.Fatalf("list_user_quarantine unexpected: err=%v body=%s", err, qList)
	}
	e.callOK("user_quarantine_action", map[string]any{"email": "alice@contract.test", "action": "release", "uid": msgs[0].UID})

	e.callOK("list_sessions", map[string]any{"email": "alice@contract.test"})
	e.callOK("revoke_sessions", map[string]any{"email": "alice@contract.test"})
	e.callOK("grant_admin", map[string]any{"email": "alice@contract.test", "role": "domain", "scope_id": e.dom1ID})
	e.callOK("revoke_admin", map[string]any{"email": "alice@contract.test", "role": "domain", "scope_id": e.dom1ID})
	e.callOK("add_fetchmail", map[string]any{"email": "alice@contract.test", "src_server": "imap.example.net", "src_port": 993, "src_user": "a", "src_password": "p", "protocol": "imap", "use_ssl": true, "active": true})
	fmRaw := e.callOK("list_fetchmail", map[string]any{"email": "alice@contract.test"})
	fmID := unmarshalFirstID(e.t, fmRaw, "list_fetchmail")
	e.callOK("delete_fetchmail", map[string]any{"email": "alice@contract.test", "id": fmID})
}

func unmarshalFirstID(t *testing.T, raw, label string) int64 {
	t.Helper()
	var items []struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(raw), &items); err != nil || len(items) == 0 || items[0].ID == 0 {
		t.Fatalf("%s unexpected array: err=%v body=%s", label, err, raw)
	}
	return items[0].ID
}

func assertContactDisplayName(t *testing.T, dir *directory.SQLDirectory, email, wantName string) {
	t.Helper()
	contacts, err := dir.ListContacts()
	if err != nil {
		t.Fatalf("ListContacts: %v", err)
	}
	for i := range contacts {
		if strings.EqualFold(contacts[i].Address, email) {
			if contacts[i].DisplayName != wantName {
				t.Fatalf("contact %s DisplayName=%q want %q", email, contacts[i].DisplayName, wantName)
			}
			return
		}
	}
	t.Fatalf("contact %s not found after update", email)
}

func (e *contractEnv) runDirectoryToolContracts() {
	e.t.Helper()
	e.callOK("create_alias", map[string]any{"alias": "sales@contract.test", "main": "alice@contract.test"})
	e.callOK("list_aliases", nil)
	e.callOK("delete_alias", map[string]any{"alias": "sales@contract.test"})

	e.callOK("create_mlist", map[string]any{"listname": "team@contract.test"})
	emptyMList := e.callOK("show_mlist", map[string]any{"listname": "team@contract.test"})
	assertMListEmptySlices(e.t, emptyMList)
	e.callOK("list_mlists", nil)
	e.callOK("set_mlist_members", map[string]any{"listname": "team@contract.test", "members": []string{"alice@contract.test"}})
	e.callOK("set_mlist_senders", map[string]any{"listname": "team@contract.test", "senders": []string{"sys@contract.test"}})
	e.callOK("set_mlist_owner", map[string]any{"listname": "team@contract.test", "owner": "sys@contract.test"})
	e.callOK("set_mlist_mailtip", map[string]any{"listname": "team@contract.test", "custom_mail_tip": "Contract list tip"})
	e.callOK("set_mlist_moderation", map[string]any{"listname": "team@contract.test", "enabled": true, "moderators": []string{"sys@contract.test"}})
	popMList := e.callOK("show_mlist", map[string]any{"listname": "team@contract.test"})
	if !strings.Contains(popMList, `"custom_mail_tip":"Contract list tip"`) || !strings.Contains(popMList, `"moderation_enabled":true`) {
		e.t.Errorf("show_mlist missing mailtip/moderation: %s", popMList)
	}
	assertMListPopulated(e.t, popMList, "team@contract.test", "sys@contract.test", "alice@contract.test", "sys@contract.test")
	callMustFailContaining(e.t, e.sess, "show_mlist", map[string]any{"listname": "missing@contract.test"}, "mailing list not found")
	e.callOK("delete_mlist", map[string]any{"listname": "team@contract.test"})
	callMustFailContaining(e.t, e.sess, "show_mlist", map[string]any{"listname": "team@contract.test"}, "mailing list not found")

	e.callOK("create_contact", map[string]any{"email": "ext@partner.test", "domain": "contract.test", "displayname": "Partner"})
	e.callOK("list_contacts", nil)
	e.callOK("update_contact", map[string]any{"email": "ext@partner.test", "displayname": "Partner Updated"})
	assertContactDisplayName(e.t, e.dir, "ext@partner.test", "Partner Updated")
	e.callOK("delete_contact", map[string]any{"email": "ext@partner.test"})

	e.callOK("create_room", map[string]any{"email": "room1@contract.test", "displayname": "Boardroom", "capacity": 10})
	e.callOK("list_rooms", nil)
	e.callOK("show_room_kiosk_settings", nil)
	e.callOK("set_room_kiosk_settings", map[string]any{"default_auto_release_min": 15})
	e.callOK("set_room_kiosk", map[string]any{"email": "room1@contract.test", "slug": "room1", "kiosk_enabled": true})
	e.callOK("list_room_kiosks", nil)
	e.callOK("show_room_kiosk", map[string]any{"email": "room1@contract.test"})
	e.callOK("rotate_room_kiosk_token", map[string]any{"email": "room1@contract.test"})
	catRaw := e.callOK("create_catering_item", map[string]any{"name": "Tea", "category": "beverage", "unit": "pot", "active": true})
	catID := unmarshalJSONID(e.t, catRaw, "create_catering_item")
	e.callOK("list_catering_items", nil)
	e.callOK("list_room_service_requests", nil)
	if srID, srErr := e.dir.CreateRoomServiceRequest(directory.RoomServiceRequest{
		RoomEmail: "room1@contract.test", RequesterEmail: "alice@contract.test",
		RequestType: directory.RoomServiceTypeCatering, ItemName: "Tea", Quantity: 1,
	}); srErr == nil && srID > 0 {
		e.callOK("set_room_service_request_status", map[string]any{"id": srID, "status": directory.RoomServiceStatusConfirmed})
	}
	e.callOK("list_room_checkins", nil)
	e.callOK("delete_catering_item", map[string]any{"id": catID})
	e.callOK("delete_room", map[string]any{"email": "room1@contract.test"})

	wlOrgRaw := e.callOK("create_org", map[string]any{"name": "WLContractOrg", "description": "wl"})
	wlOrgID := unmarshalJSONID(e.t, wlOrgRaw, "create_org")
	e.callOK("set_org_branding", map[string]any{"org_id": wlOrgID, "app_name": "WLOrgMail", "primary_color": "#0f766e"})
	e.callOK("show_org_branding", map[string]any{"org_id": wlOrgID})
	e.callOK("set_branding_draft", map[string]any{"scope_type": "org", "scope_id": wlOrgID, "app_name": "WLOrgDraft", "login_layout": "centered", "border_radius": "lg", "logo_align": "center", "logo_size": "lg", "sidebar_logo_mode": "logo-only"})
	e.callOK("show_branding_theme", map[string]any{"scope_type": "org", "scope_id": wlOrgID})
	e.callOK("publish_branding", map[string]any{"scope_type": "org", "scope_id": wlOrgID})
	e.callOK("rollback_branding", map[string]any{"scope_type": "org", "scope_id": wlOrgID})
	e.callOK("set_branding_draft", map[string]any{"scope_type": "org", "scope_id": wlOrgID, "app_name": "WLOrgDiscard"})
	e.callOK("discard_branding_draft", map[string]any{"scope_type": "org", "scope_id": wlOrgID})
	e.callOK("upload_branding_asset", map[string]any{"scope_type": "org", "scope_id": wlOrgID, "kind": "logo", "data_base64": "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjwvc3ZnPg=="})
	e.callOK("list_branding_assets", map[string]any{"scope_type": "org", "scope_id": wlOrgID})
	e.callOK("delete_branding_asset", map[string]any{"scope_type": "org", "scope_id": wlOrgID, "kind": "logo"})
	e.callOK("show_system_email_settings", nil)
	e.callOK("set_system_email_settings", map[string]any{"welcome_auto_send": false, "quota_warn_enabled": true, "quota_warn_thresholds": []int{80, 90, 95}, "quota_warn_cooldown_hours": 24, "quota_warn_interval_minutes": 60, "quota_warn_notify_admin": true, "quota_warn_admin_threshold_pct": 95, "quota_warn_admin_email": "ops@contract.test"})
	e.callOK("set_quota_warning_policy", map[string]any{"scope_type": "org", "scope_id": wlOrgID, "enabled": true, "thresholds": []int{75, 85, 95}, "cooldown_hours": 12, "notify_admin": false, "admin_threshold_pct": 95})
	e.callOK("list_quota_warning_policies", map[string]any{"scope_type": "org", "scope_id": wlOrgID})
	e.callOK("list_quota_warning_states", map[string]any{"domain": "contract.test"})
	e.callOK("run_quota_warning_sweep", nil)
	e.callOK("reset_quota_warning_state", map[string]any{"email": "alice@contract.test"})
	e.callOK("delete_quota_warning_policy", map[string]any{"scope_type": "org", "scope_id": wlOrgID})
	e.callOK("set_system_email_template", map[string]any{"scope_type": "org", "scope_id": wlOrgID, "kind": "welcome", "enabled": true, "subject_template": "Welcome {{.UserName}}", "html_template": "<p>Hi {{.UserName}}</p>", "text_template": "Hi {{.UserName}}"})
	assertMCPLangTemplates(e, wlOrgID)
	e.callOK("list_system_email_templates", map[string]any{"scope_type": "org", "scope_id": wlOrgID})
	e.callOK("show_system_email_template", map[string]any{"scope_type": "org", "scope_id": wlOrgID, "kind": "welcome"})
	e.callOK("preview_system_email_template", map[string]any{"domain": "contract.test", "kind": "welcome"})
	e.callOK("delete_system_email_template", map[string]any{"scope_type": "org", "scope_id": wlOrgID, "kind": "welcome"})
	e.callOK("delete_org", map[string]any{"id": wlOrgID})

	e.callOK("create_public_folder", map[string]any{"domain": "contract.test", "name": "SharedNews"})
	pfRaw := e.callOK("list_public_folders", map[string]any{"domain": "contract.test"})
	pfID := unmarshalFirstID(e.t, pfRaw, "list_public_folders")
	e.callOK("rename_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "name": "SharedNewsV2"})
	e.callOK("create_public_folder", map[string]any{"domain": "contract.test", "name": "SubNews", "parent_id": pfID})
	e.callOK("grant_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "grantee": "alice@contract.test", "rights": "editor"})
	e.callOK("set_public_folder_mail", map[string]any{
		"domain":        "contract.test",
		"folder_id":     pfID,
		"primary_email": "sharednews@contract.test",
		"aliases":       []string{"news-alias@contract.test"},
		"send_as_users": []string{"alice@contract.test"},
	})
	if raw := e.callOK("show_public_folder_mail", map[string]any{"domain": "contract.test", "folder_id": pfID}); !strings.Contains(raw, "sharednews@contract.test") {
		e.t.Fatalf("show_public_folder_mail unexpected: %s", raw)
	}
	e.callOK("disable_public_folder_mail", map[string]any{"domain": "contract.test", "folder_id": pfID})
	e.callOK("revoke_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "grantee": "alice@contract.test"})
	e.callOK("delete_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID})

	e.runOrgRoleAndLDAPContracts()
}

func (e *contractEnv) runOrgRoleAndLDAPContracts() {
	e.t.Helper()
	orgID := unmarshalJSONID(e.t, e.callOK("create_org", map[string]any{"name": "ContractOrg", "description": "desc"}), "create_org")
	e.callOK("list_orgs", nil)
	e.callOK("update_org", map[string]any{"id": orgID, "name": "ContractOrg2"})
	e.callOK("set_org_quotas", map[string]any{"id": orgID, "max_users": 1, "max_domains": 2, "max_shared_mailboxes": 1, "max_mlists": 3, "max_storage_mb": 100, "max_daily_sends": 250})
	qRaw := e.callOK("show_org_quotas", map[string]any{"id": orgID})
	if !strings.Contains(qRaw, `"max_daily_sends":250`) && !strings.Contains(qRaw, `"max_daily_sends": 250`) {
		e.t.Fatalf("show_org_quotas unexpected: %s", qRaw)
	}
	callMustFail(e.t, e.sess, "attach_org_domain", map[string]any{"id": orgID, "domain_id": e.dom1ID})
	e.callOK("set_org_quotas", map[string]any{"id": orgID, "max_users": 0, "max_shared_mailboxes": 0, "max_mlists": 0, "max_storage_mb": 0})
	e.callOK("attach_org_domain", map[string]any{"id": orgID, "domain_id": e.dom1ID})
	e.callOK("detach_org_domain", map[string]any{"id": orgID, "domain_id": e.dom1ID})
	e.callOK("delete_org", map[string]any{"id": orgID})

	permsRaw := e.callOK("list_role_permissions", nil)
	for _, wantPerm := range []string{
		directory.PermDiscoveryManagement, directory.PermComplianceAdmin, directory.PermAuditReader,
		directory.PermQueueOperator, directory.PermQuarantineOperator, directory.PermBackupOperator,
	} {
		if !strings.Contains(permsRaw, wantPerm) {
			e.t.Fatalf("list_role_permissions missing %q: %s", wantPerm, permsRaw)
		}
	}
	roleID := unmarshalJSONID(e.t, e.callOK("create_role", map[string]any{
		"name": "Helpdesk", "description": "hd",
		"permissions": []map[string]any{{"name": directory.PermResetPasswd}},
		"user_ids":    []int64{e.sysID},
	}), "create_role")
	e.callOK("list_roles", nil)
	e.callOK("show_role", map[string]any{"id": roleID})
	e.callOK("update_role", map[string]any{
		"id": roleID, "name": "Helpdesk2",
		"permissions": []map[string]any{{"name": directory.PermResetPasswd}},
		"user_ids":    []int64{e.sysID},
	})
	e.callOK("delete_role", map[string]any{"id": roleID})

	connID := unmarshalJSONID(e.t, e.callOK("create_ldap_connection", map[string]any{
		"name": "AD1", "uri": "ldaps://ad.contract.test:636",
		"bind_dn": "cn=bind,dc=contract,dc=test", "bind_password": "secret", "base_dn": "dc=contract,dc=test",
	}), "create_ldap_connection")
	e.callOK("list_ldap_connections", nil)
	e.callOK("update_ldap_connection", map[string]any{"id": connID, "name": "AD1-upd", "uri": "ldaps://ad.contract.test:636", "base_dn": "dc=contract,dc=test"})
	bindID := unmarshalJSONID(e.t, e.callOK("bind_ldap_domain", map[string]any{"connection_id": connID, "domain_id": e.dom1ID, "preset": "ad", "sync_interval_minutes": 15}), "bind_ldap_domain")
	e.callOK("list_ldap_bindings", nil)
	callMustFail(e.t, e.sess, "update_ldap_binding", map[string]any{"id": bindID, "connection_id": connID, "sync_interval_minutes": 2, "mapping": map[string]any{"hideMissingUsers": true}})
	e.callOK("update_ldap_binding", map[string]any{"id": bindID, "connection_id": connID, "sync_interval_minutes": 30, "mapping": map[string]any{"baseDN": "ou=users,dc=contract,dc=test", "hideMissingUsers": true}})
	listed := e.callOK("list_ldap_bindings", nil)
	if !strings.Contains(listed, `"SyncIntervalMinutes":30`) || !strings.Contains(listed, `"hideMissingUsers":true`) {
		e.t.Fatalf("list_ldap_bindings after update = %s, want SyncIntervalMinutes=30 and hideMissingUsers=true", listed)
	}
	e.callOK("reset_ldap_binding", map[string]any{"id": bindID})
	e.callOK("ldap_sync", map[string]any{"id": bindID})
	e.callOK("delete_ldap_binding", map[string]any{"id": bindID})
	e.callOK("delete_ldap_connection", map[string]any{"id": connID})
}

func (e *contractEnv) runOAuthToolContracts() {
	e.t.Helper()
	provID := unmarshalJSONID(e.t, e.callOK("create_oauth_provider", map[string]any{
		"name": "ContractOIDC", "provider_type": "oidc", "issuer": "https://idp.contract.test",
		"jwks_uri": "https://idp.contract.test/jwks.json", "client_secret": "top-secret",
	}), "create_oauth_provider")
	provs := e.callOK("list_oauth_providers", nil)
	if strings.Contains(provs, "top-secret") {
		e.t.Fatalf("list_oauth_providers leaked secret: %s", provs)
	}
	e.callOK("update_oauth_provider", map[string]any{"id": provID, "name": "ContractOIDC2", "issuer": "https://idp.contract.test"})

	bindID := unmarshalJSONID(e.t, e.callOK("bind_oauth_domain", map[string]any{
		"domain": "contract.test", "provider_id": provID, "use_builtin": true, "require_oauth": false,
	}), "bind_oauth_domain")
	e.callOK("list_oauth_bindings", nil)
	e.callOK("update_oauth_binding", map[string]any{"id": bindID, "require_oauth": true})

	clientRowID := unmarshalJSONID(e.t, e.callOK("create_oauth_client", map[string]any{
		"client_id": "thunderbird-contract", "name": "Thunderbird Contract", "redirect_uris": "http://localhost", "is_public": true,
	}), "create_oauth_client")
	e.callOK("list_oauth_clients", nil)
	e.callOK("update_oauth_client", map[string]any{"id": clientRowID, "name": "Thunderbird Contract v2"})

	aliceID, found, err := e.dir.UserID("alice@contract.test")
	if err != nil || !found {
		e.t.Fatalf("UserID alice: found=%v err=%v", found, err)
	}
	grantID, err := e.dir.CreateOAuthGrant(directory.OAuthGrant{
		UserID: aliceID, ClientID: "thunderbird-contract", ClientName: "Thunderbird Contract v2",
		Scopes: "openid email imap", RefreshTokenHash: "hash-contract-1", TokenJTI: "jti-contract-1",
		ExpiresAt: time.Now().Add(time.Hour).Unix(), CreatedAt: time.Now().Unix(),
	})
	if err != nil || grantID == 0 {
		e.t.Fatalf("CreateOAuthGrant: id=%d err=%v", grantID, err)
	}
	e.callOK("list_oauth_grants", map[string]any{"email": "alice@contract.test"})
	e.callOK("revoke_oauth_grant", map[string]any{"email": "alice@contract.test", "id": grantID})
	e.callOK("delete_oauth_client", map[string]any{"id": clientRowID})
	e.callOK("delete_oauth_binding", map[string]any{"id": bindID})
	e.callOK("delete_oauth_provider", map[string]any{"id": provID})
}

func (e *contractEnv) runSSOToolContracts() {
	e.t.Helper()
	provID := unmarshalJSONID(e.t, e.callOK("create_sso_provider", map[string]any{
		"slug": "contract-saml", "name": "Contract SAML", "provider_type": "saml2",
		"enabled": true, "webmail_enabled": true, "admin_enabled": false,
		"saml_idp_entity_id": "https://idp.contract.test/saml",
		"saml_sso_url":       "https://idp.contract.test/saml/sso",
		"client_secret":      "sso-secret-top",
	}), "create_sso_provider")
	provs := e.callOK("list_sso_providers", nil)
	if strings.Contains(provs, "sso-secret-top") || strings.Contains(provs, "PRIVATE KEY") {
		e.t.Fatalf("list_sso_providers leaked secret or SP private key: %s", provs)
	}
	e.callOK("update_sso_provider", map[string]any{"id": provID, "name": "Contract SAML v2", "admin_enabled": true})
	certPEM, spKeyPEM, certErr := sso.GenerateSAMLSPKeyPair("https://idp.contract.test/imported")
	if certErr != nil || spKeyPEM == "" {
		e.t.Fatalf("GenerateSAMLSPKeyPair: %v", certErr)
	}
	certBlock, restPEM := pem.Decode([]byte(certPEM))
	if certBlock == nil || len(restPEM) > len(certPEM) {
		e.t.Fatalf("pem.Decode cert failed")
	}
	certB64 := base64.StdEncoding.EncodeToString(certBlock.Bytes)
	metaXML := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.contract.test/imported"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + certB64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.contract.test/imported/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	e.callOK("import_sso_metadata", map[string]any{"id": provID, "metadata_xml": metaXML})
	e.callOK("rotate_sso_sp_key", map[string]any{"id": provID})

	bindID := unmarshalJSONID(e.t, e.callOK("bind_sso_domain", map[string]any{
		"domain": "contract.test", "provider_id": provID, "enforce_sso": false, "enabled": true,
	}), "bind_sso_domain")
	e.callOK("list_sso_bindings", nil)
	e.callOK("update_sso_binding", map[string]any{"id": bindID, "enforce_sso": true})
	e.callOK("delete_sso_binding", map[string]any{"id": bindID})
	e.callOK("delete_sso_provider", map[string]any{"id": provID})
}

func (e *contractEnv) runSystemToolContracts() {
	e.t.Helper()
	e.callOK("show_antispam", nil)
	e.callOK("set_antispam", map[string]any{"settings": map[string]any{"threshold": 12, "uribl_hit": 7, "uribl_zones": "multi.uribl.com"}})
	callMustFail(e.t, e.sess, "set_antispam", map[string]any{"settings": map[string]any{"unknown_field": 1}})
	e.callOK("retrain_bayes", nil)
	e.callOK("set_greylist", map[string]any{"settings": map[string]any{"enabled": true, "min_delay": 60, "unconfirmed_ttl": 3600, "confirmed_ttl": 86400}})
	e.callOK("set_message_size", map[string]any{"settings": map[string]any{"max_inbound_bytes": 31457280}})
	e.callOK("set_inbound_rate", map[string]any{"settings": map[string]any{"enabled": true, "burst": 100, "window_seconds": 60}})
	e.callOK("set_outbound_rate", map[string]any{"settings": map[string]any{"enabled": true, "recipient_cap": 100, "window_seconds": 60}})
	e.callOK("set_global_gateway", map[string]any{"settings": map[string]any{"enabled": true, "host": "gw.other", "port": 587, "encryption": "starttls"}})
	e.callOK("set_global_gateway", map[string]any{"settings": map[string]any{"clear": true}})
	e.callOK("add_sender_rule", map[string]any{"pattern": "*@spam.test", "action": "block"})
	e.callOK("list_sender_rules", nil)
	e.callOK("delete_sender_rule", map[string]any{"pattern": "*@spam.test"})

	qID, err := e.dir.QuarantineMessage(directory.QuarantineEntry{
		Direction: "inbound", MailFrom: "bad@evil.test", Recipients: []string{"alice@contract.test"},
		Subject: "EICAR", VirusName: "Eicar-Test", DomainID: e.dom1ID, CreatedAt: time.Now().Unix(), SizeBytes: 64,
	})
	mustNoErr(e.t, err, "QuarantineMessage 1")
	mustNoErr(e.t, e.dir.SaveQuarantinePayload(qID, []byte("From: bad@evil.test\r\nSubject: EICAR\r\n\r\npayload"), time.Now().Unix()), "SaveQuarantinePayload 1")
	_, reqErr := e.dir.RequestAVQuarantineRelease(qID, "alice@contract.test", "need invoice", time.Now().Unix())
	mustNoErr(e.t, reqErr, "RequestAVQuarantineRelease")

	qID2, err2 := e.dir.QuarantineMessage(directory.QuarantineEntry{
		Direction: "inbound", MailFrom: "bad2@evil.test", Recipients: []string{"alice@contract.test"},
		Subject: "EICAR-2", VirusName: "Eicar-Test", DomainID: e.dom1ID, CreatedAt: time.Now().Unix(), SizeBytes: 64,
	})
	mustNoErr(e.t, err2, "QuarantineMessage 2")
	mustNoErr(e.t, e.dir.SaveQuarantinePayload(qID2, []byte("From: bad2@evil.test\r\nSubject: EICAR-2\r\n\r\npayload2"), time.Now().Unix()), "SaveQuarantinePayload 2")

	e.callOK("list_av_quarantine", nil)
	e.callOK("show_av_quarantine", map[string]any{"id": qID})
	e.callOK("download_av_quarantine", map[string]any{"id": qID, "format": "zip", "password": "SafeZipPass1"})
	e.callOK("deny_av_quarantine_request", map[string]any{"id": qID, "reason": "denied in contract"})
	e.callOK("release_quarantine", map[string]any{"id": qID, "reason": "false positive"})
	e.callOK("delete_av_quarantine", map[string]any{"id": qID2})
	e.callOK("show_av_quarantine_settings", nil)
	e.callOK("set_av_quarantine_settings", map[string]any{
		"retain_days": 45, "user_av_policy": "request_release",
		"phishing_reporting_mailbox": "secops@contract.test", "phishing_arf_enabled": true,
	})
	e.callOK("set_domain_av_policy", map[string]any{"domain": "contract.test", "av_user_policy": "request_release"})
	e.callOK("show_archive_policy", nil)
	e.callOK("set_archive_policy", map[string]any{
		"enabled": true, "encrypted_action": "quarantine", "bomb_action": "reject",
		"max_ratio": 80, "max_uncompressed_bytes": 52428800, "max_entries": 500, "max_depth": 3, "exempt_office_encrypted": false,
	})
	e.callOK("show_domain_archive_policy", map[string]any{"domain": "contract.test"})
	e.callOK("set_domain_archive_policy", map[string]any{
		"domain": "contract.test", "enabled": true, "encrypted_action": "warn", "bomb_action": "reject",
		"max_ratio": 50, "max_uncompressed_bytes": 26214400, "max_entries": 250, "max_depth": 2, "exempt_office_encrypted": true,
	})
	e.callOK("reset_domain_archive_policy", map[string]any{"domain": "contract.test"})

	prID, prErr := e.dir.CreatePhishingReport(directory.PhishingReport{
		ReportType: directory.ReportTypePhishing, Reporter: "alice@contract.test", DomainID: e.dom1ID,
		MailFrom: "phish@evil.test", Subject: "Urgent Login", SHA256: "deadbeef", CreatedAt: time.Now().Unix(),
	}, []byte("From: phish@evil.test\r\nSubject: Urgent Login\r\n\r\nclick\r\n"))
	mustNoErr(e.t, prErr, "CreatePhishingReport")
	e.callOK("list_phishing_reports", nil)
	e.callOK("show_phishing_report", map[string]any{"id": prID})
	e.callOK("download_phishing_report", map[string]any{"id": prID, "format": "zip", "password": "SafeZipPass1"})
	e.callOK("decide_phishing_report", map[string]any{"id": prID, "status": directory.PhishStatusConfirmedPhishing, "note": "verified"})
	e.callOK("delete_phishing_report", map[string]any{"id": prID})
	e.callOK("spam_history", nil)

	e.runSystemLimitsTLSAndReportContracts()
}

func (e *contractEnv) runServerToolContracts() {
	e.t.Helper()
	listOut := e.callOK("list_servers", nil)
	if !strings.Contains(listOut, "primary") {
		e.t.Fatalf("list_servers missing default server 0: %s", listOut)
	}
	e.callOK("create_server", map[string]any{
		"id":                5,
		"name":              "mbx-05",
		"hostname":          "mbx-05.contract.test",
		"internal_http_url": "http://10.0.0.5:8080",
		"enabled":           true,
		"weight":            200,
	})
	showOut := e.callOK("show_server", map[string]any{"id": 5})
	if !strings.Contains(showOut, "mbx-05") {
		e.t.Fatalf("show_server missing mbx-05: %s", showOut)
	}
	e.callOK("update_server", map[string]any{"id": 5, "notes": "canary node", "weight": 50})
	callMustFail(e.t, e.sess, "delete_server", map[string]any{"id": 0})
	callMustFail(e.t, e.sess, "delete_server", map[string]any{"id": 256})
	e.callOK("delete_server", map[string]any{"id": 5})
	if _, found, err := e.dir.GetServer(5); err != nil || found {
		e.t.Fatalf("server 5 should be deleted: found=%v err=%v", found, err)
	}
}

func (e *contractEnv) runEgressToolContracts() {
	e.t.Helper()
	poolID := unmarshalJSONID(e.t, e.callOK("create_egress_pool", map[string]any{
		"name":         "dedicated-mcp",
		"description":  "Dedicated contract pool",
		"is_default":   true,
		"strict_local": false,
	}), "create_egress_pool")
	listRaw := e.callOK("list_egress_pools", nil)
	if !strings.Contains(listRaw, "dedicated-mcp") {
		e.t.Fatalf("list_egress_pools missing pool: %s", listRaw)
	}
	e.callOK("update_egress_pool", map[string]any{"id": poolID, "description": "Updated contract pool"})
	ipID := unmarshalJSONID(e.t, e.callOK("add_egress_ip", map[string]any{
		"pool_id":        poolID,
		"ip":             "198.51.100.77",
		"helo_name":      "mta77.contract.test",
		"warmup_enabled": true,
		"warmup_profile": "standard",
	}), "add_egress_ip")
	showRaw := e.callOK("show_egress_pool", map[string]any{"id": poolID})
	if !strings.Contains(showRaw, "198.51.100.77") {
		e.t.Fatalf("show_egress_pool missing ip: %s", showRaw)
	}
	e.callOK("update_egress_ip", map[string]any{"id": ipID, "weight": 200, "ptr_host": "mta77.contract.test"})
	e.callOK("pause_egress_ip", map[string]any{"id": ipID, "reason": "contract check"})
	e.callOK("resume_egress_ip", map[string]any{"id": ipID})
	e.callOK("reset_egress_warmup", map[string]any{"id": ipID})
	fcrRaw := e.callOK("check_egress_fcrdns", map[string]any{"id": ipID})
	if !strings.Contains(fcrRaw, "198.51.100.77") {
		e.t.Fatalf("check_egress_fcrdns unexpected output: %s", fcrRaw)
	}
	e.exerciseEgressAssignmentsAndSPF(poolID, ipID)
	e.exerciseDNSBLContracts()
	e.exerciseDeclarativeConfigContracts()
	if obsOut := e.callOK("show_deliverability_observatory", map[string]any{"days": 7}); !strings.Contains(obsOut, "pqc_enabled") {
		e.t.Fatalf("show_deliverability_observatory unexpected: %s", obsOut)
	}
}

func (e *contractEnv) exerciseDeclarativeConfigContracts() {
	e.t.Helper()
	yamlOut := e.callOK("export_declarative_config", map[string]any{"format": "yaml", "sections": "transport_rules"})
	if !strings.Contains(yamlOut, "apiVersion: hermex.io/v1") {
		e.t.Fatalf("export_declarative_config missing apiVersion: %s", yamlOut)
	}
	manifest := "apiVersion: hermex.io/v1\nkind: DeclarativeConfig\ntransport_rules:\n  - name: gitops-contract\n    scope_type: global\n    priority: 50\n    enabled: true\n    direction: inbound\n"
	if valRaw := e.callOK("validate_declarative_config", map[string]any{"content": manifest}); !strings.Contains(valRaw, "true") {
		e.t.Fatalf("validate_declarative_config unexpected: %s", valRaw)
	}
	if diffRaw := e.callOK("diff_declarative_config", map[string]any{"content": manifest}); !strings.Contains(diffRaw, "gitops-contract") {
		e.t.Fatalf("diff_declarative_config missing rule: %s", diffRaw)
	}
	if applyRaw := e.callOK("apply_declarative_config", map[string]any{"content": manifest, "dry_run": true}); !strings.Contains(applyRaw, "dry_run") {
		e.t.Fatalf("apply_declarative_config dry_run unexpected: %s", applyRaw)
	}
	e.callOK("set_declarative_baseline", map[string]any{"content": manifest, "format": "yaml"})
	if baseRaw := e.callOK("show_declarative_baseline", nil); !strings.Contains(baseRaw, "gitops-contract") {
		e.t.Fatalf("show_declarative_baseline missing content: %s", baseRaw)
	}
	runsRaw := e.callOK("list_declarative_config_runs", map[string]any{"limit": 10})
	var runs []struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(runsRaw), &runs); err != nil || len(runs) == 0 {
		e.t.Fatalf("list_declarative_config_runs unexpected: %s err=%v", runsRaw, err)
	}
	if showRaw := e.callOK("show_declarative_config_run", map[string]any{"id": runs[0].ID}); !strings.Contains(showRaw, "diff_json") {
		e.t.Fatalf("show_declarative_config_run missing diff_json: %s", showRaw)
	}
}

func (e *contractEnv) exerciseDNSBLContracts() {
	e.t.Helper()
	settingsRaw := e.callOK("show_dnsbl_settings", nil)
	if !strings.Contains(settingsRaw, "interval_minutes") {
		e.t.Fatalf("show_dnsbl_settings missing interval_minutes: %s", settingsRaw)
	}
	e.callOK("set_dnsbl_settings", map[string]any{"interval_minutes": 20, "auto_pause_min_hits": 1, "verify_rfc5782": true})
	provID := unmarshalJSONID(e.t, e.callOK("create_dnsbl_provider", map[string]any{
		"zone": "contract-rbl.invalid", "name": "Contract RBL", "weight": 60, "enabled": false,
	}), "create_dnsbl_provider")
	if provRaw := e.callOK("list_dnsbl_providers", nil); !strings.Contains(provRaw, "contract-rbl.invalid") {
		e.t.Fatalf("list_dnsbl_providers missing created zone: %s", provRaw)
	}
	e.callOK("update_dnsbl_provider", map[string]any{"id": provID, "name": "Contract RBL Updated"})
	runID := unmarshalJSONID(e.t, e.callOK("run_dnsbl_sweep", map[string]any{"target_ip": "198.51.100.77", "auto_pause": false}), "run_dnsbl_sweep")
	if runsRaw := e.callOK("list_dnsbl_runs", map[string]any{"limit": 10}); !strings.Contains(runsRaw, "198.51.100.77") {
		e.t.Fatalf("list_dnsbl_runs missing target IP: %s", runsRaw)
	}
	if showRaw := e.callOK("show_dnsbl_run", map[string]any{"id": runID}); !strings.Contains(showRaw, "results_json") {
		e.t.Fatalf("show_dnsbl_run missing results_json: %s", showRaw)
	}
	if statusRaw := e.callOK("list_dnsbl_status", nil); !strings.Contains(statusRaw, "stats") {
		e.t.Fatalf("list_dnsbl_status missing stats: %s", statusRaw)
	}
	ipID := unmarshalJSONID(e.t, e.callOK("add_egress_ip", map[string]any{
		"pool_id":   e.ensureContractPoolForDNSBL(),
		"ip":        "198.51.100.78",
		"helo_name": "mta78.contract.test",
	}), "add_egress_ip for dnsbl")
	if chkRaw := e.callOK("check_egress_dnsbl", map[string]any{"id": ipID}); !strings.Contains(chkRaw, "198.51.100.78") {
		e.t.Fatalf("check_egress_dnsbl missing ip: %s", chkRaw)
	}
	e.callOK("delete_egress_ip", map[string]any{"id": ipID})
	e.callOK("delete_dnsbl_provider", map[string]any{"id": provID})
}

func (e *contractEnv) ensureContractPoolForDNSBL() int64 {
	e.t.Helper()
	return unmarshalJSONID(e.t, e.callOK("create_egress_pool", map[string]any{
		"name": "dnsbl-contract-pool", "description": "DNSBL contract", "enabled": true,
	}), "create_egress_pool for dnsbl")
}

func (e *contractEnv) exerciseEgressAssignmentsAndSPF(poolID, ipID int64) {
	e.t.Helper()
	orgID := unmarshalJSONID(e.t, e.callOK("create_org", map[string]any{"name": "EgressContractOrg"}), "create_org for egress")
	e.callOK("set_org_egress_pool", map[string]any{"org_id": orgID, "pool_id": poolID})
	e.callOK("set_domain_egress_pool", map[string]any{"domain": "contract.test", "pool_id": poolID})
	dnsRaw := e.callOK("dns_records", map[string]any{"domain": "contract.test"})
	if !strings.Contains(dnsRaw, "ip4:198.51.100.77") {
		e.t.Fatalf("dns_records missing assigned egress SPF ip4: %s", dnsRaw)
	}
	e.callOK("set_domain_egress_pool", map[string]any{"domain": "contract.test", "pool_id": 0})
	e.callOK("set_org_egress_pool", map[string]any{"org_id": orgID, "pool_id": 0})
	e.callOK("delete_org", map[string]any{"id": orgID})
	e.callOK("delete_egress_ip", map[string]any{"id": ipID})
	e.callOK("delete_egress_pool", map[string]any{"id": poolID})
}

func (e *contractEnv) verifySizeLimitsContract() {
	e.t.Helper()
	e.callOK("set_size_limits", map[string]any{"settings": map[string]any{
		"imap_command_line_bytes":          8192,
		"dav_max_attachment_bytes":         10485760,
		"dav_max_attachments_per_resource": 12,
		"imap_literal_plus":                true,
		"imap_message_limit":               1200,
	}})
	sl, found, err := e.dir.GetSizeLimits()
	if err != nil || !found || !sl.IMAPLiteralPlus || sl.IMAPMessageLimit != 1200 {
		e.t.Fatalf("set_size_limits imap_literal_plus/imap_message_limit mismatch: found=%v err=%v sl=%+v", found, err, sl)
	}
}

func (e *contractEnv) runSystemLimitsTLSAndReportContracts() {
	e.t.Helper()
	e.callOK("set_autoreply_settings", map[string]any{"settings": map[string]any{"subject_prefix": "Auto:"}})
	e.callOK("set_relay_settings", map[string]any{"settings": map[string]any{
		"backoff_seconds": 300, "max_attempts": 10, "dsn_delay_seconds": 3600,
		"future_release_enabled": false, "deliverby_min_seconds": 120, "smtp_mail_max": 50,
	}})
	rs, found, err := e.dir.GetRelaySettings()
	if err != nil || !found || rs.BackoffSeconds != 300 || rs.MaxAttempts != 10 || rs.DSNDelaySeconds != 3600 || rs.IsFutureReleaseEnabled() || rs.DeliverByMinSeconds != 120 || rs.SMTPMailMax != 50 {
		e.t.Fatalf("set_relay_settings snake_case mismatch: found=%v err=%v rs=%+v", found, err, rs)
	}
	e.callOK("set_digest_settings", map[string]any{"settings": map[string]any{"enabled": true, "interval_hours": 24, "base_url": "https://mail.contract.test"}})
	e.callOK("set_conn_limits", map[string]any{"settings": map[string]any{"enabled": true, "max_total": 200, "max_per_client": 50}})
	e.callOK("set_http_limits", map[string]any{"settings": map[string]any{"enabled": true, "burst": 300, "window_seconds": 60}})
	e.callOK("set_login_lockout", map[string]any{"settings": map[string]any{"max_fails": 5, "window_seconds": 300, "lockout_seconds": 900}})
	e.callOK("set_password_policy", map[string]any{"settings": map[string]any{"min_length": 10}})
	e.callOK("set_fetch_policy", map[string]any{"settings": map[string]any{"allow_internal_sources": false}})
	e.verifySizeLimitsContract()
	e.callOK("set_sieve_settings", map[string]any{"settings": map[string]any{
		"rule_mode":                "rules_first",
		"max_scripts":              30,
		"min_vacation_seconds":     30,
		"max_vacation_seconds":     86400,
		"default_imapsieve_script": "common",
	}})
	e.callOK("set_sieve_global_script", map[string]any{"domain_id": 0, "name": "common", "script": `require ["fileinto"]; fileinto "Archive";`})
	listGlobal := e.callOK("list_sieve_global_scripts", nil)
	if !strings.Contains(listGlobal, "common") {
		e.t.Fatalf("list_sieve_global_scripts missing common: %s", listGlobal)
	}
	e.callOK("delete_sieve_global_script", map[string]any{"domain_id": 0, "name": "common"})
	e.callOK("set_jmap_settings", map[string]any{"settings": map[string]any{
		"max_request_bytes":       20971520,
		"max_concurrent_requests": 8,
		"push_enabled":            false,
		"websocket_enabled":       true,
		"max_size_blob_set":       67108864,
		"max_push_subscriptions":  24,
	}})
	e.callOK("set_log_retention", map[string]any{"settings": map[string]any{"days": 14}})
	e.callOK("set_log_spill", map[string]any{"settings": map[string]any{"limit_mb": 64}})
	e.callOK("set_dumpster_retention", map[string]any{"settings": map[string]any{"retention_days": 30}})
	e.callOK("set_spam_retention", map[string]any{"settings": map[string]any{"retain": 500}})
	e.callOK("set_mail_report_retention", map[string]any{"settings": map[string]any{"aggregate_days": 30, "failure_days": 14}})
	e.callOK("set_dmarc_sending", map[string]any{"settings": map[string]any{"enabled": true}})
	e.callOK("set_tlsrpt_sending", map[string]any{"settings": map[string]any{"enabled": false}})
	e.callOK("set_tlsrpt_sending", map[string]any{"settings": map[string]any{"enabled": true}})
	e.callOK("set_default_syncpolicy", map[string]any{
		"settings": map[string]any{
			"DevicePasswordEnabled":                1,
			easpolicy.FieldApprovedApplicationList: []string{"a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"},
		},
	})
	e.callOK("set_defaults", map[string]any{"settings": map[string]any{"domain": map[string]any{"maxUser": 50}}})

	certPEM, keyPEM := generateTestCertPEM(e.t)
	e.callOK("upload_tls_cert", map[string]any{"name": "contract-cert", "cert": certPEM, "key": keyPEM})
	e.callOK("list_tls_certs", nil)
	e.callOK("delete_tls_cert", map[string]any{"name": "contract-cert"})
	e.runTLSModeAndBIMIRootContracts()
	callMustFail(e.t, e.sess, "set_mtasts", map[string]any{"enabled": true, "mode": "enforce", "max_age": 86400})
	e.callOK("set_mtasts", map[string]any{"enabled": true, "mode": "enforce", "max_age": 86400, "confirm_enforce": true})
	e.callOK("set_mtasts", map[string]any{"enabled": true, "mode": "testing", "max_age": 86400})

	sysRaw := e.callOK("show_system_settings", nil)
	assertJSONHasKeys(e.t, "show_system_settings", sysRaw, "antispam", "relay", "mtasts", "tls_settings", "dkim_rotation_defaults", "create_defaults", "sieve_settings", "jmap_settings", "irm_settings", "item_version_settings", "user_mcp_settings", "jit_access_settings", "security_center_settings", "migration_settings", "calendar_sharing", "unsubscribe_settings", "rss_settings", "team_ooo_settings", "kanban_settings", "privacy_proxy_settings", "document_preview_settings", "recurring_mail_settings", "structured_card_settings", "meeting_poll_settings", "masked_email_settings", "tlsrpt_sending")
	e.runIRMToolContracts()
	e.runItemVersioningToolContracts()
	e.runUserMCPGovernanceToolContracts()
	e.runJITAccessToolContracts()
	e.runSecurityCenterToolContracts()

	e.assertMailReportKind("dmarc")
	e.assertMailReportKind("tlsrpt")
	e.assertMailFailureReport()
}

func (e *contractEnv) runTLSModeAndBIMIRootContracts() {
	e.t.Helper()
	e.callOK("set_tls_mode", map[string]any{"mode": "manual", "smime_cipher": "aes-256-cbc"})
	tlsSt, tlsFound, tlsErr := e.dir.GetTLSSettings()
	if tlsErr != nil || !tlsFound || tlsSt.SMIMECipher != directory.SMIMECipherAES256CBC {
		e.t.Fatalf("set_tls_mode smime_cipher mismatch: (%+v, found=%v, err=%v)", tlsSt, tlsFound, tlsErr)
	}
	bimiRaw := e.callOK("add_bimi_root", map[string]any{"label": "Contract BIMI CA", "cert_pem": testBIMIRootPEM(e.t, "Contract BIMI CA", true)})
	bimiID := unmarshalJSONID(e.t, bimiRaw, "add_bimi_root")
	bimiList := e.callOK("list_bimi_roots", nil)
	if !strings.Contains(bimiList, "Contract BIMI CA") {
		e.t.Fatalf("list_bimi_roots missing entry: %s", bimiList)
	}
	e.callOK("delete_bimi_root", map[string]any{"id": bimiID})
	e.callOK("set_tls_acme", map[string]any{
		"mode": "acme", "acme_email": "ops@contract.test", "acme_agreed": true,
		"acme_challenge": "dns-01", "acme_wildcard": true,
	})
	e.callOK("show_tls_settings", nil)
	e.callOK("reconcile_tls_acme", nil)
	e.callOK("show_transport_security", nil)
	e.callOK("set_transport_security", map[string]any{"http3_enabled": true, "ech_enabled": true, "ech_public_name": "mail.contract.test", "csp_report_enabled": true, "nel_enabled": true})
	echRaw := e.callOK("rotate_ech_key", map[string]any{"public_name": "mail.contract.test"})
	echID := unmarshalJSONID(e.t, echRaw, "rotate_ech_key")
	e.callOK("list_ech_keys", nil)
	e.callOK("delete_ech_key", map[string]any{"id": echID})
	e.callOK("list_browser_reports", map[string]any{"kind": "csp", "limit": 10})
	e.callOK("summarize_browser_reports", map[string]any{"hours": 24})
	e.callOK("prune_browser_reports", map[string]any{"days": 30})

	provRaw := e.callOK("create_acme_dns_provider", map[string]any{
		"name":            "contract-cf",
		"provider":        "cloudflare",
		"is_default":      true,
		"domain_patterns": []string{"*.contract.test"},
		"credentials":     map[string]string{"api_token": "contract-secret-token"},
	})
	if strings.Contains(provRaw, "contract-secret-token") {
		e.t.Fatalf("create_acme_dns_provider leaked secret: %s", provRaw)
	}
	provID := unmarshalJSONID(e.t, provRaw, "create_acme_dns_provider")
	e.callOK("list_acme_dns_providers", nil)
	e.callOK("show_acme_dns_provider", map[string]any{"id": provID})
	e.callOK("update_acme_dns_provider", map[string]any{"id": provID, "ttl_seconds": 60})
	e.callOK("set_domain_acme_dns", map[string]any{"domain_id": e.dom1ID, "acme_dns_provider_id": provID, "acme_wildcard": true})
	e.callOK("delete_acme_dns_provider", map[string]any{"id": provID})
	e.runACMEDNSWebhookTestContract()
}

func (e *contractEnv) runACMEDNSWebhookTestContract() {
	e.t.Helper()
	wh := newMockACMEVerifyServer(e.t)
	defer wh.Close()
	raw := e.callOK("create_acme_dns_provider", map[string]any{
		"name":        "contract-wh",
		"provider":    "webhook",
		"config":      map[string]string{"endpoint": wh.URL, "allow_internal": "true"},
		"credentials": map[string]string{"bearer_token": "contract-wh-secret"},
	})
	whID := unmarshalJSONID(e.t, raw, "create_acme_dns_provider webhook")
	res := e.callOK("test_acme_dns_provider", map[string]any{"id": whID})
	if !strings.Contains(res, `"ok":true`) {
		e.t.Fatalf("expected test_acme_dns_provider ok:true, got %s", res)
	}
	e.callOK("delete_acme_dns_provider", map[string]any{"id": whID})
}

func (e *contractEnv) runDKIMRotationContracts() {
	e.t.Helper()
	e.callOK("show_dkim_mode", map[string]any{"domain": "contract.test"})
	e.callOK("set_dkim_mode", map[string]any{"domain": "contract.test", "signing_mode": "dual"})
	e.callOK("show_dkim_rotation_defaults", nil)
	e.callOK("set_dkim_rotation_defaults", map[string]any{
		"enabled": true, "interval_days": 60, "grace_period_days": 14, "key_type": "dual",
	})
	e.callOK("show_dkim_rotation", map[string]any{"domain": "contract.test"})
	e.callOK("set_dkim_rotation", map[string]any{
		"domain": "contract.test", "auto_publish_dns": false,
	})
	rotRaw := e.callOK("rotate_dkim", map[string]any{"domain": "contract.test"})
	var rotOut struct {
		StagedSelector  string   `json:"staged_selector"`
		StagedSelectors []string `json:"staged_selectors"`
	}
	if err := json.Unmarshal([]byte(rotRaw), &rotOut); err != nil || rotOut.StagedSelector == "" || len(rotOut.StagedSelectors) != 2 {
		e.t.Fatalf("rotate_dkim did not return 2 dual staged_selectors: %s (err=%v)", rotRaw, err)
	}
	for _, sel := range rotOut.StagedSelectors {
		e.callOK("retire_dkim", map[string]any{"domain": "contract.test", "selector": sel})
	}
	e.callOK("set_dkim_rotation", map[string]any{"domain": "contract.test", "reset": true})
	e.callOK("set_dkim_rotation_defaults", map[string]any{"enabled": false, "interval_days": 90, "key_type": "rsa"})
}

type contractModExecutor struct {
	dir *directory.SQLDirectory
}

func (c contractModExecutor) Approve(id int64, actor, reason string) error {
	won, err := c.dir.DecideModeration(id, directory.ModStatusPending, directory.ModStatusApproved, actor, reason, time.Now().Unix())
	if err != nil {
		return err
	}
	if !won {
		return fmt.Errorf("moderation item %d not pending", id)
	}
	return nil
}

func (c contractModExecutor) Reject(id int64, actor, reason string) error {
	won, err := c.dir.DecideModeration(id, directory.ModStatusPending, directory.ModStatusRejected, actor, reason, time.Now().Unix())
	if err != nil {
		return err
	}
	if !won {
		return fmt.Errorf("moderation item %d not pending", id)
	}
	return nil
}

func (c contractModExecutor) Preview(id int64) (string, error) {
	return "From: alice@contract.test\r\nSubject: ModTest\r\n\r\ncontract preview", nil
}

func (e *contractEnv) runTransportToolContracts() {
	e.t.Helper()
	created := e.callOK("create_transport_rule", map[string]any{
		"name": "Contract Block", "scope_type": "domain", "scope_id": e.dom1ID,
		"priority": 10, "direction": "outbound",
		"conditions": map[string]any{"subject_contains": []string{"BAD"}},
		"actions":    map[string]any{"block": true, "reject_reason": "blocked"},
	})
	ruleID := unmarshalJSONID(e.t, created, "create_transport_rule")
	e.callOK("list_transport_rules", nil)
	e.callOK("show_transport_rule", map[string]any{"id": ruleID})
	e.callOK("update_transport_rule", map[string]any{"id": ruleID, "settings": map[string]any{"priority": 25, "enabled": false}})
	e.callOK("delete_transport_rule", map[string]any{"id": ruleID})
	e.runDisclaimerToolContract()

	modID1, err := e.dir.EnqueueModeration(directory.ModerationEntry{
		RuleID: ruleID, RuleName: "Hold 1", ScopeType: directory.RuleScopeDomain, ScopeID: e.dom1ID,
		DomainID: e.dom1ID, Direction: directory.RuleDirOutbound, MailFrom: "alice@contract.test",
		Recipients: []string{"ext@far.test"}, Subject: "Hold 1", CreatedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 3600,
	})
	if err != nil {
		e.t.Fatalf("EnqueueModeration 1: %v", err)
	}
	modID2, err := e.dir.EnqueueModeration(directory.ModerationEntry{
		RuleID: ruleID, RuleName: "Hold 2", ScopeType: directory.RuleScopeDomain, ScopeID: e.dom1ID,
		DomainID: e.dom1ID, Direction: directory.RuleDirOutbound, MailFrom: "alice@contract.test",
		Recipients: []string{"ext2@far.test"}, Subject: "Hold 2", CreatedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 3600,
	})
	if err != nil {
		e.t.Fatalf("EnqueueModeration 2: %v", err)
	}

	e.callOK("list_moderation", map[string]any{"status": "pending"})
	e.callOK("show_moderation", map[string]any{"id": modID1})
	e.callOK("approve_moderation", map[string]any{"id": modID1, "reason": "ok"})
	e.callOK("reject_moderation", map[string]any{"id": modID2, "reason": "policy"})
	e.callOK("show_moderation_settings", nil)
	e.callOK("set_moderation_settings", map[string]any{"default_expire_hours": 72})
}

func (e *contractEnv) runComplianceToolContracts() {
	e.t.Helper()
	jCreated := e.callOK("create_journal_rule", map[string]any{
		"name":          "Contract Journal",
		"scope_type":    "domain",
		"scope_id":      e.dom1ID,
		"journal_email": "sys@contract.test",
		"journal_scope": "all",
	})
	jID := unmarshalJSONID(e.t, jCreated, "create_journal_rule")
	e.callOK("list_journal_rules", nil)
	e.callOK("show_journal_rule", map[string]any{"id": jID})
	e.callOK("update_journal_rule", map[string]any{
		"id":       jID,
		"settings": map[string]any{"enabled": false, "journal_scope": "external"},
	})
	e.callOK("delete_journal_rule", map[string]any{"id": jID})

	dlpCreated := e.callOK("create_dlp_rule", map[string]any{
		"name":       "Contract DLP",
		"scope_type": "domain",
		"scope_id":   e.dom1ID,
		"direction":  "outbound",
		"action":     "warn",
		"detectors": map[string]any{
			"builtin": []string{"credit_card"},
		},
	})
	dlpID := unmarshalJSONID(e.t, dlpCreated, "create_dlp_rule")
	e.callOK("list_dlp_rules", nil)
	e.callOK("show_dlp_rule", map[string]any{"id": dlpID})
	e.callOK("update_dlp_rule", map[string]any{
		"id":       dlpID,
		"settings": map[string]any{"enabled": false},
	})
	e.callOK("test_dlp", map[string]any{
		"sender":     "alice@contract.test",
		"recipients": []string{"ext@partner.test"},
		"subject":    "Dry Run",
		"body":       "Hello",
	})
	incID, iErr := e.dir.RecordDLPIncident(directory.DLPIncident{
		RuleID:    dlpID,
		RuleName:  "Contract DLP",
		ScopeType: directory.RuleScopeDomain,
		ScopeID:   e.dom1ID,
		DomainID:  e.dom1ID,
		Direction: directory.RuleDirOutbound,
		Action:    directory.DLPActionWarn,
		Sender:    "alice@contract.test",
		Recipients: []string{
			"ext@partner.test",
		},
		Subject: "Test",
		Matches: []directory.DLPIncidentMatch{
			{Type: directory.DLPDetectorCreditCard, Source: "body", MaskedPreview: "4111 **** **** 1111", Count: 1},
		},
		TotalMatches: 1,
		CreatedAt:    time.Now().Add(-48 * time.Hour).Unix(),
	})
	if iErr != nil {
		e.t.Fatalf("RecordDLPIncident: %v", iErr)
	}
	e.callOK("list_dlp_incidents", nil)
	e.callOK("show_dlp_incident", map[string]any{"id": incID})
	e.callOK("purge_dlp_incidents", map[string]any{"days": 1})
	e.callOK("delete_dlp_rule", map[string]any{"id": dlpID})

	e.callOK("set_oab_settings", map[string]any{
		"enabled":         true,
		"refresh_minutes": 30,
		"diff_retention":  5,
	})
	e.callOK("rebuild_oab", map[string]any{"force": true})
	oabOut := e.callOK("oab_status", map[string]any{"scope_type": "domain", "scope_id": e.dom1ID})
	if !strings.Contains(oabOut, "oab_guid") || !strings.Contains(oabOut, "/oab/") {
		e.t.Fatalf("oab_status missing expected fields: %s", oabOut)
	}

	// Seed a held deleted message inside alice@contract.test so list_held_items & export_held_item verify real payloads.
	st, err := objectstore.OpenExisting(e.aliceDir)
	if err != nil {
		e.t.Fatalf("open alice store for ediscovery: %v", err)
	}
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: bob@contract.test\r\nTo: alice@contract.test\r\nSubject: Contract Evidence\r\n\r\nevidence body\r\n"), time.Now(), 0)
	if err != nil {
		e.t.Fatalf("append alice msg: %v", err)
	}
	if err := st.SoftDeleteMessage(int64(mapi.PrivateFIDInbox), info.UID); err != nil {
		e.t.Fatalf("soft delete alice msg: %v", err)
	}
	closeCloser(e.t, "alice store", st)

	hCreated := e.callOK("create_litigation_hold", map[string]any{
		"target_type":  "user",
		"target_label": "alice@contract.test",
		"reason":       "Contract matter",
	})
	hID := unmarshalJSONID(e.t, hCreated, "create_litigation_hold")
	e.callOK("list_litigation_holds", nil)
	e.callOK("show_litigation_hold", map[string]any{"id": hID})
	e.callOK("check_litigation_hold", map[string]any{"email": "alice@contract.test"})
	e.callOK("list_held_items", map[string]any{"email": "alice@contract.test"})
	exported := e.callOK("export_held_item", map[string]any{"email": "alice@contract.test", "message_id": info.ID})
	if !strings.Contains(exported, "Subject: Contract Evidence") {
		e.t.Errorf("export_held_item missing subject: %s", exported)
	}
	disabled := false
	e.callOK("update_litigation_hold", map[string]any{"id": hID, "enabled": disabled, "reason": "Closed"})
	e.callOK("delete_litigation_hold", map[string]any{"id": hID})
	e.runRuleConverterToolContracts()
}

func (e *contractEnv) runRuleConverterToolContracts() {
	e.t.Helper()
	sieveConvOut := e.callOK("convert_sieve_to_rules", map[string]any{
		"email":   "alice@contract.test",
		"script":  `require ["fileinto"]; if header :contains "Subject" "MCPConv" { fileinto "Archive"; stop; }`,
		"mode":    "replace",
		"dry_run": false,
	})
	if !strings.Contains(sieveConvOut, "MCPConv") && !strings.Contains(sieveConvOut, `"ruleCount":1`) {
		e.t.Errorf("unexpected convert_sieve_to_rules output: %s", sieveConvOut)
	}
	rulesConvOut := e.callOK("convert_rules_to_sieve", map[string]any{
		"email":   "alice@contract.test",
		"dry_run": true,
	})
	if !strings.Contains(rulesConvOut, "fileinto") {
		e.t.Errorf("unexpected convert_rules_to_sieve output: %s", rulesConvOut)
	}
}

func (e *contractEnv) runEDiscoveryToolContracts() {
	e.t.Helper()
	st, err := objectstore.OpenExisting(e.aliceDir)
	if err != nil {
		e.t.Fatalf("open alice store for multi-mailbox ediscovery: %v", err)
	}
	msgInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox),
		[]byte("From: cfo@contract.test\r\nTo: alice@contract.test\r\nSubject: Helios MCP Matter\r\n\r\nContractual clause alpha.\r\n"),
		time.Now(), 0)
	if err != nil {
		e.t.Fatalf("append ediscovery contract msg: %v", err)
	}
	closeCloser(e.t, "alice store", st)

	caseID := unmarshalJSONID(e.t, e.callOK("create_ediscovery_case", map[string]any{
		"name": "Contract Matter", "case_number": "CM-01", "description": "MCP contract",
	}), "create_ediscovery_case")
	e.callOK("list_ediscovery_cases", nil)
	e.callOK("show_ediscovery_case", map[string]any{"id": caseID})
	e.callOK("update_ediscovery_case", map[string]any{"id": caseID, "name": "Contract Matter v2", "case_number": "CM-01"})
	e.callOK("set_ediscovery_case_status", map[string]any{"id": caseID, "status": directory.EDiscoveryCaseClosed})
	e.callOK("set_ediscovery_case_status", map[string]any{"id": caseID, "status": directory.EDiscoveryCaseActive})

	custID := unmarshalJSONID(e.t, e.callOK("add_ediscovery_custodian", map[string]any{
		"case_id": caseID, "target_type": "user", "target_label": "alice@contract.test",
	}), "add_ediscovery_custodian")
	e.callOK("list_ediscovery_custodians", map[string]any{"case_id": caseID})

	holdID := unmarshalJSONID(e.t, e.callOK("create_ediscovery_hold", map[string]any{
		"case_id": caseID, "name": "Contract In-Place Hold", "query": "Helios",
		"targets": []map[string]any{{"target_type": "user", "target_label": "alice@contract.test"}},
	}), "create_ediscovery_hold")
	e.callOK("list_ediscovery_holds", map[string]any{"case_id": caseID})
	e.callOK("update_ediscovery_hold", map[string]any{
		"id": holdID, "name": "Contract In-Place Hold v2", "query": "Helios", "enabled": true,
	})
	e.callOK("validate_kql", map[string]any{"query": "Helios AND alpha"})

	searchID := unmarshalJSONID(e.t, e.callOK("create_ediscovery_search", map[string]any{
		"case_id": caseID, "name": "Contract Search", "query": "Helios",
		"scope_type": "custodians", "include_recoverable": true, "include_versions": true, "deduplicate": true,
	}), "create_ediscovery_search")
	mgr := ediscovery.NewManager(e.dir, e.paths, nil, 0, nil)
	if !mgr.ProcessOneSearch(context.Background()) {
		e.t.Fatal("expected ediscovery search job claimed")
	}
	e.callOK("list_ediscovery_searches", map[string]any{"case_id": caseID})
	e.callOK("show_ediscovery_search", map[string]any{"id": searchID})
	preview := e.callOK("preview_ediscovery_item", map[string]any{
		"search_id": searchID, "mailbox": "alice@contract.test", "message_id": msgInfo.ID,
	})
	if !strings.Contains(preview, "Contractual clause alpha.") {
		e.t.Errorf("preview_ediscovery_item missing payload: %s", preview)
	}

	expID := unmarshalJSONID(e.t, e.callOK("create_ediscovery_export", map[string]any{
		"case_id": caseID, "search_id": searchID, "name": "Contract Bundle", "format": "zip_eml", "deduplicate": true,
	}), "create_ediscovery_export")
	if !mgr.ProcessOneExport(context.Background()) {
		e.t.Fatal("expected ediscovery export job claimed")
	}
	e.callOK("list_ediscovery_exports", map[string]any{"case_id": caseID})
	e.callOK("show_ediscovery_export", map[string]any{"id": expID})
	e.callOK("show_ediscovery_export_manifest", map[string]any{"id": expID})

	e.callOK("run_ediscovery_search", map[string]any{"id": searchID})
	e.callOK("cancel_ediscovery_search", map[string]any{"id": searchID})
	e.callOK("show_ediscovery_settings", nil)
	e.callOK("set_ediscovery_settings", map[string]any{
		"export_ttl_hours": 72, "max_concurrent_jobs": 2, "max_export_size_mb": 1024,
		"default_pst_split_mb": 512, "max_search_mailboxes": 100,
	})

	e.callOK("delete_ediscovery_export", map[string]any{"id": expID})
	e.callOK("delete_ediscovery_search", map[string]any{"id": searchID})
	e.callOK("delete_ediscovery_hold", map[string]any{"id": holdID})
	e.callOK("remove_ediscovery_custodian", map[string]any{"case_id": caseID, "custodian_id": custID})
	e.callOK("delete_ediscovery_case", map[string]any{"id": caseID})
}

func (e *contractEnv) runMRMAndArchiveToolContracts() {
	e.t.Helper()
	tagRaw := e.callOK("create_retention_tag", map[string]any{
		"name": "Contract MRM 90d", "tag_type": directory.RetentionTagPersonal,
		"retention_days": 90, "action": directory.RetentionActionMoveToArchive,
	})
	tagID := unmarshalJSONID(e.t, tagRaw, "create_retention_tag")
	e.callOK("list_retention_tags", nil)
	e.callOK("update_retention_tag", map[string]any{"id": tagID, "settings": map[string]any{"retention_days": 120}})

	polRaw := e.callOK("create_retention_policy", map[string]any{
		"name": "Contract MRM Policy", "tag_ids": []int64{tagID},
	})
	polID := unmarshalJSONID(e.t, polRaw, "create_retention_policy")
	e.callOK("list_retention_policies", nil)
	e.callOK("show_retention_policy", map[string]any{"id": polID})
	e.callOK("update_retention_policy", map[string]any{"id": polID, "settings": map[string]any{"description": "updated"}})
	e.callOK("set_domain_retention_policy", map[string]any{"domain": "contract.test", "retention_policy_id": polID})
	e.callOK("set_user_retention", map[string]any{
		"email": "alice@contract.test", "retention_policy_id": polID, "retention_hold": true, "retention_hold_comment": "hold",
	})
	e.callOK("show_user_retention", map[string]any{"email": "alice@contract.test"})

	e.callOK("enable_user_archive", map[string]any{"email": "alice@contract.test", "quota_kb": 102400})
	e.callOK("show_user_archive", map[string]any{"email": "alice@contract.test"})
	e.callOK("update_user_archive", map[string]any{"email": "alice@contract.test", "display_name": "Contract Archive", "quota_kb": 204800})
	e.callOK("disable_user_archive", map[string]any{"email": "alice@contract.test"})
	e.callOK("purge_user_archive", map[string]any{"email": "alice@contract.test"})

	e.callOK("show_mrm_settings", nil)
	e.callOK("set_mrm_settings", map[string]any{"enabled": true, "interval_minutes": 30, "batch_size": 250, "dry_run": true})
	e.callOK("run_mrm", map[string]any{"dry_run": true})
	e.callOK("list_mrm_runs", map[string]any{"limit": 10})

	e.callOK("set_user_retention", map[string]any{"email": "alice@contract.test", "retention_hold": false})
	e.callOK("set_domain_retention_policy", map[string]any{"domain": "contract.test"})
	e.callOK("delete_retention_policy", map[string]any{"id": polID})
	e.callOK("delete_retention_tag", map[string]any{"id": tagID})
}

func (e *contractEnv) runDisclaimerToolContract() {
	e.t.Helper()
	callMustFailContaining(e.t, e.sess, "create_transport_rule", map[string]any{
		"name": "Bad Disclaimer", "scope_type": "domain", "scope_id": e.dom1ID,
		"actions": map[string]any{"disclaimer": map[string]any{"html": "<script>alert(1)</script>"}},
	}, "script")
	created := e.callOK("create_transport_rule", map[string]any{
		"name": "Contract Disclaimer", "scope_type": "domain", "scope_id": e.dom1ID,
		"priority": 12, "direction": "outbound",
		"actions": map[string]any{
			"disclaimer": map[string]any{
				"location":        "append",
				"html":            "<p>Legal {name}</p>",
				"fallback_action": "wrap",
			},
		},
	})
	discID := unmarshalJSONID(e.t, created, "create_transport_rule disclaimer")
	shown := e.callOK("show_transport_rule", map[string]any{"id": discID})
	if !strings.Contains(shown, `"fallback_action":"wrap"`) || !strings.Contains(shown, `Legal {name}`) {
		e.t.Errorf("show_transport_rule missing disclaimer payload: %s", shown)
	}
	e.callOK("update_transport_rule", map[string]any{
		"id": discID,
		"settings": map[string]any{
			"actions": map[string]any{
				"disclaimer": map[string]any{
					"location":        "prepend",
					"html":            "<p>Updated {company}</p>",
					"fallback_action": "ignore",
				},
			},
		},
	})
	e.callOK("delete_transport_rule", map[string]any{"id": discID})
}

func (e *contractEnv) assertMailReportKind(kind string) {
	e.t.Helper()
	raw := e.callOK("list_mail_reports", map[string]any{"kind": kind})
	var reps []directory.ReportListing
	if err := json.Unmarshal([]byte(raw), &reps); err != nil || len(reps) == 0 || reps[0].ID == 0 {
		e.t.Fatalf("list_mail_reports(%s) unexpected: err=%v body=%s", kind, err, raw)
	}
	e.callOK("show_mail_report", map[string]any{"kind": kind, "id": reps[0].ID})
}

func (e *contractEnv) assertMailFailureReport() {
	e.t.Helper()
	raw := e.callOK("list_mail_reports", map[string]any{"kind": "failure"})
	var fails []directory.DMARCFailure
	if err := json.Unmarshal([]byte(raw), &fails); err != nil || len(fails) == 0 || fails[0].ID == 0 {
		e.t.Fatalf("list_mail_reports(failure) unexpected: err=%v body=%s", err, raw)
	}
	e.callOK("show_mail_report", map[string]any{"kind": "failure", "id": fails[0].ID})
}

func (e *contractEnv) runOpsToolContracts() {
	e.t.Helper()
	htID := unmarshalJSONID(e.t, e.callOK("add_health_target", map[string]any{"name": "mta", "url": "http://127.0.0.1:9999/healthz"}), "add_health_target")
	e.callOK("list_health_targets", nil)
	e.callOK("delete_health_target", map[string]any{"id": htID})

	mqRaw := e.callOK("mailq", nil)
	var qItems []relay.QueueEntry
	if err := json.Unmarshal([]byte(mqRaw), &qItems); err != nil || len(qItems) < 2 {
		e.t.Fatalf("mailq unexpected: err=%v body=%s", err, mqRaw)
	}
	e.callOK("mailq_summary", nil)
	e.callOK("reprioritize_queue_item", map[string]any{"id": fmt.Sprintf("%d", qItems[0].RecipientID), "priority": 6})
	e.callOK("mailq", map[string]any{"lane": "high"})
	e.callOK("flush_queue", map[string]any{"id": fmt.Sprintf("%d", qItems[0].RecipientID)})
	e.callOK("delete_queue_item", map[string]any{"id": fmt.Sprintf("%d", qItems[1].RecipientID)})

	e.runSafetyNetContracts()
	e.runSieveExtListContracts()

	e.callOK("status", nil)
	e.callOK("list_all_devices", nil)
	e.callOK("list_device_inventory", nil)
	invCSV := e.callOK("export_device_inventory", map[string]any{"format": "csv"})
	if !strings.Contains(invCSV, "policy_compliance") {
		e.t.Fatalf("export_device_inventory csv unexpected: %s", invCSV)
	}
	e.callOK("taskq_status", nil)
	e.callOK("tail_logs", map[string]any{"subsystem": "admin", "limit": 10})
	e.callOK("list_mailbox_failures", nil)

	e.assertTokenLifecycle()

	e.callOK("ensure_schema", nil)
	e.callOK("provision_mailboxes", nil)
	e.callOK("check_mailbox", map[string]any{"target": "alice@contract.test", "repair": false})
	e.callOK("sweep_content", map[string]any{"target": "alice@contract.test"})
	e.callOK("prune_eml", map[string]any{"target": "alice@contract.test", "days": 30})
	e.callOK("backfill_previews", map[string]any{"target": "alice@contract.test"})
	e.callOK("backfill_search", map[string]any{"target": "alice@contract.test", "rebuild": true})
	e.callOK("move_mail", map[string]any{"email": "alice@contract.test", "src_folder": "Inbox", "dst_folder": "Trash", "uids": []uint32{1}, "copy": true})
	e.callOK("backup_mail", map[string]any{"target": "alice@contract.test", "dest_dir": e.t.TempDir()})
	e.callOK("backup_db", map[string]any{"include_logs": false})
	e.callOK("run_doctor", map[string]any{"skip_dns": true, "skip_ntp": true})
	callMustFail(e.t, e.sess, "run_doctor", map[string]any{"timeout": 999})
	e.callOK("list_bench_runs", map[string]any{})
	callMustFail(e.t, e.sess, "run_bench", map[string]any{"workers": 99, "protocols": []string{"jmap"}, "http_url": "http://127.0.0.1:1", "user": "a", "password": "b"})
	e.assertBenchMCPContracts()
	e.assertAllOperatorHooksHit()
}

func (e *contractEnv) assertBenchMCPContracts() {
	e.t.Helper()
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jmap/session" {
			writeMust(e.t, w, `{"primaryAccounts":{"urn:ietf:params:jmap:mail":"a1"}}`)
			return
		}
		writeMust(e.t, w, `{"methodResponses":[]}`)
	}))
	defer mock.Close()
	raw := e.callOK("run_bench", map[string]any{
		"profile": "custom", "protocols": []string{"jmap"}, "workers": 1, "duration_sec": 1,
		"http_url": mock.URL, "user": "alice@contract.test", "password": "mcp-bench-secret",
	})
	if strings.Contains(raw, "mcp-bench-secret") {
		e.t.Fatalf("run_bench leaked password")
	}
	var resp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil || resp.ID <= 0 {
		e.t.Fatalf("decode run_bench resp: %v body=%s", err, raw)
	}
	e.callOK("show_bench_run", map[string]any{"id": resp.ID})
	e.callOK("delete_bench_run", map[string]any{"id": resp.ID})
}

func (e *contractEnv) runAuditToolContracts() {
	e.t.Helper()
	e.callOK("set_audit_retention", map[string]any{"retention_days": 120})
	first := e.assertMCPListAuditEvent()
	showRaw := e.callOK("show_audit_event", map[string]any{"id": first.ID})
	if !strings.Contains(showRaw, first.EventHash) {
		e.t.Fatalf("show_audit_event missing hash: %s", showRaw)
	}
	csvRaw := e.callOK("export_audit_events", map[string]any{"format": "csv", "source": "mcp", "limit": 5})
	if !strings.Contains(csvRaw, "auth_token_name") || !strings.Contains(csvRaw, first.AuthTokenName) {
		e.t.Fatalf("export_audit_events csv unexpected: %s", csvRaw)
	}
	verRaw := e.callOK("verify_audit_chain", nil)
	if !strings.Contains(verRaw, `"valid":true`) {
		e.t.Fatalf("verify_audit_chain failed: %s", verRaw)
	}
}

func (e *contractEnv) assertMCPListAuditEvent() directory.AuditEvent {
	e.t.Helper()
	listRaw := e.callOK("list_audit_events", map[string]any{"source": "mcp", "limit": 20})
	var listResp struct {
		Events []directory.AuditEvent `json:"events"`
		Total  int                    `json:"total"`
	}
	if err := json.Unmarshal([]byte(listRaw), &listResp); err != nil || listResp.Total == 0 || len(listResp.Events) == 0 {
		e.t.Fatalf("list_audit_events expected mcp events: err=%v body=%s", err, listRaw)
	}
	first := listResp.Events[0]
	if first.Source != directory.AuditSourceMCP || first.AuthTokenID <= 0 || first.AuthTokenName == "" || first.CorrelationID == "" {
		e.t.Fatalf("mcp audit correlation missing fields: %+v", first)
	}
	return first
}

func (e *contractEnv) runMigrationToolContracts() {
	e.t.Helper()
	e.callOK("set_migration_settings", map[string]any{"settings": map[string]any{"max_upload_bytes": 67108864, "max_concurrent_jobs": 2, "imap_batch_size": 40}})
	startRaw := e.callOK("start_imap_migration", map[string]any{
		"email": "alice@contract.test", "host": "imap.contract.test", "port": 993, "tls": "ssl",
		"username": "alice", "password": "secret", "dry_run": true,
	})
	var job struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(startRaw), &job); err != nil || job.ID <= 0 {
		e.t.Fatalf("start_imap_migration unexpected: err=%v body=%s", err, startRaw)
	}
	e.callOK("list_migrations", map[string]any{"limit": 10})
	e.callOK("show_migration", map[string]any{"id": job.ID})
	e.callOK("cancel_migration", map[string]any{"id": job.ID})
	e.callOK("resume_migration", map[string]any{"id": job.ID, "password": "secret2"})
	e.callOK("create_server", map[string]any{"id": 9, "name": "move-target", "internal_http_url": "https://pod9.internal:443", "enabled": true})
	mvRaw := e.callOK("move_mailbox", map[string]any{"email": "alice@contract.test", "target_node": 9, "keep_source": true})
	var mvJob struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(mvRaw), &mvJob); err != nil || mvJob.ID <= 0 {
		e.t.Fatalf("move_mailbox unexpected: err=%v body=%s", err, mvRaw)
	}
	e.callOK("cancel_migration", map[string]any{"id": mvJob.ID})
	e.callOK("delete_server", map[string]any{"id": 9})

	e.runArchiveToolContracts()

	contactsVCard := base64.StdEncoding.EncodeToString([]byte("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:MCP Contact\r\nEMAIL:mcp@contract.test\r\nEND:VCARD\r\n"))
	e.callOK("import_contacts", map[string]any{
		"email": "alice@contract.test", "data_base64": contactsVCard,
		"format": "vcf", "duplicate_policy": "skip", "dry_run": true,
	})
	contactsExpRaw := e.callOK("export_contacts", map[string]any{"email": "alice@contract.test", "format": "csv"})
	var contactsExp struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal([]byte(contactsExpRaw), &contactsExp); err != nil || contactsExp.Format != "csv" {
		e.t.Fatalf("export_contacts parse: err=%v body=%s", err, contactsExpRaw)
	}

	e.callOK("bulk_create_users", map[string]any{"csv": "email,password,display_name\nbulkc@contract.test,StrongPass123!,Bulk User\n", "dry_run": true})
	e.callOK("bulk_create_aliases", map[string]any{"csv": "alias,main\nbulka@contract.test,alice@contract.test\n", "dry_run": true})

	e.runCloudMigrationMCPContracts()
}

func (e *contractEnv) runArchiveToolContracts() {
	e.t.Helper()
	mboxRaw := e.callOK("export_mbox", map[string]any{"email": "alice@contract.test"})
	var mboxOut struct {
		DataBase64 string `json:"data_base64"`
	}
	if err := json.Unmarshal([]byte(mboxRaw), &mboxOut); err != nil {
		e.t.Fatalf("export_mbox parse: err=%v body=%s", err, mboxRaw)
	}
	e.callOK("import_mbox", map[string]any{"email": "alice@contract.test", "data_base64": mboxOut.DataBase64, "dry_run": true})

	pstRaw := e.callOK("export_pst", map[string]any{"email": "alice@contract.test"})
	var pstOut struct {
		DataBase64 string `json:"data_base64"`
	}
	if err := json.Unmarshal([]byte(pstRaw), &pstOut); err != nil || pstOut.DataBase64 == "" {
		e.t.Fatalf("export_pst parse: err=%v body=%s", err, pstRaw)
	}
	e.callOK("import_pst", map[string]any{"email": "alice@contract.test", "data_base64": pstOut.DataBase64, "dry_run": true})

	msgRaw := e.callOK("export_msg", map[string]any{"email": "alice@contract.test", "folder": "Inbox", "uid": 1})
	var msgOut struct {
		DataBase64 string `json:"data_base64"`
	}
	if err := json.Unmarshal([]byte(msgRaw), &msgOut); err != nil || msgOut.DataBase64 == "" {
		e.t.Fatalf("export_msg parse: err=%v body=%s", err, msgRaw)
	}
	e.callOK("import_msg", map[string]any{"email": "alice@contract.test", "data_base64": msgOut.DataBase64, "dry_run": true})
}

func (e *contractEnv) runCloudMigrationMCPContracts() {
	e.t.Helper()
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"access_token":"contract-oauth-tok","expires_in":3600}`)); err != nil {
			return
		}
	}))
	defer tokSrv.Close()
	e.withAllowInternalSources(func() {
		epID := e.contractMigrationEndpointLifecycle(tokSrv.URL)
		e.contractXOAUTH2AndSingleCloudJob(epID)
		e.contractCloudBatchMCP(epID)
		e.contractMigrationVerifyMCP()
		e.callOK("delete_migration_endpoint", map[string]any{"id": epID})
	})
}

func (e *contractEnv) contractMigrationVerifyMCP() {
	listRaw := e.callOK("list_migration_verifications", map[string]any{})
	if strings.TrimSpace(listRaw) != "[]" {
		e.t.Fatalf("list_migration_verifications expected [], got %s", listRaw)
	}
	callMustFail(e.t, e.sess, "verify_migration", map[string]any{
		"target_email": "alice@contract.test",
		"source_kind":  "exchange_ews",
	})
	callMustFail(e.t, e.sess, "show_migration_verification", map[string]any{"id": 0})
	callMustFail(e.t, e.sess, "delete_migration_verification", map[string]any{"id": 0})

	graphSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/mailFolders/delta") {
			if _, err := w.Write([]byte(`{"value":[{"id":"f1","displayName":"Inbox","wellKnownName":"inbox"}]}`)); err != nil {
				e.t.Logf("graph folders write: %v", err)
			}
			return
		}
		if _, err := w.Write([]byte(`{"value":[]}`)); err != nil {
			e.t.Logf("graph msgs write: %v", err)
		}
	}))
	defer graphSrv.Close()
	verRaw := e.callOK("verify_migration", map[string]any{
		"target_email": "alice@contract.test",
		"source_kind":  "m365_graph",
		"source_user":  "alice@old.test",
		"base_url":     graphSrv.URL,
		"access_token": "tok",
		"auth_mode":    "xoauth2",
	})
	var verResp struct {
		Verification struct {
			ID int64 `json:"id"`
		} `json:"verification"`
	}
	if err := json.Unmarshal([]byte(verRaw), &verResp); err != nil || verResp.Verification.ID <= 0 {
		e.t.Fatalf("verify_migration unexpected response: err=%v raw=%s", err, verRaw)
	}
	e.callOK("show_migration_verification", map[string]any{"id": verResp.Verification.ID})
	e.callOK("delete_migration_verification", map[string]any{"id": verResp.Verification.ID})
}

func (e *contractEnv) withAllowInternalSources(fn func()) {
	origFetch, hadFetch, fErr := e.dir.GetFetchSettings()
	if sErr := e.dir.SetFetchSettings(directory.FetchSettings{AllowInternalSources: true}); sErr != nil {
		e.t.Fatalf("SetFetchSettings: %v", sErr)
	}
	defer func() {
		if fErr == nil && hadFetch {
			if rErr := e.dir.SetFetchSettings(origFetch); rErr != nil {
				e.t.Logf("restore FetchSettings: %v", rErr)
			}
		}
	}()
	fn()
}

func (e *contractEnv) contractMigrationEndpointLifecycle(tokURL string) int64 {
	epRaw := e.callOK("create_migration_endpoint", map[string]any{
		"name": "MCP-M365", "provider": "m365_graph", "domain_id": e.dom1ID, "endpoint_url": tokURL,
		"tenant_id": "tenant-1", "client_id": "cid-1", "client_secret": "mcp-top-secret",
		"token_url": tokURL, "auth_mode": "client_credentials", "verify_tls": false,
	})
	if strings.Contains(epRaw, "mcp-top-secret") {
		e.t.Fatalf("create_migration_endpoint leaked secret: %s", epRaw)
	}
	var ep struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(epRaw), &ep); err != nil || ep.ID <= 0 {
		e.t.Fatalf("create_migration_endpoint parse: err=%v body=%s", err, epRaw)
	}
	e.callOK("list_migration_endpoints", nil)
	e.callOK("show_migration_endpoint", map[string]any{"id": ep.ID})
	e.callOK("update_migration_endpoint", map[string]any{"id": ep.ID, "name": "MCP-M365-Updated", "domain_id": e.dom1ID})
	e.callOK("test_migration_endpoint", map[string]any{"id": ep.ID})
	return ep.ID
}

func (e *contractEnv) contractXOAUTH2AndSingleCloudJob(epID int64) {
	xoRaw := e.callOK("start_imap_migration", map[string]any{
		"email": "alice@contract.test", "host": "imap.contract.test", "port": 993, "tls": "ssl",
		"username": "alice", "auth_mode": "xoauth2", "access_token": "tok-mcp-secret", "sync_interval_minutes": 30, "dry_run": true,
	})
	if strings.Contains(xoRaw, "tok-mcp-secret") {
		e.t.Fatalf("start_imap_migration leaked access_token: %s", xoRaw)
	}
	var xoJob struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(xoRaw), &xoJob); err != nil || xoJob.ID <= 0 {
		e.t.Fatalf("xoauth2 job parse: err=%v body=%s", err, xoRaw)
	}
	e.callOK("trigger_migration_cutover", map[string]any{"id": xoJob.ID, "cutover_at": 1999999999})
	e.callOK("cancel_migration", map[string]any{"id": xoJob.ID})

	cloudRaw := e.callOK("start_cloud_migration", map[string]any{
		"endpoint_id": epID, "source_user": "alice@old.test", "target_email": "alice@contract.test",
		"sync_interval_minutes": 15, "dry_run": true,
	})
	var cloudJob struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(cloudRaw), &cloudJob); err != nil || cloudJob.ID <= 0 {
		e.t.Fatalf("start_cloud_migration parse: err=%v body=%s", err, cloudRaw)
	}
	e.callOK("cancel_migration", map[string]any{"id": cloudJob.ID})
}

func (e *contractEnv) contractCloudBatchMCP(epID int64) {
	batchRaw := e.callOK("create_migration_batch", map[string]any{
		"name": "MCP-Wave-1", "endpoint_id": epID, "sync_interval_minutes": 30, "dry_run": true,
		"mappings": []map[string]string{{"source_user": "alice@old.test", "target_email": "alice@contract.test"}},
	})
	var batchDet struct {
		Batch struct {
			ID int64 `json:"id"`
		} `json:"batch"`
		Jobs []struct {
			ID int64 `json:"id"`
		} `json:"jobs"`
	}
	if err := json.Unmarshal([]byte(batchRaw), &batchDet); err != nil || batchDet.Batch.ID <= 0 || len(batchDet.Jobs) == 0 {
		e.t.Fatalf("create_migration_batch parse: err=%v body=%s", err, batchRaw)
	}
	e.callOK("list_migration_batches", nil)
	e.callOK("show_migration_batch", map[string]any{"id": batchDet.Batch.ID})
	e.callOK("pause_migration_batch", map[string]any{"id": batchDet.Batch.ID})
	e.callOK("trigger_migration_delta", map[string]any{"id": batchDet.Jobs[0].ID})
	e.callOK("resume_migration_batch", map[string]any{"id": batchDet.Batch.ID})
	e.callOK("trigger_migration_batch_delta", map[string]any{"id": batchDet.Batch.ID})
	e.callOK("trigger_migration_batch_cutover", map[string]any{"id": batchDet.Batch.ID, "cutover_at": 1999999999})
	e.callOK("cancel_migration_batch", map[string]any{"id": batchDet.Batch.ID})
	e.callOK("delete_migration_batch", map[string]any{"id": batchDet.Batch.ID})
}

func (e *contractEnv) assertTokenLifecycle() {
	e.t.Helper()
	tokRaw := e.callOK("create_mcp_token", map[string]any{"name": "temp-tok", "scope": "read", "user": "domadmin@contract.test", "expires_days": 7})
	var tokObj struct {
		Token string                 `json:"token"`
		Info  directory.MCPTokenInfo `json:"info"`
	}
	if err := json.Unmarshal([]byte(tokRaw), &tokObj); err != nil || tokObj.Token == "" || tokObj.Info.ID == 0 {
		e.t.Fatalf("create_mcp_token unexpected: err=%v body=%s", err, tokRaw)
	}
	listRaw := e.callOK("list_mcp_tokens", nil)
	var toks []directory.MCPTokenInfo
	if err := json.Unmarshal([]byte(listRaw), &toks); err != nil || len(toks) < 2 {
		e.t.Fatalf("list_mcp_tokens expected all tokens for sysadmin, got err=%v body=%s", err, listRaw)
	}
	e.callOK("revoke_mcp_token", map[string]any{"id": tokObj.Info.ID})
	e.assertSCIMTokenLifecycle()
}

func (e *contractEnv) assertSCIMTokenLifecycle() {
	e.t.Helper()
	raw := e.callOK("create_scim_token", map[string]any{
		"name":         "contract-scim",
		"scope_type":   "domain",
		"domain":       "contract.test",
		"delete_mode":  "suspend",
		"expires_days": 30,
	})
	var created struct {
		Token string                  `json:"token"`
		Info  directory.SCIMTokenInfo `json:"info"`
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil || !strings.HasPrefix(created.Token, directory.SCIMTokenPrefix) || created.Info.ID == 0 {
		e.t.Fatalf("create_scim_token unexpected: err=%v body=%s", err, raw)
	}
	listRaw := e.callOK("list_scim_tokens", nil)
	if !strings.Contains(listRaw, "contract-scim") {
		e.t.Fatalf("list_scim_tokens missing created token: %s", listRaw)
	}
	e.callOK("set_scim_token_status", map[string]any{"id": created.Info.ID, "enabled": false})
	e.callOK("revoke_scim_token", map[string]any{"id": created.Info.ID})
}

func (e *contractEnv) assertAllOperatorHooksHit() {
	e.t.Helper()
	hookNames := []string{
		"ensure_schema", "export_dkim", "provision_mailboxes", "check_mailbox",
		"sweep_content", "prune_eml", "backfill_previews", "backfill_search", "move_mail", "backup_mail", "backup_db", "run_mrm",
	}
	for i := range hookNames {
		name := hookNames[i]
		if e.opsHits[name] != 1 {
			e.t.Errorf("operator hook %q hit count=%d, want 1", name, e.opsHits[name])
		}
	}
}

func generateTestCertPEM(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "contract.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"contract.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func assertMCPUnauthRejected(t *testing.T, url string) {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("unauth post: %v", err)
	}
	closeCloser(t, "unauth body", resp.Body)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", resp.StatusCode)
	}
}

func assertMCPReadOnlyScope(t *testing.T, env *contractEnv) {
	t.Helper()
	roTok, roMeta, err := env.dir.CreateMCPToken(env.sysID, "SysRead", directory.MCPScopeRead, 0)
	if err != nil || roMeta.ID == 0 {
		t.Fatalf("CreateMCPToken SysRead: err=%v", err)
	}
	roSess := connectMCPClient(t, env.ts.URL+"/admin/mcp", roTok)
	roTools, err := roSess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools RO: %v", err)
	}
	if hasTool(roTools.Tools, "create_domain") || hasTool(roTools.Tools, "set_antispam") || !hasTool(roTools.Tools, "show_system_settings") {
		t.Fatalf("unexpected read-only tool visibility")
	}
	callSessOK(t, roSess, "show_system_settings", nil)
	callSessOK(t, roSess, "list_domains", nil)
	callSessOK(t, roSess, "show_domain", map[string]any{"domain": "contract.test"})
	callSessOK(t, roSess, "show_user", map[string]any{"email": "alice@contract.test"})
	callSessOK(t, roSess, "list_av_quarantine", nil)
	callSessOK(t, roSess, "list_mail_reports", map[string]any{"kind": "dmarc"})
	callSessOK(t, roSess, "list_mcp_tokens", nil)
	callSessOK(t, roSess, "oab_status", nil)
	if hasTool(roTools.Tools, "set_oab_settings") || hasTool(roTools.Tools, "rebuild_oab") {
		t.Fatalf("read-only MCP token must not expose OAB write tools")
	}
}

func callMustFail(t *testing.T, sess *mcp.ClientSession, name string, args map[string]any) {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil || !res.IsError {
		t.Fatalf("expected %s(%v) to fail, err=%v res=%+v", name, args, err, res)
	}
}

func callMustFailContaining(t *testing.T, sess *mcp.ClientSession, name string, args map[string]any, wantSubstr string) {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil || !res.IsError {
		t.Fatalf("expected %s(%v) to fail, err=%v res=%+v", name, args, err, res)
	}
	txt := extractToolText(res)
	if !strings.Contains(txt, wantSubstr) {
		t.Fatalf("expected %s(%v) error containing %q, got %q", name, args, wantSubstr, txt)
	}
}

func containsString(items []string, target string) bool {
	return slices.Contains(items, target)
}

func assertMListEmptySlices(t *testing.T, raw string) {
	t.Helper()
	if !strings.Contains(raw, `"members":[]`) || !strings.Contains(raw, `"specifieds":[]`) {
		t.Fatalf("expected non-null empty arrays in show_mlist, got %s", raw)
	}
}

func assertMListPopulated(t *testing.T, raw, listname, owner, member, sender string) {
	t.Helper()
	var parsed struct {
		ID         int64    `json:"id"`
		Listname   string   `json:"listname"`
		Type       *int     `json:"type"`
		Privilege  *int     `json:"privilege"`
		Owner      string   `json:"owner"`
		Members    []string `json:"members"`
		Specifieds []string `json:"specifieds"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal show_mlist: %v body=%s", err, raw)
	}
	if parsed.ID == 0 || parsed.Type == nil || parsed.Privilege == nil {
		t.Fatalf("show_mlist missing id/type/privilege: %s", raw)
	}
	if parsed.Listname != listname || parsed.Owner != owner {
		t.Fatalf("show_mlist header mismatch: %+v", parsed)
	}
	if !containsString(parsed.Members, member) || !containsString(parsed.Specifieds, sender) {
		t.Fatalf("show_mlist entries mismatch: %+v", parsed)
	}
}

func exerciseDomainAdminAllowedOps(t *testing.T, domSess *mcp.ClientSession, domID int64) {
	t.Helper()
	callSessOK(t, domSess, "list_domains", nil)
	callSessOK(t, domSess, "show_domain", map[string]any{"domain": "contract.test"})
	callSessOK(t, domSess, "dns_records", map[string]any{"domain": "contract.test"})
	callSessOK(t, domSess, "check_dns", map[string]any{"domain": "contract.test"})
	callSessOK(t, domSess, "set_domain_defaults", map[string]any{"domain": "contract.test", "lang": "tr", "storage_mb": 128})
	callSessOK(t, domSess, "delete_domain_defaults", map[string]any{"domain": "contract.test"})

	callSessOK(t, domSess, "create_public_folder", map[string]any{"domain": "contract.test", "name": "DomPub"})
	pfRaw := callSessOK(t, domSess, "list_public_folders", map[string]any{"domain": "contract.test"})
	pfID := unmarshalFirstID(t, pfRaw, "domadmin list_public_folders")
	callSessOK(t, domSess, "rename_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "name": "DomPubV2"})
	callSessOK(t, domSess, "create_public_folder", map[string]any{"domain": "contract.test", "name": "DomSubPub", "parent_id": pfID})
	callSessOK(t, domSess, "grant_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "grantee": "alice@contract.test", "rights": "reviewer"})
	callSessOK(t, domSess, "revoke_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "grantee": "alice@contract.test"})
	callSessOK(t, domSess, "delete_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID})

	callSessOK(t, domSess, "create_alias", map[string]any{"alias": "dom-alias@contract.test", "main": "alice@contract.test"})
	callSessOK(t, domSess, "list_aliases", nil)
	callSessOK(t, domSess, "delete_alias", map[string]any{"alias": "dom-alias@contract.test"})

	callSessOK(t, domSess, "create_contact", map[string]any{"email": "ext@dompartner.test", "domain": "contract.test", "displayname": "DP"})
	callSessOK(t, domSess, "list_contacts", nil)
	callSessOK(t, domSess, "update_contact", map[string]any{"email": "ext@dompartner.test", "displayname": "DP2"})
	callSessOK(t, domSess, "delete_contact", map[string]any{"email": "ext@dompartner.test"})

	usersRaw := callSessOK(t, domSess, "list_users", nil)
	assertFilteredUsersDomain(t, usersRaw, domID)
	callSessOK(t, domSess, "create_user", map[string]any{"email": "domu@contract.test", "password": "StrongPass!1", "displayname": "Dom User"})
	callSessOK(t, domSess, "show_user", map[string]any{"email": "domu@contract.test"})
	callSessOK(t, domSess, "update_user", map[string]any{"email": "domu@contract.test", "displayname": "Dom User 2"})
	callSessOK(t, domSess, "set_password", map[string]any{"email": "domu@contract.test", "password": "StrongPass!2"})
	callSessOK(t, domSess, "delete_user", map[string]any{"email": "domu@contract.test"})
	callSessOK(t, domSess, "list_av_quarantine", nil)
	callSessOK(t, domSess, "list_mail_reports", map[string]any{"kind": "dmarc"})
	crRaw := callSessOK(t, domSess, "create_canned_response", map[string]any{"domain": "contract.test", "name": "DomCanned", "body": "Reply"})
	crID := unmarshalJSONID(t, crRaw, "domadmin create_canned_response")
	callSessOK(t, domSess, "list_canned_responses", map[string]any{"domain": "contract.test"})
	callSessOK(t, domSess, "update_canned_response", map[string]any{"domain": "contract.test", "id": crID, "name": "DomCanned2", "body": "Reply2"})
	callSessOK(t, domSess, "delete_canned_response", map[string]any{"domain": "contract.test", "id": crID})
}

func assertMCPDomainAdminScope(t *testing.T, env *contractEnv) {
	t.Helper()
	if id, err := env.dir.CreateContact("ext@otherpartner.test", "Other Partner", "other.test"); err != nil || id == 0 {
		t.Fatalf("CreateContact other.test: err=%v id=%d", err, id)
	}
	domTok, domMeta, err := env.dir.CreateMCPToken(env.domAdmID, "DomRW", directory.MCPScopeReadWrite, 0)
	if err != nil || domMeta.ID == 0 {
		t.Fatalf("CreateMCPToken DomRW: err=%v", err)
	}
	domSess := connectMCPClient(t, env.ts.URL+"/admin/mcp", domTok)
	domTools, err := domSess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools DomRW: %v", err)
	}
	if hasTool(domTools.Tools, "create_domain") || hasTool(domTools.Tools, "export_dkim") || hasTool(domTools.Tools, "set_migration_settings") || !hasTool(domTools.Tools, "show_user") {
		t.Fatalf("unexpected domain-admin tool visibility")
	}
	exerciseDomainAdminAllowedOps(t, domSess, env.dom1ID)
	callMustFail(t, domSess, "export_mbox", map[string]any{"email": "bob@other.test"})
	callMustFail(t, domSess, "export_contacts", map[string]any{"email": "bob@other.test"})
	callMustFail(t, domSess, "import_contacts", map[string]any{
		"email":       "bob@other.test",
		"data_base64": base64.StdEncoding.EncodeToString([]byte("Display Name,E-mail Address\nX,x@other.test\n")),
	})
	callMustFail(t, domSess, "start_imap_migration", map[string]any{"email": "bob@other.test", "host": "imap.other.test", "username": "bob", "password": "pw"})
	callMustFail(t, domSess, "create_migration_endpoint", map[string]any{"name": "Global-Hijack", "provider": "m365_graph", "domain_id": 0})
	callMustFail(t, domSess, "create_migration_batch", map[string]any{"name": "Other-Dom", "endpoint_id": 1, "mappings": []map[string]string{{"source_user": "bob@old.test", "target_email": "bob@other.test"}}})
	callMustFail(t, domSess, "show_user", map[string]any{"email": "bob@other.test"})
	callMustFail(t, domSess, "create_user", map[string]any{"email": "x@other.test", "password": "StrongPass!1"})
	callMustFail(t, domSess, "set_domain_defaults", map[string]any{"domain": "other.test", "lang": "tr"})
	callMustFail(t, domSess, "list_public_folders", map[string]any{"domain": "other.test"})
	callMustFail(t, domSess, "list_canned_responses", map[string]any{"domain": "other.test"})
	callMustFail(t, domSess, "create_canned_response", map[string]any{"domain": "other.test", "name": "Hijack", "body": "x"})
	callMustFail(t, domSess, "create_alias", map[string]any{"alias": "hijack@contract.test", "main": "bob@other.test"})
	callMustFail(t, domSess, "update_contact", map[string]any{"email": "ext@otherpartner.test", "displayname": "Hijacked"})
	callMustFail(t, domSess, "delete_contact", map[string]any{"email": "ext@otherpartner.test"})
	assertDomainAdminNoSystemObsTools(t, domTools.Tools)
}

func assertDomainAdminNoSystemObsTools(t *testing.T, tools []*mcp.Tool) {
	t.Helper()
	if hasTool(tools, "show_observability_settings") || hasTool(tools, "create_alert_target") || hasTool(tools, "evaluate_alerts") || hasTool(tools, "list_backup_targets") || hasTool(tools, "run_backup_policy") {
		t.Fatalf("domain-admin MCP token must not expose system observability/alert/backup tools")
	}
}

func TestMCPContractDomainAdmin(t *testing.T) {
	env := newContractEnv(t)
	assertMCPDomainAdminScope(t, env)
}

func TestMCPContractSecurity(t *testing.T) {
	env := newContractEnv(t)
	assertMCPUnauthRejected(t, env.ts.URL+"/admin/mcp")
	assertMCPReadOnlyScope(t, env)
}

func TestMCPEmptyListsReturnJSONArray(t *testing.T) {
	env := newContractEnvBase(t, emptyLogReader{})
	st, err := objectstore.Open(env.aliceDir)
	if err != nil {
		t.Fatalf("objectstore.Open alice: %v", err)
	}
	closeCloser(t, "alice store", st)

	existingRoles, err := env.dir.ListRoles()
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	for _, r := range existingRoles {
		if _, dErr := env.dir.DeleteRole(r.ID); dErr != nil {
			t.Fatalf("DeleteRole(%d): %v", r.ID, dErr)
		}
	}

	tok, meta, err := env.dir.CreateMCPToken(env.sysID, "EmptyLists", directory.MCPScopeReadWrite, 0)
	if err != nil || meta.ID == 0 {
		t.Fatalf("CreateMCPToken: err=%v id=%d", err, meta.ID)
	}
	sess := connectMCPClient(t, env.ts.URL+"/admin/mcp", tok)

	cases := []struct {
		tool string
		args map[string]any
	}{
		{"list_orgs", nil},
		{"list_roles", nil},
		{"list_mailbox_failures", nil},
		{"list_sender_rules", nil},
		{"list_transport_rules", nil},
		{"list_dlp_rules", nil},
		{"list_dlp_incidents", nil},
		{"list_moderation", nil},
		{"list_journal_rules", nil},
		{"list_litigation_holds", nil},
		{"list_held_items", map[string]any{"email": "alice@contract.test"}},
		{"list_sessions", map[string]any{"email": "alice@contract.test"}},
		{"list_user_quarantine", map[string]any{"email": "alice@contract.test"}},
		{"list_mail_reports", map[string]any{"kind": "failure"}},
		{"list_mail_reports", map[string]any{"kind": "dmarc"}},
		{"list_mail_reports", map[string]any{"kind": "tlsrpt"}},
		{"list_canned_responses", map[string]any{"domain": "contract.test"}},
		{"list_migrations", nil},
		{"list_migration_endpoints", nil},
		{"list_migration_batches", nil},
		{"list_alert_targets", nil},
		{"list_alert_rules", nil},
		{"list_alert_events", nil},
		{"list_backup_targets", nil},
		{"list_backup_policies", nil},
		{"list_backup_runs", nil},
		{"tail_logs", nil},
	}
	for i := range cases {
		raw := strings.TrimSpace(callSessOK(t, sess, cases[i].tool, cases[i].args))
		if raw != "[]" {
			t.Errorf("%s(%v) = %s, want []", cases[i].tool, cases[i].args, raw)
		}
	}
}

func TestNormalizeNilSlicePreservesBytes(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want string
	}{
		{"nil_bytes", []byte(nil), "null"},
		{"nil_strings", []string(nil), "[]"},
		{"nil_orgs", []directory.OrgInfo(nil), "[]"},
		{"non_empty_strings", []string{"a"}, `["a"]`},
	}
	for i := range cases {
		raw, err := json.Marshal(normalizeNilSlice(cases[i].in))
		if err != nil {
			t.Fatalf("%s marshal error: %v", cases[i].name, err)
		}
		if string(raw) != cases[i].want {
			t.Errorf("%s = %s, want %s", cases[i].name, string(raw), cases[i].want)
		}
	}
}

func TestMCPDelegateAndMListComputedGuards(t *testing.T) {
	env := newContractEnv(t)
	tok, meta, err := env.dir.CreateMCPToken(env.sysID, "DelegateGuards", directory.MCPScopeReadWrite, 0)
	if err != nil || meta.ID == 0 {
		t.Fatalf("CreateMCPToken: err=%v id=%d", err, meta.ID)
	}
	sess := connectMCPClient(t, env.ts.URL+"/admin/mcp", tok)
	if id, err := env.dir.CreateMList("all@contract.test", 2, 2); err != nil || id == 0 {
		t.Fatalf("CreateMList all@: id=%d err=%v", id, err)
	}
	callSessOK(t, sess, "set_delegates", map[string]any{"email": "alice@contract.test", "values": []string{"sys@contract.test"}})
	callMustFail(t, sess, "set_delegates", map[string]any{"email": "alice@contract.test", "values": []string{"bob@other.test"}})
	gotDels := callSessOK(t, sess, "list_delegates", map[string]any{"email": "alice@contract.test"})
	if !strings.Contains(gotDels, "sys@contract.test") || strings.Contains(gotDels, "bob@other.test") {
		t.Errorf("refused set_delegates mutated store: %s", gotDels)
	}

	callMustFail(t, sess, "set_delegate_access", map[string]any{"email": "alice@contract.test", "grantee": "ghost@contract.test", "access": "read"})
	callMustFail(t, sess, "set_delegate_settings", map[string]any{"email": "alice@contract.test", "deliver_meeting_requests": "InvalidMode"})
	callMustFail(t, sess, "set_delegate_settings", map[string]any{"email": "alice@contract.test", "grantee": "ghost@contract.test", "view_private_items": true})
	assertMCPDelegateSettingsAndAutoMap(t, sess)
	callMustFail(t, sess, "set_user_photo", map[string]any{"email": "alice@contract.test", "content_base64": "PHN2Zz48L3N2Zz4="})
	pngB64 := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	callSessOK(t, sess, "set_user_photo", map[string]any{"email": "alice@contract.test", "content_base64": pngB64})
	callSessOK(t, sess, "delete_user_photo", map[string]any{"email": "alice@contract.test"})
	callMustFail(t, sess, "set_mlist_members", map[string]any{"listname": "all@contract.test", "members": []string{"alice@contract.test"}})
	assertMCPMListMailTipAndModeration(t, sess)
}

func assertMCPDelegateSettingsAndAutoMap(t *testing.T, sess *mcp.ClientSession) {
	t.Helper()
	callSessOK(t, sess, "set_store_owners", map[string]any{"email": "alice@contract.test", "values": []string{"sys@contract.test"}})
	off := false
	dsRes := callSessOK(t, sess, "set_delegate_settings", map[string]any{
		"email":                              "alice@contract.test",
		"deliver_meeting_requests":           "DelegatesOnly",
		"grantee":                            "sys@contract.test",
		"receive_copies_of_meeting_messages": true,
		"view_private_items":                 true,
		"auto_map":                           off,
	})
	if !strings.Contains(dsRes, "DelegatesOnly") || !strings.Contains(dsRes, `"auto_map":false`) {
		t.Errorf("set_delegate_settings result = %s", dsRes)
	}
	gotDelsAfter := callSessOK(t, sess, "list_delegates", map[string]any{"email": "alice@contract.test"})
	for _, want := range []string{`"receive_copies_of_meeting_messages":true`, `"view_private_items":true`, `"auto_map":false`, `"store_owners"`} {
		if !strings.Contains(gotDelsAfter, want) {
			t.Errorf("list_delegates missing %s: %s", want, gotDelsAfter)
		}
	}
}

func assertMCPMListMailTipAndModeration(t *testing.T, sess *mcp.ClientSession) {
	t.Helper()
	callSessOK(t, sess, "update_user", map[string]any{"email": "alice@contract.test", "custom_mail_tip": "MCP tip"})
	callSessOK(t, sess, "set_mlist_mailtip", map[string]any{"listname": "all@contract.test", "custom_mail_tip": "All staff list"})
	callSessOK(t, sess, "set_mlist_moderation", map[string]any{"listname": "all@contract.test", "enabled": true, "moderators": []string{"alice@contract.test"}})
	shownList := callSessOK(t, sess, "show_mlist", map[string]any{"listname": "all@contract.test"})
	if !strings.Contains(shownList, `"custom_mail_tip":"All staff list"`) || !strings.Contains(shownList, `"moderation_enabled":true`) {
		t.Errorf("show_mlist missing mailtip/moderation: %s", shownList)
	}
}

func (e *contractEnv) runObservabilityToolContracts() {
	e.t.Helper()
	otlpSrv := newObservabilityContractHTTPServer(e.t)
	defer otlpSrv.Close()

	e.callOK("show_observability_settings", nil)
	callMustFail(e.t, e.sess, "set_observability_settings", map[string]any{
		"otel_enabled": true, "otel_endpoint": otlpSrv.URL + "/v1/traces", "otel_allow_internal": false,
	})
	e.callOK("set_observability_settings", map[string]any{
		"metrics_enabled": true, "metrics_domain_labels": true,
		"otel_enabled": true, "otel_endpoint": otlpSrv.URL + "/v1/traces",
		"otel_insecure": true, "otel_allow_internal": true,
		"otel_sample_rate": 1.0, "otel_service_prefix": "hermex-contract",
		"otel_headers": "Authorization: Bearer contract-otel",
	})
	e.callOK("test_otlp", nil)
	tokRaw := e.callOK("rotate_metrics_token", nil)
	if !strings.Contains(tokRaw, `"token":"hxm_`) {
		e.t.Fatalf("rotate_metrics_token missing token prefix: %s", tokRaw)
	}
	e.callOK("revoke_metrics_token", nil)

	e.runAlertTargetToolContracts(otlpSrv.URL + "/webhook")
}

func (e *contractEnv) runAlertTargetToolContracts(hookURL string) {
	e.t.Helper()
	callMustFail(e.t, e.sess, "create_alert_target", map[string]any{
		"name": "SSRF Hook", "kind": "webhook", "url": hookURL, "allow_internal": false,
	})
	tRaw := e.callOK("create_alert_target", map[string]any{
		"name": "Contract Hook", "kind": "webhook", "url": hookURL,
		"secret": "contract-hmac", "allow_internal": true, "enabled": true,
	})
	tID := unmarshalJSONID(e.t, tRaw, "create_alert_target")
	e.callOK("list_alert_targets", nil)
	e.callOK("update_alert_target", map[string]any{"id": tID, "name": "Contract Hook 2"})
	e.callOK("test_alert_target", map[string]any{"id": tID})

	e.runAlertRuleToolContracts(tID)
	e.callOK("delete_alert_target", map[string]any{"id": tID})
}

func (e *contractEnv) runAlertRuleToolContracts(targetID int64) {
	e.t.Helper()
	rRaw := e.callOK("create_alert_rule", map[string]any{
		"name": "Queue Depth Contract", "metric": "mailq_total", "operator": "gte",
		"threshold": 0, "severity": "warning", "enabled": true, "target_ids": []int64{targetID},
	})
	rID := unmarshalJSONID(e.t, rRaw, "create_alert_rule")
	e.callOK("list_alert_rules", nil)
	e.callOK("update_alert_rule", map[string]any{"id": rID, "severity": "critical"})
	e.callOK("evaluate_alerts", nil)
	evRaw := e.callOK("list_alert_events", map[string]any{"limit": 20})
	if !strings.Contains(evRaw, `"Queue Depth Contract"`) {
		e.t.Fatalf("list_alert_events missing evaluated firing event: %s", evRaw)
	}
	e.callOK("delete_alert_rule", map[string]any{"id": rID})
}

func (e *contractEnv) runWebhookToolContracts() {
	e.t.Helper()
	var return404 bool
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if return404 {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	e.callOK("list_webhook_events", nil)
	callMustFail(e.t, e.sess, "create_webhook", map[string]any{
		"name": "SSRF Webhook", "scope_type": "global", "url": hookSrv.URL,
		"events": []string{"mail.*"}, "allow_internal": false,
	})
	wRaw := e.callOK("create_webhook", map[string]any{
		"name": "Contract Webhook", "scope_type": "domain", "domain_id": e.dom1ID,
		"url": hookSrv.URL + "/hook", "events": []string{"directory.user.*"},
		"allow_internal": true, "enabled": true,
	})
	wID := unmarshalJSONID(e.t, wRaw, "create_webhook")
	e.callOK("list_webhooks", nil)
	e.callOK("show_webhook", map[string]any{"id": wID})
	e.callOK("update_webhook", map[string]any{"id": wID, "include_subject": true})
	e.callOK("rotate_webhook_secret", map[string]any{"id": wID, "grace_hours": 12})
	e.callOK("test_webhook", map[string]any{"id": wID})
	e.callOK("pause_webhook", map[string]any{"id": wID, "reason": "contract pause"})
	e.callOK("resume_webhook", map[string]any{"id": wID})

	return404 = true
	e.dir.EmitWebhookEvent(directory.WebhookEvent{
		EventType: directory.WebhookEventDirectoryUserCreated, DomainID: e.dom1ID, Actor: "contract",
	})
	e.callOK("dispatch_webhooks", map[string]any{"limit": 10})
	delivsRaw := e.callOK("list_webhook_deliveries", map[string]any{"subscription_id": wID, "status": "dead_letter"})
	delivID := firstContractWebhookDeliveryID(e.t, delivsRaw)

	return404 = false
	e.callOK("replay_webhook_delivery", map[string]any{"id": delivID})
	e.callOK("replay_webhook_dead_letters", map[string]any{"id": wID})
	e.callOK("dispatch_webhooks", map[string]any{"limit": 10})
	e.callOK("delete_webhook", map[string]any{"id": wID})
}

func firstContractWebhookDeliveryID(t *testing.T, raw string) int64 {
	t.Helper()
	var list []struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil || len(list) == 0 || list[0].ID <= 0 {
		t.Fatalf("expected dead-letter webhook delivery in %s: err=%v", raw, err)
	}
	return list[0].ID
}

func (e *contractEnv) runInboundRouteToolContracts() {
	e.t.Helper()
	var return404 bool
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if return404 {
			http.NotFound(w, nil)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	raw := e.callOK("create_inbound_route", map[string]any{
		"domain_id": e.dom1ID, "name": "Contract Route", "recipient_pattern": "support+ticket@contract.test",
		"delivery_mode": "consume", "target_url": hookSrv.URL, "template": "jira_issue",
		"template_config": `{"project_key":"SUP"}`, "allow_internal": true, "enabled": true,
	})
	var created struct {
		Route struct {
			ID int64 `json:"id"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.Route.ID <= 0 {
		e.t.Fatalf("create_inbound_route decode: %s err=%v", raw, err)
	}
	id := created.Route.ID
	e.callOK("list_inbound_routes", nil)
	e.callOK("show_inbound_route", map[string]any{"id": id})
	e.callOK("update_inbound_route", map[string]any{"id": id, "priority": 5})
	e.callOK("simulate_inbound_route", map[string]any{
		"id": id, "raw_eml": "From: a@ext.test\r\nTo: support+ticket@contract.test\r\nSubject: Hi\r\n\r\nBody",
	})
	e.callOK("rotate_inbound_route_secret", map[string]any{"id": id, "grace_hours": 12})
	e.callOK("test_inbound_route", map[string]any{"id": id})
	e.callOK("pause_inbound_route", map[string]any{"id": id, "reason": "contract pause"})
	e.callOK("resume_inbound_route", map[string]any{"id": id})

	return404 = true
	if _, _, err := e.dir.EnqueueInboundRouteDelivery(directory.InboundRouteDelivery{
		RouteID: id, DomainID: e.dom1ID, DomainName: "contract.test",
		Recipient: "support+ticket@contract.test", PayloadJSON: `{"ok":1}`, MaxAttempts: 1,
	}); err != nil {
		e.t.Fatalf("EnqueueInboundRouteDelivery: %v", err)
	}
	e.callOK("dispatch_inbound_routes", map[string]any{"limit": 10})
	dlqRaw := e.callOK("list_inbound_route_deliveries", map[string]any{"route_id": id, "status": "dead_letter"})
	delivID := firstContractWebhookDeliveryID(e.t, dlqRaw)
	return404 = false
	e.callOK("replay_inbound_route_delivery", map[string]any{"id": delivID})
	e.callOK("replay_inbound_route_dead_letters", map[string]any{"id": id})
	e.callOK("dispatch_inbound_routes", map[string]any{"limit": 10})
	e.callOK("delete_inbound_route", map[string]any{"id": id})
}

func (e *contractEnv) runSIEMToolContracts() {
	e.t.Helper()
	hecSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"text":"Success","code":0}`)); err != nil {
			return
		}
	}))
	defer hecSrv.Close()

	callMustFail(e.t, e.sess, "create_siem_sink", map[string]any{
		"name": "SSRF SIEM", "kind": "splunk_hec", "endpoint": hecSrv.URL,
		"hec_token": "tok", "allow_internal": false,
	})
	sRaw := e.callOK("create_siem_sink", map[string]any{
		"name": "Contract Splunk", "kind": "splunk_hec", "format": "splunk_json",
		"endpoint": hecSrv.URL + "/services/collector/event", "hec_token": "contract-hec-secret",
		"allow_internal": true, "enabled": true, "start_from": "beginning",
	})
	sID := unmarshalJSONID(e.t, sRaw, "create_siem_sink")
	e.callOK("list_siem_sinks", nil)
	e.callOK("show_siem_sink", map[string]any{"id": sID})
	e.callOK("update_siem_sink", map[string]any{"id": sID, "hec_index": "audit_contract"})
	e.callOK("test_siem_sink", map[string]any{"id": sID})
	e.callOK("pause_siem_sink", map[string]any{"id": sID, "reason": "contract pause"})
	e.callOK("resume_siem_sink", map[string]any{"id": sID})
	e.callOK("flush_siem", nil)
	e.callOK("delete_siem_sink", map[string]any{"id": sID})
}

func newObservabilityContractHTTPServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
}

type contractBackupExec struct {
	dir *directory.SQLDirectory
	db  *sql.DB
}

func (c *contractBackupExec) RunPolicy(ctx context.Context, policyID int64, triggerKind string) (directory.BackupRun, error) {
	runner := backup.NewRunner(backup.RunnerDeps{
		Dir:      c.dir,
		Database: c.db,
		DBName:   "contract",
	})
	return runner.RunPolicy(ctx, policyID, triggerKind, time.Now().UTC())
}

func (c *contractBackupExec) VerifyRun(ctx context.Context, runID int64) (bool, string, error) {
	runner := backup.NewRunner(backup.RunnerDeps{
		Dir:      c.dir,
		Database: c.db,
		DBName:   "contract",
	})
	return runner.VerifyRun(ctx, runID, time.Now().UTC())
}

func (c *contractBackupExec) RunRestoreDrill(_ context.Context, runID int64, triggerKind string) (directory.BackupRestoreDrill, error) {
	run, ok, err := c.dir.GetBackupRun(runID)
	if err != nil || !ok {
		return directory.BackupRestoreDrill{}, err
	}
	now := time.Now().UTC().Unix()
	id, err := c.dir.InsertBackupRestoreDrill(directory.BackupRestoreDrill{
		RunID: run.ID, PolicyID: run.PolicyID, PolicyName: run.PolicyName,
		TargetID: run.TargetID, TargetName: run.TargetName, Scope: run.Scope,
		TriggerKind: triggerKind, Status: "passed", DBChecked: true,
		DBTablesVerified: 5, DBRowsVerified: 50, SummaryJSON: `{"ok":true}`,
		StartedAt: now, FinishedAt: now,
	})
	if err != nil {
		return directory.BackupRestoreDrill{}, err
	}
	dr, _, err := c.dir.GetBackupRestoreDrill(id)
	return dr, err
}

func (c *contractBackupExec) InspectRunMailboxes(_ context.Context, _ int64) ([]backup.BackupMailboxEntry, error) {
	return []backup.BackupMailboxEntry{{Label: "mail/user/hermex.test/alice", Email: "alice@hermex.test"}}, nil
}

func (c *contractBackupExec) BrowseRunMailbox(_ context.Context, _ int64, mailbox string, _ int64, _, _ string, _ int) (backup.BackupBrowseResult, error) {
	return backup.BackupBrowseResult{Mailbox: mailbox}, nil
}

func (c *contractBackupExec) RestoreRunItems(_ context.Context, runID int64, actor string, req BackupItemRestoreRequest) (directory.BackupItemRestore, error) {
	rec := directory.BackupItemRestore{
		RunID: runID, SourceMailbox: req.SourceMailbox, TargetMailbox: req.TargetMailbox,
		RestoreMode: req.Mode, DestinationMode: req.DestinationMode, DestinationFolder: req.DestinationFolder,
		RequestedCount: len(req.MessageIDs), RestoredCount: len(req.MessageIDs),
		Actor: actor, Status: "succeeded", CreatedAt: time.Now().UTC().Unix(),
	}
	id, err := c.dir.InsertBackupItemRestore(rec)
	if err != nil {
		return rec, err
	}
	rec.ID = id
	return rec, nil
}

func (e *contractEnv) runBackupToolContracts() {
	e.t.Helper()
	callMustFail(e.t, e.sess, "create_backup_target", map[string]any{
		"name": "Bad SSRF S3", "kind": "s3", "s3_endpoint": "http://127.0.0.1:9000",
		"s3_bucket": "b", "s3_access_key": "a", "s3_secret_key": "s", "allow_internal": false,
	})
	dst := e.t.TempDir()
	tRaw := e.callOK("create_backup_target", map[string]any{
		"name": "Contract Local Backup", "kind": "local", "local_path": dst,
		"encrypt_enabled": true, "encrypt_passphrase": "contract-backup-pass",
	})
	tID := unmarshalJSONID(e.t, tRaw, "create_backup_target")
	e.callOK("list_backup_targets", nil)
	e.callOK("update_backup_target", map[string]any{"id": tID, "name": "Contract Local Backup 2"})
	e.callOK("test_backup_target", map[string]any{"id": tID})
	e.runBackupPolicyToolContracts(tID)
	e.callOK("delete_backup_target", map[string]any{"id": tID})
}

func (e *contractEnv) runBackupPolicyToolContracts(targetID int64) {
	e.t.Helper()
	pRaw := e.callOK("create_backup_policy", map[string]any{
		"name": "Contract DB Zstd", "target_id": targetID, "scope": "db",
		"compression": "zstd", "schedule_preset": "daily", "retention_mode": "gfs",
		"gfs_daily": 7, "gfs_weekly": 4, "gfs_monthly": 6,
	})
	pID := unmarshalJSONID(e.t, pRaw, "create_backup_policy")
	e.callOK("list_backup_policies", nil)
	e.callOK("update_backup_policy", map[string]any{"id": pID, "retain_count": 10})
	runRaw := e.callOK("run_backup_policy", map[string]any{"id": pID})
	runID := unmarshalJSONID(e.t, runRaw, "run_backup_policy")
	e.callOK("list_backup_runs", map[string]any{"policy_id": pID, "limit": 10})
	e.callOK("verify_backup_run", map[string]any{"id": runID})
	e.runBackupDrillAndRestoreContracts(runID)

	var runObj directory.BackupRun
	if err := json.Unmarshal([]byte(runRaw), &runObj); err != nil || runObj.ObjectKey == "" {
		e.t.Fatalf("parse run_backup_policy object_key: err=%v raw=%s", err, runRaw)
	}
	e.callOK("list_backup_objects", map[string]any{"id": targetID})
	e.callOK("delete_backup_object", map[string]any{"id": targetID, "key": runObj.ObjectKey})
	e.callOK("delete_backup_policy", map[string]any{"id": pID})
}

func (e *contractEnv) runBackupDrillAndRestoreContracts(runID int64) {
	e.t.Helper()
	drRaw := e.callOK("run_backup_drill", map[string]any{"id": runID})
	drID := unmarshalJSONID(e.t, drRaw, "run_backup_drill")
	e.callOK("list_backup_drills", map[string]any{"run_id": runID, "limit": 10})
	e.callOK("show_backup_drill", map[string]any{"id": drID})
	e.callOK("list_backup_run_mailboxes", map[string]any{"id": runID})
	e.callOK("browse_backup_run", map[string]any{"run_id": runID, "mailbox": "alice@hermex.test", "limit": 20})
	e.callOK("restore_backup_items", map[string]any{
		"run_id": runID, "source_mailbox": "alice@hermex.test", "mode": "items",
		"message_ids": []int64{1}, "destination_mode": "recovery_folder", "destination_folder": "ContractRestore",
	})
	e.callOK("list_backup_item_restores", map[string]any{"run_id": runID, "limit": 10})
}

func TestMCPRevokePublicFolderPreservesAnyone(t *testing.T) {
	env := newContractEnv(t)
	tok, meta, err := env.dir.CreateMCPToken(env.sysID, "RevokeBugSysRW", directory.MCPScopeReadWrite, 0)
	if err != nil || meta.ID == 0 {
		t.Fatalf("CreateMCPToken: err=%v", err)
	}
	env.sess = connectMCPClient(t, env.ts.URL+"/admin/mcp", tok)
	env.callOK("create_public_folder", map[string]any{"domain": "contract.test", "name": "RevokeBug"})
	pfID := unmarshalFirstID(t, env.callOK("list_public_folders", map[string]any{"domain": "contract.test"}), "list_public_folders")
	env.callOK("grant_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "grantee": "anyone", "rights": "reviewer"})
	env.callOK("grant_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "grantee": "alice@contract.test", "rights": "editor"})
	env.callOK("revoke_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "grantee": "alice@contract.test"})

	var folders []publicFolderJSON
	raw := env.callOK("list_public_folders", map[string]any{"domain": "contract.test"})
	if err := json.Unmarshal([]byte(raw), &folders); err != nil {
		t.Fatalf("unmarshal public folders: %v", err)
	}
	hasDefault, hasAlice := findPublicGrantFlags(folders, pfID, "alice@contract.test")
	if !hasDefault {
		t.Fatalf("revoking alice removed default ('anyone') grant: %+v", folders)
	}
	if hasAlice {
		t.Fatalf("alice grant remained after revoke_public_folder: %+v", folders)
	}
	callMustFail(t, env.sess, "revoke_public_folder", map[string]any{"domain": "contract.test", "folder_id": pfID, "grantee": "missing@contract.test"})
}

func findPublicGrantFlags(folders []publicFolderJSON, fid int64, user string) (hasDefault, hasUser bool) {
	for _, f := range folders {
		if f.ID != fid {
			continue
		}
		for _, g := range f.Grants {
			if g.MemberID == 0 {
				hasDefault = true
			}
			if strings.EqualFold(g.Name, user) {
				hasUser = true
			}
		}
	}
	return hasDefault, hasUser
}

func (e *contractEnv) runCalendarToolContracts() {
	e.t.Helper()
	e.callOK("show_calendar_sharing_settings", nil)
	e.callOK("set_calendar_sharing_settings", map[string]any{
		"subscriptions_enabled":     true,
		"subscription_max_per_user": 8,
		"public_sharing_enabled":    true,
		"public_max_detail_level":   "limited",
		"public_max_links_per_user": 6,
	})
	callMustFail(e.t, e.sess, "set_calendar_sharing_settings", map[string]any{"public_max_detail_level": "invalid"})

	subID, err := e.dir.CreateCalendarSubscription(directory.CalendarSubscription{
		UserEmail: "alice@contract.test",
		Name:      "Contract Cal",
		URL:       "https://calendar.contract.test/feed.ics",
		Enabled:   true,
	})
	mustNoErr(e.t, err, "CreateCalendarSubscription")
	subsRaw := e.callOK("list_calendar_subscriptions", map[string]any{"limit": 50})
	if !strings.Contains(subsRaw, "Contract Cal") {
		e.t.Fatalf("list_calendar_subscriptions missing seeded entry: %s", subsRaw)
	}
	e.callOK("delete_calendar_subscription", map[string]any{"id": subID})

	link, err := e.dir.CreateCalendarPublicLink(directory.CalendarPublicLink{
		UserEmail:   "alice@contract.test",
		CalendarID:  "calendar",
		Label:       "Contract Public",
		DetailLevel: directory.CalendarDetailLimited,
		Enabled:     true,
	})
	mustNoErr(e.t, err, "CreateCalendarPublicLink")
	linksRaw := e.callOK("list_calendar_public_links", map[string]any{"limit": 50})
	if !strings.Contains(linksRaw, link.TokenPrefix) || strings.Contains(linksRaw, link.Token) {
		e.t.Fatalf("list_calendar_public_links token exposure mismatch: %s", linksRaw)
	}
	e.callOK("revoke_calendar_public_link", map[string]any{"id": link.ID})
	e.runHolidayToolContracts()
}

func (e *contractEnv) runHolidayToolContracts() {
	e.t.Helper()
	packsRaw := e.callOK("list_holiday_packs", map[string]any{"enabled_only": true})
	if !strings.Contains(packsRaw, `"TR"`) {
		e.t.Fatalf("list_holiday_packs missing TR: %s", packsRaw)
	}
	expRaw := e.callOK("export_holiday_pack_ics", map[string]any{"code": "TR"})
	if !strings.Contains(expRaw, "TRANSP:TRANSPARENT") {
		e.t.Fatalf("export_holiday_pack_ics missing TRANSP:TRANSPARENT: %s", expRaw)
	}
	sampleICS := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:mcp-hol@contract\r\nDTSTART;VALUE=DATE:20260707\r\nDTEND;VALUE=DATE:20260708\r\nSUMMARY:MCP Holiday\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	e.callOK("import_holiday_pack", map[string]any{"code": "ZZ-MCP", "name": "MCP Custom", "ics": sampleICS})
	disable := false
	e.callOK("set_holiday_pack_status", map[string]any{"code": "ZZ-MCP", "enabled": disable})
	e.callOK("set_domain_holiday_packs", map[string]any{"domain_id": e.dom1ID, "codes": []string{"TR"}})
	domRaw := e.callOK("show_domain_holiday_packs", map[string]any{"domain_id": e.dom1ID})
	if !strings.Contains(domRaw, `"TR"`) {
		e.t.Fatalf("show_domain_holiday_packs missing TR: %s", domRaw)
	}
	callMustFail(e.t, e.sess, "delete_holiday_pack", map[string]any{"code": "TR"})
	e.callOK("delete_holiday_pack", map[string]any{"code": "ZZ-MCP"})
	e.callOK("set_domain_holiday_packs", map[string]any{"domain_id": e.dom1ID, "codes": []string{}})
}

func (e *contractEnv) runUnsubscribeToolContracts() {
	e.t.Helper()
	e.callOK("show_unsubscribe_settings", nil)
	raw := e.callOK("set_unsubscribe_settings", map[string]any{
		"enabled":           true,
		"require_dkim":      true,
		"http_timeout_sec":  12,
		"max_scan_messages": 2500,
	})
	if !strings.Contains(raw, `"http_timeout_sec":12`) && !strings.Contains(raw, `"http_timeout_sec": 12`) {
		e.t.Fatalf("set_unsubscribe_settings response missing timeout: %s", raw)
	}
	callMustFail(e.t, e.sess, "set_unsubscribe_settings", map[string]any{"http_timeout_sec": 1})
}

func (e *contractEnv) runRSSToolContracts() {
	e.t.Helper()
	e.callOK("show_rss_settings", nil)
	raw := e.callOK("set_rss_settings", map[string]any{
		"enabled":            true,
		"http_timeout_sec":   12,
		"max_feeds_per_user": 15,
		"max_items_per_feed": 40,
	})
	if !strings.Contains(raw, `"max_feeds_per_user":15`) && !strings.Contains(raw, `"max_feeds_per_user": 15`) {
		e.t.Fatalf("set_rss_settings response missing max_feeds_per_user: %s", raw)
	}
	callMustFail(e.t, e.sess, "set_rss_settings", map[string]any{"http_timeout_sec": 1})
}

func (e *contractEnv) runKanbanToolContracts() {
	e.t.Helper()
	e.callOK("show_kanban_settings", nil)
	raw := e.callOK("set_kanban_settings", map[string]any{
		"enabled":       true,
		"todo_label":    "Board: Next",
		"waiting_label": "Board: Hold",
		"done_label":    "Board: Closed",
		"max_items":     125,
	})
	if !strings.Contains(raw, `"max_items":125`) && !strings.Contains(raw, `"max_items": 125`) {
		e.t.Fatalf("set_kanban_settings response missing max_items: %s", raw)
	}
	callMustFail(e.t, e.sess, "set_kanban_settings", map[string]any{"max_items": 5})
	callMustFail(e.t, e.sess, "set_kanban_settings", map[string]any{"todo_label": "Same", "waiting_label": "same"})
}

func (e *contractEnv) runTeamOOOToolContracts() {
	e.t.Helper()
	e.callOK("show_team_ooo_settings", nil)
	raw := e.callOK("set_team_ooo_settings", map[string]any{
		"enabled":         true,
		"max_window_days": 60,
		"max_members":     35,
	})
	if !strings.Contains(raw, `"max_window_days":60`) && !strings.Contains(raw, `"max_window_days": 60`) {
		e.t.Fatalf("set_team_ooo_settings response missing max_window_days: %s", raw)
	}
	callMustFail(e.t, e.sess, "set_team_ooo_settings", map[string]any{"max_window_days": 2})
	lr, err := e.dir.CreateLeaveRequest(directory.LeaveRequest{
		DomainID:  e.dom1ID,
		UserEmail: "alice@one.test",
		LeaveType: directory.LeaveTypeVacation,
		StartDate: "2026-10-01",
		EndDate:   "2026-10-03",
		Reason:    "Contract test",
	}, 30)
	if err != nil {
		e.t.Fatalf("CreateLeaveRequest: %v", err)
	}
	e.callOK("list_leave_requests", map[string]any{"status": "pending"})
	e.callOK("decide_leave_request", map[string]any{"id": lr.ID, "decision": "rejected", "note": "contract"})
	callMustFail(e.t, e.sess, "decide_leave_request", map[string]any{"id": 99999, "decision": "approved"})
}

func (e *contractEnv) runPrivacyProxyToolContracts() {
	e.t.Helper()
	e.callOK("show_privacy_proxy_settings", nil)
	raw := e.callOK("set_privacy_proxy_settings", map[string]any{
		"enabled":              true,
		"http_timeout_sec":     15,
		"cache_ttl_sec":        1200,
		"custom_block_domains": []string{"tracker.contract.test"},
	})
	if !strings.Contains(raw, `"http_timeout_sec":15`) && !strings.Contains(raw, `"http_timeout_sec": 15`) {
		e.t.Fatalf("set_privacy_proxy_settings response missing timeout: %s", raw)
	}
	callMustFail(e.t, e.sess, "set_privacy_proxy_settings", map[string]any{"http_timeout_sec": 1})
}

func (e *contractEnv) runDocumentPreviewToolContracts() {
	e.t.Helper()
	e.callOK("show_document_preview_settings", nil)
	raw := e.callOK("set_document_preview_settings", map[string]any{
		"enabled":               true,
		"max_code_lines":        4500,
		"onlyoffice_enabled":    true,
		"onlyoffice_url":        "https://docs.contract.test",
		"onlyoffice_jwt_secret": "contract-jwt-secret",
	})
	if strings.Contains(raw, "contract-jwt-secret") || (!strings.Contains(raw, `"max_code_lines":4500`) && !strings.Contains(raw, `"max_code_lines": 4500`)) {
		e.t.Fatalf("set_document_preview_settings unexpected response: %s", raw)
	}
	e.callOK("set_document_preview_settings", map[string]any{
		"onlyoffice_enabled":          false,
		"clear_onlyoffice_jwt_secret": true,
	})
	callMustFail(e.t, e.sess, "set_document_preview_settings", map[string]any{"max_code_lines": 10})
}

func (e *contractEnv) runRecurringMailToolContracts() {
	e.t.Helper()
	e.callOK("show_recurring_mail_settings", nil)
	raw := e.callOK("set_recurring_mail_settings", map[string]any{
		"enabled":              true,
		"max_rules_per_user":   35,
		"min_interval_minutes": 30,
	})
	if !strings.Contains(raw, `"max_rules_per_user":35`) && !strings.Contains(raw, `"max_rules_per_user": 35`) {
		e.t.Fatalf("set_recurring_mail_settings unexpected response: %s", raw)
	}
	e.callOK("list_recurring_mail_rules", map[string]any{"limit": 10})
	callMustFail(e.t, e.sess, "set_recurring_mail_settings", map[string]any{"min_interval_minutes": 0})
}

func (e *contractEnv) runStructuredCardToolContracts() {
	e.t.Helper()
	e.callOK("show_structured_card_settings", nil)
	raw := e.callOK("set_structured_card_settings", map[string]any{
		"enabled":               true,
		"require_auth_pass":     true,
		"max_cards_per_message": 6,
	})
	if !strings.Contains(raw, `"max_cards_per_message":6`) && !strings.Contains(raw, `"max_cards_per_message": 6`) {
		e.t.Fatalf("set_structured_card_settings unexpected response: %s", raw)
	}
	callMustFail(e.t, e.sess, "set_structured_card_settings", map[string]any{"max_cards_per_message": 0})
}

func (e *contractEnv) runMeetingPollToolContracts() {
	e.t.Helper()
	e.callOK("show_meeting_poll_settings", nil)
	raw := e.callOK("set_meeting_poll_settings", map[string]any{
		"enabled":            true,
		"max_slots_per_poll": 10,
	})
	if !strings.Contains(raw, `"max_slots_per_poll":10`) && !strings.Contains(raw, `"max_slots_per_poll": 10`) {
		e.t.Fatalf("set_meeting_poll_settings unexpected response: %s", raw)
	}
	e.callOK("list_meeting_polls", map[string]any{"limit": 10})
	callMustFail(e.t, e.sess, "set_meeting_poll_settings", map[string]any{"max_slots_per_poll": 1})
}

func (e *contractEnv) runVotingButtonToolContracts() {
	e.t.Helper()
	e.callOK("show_voting_button_settings", nil)
	raw := e.callOK("set_voting_button_settings", map[string]any{
		"enabled":     true,
		"max_options": 8,
	})
	if !strings.Contains(raw, `"max_options":8`) && !strings.Contains(raw, `"max_options": 8`) {
		e.t.Fatalf("set_voting_button_settings unexpected response: %s", raw)
	}
	e.callOK("list_voting_messages", map[string]any{"limit": 10})
	callMustFail(e.t, e.sess, "set_voting_button_settings", map[string]any{"max_options": 1})
}

func (e *contractEnv) runMaskedEmailToolContracts() {
	e.t.Helper()
	e.callOK("show_masked_email_settings", nil)
	raw := e.callOK("set_masked_email_settings", map[string]any{
		"enabled":        true,
		"max_per_user":   75,
		"default_format": "alnum",
	})
	if !strings.Contains(raw, `"max_per_user":75`) && !strings.Contains(raw, `"max_per_user": 75`) {
		e.t.Fatalf("set_masked_email_settings response missing max_per_user: %s", raw)
	}
	e.callOK("list_masked_emails", map[string]any{"limit": 10})
	callMustFail(e.t, e.sess, "set_masked_email_settings", map[string]any{"max_per_user": 0})
	me, err := e.dir.CreateMaskedEmail("alice@contract.test", directory.MaskedEmailCreateRequest{ForDomain: "contract.test"})
	if err != nil {
		e.t.Fatalf("CreateMaskedEmail: %v", err)
	}
	e.callOK("set_masked_email_state", map[string]any{"id": me.ID, "state": "disabled"})
	e.callOK("set_masked_email_state", map[string]any{"id": me.ID, "state": "deleted"})
	callMustFail(e.t, e.sess, "set_masked_email_state", map[string]any{"id": me.ID, "state": "enabled"})
}

func (e *contractEnv) runCentralSignatureToolContracts() {
	e.t.Helper()
	tplRaw := e.callOK("create_signature_template", map[string]any{
		"name": "ContractSig", "scope_type": "global", "priority": 10, "enabled": true,
		"direction": "external", "html_template": "<p>{name} | {title}</p>", "suppress_personal": true,
	})
	var tpl directory.CentralSignatureTemplate
	if err := json.Unmarshal([]byte(tplRaw), &tpl); err != nil || tpl.ID <= 0 {
		e.t.Fatalf("decode create_signature_template: %v raw=%s", err, tplRaw)
	}
	e.callOK("list_signature_templates", nil)
	e.callOK("show_signature_template", map[string]any{"id": tpl.ID})
	e.callOK("update_signature_template", map[string]any{
		"id": tpl.ID, "name": "ContractSigUpdated", "scope_type": "global", "priority": 5, "enabled": true,
		"direction": "external", "html_template": "<p>{name} updated</p>",
	})
	e.runCampaignBannerToolContracts()
	e.callOK("preview_central_signature", map[string]any{"sender": "alice@contract.test", "direction": "external"})
	e.callOK("delete_signature_template", map[string]any{"id": tpl.ID})
	e.callOK("show_mail_merge_settings", nil)
	e.callOK("set_mail_merge_settings", map[string]any{"max_recipients_per_job": 250, "send_delay_ms": 100})
	e.callOK("list_mail_merge_jobs", map[string]any{"limit": 10})
}

func (e *contractEnv) runCampaignBannerToolContracts() {
	e.t.Helper()
	raw := e.callOK("create_campaign_banner", map[string]any{
		"name": "ContractBanner", "scope_type": "global", "priority": 1, "enabled": true,
		"direction": "external", "position": "below_signature",
		"link_url": "https://contract.test/promo", "alt_text": "Promo",
	})
	var b directory.CampaignBanner
	if err := json.Unmarshal([]byte(raw), &b); err != nil || b.ID <= 0 {
		e.t.Fatalf("decode create_campaign_banner: %v raw=%s", err, raw)
	}
	e.callOK("list_campaign_banners", nil)
	e.callOK("show_campaign_banner", map[string]any{"id": b.ID})
	e.callOK("update_campaign_banner", map[string]any{
		"id": b.ID, "name": "ContractBannerUpdated", "scope_type": "global", "priority": 2, "enabled": true,
		"direction": "external", "position": "top_of_message",
		"link_url": "https://contract.test/promo2", "alt_text": "Promo2",
	})
	e.callOK("delete_campaign_banner", map[string]any{"id": b.ID})
}

func (e *contractEnv) runItemVersioningToolContracts() {
	e.t.Helper()
	e.callOK("show_item_version_settings", nil)
	e.callOK("set_item_version_settings", map[string]any{
		"enabled":                true,
		"include_personal":       true,
		"require_lock":           false,
		"max_revisions_per_item": 25,
		"retention_days":         60,
	})
	e.callOK("prune_item_revisions", map[string]any{
		"max_revisions_per_item": 25,
		"retention_days":         60,
	})
	e.callOK("list_item_revisions", map[string]any{"mailbox": "alice@contract.test", "message_id": 1})
	callMustFail(e.t, e.sess, "list_item_revisions", map[string]any{"message_id": 1})
}

func (e *contractEnv) runUserMCPGovernanceToolContracts() {
	e.t.Helper()
	e.callOK("show_user_mcp_settings", nil)
	e.callOK("set_user_mcp_settings", map[string]any{
		"enabled":              true,
		"allow_send":           false,
		"allow_shared":         true,
		"allow_public_folders": true,
		"rate_limit_per_min":   45,
		"max_token_ttl_days":   60,
		"max_body_bytes":       32768,
	})
	aliceID, found, err := e.dir.UserID("alice@contract.test")
	if err != nil || !found {
		e.t.Fatalf("UserID(alice@contract.test): found=%v err=%v", found, err)
	}
	rawTok, info, err := e.dir.CreateUserMCPToken(aliceID, "Client", []string{directory.UserMCPScopeMailRead}, 0)
	if err != nil || rawTok == "" {
		e.t.Fatalf("CreateUserMCPToken: %v", err)
	}
	e.callOK("list_user_mcp_tokens", nil)
	e.callOK("revoke_user_mcp_token", map[string]any{"id": info.ID})
	callMustFail(e.t, e.sess, "revoke_user_mcp_token", map[string]any{"id": 0})
}

func (e *contractEnv) runJITAccessToolContracts() {
	e.t.Helper()
	e.callOK("show_jit_settings", nil)
	e.callOK("set_jit_settings", map[string]any{
		"enabled":              true,
		"default_duration_min": 60,
		"max_duration_min":     240,
		"min_reason_len":       10,
		"require_approval":     false,
		"notify_enabled":       false,
		"allowed_permissions":  []string{directory.PermSystemAdmin, directory.PermComplianceAdmin, directory.PermDiscoveryManagement},
	})
	eligRaw := e.callOK("create_jit_eligibility", map[string]any{
		"username":         "alice@contract.test",
		"permission":       directory.PermComplianceAdmin,
		"max_duration_min": 120,
		"require_approval": true,
		"note":             "contract test",
	})
	var elig directory.JITEligibility
	if err := json.Unmarshal([]byte(eligRaw), &elig); err != nil || elig.ID == 0 {
		e.t.Fatalf("parse create_jit_eligibility: %v raw=%s", err, eligRaw)
	}
	e.callOK("list_jit_eligibilities", nil)
	grantRaw := e.callOK("grant_jit_access", map[string]any{
		"username":     "alice@contract.test",
		"permission":   directory.PermComplianceAdmin,
		"duration_min": 60,
		"reason":       "INC-4001 contract verification",
	})
	var g directory.JITGrant
	if err := json.Unmarshal([]byte(grantRaw), &g); err != nil || g.ID == 0 {
		e.t.Fatalf("parse grant_jit_access: %v raw=%s", err, grantRaw)
	}
	e.callOK("list_jit_grants", map[string]any{"status": directory.JITStatusActive})
	e.callOK("show_jit_grant", map[string]any{"id": g.ID})
	e.callOK("revoke_jit_grant", map[string]any{"id": g.ID, "note": "done"})
	aliceID, found, err := e.dir.UserID("alice@contract.test")
	if err != nil || !found {
		e.t.Fatalf("UserID(alice@contract.test): found=%v err=%v", found, err)
	}
	pend, err := e.dir.RequestJITGrant(aliceID, directory.Permission{Name: directory.PermComplianceAdmin}, 30, "INC-4002 pending approval check", "alice@contract.test")
	if err != nil {
		e.t.Fatalf("RequestJITGrant pending: %v", err)
	}
	e.callOK("approve_jit_grant", map[string]any{"id": pend.ID, "note": "approved"})
	pend2, err := e.dir.RequestJITGrant(aliceID, directory.Permission{Name: directory.PermComplianceAdmin}, 30, "INC-4003 pending deny check", "alice@contract.test")
	if err != nil {
		e.t.Fatalf("RequestJITGrant pending 2: %v", err)
	}
	e.callOK("deny_jit_grant", map[string]any{"id": pend2.ID, "note": "denied"})
	e.callOK("run_jit_sweep", nil)
	e.callOK("delete_jit_eligibility", map[string]any{"id": elig.ID})
	callMustFail(e.t, e.sess, "revoke_jit_grant", map[string]any{"id": 0})
}

func (e *contractEnv) runSecurityCenterToolContracts() {
	e.t.Helper()
	e.callOK("show_security_center_settings", nil)
	e.callOK("set_security_center_settings", map[string]any{
		"enabled":                   true,
		"geoip_mmdb_path":           "",
		"alert_email_enabled":       false,
		"suspicious_fail_threshold": 4,
		"suspicious_window_min":     20,
		"retention_days":            60,
		"dedup_window_sec":          30,
	})
	e.callOK("list_login_history", map[string]any{"limit": 10})
	e.callOK("revoke_all_user_access", map[string]any{"email": "alice@contract.test"})
	e.callOK("run_login_alert_sweep", nil)
	callMustFail(e.t, e.sess, "set_security_center_settings", map[string]any{"suspicious_fail_threshold": 999})
	e.runGeoIPContract()
}

func (e *contractEnv) runGeoIPContract() {
	e.t.Helper()
	mmdbData := buildMinimalContractMMDB()
	sum := sha256.Sum256(mmdbData)
	sumHex := hex.EncodeToString(sum[:])
	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(mmdbData); err != nil {
			e.t.Errorf("geoip mock write: %v", err)
		}
	}))
	defer geoSrv.Close()

	e.srv.SetGeoIPUpdateConfig(0, e.t.TempDir())
	e.callOK("show_geoip_update", nil)
	callMustFail(e.t, e.sess, "set_geoip_update", map[string]any{
		"enabled":         true,
		"source_mode":     "custom_url",
		"custom_url":      "https://example.com/GeoLite2-City.tar.gz",
		"checksum_url":    "",
		"expected_sha256": "",
	})
	e.callOK("set_geoip_update", map[string]any{
		"enabled":            true,
		"source_mode":        "custom_url",
		"custom_url":         geoSrv.URL + "/geo.mmdb",
		"expected_sha256":    sumHex,
		"allow_internal_url": true,
		"interval_hours":     24,
	})
	e.callOK("run_geoip_update", nil)
	e.callOK("set_geoip_update", map[string]any{
		"enabled":            false,
		"source_mode":        "maxmind",
		"custom_url":         "",
		"checksum_url":       "",
		"expected_sha256":    "",
		"allow_internal_url": false,
		"interval_hours":     168,
	})
	e.callOK("set_security_center_settings", map[string]any{"geoip_mmdb_path": ""})
}

func buildMinimalContractMMDB() []byte {
	var buf []byte
	buf = append(buf, 0, 0, 1, 0, 0, 1)
	buf = append(buf, make([]byte, 16)...)
	buf = append(buf, "\xab\xcd\xefMaxMind.com"...)
	buf = append(buf, 0xe3) // map size 3
	buf = append(buf, 0x4a)
	buf = append(buf, "node_count"...)
	buf = append(buf, 0xc4, 0, 0, 0, 1)
	buf = append(buf, 0x4b)
	buf = append(buf, "record_size"...)
	buf = append(buf, 0xa2, 0, 24)
	buf = append(buf, 0x4a)
	buf = append(buf, "ip_version"...)
	buf = append(buf, 0xa2, 0, 4)
	return buf
}

func (e *contractEnv) runTransactionalToolContracts() {
	e.t.Helper()
	e.callOK("list_transactional_keys", nil)
	raw := e.callOK("create_transactional_key", map[string]any{
		"name":             "ContractTx",
		"scope_type":       "domain",
		"scope_id":         e.dom1ID,
		"allowed_senders":  []string{"noreply@contract.test"},
		"hourly_quota":     50,
		"default_priority": 2,
	})
	var created struct {
		Key  string                         `json:"key"`
		Info directory.TransactionalKeyInfo `json:"info"`
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.Info.ID == 0 {
		e.t.Fatalf("create_transactional_key invalid response: err=%v raw=%s", err, raw)
	}
	e.callOK("show_transactional_key", map[string]any{"id": created.Info.ID})
	e.callOK("update_transactional_key", map[string]any{"id": created.Info.ID, "hourly_quota": 75, "default_priority": 4})
	e.callOK("set_transactional_key_status", map[string]any{"id": created.Info.ID, "enabled": false})
	e.callOK("get_transactional_key_usage", map[string]any{"id": created.Info.ID, "hours": 6})
	e.callOK("prune_transactional_state", nil)
	callMustFail(e.t, e.sess, "create_transactional_key", map[string]any{"name": "", "scope_type": "domain", "scope_id": e.dom1ID})
	e.callOK("delete_transactional_key", map[string]any{"id": created.Info.ID})
}

func (e *contractEnv) runConditionalAccessToolContracts() {
	e.t.Helper()
	e.callOK("list_conditional_access_policies", nil)
	raw := e.callOK("create_conditional_access_policy", map[string]any{
		"name":                  "ContractCA",
		"scope_type":            "domain",
		"scope_id":              e.dom1ID,
		"enabled":               true,
		"allowed_cidrs":         []string{"198.51.100.0/24"},
		"block_basic_protocols": []string{"imap"},
	})
	var created directory.ConditionalAccessPolicy
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.ID == 0 {
		e.t.Fatalf("create_conditional_access_policy invalid response: err=%v raw=%s", err, raw)
	}
	e.callOK("show_conditional_access_policy", map[string]any{"id": created.ID})
	e.callOK("update_conditional_access_policy", map[string]any{
		"id":         created.ID,
		"name":       "ContractCA2",
		"scope_type": "domain",
		"scope_id":   e.dom1ID,
		"enabled":    true,
	})
	e.callOK("set_conditional_access_status", map[string]any{"id": created.ID, "enabled": false})
	e.callOK("evaluate_conditional_access", map[string]any{
		"user": "alice@contract.test", "protocol": "imap", "auth_method": "password", "client_ip": "198.51.100.1",
	})
	callMustFail(e.t, e.sess, "create_conditional_access_policy", map[string]any{
		"name": "BadCA", "scope_type": "domain", "scope_id": e.dom1ID, "allowed_cidrs": []string{"invalid"},
	})
	e.callOK("delete_conditional_access_policy", map[string]any{"id": created.ID})
}

func (e *contractEnv) runApprovalToolContracts() {
	e.t.Helper()
	e.callOK("show_approval_settings", nil)
	e.callOK("set_approval_settings", map[string]any{"enabled": false, "ttl_hours": 24, "min_reason_len": 0})
	e.callOK("list_approvals", map[string]any{"status": "pending"})
	uid, found, err := e.dir.UserID("alice@contract.test")
	if err != nil || !found {
		e.t.Fatalf("UserID alice: found=%v err=%v", found, err)
	}
	rDeny, err := e.dir.CreateApprovalRequest(directory.ApprovalRequest{
		Action: directory.ApprovalActionDomainDelete, TargetType: "domain", TargetLabel: "contract.test",
		PayloadJSON: `{"domain_id":99999,"delete_files":false}`, RequestedByUserID: uid, RequestedByLogin: "alice@contract.test",
	})
	if err != nil {
		e.t.Fatalf("create deny req: %v", err)
	}
	e.callOK("show_approval", map[string]any{"id": rDeny.ID})
	e.callOK("deny_request", map[string]any{"id": rDeny.ID, "note": "contract deny"})
	rCancel, err := e.dir.CreateApprovalRequest(directory.ApprovalRequest{
		Action: directory.ApprovalActionArchivePurge, TargetType: "user", TargetLabel: "alice@contract.test",
		PayloadJSON: `{"email":"alice@contract.test"}`, RequestedByUserID: uid, RequestedByLogin: "alice@contract.test",
	})
	if err != nil {
		e.t.Fatalf("create cancel req: %v", err)
	}
	e.callOK("cancel_approval", map[string]any{"id": rCancel.ID, "note": "contract cancel"})
	rApprove, err := e.dir.CreateApprovalRequest(directory.ApprovalRequest{
		Action: directory.ApprovalActionEDiscoveryItemExport, TargetType: "mailbox", TargetLabel: "alice@contract.test#1",
		PayloadJSON: `{"email":"alice@contract.test","message_id":1}`, RequestedByUserID: uid, RequestedByLogin: "alice@contract.test",
	})
	if err != nil {
		e.t.Fatalf("create approve req: %v", err)
	}
	e.callOK("approve_request", map[string]any{"id": rApprove.ID, "note": "contract approve"})
	callMustFail(e.t, e.sess, "set_approval_settings", map[string]any{"ttl_hours": 9999})
	e.callOK("show_alias_request_settings", nil)
	callMustFail(e.t, e.sess, "set_alias_request_settings", map[string]any{"max_pending_per_user": 0})
	e.callOK("set_alias_request_settings", map[string]any{
		"enabled": true, "allow_temporary": true, "max_pending_per_user": 5, "max_temporary_days": 90, "request_ttl_hours": 72,
	})
	e.callOK("sweep_expired_aliases", nil)
	e.callOK("set_alias_request_settings", map[string]any{"enabled": false})
}

func (e *contractEnv) runOffboardingToolContracts() {
	e.t.Helper()
	raw := e.callOK("offboard_user", map[string]any{
		"email":   "alice@contract.test",
		"dry_run": true,
	})
	if !strings.Contains(raw, `"dry_run":true`) {
		e.t.Fatalf("offboard_user dry_run unexpected response: %s", raw)
	}
	callMustFail(e.t, e.sess, "offboard_user", map[string]any{
		"email":      "alice@contract.test",
		"eas_action": "invalid",
	})
}

func (e *contractEnv) runMailboxAuditToolContracts() {
	e.t.Helper()
	e.callOK("show_mailbox_audit_settings", nil)
	e.callOK("set_mailbox_audit_settings", map[string]any{"enabled": true, "owner_access": false})
	raw := e.callOK("search_mailbox_audit", map[string]any{"limit": 10})
	if !strings.Contains(raw, `"entries"`) {
		e.t.Fatalf("search_mailbox_audit missing entries key: %s", raw)
	}
}

func (e *contractEnv) runIRMToolContracts() {
	e.t.Helper()
	e.callOK("show_irm_settings", nil)
	e.callOK("set_irm_settings", map[string]any{
		"enabled":                true,
		"external_policy":        directory.IRMExternalBlock,
		"enforce_imap_pop3_jmap": true,
		"watermark_enabled":      true,
		"watermark_text":         "{email} | {template}",
		"watermark_opacity":      20,
	})
	tplRaw := e.callOK("create_irm_template", map[string]any{
		"name":              "ContractIRM",
		"description":       "Contract test",
		"reply_allowed":     true,
		"reply_all_allowed": true,
		"watermark_enabled": true,
		"watermark_text":    "{email} CONTRACT",
		"enabled":           true,
	})
	var tpl directory.IRMTemplate
	if err := json.Unmarshal([]byte(tplRaw), &tpl); err != nil {
		e.t.Fatalf("decode create_irm_template: %v", err)
	}
	listRaw := e.callOK("list_irm_templates", nil)
	if !strings.Contains(listRaw, "ContractIRM") {
		e.t.Fatalf("list_irm_templates missing created entry: %s", listRaw)
	}
	e.callOK("update_irm_template", map[string]any{
		"id":            tpl.ID,
		"name":          "ContractIRM",
		"print_allowed": true,
		"enabled":       true,
	})
	e.callOK("delete_irm_template", map[string]any{"id": tpl.ID})
}

type contractAVExecutor struct {
	dir  *directory.SQLDirectory
	root string
}

func (c *contractAVExecutor) Preview(id int64) (quarantine.Preview, error) {
	return mta.PreviewAVQuarantine(c.dir, func(int64) string { return "" }, id)
}

func (c *contractAVExecutor) LoadRaw(id int64) ([]byte, error) {
	return mta.ReadAVQuarantinePayload(c.dir, func(int64) string { return "" }, id)
}

func (c *contractAVExecutor) Release(id int64, recipients []string, actor, reason string) (directory.QuarantineRecord, []string, error) {
	return mta.ReleaseAVQuarantine(c.dir, nil, nil, c.dir, func(int64) string { return "" }, id, recipients, actor, reason, time.Now())
}

func (e *contractEnv) runClusterHAToolContracts() {
	e.t.Helper()
	e.callOK("show_cluster_ha_settings", nil)
	callMustFail(e.t, e.sess, "set_cluster_ha_settings", map[string]any{"probe_interval_seconds": 9999})
	e.callOK("set_cluster_ha_settings", map[string]any{"probe_interval_seconds": 15, "auto_failover_enabled": true})
	e.callOK("list_cluster_health", nil)
	e.callOK("probe_cluster_health", nil)
	callMustFail(e.t, e.sess, "reset_node_circuit", map[string]any{"node_id": 99})
	e.callOK("reset_node_circuit", map[string]any{"node_id": 0})
	e.callOK("plan_cluster_rebalance", nil)
	e.callOK("execute_cluster_rebalance", map[string]any{"max_moves": 1})
	callMustFail(e.t, e.sess, "get_pod_drain_status", map[string]any{"node_id": 99})
	e.callOK("get_pod_drain_status", map[string]any{"node_id": 0})
	e.callOK("drain_pod", map[string]any{"node_id": 0, "reason": "mcp-contract", "timeout_seconds": 1, "ignore_deferred_mail": true, "force": true})
	e.callOK("list_pod_drains", map[string]any{"node_id": 0, "limit": 5})
	e.callOK("resume_pod", map[string]any{"node_id": 0})

	callMustFail(e.t, e.sess, "set_dag_policy", map[string]any{"name": "", "scope_type": "global", "copy_count": 2, "sync_interval_seconds": 30})
	polRaw := e.callOK("set_dag_policy", map[string]any{
		"name":                  "mcp-contract-dag",
		"scope_type":            "global",
		"copy_count":            2,
		"sync_interval_seconds": 30,
		"target_nodes":          []int{0, 1},
	})
	polID := unmarshalJSONID(e.t, polRaw, "set_dag_policy")
	e.callOK("list_dag_policies", nil)
	e.callOK("list_dag_copies", map[string]any{"store_kind": "primary"})
	callMustFail(e.t, e.sess, "sync_dag_copy", map[string]any{"store_key": "bad-key"})
	e.callOK("sync_dag_copy", map[string]any{"store_key": "user:alice@contract.test", "target_node": 1})
	e.callOK("switchover_dag_copy", map[string]any{"store_key": "user:alice@contract.test", "target_node": 1})
	e.callOK("failover_dag_copy", map[string]any{"store_key": "user:alice@contract.test", "target_node": 1, "force": true})
	e.callOK("reseed_dag_copy", map[string]any{"store_key": "user:alice@contract.test", "target_node": 1})
	e.callOK("list_dag_events", map[string]any{"limit": 10})
	e.callOK("delete_dag_policy", map[string]any{"id": polID})
}

func (e *contractEnv) runMessageTraceToolContracts() {
	e.t.Helper()
	const contractOTelID = "7bf92f3577b34da6a3ce929d0e0e4736"
	const contractTP = "00-" + contractOTelID + "-70f067aa0ba902b7-00"
	tid, err := e.dir.RecordMessageTrace(directory.MessageTrace{
		OTelTraceID: contractOTelID,
		Traceparent: contractTP,
		MessageID:   "<contract-trace@contract.test>",
		Direction:   directory.TraceDirectionInbound,
		Source:      "smtp",
		Sender:      "sender@other.test",
		Recipient:   "alice@contract.test",
		Subject:     "Contract Trace",
		Status:      directory.TraceStatusReceived,
	})
	mustNoErr(e.t, err, "RecordMessageTrace")
	mustNoErr(e.t, e.dir.AppendMessageTraceEvent(tid, directory.MessageTraceEvent{
		SpanID:  "70f067aa0ba902b7",
		Stage:   directory.TraceStageReceive,
		Status:  directory.TraceStatusReceived,
		Summary: "accepted",
	}, directory.MessageTracePatch{}), "AppendMessageTraceEvent")

	listRaw := e.callOK("search_message_traces", map[string]any{"recipient": "alice@contract.test", "otel_trace_id": contractOTelID, "traceparent": contractTP, "limit": 10})
	if !strings.Contains(listRaw, tid) {
		e.t.Fatalf("search_message_traces missing trace %s: %s", tid, listRaw)
	}
	detRaw := e.callOK("show_message_trace", map[string]any{"trace_id": tid})
	if !strings.Contains(detRaw, "accepted") {
		e.t.Fatalf("show_message_trace missing event summary: %s", detRaw)
	}
	e.callOK("show_message_trace_settings", nil)
	e.callOK("set_message_trace_settings", map[string]any{"enabled": true, "retention_days": 45})
	callMustFail(e.t, e.sess, "set_message_trace_settings", map[string]any{"enabled": true, "retention_days": 0})
	callMustFail(e.t, e.sess, "show_message_trace", map[string]any{"trace_id": ""})
}

func (e *contractEnv) runZAPToolContracts() {
	e.t.Helper()
	st, err := objectstore.Open(e.aliceDir)
	mustNoErr(e.t, err, "open alice store for zap contract")
	rawMsg := "Message-ID: <contract-zap@evil.test>\r\nFrom: phish@evil.test\r\nTo: alice@contract.test\r\nSubject: Contract ZAP\r\n\r\nClick https://contract-evil.test/login\r\n"
	info, aErr := st.AppendMessage(mapi.PrivateFIDInbox, []byte(rawMsg), time.Now().UTC(), 0)
	mustNoErr(e.t, aErr, "seed zap contract message")
	if info.ID <= 0 {
		e.t.Fatalf("unexpected seeded message info: %+v", info)
	}
	mustNoErr(e.t, st.Close(), "close alice store for zap contract")

	runRaw := e.callOK("run_zap", map[string]any{
		"action": "quarantine", "scope_type": "domain", "scope_domain_id": e.dom1ID,
		"urls": []string{"contract-evil.test"}, "reason": "mcp contract",
	})
	var runResp struct {
		Job directory.ZAPJob `json:"job"`
	}
	mustNoErr(e.t, json.Unmarshal([]byte(runRaw), &runResp), "decode run_zap")
	if runResp.Job.ID <= 0 || runResp.Job.MessagesPurged != 1 {
		e.t.Fatalf("unexpected run_zap output: %s", runRaw)
	}
	listRaw := e.callOK("list_zap_jobs", map[string]any{"limit": 10})
	if !strings.Contains(listRaw, fmt.Sprintf(`"id":%d`, runResp.Job.ID)) {
		e.t.Fatalf("list_zap_jobs missing job %d: %s", runResp.Job.ID, listRaw)
	}
	showRaw := e.callOK("show_zap_job", map[string]any{"id": runResp.Job.ID})
	if !strings.Contains(showRaw, "contract-zap@evil.test") {
		e.t.Fatalf("show_zap_job missing matched message: %s", showRaw)
	}
	rbRaw := e.callOK("rollback_zap_job", map[string]any{"job_id": runResp.Job.ID})
	if !strings.Contains(rbRaw, `"restored":1`) {
		e.t.Fatalf("rollback_zap_job did not restore 1: %s", rbRaw)
	}
	e.callOK("show_zap_settings", nil)
	e.callOK("set_zap_settings", map[string]any{
		"enabled": true, "auto_clamav_enabled": true, "default_action": "quarantine",
		"lookback_hours": 48, "poll_interval_seconds": 300,
	})
	e.callOK("trigger_zap_clamav_scan", map[string]any{"lookback_hours": 24, "dry_run": true})
	callMustFail(e.t, e.sess, "set_zap_settings", map[string]any{
		"enabled": true, "auto_clamav_enabled": true, "default_action": "bad",
		"lookback_hours": 48, "poll_interval_seconds": 300,
	})
	callMustFail(e.t, e.sess, "show_zap_job", map[string]any{"id": 0})
	callMustFail(e.t, e.sess, "rollback_zap_job", map[string]any{"job_id": 0})
}

func (e *contractEnv) runAntiBECToolContracts() {
	e.t.Helper()
	e.callOK("show_antibec_policy", map[string]any{"scope_type": "global"})
	e.callOK("set_antibec_policy", map[string]any{
		"scope_type": "domain", "scope_id": e.dom1ID,
		"external_tag_enabled": true, "external_banner_enabled": false,
		"bec_enabled": true, "auto_protect_directory": true, "protect_own_domains": true,
		"lookalike_max_distance": 1, "vip_action": "tag", "lookalike_action": "quarantine",
	})
	vipRaw := e.callOK("create_antibec_vip", map[string]any{
		"scope_type": "domain", "scope_id": e.dom1ID,
		"display_name": "Contract CEO", "email": "ceo@contract.test",
	})
	var vip directory.AntiBECVIP
	mustNoErr(e.t, json.Unmarshal([]byte(vipRaw), &vip), "decode create_antibec_vip")
	if vip.ID <= 0 {
		e.t.Fatalf("unexpected vip id: %s", vipRaw)
	}
	listRaw := e.callOK("list_antibec_vips", map[string]any{"scope_type": "domain", "scope_id": e.dom1ID})
	if !strings.Contains(listRaw, "Contract CEO") {
		e.t.Fatalf("list_antibec_vips missing vip: %s", listRaw)
	}
	simRaw := e.callOK("test_antibec", map[string]any{
		"domain_id": e.dom1ID, "from_header": `"Contract CEO" <scam@evil.test>`,
		"envelope_from": "scam@evil.test", "subject": "Urgent Wire",
	})
	if !strings.Contains(simRaw, "vip_impersonation") {
		e.t.Fatalf("test_antibec expected vip_impersonation: %s", simRaw)
	}
	e.callOK("list_antibec_events", map[string]any{"limit": 10})
	e.callOK("delete_antibec_vip", map[string]any{"id": vip.ID})
	e.callOK("delete_antibec_policy", map[string]any{"scope_type": "domain", "scope_id": e.dom1ID})
	callMustFail(e.t, e.sess, "delete_antibec_policy", map[string]any{"scope_type": "global", "scope_id": 0})
	callMustFail(e.t, e.sess, "delete_antibec_vip", map[string]any{"id": 0})
}

func (e *contractEnv) runDynamicGroupAndDomainAliasToolContracts() {
	e.t.Helper()
	filter := map[string]any{
		"match_mode": "all",
		"rules":      []map[string]string{{"field": "department", "operator": "equals", "value": "Engineering"}},
	}
	e.callOK("preview_mlist_filter", map[string]any{"domain": "contract.test", "filter": filter})
	e.callOK("create_mlist", map[string]any{"listname": "dyn@contract.test", "type": 3, "privilege": 2, "filter": filter})
	e.callOK("set_mlist_filter", map[string]any{"listname": "dyn@contract.test", "filter": filter})
	callMustFail(e.t, e.sess, "set_mlist_filter", map[string]any{"listname": "dyn@contract.test", "filter": map[string]any{}})
	showMListRaw := e.callOK("show_mlist", map[string]any{"listname": "dyn@contract.test"})
	if !strings.Contains(showMListRaw, "Engineering") {
		e.t.Fatalf("show_mlist missing dynamic filter: %s", showMListRaw)
	}
	createdRaw := e.callOK("create_domain_alias", map[string]any{
		"alias_domain": "mirror.contract.test", "target_domain": "contract.test",
		"allow_send_as": true, "mta_sts_enabled": true,
	})
	if !strings.Contains(createdRaw, "mirror.contract.test") {
		e.t.Fatalf("create_domain_alias unexpected result: %s", createdRaw)
	}
	listRaw := e.callOK("list_domain_aliases", nil)
	if !strings.Contains(listRaw, "mirror.contract.test") {
		e.t.Fatalf("list_domain_aliases missing alias: %s", listRaw)
	}
	e.callOK("show_domain_alias", map[string]any{"alias": "mirror.contract.test"})
	e.callOK("update_domain_alias", map[string]any{"alias": "mirror.contract.test", "allow_send_as": false})
	e.callOK("dns_records", map[string]any{"domain": "mirror.contract.test"})
	e.callOK("generate_dkim", map[string]any{"domain": "mirror.contract.test", "selector": "hermex"})
	e.callOK("list_dkim", map[string]any{"domain": "mirror.contract.test"})
	e.callOK("enable_dkim", map[string]any{"domain": "mirror.contract.test", "selector": "hermex"})
	e.callOK("delete_domain_alias", map[string]any{"alias": "mirror.contract.test"})
	callMustFail(e.t, e.sess, "show_domain_alias", map[string]any{"alias": "missing.contract.test"})
}

func (e *contractEnv) runMailFlowSimulatorToolContracts() {
	e.t.Helper()
	raw := e.callOK("simulate_mail_flow", map[string]any{
		"from":       "ext@outside.example",
		"recipients": []string{"alice@contract.test"},
		"subject":    "Contract Sim",
		"body":       "Hello",
	})
	if !strings.Contains(raw, `"dry_run":true`) {
		e.t.Fatalf("simulate_mail_flow missing dry_run=true: %s", raw)
	}
	callMustFail(e.t, e.sess, "simulate_mail_flow", map[string]any{"from": "ext@outside.example"})
}

func (e *contractEnv) runExecutiveBriefToolContracts() {
	e.t.Helper()
	e.callOK("preview_executive_brief", map[string]any{"scope_type": "domain", "scope_id": e.dom1ID, "lookback_days": 7, "lang": "tr"})
	createdRaw := e.callOK("create_executive_brief", map[string]any{
		"name": "Contract Brief", "scope_type": "domain", "scope_id": e.dom1ID,
		"enabled": true, "day_of_week": 1, "hour_utc": 8, "lang": "en",
		"auto_include_admins": true, "include_pdf": true, "live_dns_checks": false, "lookback_days": 7,
	})
	var pol directory.ExecutiveBriefPolicy
	if err := json.Unmarshal([]byte(createdRaw), &pol); err != nil || pol.ID <= 0 {
		e.t.Fatalf("create_executive_brief decode: id=%d err=%v raw=%s", pol.ID, err, createdRaw)
	}
	e.callOK("list_executive_briefs", nil)
	e.callOK("show_executive_brief", map[string]any{"id": pol.ID})
	e.callOK("update_executive_brief", map[string]any{
		"id": pol.ID, "name": "Contract Brief Updated", "scope_type": pol.ScopeType, "scope_id": pol.ScopeID,
		"enabled": pol.Enabled, "day_of_week": pol.DayOfWeek, "hour_utc": pol.HourUTC, "lang": pol.Lang,
		"auto_include_admins": pol.AutoIncludeAdmins, "include_pdf": pol.IncludePDF, "live_dns_checks": pol.LiveDNSChecks, "lookback_days": pol.LookbackDays,
	})
	sendRaw := e.callOK("send_executive_brief", map[string]any{"id": pol.ID})
	var sent struct {
		Run directory.ExecutiveBriefRun `json:"run"`
	}
	if err := json.Unmarshal([]byte(sendRaw), &sent); err != nil || sent.Run.ID <= 0 {
		e.t.Fatalf("send_executive_brief decode: err=%v raw=%s", err, sendRaw)
	}
	e.callOK("list_executive_brief_runs", map[string]any{"policy_id": pol.ID, "limit": 10})
	e.callOK("show_executive_brief_run", map[string]any{"id": sent.Run.ID})
	e.callOK("delete_executive_brief", map[string]any{"id": pol.ID})
	callMustFail(e.t, e.sess, "show_executive_brief", map[string]any{"id": 0})
}

func (e *contractEnv) runPhishingSimToolContracts() {
	e.t.Helper()
	e.callOK("list_phishing_sim_templates", nil)
	e.callOK("show_phishing_sim_template", map[string]any{"id": 1})
	tplRaw := e.callOK("create_phishing_sim_template", map[string]any{
		"name": "Contract Sim Tpl", "mode": "link_click", "lang": "en",
		"sender_email": "sim@contract.example", "subject": "Sim Subject",
		"html_body": `<a href="{{LINK}}">Open</a>`, "training_title": "Training",
		"training_body": "Body", "scope_type": "domain", "scope_id": e.dom1ID,
	})
	var tpl directory.PhishingSimTemplate
	if err := json.Unmarshal([]byte(tplRaw), &tpl); err != nil || tpl.ID <= 0 {
		e.t.Fatalf("create_phishing_sim_template decode: id=%d err=%v raw=%s", tpl.ID, err, tplRaw)
	}
	e.callOK("update_phishing_sim_template", map[string]any{
		"id": tpl.ID, "name": "Contract Sim Tpl 2", "mode": "link_click", "lang": "en",
		"sender_email": "sim@contract.example", "subject": "Sim Subject 2",
		"html_body": `<a href="{{LINK}}">Open</a>`, "training_title": "Training",
		"training_body": "Body", "scope_type": "domain", "scope_id": e.dom1ID,
	})
	campRaw := e.callOK("create_phishing_sim_campaign", map[string]any{
		"name": "Contract Sim Camp", "template_id": 1, "scope_type": "domain",
		"scope_id": e.dom1ID, "target_type": "domain", "lang": "en",
	})
	var camp directory.PhishingSimCampaign
	if err := json.Unmarshal([]byte(campRaw), &camp); err != nil || camp.ID <= 0 {
		e.t.Fatalf("create_phishing_sim_campaign decode: id=%d err=%v raw=%s", camp.ID, err, campRaw)
	}
	e.callOK("list_phishing_sim_campaigns", nil)
	e.callOK("show_phishing_sim_campaign", map[string]any{"id": camp.ID})
	e.callOK("launch_phishing_sim_campaign", map[string]any{"id": camp.ID})
	e.callOK("get_phishing_sim_metrics", map[string]any{"id": camp.ID})
	e.callOK("cancel_phishing_sim_campaign", map[string]any{"id": camp.ID})
	callMustFail(e.t, e.sess, "delete_phishing_sim_template", map[string]any{"id": 1})
	e.callOK("delete_phishing_sim_template", map[string]any{"id": tpl.ID})
}

func (e *contractEnv) runWORMToolContracts() {
	e.t.Helper()
	tRaw := e.callOK("create_worm_target", map[string]any{
		"name": "Contract WORM", "kind": "local_worm", "local_path": e.t.TempDir(),
		"lock_mode": "GOVERNANCE", "default_retention_days": 30, "tsa_mode": "self_signed", "enabled": true,
	})
	var tgt directory.WORMTarget
	if err := json.Unmarshal([]byte(tRaw), &tgt); err != nil || tgt.ID <= 0 {
		e.t.Fatalf("create_worm_target decode: id=%d err=%v raw=%s", tgt.ID, err, tRaw)
	}
	e.callOK("list_worm_targets", nil)
	e.callOK("show_worm_target", map[string]any{"id": tgt.ID})
	e.callOK("test_worm_target", map[string]any{"id": tgt.ID})
	e.callWORMPolicyAndRecordContracts(tgt.ID)
	e.callOK("delete_worm_target", map[string]any{"id": tgt.ID})
	callMustFail(e.t, e.sess, "show_worm_target", map[string]any{"id": 0})
}

func (e *contractEnv) callWORMPolicyAndRecordContracts(targetID int64) {
	e.t.Helper()
	pRaw := e.callOK("create_worm_policy", map[string]any{
		"name": "Contract WORM Pol", "target_id": targetID, "scope_type": "domain", "scope_id": e.dom1ID,
		"source_type": "both", "lock_mode": "GOVERNANCE", "retention_days": 30, "enabled": true,
	})
	var pol directory.WORMPolicy
	if err := json.Unmarshal([]byte(pRaw), &pol); err != nil || pol.ID <= 0 {
		e.t.Fatalf("create_worm_policy decode: id=%d err=%v", pol.ID, err)
	}
	e.callOK("list_worm_policies", nil)
	sRaw := e.callOK("seal_worm_eml", map[string]any{
		"target_id": targetID, "policy_id": pol.ID, "source_type": "journaling",
		"scope_type": "domain", "scope_id": e.dom1ID, "raw_eml": "From: a@contract.test\r\n\r\nhi\r\n",
	})
	var rec directory.WORMRecord
	if err := json.Unmarshal([]byte(sRaw), &rec); err != nil || rec.ID <= 0 {
		e.t.Fatalf("seal_worm_eml decode: id=%d err=%v", rec.ID, err)
	}
	e.callOK("list_worm_records", map[string]any{"target_id": targetID, "limit": 10})
	e.callOK("show_worm_record", map[string]any{"id": rec.ID})
	e.callOK("verify_worm_record", map[string]any{"id": rec.ID})
	e.callOK("verify_worm_chain", map[string]any{"id": targetID})
	e.callOK("extend_worm_retention", map[string]any{"id": rec.ID, "retain_until": rec.RetainUntil + 86400})
	e.callOK("set_worm_legal_hold", map[string]any{"id": rec.ID, "legal_hold": true})
	e.callOK("set_worm_legal_hold", map[string]any{"id": rec.ID, "legal_hold": false})
	e.callOK("flush_worm_queue", nil)
	e.callOK("delete_worm_policy", map[string]any{"id": pol.ID})
}

func (e *contractEnv) runExpiringGrantToolContracts() {
	e.t.Helper()
	e.callOK("show_expiring_grant_settings", nil)
	e.callOK("set_expiring_grant_settings", map[string]any{
		"notifications_enabled": true, "pre_expiry_warning_hours": 24,
		"max_forward_days": 30, "max_delegate_days": 30,
		"require_expiry_external_forward": false, "allow_user_self_forward": true, "allow_user_external_forward": false,
	})
	exp := time.Now().UTC().Unix() + 3600
	gRaw := e.callOK("create_expiring_grant", map[string]any{
		"owner_username": "alice@contract.test", "grant_type": "forward",
		"target": "bob@contract.test", "forward_type": 0, "expires_at": exp, "reason": "contract test",
	})
	var g directory.ExpiringGrant
	if err := json.Unmarshal([]byte(gRaw), &g); err != nil || g.ID <= 0 {
		e.t.Fatalf("create_expiring_grant decode: id=%d err=%v raw=%s", g.ID, err, gRaw)
	}
	e.callOK("list_expiring_grants", map[string]any{"owner": "alice@contract.test"})
	e.callOK("show_expiring_grant", map[string]any{"id": g.ID})
	e.callOK("extend_expiring_grant", map[string]any{"id": g.ID, "expires_at": exp + 3600})
	e.callOK("run_expiring_grants_sweep", nil)
	e.callOK("revoke_expiring_grant", map[string]any{"id": g.ID})
	callMustFail(e.t, e.sess, "show_expiring_grant", map[string]any{"id": 0})
}

func (e *contractEnv) runDMARCSPFToolContracts() {
	e.t.Helper()
	e.callOK("list_dmarc_failures", map[string]any{"domain": "contract.test"})
	e.callOK("summarize_dmarc_failures", map[string]any{"domain": "contract.test"})
	e.callOK("show_domain_dmarc_policy", map[string]any{"domain": "contract.test"})
	e.callOK("set_domain_dmarc_policy", map[string]any{
		"domain": "contract.test", "p": "quarantine", "sp": "none", "pct": 100,
		"adkim": "r", "aspf": "r", "rua_uri": "mailto:postmaster@contract.test",
		"ruf_enabled": true, "ruf_uri": "mailto:ruf@contract.test", "fo": "1", "redact_ruf_pii": true,
	})
	e.callOK("simulate_dmarc_policy", map[string]any{"domain": "contract.test", "adkim": "r", "aspf": "r", "days": 30})
	e.callOK("validate_spf", map[string]any{"domain": "contract.test", "record": "v=spf1 ip4:198.51.100.1 -all"})
	e.callOK("set_spf_flattener", map[string]any{
		"domain": "contract.test", "enabled": true,
		"source_record": "v=spf1 ip4:198.51.100.1 -all", "refresh_interval_s": 600,
	})
	e.callOK("show_spf_flattener", map[string]any{"domain": "contract.test"})
	e.callOK("refresh_spf_flattener", map[string]any{"domain": "contract.test"})
	callMustFail(e.t, e.sess, "set_domain_dmarc_policy", map[string]any{"domain": "contract.test", "p": "bogus", "pct": 100})
}

func (e *contractEnv) runWorkspaceToolContracts() {
	e.t.Helper()
	raw := e.callOK("create_workspace", map[string]any{
		"name": "Contract WS", "slug": "contract-ws", "domain": "contract.test", "category": "project",
		"members": []map[string]any{{"email": "alice@contract.test", "role": "owner", "copy_inbox": true}},
	})
	var created struct {
		Data directory.TeamWorkspace `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.Data.ID == "" {
		e.t.Fatalf("create_workspace decode: id=%q err=%v raw=%s", created.Data.ID, err, raw)
	}
	id := created.Data.ID
	e.callOK("list_workspaces", map[string]any{"query": "contract-ws"})
	e.callOK("show_workspace", map[string]any{"id": id})
	e.callOK("update_workspace", map[string]any{"id": id, "name": "Contract WS v2", "copy_to_members": true})
	e.callOK("set_workspace_members", map[string]any{
		"id":      id,
		"members": []map[string]any{{"email": "alice@contract.test", "role": "owner", "copy_inbox": true}},
	})
	e.callOK("archive_workspace", map[string]any{"id": id})
	e.callOK("unarchive_workspace", map[string]any{"id": id})
	e.callOK("resync_workspace", map[string]any{"id": id})
	e.callOK("delete_workspace", map[string]any{"id": id, "delete_mailbox": true})
	callMustFail(e.t, e.sess, "show_workspace", map[string]any{"id": id})
}

func (e *contractEnv) seedContractContactDuplicates() (int64, int64) {
	e.t.Helper()
	st, err := objectstore.OpenExisting(e.aliceDir)
	if err != nil {
		e.t.Fatalf("open alice store: %v", err)
	}
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameEmail1Address})
	if err != nil {
		e.t.Fatalf("named prop email1: %v", err)
	}
	emTag := mapi.MakeTag(ids[0], mapi.PtUnicode)
	id1, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Contract Dup Ada"},
		{Tag: emTag, Value: "contract-dup@contract.test"},
	}})
	if err != nil {
		e.t.Fatalf("create contact 1: %v", err)
	}
	id2, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Contract Ada D"},
		{Tag: emTag, Value: "contract-dup@contract.test"},
		{Tag: mapi.PrCompanyName, Value: "Contract Labs"},
	}})
	if err != nil {
		e.t.Fatalf("create contact 2: %v", err)
	}
	if err := st.Close(); err != nil {
		e.t.Fatalf("close alice store: %v", err)
	}
	return id1, id2
}

func (e *contractEnv) runContactDedupToolContracts() {
	e.t.Helper()
	e.callOK("show_contact_dedup_settings", map[string]any{})
	e.callOK("set_contact_dedup_settings", map[string]any{
		"enabled": true, "allow_gal_enrichment": true, "allow_mail_enrichment": true,
		"allow_cross_folder": true, "name_similarity_threshold": 0.85, "undo_retention_days": 30,
	})
	callMustFail(e.t, e.sess, "set_contact_dedup_settings", map[string]any{"name_similarity_threshold": 0.1})

	id1, id2 := e.seedContractContactDuplicates()
	scanRaw := e.callOK("scan_contact_duplicates", map[string]any{"email": "alice@contract.test", "cross_folder": false})
	var sr contactdedup.ScanResult
	if err := json.Unmarshal([]byte(scanRaw), &sr); err != nil || len(sr.Clusters) == 0 {
		e.t.Fatalf("scan_contact_duplicates raw=%s err=%v", scanRaw, err)
	}
	mergeRaw := e.callOK("merge_contact_duplicates", map[string]any{
		"email": "alice@contract.test", "primary_id": id1, "secondary_ids": []int64{id2},
	})
	var mr contactdedup.MergeResult
	if err := json.Unmarshal([]byte(mergeRaw), &mr); err != nil || mr.HistoryID <= 0 {
		e.t.Fatalf("merge_contact_duplicates raw=%s err=%v", mergeRaw, err)
	}
	e.callOK("list_contact_merge_history", map[string]any{"email": "alice@contract.test", "limit": 10})
	e.callOK("undo_contact_merge", map[string]any{"email": "alice@contract.test", "history_id": mr.HistoryID})
	e.callOK("batch_merge_contact_duplicates", map[string]any{
		"email": "alice@contract.test", "min_confidence": 0.9, "dry_run": true,
	})
	e.callOK("scan_contact_enrichment", map[string]any{"email": "alice@contract.test"})
	e.callOK("apply_contact_enrichment", map[string]any{
		"email": "alice@contract.test",
		"items": []map[string]any{{"contact_id": id1, "changes": []map[string]any{{"field": "office", "value": "HQ", "source": "gal"}}}},
	})
}

func (e *contractEnv) runStorageAnalyticsToolContracts() {
	e.t.Helper()
	e.callOK("show_storage_analytics_settings", map[string]any{})
	e.callOK("set_storage_analytics_settings", map[string]any{
		"enabled": true, "snapshot_hour_utc": 3, "inactive_days_default": 60, "retention_days": 180,
	})
	e.callOK("set_chargeback_rate", map[string]any{
		"org_id": 0, "currency": "USD", "price_per_mailbox_cents": 500,
		"price_per_shared_cents": 200, "included_gib_per_mailbox": 10,
		"price_per_gib_cents": 50, "price_per_1k_outbound_cents": 25,
	})
	callMustFail(e.t, e.sess, "set_chargeback_rate", map[string]any{"org_id": 0, "currency": "INVALID"})
	e.callOK("list_chargeback_rates", map[string]any{})
	e.callOK("run_storage_snapshot", map[string]any{})
	overviewRaw := e.callOK("storage_analytics_overview", map[string]any{"days": 30, "inactive_days": 60})
	if !strings.Contains(overviewRaw, "total_used_bytes") {
		e.t.Fatalf("storage_analytics_overview missing total_used_bytes: %s", overviewRaw)
	}
	csvRaw := e.callOK("storage_analytics_chargeback", map[string]any{"days": 30, "format": "csv"})
	if !strings.Contains(csvRaw, "snapshot_date,org_id,org_name") {
		e.t.Fatalf("storage_analytics_chargeback csv missing header: %s", csvRaw)
	}
	e.callOK("delete_chargeback_rate", map[string]any{"org_id": 0})
}

func (e *contractEnv) runDNSSyncToolContracts() {
	e.t.Helper()
	e.callOK("show_dns_sync_settings", map[string]any{})
	e.callOK("set_dns_sync_settings", map[string]any{
		"enabled": true, "check_interval_minutes": 30, "default_ttl_seconds": 300, "run_retention_days": 14,
	})
	callMustFail(e.t, e.sess, "set_dns_sync_settings", map[string]any{"check_interval_minutes": 1})
	e.callOK("list_dns_sync_policies", map[string]any{})
	e.callOK("show_domain_dns_sync", map[string]any{"domain": "contract.test"})
	callMustFail(e.t, e.sess, "set_domain_dns_sync", map[string]any{"domain": "contract.test", "mode": "bad_mode"})

	state := &mockDNSWebhookState{records: map[string]mockDNSWebhookRec{}}
	hook := startMockDNSWebhook(e.t, state)
	defer hook.Close()
	provID, err := e.dir.CreateACMEDNSProvider(directory.ACMEDNSProvider{
		Name:     "contract-dnssync-wh",
		Provider: directory.ACMEDNSProviderWebhook,
		Enabled:  true,
		Config:   map[string]string{"endpoint": hook.URL, "allow_internal": "true"},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		if _, dErr := e.dir.DeleteACMEDNSProvider(provID); dErr != nil {
			e.t.Logf("cleanup provider: %v", dErr)
		}
	})
	e.callOK("set_domain_dns_sync", map[string]any{
		"domain": "contract.test", "mode": "auto_repair", "provider_id": provID, "record_groups": []string{"mx", "spf"},
	})
	planRaw := e.callOK("plan_domain_dns_sync", map[string]any{"domain": "contract.test"})
	var planOut struct {
		RunID int64 `json:"run_id"`
	}
	if uErr := json.Unmarshal([]byte(planRaw), &planOut); uErr != nil || planOut.RunID <= 0 {
		e.t.Fatalf("plan_domain_dns_sync raw=%s err=%v", planRaw, uErr)
	}
	e.callOK("apply_domain_dns_sync", map[string]any{"domain": "contract.test"})
	e.callOK("run_dns_sync_sweep", map[string]any{})
	e.callOK("list_dns_sync_runs", map[string]any{"domain": "contract.test", "limit": 10})
	e.callOK("show_dns_sync_run", map[string]any{"id": planOut.RunID})
	callMustFail(e.t, e.sess, "show_dns_sync_run", map[string]any{"id": 0})
}

func (e *contractEnv) runDomainOnboardingToolContracts() {
	e.t.Helper()
	e.callOK("show_domain_onboarding_settings", map[string]any{})
	e.callOK("set_domain_onboarding_settings", map[string]any{
		"enabled": true, "public_signup_enabled": false, "check_interval_minutes": 10,
		"token_ttl_hours": 72, "auto_dkim": true, "auto_dns_sync": true, "auto_acme": true,
		"default_dns_sync_mode": "detect_only",
	})
	callMustFail(e.t, e.sess, "set_domain_onboarding_settings", map[string]any{"check_interval_minutes": 0})
	raw := e.callOK("create_domain_onboarding", map[string]any{
		"domain_name": "contract-onboard.test", "create_org": true, "org_name": "ContractOnboard",
	})
	var created struct {
		Request struct {
			ID int64 `json:"id"`
		} `json:"request"`
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.Request.ID <= 0 {
		e.t.Fatalf("create_domain_onboarding raw=%s err=%v", raw, err)
	}
	reqID := created.Request.ID
	e.callOK("list_domain_onboarding", map[string]any{"status": "pending", "limit": 10})
	e.callOK("show_domain_onboarding", map[string]any{"id": reqID})
	callMustFail(e.t, e.sess, "show_domain_onboarding", map[string]any{"id": 0})
	e.callOK("verify_domain_onboarding", map[string]any{"id": reqID})
	callMustFail(e.t, e.sess, "retry_domain_onboarding", map[string]any{"id": reqID})
	e.callOK("run_domain_onboarding_sweep", map[string]any{})
	e.callOK("cancel_domain_onboarding", map[string]any{"id": reqID})

	actRaw := e.callOK("create_domain_onboarding", map[string]any{
		"domain_name": "contract-onboard-active.test", "create_org": true, "org_name": "ContractOnboardAct",
	})
	var actCreated struct {
		Request struct {
			ID                int64  `json:"id"`
			VerifyRecordName  string `json:"verify_record_name"`
			VerifyRecordValue string `json:"verify_record_value"`
		} `json:"request"`
	}
	if err := json.Unmarshal([]byte(actRaw), &actCreated); err != nil || actCreated.Request.ID <= 0 {
		e.t.Fatalf("create_domain_onboarding active raw=%s err=%v", actRaw, err)
	}
	prevRes := e.srv.resolver
	e.srv.resolver = fakeResolver{txt: map[string][]string{
		actCreated.Request.VerifyRecordName: {actCreated.Request.VerifyRecordValue},
	}}
	defer func() { e.srv.resolver = prevRes }()
	e.callOK("verify_domain_onboarding", map[string]any{"id": actCreated.Request.ID})
	e.callOK("retry_domain_onboarding", map[string]any{"id": actCreated.Request.ID})
}

func (e *contractEnv) runStatusPageToolContracts() {
	e.t.Helper()
	e.callOK("show_status_page_settings", map[string]any{})
	e.callOK("set_status_page_settings", map[string]any{
		"enabled": true, "title": "Contract Status", "refresh_seconds": 30,
		"auto_incident_enabled": false, "auto_incident_threshold": 3, "incident_history_days": 30,
	})
	callMustFail(e.t, e.sess, "set_status_page_settings", map[string]any{"refresh_seconds": 5})
	e.callOK("show_public_status", map[string]any{})
	e.callOK("refresh_public_status", map[string]any{})
	raw := e.callOK("create_status_incident", map[string]any{
		"kind": "maintenance", "title": "Contract Maint", "status": "scheduled",
		"components": []string{"smtp"}, "message": "Planned contract window",
	})
	var inc struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(raw), &inc); err != nil || inc.ID <= 0 {
		e.t.Fatalf("create_status_incident raw=%s err=%v", raw, err)
	}
	e.callOK("list_status_incidents", map[string]any{"kind": "maintenance", "limit": 10})
	e.callOK("show_status_incident", map[string]any{"id": inc.ID})
	callMustFail(e.t, e.sess, "show_status_incident", map[string]any{"id": 0})
	e.callOK("update_status_incident", map[string]any{"id": inc.ID, "title": "Contract Maint Updated", "status": "in_progress"})
	e.callOK("add_status_incident_update", map[string]any{"id": inc.ID, "status": "completed", "message": "Done"})
	e.callOK("delete_status_incident", map[string]any{"id": inc.ID})
}

func (e *contractEnv) runMobilePushToolContracts() {
	e.t.Helper()
	e.callOK("show_mobile_push_config", map[string]any{})
	e.callOK("set_mobile_push_config", map[string]any{
		"scope_type":                "global",
		"enabled":                   true,
		"payload_mode":              "wakeup",
		"apns_enabled":              true,
		"fcm_enabled":               true,
		"unifiedpush_enabled":       true,
		"unifiedpush_vapid_enabled": true,
	})
	e.callOK("set_mobile_push_config", map[string]any{
		"scope_type":          "domain",
		"domain_id":           e.dom1ID,
		"enabled":             true,
		"unifiedpush_enabled": true,
	})
	callMustFail(e.t, e.sess, "set_mobile_push_config", map[string]any{"scope_type": "invalid"})
	callMustFail(e.t, e.sess, "delete_mobile_push_config", map[string]any{"domain_id": 0})

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer upSrv.Close()
	dev, err := e.dir.UpsertMobilePushDevice(directory.MobilePushDevice{
		DomainID:    e.dom1ID,
		Username:    "alice@contract.test",
		Provider:    directory.MobilePushProviderUnifiedPush,
		Protocol:    directory.MobilePushProtocolWebmail,
		DeviceName:  "Contract Phone",
		DeviceToken: upSrv.URL,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	// Enable allow_internal so the test push reaches the loopback stub.
	e.callOK("list_mobile_push_devices", map[string]any{"domain_id": e.dom1ID})
	callMustFail(e.t, e.sess, "test_mobile_push_device", map[string]any{"id": 0})
	e.callOK("test_mobile_push_device", map[string]any{"id": dev.ID})
	e.callOK("list_mobile_push_deliveries", map[string]any{"domain_id": e.dom1ID, "limit": 10})
	e.callOK("dispatch_mobile_push", map[string]any{"limit": 10})
	e.callOK("mobile_push_summary", map[string]any{"domain_id": e.dom1ID})
	e.callOK("prune_dead_mobile_push_devices", map[string]any{"domain_id": e.dom1ID})
	callMustFail(e.t, e.sess, "delete_mobile_push_device", map[string]any{"id": 0})
	e.callOK("delete_mobile_push_device", map[string]any{"id": dev.ID})
	e.callOK("delete_mobile_push_config", map[string]any{"domain_id": e.dom1ID})
}

func newContractESTServer(t *testing.T) *httptest.Server {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Contract CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, rerr := io.ReadAll(r.Body)
		if rerr != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		csrDER, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
		if derr != nil {
			http.Error(w, "bad csr b64", http.StatusBadRequest)
			return
		}
		csr, perr := x509.ParseCertificateRequest(csrDER)
		if perr != nil {
			http.Error(w, "bad csr", http.StatusBadRequest)
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(9), Subject: csr.Subject, EmailAddresses: csr.EmailAddresses,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		}
		der, cerr := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
		if cerr != nil {
			http.Error(w, "sign err", http.StatusInternalServerError)
			return
		}
		if _, werr := w.Write(der); werr != nil {
			t.Error(werr)
		}
	}))
}

func (e *contractEnv) runSMIMEGatewayToolContracts() {
	estSrv := newContractESTServer(e.t)
	defer estSrv.Close()
	e.srv.SetSMIMEWebmailSecret([]byte("0123456789abcdef0123456789abcdef"))
	e.callOK("list_smime_issuers", map[string]any{"domain_id": e.dom1ID})
	issuerRes := e.callOK("create_smime_issuer", map[string]any{
		"domain_id": e.dom1ID, "name": "Contract EST", "protocol": "est", "enabled": true,
		"endpoint_url": estSrv.URL, "est_auth_mode": "none", "allow_internal": true,
	})
	var issOut struct {
		Issuer directory.SMIMEIssuerProfile `json:"issuer"`
	}
	if err := json.Unmarshal([]byte(issuerRes), &issOut); err != nil || issOut.Issuer.ID == 0 {
		e.t.Fatalf("create_smime_issuer parse failed: %v %s", err, issuerRes)
	}
	e.callOK("update_smime_issuer", map[string]any{
		"id": issOut.Issuer.ID, "domain_id": e.dom1ID, "name": "Contract EST v2", "protocol": "est",
		"enabled": true, "endpoint_url": estSrv.URL, "est_auth_mode": "none", "allow_internal": true,
	})
	callMustFail(e.t, e.sess, "update_smime_issuer", map[string]any{"id": 0, "name": "x", "protocol": "est", "endpoint_url": "https://x"})
	e.callOK("enroll_smime_user", map[string]any{"username": "alice@contract.test", "domain_id": e.dom1ID, "profile_id": issOut.Issuer.ID, "force": true})
	e.callOK("list_smime_user_certs", map[string]any{"domain_id": e.dom1ID, "limit": 10})
	callMustFail(e.t, e.sess, "enroll_smime_user", map[string]any{"username": ""})
	e.callOK("delete_smime_issuer", map[string]any{"id": issOut.Issuer.ID})
	callMustFail(e.t, e.sess, "delete_smime_issuer", map[string]any{"id": 0})
	e.runGatewayEncToolContracts()
	e.runSpamTrapToolContracts()
	e.runRoutingMatrixToolContracts()
}

func (e *contractEnv) runGatewayEncToolContracts() {
	e.callOK("list_gateway_encryption_rules", map[string]any{"domain_id": e.dom1ID})
	ruleRes := e.callOK("create_gateway_encryption_rule", map[string]any{
		"domain_id": e.dom1ID, "name": "Partner Rule", "partner_domain": "partner.test",
		"enabled": true, "mode": "auto", "policy": "opportunistic",
	})
	var ruleOut struct {
		Rule directory.GatewayEncryptionRule `json:"rule"`
	}
	if err := json.Unmarshal([]byte(ruleRes), &ruleOut); err != nil || ruleOut.Rule.ID == 0 {
		e.t.Fatalf("create_gateway_encryption_rule parse failed: %v %s", err, ruleRes)
	}
	e.callOK("update_gateway_encryption_rule", map[string]any{
		"id": ruleOut.Rule.ID, "domain_id": e.dom1ID, "name": "Partner Rule v2", "partner_domain": "partner.test",
		"enabled": true, "mode": "smime", "policy": "require",
	})
	callMustFail(e.t, e.sess, "delete_gateway_encryption_rule", map[string]any{"id": 0})
	e.callOK("delete_gateway_encryption_rule", map[string]any{"id": ruleOut.Rule.ID})
	e.callOK("list_gateway_partner_keys", map[string]any{"domain_id": e.dom1ID})
	keyRes := e.callOK("upsert_gateway_partner_key", map[string]any{
		"domain_id": e.dom1ID, "partner_domain": "partner.test", "kind": "smime_cert",
		"fingerprint": "abcdef0123456789", "key_data": "CERTDATA", "enabled": true,
	})
	var keyOut struct {
		Key directory.GatewayPartnerKey `json:"key"`
	}
	if err := json.Unmarshal([]byte(keyRes), &keyOut); err != nil || keyOut.Key.ID == 0 {
		e.t.Fatalf("upsert_gateway_partner_key parse failed: %v %s", err, keyRes)
	}
	e.callOK("list_gateway_encryption_events", map[string]any{"domain_id": e.dom1ID, "limit": 10})
	callMustFail(e.t, e.sess, "delete_gateway_partner_key", map[string]any{"id": 0})
	e.callOK("delete_gateway_partner_key", map[string]any{"id": keyOut.Key.ID})
}

func (e *contractEnv) runSpamTrapToolContracts() {
	e.callOK("show_spam_trap_settings", nil)
	e.callOK("set_spam_trap_settings", map[string]any{"enabled": true, "auto_train_bayes": true, "bayes_weight": 2, "block_ip_threshold": 2})
	trapRaw := e.callOK("create_spam_trap", map[string]any{
		"address": "mcp-trap@contract.test", "trap_type": "pristine", "smtp_action": "sink", "note": "contract test",
	})
	var trap directory.SpamTrap
	if err := json.Unmarshal([]byte(trapRaw), &trap); err != nil || trap.ID == 0 {
		e.t.Fatalf("create_spam_trap parse failed: %v %s", err, trapRaw)
	}
	if listRaw := e.callOK("list_spam_traps", nil); !strings.Contains(listRaw, "mcp-trap@contract.test") {
		e.t.Fatalf("list_spam_traps missing trap: %s", listRaw)
	}
	e.callOK("update_spam_trap", map[string]any{"id": trap.ID, "smtp_action": "reject", "enabled": true})
	e.callOK("test_spam_trap", map[string]any{"address": "mcp-trap@contract.test", "remote_ip": "198.51.100.7", "mail_from": "spammer@evil.example"})
	e.callOK("block_spam_trap_ip", map[string]any{"ip": "198.51.100.7", "ttl_hours": 1, "reason": "contract"})
	if ipsRaw := e.callOK("list_spam_trap_blocked_ips", nil); !strings.Contains(ipsRaw, "198.51.100.7") {
		e.t.Fatalf("list_spam_trap_blocked_ips missing IP: %s", ipsRaw)
	}
	callMustFail(e.t, e.sess, "block_spam_trap_ip", map[string]any{"ip": "127.0.0.1"})
	e.callOK("unblock_spam_trap_ip", map[string]any{"ip": "198.51.100.7"})
	e.callOK("list_spam_trap_hits", map[string]any{"trap_id": trap.ID, "limit": 10})
	e.callOK("spam_trap_stats", map[string]any{"hours": 24})
	e.callOK("prune_spam_traps", nil)
	callMustFail(e.t, e.sess, "delete_spam_trap", map[string]any{"id": 0})
	e.callOK("delete_spam_trap", map[string]any{"id": trap.ID})
}

func (e *contractEnv) runRoutingMatrixToolContracts() {
	raw := e.callOK("create_routing_rule", map[string]any{
		"domain_id": e.dom1ID, "name": "mcp-wildcard", "priority": 25,
		"domain_match_mode": "wildcard_single", "domain_pattern": "*.contract.test",
		"local_match_mode": "regex", "local_pattern": "^inv-([0-9]+)$",
		"target_type": "mailbox", "target_value": "alice@contract.test",
		"target_folder": "Invoices/$1", "stop_processing": true,
	})
	var rule directory.RecipientRoutingRule
	if err := json.Unmarshal([]byte(raw), &rule); err != nil || rule.ID == 0 {
		e.t.Fatalf("create_routing_rule parse failed: %v %s", err, raw)
	}
	if listRaw := e.callOK("list_routing_rules", map[string]any{"domain_id": e.dom1ID}); !strings.Contains(listRaw, "mcp-wildcard") {
		e.t.Fatalf("list_routing_rules missing rule: %s", listRaw)
	}
	e.callOK("update_routing_rule", map[string]any{"id": rule.ID, "priority": 15, "enabled": true})
	simRaw := e.callOK("simulate_routing_rule", map[string]any{"recipient": "inv-42@eu.contract.test", "sender": "x@ext.test"})
	if !strings.Contains(simRaw, "Invoices/42") {
		e.t.Fatalf("simulate_routing_rule unexpected output: %s", simRaw)
	}
	e.callOK("list_routing_hits", map[string]any{"rule_id": rule.ID, "limit": 10})
	e.callOK("routing_matrix_stats", map[string]any{"hours": 24})
	callMustFail(e.t, e.sess, "delete_routing_rule", map[string]any{"id": 0})
	callMustFail(e.t, e.sess, "create_routing_rule", map[string]any{"domain_id": e.dom1ID, "name": "bad", "domain_match_mode": "regex", "domain_pattern": "[invalid", "target_type": "drop"})
	e.callOK("delete_routing_rule", map[string]any{"id": rule.ID})
}

func (e *contractEnv) runFederationToolContracts() {
	e.t.Helper()
	e.callOK("show_federation_settings", nil)
	e.callOK("set_federation_settings", map[string]any{
		"enabled": true, "token_ttl_seconds": 120, "clock_skew_seconds": 60, "max_window_days": 42, "allow_internal": false,
	})
	callMustFail(e.t, e.sess, "set_federation_settings", map[string]any{
		"enabled": true, "token_ttl_seconds": 5, "clock_skew_seconds": 60, "max_window_days": 42,
	})
	e.callOK("rotate_federation_key", nil)
	raw := e.callOK("create_federation_relationship", map[string]any{
		"name": "Contract Partner", "source_domain": "contract.test", "partner_domain": "partner.contract.test",
		"enabled": true, "target_type": "local", "auth_mode": "hmac",
		"outbound_detail": "availability_only", "inbound_detail": "availability_only", "shared_secret": "contract-secret-123",
	})
	var rel directory.FederationRelationship
	if err := json.Unmarshal([]byte(raw), &rel); err != nil || rel.ID == 0 {
		e.t.Fatalf("create_federation_relationship parse failed: %v %s", err, raw)
	}
	if listRaw := e.callOK("list_federation_relationships", nil); !strings.Contains(listRaw, "Contract Partner") {
		e.t.Fatalf("list_federation_relationships missing entry: %s", listRaw)
	}
	e.callOK("update_federation_relationship", map[string]any{
		"id": rel.ID, "name": "Contract Partner 2", "source_domain": "contract.test", "partner_domain": "partner.contract.test",
		"enabled": true, "target_type": "local", "auth_mode": "hmac",
		"outbound_detail": "limited_details", "inbound_detail": "availability_only",
	})
	e.callOK("rotate_federation_secret", map[string]any{"id": rel.ID})
	e.callOK("test_federation_relationship", map[string]any{"id": rel.ID})
	e.callOK("list_federation_logs", map[string]any{"relationship_id": rel.ID, "limit": 10})
	callMustFail(e.t, e.sess, "delete_federation_relationship", map[string]any{"id": 0})
	e.callOK("delete_federation_relationship", map[string]any{"id": rel.ID})
}

func (e *contractEnv) runABPHABToolContracts() {
	e.t.Helper()
	abpID := e.runABPToolContracts()
	e.runHABToolContracts()
	callMustFail(e.t, e.sess, "delete_abp", map[string]any{"id": 0})
	e.callOK("delete_abp", map[string]any{"id": abpID})
}

func (e *contractEnv) runABPToolContracts() int64 {
	e.t.Helper()
	raw := e.callOK("create_abp", map[string]any{
		"name": "Contract ABP", "scope_type": "domain", "scope_id": e.dom1ID,
		"enabled": true, "gal_departments": []string{"Engineering"},
	})
	var pol directory.AddressBookPolicy
	if err := json.Unmarshal([]byte(raw), &pol); err != nil || pol.ID == 0 {
		e.t.Fatalf("create_abp parse failed: %v %s", err, raw)
	}
	if listRaw := e.callOK("list_abps", nil); !strings.Contains(listRaw, "Contract ABP") {
		e.t.Fatalf("list_abps missing entry: %s", listRaw)
	}
	e.callOK("update_abp", map[string]any{
		"id": pol.ID, "name": "Contract ABP 2", "scope_type": "domain", "scope_id": e.dom1ID,
		"enabled": true, "gal_departments": []string{"Security"}, "block_cross_abp_freebusy": true,
	})
	callMustFail(e.t, e.sess, "create_abp", map[string]any{
		"name": "Bad Expr", "scope_type": "domain", "scope_id": e.dom1ID,
		"enabled": true, "gal_filter_expr": "(department == ",
	})
	e.callOK("preview_abp", map[string]any{"id": pol.ID})
	e.callOK("set_domain_default_abp", map[string]any{"domain_id": e.dom1ID, "abp_id": pol.ID})
	e.callOK("assign_user_abp", map[string]any{"username": "alice@contract.test", "abp_id": pol.ID})
	e.callOK("list_abp_assignments", nil)
	return pol.ID
}

func (e *contractEnv) runHABToolContracts() {
	e.t.Helper()
	raw := e.callOK("create_hab_group", map[string]any{
		"scope_type": "domain", "scope_id": e.dom1ID, "name": "Contract Dept",
		"seniority_index": 50, "enabled": true,
	})
	var grp directory.HABGroup
	if err := json.Unmarshal([]byte(raw), &grp); err != nil || grp.ID == 0 {
		e.t.Fatalf("create_hab_group parse failed: %v %s", err, raw)
	}
	if listRaw := e.callOK("list_hab_groups", nil); !strings.Contains(listRaw, "Contract Dept") {
		e.t.Fatalf("list_hab_groups missing entry: %s", listRaw)
	}
	e.callOK("update_hab_group", map[string]any{
		"id": grp.ID, "scope_type": "domain", "scope_id": e.dom1ID, "name": "Contract Dept 2",
		"seniority_index": 80, "enabled": true,
	})
	e.callOK("set_hab_group_members", map[string]any{
		"group_id": grp.ID,
		"members":  []map[string]any{{"email": "alice@contract.test", "seniority_index": 90}},
	})
	e.callOK("set_user_hierarchy", map[string]any{
		"username": "alice@contract.test", "manager_email": "", "seniority_index": 90,
	})
	e.callOK("get_hab_tree", map[string]any{"caller": "alice@contract.test"})
	callMustFail(e.t, e.sess, "delete_hab_group", map[string]any{"id": 0})
	e.callOK("delete_hab_group", map[string]any{"id": grp.ID})
}

func (e *contractEnv) runOutlookSyncToolContracts() {
	e.t.Helper()
	sfRaw := e.callOK("create_user_search_folder", map[string]any{
		"email": "alice@contract.test",
		"input": map[string]any{"name": "Contract SF", "subject": "invoice"},
	})
	var sf objectstore.SearchFolderSummary
	if err := json.Unmarshal([]byte(sfRaw), &sf); err != nil || sf.ID <= 0 {
		e.t.Fatalf("create_user_search_folder parse failed: %v %s", err, sfRaw)
	}
	if listRaw := e.callOK("list_user_search_folders", map[string]any{"email": "alice@contract.test"}); !strings.Contains(listRaw, "Contract SF") {
		e.t.Fatalf("list_user_search_folders missing item: %s", listRaw)
	}
	e.callOK("update_user_search_folder", map[string]any{
		"email": "alice@contract.test", "id": sf.ID,
		"input": map[string]any{"name": "Contract SF 2", "subject": "receipt"},
	})
	callMustFail(e.t, e.sess, "delete_user_search_folder", map[string]any{"email": "alice@contract.test", "id": 0})
	e.callOK("delete_user_search_folder", map[string]any{"email": "alice@contract.test", "id": sf.ID})

	e.runQuickStepAndCategoryToolContracts()
}

func (e *contractEnv) runQuickStepAndCategoryToolContracts() {
	e.t.Helper()
	qsRaw := e.callOK("create_user_quick_step", map[string]any{
		"email": "alice@contract.test",
		"quick_step": map[string]any{
			"name":    "Contract QS",
			"ordinal": 1,
			"actions": []map[string]any{{"type": "mark_read"}, {"type": "archive"}},
		},
	})
	var qs struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(qsRaw), &qs); err != nil || qs.ID <= 0 {
		e.t.Fatalf("create_user_quick_step parse failed: %v %s", err, qsRaw)
	}
	if listRaw := e.callOK("list_user_quick_steps", map[string]any{"email": "alice@contract.test"}); !strings.Contains(listRaw, "Contract QS") {
		e.t.Fatalf("list_user_quick_steps missing item: %s", listRaw)
	}
	e.callOK("update_user_quick_step", map[string]any{
		"email": "alice@contract.test", "id": qs.ID,
		"quick_step": map[string]any{
			"name":    "Contract QS 2",
			"ordinal": 2,
			"actions": []map[string]any{{"type": "mark_unread"}},
		},
	})
	callMustFail(e.t, e.sess, "delete_user_quick_step", map[string]any{"email": "alice@contract.test", "id": 0})
	e.callOK("delete_user_quick_step", map[string]any{"email": "alice@contract.test", "id": qs.ID})

	e.callOK("set_user_categories", map[string]any{
		"email":      "alice@contract.test",
		"categories": []map[string]any{{"name": "Contract Cat", "color_index": 3, "keyboard_shortcut": 2}},
	})
	if catRaw := e.callOK("list_user_categories", map[string]any{"email": "alice@contract.test"}); !strings.Contains(catRaw, "Contract Cat") {
		e.t.Fatalf("list_user_categories missing item: %s", catRaw)
	}
}

func (e *contractEnv) runIPDefenseToolContracts() {
	e.t.Helper()
	if raw := e.callOK("show_ip_defense_settings", nil); !strings.Contains(raw, "auth_fail_threshold") {
		e.t.Fatalf("show_ip_defense_settings unexpected: %s", raw)
	}
	e.callOK("set_ip_defense_settings", map[string]any{"auth_fail_threshold": 12, "tarpit_enabled": true})
	if raw := e.callOK("get_ip_defense_stats", nil); !strings.Contains(raw, "active_bans") {
		e.t.Fatalf("get_ip_defense_stats unexpected: %s", raw)
	}
	banID := unmarshalJSONID(e.t, e.callOK("ban_ip", map[string]any{"target": "203.0.113.0/24", "ttl_seconds": 300, "reason": "contract"}), "ban_ip")
	if raw := e.callOK("list_ip_bans", map[string]any{"include_expired": true}); !strings.Contains(raw, "203.0.113.0/24") {
		e.t.Fatalf("list_ip_bans missing CIDR: %s", raw)
	}
	if raw := e.callOK("test_ip_defense", map[string]any{"ip": "203.0.113.42", "kind": "auth_fail"}); !strings.Contains(raw, `"blocked":true`) {
		e.t.Fatalf("test_ip_defense expected blocked: %s", raw)
	}
	allowID := unmarshalJSONID(e.t, e.callOK("add_ip_allowlist", map[string]any{"target": "203.0.113.42", "note": "contract"}), "add_ip_allowlist")
	if raw := e.callOK("list_ip_allowlist", nil); !strings.Contains(raw, "203.0.113.42") {
		e.t.Fatalf("list_ip_allowlist missing entry: %s", raw)
	}
	if raw := e.callOK("test_ip_defense", map[string]any{"ip": "203.0.113.42"}); !strings.Contains(raw, `"exempt":true`) {
		e.t.Fatalf("test_ip_defense expected allowlist override: %s", raw)
	}
	e.callOK("delete_ip_allowlist", map[string]any{"id": allowID})
	e.callOK("unban_ip", map[string]any{"id": banID})
	if raw := e.callOK("list_ip_defense_events", map[string]any{"limit": 10}); !strings.Contains(raw, "events") {
		e.t.Fatalf("list_ip_defense_events unexpected: %s", raw)
	}
	e.callOK("prune_ip_defense", nil)
	e.callOK("set_ip_defense_settings", map[string]any{"auth_fail_threshold": 15, "tarpit_enabled": true})
}

func (e *contractEnv) runSensitivityLabelToolContracts() {
	e.t.Helper()
	if raw := e.callOK("show_sensitivity_settings", nil); !strings.Contains(raw, "require_label") {
		e.t.Fatalf("show_sensitivity_settings unexpected: %s", raw)
	}
	e.callOK("set_sensitivity_settings", map[string]any{"require_label": false, "auto_encrypt_enabled": true})
	if raw := e.callOK("list_sensitivity_labels", nil); !strings.Contains(raw, directory.BuiltinLabelPublicUUID) {
		e.t.Fatalf("list_sensitivity_labels missing builtin: %s", raw)
	}
	labelID := unmarshalJSONID(e.t, e.callOK("create_sensitivity_label", map[string]any{
		"name":              "Contract Secret",
		"level":             4,
		"auto_encrypt_mode": "required",
		"external_policy":   "block",
		"enabled":           false,
	}), "create_sensitivity_label")
	if raw := e.callOK("update_sensitivity_label", map[string]any{"id": labelID, "name": "Contract Secret 2", "enabled": true}); !strings.Contains(raw, "Contract Secret 2") {
		e.t.Fatalf("update_sensitivity_label unexpected: %s", raw)
	}
	e.callOK("delete_sensitivity_label", map[string]any{"id": labelID})
	if raw := e.callOK("list_sensitivity_auto_rules", nil); !strings.Contains(raw, `"rules"`) {
		e.t.Fatalf("list_sensitivity_auto_rules unexpected: %s", raw)
	}
	ruleID := unmarshalJSONID(e.t, e.callOK("create_sensitivity_auto_rule", map[string]any{
		"name":       "Contract Auto IBAN",
		"direction":  "outbound",
		"mode":       "recommend",
		"enabled":    true,
		"label_uuid": directory.BuiltinLabelConfidentialUUID,
		"detectors":  map[string]any{"builtin": []string{"iban"}, "scan_attachments": true},
	}), "create_sensitivity_auto_rule")
	if raw := e.callOK("show_sensitivity_auto_rule", map[string]any{"id": ruleID}); !strings.Contains(raw, "Contract Auto IBAN") {
		e.t.Fatalf("show_sensitivity_auto_rule unexpected: %s", raw)
	}
	if raw := e.callOK("update_sensitivity_auto_rule", map[string]any{
		"id":         ruleID,
		"name":       "Contract Auto IBAN 2",
		"direction":  "outbound",
		"mode":       "apply",
		"enabled":    true,
		"label_uuid": directory.BuiltinLabelConfidentialUUID,
		"detectors":  map[string]any{"builtin": []string{"iban"}, "scan_attachments": true},
	}); !strings.Contains(raw, "Contract Auto IBAN 2") {
		e.t.Fatalf("update_sensitivity_auto_rule unexpected: %s", raw)
	}
	if raw := e.callOK("test_sensitivity_auto_rules", map[string]any{
		"sender":     "alice@acme.test",
		"recipients": []string{"bob@ext.test"},
		"subject":    "Pay",
		"body":       "TR330006100519786457841326",
		"direction":  "outbound",
	}); !strings.Contains(raw, "apply") {
		e.t.Fatalf("test_sensitivity_auto_rules unexpected: %s", raw)
	}
	e.callOK("delete_sensitivity_auto_rule", map[string]any{"id": ruleID})
}

func (e *contractEnv) runVERPToolContracts() {
	e.t.Helper()
	if raw := e.callOK("show_verp_settings", nil); !strings.Contains(raw, "hard_bounce_threshold") {
		e.t.Fatalf("show_verp_settings unexpected: %s", raw)
	}
	e.callOK("set_verp_settings", map[string]any{"hard_bounce_threshold": 4, "default_action": "mute"})
	if raw := e.callOK("list_verp_events", map[string]any{"limit": 10}); !strings.Contains(raw, "events") {
		e.t.Fatalf("list_verp_events unexpected: %s", raw)
	}
	if raw := e.callOK("list_verp_members", map[string]any{"limit": 10}); !strings.Contains(raw, "members") {
		e.t.Fatalf("list_verp_members unexpected: %s", raw)
	}
	e.callOK("mute_verp_member", map[string]any{
		"source_type": "mlist", "source_addr": "news@contract.test", "recipient": "bad@ext.test", "muted": true,
	})
	e.callOK("reset_verp_member", map[string]any{
		"source_type": "mlist", "source_addr": "news@contract.test", "recipient": "bad@ext.test",
	})
	if raw := e.callOK("prune_verp", nil); !strings.Contains(raw, "pruned_envelopes") {
		e.t.Fatalf("prune_verp unexpected: %s", raw)
	}
}

func (e *contractEnv) runMobileConfigToolContracts() {
	e.t.Helper()
	raw := e.callOK("show_mobileconfig_settings", map[string]any{})
	if !strings.Contains(raw, `"allow_unsigned":false`) {
		e.t.Fatalf("show_mobileconfig_settings unexpected: %s", raw)
	}
	raw = e.callOK("set_mobileconfig_settings", map[string]any{"allow_unsigned": true})
	if !strings.Contains(raw, `"allow_unsigned":true`) {
		e.t.Fatalf("set_mobileconfig_settings unexpected: %s", raw)
	}
	raw = e.callOK("preview_mobileconfig", map[string]any{"email": "alice@contract.test", "mode": "suite"})
	if !strings.Contains(raw, "com.apple.mail.managed") || !strings.Contains(raw, "com.apple.caldav.account") {
		e.t.Fatalf("preview_mobileconfig unexpected: %s", raw)
	}
	callMustFail(e.t, e.sess, "preview_mobileconfig", map[string]any{"email": "alice@contract.test", "mode": "eas", "platform": "macos"})
	callMustFail(e.t, e.sess, "preview_mobileconfig", map[string]any{"email": "invalid"})
	e.callOK("set_mobileconfig_settings", map[string]any{"allow_unsigned": false})
}

func (e *contractEnv) runSafetyNetContracts() {
	e.t.Helper()
	sp, err := relay.Open(e.paths.RelayDSN())
	if err != nil {
		e.t.Fatalf("relay.Open for safety net: %v", err)
	}
	snID, err := sp.RecordSafetyNet(relay.SafetyNetRecordInput{
		Kind: relay.SafetyNetKindLocal, NodeID: 0, EnvelopeFrom: "sys@contract.test",
		Recipient: "alice@contract.test", Body: []byte("From: sys@contract.test\r\nSubject: SN\r\n\r\nhi\r\n"),
		DeliveredAt: time.Now(), Retention: 48 * time.Hour,
	})
	closeCloser(e.t, "safety net spool", sp)
	if err != nil || snID <= 0 {
		e.t.Fatalf("RecordSafetyNet: id=%d err=%v", snID, err)
	}
	e.callOK("list_safety_net", map[string]any{"kind": "local", "domain": "contract.test"})
	e.callOK("safety_net_stats", nil)
	e.callOK("show_safety_net", map[string]any{"id": snID})
	e.callOK("replay_safety_net", map[string]any{"id": snID, "mode": "local", "dry_run": true})
	e.callOK("delete_safety_net", map[string]any{"id": snID})
	e.callOK("purge_safety_net", map[string]any{"all": false})
}

func (e *contractEnv) runSieveExtListContracts() {
	e.t.Helper()
	e.callOK("set_sieve_ext_list", map[string]any{
		"domain_id": 0, "name": "contract-vip", "description": "contract test", "enabled": true,
		"members": []string{"vip@contract.test"},
	})
	e.callOK("list_sieve_ext_lists", map[string]any{"domain_id": 0})
	e.callOK("get_sieve_ext_list", map[string]any{"domain_id": 0, "name": "contract-vip"})
	e.callOK("set_sieve_ext_list_members", map[string]any{
		"domain_id": 0, "name": "contract-vip", "members": []string{"vip2@contract.test"},
	})
	e.callOK("delete_sieve_ext_list", map[string]any{"domain_id": 0, "name": "contract-vip"})
}

func (e *contractEnv) runLDAPServerToolContracts() {
	e.t.Helper()
	if raw := e.callOK("show_ldap_server_settings", nil); !strings.Contains(raw, `"require_tls":true`) {
		e.t.Fatalf("show_ldap_server_settings unexpected: %s", raw)
	}
	callMustFail(e.t, e.sess, "set_ldap_server_settings", map[string]any{
		"enabled": true, "require_tls": true, "max_results": 99999, "max_search_seconds": 15,
	})
	e.callOK("set_ldap_server_settings", map[string]any{
		"enabled": true, "require_tls": true, "allow_user_bind": false,
		"allow_anonymous": false, "max_results": 250, "max_search_seconds": 15,
	})
	if raw := e.callOK("list_ldap_server_binds", map[string]any{}); !strings.Contains(raw, `"binds":[]`) {
		e.t.Fatalf("list_ldap_server_binds empty unexpected: %s", raw)
	}
	callMustFail(e.t, e.sess, "create_ldap_server_bind", map[string]any{
		"name": "bad/name", "domain_id": 0, "enabled": true,
	})
	createdRaw := e.callOK("create_ldap_server_bind", map[string]any{
		"name": "contract-pbx", "domain_id": 0, "description": "PBX",
		"enabled": true, "include_contacts": true, "include_rooms": true, "include_groups": true,
	})
	var created struct {
		Bind struct {
			ID int64 `json:"id"`
		} `json:"bind"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal([]byte(createdRaw), &created); err != nil || created.Bind.ID <= 0 || created.Password == "" {
		e.t.Fatalf("create_ldap_server_bind decode: raw=%s err=%v", createdRaw, err)
	}
	e.callOK("update_ldap_server_bind", map[string]any{
		"id": created.Bind.ID, "description": "Updated PBX", "enabled": false,
		"include_contacts": false, "include_rooms": true, "include_groups": true,
	})
	e.callOK("rotate_ldap_server_bind", map[string]any{"id": created.Bind.ID})
	e.callOK("delete_ldap_server_bind", map[string]any{"id": created.Bind.ID})
	e.callOK("set_ldap_server_settings", map[string]any{
		"enabled": false, "require_tls": true, "allow_user_bind": false,
		"allow_anonymous": false, "max_results": 500, "max_search_seconds": 15,
	})
}

func (e *contractEnv) runLMTPToolContracts() {
	e.t.Helper()
	if raw := e.callOK("show_lmtp_settings", nil); !strings.Contains(raw, `"allowed_cidrs":[]`) {
		e.t.Fatalf("show_lmtp_settings unexpected: %s", raw)
	}
	callMustFailContaining(e.t, e.sess, "set_lmtp_settings", map[string]any{
		"enabled": true, "auth_required": true, "require_tls": true, "allowed_cidrs": []string{"not-a-cidr"},
	}, "invalid lmtp allowed CIDR")
	e.callOK("set_lmtp_settings", map[string]any{
		"enabled": true, "auth_required": false, "require_tls": true, "allowed_cidrs": []string{"127.0.0.1/32"},
	})
	e.callOK("set_lmtp_settings", map[string]any{
		"enabled": false, "auth_required": true, "require_tls": true, "allowed_cidrs": []string{},
	})
}

func (e *contractEnv) runMilterToolContracts() {
	e.t.Helper()
	if raw := e.callOK("show_milter_settings", nil); !strings.Contains(raw, `"allowed_cidrs":[]`) {
		e.t.Fatalf("show_milter_settings unexpected: %s", raw)
	}
	callMustFailContaining(e.t, e.sess, "set_milter_settings", map[string]any{
		"enabled": true, "allowed_cidrs": []string{"bad-cidr"},
		"run_antispam": true, "run_antivirus": true, "run_dlp": true, "run_antibec": true, "run_transport_rules": true,
	}, "invalid milter allowed CIDR")
	e.callOK("set_milter_settings", map[string]any{
		"enabled": true, "allowed_cidrs": []string{"127.0.0.1/32"},
		"run_antispam": true, "run_antivirus": false, "run_dlp": true, "run_antibec": true, "run_transport_rules": true,
	})
	e.callOK("set_milter_settings", map[string]any{
		"enabled": false, "allowed_cidrs": []string{},
		"run_antispam": true, "run_antivirus": true, "run_dlp": true, "run_antibec": true, "run_transport_rules": true,
	})
	if raw := e.callOK("list_milter_filters", nil); !strings.Contains(raw, `"filters":[]`) {
		e.t.Fatalf("list_milter_filters empty unexpected: %s", raw)
	}
	callMustFailContaining(e.t, e.sess, "create_milter_filter", map[string]any{
		"name": "bad!", "network": "tcp", "address": "127.0.0.1:11332",
		"priority": 10, "timeout_ms": 5000, "fail_mode": "open", "apply_inbound": true, "enabled": true,
	}, "invalid character")
	raw := e.callOK("create_milter_filter", map[string]any{
		"name": "rspamd", "network": "tcp", "address": "127.0.0.1:11332",
		"priority": 10, "timeout_ms": 5000, "fail_mode": "tempfail",
		"apply_inbound": true, "apply_submission": false, "enabled": true,
		"allowed_actions": []string{"add_header", "quarantine"},
	})
	var created directory.MilterFilter
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.ID == 0 {
		e.t.Fatalf("create_milter_filter decode: raw=%s err=%v", raw, err)
	}
	e.callOK("update_milter_filter", map[string]any{
		"id": created.ID, "name": "rspamd-v2", "network": "unix", "address": "/run/rspamd.sock",
		"priority": 20, "timeout_ms": 4000, "fail_mode": "open",
		"apply_inbound": true, "apply_submission": true, "enabled": false,
		"allowed_actions": []string{"add_header"},
	})
	e.callOK("delete_milter_filter", map[string]any{"id": created.ID})
}

func (e *contractEnv) runSMTPConnectorToolContracts() {
	e.t.Helper()
	if raw := e.callOK("list_smtp_connectors", map[string]any{}); !strings.Contains(raw, `"connectors":[]`) {
		e.t.Fatalf("list_smtp_connectors empty unexpected: %s", raw)
	}
	callMustFail(e.t, e.sess, "create_smtp_connector", map[string]any{
		"name": "bad-cert", "connector_type": "outbound_partner", "match_domains": []string{"p.test"},
		"enabled": true, "require_tls": true, "require_cert": true,
	})
	raw := e.callOK("create_smtp_connector", map[string]any{
		"name": "contract-partner", "connector_type": "outbound_partner", "enabled": true, "priority": 25,
		"match_domains": []string{"*.partner.test"}, "smarthost_host": "relay.partner.test", "smarthost_port": 587,
		"smarthost_encryption": "starttls", "require_tls": true, "require_cert": true,
		"cert_fingerprints": []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	})
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil || created.ID <= 0 {
		e.t.Fatalf("create_smtp_connector decode: raw=%s err=%v", raw, err)
	}
	e.callOK("show_smtp_connector", map[string]any{"id": created.ID})
	e.callOK("update_smtp_connector", map[string]any{
		"id": created.ID, "name": "contract-partner", "connector_type": "outbound_partner", "enabled": false,
		"priority": 30, "match_domains": []string{"*.partner.test"}, "require_tls": true, "require_cert": true,
		"cert_fingerprints": []string{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	})
	e.callOK("delete_smtp_connector", map[string]any{"id": created.ID})
}

func (e *contractEnv) runSQLiteMaintenanceToolContracts() {
	e.t.Helper()
	if raw := e.callOK("show_sqlite_maintenance_settings", nil); !strings.Contains(raw, `"wal_checkpoint_mode":"passive"`) {
		e.t.Fatalf("show_sqlite_maintenance_settings unexpected: %s", raw)
	}
	callMustFail(e.t, e.sess, "set_sqlite_maintenance_settings", map[string]any{
		"enabled": true, "interval_minutes": 1, "wal_checkpoint_mode": "invalid", "retention_days": 30,
	})
	e.callOK("set_sqlite_maintenance_settings", map[string]any{
		"enabled": false, "interval_minutes": 120, "wal_checkpoint_mode": "passive",
		"auto_repair": false, "auto_rebuild_fts": false, "fts_optimize": false,
		"check_content_files": true, "retention_days": 14,
	})
	if raw := e.callOK("list_sqlite_maintenance_runs", map[string]any{}); !strings.Contains(raw, `"runs":[]`) {
		e.t.Fatalf("list_sqlite_maintenance_runs empty unexpected: %s", raw)
	}
	runRaw := e.callOK("run_sqlite_maintenance", map[string]any{"wal_checkpoint_mode": "passive"})
	var runResp struct {
		Runs []struct {
			ID int64 `json:"id"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(runRaw), &runResp); err != nil || len(runResp.Runs) != 1 || runResp.Runs[0].ID <= 0 {
		e.t.Fatalf("run_sqlite_maintenance decode: raw=%s err=%v", runRaw, err)
	}
	rid := runResp.Runs[0].ID
	e.callOK("show_sqlite_maintenance_run", map[string]any{"id": rid})
	e.callOK("delete_sqlite_maintenance_run", map[string]any{"id": rid})
}

func (e *contractEnv) runSecurityTxtToolContracts() {
	e.t.Helper()
	if raw := e.callOK("show_security_txt", map[string]any{"domain_id": 0}); !strings.Contains(raw, `"sign_mode":"unsigned"`) {
		e.t.Fatalf("show_security_txt unexpected: %s", raw)
	}
	if raw := e.callOK("list_security_txt_overrides", map[string]any{}); !strings.Contains(raw, `"overrides":[]`) {
		e.t.Fatalf("list_security_txt_overrides empty unexpected: %s", raw)
	}
	callMustFail(e.t, e.sess, "set_security_txt", map[string]any{
		"domain_id": 0, "enabled": true, "contacts": []string{"http://insecure.example.com"},
		"expires": time.Now().UTC().Add(30 * 24 * time.Hour).Format(time.RFC3339),
	})
	exp := time.Now().UTC().Add(60 * 24 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	e.callOK("generate_security_txt_key", map[string]any{"domain_id": 0, "algorithm": "curve25519", "expiry_days": 365})
	pub, priv, _, info, err := pgplib.GenerateKey("Sec", "sec@hermex.test", pgplib.AlgoCurve25519, "import-pass", 365)
	if err != nil || info.Fingerprint == "" {
		e.t.Fatalf("GenerateKey: %v", err)
	}
	e.callOK("import_security_txt_key", map[string]any{
		"domain_id": 0, "private_key_armor": priv, "passphrase": "import-pass", "public_key_armor": pub,
	})
	e.callOK("set_security_txt", map[string]any{
		"domain_id": 0, "enabled": true, "sign_mode": "managed",
		"contacts": []string{"mailto:security@hermex.test"}, "expires": exp,
		"preferred_languages": "en, tr",
	})
	if raw := e.callOK("preview_security_txt", map[string]any{"domain_id": 0, "host": "mail.hermex.test"}); !strings.Contains(raw, "BEGIN PGP SIGNED MESSAGE") {
		e.t.Fatalf("preview_security_txt missing signature: %s", raw)
	}
	e.callOK("set_security_txt", map[string]any{
		"domain_id": e.dom1ID, "enabled": true, "sign_mode": "unsigned",
		"contacts": []string{"mailto:sec@alpha.test"}, "expires": exp,
	})
	e.callOK("delete_security_txt_override", map[string]any{"domain_id": e.dom1ID})
	e.callOK("delete_security_txt_key", map[string]any{"domain_id": 0})
	e.callOK("set_security_txt", map[string]any{"domain_id": 0, "enabled": false, "sign_mode": "unsigned"})

	if raw := e.callOK("show_config_epoch", nil); !strings.Contains(raw, `"epoch"`) {
		e.t.Fatalf("show_config_epoch unexpected: %s", raw)
	}
	if raw := e.callOK("bump_config_epoch", map[string]any{"reason": "mcp-test"}); !strings.Contains(raw, `"mcp-test"`) {
		e.t.Fatalf("bump_config_epoch unexpected: %s", raw)
	}
	if raw := e.callOK("reload_config", map[string]any{"reason": "mcp-reload"}); !strings.Contains(raw, `"results":[`) {
		e.t.Fatalf("reload_config unexpected: %s", raw)
	}
	if raw := e.callOK("show_read_replica", nil); !strings.Contains(raw, `"enabled":false`) {
		e.t.Fatalf("show_read_replica unexpected: %s", raw)
	}
}
