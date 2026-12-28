package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/relay"
)

type cliTestEnv struct {
	t   *testing.T
	db  *sql.DB
	dir *directory.SQLDirectory
	cfg *config.Config
}

func openCLITestDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB CLI integration test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse HERMEX_TEST_MYSQL_DSN: %v", err)
	}
	dbName := cfg.DBName + "_admin_cli"
	cfg.DBName = ""
	bootDB, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	mustCLIExec(t, bootDB, "CREATE DATABASE IF NOT EXISTS `"+dbName+"`")
	if cErr := bootDB.Close(); cErr != nil {
		t.Fatalf("close bootDB: %v", cErr)
	}
	cfg.DBName = dbName
	testDSN := cfg.FormatDSN()
	db, err := sql.Open("mysql", testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := db.Close(); cErr != nil {
			t.Errorf("close db: %v", cErr)
		}
	})
	return db, testDSN
}

func mustCLIExec(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	res, err := db.Exec(query)
	if err != nil || res == nil {
		t.Fatalf("exec %q: err=%v res=%v", query, err, res)
	}
}

func listCLITables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query("SHOW TABLES")
	if err != nil {
		t.Fatalf("show tables: %v", err)
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			t.Errorf("close rows: %v", cErr)
		}
	}()
	var tables []string
	for rows.Next() {
		var name string
		if sErr := rows.Scan(&name); sErr != nil {
			t.Fatalf("scan table: %v", sErr)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	return tables
}

var cliSeedSQL = map[string]string{
	"servers":             `INSERT IGNORE INTO servers (id, name, hostname, enabled, is_default, weight, notes, updated_at) VALUES (0, 'primary', 'localhost', 1, 1, 100, 'Default local pod', UNIX_TIMESTAMP())`,
	"moderation_settings": `INSERT IGNORE INTO moderation_settings (id, default_expire_hours, updated_at) VALUES (1, 48, 0)`,
	"audit_settings":      `INSERT IGNORE INTO audit_settings (id) VALUES (1)`,
	"irm_templates":       `INSERT IGNORE INTO irm_templates (template_uuid, name, description, edit_allowed, reply_allowed, reply_all_allowed, forward_allowed, modify_recipients_allowed, extract_allowed, print_allowed, export_allowed, programmatic_access_allowed, content_expiry_days, watermark_enabled, watermark_text, is_builtin, enabled, created_at, updated_at) VALUES ('00000000-0000-0000-0000-000000000000', 'Do Not Forward', 'Recipients cannot forward, print, copy, or export this message.', 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, '', 1, 1, 0, 0)`,
}

var cliSchemaOnce sync.Once

func newCLITestEnv(t *testing.T) *cliTestEnv {
	t.Helper()
	db, dsn := openCLITestDB(t)
	dir := directory.NewSQL(db)
	var initErr error
	var firstRun bool
	cliSchemaOnce.Do(func() {
		firstRun = true
		mustCLIExec(t, db, "SET FOREIGN_KEY_CHECKS=0")
		for _, tbl := range listCLITables(t, db) {
			mustCLIExec(t, db, "DROP TABLE IF EXISTS `"+tbl+"`")
		}
		mustCLIExec(t, db, "SET FOREIGN_KEY_CHECKS=1")
		initErr = dir.EnsureSchema()
	})
	if initErr != nil {
		t.Fatalf("EnsureSchema: %v", initErr)
	}
	if !firstRun {
		truncateDirtyCLITables(t, db)
	}
	cfg := &config.Config{
		DataDir:     t.TempDir(),
		DatabaseDSN: dsn,
		Hostname:    "mail.clitest.test",
		KeySecret:   "cli-test-wrapping-secret-32bytes",
	}
	dir.SetKeySecret(cfg.KeyWrapSecret())
	return &cliTestEnv{t: t, db: db, dir: dir, cfg: cfg}
}

func truncateDirtyCLITables(t *testing.T, db *sql.DB) {
	t.Helper()
	dirty := dirtyCLITables(t, db)
	if len(dirty) == 0 {
		return
	}
	mustCLIExec(t, db, "SET FOREIGN_KEY_CHECKS=0")
	for _, tbl := range dirty {
		mustCLIExec(t, db, "TRUNCATE TABLE `"+tbl+"`")
	}
	mustCLIExec(t, db, "SET FOREIGN_KEY_CHECKS=1")
	reseedCLIDefaults(t, db, dirty)
}

func reseedCLIDefaults(t *testing.T, db *sql.DB, truncated []string) {
	t.Helper()
	for _, tbl := range truncated {
		if stmt, ok := cliSeedSQL[tbl]; ok {
			mustCLIExec(t, db, stmt)
		}
	}
}

func dirtyCLITables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	tables := listCLITables(t, db)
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
		t.Fatalf("count cli tables: %v", err)
	}
	autoInc := readCLIAutoIncTables(t, db)
	var dirty []string
	for i, tbl := range dataTables {
		if counts[i] > 0 || autoInc[tbl] {
			dirty = append(dirty, tbl)
		}
	}
	return dirty
}

func readCLIAutoIncTables(t *testing.T, db *sql.DB) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME != 'schema_migrations' AND AUTO_INCREMENT > 1`)
	if err != nil {
		t.Fatalf("query auto_increment tables: %v", err)
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			t.Errorf("close auto_inc rows: %v", cErr)
		}
	}()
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

func (e *cliTestEnv) capture(runFn func(*cmdContext), args ...string) string {
	e.t.Helper()
	var buf bytes.Buffer
	prevStdout := stdout
	stdout = &reportWriter{w: &buf}
	defer func() {
		stdout = prevStdout
	}()
	runFn(&cmdContext{dir: e.dir, cfg: e.cfg, db: e.db, args: args})
	if err := outputErr(); err != nil {
		e.t.Fatalf("output error for %v: %v", args, err)
	}
	return buf.String()
}

func assertContainsAll(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("%s output missing %q:\n%s", what, w, got)
		}
	}
}

func TestCLIIntegrationDomainLifecycle(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "clitest.test", "--max-users=25")
	domID, err := resolveDomainID(env.dir, "clitest.test")
	if err != nil {
		t.Fatalf("resolveDomainID: %v", err)
	}

	verifyDomainUpdateAndBranding(t, env, domID)
	verifyDomainDefaultsAndSyncPolicy(t, env, domID)
	verifyDomainGatewayLifecycle(t, env)
}

func verifyDomainUpdateAndBranding(t *testing.T, env *cliTestEnv, domID int64) {
	verifyDomainPartialUpdate(t, env, domID)
	verifyDomainBrandingPartial(t, env)
}

func verifyDomainPartialUpdate(t *testing.T, env *cliTestEnv, domID int64) {
	env.capture(runUpdateDomain, "update-domain", "clitest.test", "--title=Acme", "--plus-addressing=true", "--mta-sts=on", "--wkd=on", "--dane=on", "--sieve-rule-mode=sieve_only")
	env.capture(runUpdateDomain, "update-domain", "clitest.test", "--tel=+90123")
	dd, ok, err := env.dir.GetDomain(domID)
	if err != nil || !ok {
		t.Fatalf("GetDomain: ok=%t err=%v", ok, err)
	}
	assertCLIDomainPartialFields(t, dd)
}

func assertCLIDomainPartialFields(t *testing.T, dd directory.DomainDetail) {
	t.Helper()
	if dd.Title != "Acme" || dd.Tel != "+90123" || dd.MaxUser != 25 || dd.SieveRuleMode != directory.SieveRuleModeSieveOnly {
		t.Fatalf("GetDomain text/cap after partial updates = %+v", dd)
	}
	if !dd.PlusAddressing || !dd.MTASTSEnabled || !dd.WKDEnabled || !dd.DANEEnabled {
		t.Fatalf("GetDomain flags after partial updates = %+v", dd)
	}
}

func verifyDomainBrandingPartial(t *testing.T, env *cliTestEnv) {
	env.capture(runSetDomainBranding, "set-domain-branding", "clitest.test", "--name=AcmeWeb", "--color=#112233", "--footer=Foot")
	readOut := env.capture(runSetDomainBranding, "set-domain-branding", "clitest.test")
	assertContainsAll(t, "branding read", readOut, "AcmeWeb", "#112233", "Foot")

	env.capture(runSetDomainBranding, "set-domain-branding", "clitest.test", "--logo=https://clitest.test/logo.png")
	b, bOK, bErr := env.dir.GetDomainBranding("clitest.test")
	if bErr != nil || !bOK {
		t.Fatalf("GetDomainBranding: ok=%t err=%v", bOK, bErr)
	}
	if b.AppName != "AcmeWeb" || b.FooterText != "Foot" || b.LogoURL != "https://clitest.test/logo.png" {
		t.Fatalf("branding after partial update = %+v", b)
	}
}

func verifyDomainDefaultsAndSyncPolicy(t *testing.T, env *cliTestEnv, domID int64) {
	verifyDomainDefaultsMerge(t, env, domID)
	verifyDomainSyncPolicyClear(t, env)
}

func verifyDomainDefaultsMerge(t *testing.T, env *cliTestEnv, domID int64) {
	env.capture(runSetDomainDefaults, "set-domain-defaults", "clitest.test", "--quota=100", "--web=on")
	env.capture(runSetDomainDefaults, "set-domain-defaults", "clitest.test", "--lang=tr")
	cd, ok, err := env.dir.GetCreateDefaults(domID)
	if err != nil || !ok {
		t.Fatalf("GetCreateDefaults: ok=%t err=%v", ok, err)
	}
	if cd.User.StorageKB == nil || *cd.User.StorageKB != 100*1024 {
		t.Fatalf("StorageKB = %v, want %d", cd.User.StorageKB, 100*1024)
	}
	if cd.User.Lang == nil || *cd.User.Lang != "tr" || cd.User.Web == nil || !*cd.User.Web {
		t.Fatalf("GetCreateDefaults user = %+v", cd.User)
	}
	defRead := env.capture(runSetDomainDefaults, "set-domain-defaults", "clitest.test")
	assertContainsAll(t, "defaults read", defRead, "102400", `"lang": "tr"`)

	showOut := env.capture(runShowDomain, "show-domain", "clitest.test")
	assertContainsAll(t, "show-domain", showOut, "storage_kb=102400", "web=true", `footer="Foot"`, "DANE Enabled:", "Sieve Rule Mode:")
}

func verifyDomainSyncPolicyClear(t *testing.T, env *cliTestEnv) {
	env.capture(runSetDomainSyncPolicy, "set-domain-syncpolicy", "clitest.test",
		`{"MinDevicePasswordLength":8,"ApprovedApplicationList":["a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"],"UnapprovedInROMApplicationList":["calc.exe"]}`)
	polSet, pSetErr := env.dir.GetDomainSyncPolicy("clitest.test")
	apps, appsOK := polSet.List("ApprovedApplicationList")
	if pSetErr != nil || polSet["MinDevicePasswordLength"] != 8 || !appsOK || len(apps) != 1 {
		t.Fatalf("sync policy after set = (%+v, %v)", polSet, pSetErr)
	}
	readOut := env.capture(runSetDomainSyncPolicy, "set-domain-syncpolicy", "clitest.test")
	assertContainsAll(t, "domain syncpolicy read", readOut, "ApprovedApplicationList", "UnapprovedInROMApplicationList", "calc.exe")
	env.capture(runSetDomainSyncPolicy, "set-domain-syncpolicy", "clitest.test", "none")
	pol, pErr := env.dir.GetDomainSyncPolicy("clitest.test")
	if pErr != nil || len(pol) != 0 {
		t.Fatalf("sync policy after none = (%+v, %v)", pol, pErr)
	}
}

func verifyDomainGatewayLifecycle(t *testing.T, env *cliTestEnv) {
	env.capture(runSetDomainGateway, "set-domain-gateway", "clitest.test", "smtp.upstream.test:587", "--user=relay", "--password=secret")
	gwOut := env.capture(runSetDomainGateway, "set-domain-gateway", "clitest.test")
	assertContainsAll(t, "gateway read", gwOut, "smtp.upstream.test:587", "password=set")
	if strings.Contains(gwOut, "secret") {
		t.Fatalf("gateway summary leaked plaintext password:\n%s", gwOut)
	}

	env.capture(runSetDomainGateway, "set-domain-gateway", "clitest.test", "--disable")
	gw, ok, err := env.dir.GetSMTPGateway("clitest.test")
	if err != nil || !ok || gw.Enabled || gw.Host != "smtp.upstream.test" || gw.Password != "secret" {
		t.Fatalf("gateway after --disable = (%+v, ok=%t, err=%v)", gw, ok, err)
	}

	env.capture(runSetDomainGateway, "set-domain-gateway", "clitest.test", "--delete")
	if gone, gOK, gErr := env.dir.GetSMTPGateway("clitest.test"); gErr != nil || gOK {
		t.Fatalf("gateway after --delete = (%+v, ok=%t, err=%v)", gone, gOK, gErr)
	}
}

func TestCLIIntegrationUserAndQuarantineLifecycle(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "clitest.test")
	env.capture(runCreateUser, "create-user", "alice@clitest.test", "StrongPass!1", "--name=Alice", "--web=on")

	u, ok, err := env.dir.GetUser("alice@clitest.test")
	if err != nil || !ok {
		t.Fatalf("GetUser alice: ok=%t err=%v", ok, err)
	}
	st, err := objectstore.Open(u.Maildir)
	if err != nil {
		t.Fatalf("objectstore.Open: %v", err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("Subject: Spam1\r\n\r\nhi"), time.Now(), 0); err != nil {
		t.Fatalf("AppendMessage 1: %v", err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDJunk), []byte("Subject: Spam2\r\n\r\nhi"), time.Now(), 0); err != nil {
		t.Fatalf("AppendMessage 2: %v", err)
	}
	if cErr := st.Close(); cErr != nil {
		t.Fatalf("close store: %v", cErr)
	}

	verifyUserUpdatesAndShow(t, env)
	verifyUserQuarantineActions(t, env, u.Maildir)
}

func verifyUserUpdatesAndShow(t *testing.T, env *cliTestEnv) {
	env.capture(runUpdateUser, "update-user", "alice@clitest.test", "--lang=tr", "--sieve=off", "--jmap=on", "--custom-mail-tip=Check wiki first")
	uAfter, uFound, uErr := env.dir.GetUser("alice@clitest.test")
	if uErr != nil || !uFound || uAfter.Sieve || !uAfter.JMAP || uAfter.CustomMailTip != "Check wiki first" {
		t.Fatalf("update-user sieve/jmap/tip = (%+v, found=%t, err=%v)", uAfter, uFound, uErr)
	}
	env.capture(runUpdateUser, "update-user", "alice@clitest.test", "--name=")
	props, pErr := env.dir.GetUserProperties("alice@clitest.test")
	if pErr != nil || props[uint32(mapi.PrDisplayName)] != "" {
		t.Fatalf("display name after clear = %q (err=%v)", props[uint32(mapi.PrDisplayName)], pErr)
	}

	env.capture(runSetQuota, "set-quota", "alice@clitest.test", "2G", "--send=50M")
	qOut := env.capture(runSetQuota, "set-quota", "alice@clitest.test")
	assertContainsAll(t, "set-quota read", qOut, "storage=2097152", "send=51200")

	env.capture(runSetUserHide, "set-user-hide", "alice@clitest.test", "--gal=on", "--anr=on")
	showOut := env.capture(runShowUser, "show-user", "alice@clitest.test")
	assertContainsAll(t, "show-user", showOut, "Address HideMask: 0x9", `"tr"`, "Services:", "sieve=false", "jmap=true")
}

func verifyUserQuarantineActions(t *testing.T, env *cliTestEnv, maildir string) {
	qList := env.capture(runUserQuarantine, "user-quarantine", "alice@clitest.test", "list")
	assertContainsAll(t, "user-quarantine list", qList, "Spam1", "Spam2")

	env.capture(runUserQuarantine, "user-quarantine", "alice@clitest.test", "release", "1")
	env.capture(runUserQuarantine, "user-quarantine", "alice@clitest.test", "delete", "2")

	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	}()
	inbox, iErr := st.ListMessages(int64(mapi.PrivateFIDInbox))
	junk, jErr := st.ListMessages(int64(mapi.PrivateFIDJunk))
	if iErr != nil || jErr != nil || len(inbox) != 1 || len(junk) != 0 {
		t.Fatalf("post-quarantine inbox=%d (err=%v) junk=%d (err=%v)", len(inbox), iErr, len(junk), jErr)
	}
}

func TestCLIIntegrationMListAndLDAP(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "clitest.test")
	env.capture(runCreateMList, "create-mlist", "team@clitest.test", "Core Team", "--type=0", "--privilege=2")

	props, pErr := env.dir.GetUserProperties("team@clitest.test")
	if pErr != nil || props[uint32(mapi.PrDisplayName)] != "Core Team" {
		t.Fatalf("mlist display name = %q, err=%v", props[uint32(mapi.PrDisplayName)], pErr)
	}
	mlOut := env.capture(runShowMList, "show-mlist", "team@clitest.test")
	assertContainsAll(t, "show-mlist", mlOut, "Core Team", "normal / domain", "LDAP Mastered:")
	env.capture(runSetMListMailTip, "set-mlist-mailtip", "team@clitest.test", "Moderated list")
	env.capture(runSetMListModeration, "set-mlist-moderation", "team@clitest.test", "on", "alice@clitest.test")
	mlOut2 := env.capture(runShowMList, "show-mlist", "team@clitest.test")
	assertContainsAll(t, "show-mlist updated", mlOut2, "Moderation:        true", "alice@clitest.test", "Moderated list")

	verifyLDAPConnectionAndBindingPreserve(t, env)
}

func findLDAPConnPair(t *testing.T, conns []directory.LDAPConnection) (directory.LDAPConnection, directory.LDAPConnection) {
	t.Helper()
	var corpConn, backupConn directory.LDAPConnection
	for idx := range conns {
		if conns[idx].Name == "CorpAD" {
			corpConn = conns[idx]
		} else {
			backupConn = conns[idx]
		}
	}
	if corpConn.ID == 0 || backupConn.ID == 0 {
		t.Fatalf("missing expected LDAP connections in %+v", conns)
	}
	return corpConn, backupConn
}

func verifyLDAPConnectionAndBindingPreserve(t *testing.T, env *cliTestEnv) {
	env.capture(runCreateLDAPConnection, "create-ldap-connection",
		"--name=CorpAD", "--uri=ldaps://ad.clitest.test:636", "--bind-dn=cn=svc", "--bind-pass=ldapSecret!", "--base-dn=dc=clitest,dc=test")
	env.capture(runCreateLDAPConnection, "create-ldap-connection",
		"--name=BackupAD", "--uri=ldaps://ad2.clitest.test:636", "--bind-dn=cn=svc2", "--bind-pass=sec2", "--base-dn=dc=clitest,dc=test")

	conns, err := env.dir.ListLDAPConnections()
	if err != nil || len(conns) != 2 {
		t.Fatalf("ListLDAPConnections = (%d, %v)", len(conns), err)
	}
	corpConn, backupConn := findLDAPConnPair(t, conns)
	c1ID, c2ID := strconv.FormatInt(corpConn.ID, 10), strconv.FormatInt(backupConn.ID, 10)
	env.capture(runUpdateLDAPConnection, "update-ldap-connection", c1ID, "--name=CorpADv2")
	gotConn, found, gErr := env.dir.GetLDAPConnection(corpConn.ID)
	if gErr != nil || !found || gotConn.Name != "CorpADv2" || gotConn.BindPassword != "ldapSecret!" {
		t.Fatalf("connection after update without --bind-pass = (%+v, ok=%t, err=%v)", gotConn, found, gErr)
	}
	verifyLDAPBindingResetPreservesFields(t, env, corpConn.ID, backupConn.ID, c1ID, c2ID)
}

func verifyLDAPBindingResetPreservesFields(t *testing.T, env *cliTestEnv, conn1ID, conn2ID int64, c1ID, c2ID string) {
	env.capture(runBindLDAPDomain, "bind-ldap-domain", c1ID, "clitest.test", "--preset=ad", "--base-dn=ou=users,dc=clitest,dc=test")
	bindings, bErr := env.dir.ListLDAPBindings(conn1ID)
	if bErr != nil || len(bindings) != 1 {
		t.Fatalf("ListLDAPBindings = (%d, %v)", len(bindings), bErr)
	}
	bID := strconv.FormatInt(bindings[0].ID, 10)
	env.capture(runUpdateLDAPBinding, "update-ldap-binding", bID,
		"--conn-id="+c2ID, "--group-base-dn=ou=groups,dc=clitest,dc=test", "--contact-base-dn=ou=contacts,dc=clitest,dc=test", "--alias-attr=altMail")
	env.capture(runResetLDAPBinding, "reset-ldap-binding", bID)

	after, ok, rErr := env.dir.GetLDAPBinding(bindings[0].ID)
	if rErr != nil || !ok || after.ConnectionID != conn2ID {
		t.Fatalf("GetLDAPBinding = (%+v, ok=%t, err=%v)", after, ok, rErr)
	}
	if after.Mapping.BaseDN != "ou=users,dc=clitest,dc=test" ||
		after.Mapping.GroupBaseDN != "ou=groups,dc=clitest,dc=test" ||
		after.Mapping.ContactBaseDN != "ou=contacts,dc=clitest,dc=test" ||
		after.Mapping.AliasAttr == "altMail" {
		t.Fatalf("binding mapping after reset = %+v", after.Mapping)
	}
}

func TestCLIIntegrationSystemSecurityAndExtras(t *testing.T) {
	env := newCLITestEnv(t)
	domID, err := env.dir.CreateDomain("clitest.test", env.cfg.HomedirFor("clitest.test"))
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	verifyRelayAndSizeLimits(t, env)
	verifyOutboundAndGreylist(t, env)
	verifyQuarantineLogRetentionAndSystemSettings(t, env, domID)
}

func verifyRelayAndSizeLimits(t *testing.T, env *cliTestEnv) {
	verifyRelaySettingsCLI(t, env)
	env.capture(runSetAntispam, "set-antispam", "--uribl-hit=8", "--uribl-zones=multi.uribl.com,dbl.spamhaus.org")
	asOut := env.capture(runShowAntispam, "show-antispam")
	assertContainsAll(t, "show-antispam", asOut, "URIBL Hit Score:     8", "multi.uribl.com,dbl.spamhaus.org")
	env.capture(runSetSizeLimits, "set-size-limits", "--imap-literal-mb=25")
	env.capture(runSetSizeLimits, "set-size-limits", "--imap-literal-mb=0")
	sl, slOK, slErr := env.dir.GetSizeLimits()
	if slErr != nil || !slOK || sl.IMAPLiteralBytes != 0 {
		t.Fatalf("size limits after reset to 0 = (%+v, ok=%t, err=%v)", sl, slOK, slErr)
	}
}

func verifyRelaySettingsCLI(t *testing.T, env *cliTestEnv) {
	t.Helper()
	env.capture(runSetRelaySettings, "set-relay-settings", "--backoff=60", "--dsn-delay=1800", "--future-release=off", "--deliverby-min=120", "--smtp-mail-max=50")
	rs, rOK, rErr := env.dir.GetRelaySettings()
	if rErr != nil || !rOK || rs.BackoffSeconds != 60 || rs.MaxAttempts != 10 || rs.DSNDelaySeconds != 1800 {
		t.Fatalf("relay settings = (%+v, ok=%t, err=%v)", rs, rOK, rErr)
	}
	if rs.IsFutureReleaseEnabled() || rs.DeliverByMinSeconds != 120 || rs.SMTPMailMax != 50 {
		t.Fatalf("relay smtp extensions = (%+v)", rs)
	}
}

func verifyOutboundAndGreylist(t *testing.T, env *cliTestEnv) {
	obRead := env.capture(runSetOutboundRate, "set-outbound-rate")
	assertContainsAll(t, "outbound read", obRead, "enabled=false", "cap=500")
	if obGot, obFound, obErr := env.dir.GetOutboundSettings(); obErr != nil || obFound {
		t.Fatalf("0-arg set-outbound-rate wrote %+v (found=%t, err=%v)", obGot, obFound, obErr)
	}

	env.capture(runSetGreylist, "set-greylist", "on", "--whitelist-days=15")
	gt, gtOK, gtErr := env.dir.GetGreylistTimings()
	glOn, glErr := env.dir.GetGreylistEnabled()
	if glErr != nil || !glOn || gtErr != nil || !gtOK || gt.ConfirmedTTL != 15*86400 {
		t.Fatalf("greylist = (on=%t err=%v, timings=%+v ok=%t err=%v)", glOn, glErr, gt, gtOK, gtErr)
	}
}

func verifyQuarantineLogRetentionAndSystemSettings(t *testing.T, env *cliTestEnv, domID int64) {
	t.Helper()
	env.capture(runSetLogRetention, "set-log-retention", "30")
	logOut := env.capture(runSetLogRetention, "set-log-retention")
	assertContainsAll(t, "log retention read", logOut, "30 days")

	verifyAVQuarantineCLI(t, env, domID)

	env.capture(runSetAVQuarantineSettings, "set-av-quarantine-settings", "--retain-days=21", "--user-policy=admin_only", "--reporting-mailbox=secops@clitest.test", "--arf=on")
	cfgOut := env.capture(runShowAVQuarantineSettings, "show-av-quarantine-settings")
	assertContainsAll(t, "show-av-quarantine-settings", cfgOut, `"retain_days": 21`, `"admin_only"`)
	env.capture(runSetDomainAVPolicy, "set-domain-av-policy", "clitest.test", "request_release")

	env.capture(runSetGlobalGateway, "set-global-gateway", "relay.global.test:465", "--user=u", "--password=topsecret")
	verifySystemSettingsCLI(t, env)
}

func verifyAVQuarantineCLI(t *testing.T, env *cliTestEnv, domID int64) {
	t.Helper()
	qID, err := env.dir.QuarantineMessage(directory.QuarantineEntry{
		Direction: "inbound", MailFrom: "evil@bad.test", Recipients: []string{"a@clitest.test"},
		Subject: "Infected", VirusName: "Eicar", DomainID: domID, CreatedAt: time.Now().Unix(),
	})
	if err != nil {
		t.Fatalf("QuarantineMessage: %v", err)
	}
	qPath := env.cfg.QuarantinePath(qID)
	if mkErr := os.MkdirAll(filepath.Dir(qPath), 0o700); mkErr != nil {
		t.Fatal(mkErr)
	}
	if wErr := os.WriteFile(qPath, []byte("From: evil@bad.test\r\nSubject: Infected\r\n\r\neicar-bytes\r\n"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	zipOut := filepath.Join(t.TempDir(), "q.zip")
	env.capture(runDownloadAVQuarantine, "download-av-quarantine", strconv.FormatInt(qID, 10), zipOut, "--format=zip", "--password=CliZipPass1")
	if st, statErr := os.Stat(zipOut); statErr != nil || st.Size() == 0 {
		t.Fatalf("download-av-quarantine missing zip: err=%v", statErr)
	}
	showOut := env.capture(runShowAVQuarantine, "show-av-quarantine", strconv.FormatInt(qID, 10))
	assertContainsAll(t, "show-av-quarantine", showOut, "Infected", "eicar-bytes")

	relOut := env.capture(runReleaseQuarantine, "release-quarantine", strconv.FormatInt(qID, 10), "--reason=fp-cli")
	assertContainsAll(t, "release-quarantine", relOut, "released to a@clitest.test")
	verifyAVQuarantineReleaseAndDeleteCLI(t, env, qID, qPath)
}

func verifyAVQuarantineReleaseAndDeleteCLI(t *testing.T, env *cliTestEnv, qID int64, qPath string) {
	t.Helper()
	relRec, found, gErr := env.dir.GetQuarantine(qID)
	if gErr != nil || !found || relRec.Status != directory.AVStatusReleased {
		t.Fatalf("GetQuarantine after release = (found=%t status=%q err=%v)", found, relRec.Status, gErr)
	}
	env.capture(runDeleteAVQuarantine, "delete-av-quarantine", strconv.FormatInt(qID, 10))
	if _, stillFound, dErr := env.dir.GetQuarantine(qID); dErr != nil || stillFound {
		t.Fatalf("GetQuarantine after delete = found=%t err=%v", stillFound, dErr)
	}
	if _, statErr := os.Stat(qPath); !os.IsNotExist(statErr) {
		t.Fatalf("quarantine file still present after delete: %v", statErr)
	}
}

func verifySystemSettingsCLI(t *testing.T, env *cliTestEnv) {
	t.Helper()
	sysRaw := env.capture(runShowSystemSettings, "show-system-settings")
	var sysMap map[string]json.RawMessage
	if err := json.Unmarshal([]byte(sysRaw), &sysMap); err != nil {
		t.Fatalf("unmarshal show-system-settings: %v\n%s", err, sysRaw)
	}
	if len(sysMap) != 46 || strings.Contains(sysRaw, "topsecret") {
		t.Fatalf("show-system-settings keys=%d leaked=%t", len(sysMap), strings.Contains(sysRaw, "topsecret"))
	}
	assertMapHasKey(t, sysMap, "lmtp_settings")
	assertMapHasKey(t, sysMap, "unsubscribe_settings")
	assertMapHasKey(t, sysMap, "rss_settings")
	assertMapHasKey(t, sysMap, "team_ooo_settings")
	assertMapHasKey(t, sysMap, "kanban_settings")
	assertMapHasKey(t, sysMap, "privacy_proxy_settings")
	assertMapHasKey(t, sysMap, "document_preview_settings")
	assertMapHasKey(t, sysMap, "recurring_mail_settings")
	assertMapHasKey(t, sysMap, "structured_card_settings")
	assertMapHasKey(t, sysMap, "meeting_poll_settings")
	assertMapHasKey(t, sysMap, "voting_button_settings")
	assertMapHasKey(t, sysMap, "masked_email_settings")
	assertMapHasKey(t, sysMap, "mail_merge_settings")
	if rawIRM, hasIRM := sysMap["irm_settings"]; !hasIRM || len(rawIRM) == 0 {
		t.Fatalf("show-system-settings missing irm_settings: %v", sysMap)
	}
	if rawCal, hasCal := sysMap["calendar_sharing"]; !hasCal || len(rawCal) == 0 {
		t.Fatalf("show-system-settings missing calendar_sharing: %v", sysMap)
	}
	if rawAudit, hasAudit := sysMap["audit_settings"]; !hasAudit || len(rawAudit) == 0 {
		t.Fatalf("show-system-settings missing audit_settings: %v", sysMap)
	}
	verifyCLISieveJMAPCmdsRegistered(t, env, sysMap)
}

func assertCLIUserProps(t *testing.T, dir *directory.SQLDirectory, email string, want map[uint32]string) {
	t.Helper()
	props, err := dir.GetUserProperties(email)
	if err != nil {
		t.Fatalf("GetUserProperties(%s): %v", email, err)
	}
	for tag, val := range want {
		if props[tag] != val {
			t.Fatalf("%s property %#x = %q, want %q (all=%v)", email, tag, props[tag], val, props)
		}
	}
}

func TestCLIIntegrationPublicFolderTokensAndMailq(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "clitest.test")
	env.capture(runUpdateDomain, "update-domain", "clitest.test", "--title=CLICorp")
	env.capture(runCreateDomain, "create-domain", "other.test")
	env.capture(runCreateUser, "create-user", "alice@clitest.test", "StrongPass!1", "--givenname=Alice", "--surname=Kaya")
	env.capture(runCreateUser, "create-user", "bob@other.test", "StrongPass!1", "--name=Bob")

	assertCLIUserProps(t, env.dir, "alice@clitest.test", map[uint32]string{
		directory.PropDisplayName: "Alice Kaya",
		directory.PropGivenName:   "Alice",
		directory.PropSurname:     "Kaya",
		directory.PropCompanyName: "CLICorp",
	})

	if ch, err := resolvePublicFolderGrantee(env.dir, "clitest.test", "alice@clitest.test", mapi.RightsEditor); err != nil || ch.Username != "alice@clitest.test" {
		t.Fatalf("same-domain grantee failed: %+v, err=%v", ch, err)
	}
	for _, bad := range []string{"bob@other.test", "nobody@clitest.test", ""} {
		if ch, err := resolvePublicFolderGrantee(env.dir, "clitest.test", bad, mapi.RightsEditor); err == nil {
			t.Errorf("resolvePublicFolderGrantee(%q) = %+v, want error", bad, ch)
		}
	}

	uid, ok, uErr := env.dir.UserID("alice@clitest.test")
	if uErr != nil || !ok {
		t.Fatalf("UserID alice: ok=%t err=%v", ok, uErr)
	}
	if perms, pErr := env.dir.EffectivePermissions(uid); pErr != nil || len(perms) != 0 {
		t.Fatalf("fresh user should have 0 permissions: perms=%v err=%v", perms, pErr)
	}
	if err := env.dir.GrantAdminRole(uid, directory.AdminSystem, 0); err != nil {
		t.Fatalf("GrantAdminRole: %v", err)
	}
	tokOut := env.capture(runCreateMCPToken, "create-mcp-token", "alice@clitest.test", "CLITest")
	assertContainsAll(t, "create-mcp-token", tokOut, "Token:", "alice@clitest.test")

	verifyMailqLifecycle(t, env)
}

func verifyCLISieveJMAPCmdsRegistered(t *testing.T, env *cliTestEnv, sysMap map[string]json.RawMessage) {
	t.Helper()
	assertMapHasKey(t, sysMap, "sieve_settings")
	assertMapHasKey(t, sysMap, "jmap_settings")
	assertMapHasKey(t, sysMap, "irm_settings")
	assertMapHasKey(t, sysMap, "migration_settings")
	verifyCLISetSieveSettings(t, env)
	verifyCLISetJMAPSettings(t, env)
	verifyCLIIRMCommands(t, env)
	verifyCLITLSAndBIMIRootCommands(t, env)
}

func requireCLICmd(t *testing.T, name string) command {
	t.Helper()
	cmd, ok := lookup(name)
	if !ok {
		t.Fatalf("CLI command %s not registered", name)
	}
	return cmd
}

func verifyCLIIRMCommands(t *testing.T, env *cliTestEnv) {
	t.Helper()
	env.capture(requireCLICmd(t, "set-irm-settings").run, "set-irm-settings", "--enabled=true", "--external-policy=block_external", "--watermark-opacity=25")
	cfg, found, err := env.dir.GetIRMSettings()
	if err != nil || !found || !cfg.Enabled || cfg.ExternalPolicy != directory.IRMExternalBlock || cfg.WatermarkOpacity != 25 {
		t.Fatalf("set-irm-settings = (%+v, %t, %v)", cfg, found, err)
	}

	out := env.capture(requireCLICmd(t, "create-irm-template").run, "create-irm-template", "--name=CLIIRM", "--description=CLI desc", "--print=false", "--watermark-text={email}")
	assertContainsAll(t, "create-irm-template", out, "CLIIRM")

	listOut := env.capture(requireCLICmd(t, "list-irm-templates").run, "list-irm-templates")
	assertContainsAll(t, "list-irm-templates", listOut, "CLIIRM", "Do Not Forward")

	tpls, err := env.dir.ListIRMTemplates()
	if err != nil {
		t.Fatalf("ListIRMTemplates err=%v", err)
	}
	var targetID int64
	for i := range tpls {
		if tpls[i].Name == "CLIIRM" {
			targetID = tpls[i].ID
			break
		}
	}
	if targetID == 0 {
		t.Fatalf("CLIIRM template not found in %+v", tpls)
	}
	idStr := strconv.FormatInt(targetID, 10)
	updOut := env.capture(requireCLICmd(t, "update-irm-template").run, "update-irm-template", idStr, "--print=true")
	assertContainsAll(t, "update-irm-template", updOut, `"print_allowed": true`)

	env.capture(requireCLICmd(t, "delete-irm-template").run, "delete-irm-template", idStr)
}

func verifyCLITLSAndBIMIRootCommands(t *testing.T, env *cliTestEnv) {
	t.Helper()
	verifyCLISMIMECipherMode(t, env)
	verifyCLIBIMIRoots(t, env)
}

func verifyCLISMIMECipherMode(t *testing.T, env *cliTestEnv) {
	t.Helper()
	env.capture(requireCLICmd(t, "set-tls-mode").run, "set-tls-mode", "manual", "--smime-cipher=aes-256-cbc")
	tlsSt, found, err := env.dir.GetTLSSettings()
	if err != nil || !found || tlsSt.SMIMECipher != directory.SMIMECipherAES256CBC {
		t.Fatalf("set-tls-mode smime_cipher = (%+v, %t, %v)", tlsSt, found, err)
	}
	env.capture(requireCLICmd(t, "set-tls-mode").run, "set-tls-mode", "manual")
	tlsKeep, found, err := env.dir.GetTLSSettings()
	if err != nil || !found || tlsKeep.SMIMECipher != directory.SMIMECipherAES256CBC {
		t.Fatalf("set-tls-mode without cipher overwrote stored cipher: %+v", tlsKeep)
	}
}

func verifyCLIBIMIRoots(t *testing.T, env *cliTestEnv) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CLI BIMI Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(t.TempDir(), "bimi-root.pem")
	if wErr := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	env.capture(requireCLICmd(t, "add-bimi-root").run, "add-bimi-root", "CLI BIMI Root", certFile)
	listOut := env.capture(requireCLICmd(t, "list-bimi-roots").run, "list-bimi-roots")
	assertContainsAll(t, "list-bimi-roots", listOut, "CLI BIMI Root")
	roots, rErr := env.dir.ListBIMIRootCAs()
	if rErr != nil || len(roots) != 1 {
		t.Fatalf("ListBIMIRootCAs = (%d, %v)", len(roots), rErr)
	}
	env.capture(requireCLICmd(t, "delete-bimi-root").run, "delete-bimi-root", strconv.FormatInt(roots[0].ID, 10))
}

func assertMapHasKey(t *testing.T, m map[string]json.RawMessage, key string) {
	t.Helper()
	if _, ok := m[key]; !ok {
		t.Errorf("show-system-settings missing %s", key)
	}
}

func verifyCLISetSieveSettings(t *testing.T, env *cliTestEnv) {
	t.Helper()
	cmd, ok := lookup("set-sieve-settings")
	if !ok {
		t.Fatalf("CLI command set-sieve-settings not registered")
	}
	env.capture(cmd.run, "set-sieve-settings", "--rule-mode=rules_first", "--max-scripts=25", "--min-vacation-seconds=30", "--max-vacation-seconds=86400", "--default-imapsieve-script=common")
	sc, found, err := env.dir.GetSieveSettings()
	if err != nil || !found || sc.RuleMode != directory.SieveRuleModeRulesFirst || sc.MaxScripts != 25 || sc.MinVacationSeconds != 30 || sc.MaxVacationSeconds != 86400 || sc.DefaultIMAPSieveScript != "common" {
		t.Fatalf("set-sieve-settings = (%+v, %t, %v)", sc, found, err)
	}
	env.capture(requireCLICmd(t, "set-sieve-global-script").run, "set-sieve-global-script", "--name=common", `--script=require ["fileinto"]; fileinto "Archive";`)
	listOut := env.capture(requireCLICmd(t, "list-sieve-global-scripts").run, "list-sieve-global-scripts")
	if !strings.Contains(listOut, "common") {
		t.Fatalf("list-sieve-global-scripts output missing common: %s", listOut)
	}
	env.capture(requireCLICmd(t, "delete-sieve-global-script").run, "delete-sieve-global-script", "--name=common")
}

func verifyCLISetJMAPSettings(t *testing.T, env *cliTestEnv) {
	t.Helper()
	cmd, ok := lookup("set-jmap-settings")
	if !ok {
		t.Fatalf("CLI command set-jmap-settings not registered")
	}
	env.capture(cmd.run, "set-jmap-settings",
		"--max-request-bytes=20971520", "--max-concurrent=8",
		"--push-enabled=off", "--websocket-enabled=on",
		"--max-size-blob-set=67108864", "--max-push-subscriptions=24")
	jc, found, err := env.dir.GetJMAPSettings()
	if err != nil || !found || jc.MaxRequestBytes != 20971520 || jc.MaxConcurrentRequests != 8 ||
		jc.PushEnabled || !jc.WebSocketEnabled || jc.MaxSizeBlobSet != 67108864 || jc.MaxPushSubscriptions != 24 {
		t.Fatalf("set-jmap-settings = (%+v, %t, %v)", jc, found, err)
	}
}

func verifyMailqLifecycle(t *testing.T, env *cliTestEnv) {
	sp, err := relay.OpenMariaDB(env.cfg.RelayDSN())
	if err != nil {
		t.Fatalf("relay.Open: %v", err)
	}
	if enqErr := sp.Enqueue("alice@clitest.test", []string{"rcpt@remote.test"}, []byte("Subject: q\r\n\r\nhi"), time.Now()); enqErr != nil {
		t.Fatalf("sp.Enqueue: %v", enqErr)
	}
	entries, lErr := sp.List()
	if lErr != nil || len(entries) != 1 {
		t.Fatalf("sp.List: %d, %v", len(entries), lErr)
	}
	rcptID := strconv.FormatInt(entries[0].RecipientID, 10)
	if cErr := sp.Close(); cErr != nil {
		t.Fatalf("close spool: %v", cErr)
	}

	mqOut := env.capture(runMailq, "mailq")
	assertContainsAll(t, "mailq", mqOut, "rcpt@remote.test")
	env.capture(runFlushQueue, "flush-queue", rcptID)
	env.capture(runDeleteQueueItem, "delete-queue-item", rcptID)
	emptyOut := env.capture(runMailq, "mailq")
	assertContainsAll(t, "mailq empty", emptyOut, "mail queue is empty")
}
