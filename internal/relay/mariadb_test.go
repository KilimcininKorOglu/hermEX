package relay

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/mailreport"
)

func openMariaDBTestSpool(t *testing.T) (*Spool, string) {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN not set; skipping MariaDB relay test")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse DSN: %v", err)
	}
	cfg.DBName = "hermex_relay_test"
	admin := *cfg
	admin.DBName = ""
	adb, err := sql.Open("mysql", admin.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	if res, eErr := adb.Exec("CREATE DATABASE IF NOT EXISTS `" + cfg.DBName + "` CHARACTER SET utf8mb4"); eErr != nil || res == nil {
		closeT(t, adb, "admin db")
		t.Fatalf("create test db: err=%v res=%v", eErr, res)
	}
	closeT(t, adb, "admin db")

	testDSN := cfg.FormatDSN()
	cleanMariaDBRelayTables(t, testDSN)
	sp, err := OpenMariaDB(testDSN)
	if err != nil {
		t.Fatalf("OpenMariaDB: %v", err)
	}
	t.Cleanup(func() { closeT(t, sp, "mariadb relay spool") })
	return sp, testDSN
}

func cleanMariaDBRelayTables(t *testing.T, testDSN string) {
	t.Helper()
	db, err := sql.Open("mysql", testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer closeT(t, db, "cleanup db")
	tables := []string{
		"relay_recipients", "relay_messages",
		"relay_tlsrpt_counters", "relay_tlsrpt_reports_sent",
		"relay_dmarc_counters", "relay_dmarc_reports_sent",
		"relay_mtasts_cache", "relay_schema_migrations",
	}
	for idx := range tables {
		if res, eErr := db.Exec("DROP TABLE IF EXISTS `" + tables[idx] + "`"); eErr != nil || res == nil {
			t.Fatalf("drop %s: err=%v res=%v", tables[idx], eErr, res)
		}
	}
}

func TestOpenDispatchesMariaDBAndRejectsEmpty(t *testing.T) {
	if sp, err := OpenMariaDB(""); err == nil {
		closeT(t, sp, "unexpected open")
		t.Fatal("OpenMariaDB empty DSN should fail")
	}
	sp, testDSN := openMariaDBTestSpool(t)
	if !sp.mysql {
		t.Fatal("expected mysql=true for MariaDB spool")
	}
	if err := sp.Backup(filepath.Join(t.TempDir(), "bak.sqlite3")); err == nil {
		t.Fatal("SQLite Backup should refuse MariaDB spool")
	}
	viaOpen, err := Open(testDSN)
	if err != nil {
		t.Fatalf("Open(mysql DSN): %v", err)
	}
	closeT(t, viaOpen, "via Open")
}

func TestMariaDBSpoolFullLifecycle(t *testing.T) {
	sp, lifecycleDSN := openMariaDBTestSpool(t)
	if lifecycleDSN == "" {
		t.Fatal("empty test DSN")
	}
	t0 := time.Unix(1_700_000_000, 0)
	body := []byte("From: a@example.test\r\nSubject: mariadb\r\n\r\nhi\r\n")

	err := sp.EnqueueDSN("a@example.test", "FULL", "env-99", []DSNRecipient{
		{Addr: "x@remote.test", Notify: "FAILURE", ORCPT: "rfc822;x@remote.test"},
		{Addr: "y@remote.test", Notify: "NEVER"},
	}, body, t0)
	if err != nil {
		t.Fatalf("EnqueueDSN: %v", err)
	}

	verifyMariaDBQueueStateTransitions(t, sp, t0)
	verifyMariaDBReportsAndCache(t, sp, t0)
}

func recipientByAddr(t *testing.T, items []Item, addr string) int64 {
	t.Helper()
	for idx := range items {
		if items[idx].Recipient == addr {
			return items[idx].RecipientID
		}
	}
	t.Fatalf("recipient %s not found in %+v", addr, items)
	return 0
}

func verifyMariaDBQueueStateTransitions(t *testing.T, sp *Spool, t0 time.Time) {
	t.Helper()
	items := mustClaim(t, sp, t0, 10)
	if len(items) != 2 {
		t.Fatalf("claimed %d, want 2", len(items))
	}
	xID := recipientByAddr(t, items, "x@remote.test")
	yID := recipientByAddr(t, items, "y@remote.test")
	verifyMariaDBClaimAndUnsettled(t, sp, xID, t0)
	verifyMariaDBRetryHoldDelete(t, sp, yID, t0)
}

func verifyMariaDBClaimAndUnsettled(t *testing.T, sp *Spool, id int64, t0 time.Time) {
	t.Helper()
	claimedFirst, err := sp.TryMarkStarted(id, t0)
	if err != nil || !claimedFirst {
		t.Fatalf("first TryMarkStarted = (%v, %v), want true", claimedFirst, err)
	}
	claimedSecond, err := sp.TryMarkStarted(id, t0.Add(time.Second))
	if err != nil || claimedSecond {
		t.Fatalf("second TryMarkStarted = (%v, %v), want false", claimedSecond, err)
	}
	unsettled, err := sp.Unsettled()
	if err != nil || len(unsettled) != 1 || unsettled[0].RecipientID != id {
		t.Fatalf("Unsettled = (%+v, %v), want id=%d", unsettled, err, id)
	}
	mustNoErr(t, sp.MarkDelivered(id), "MarkDelivered")
	mustNoErr(t, sp.Sent(id), "Sent")
}

func verifyMariaDBRetryHoldDelete(t *testing.T, sp *Spool, id int64, t0 time.Time) {
	t.Helper()
	mustNoErr(t, sp.Retry(id, t0.Add(time.Hour), "451 temporary"), "Retry")
	mustNoErr(t, sp.Hold(id, "internal panic"), "Hold")
	list, err := sp.List()
	if err != nil || len(list) != 1 || !list[0].Held || list[0].Attempts != 1 {
		t.Fatalf("List after Hold = (%+v, %v)", list, err)
	}
	mustNoErr(t, sp.RetryNow(id, t0), "RetryNow")
	mustNoErr(t, sp.Delete(id), "Delete")
	after, err := sp.List()
	if err != nil || len(after) != 0 {
		t.Fatalf("List after Delete = (%+v, %v), want empty", after, err)
	}
}

func verifyMariaDBReportsAndCache(t *testing.T, sp *Spool, t0 time.Time) {
	t.Helper()
	verifyMariaDBTLSRPT(t, sp, t0)
	verifyMariaDBDMARC(t, sp, t0)
	verifyMariaDBMTASTS(t, sp, t0)
}

func verifyMariaDBTLSRPT(t *testing.T, sp *Spool, t0 time.Time) {
	t.Helper()
	mustNoErr(t, sp.RecordTLS(t0, "dest.test", "sts", "mx.dest.test", ""), "RecordTLS ok")
	mustNoErr(t, sp.RecordTLS(t0, "dest.test", "sts", "mx.dest.test", "starttls-not-supported"), "RecordTLS fail")
	rep, err := sp.TLSReport(t0, "dest.test", "org", "mailto:rep@example.test", "r1")
	if err != nil || rep == nil || len(rep.Policies) != 1 {
		t.Fatalf("TLSReport = (%+v, %v)", rep, err)
	}
	doms, err := sp.UnreportedDomains(t0)
	if err != nil || len(doms) != 1 || doms[0] != "dest.test" {
		t.Fatalf("UnreportedDomains = (%v, %v)", doms, err)
	}
	mustNoErr(t, sp.MarkReported(t0, "dest.test", t0), "MarkReported")
	mustNoErr(t, sp.PruneTLSReports(t0.Add(48*time.Hour)), "PruneTLSReports")
}

func verifyMariaDBDMARC(t *testing.T, sp *Spool, t0 time.Time) {
	t.Helper()
	obs := DMARCObservation{
		PolicyDomain: "pol.test", SourceIP: "192.0.2.1", EnvelopeFrom: "bounce.test",
		DKIM: "pass", SPF: "fail", Disposition: "none",
		DKIMResults: []mailreport.AuthResult{{Domain: "pol.test", Selector: "s1", Result: "pass"}},
		SPFResults:  []mailreport.AuthResult{{Domain: "bounce.test", Result: "fail"}},
	}
	mustNoErr(t, sp.RecordDMARC(t0, obs), "RecordDMARC 1")
	mustNoErr(t, sp.RecordDMARC(t0, obs), "RecordDMARC 2")
	recs, err := sp.DMARCRecords(t0, "pol.test")
	if err != nil || len(recs) != 1 || recs[0].Count != 2 {
		t.Fatalf("DMARCRecords = (%+v, %v)", recs, err)
	}
	ddoms, err := sp.UnreportedDMARCDomains(t0)
	if err != nil || len(ddoms) != 1 || ddoms[0] != "pol.test" {
		t.Fatalf("UnreportedDMARCDomains = (%v, %v)", ddoms, err)
	}
	mustNoErr(t, sp.MarkDMARCReported(t0, "pol.test", t0), "MarkDMARCReported")
	mustNoErr(t, sp.PruneDMARCReports(t0.Add(48*time.Hour)), "PruneDMARCReports")
}

func verifyMariaDBMTASTS(t *testing.T, sp *Spool, t0 time.Time) {
	t.Helper()
	exp := time.Unix(t0.Unix()+3600, 0)
	mustNoErr(t, sp.SetMTASTSCache("mta.test", "version: STSv1", exp), "SetMTASTSCache")
	body, gotExp, found, err := sp.GetMTASTSCache("mta.test")
	if err != nil || !found || body != "version: STSv1" || !gotExp.Equal(exp) {
		t.Fatalf("GetMTASTSCache = (%q, %v, %v, %v)", body, gotExp, found, err)
	}
}

func TestMariaDBConcurrentWorkersSkipLocked(t *testing.T) {
	sp1, testDSN := openMariaDBTestSpool(t)
	sp2, err := OpenMariaDB(testDSN)
	if err != nil {
		t.Fatalf("open second spool handle: %v", err)
	}
	defer closeT(t, sp2, "second mariadb spool")

	t0 := time.Unix(1_700_000_000, 0)
	const total = 20
	for i := range total {
		rcpt := fmt.Sprintf("rcpt%02d@remote.test", i)
		mustNoErr(t, sp1.Enqueue("sender@local.test", []string{rcpt}, []byte("Subject: conc\r\n\r\nhi"), t0), "enqueue")
	}

	var mu sync.Mutex
	counts := map[string]int{}
	var wg sync.WaitGroup
	workerSpools := []*Spool{sp1, sp2}
	for idx := range workerSpools {
		wg.Add(1)
		go func(s *Spool) {
			defer wg.Done()
			consumeAllClaimed(t, s, t0, &mu, counts)
		}(workerSpools[idx])
	}
	wg.Wait()

	if len(counts) != total {
		t.Fatalf("processed %d distinct recipients, want %d", len(counts), total)
	}
	for rcpt, n := range counts {
		if n != 1 {
			t.Errorf("recipient %s processed %d times, want 1", rcpt, n)
		}
	}
}

func consumeAllClaimed(t *testing.T, s *Spool, t0 time.Time, mu *sync.Mutex, counts map[string]int) {
	t.Helper()
	for {
		items, err := s.Claim(t0, 5)
		if err != nil {
			t.Errorf("Claim: %v", err)
			return
		}
		if len(items) == 0 {
			return
		}
		for idx := range items {
			it := items[idx]
			ok, err := s.TryMarkStarted(it.RecipientID, t0)
			if err != nil {
				t.Errorf("TryMarkStarted: %v", err)
				return
			}
			if !ok {
				continue
			}
			mu.Lock()
			counts[it.Recipient]++
			mu.Unlock()
			if err := s.Sent(it.RecipientID); err != nil {
				t.Errorf("Sent: %v", err)
				return
			}
		}
	}
}

func TestMigrateLegacySQLiteToMariaDB(t *testing.T) {
	mariaSpool, mariaDSN := openMariaDBTestSpool(t)
	if mariaDSN == "" {
		t.Fatal("empty test DSN")
	}
	legacyPath := filepath.Join(t.TempDir(), "relay.sqlite3")
	t0 := time.Unix(1_700_000_000, 0)

	seedLegacySQLiteSpool(t, legacyPath, t0)

	imported, err := MigrateLegacySQLite(mariaSpool, legacyPath, nil)
	if err != nil {
		t.Fatalf("MigrateLegacySQLite: %v", err)
	}
	if imported != 2 {
		t.Fatalf("imported = %d, want 2", imported)
	}
	assertLegacyFilesRenamed(t, legacyPath)
	assertImportedMariaDBContents(t, mariaSpool, t0)

	again, err := MigrateLegacySQLite(mariaSpool, legacyPath, nil)
	if err != nil || again != 0 {
		t.Fatalf("second MigrateLegacySQLite = (%d, %v), want (0, nil)", again, err)
	}

	corruptPath := filepath.Join(t.TempDir(), "corrupt.sqlite3")
	mustNoErr(t, os.WriteFile(corruptPath, []byte("not-a-sqlite-db"), 0o600), "write corrupt legacy")
	if importedBad, badErr := MigrateLegacySQLite(mariaSpool, corruptPath, nil); badErr == nil || importedBad != 0 {
		t.Fatalf("corrupt MigrateLegacySQLite = (%d, %v), want error and 0", importedBad, badErr)
	}
	assertImportedQueueAndReports(t, mariaSpool, t0)
}

func seedLegacySQLiteSpool(t *testing.T, legacyPath string, t0 time.Time) {
	t.Helper()
	legacy, err := Open(legacyPath)
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	mustNoErr(t, legacy.EnqueueDSN("legacy@local.test", "HDRS", "e-1", []DSNRecipient{
		{Addr: "r1@ext.test", Notify: "NEVER"},
		{Addr: "r2@ext.test", ORCPT: "rfc822;r2@ext.test"},
	}, []byte("Subject: legacy\r\n\r\npayload"), t0), "enqueue legacy")
	mustNoErr(t, legacy.RecordTLS(t0, "tls.test", "sts", "mx.tls.test", ""), "legacy tls")
	mustNoErr(t, legacy.MarkReported(t0, "tls.test", t0), "legacy tls sent")
	mustNoErr(t, legacy.RecordDMARC(t0, DMARCObservation{
		PolicyDomain: "dm.test", SourceIP: "198.51.100.2",
		DKIM: "pass", SPF: "pass", Disposition: "none",
	}), "legacy dmarc")
	mustNoErr(t, legacy.SetMTASTSCache("sts.test", "mode: enforce", t0.Add(time.Hour)), "legacy sts")
	closeT(t, legacy, "legacy sqlite")
}

func assertLegacyFilesRenamed(t *testing.T, legacyPath string) {
	t.Helper()
	if info, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("expected legacy path removed, got info=%v err=%v", info, err)
	}
	if info, err := os.Stat(legacyPath + ".migrated"); err != nil || info.Size() == 0 {
		t.Fatalf("expected .migrated file, err=%v info=%v", err, info)
	}
}

func assertImportedMariaDBContents(t *testing.T, mariaSpool *Spool, t0 time.Time) {
	t.Helper()
	assertImportedQueueAndReports(t, mariaSpool, t0)
	assertImportedMTASTS(t, mariaSpool, t0)
}

func assertImportedQueueAndReports(t *testing.T, mariaSpool *Spool, t0 time.Time) {
	t.Helper()
	list, err := mariaSpool.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("imported queue List = (%+v, %v), want 2", list, err)
	}
	rep, err := mariaSpool.TLSReport(t0, "tls.test", "o", "c", "id")
	if err != nil || rep == nil || len(rep.Policies) != 1 {
		t.Fatalf("imported TLSReport = (%+v, %v)", rep, err)
	}
	recs, err := mariaSpool.DMARCRecords(t0, "dm.test")
	if err != nil || len(recs) != 1 || recs[0].Count != 1 {
		t.Fatalf("imported DMARCRecords = (%+v, %v)", recs, err)
	}
}

func assertImportedMTASTS(t *testing.T, mariaSpool *Spool, t0 time.Time) {
	t.Helper()
	body, exp, found, err := mariaSpool.GetMTASTSCache("sts.test")
	if err != nil || !found || body != "mode: enforce" || !exp.Equal(t0.Add(time.Hour)) {
		t.Fatalf("imported MTA-STS = (%q, %v, %v, %v)", body, exp, found, err)
	}
}

func TestMariaDBRequireTLSAndDelayNotified(t *testing.T) {
	sp, dsn := openMariaDBTestSpool(t)
	if dsn == "" {
		t.Fatal("empty test DSN")
	}
	t0 := time.Unix(1_700_000_500, 0).UTC()
	body := []byte("From: a@example.test\r\nSubject: tls\r\n\r\nhi\r\n")
	mustNoErr(t, sp.EnqueueDSNWithOptions("a@example.test", "HDRS", "env-tls", []DSNRecipient{
		{Addr: "z@remote.test", Notify: "SUCCESS,DELAY", ORCPT: "rfc822;z@remote.test"},
	}, body, t0, EnqueueOptions{RequireTLS: true}), "enqueue requiretls")

	items := mustClaim(t, sp, t0, 10)
	if len(items) != 1 {
		t.Fatalf("claimed %d, want 1", len(items))
	}
	it := items[0]
	wantEq(t, it.RequireTLS, true, "RequireTLS")
	wantEq(t, it.RET, "HDRS", "RET")
	wantEq(t, it.ENVID, "env-tls", "ENVID")
	wantEq(t, it.ORCPT, "rfc822;z@remote.test", "ORCPT")
	wantEq(t, it.EnqueuedAt.Unix(), t0.Unix(), "EnqueuedAt")
	wantEq(t, it.DelayNotified, false, "DelayNotified")
	mustNoErr(t, sp.MarkDelayNotified(it.RecipientID), "mark delay notified")
	mustNoErr(t, sp.MarkStarted(it.RecipientID, t0), "mark started")
	unsettled, err := sp.Unsettled()
	mustNoErr(t, err, "unsettled")
	if len(unsettled) != 1 || !unsettled[0].DelayNotified || !unsettled[0].RequireTLS {
		t.Fatalf("unsettled = %+v, want DelayNotified=true RequireTLS=true", unsettled)
	}
}
