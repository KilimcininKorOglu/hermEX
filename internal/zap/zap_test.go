package zap

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"hermex/internal/antivirus"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func openZAPTestDir(t *testing.T) (*directory.SQLDirectory, int64) {
	t.Helper()
	dsn := os.Getenv("HERMEX_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("HERMEX_TEST_MYSQL_DSN unset")
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := cfg.DBName + "_zap_engine"
	cfg.DBName = ""
	boot, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	res, err := boot.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "`")
	if err != nil {
		t.Fatal(err)
	}
	if res == nil {
		t.Fatal("nil exec result")
	}
	closeQuietly(t, boot)
	cfg.DBName = dbName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeQuietly(t, db) })
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	truncateZAPTestTables(t, db)
	domID, err := dir.CreateDomain("zapeng.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir, domID
}

func execZAPSQL(t *testing.T, db *sql.DB, stmt string) {
	t.Helper()
	res, err := db.Exec(stmt)
	if err != nil {
		t.Fatal(err)
	}
	if res == nil {
		t.Fatalf("nil result for %s", stmt)
	}
}

func truncateZAPTestTables(t *testing.T, db *sql.DB) {
	t.Helper()
	execZAPSQL(t, db, "SET FOREIGN_KEY_CHECKS=0")
	tables := []string{"zap_job_items", "zap_jobs", "zap_settings", "av_quarantine_payloads", "av_quarantine", "message_trace_events", "message_traces", "users", "domains"}
	for i := range tables {
		execZAPSQL(t, db, "DELETE FROM `"+tables[i]+"`")
	}
	execZAPSQL(t, db, "SET FOREIGN_KEY_CHECKS=1")
}

func closeQuietly(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

func TestZAPManagerQuarantineTraceAndRollback(t *testing.T) {
	dir, domID := openZAPTestDir(t)
	mbox := t.TempDir()
	uid, err := dir.CreateUser("alice@zapeng.test", "StrongPass123!", mbox)
	if err != nil || uid <= 0 {
		t.Fatalf("CreateUser alice: uid=%d err=%v", uid, err)
	}
	seedZAPMailbox(t, mbox, "Message-ID: <z1@evil.test>\r\nFrom: phish@evil.test\r\nTo: alice@zapeng.test\r\nSubject: Reset now\r\n\r\nClick https://bad.example/login\r\n")
	tid, err := dir.RecordMessageTrace(directory.MessageTrace{
		MessageID: "<z1@evil.test>", Direction: directory.TraceDirectionInbound,
		Sender: "phish@evil.test", Recipient: "alice@zapeng.test", Status: directory.TraceStatusDelivered,
	})
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(dir, nil, nil, 0, nil)
	job, items, err := mgr.RunJob(context.Background(), RunRequest{
		Action: directory.ZAPActionQuarantine, ScopeType: directory.ZAPScopeDomain, ScopeDomainID: domID,
		Criteria:    directory.ZAPCriteria{MessageIDs: []string{"<z1@evil.test>"}},
		RequestedBy: "sys@zapeng.test",
	})
	if err != nil || job.MessagesPurged != 1 || len(items) != 1 || items[0].QuarantineID <= 0 {
		t.Fatalf("RunJob quarantine = job:%+v items:%+v err:%v", job, items, err)
	}
	assertZAPTraceAndRollback(t, dir, mgr, mbox, tid, job.ID, items[0].QuarantineID)
}

func seedZAPMailbox(t *testing.T, mbox, raw string) {
	t.Helper()
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(t, st)
	info, err := st.AppendMessage(mapi.PrivateFIDInbox, []byte(raw), time.Now().UTC(), objectstore.FlagSeen)
	if err != nil || info.ID <= 0 {
		t.Fatalf("AppendMessage: info=%+v err=%v", info, err)
	}
}

func assertZAPTraceAndRollback(t *testing.T, dir *directory.SQLDirectory, mgr *Manager, mbox, tid string, jobID, qID int64) {
	t.Helper()
	det, found, err := dir.GetMessageTrace(tid)
	if err != nil || !found || len(det.Events) == 0 || det.Events[len(det.Events)-1].Stage != "zap" {
		t.Fatalf("expected zap trace event: found=%v events=%+v err=%v", found, det.Events, err)
	}
	rbJob, restored, rbErr := mgr.RollbackJob(context.Background(), jobID, 0, "sys@zapeng.test")
	if rbErr != nil || restored != 1 || rbJob.Status != directory.ZAPJobStatusRolledBack {
		t.Fatalf("RollbackJob = job:%+v restored:%d err:%v", rbJob, restored, rbErr)
	}
	assertQuarantineReleasedAndInboxCount(t, dir, mbox, qID, 1)
}

func assertQuarantineReleasedAndInboxCount(t *testing.T, dir *directory.SQLDirectory, mbox string, qID int64, wantCount int) {
	t.Helper()
	qRec, qFound, qErr := dir.GetQuarantine(qID)
	if qErr != nil || !qFound || qRec.Status != directory.AVStatusReleased {
		t.Fatalf("expected quarantine released after rollback: rec=%+v found=%v err=%v", qRec, qFound, qErr)
	}
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(t, st)
	msgs, lErr := st.ListMessages(mapi.PrivateFIDInbox)
	if lErr != nil || len(msgs) != wantCount {
		t.Fatalf("expected %d message(s) restored to inbox: len=%d err=%v", wantCount, len(msgs), lErr)
	}
}

func TestZAPClamAVVersionBaselineAndSweep(t *testing.T) {
	dir, domID := openZAPTestDir(t)
	if domID <= 0 {
		t.Fatal("missing domain id")
	}
	mbox := t.TempDir()
	uid, err := dir.CreateUser("bob@zapeng.test", "StrongPass123!", mbox)
	if err != nil || uid <= 0 {
		t.Fatalf("CreateUser bob: uid=%d err=%v", uid, err)
	}
	seedZAPMailbox(t, mbox, "Message-ID: <av1@evil.test>\r\nFrom: bad@evil.test\r\nTo: bob@zapeng.test\r\nSubject: Mal\r\n\r\nBody\r\n")
	mgr, verReply := startMockClamAVZAPManager(t, dir, "ClamAV 1.4.2/100/Thu Dec 19 04:00:00 2026\x00")
	swept1, err := mgr.RunClamAVPollOnce(context.Background())
	if err != nil || swept1 {
		t.Fatalf("first poll must only save baseline: swept=%v err=%v", swept1, err)
	}
	v2 := "ClamAV 1.4.2/101/Thu Dec 19 04:05:00 2026\x00"
	verReply.Store(&v2)
	swept2, err := mgr.RunClamAVPollOnce(context.Background())
	if err != nil || !swept2 {
		t.Fatalf("updated revision must trigger sweep: swept=%v err=%v", swept2, err)
	}
	assertSingleClamAVUpdateJob(t, dir)
}

func startMockClamAVZAPManager(t *testing.T, dir *directory.SQLDirectory, initialVer string) (*Manager, *atomic.Pointer[string]) {
	t.Helper()
	var verReply atomic.Pointer[string]
	verReply.Store(&initialVer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeQuietly(t, ln) })
	go serveMockClamd(ln, &verReply)
	sc, err := antivirus.New(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(dir, nil, nil, 0, nil)
	mgr.SetScanner(sc)
	return mgr, &verReply
}

func assertSingleClamAVUpdateJob(t *testing.T, dir *directory.SQLDirectory) {
	t.Helper()
	jobs, jErr := dir.ListZAPJobs(directory.ZAPJobFilter{AllScopes: true})
	if jErr != nil || len(jobs) != 1 || jobs[0].TriggerType != directory.ZAPTriggerClamAVUpdate || jobs[0].MessagesPurged != 1 {
		t.Fatalf("unexpected clamav update jobs: %+v err=%v", jobs, jErr)
	}
}

func serveMockClamd(ln net.Listener, verReply *atomic.Pointer[string]) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		reply := ""
		if p := verReply.Load(); p != nil {
			reply = *p
		}
		handleMockClamdConn(conn, reply)
	}
}

func handleMockClamdConn(conn net.Conn, verReply string) {
	defer func() {
		if cErr := conn.Close(); cErr != nil {
			return
		}
	}()
	br := bufio.NewReader(conn)
	cmd, err := br.ReadString('\x00')
	if err != nil {
		return
	}
	if strings.HasPrefix(cmd, "zVERSION") {
		nw, wErr := io.WriteString(conn, verReply)
		if wErr != nil || nw != len(verReply) {
			return
		}
		return
	}
	if strings.HasPrefix(cmd, "zINSTREAM") {
		drainMockInstream(br)
		reply := "stream: Win.Trojan.ZAPTest FOUND\x00"
		nw, wErr := io.WriteString(conn, reply)
		if wErr != nil || nw != len(reply) {
			return
		}
	}
}

func drainMockInstream(r io.Reader) {
	var hdr [4]byte
	for {
		nh, err := io.ReadFull(r, hdr[:])
		if err != nil || nh != len(hdr) {
			return
		}
		size := binary.BigEndian.Uint32(hdr[:])
		if size == 0 {
			return
		}
		nc, err := io.CopyN(io.Discard, r, int64(size))
		if err != nil || nc != int64(size) {
			return
		}
	}
}
