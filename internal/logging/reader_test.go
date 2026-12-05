package logging

import (
	"context"
	"testing"
	"time"
)

func TestReaderRecentAndByEvent(t *testing.T) {
	dsn, db := mustMySQLTestDSN(t, "_log_reader")
	if db == nil {
		t.Fatal("expected non-nil db")
	}
	bg := context.Background()
	sink, err := NewSQLSink(dsn, "")
	mustNoErr(t, err, "NewSQLSink")
	base := time.Now().UTC()
	sink.Write(Event{Time: base.Add(-2 * time.Minute), Level: LevelInfo, Subsystem: IMAP, Name: "auth.ok", User: "u1@t.test"})
	sink.Write(Event{Time: base.Add(-1 * time.Minute), Level: LevelError, Subsystem: MTA, Name: "delivery.mailbox_unusable", User: "u2@t.test", Err: "missing"})
	sink.Write(Event{Time: base, Level: LevelWarn, Subsystem: IMAP, Name: "auth.fail", User: "u3@t.test", RemoteAddr: "1.2.3.4"})
	mustNoErr(t, sink.Close(bg), "close sink")

	r, err := NewReader(dsn)
	mustNoErr(t, err, "NewReader")
	defer func() {
		if cErr := r.Close(); cErr != nil {
			t.Errorf("close reader: %v", cErr)
		}
	}()

	imapLogs, err := r.Recent(bg, string(IMAP), 10)
	mustNoErr(t, err, "Recent(imap)")
	if len(imapLogs) != 2 || imapLogs[0].Name != "auth.fail" || imapLogs[1].Name != "auth.ok" {
		t.Fatalf("unexpected Recent(imap): %+v", imapLogs)
	}

	failures, err := r.RecentByEvent(bg, "delivery.mailbox_unusable", 10)
	mustNoErr(t, err, "RecentByEvent")
	if len(failures) != 1 || failures[0].User != "u2@t.test" || failures[0].Err != "missing" {
		t.Fatalf("unexpected RecentByEvent: %+v", failures)
	}
}

func TestReaderPruneOlderThan(t *testing.T) {
	dsn, db := mustMySQLTestDSN(t, "_log_prune")
	bg := context.Background()
	mustNoErr(t, ensureLogTable(bg, db), "ensureLogTable")

	now := time.Now().UTC()
	ins := sqlInserter{db: db}
	mustNoErr(t, ins.InsertMany(bg, []logDoc{
		{Time: now.Add(-100 * 24 * time.Hour), Level: "info", Subsystem: "mta", Name: "old"},
		{Time: now.Add(-40 * 24 * time.Hour), Level: "info", Subsystem: "mta", Name: "older"},
		{Time: now.Add(-1 * 24 * time.Hour), Level: "info", Subsystem: "mta", Name: "recent"},
	}), "seed rows")

	r, err := NewReader(dsn)
	mustNoErr(t, err, "NewReader")
	defer func() {
		if cErr := r.Close(); cErr != nil {
			t.Errorf("close reader: %v", cErr)
		}
	}()

	n, err := r.PruneOlderThan(bg, now.Add(-30*24*time.Hour))
	mustNoErr(t, err, "PruneOlderThan")
	wantEq(t, n, int64(2), "pruned row count")

	var remaining int
	mustNoErr(t, db.QueryRowContext(bg, `SELECT COUNT(*) FROM system_logs`).Scan(&remaining), "count remaining")
	wantEq(t, remaining, 1, "remaining row count")
}

func TestNewReaderRefusesMalformedDSN(t *testing.T) {
	bad, err := NewReader("http://invalid")
	if err == nil || bad != nil {
		t.Fatalf("expected NewReader to reject malformed DSN, got r=%v err=%v", bad, err)
	}
	badEmpty, errEmpty := NewReader("u:p@tcp(127.0.0.1:3306)/")
	if errEmpty == nil || badEmpty != nil {
		t.Fatalf("expected NewReader to reject DSN without dbname, got r=%v err=%v", badEmpty, errEmpty)
	}
}
