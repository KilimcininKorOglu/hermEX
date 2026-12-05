package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type inserterFunc func(context.Context, []logDoc) error

func (f inserterFunc) InsertMany(ctx context.Context, docs []logDoc) error { return f(ctx, docs) }

func readyConn(ins inserter) connector {
	return func(context.Context) (inserter, error) { return ins, nil }
}

type fakeInserter struct {
	mu    sync.Mutex
	docs  []logDoc
	calls int
}

func (f *fakeInserter) InsertMany(ctx context.Context, docs []logDoc) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.docs = append(f.docs, docs...)
	f.calls++
	return nil
}

func (f *fakeInserter) totals() (calls, docs int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, len(f.docs)
}

func (f *fakeInserter) docCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.docs)
}

func TestSQLSinkFlushesBufferedEventsOnClose(t *testing.T) {
	fi := &fakeInserter{}
	s := newAsyncSink(readyConn(fi), "")
	const n = 10
	for range n {
		s.Write(Event{Subsystem: IMAP, Name: "conn.accept"})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mustNoErr(t, s.Close(ctx), "Close")
	calls, docs := fi.totals()
	if docs != n {
		t.Errorf("wrote %d docs, want %d (events lost on flush)", docs, n)
	}
	if calls == 0 {
		t.Error("InsertMany was never called")
	}
}

func TestSQLSinkWriteNeverBlocks(t *testing.T) {
	block := make(chan struct{})
	stalled := inserterFunc(func(context.Context, []logDoc) error {
		<-block
		return nil
	})
	s := newAsyncSink(readyConn(stalled), "")

	const flood = sqlBufferSize + sqlBatchSize + 5000
	done := make(chan struct{})
	go func() {
		for range flood {
			s.Write(Event{Subsystem: System, Name: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Write blocked: it did not return for every event within 5s")
	}
	if s.Dropped() == 0 {
		t.Error("expected events to be dropped once the buffer filled")
	}
	close(block)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.Close(ctx); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestSQLSinkIntegrationAndIndexes(t *testing.T) {
	dsn, db := mustMySQLTestDSN(t, "_log_sink")
	sink, err := NewSQLSink(dsn, "")
	mustNoErr(t, err, "NewSQLSink")
	sink.Write(Event{
		Time: time.Now().UTC(), Level: LevelInfo, Subsystem: IMAP, Name: "auth.ok",
		User: "alice@hermex.test", RemoteAddr: "10.0.0.1", Fields: Fields{"folder": "INBOX", "count": 3},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mustNoErr(t, sink.Close(ctx), "Close")

	var sub, lvl, user, fieldsRaw string
	err = db.QueryRowContext(ctx, `SELECT subsystem, level, user, fields_json FROM system_logs WHERE event = 'auth.ok'`).
		Scan(&sub, &lvl, &user, &fieldsRaw)
	mustNoErr(t, err, "query system_logs row")
	wantEq(t, user, "alice@hermex.test", "stored user")
	wantEq(t, sub, "imap", "stored subsystem")
	wantEq(t, lvl, "info", "stored level")

	var decoded map[string]any
	mustNoErr(t, json.Unmarshal([]byte(fieldsRaw), &decoded), "decode fields_json")
	wantEq(t, decoded["folder"], any("INBOX"), "stored folder field")
}

func TestNewSQLSinkRefusesInvalidDSN(t *testing.T) {
	badDSNs := []string{"", "http://invalid", "mongodb://127.0.0.1:27017", "root:pw@tcp(127.0.0.1:3306)/"}
	for idx := range badDSNs {
		spillPath := filepath.Join(t.TempDir(), "spill.jsonl")
		sink, err := NewSQLSink(badDSNs[idx], spillPath)
		if err == nil || sink != nil {
			t.Fatalf("case[%d] DSN %q should fail with nil sink, got err=%v sink=%v", idx, badDSNs[idx], err, sink)
		}
		if st, statErr := os.Stat(spillPath); !errors.Is(statErr, fs.ErrNotExist) || st != nil {
			t.Errorf("spill file touched for refused DSN %q: stat=%v", badDSNs[idx], statErr)
		}
	}
}

func TestSQLSinkNeverStoresRawPassword(t *testing.T) {
	fi := &fakeInserter{}
	s := newAsyncSink(readyConn(fi), "")
	log := New(s)
	log.Info(Auth, "login", Fields{"user": "alice", "password": "sql-secret-pw"})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mustNoErr(t, s.Close(ctx), "Close")

	if docs := fi.docCount(); docs != 1 {
		t.Fatalf("inserted %d docs, want 1", docs)
	}
	raw, err := json.Marshal(fi.docs[0])
	mustNoErr(t, err, "marshal stored doc")
	if bytes.Contains(raw, []byte("sql-secret-pw")) {
		t.Errorf("raw password reached SQLSink inserter: %s", raw)
	}
	if !bytes.Contains(raw, []byte("[redacted]")) {
		t.Errorf("redacted marker missing from stored doc: %s", raw)
	}
}
