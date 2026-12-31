package objectstore

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSQLiteAndFlockLockMetrics(t *testing.T) {
	if !IsSQLiteBusyError(errors.New("SQLITE_BUSY: database is locked")) {
		t.Fatalf("expected SQLITE_BUSY error to be classified as busy")
	}
	if IsSQLiteBusyError(errors.New("no such table: foo")) {
		t.Fatalf("non-busy error must not be classified as busy")
	}
	assertLockMetricDeltas(t)
	assertOpenMetricsStore(t)
}

func assertLockMetricDeltas(t *testing.T) {
	t.Helper()
	before := LockMetrics()
	recordSQLiteBegin(25*time.Millisecond, nil)
	recordSQLiteBegin(1*time.Millisecond, errors.New("database is locked"))
	recordFlockContention(20*time.Millisecond, true)
	after := LockMetrics()
	if after.SQLiteBusyTotal-before.SQLiteBusyTotal != 1 || after.SQLiteContentionTotal-before.SQLiteContentionTotal != 2 {
		t.Fatalf("sqlite deltas mismatch: busy=%d cont=%d", after.SQLiteBusyTotal-before.SQLiteBusyTotal, after.SQLiteContentionTotal-before.SQLiteContentionTotal)
	}
	if after.FlockBusyTotal-before.FlockBusyTotal != 1 || after.FlockContentionTotal-before.FlockContentionTotal != 1 {
		t.Fatalf("flock deltas mismatch: busy=%d cont=%d", after.FlockBusyTotal-before.FlockBusyTotal, after.FlockContentionTotal-before.FlockContentionTotal)
	}
}

func assertOpenMetricsStore(t *testing.T) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "mbox")
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("Close: %v", cErr)
		}
	}()
	if _, err := st.ListFolders(); err != nil {
		t.Fatalf("ListFolders through metrics connector: %v", err)
	}
	if !errors.Is(syscall.EWOULDBLOCK, syscall.EAGAIN) {
		t.Fatalf("unexpected errno relationship")
	}
}
