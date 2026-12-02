package main

import (
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/relay"
)

func TestMailqCommandsRegistered(t *testing.T) {
	expected := []string{"mailq", "flush-queue", "delete-queue-item"}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestQueueEntryStatus(t *testing.T) {
	held := relay.QueueEntry{Held: true}
	if got := queueEntryStatus(held); got != "held" {
		t.Errorf("queueEntryStatus(held) = %q, want held", got)
	}

	interrupted := relay.QueueEntry{Interrupted: true}
	if got := queueEntryStatus(interrupted); got != "interrupted" {
		t.Errorf("queueEntryStatus(interrupted) = %q, want interrupted", got)
	}

	normal := relay.QueueEntry{Attempts: 2}
	if got := queueEntryStatus(normal); got != "try 2" {
		t.Errorf("queueEntryStatus(normal) = %q, want 'try 2'", got)
	}
}

func TestSpoolFlushAndDelete(t *testing.T) {
	tmpDir := t.TempDir()
	sp, err := relay.Open(filepath.Join(tmpDir, "relay.sqlite3"))
	if err != nil {
		t.Fatalf("relay.Open failed: %v", err)
	}
	defer closeLogged("test spool", sp)

	now := time.Now()
	recipients := []string{"bob@example.com"}
	if err := sp.Enqueue("alice@example.com", recipients, []byte("Subject: test\r\n\r\nhello"), now); err != nil {
		t.Fatalf("sp.Enqueue failed: %v", err)
	}

	entries, err := sp.List()
	if err != nil || len(entries) != 1 {
		t.Fatalf("sp.List = (%v, %v), want 1 entry", entries, err)
	}

	if err := flushAllItems(sp, now.Add(time.Minute)); err != nil {
		t.Fatalf("flushAllItems failed: %v", err)
	}
	if err := deleteAllQueueItems(sp); err != nil {
		t.Fatalf("deleteAllQueueItems failed: %v", err)
	}

	after, err := sp.List()
	if err != nil || len(after) != 0 {
		t.Fatalf("after delete, sp.List = (%v, %v), want 0 entries", after, err)
	}
}
