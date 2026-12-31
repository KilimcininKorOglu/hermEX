package logging

import (
	"sync"
	"testing"
)

type captureSink struct {
	mu     sync.Mutex
	events []Event
}

func (c *captureSink) Write(e Event) {
	c.mu.Lock()
	c.events = append(c.events, e)
	c.mu.Unlock()
}

func (c *captureSink) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

func TestParseLevelAndDynamicFiltering(t *testing.T) {
	if lvl, ok := ParseLevel("WARN"); !ok || lvl != LevelWarn {
		t.Fatalf("ParseLevel(WARN) = %v, %v", lvl, ok)
	}
	if _, ok := ParseLevel("trace"); ok {
		t.Fatalf("expected invalid level rejection")
	}
	sink := &captureSink{}
	l := New(sink)
	l.SetLevel(LevelWarn)
	l.Debug(System, "d", nil)
	l.Info(System, "i", nil)
	if sink.count() != 0 {
		t.Fatalf("expected debug/info dropped at warn level, got %d", sink.count())
	}
	l.Warn(System, "w", nil)
	l.Error(System, "e", nil)
	if sink.count() != 2 {
		t.Fatalf("expected warn/error emitted, got %d", sink.count())
	}
	l.SetLevel(LevelDebug)
	l.Debug(System, "d2", nil)
	if sink.count() != 3 {
		t.Fatalf("expected debug emitted after lowering level, got %d", sink.count())
	}
}

func TestReaderSetReadReplicaRejectsInvalidAndResetsEmpty(t *testing.T) {
	r := &Reader{}
	if err := r.SetReadReplica("invalid-dsn"); err == nil {
		t.Fatalf("expected error on invalid replica DSN")
	}
	enabled, _, _, lastErr := r.ReplicaStats()
	if enabled || lastErr == "" {
		t.Fatalf("expected disabled replica with recorded error, got enabled=%v err=%q", enabled, lastErr)
	}
	if err := r.SetReadReplica(""); err != nil {
		t.Fatalf("empty reset failed: %v", err)
	}
	enabled, _, _, _ = r.ReplicaStats()
	if enabled {
		t.Fatalf("expected replica disabled after reset")
	}
}
