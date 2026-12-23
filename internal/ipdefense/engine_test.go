package ipdefense

import (
	"context"
	"testing"
	"time"

	"hermex/internal/directory"
)

type stubIPDefenseStore struct {
	cfg   directory.IPDefenseSettings
	bans  []directory.IPDefenseBan
	allow []directory.IPDefenseAllowEntry
}

func (s *stubIPDefenseStore) GetIPDefenseSettings() (directory.IPDefenseSettings, error) {
	return s.cfg, nil
}
func (s *stubIPDefenseStore) ListIPDefenseBans(bool, int64) ([]directory.IPDefenseBan, error) {
	return s.bans, nil
}
func (s *stubIPDefenseStore) ListIPDefenseAllowlist() ([]directory.IPDefenseAllowEntry, error) {
	return s.allow, nil
}
func (s *stubIPDefenseStore) RecordIPDefenseFailure(string, string, string, string, int64) (directory.IPDefenseFailureResult, error) {
	return directory.IPDefenseFailureResult{}, nil
}
func (s *stubIPDefenseStore) RecordIPDefenseEvent(directory.IPDefenseEvent) error { return nil }
func (s *stubIPDefenseStore) PruneIPDefenseData(int64) (int64, int64, int64, error) {
	return 0, 0, 0, nil
}

func TestEngineAllowlistCIDRAndTarpit(t *testing.T) {
	// Source: approved IP defense spec for allowlist precedence, CIDR matching, loopback exemption, and progressive tarpit cancelation.
	cfg := directory.DefaultIPDefenseSettings()
	cfg.TarpitBaseMS = 10
	cfg.TarpitMaxMS = 40
	cfg.TarpitMaxConcurrent = 2
	now := time.Now().UTC().Unix()
	st := &stubIPDefenseStore{
		cfg: cfg,
		bans: []directory.IPDefenseBan{
			{Target: "203.0.113.0/24", Reason: "scan", EscalationLevel: 2, ExpiresAt: now + 600},
		},
		allow: []directory.IPDefenseAllowEntry{
			{Target: "203.0.113.5"},
		},
	}
	eng := New("test", st, nil)
	eng.Refresh()

	if dec := eng.Evaluate("203.0.113.99", directory.IPDefenseKindAuthFail); !dec.Blocked || dec.MatchedTarget != "203.0.113.0/24" {
		t.Fatalf("expected CIDR ban match, got %+v", dec)
	}
	if dec := eng.Evaluate("203.0.113.5", directory.IPDefenseKindAuthFail); dec.Blocked || !dec.Exempt || dec.ExemptReason != "allowlist" {
		t.Fatalf("expected allowlist override, got %+v", dec)
	}
	if dec := eng.Evaluate("127.0.0.1:2525", directory.IPDefenseKindAuthFail); dec.Blocked || !dec.Exempt || dec.ExemptReason != "loopback" {
		t.Fatalf("expected loopback exemption, got %+v", dec)
	}

	assertProgressiveTarpit(t, eng)
}

func assertProgressiveTarpit(t *testing.T, eng *Engine) {
	t.Helper()
	addr := "198.51.100.12"
	eng.RecordFailureAsync(directory.IPDefenseKindSMTPEnum, "smtp", addr, "root")
	d1 := eng.TarpitDelay(addr, directory.IPDefenseKindSMTPEnum)
	eng.RecordFailureAsync(directory.IPDefenseKindSMTPEnum, "smtp", addr, "admin")
	eng.RecordFailureAsync(directory.IPDefenseKindSMTPEnum, "smtp", addr, "info")
	d3 := eng.TarpitDelay(addr, directory.IPDefenseKindSMTPEnum)
	if d1 != 10*time.Millisecond || d3 != 40*time.Millisecond {
		t.Fatalf("unexpected tarpit progression: d1=%v d3=%v", d1, d3)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if eng.WaitTarpit(ctx, "smtp", directory.IPDefenseKindSMTPEnum, addr) {
		t.Fatal("expected canceled WaitTarpit to return false")
	}
}
