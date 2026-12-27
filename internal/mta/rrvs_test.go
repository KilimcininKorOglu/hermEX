package mta

import (
	"strings"
	"testing"
	"time"

	"hermex/internal/smtp"
)

type rrvsMapAccounts map[string]string

func (m rrvsMapAccounts) Resolve(addr string) (string, bool) {
	p, ok := m[strings.ToLower(strings.TrimSpace(addr))]
	return p, ok
}

type fakeRRVSAccounts struct {
	rrvsMapAccounts
	since int64
	found bool
	err   error
}

func (f fakeRRVSAccounts) LookupAddressValidSince(_ string) (int64, bool, bool, error) {
	return f.since, false, f.found, f.err
}

func TestSessionRRVSAndXClientPeer(t *testing.T) {
	t.Cleanup(func() { SetRRVSRejectUnknown(false) })
	now := time.Now().UTC().Truncate(time.Second)

	recycled := &session{accounts: fakeRRVSAccounts{since: now.Unix(), found: true}}
	if err := recycled.CheckRRVS("postmaster@example.test", now.Add(-time.Hour), "R"); err != nil {
		t.Fatalf("RFC 2142 role account must be exempt: %v", err)
	}
	err := recycled.CheckRRVS("alice@example.test", now.Add(-time.Hour), "R")
	if err == nil || !strings.Contains(err.Error(), "5.7.17") {
		t.Fatalf("recycled mailbox expected 5.7.17, got %v", err)
	}
	if err := recycled.CheckRRVS("alice@example.test", now.Add(time.Hour), "R"); err != nil {
		t.Fatalf("valid continuous owner must pass: %v", err)
	}
	assertRRVSUnknownAndPeer(t, now)
}

func assertRRVSUnknownAndPeer(t *testing.T, now time.Time) {
	t.Helper()
	var checker smtp.RRVSChecker = &session{accounts: fakeRRVSAccounts{since: 0, found: true}}
	SetRRVSRejectUnknown(false)
	if err := checker.CheckRRVS("old@example.test", now, "R"); err != nil {
		t.Fatalf("unknown valid_since default must allow: %v", err)
	}
	SetRRVSRejectUnknown(true)
	if err := checker.CheckRRVS("old@example.test", now, "R"); err == nil || !strings.Contains(err.Error(), "5.7.19") {
		t.Fatalf("unknown valid_since with strict flag expected 5.7.19, got %v", err)
	}

	s := &session{accounts: rrvsMapAccounts{"alice@example.test": "/data/alice"}}
	var observer smtp.PeerObserver = s
	observer.SetPeer("203.0.113.8:2525", "mx.sender", "alice@example.test")
	if s.remoteAddr != "203.0.113.8:2525" || s.authUser != "alice@example.test" || s.authMailbox != "/data/alice" {
		t.Fatalf("SetPeer failed: remote=%s user=%s mb=%s", s.remoteAddr, s.authUser, s.authMailbox)
	}
}
