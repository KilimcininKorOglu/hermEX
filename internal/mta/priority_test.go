package mta

import (
	"errors"
	"testing"
)

type fakePriorityDir struct {
	defaults map[string]int
	err      error
}

func (f fakePriorityDir) DomainDefaultRelayPriority(domain string) (int, bool, error) {
	if f.err != nil {
		return 0, false, f.err
	}
	v, ok := f.defaults[domain]
	return v, ok, nil
}

func TestResolveOutboundPriorityAuthAndClamping(t *testing.T) {
	EnablePriorityLanes(nil, nil)
	t.Cleanup(func() { EnablePriorityLanes(nil, nil) })

	if got := ResolveOutboundPriority("ext@remote.test", false, 7, true, nil, nil); got != 0 {
		t.Fatalf("unauthenticated positive MT-PRIORITY = %d, want 0", got)
	}
	if got := ResolveOutboundPriority("ext@remote.test", false, -5, true, nil, nil); got != -5 {
		t.Fatalf("unauthenticated negative MT-PRIORITY = %d, want -5", got)
	}
	if got := ResolveOutboundPriority("alice@example.test", true, 6, true, nil, nil); got != 6 {
		t.Fatalf("authenticated positive MT-PRIORITY = %d, want 6", got)
	}
	if got := ResolveOutboundPriority("alice@example.test", true, 42, true, nil, nil); got != 9 {
		t.Fatalf("authenticated oversized MT-PRIORITY = %d, want 9", got)
	}
	if got := ResolveOutboundPriority("alice@example.test", true, -42, true, nil, nil); got != -9 {
		t.Fatalf("authenticated undersized MT-PRIORITY = %d, want -9", got)
	}
}

func TestResolveOutboundPriorityPrecedence(t *testing.T) {
	EnablePriorityLanes(fakePriorityDir{
		defaults: map[string]int{"vip.test": 5},
	}, nil)
	t.Cleanup(func() { EnablePriorityLanes(nil, nil) })

	bulkRaw := []byte("Precedence: bulk\r\nImportance: high\r\nSubject: News\r\n\r\nbody")
	listRaw := []byte("Precedence: list\r\nSubject: Digest\r\n\r\nbody")
	highRaw := []byte("Importance: high\r\nSubject: OTP\r\n\r\nbody")
	ruleNeg := -6

	if got := ResolveOutboundPriority("u@vip.test", true, 3, true, &ruleNeg, highRaw); got != -6 {
		t.Fatalf("transport rule priority = %d, want -6", got)
	}
	if got := ResolveOutboundPriority("u@vip.test", true, 1, true, nil, bulkRaw); got != 5 {
		t.Fatalf("domain default priority = %d, want 5", got)
	}
	if got := ResolveOutboundPriority("u@other.test", true, 2, true, nil, bulkRaw); got != 2 {
		t.Fatalf("authenticated client priority = %d, want 2", got)
	}
	if got := ResolveOutboundPriority("u@other.test", true, 0, false, nil, bulkRaw); got != -5 {
		t.Fatalf("Precedence: bulk with Importance: high = %d, want -5", got)
	}
	if got := ResolveOutboundPriority("u@other.test", true, 0, false, nil, listRaw); got != -5 {
		t.Fatalf("Precedence: list = %d, want -5", got)
	}
	if got := ResolveOutboundPriority("u@other.test", true, 0, false, nil, highRaw); got != 4 {
		t.Fatalf("Importance: high = %d, want 4", got)
	}
}

func TestResolveOutboundPriorityDomainLookupErrorFallsThrough(t *testing.T) {
	EnablePriorityLanes(fakePriorityDir{err: errors.New("db down")}, nil)
	t.Cleanup(func() { EnablePriorityLanes(nil, nil) })

	raw := []byte("Importance: high\r\n\r\nhi")
	if got := ResolveOutboundPriority("u@err.test", true, 0, false, nil, raw); got != 4 {
		t.Fatalf("fallback header priority after domain lookup error = %d, want 4", got)
	}
}
