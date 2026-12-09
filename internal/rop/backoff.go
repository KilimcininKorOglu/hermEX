package rop

import (
	"strings"
	"sync"
	"time"

	"hermex/internal/ext"
)

// BackoffRop specifies a per-ROP backoff delay inside RopBackoff ([MS-OXCROPS] 2.2.15.2.1.1).
type BackoffRop struct {
	RopID    uint8
	Duration uint32
}

// BackoffAdvice configures a server-emitted RopBackoff (0xF9) response.
type BackoffAdvice struct {
	Duration       uint32
	Rops           []BackoffRop
	AdditionalData []byte
}

// BackoffPolicy decides whether an incoming ROP should trigger RopBackoff before execution.
type BackoffPolicy interface {
	ShouldBackoff(ropID uint8) (BackoffAdvice, bool)
}

type rateBackoffPolicy struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	durationMs uint32
	hits       []time.Time
	now        func() time.Time
}

// NewRateBackoffPolicy creates a sliding-window ROP rate limiter that emits
// RopBackoff for durationMs once more than limit ROPs arrive within window.
func NewRateBackoffPolicy(limit int, window time.Duration, durationMs uint32) BackoffPolicy {
	return &rateBackoffPolicy{
		limit:      limit,
		window:     window,
		durationMs: durationMs,
		now:        time.Now,
	}
}

func (r *rateBackoffPolicy) ShouldBackoff(ropID uint8) (BackoffAdvice, bool) {
	if r.limit <= 0 || r.window <= 0 {
		return BackoffAdvice{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	cutoff := now.Add(-r.window)
	kept := r.hits[:0]
	for i := range r.hits {
		ts := r.hits[i]
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= r.limit {
		r.hits = kept
		return BackoffAdvice{
			Duration: r.durationMs,
			Rops:     []BackoffRop{{RopID: ropID, Duration: r.durationMs}},
		}, true
	}
	r.hits = append(kept, now)
	return BackoffAdvice{}, false
}

// pushBackoff encodes a response-only RopBackoff ([MS-OXCROPS] 2.2.15.2).
// BackoffRopCount == 0 signals logon-wide backoff using Duration.
func pushBackoff(out *ext.Push, logonID uint8, adv BackoffAdvice) {
	out.Uint8(ropBackoff)
	out.Uint8(logonID)
	out.Uint32(adv.Duration)
	count := min(len(adv.Rops), 255)
	// #nosec G115 -- capped to uint8 range [0, 255]
	out.Uint8(uint8(count))
	for i := range count {
		out.Uint8(adv.Rops[i].RopID)
		out.Uint32(adv.Rops[i].Duration)
	}
	data := adv.AdditionalData
	if len(data) > 0xFFFF {
		data = data[:0xFFFF]
	}
	// #nosec G115 -- capped to uint16 range [0, 0xFFFF]
	out.Uint16(uint16(len(data)))
	out.Raw(data)
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") || strings.Contains(msg, "database is locked")
}
