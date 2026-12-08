package directory

import (
	"sync"
	"time"

	"hermex/internal/kql"
	"hermex/internal/objectstore"
)

type cachedStoreHolds struct {
	expiresAt time.Time
	holds     []compiledEffectiveHold
}

type compiledEffectiveHold struct {
	hold  EffectiveHold
	query *kql.Query
}

// CachedHoldResolver caches active holds per store directory for ttl and evaluates
// full Litigation Holds plus query/time-based In-Place Holds for objectstore COW and deletes.
type CachedHoldResolver struct {
	dir *SQLDirectory
	ttl time.Duration
	mu  sync.RWMutex
	m   map[string]cachedStoreHolds
}

// NewCachedHoldResolver constructs a short-TTL hold resolver backed by dir.
func NewCachedHoldResolver(dir *SQLDirectory, ttl time.Duration) *CachedHoldResolver {
	if ttl < 0 {
		ttl = 5 * time.Second
	}
	return &CachedHoldResolver{
		dir: dir,
		ttl: ttl,
		m:   make(map[string]cachedStoreHolds),
	}
}

// Resolve evaluates active holds on storeDir against doc and returns whether
// the item is protected and whether protection came strictly from a query/In-Place hold.
func (r *CachedHoldResolver) Resolve(storeDir string, doc kql.Document) objectstore.HoldDecision {
	if r == nil || r.dir == nil || storeDir == "" {
		return objectstore.HoldDecision{}
	}
	now := time.Now().UTC()
	holds, err := r.loadCompiled(storeDir, now)
	if err != nil {
		// Fail closed so transient directory outages never allow evidence destruction.
		return objectstore.HoldDecision{Protected: true}
	}
	return evaluateHoldList(holds, doc, now)
}

// Invalidate drops cached holds for storeDir (or all cached entries if empty).
func (r *CachedHoldResolver) Invalidate(storeDir string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if storeDir == "" {
		clear(r.m)
		return
	}
	delete(r.m, storeDir)
}

func (r *CachedHoldResolver) loadCompiled(storeDir string, now time.Time) ([]compiledEffectiveHold, error) {
	if r.ttl > 0 {
		r.mu.RLock()
		ent, ok := r.m[storeDir]
		r.mu.RUnlock()
		if ok && now.Before(ent.expiresAt) {
			return ent.holds, nil
		}
	}
	raw, err := r.dir.ActiveHoldsForMaildir(storeDir, now)
	if err != nil {
		return nil, err
	}
	compiled := compileEffectiveHolds(raw)
	if r.ttl > 0 {
		r.mu.Lock()
		r.m[storeDir] = cachedStoreHolds{expiresAt: now.Add(r.ttl), holds: compiled}
		r.mu.Unlock()
	}
	return compiled, nil
}

func compileEffectiveHolds(raw []EffectiveHold) []compiledEffectiveHold {
	out := make([]compiledEffectiveHold, 0, len(raw))
	for _, eh := range raw {
		ce := compiledEffectiveHold{hold: eh}
		if eh.Query != "" {
			if q, err := kql.Parse(eh.Query); err == nil {
				ce.query = q
			}
		}
		out = append(out, ce)
	}
	return out
}

func evaluateHoldList(holds []compiledEffectiveHold, doc kql.Document, now time.Time) objectstore.HoldDecision {
	hasFullLitigation := false
	hasMatchingInPlace := false
	for _, ce := range holds {
		if !withinItemHoldPeriod(doc, ce.hold.ItemHoldPeriodDays, now) {
			continue
		}
		if ce.query != nil && !kql.Eval(ce.query.Root, doc, now, time.UTC) {
			continue
		}
		if ce.hold.Source == "litigation_hold" {
			hasFullLitigation = true
		} else {
			hasMatchingInPlace = true
		}
	}
	if hasFullLitigation {
		return objectstore.HoldDecision{Protected: true, QueryHold: false}
	}
	if hasMatchingInPlace {
		return objectstore.HoldDecision{Protected: true, QueryHold: true}
	}
	return objectstore.HoldDecision{}
}

func withinItemHoldPeriod(doc kql.Document, periodDays int, now time.Time) bool {
	if periodDays <= 0 {
		return true
	}
	ref := doc.ReceivedTime
	if ref.IsZero() {
		ref = doc.SentTime
	}
	if ref.IsZero() {
		return true
	}
	cutoff := now.Add(-time.Duration(periodDays) * 24 * time.Hour)
	return !ref.Before(cutoff)
}

// RegisterHoldResolver wires a 5s cached hold resolver into objectstore for process-wide COW/hold enforcement.
func RegisterHoldResolver(dir *SQLDirectory) {
	if dir == nil {
		return
	}
	res := NewCachedHoldResolver(dir, 5*time.Second)
	objectstore.RegisterHoldResolver(res.Resolve)
}
