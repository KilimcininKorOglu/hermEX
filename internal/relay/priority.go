package relay

import (
	"fmt"
	"strings"
	"time"
)

// RFC 6710 MT-PRIORITY bounds and derived relay queue lane identifiers.
const (
	PriorityMin = -9
	PriorityMax = 9

	LaneHigh   = "high"
	LaneNormal = "normal"
	LaneBulk   = "bulk"

	DefaultHighWeight  = 60
	DefaultNormWeight  = 30
	DefaultBulkWeight  = 10
	DefaultHighBackoff = 60 * time.Second
	DefaultBulkBackoff = 900 * time.Second
)

// LaneOrder lists the three priority lanes from highest to lowest urgency.
var LaneOrder = [3]string{LaneHigh, LaneNormal, LaneBulk}

// LanePolicy configures weighted dequeue quotas and per-lane retry backoffs.
type LanePolicy struct {
	HighWeight   int
	NormalWeight int
	BulkWeight   int
	HighBackoff  time.Duration
	BulkBackoff  time.Duration
}

// DefaultLanePolicy returns the default 60/30/10 lane weights and 60s/900s backoffs.
func DefaultLanePolicy() LanePolicy {
	return LanePolicy{
		HighWeight:   DefaultHighWeight,
		NormalWeight: DefaultNormWeight,
		BulkWeight:   DefaultBulkWeight,
		HighBackoff:  DefaultHighBackoff,
		BulkBackoff:  DefaultBulkBackoff,
	}
}

// NormalizeLanePolicy fills unset weights and backoffs with defaults.
func NormalizeLanePolicy(p LanePolicy) LanePolicy {
	if p.HighWeight < 0 {
		p.HighWeight = 0
	}
	if p.NormalWeight < 0 {
		p.NormalWeight = 0
	}
	if p.BulkWeight < 0 {
		p.BulkWeight = 0
	}
	if p.HighWeight+p.NormalWeight+p.BulkWeight == 0 {
		p.HighWeight = DefaultHighWeight
		p.NormalWeight = DefaultNormWeight
		p.BulkWeight = DefaultBulkWeight
	}
	if p.HighBackoff <= 0 {
		p.HighBackoff = DefaultHighBackoff
	}
	if p.BulkBackoff <= 0 {
		p.BulkBackoff = DefaultBulkBackoff
	}
	return p
}

// ClampPriority constrains priority to RFC 6710 range [-9, 9].
func ClampPriority(priority int) int {
	if priority < PriorityMin {
		return PriorityMin
	}
	if priority > PriorityMax {
		return PriorityMax
	}
	return priority
}

// ValidPriority reports whether priority is within RFC 6710 range [-9, 9].
func ValidPriority(priority int) bool {
	return priority >= PriorityMin && priority <= PriorityMax
}

// LaneForPriority maps an RFC 6710 MT-PRIORITY value (-9..9) to its lane.
// 4..9 -> high, -3..3 -> normal, -9..-4 -> bulk.
func LaneForPriority(priority int) string {
	p := ClampPriority(priority)
	switch {
	case p >= 4:
		return LaneHigh
	case p <= -4:
		return LaneBulk
	default:
		return LaneNormal
	}
}

// NormalizeLaneFilter validates an optional lane query filter.
func NormalizeLaneFilter(raw string) (string, error) {
	lane := strings.ToLower(strings.TrimSpace(raw))
	switch lane {
	case "", "all":
		return "", nil
	case LaneHigh, LaneNormal, LaneBulk:
		return lane, nil
	default:
		return "", fmt.Errorf("relay: invalid priority lane %q", raw)
	}
}

// ComputeLaneBudgets divides batch across high, normal, and bulk lanes according
// to their weights while guaranteeing at least 1 slot for positive-weight lanes
// when batch >= count of active lanes.
func ComputeLaneBudgets(batch int, p LanePolicy) [3]int {
	if batch <= 0 {
		return [3]int{}
	}
	p = NormalizeLanePolicy(p)
	weights := [3]int{p.HighWeight, p.NormalWeight, p.BulkWeight}
	totalW := weights[0] + weights[1] + weights[2]
	var budgets [3]int
	used := 0
	for i := range 3 {
		if weights[i] == 0 {
			continue
		}
		share := (batch * weights[i]) / totalW
		if share == 0 && used < batch {
			share = 1
		}
		budgets[i] = share
		used += share
	}
	distributeRemainder(&budgets, weights, batch-used)
	return budgets
}

func distributeRemainder(budgets *[3]int, weights [3]int, rem int) {
	for rem > 0 {
		for i := range 3 {
			if rem == 0 {
				return
			}
			if weights[i] > 0 {
				budgets[i]++
				rem--
			}
		}
	}
	for rem < 0 {
		for i := 2; i >= 0; i-- {
			if rem == 0 {
				return
			}
			if budgets[i] > 0 {
				budgets[i]--
				rem++
			}
		}
	}
}
