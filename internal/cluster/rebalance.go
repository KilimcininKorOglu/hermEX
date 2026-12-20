package cluster

import (
	"fmt"
	"math"
	"sort"

	"hermex/internal/directory"
)

// RebalanceMove describes one recommended or scheduled mailbox migration across pods.
type RebalanceMove struct {
	Email      string `json:"email"`
	SourceNode int    `json:"source_node"`
	TargetNode int    `json:"target_node"`
}

// RebalanceNodeStat summarizes current vs target mailbox load for one eligible pod.
type RebalanceNodeStat struct {
	NodeID       int    `json:"node_id"`
	Name         string `json:"name"`
	Weight       int    `json:"weight"`
	CurrentCount int    `json:"current_count"`
	TargetCount  int    `json:"target_count"`
	Delta        int    `json:"delta"`
}

// RebalancePlan reports cluster balance distribution, max skew percentage, and minimal moves.
type RebalancePlan struct {
	TotalMailboxes int                 `json:"total_mailboxes"`
	EligibleNodes  int                 `json:"eligible_nodes"`
	ImbalancePct   int                 `json:"imbalance_pct"`
	ThresholdPct   int                 `json:"threshold_pct"`
	NeedsRebalance bool                `json:"needs_rebalance"`
	Reason         string              `json:"reason,omitempty"`
	NodeStats      []RebalanceNodeStat `json:"node_stats"`
	Moves          []RebalanceMove     `json:"moves"`
}

type nodeBucket struct {
	server directory.Server
	emails []string
	target int
}

// ComputeRebalancePlan computes deterministic weighted mailbox redistribution
// across enabled, routable pods with positive weights.
func ComputeRebalancePlan(
	servers []directory.Server,
	assignments []directory.NodeMailboxUser,
	health map[int]NodeHealthSnapshot,
	thresholdPct int,
) RebalancePlan {
	if thresholdPct <= 0 {
		thresholdPct = 20
	}
	buckets, order, totalWeight := buildRebalanceBuckets(servers, assignments, health)
	plan := RebalancePlan{ThresholdPct: thresholdPct, EligibleNodes: len(order)}
	if len(order) < 2 {
		plan.Reason = "fewer than 2 eligible healthy nodes with positive weight"
		return plan
	}
	totalEligible := countBucketMailboxes(buckets, order)
	plan.TotalMailboxes = totalEligible
	if totalEligible == 0 {
		plan.Reason = "no active mailboxes on eligible nodes"
		return plan
	}
	assignWeightedTargets(buckets, order, totalEligible, totalWeight)
	plan.NodeStats, plan.ImbalancePct = summarizeBucketStats(buckets, order)
	if plan.ImbalancePct < thresholdPct {
		plan.Reason = fmt.Sprintf("imbalance %d%% is below threshold %d%%", plan.ImbalancePct, thresholdPct)
		return plan
	}
	plan.NeedsRebalance = true
	plan.Moves = computeMinimalMoves(buckets, order)
	return plan
}

func buildRebalanceBuckets(
	servers []directory.Server,
	assignments []directory.NodeMailboxUser,
	health map[int]NodeHealthSnapshot,
) (map[int]*nodeBucket, []int, int) {
	buckets := make(map[int]*nodeBucket)
	var order []int
	totalWeight := 0
	for idx := range servers {
		s := servers[idx]
		if !s.Enabled || s.Weight <= 0 || health[s.ID].State == HealthOpen || directory.NormalizePodDrainState(s.DrainState) != directory.PodDrainStateActive {
			continue
		}
		buckets[s.ID] = &nodeBucket{server: s}
		order = append(order, s.ID)
		totalWeight += s.Weight
	}
	sort.Ints(order)
	for idx := range assignments {
		a := assignments[idx]
		if b, ok := buckets[a.Homeserver]; ok {
			b.emails = append(b.emails, a.Username)
		}
	}
	for idx := range order {
		sort.Strings(buckets[order[idx]].emails)
	}
	return buckets, order, totalWeight
}

func countBucketMailboxes(buckets map[int]*nodeBucket, order []int) int {
	total := 0
	for idx := range order {
		total += len(buckets[order[idx]].emails)
	}
	return total
}

func assignWeightedTargets(buckets map[int]*nodeBucket, order []int, total, totalWeight int) {
	if totalWeight <= 0 {
		return
	}
	type fracRem struct {
		nodeID int
		rem    float64
	}
	rems := make([]fracRem, 0, len(order))
	assigned := 0
	for idx := range order {
		id := order[idx]
		exact := float64(total) * float64(buckets[id].server.Weight) / float64(totalWeight)
		floorVal := int(math.Floor(exact))
		buckets[id].target = floorVal
		assigned += floorVal
		rems = append(rems, fracRem{nodeID: id, rem: exact - float64(floorVal)})
	}
	sort.Slice(rems, func(i, j int) bool {
		if rems[i].rem != rems[j].rem {
			return rems[i].rem > rems[j].rem
		}
		return rems[i].nodeID < rems[j].nodeID
	})
	for i := 0; i < total-assigned && i < len(rems); i++ {
		buckets[rems[i].nodeID].target++
	}
}

func summarizeBucketStats(buckets map[int]*nodeBucket, order []int) ([]RebalanceNodeStat, int) {
	stats := make([]RebalanceNodeStat, 0, len(order))
	maxSkewPct := 0
	for idx := range order {
		id := order[idx]
		b := buckets[id]
		cur := len(b.emails)
		delta := cur - b.target
		stats = append(stats, RebalanceNodeStat{
			NodeID: id, Name: b.server.Name, Weight: b.server.Weight,
			CurrentCount: cur, TargetCount: b.target, Delta: delta,
		})
		denom := max(1, b.target)
		skew := absInt(delta) * 100 / denom
		if skew > maxSkewPct {
			maxSkewPct = skew
		}
	}
	return stats, maxSkewPct
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func computeMinimalMoves(buckets map[int]*nodeBucket, order []int) []RebalanceMove {
	var moves []RebalanceMove
	var donors, receivers []int
	for idx := range order {
		id := order[idx]
		diff := len(buckets[id].emails) - buckets[id].target
		if diff > 0 {
			donors = append(donors, id)
		} else if diff < 0 {
			receivers = append(receivers, id)
		}
	}
	rIdx := 0
	for idx := range donors {
		dID := donors[idx]
		excess := len(buckets[dID].emails) - buckets[dID].target
		for i := 0; i < excess && rIdx < len(receivers); i++ {
			rID := receivers[rIdx]
			moves = append(moves, RebalanceMove{
				Email:      buckets[dID].emails[i],
				SourceNode: dID,
				TargetNode: rID,
			})
			buckets[rID].target--
			if len(buckets[rID].emails) >= buckets[rID].target {
				rIdx++
			}
		}
	}
	return moves
}
