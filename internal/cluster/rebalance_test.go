package cluster

import (
	"testing"

	"hermex/internal/directory"
)

func TestComputeRebalancePlanWeightedAndHealthFiltering(t *testing.T) {
	servers := []directory.Server{
		{ID: 0, Name: "pod0", Enabled: true, Weight: 100},
		{ID: 1, Name: "pod1", Enabled: true, Weight: 100},
		{ID: 2, Name: "pod2-down", Enabled: true, Weight: 100},
		{ID: 3, Name: "pod3-zero", Enabled: true, Weight: 0},
	}
	assignments := []directory.NodeMailboxUser{
		{Username: "u1@ex.test", Homeserver: 0},
		{Username: "u2@ex.test", Homeserver: 0},
		{Username: "u3@ex.test", Homeserver: 0},
		{Username: "u4@ex.test", Homeserver: 0},
		{Username: "u5@ex.test", Homeserver: 1},
		{Username: "u6@ex.test", Homeserver: 1},
	}
	health := map[int]NodeHealthSnapshot{
		0: {NodeID: 0, State: HealthHealthy},
		1: {NodeID: 1, State: HealthHealthy},
		2: {NodeID: 2, State: HealthOpen},
	}

	plan := ComputeRebalancePlan(servers, assignments, health, 20)
	if !plan.NeedsRebalance {
		t.Fatalf("expected NeedsRebalance=true, got plan=%+v", plan)
	}
	if plan.EligibleNodes != 2 || len(plan.Moves) != 1 {
		t.Fatalf("expected 2 eligible nodes and 1 move, got %+v", plan)
	}
	if plan.Moves[0].Email != "u1@ex.test" || plan.Moves[0].SourceNode != 0 || plan.Moves[0].TargetNode != 1 {
		t.Fatalf("unexpected rebalance move: %+v", plan.Moves[0])
	}

	// Balanced distribution stays below threshold.
	balanced := []directory.NodeMailboxUser{
		{Username: "u1@ex.test", Homeserver: 0},
		{Username: "u2@ex.test", Homeserver: 0},
		{Username: "u3@ex.test", Homeserver: 0},
		{Username: "u4@ex.test", Homeserver: 1},
		{Username: "u5@ex.test", Homeserver: 1},
		{Username: "u6@ex.test", Homeserver: 1},
	}
	noPlan := ComputeRebalancePlan(servers, balanced, health, 20)
	if noPlan.NeedsRebalance || len(noPlan.Moves) != 0 {
		t.Fatalf("expected balanced cluster with no moves, got %+v", noPlan)
	}
}
