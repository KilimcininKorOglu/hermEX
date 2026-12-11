package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"strconv"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/migrateops"
)

var clusterHACommands = []command{
	{
		name:    "cluster-ha",
		args:    "<show|set|health|reset-circuit|rebalance-plan|rebalance-execute> [flags]...",
		note:    "inspect or tune cluster health probes, circuit breakers, and weighted pod rebalancing",
		minArgs: 2,
		maxArgs: 0,
		run:     runClusterHACommand,
	},
}

func init() {
	commands = append(commands, clusterHACommands...)
}

func runClusterHACommand(c *cmdContext) {
	sub := c.args[1]
	rest := c.args[2:]
	switch sub {
	case "show":
		runClusterHAShow(c)
	case "set":
		runClusterHASet(c, rest)
	case "health":
		runClusterHAHealth(c, rest)
	case "reset-circuit":
		runClusterHAResetCircuit(c, rest)
	case "rebalance-plan":
		runClusterHARebalancePlan(c)
	case "rebalance-execute":
		runClusterHARebalanceExecute(c, rest)
	default:
		log.Fatalf("hermex-admin: cluster-ha: unknown subcommand %q", sub)
	}
}

func runClusterHAShow(c *cmdContext) {
	cfg, err := c.dir.GetClusterHASettings()
	if err != nil {
		log.Fatalf("hermex-admin: cluster-ha show: %v", err)
	}
	printCLIJSON(cfg)
}

func runClusterHASet(c *cmdContext, args []string) {
	cur, err := c.dir.GetClusterHASettings()
	if err != nil {
		log.Fatalf("hermex-admin: cluster-ha set: %v", err)
	}
	if err := applyClusterHASetFlags(&cur, args); err != nil {
		log.Fatalf("hermex-admin: cluster-ha set: %v", err)
	}
	if err := c.dir.SetClusterHASettings(cur); err != nil {
		log.Fatalf("hermex-admin: cluster-ha set: %v", err)
	}
	saved, gErr := c.dir.GetClusterHASettings()
	if gErr != nil {
		printCLIJSON(cur)
		return
	}
	printCLIJSON(saved)
}

func applyClusterHASetFlags(dst *directory.ClusterHASettings, args []string) error {
	fs := flag.NewFlagSet("cluster-ha set", flag.ContinueOnError)
	pInt := fs.Int("probe-interval", dst.ProbeIntervalSeconds, "probe interval seconds")
	pTO := fs.Int("probe-timeout-ms", dst.ProbeTimeoutMS, "probe timeout milliseconds")
	fThresh := fs.Int("fail-threshold", dst.FailureThreshold, "consecutive failures to open")
	recCD := fs.Int("recovery-cooldown", dst.RecoveryCooldownSeconds, "open cooldown seconds")
	halfOpen := fs.Int("half-open-probes", dst.HalfOpenMaxProbes, "half-open probes")
	autoFO := fs.Bool("auto-failover", dst.AutoFailoverEnabled, "auto failover")
	maxLag := fs.Int("max-failover-lag", dst.MaxFailoverLagSeconds, "max auto-failover lag seconds")
	autoReb := fs.Bool("auto-rebalance", dst.AutoRebalanceEnabled, "auto rebalance")
	rebThresh := fs.Int("rebalance-threshold", dst.RebalanceThresholdPct, "rebalance skew threshold pct")
	rebCD := fs.Int("rebalance-cooldown", dst.RebalanceCooldownSeconds, "rebalance cooldown seconds")
	rebMax := fs.Int("rebalance-max-moves", dst.RebalanceMaxConcurrent, "rebalance max concurrent moves")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) > 0 {
		return fmt.Errorf("unexpected positional args %v", fs.Args())
	}
	dst.ProbeIntervalSeconds = *pInt
	dst.ProbeTimeoutMS = *pTO
	dst.FailureThreshold = *fThresh
	dst.RecoveryCooldownSeconds = *recCD
	dst.HalfOpenMaxProbes = *halfOpen
	dst.AutoFailoverEnabled = *autoFO
	dst.MaxFailoverLagSeconds = *maxLag
	dst.AutoRebalanceEnabled = *autoReb
	dst.RebalanceThresholdPct = *rebThresh
	dst.RebalanceCooldownSeconds = *rebCD
	dst.RebalanceMaxConcurrent = *rebMax
	return directory.ValidateClusterHASettings(*dst)
}

func runClusterHAHealth(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("cluster-ha health", flag.ContinueOnError)
	probe := fs.Bool("probe", false, "run active inter-pod health probes before printing")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: cluster-ha health: %v", err)
	}
	if *probe && c.router != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		snaps := c.router.ProbeAll(ctx)
		cancel()
		outf("probed %d backend pod(s)\n", len(snaps))
	}
	rows, err := c.dir.ListClusterNodeHealth()
	if err != nil {
		log.Fatalf("hermex-admin: cluster-ha health: %v", err)
	}
	pending, pErr := c.dir.CountPendingUndoSends()
	if pErr != nil {
		log.Fatalf("hermex-admin: cluster-ha health: %v", pErr)
	}
	printCLIJSON(map[string]any{
		"nodes":              rows,
		"pending_undo_sends": pending,
	})
}

func runClusterHAResetCircuit(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("cluster-ha reset-circuit", flag.ContinueOnError)
	nodeID := fs.Int("node", -1, "backend node ID (0-255)")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: cluster-ha reset-circuit: %v", err)
	}
	if *nodeID < 0 || *nodeID > 255 {
		log.Fatalf("hermex-admin: cluster-ha reset-circuit: --node 0..255 required")
	}
	srv, found, err := c.dir.GetServer(*nodeID)
	if err != nil {
		log.Fatalf("hermex-admin: cluster-ha reset-circuit: %v", err)
	}
	if !found || srv.ID != *nodeID {
		log.Fatalf("hermex-admin: cluster-ha reset-circuit: server %d not found", *nodeID)
	}
	if c.router != nil {
		c.router.ResetCircuit(*nodeID)
	}
	if err := c.dir.UpsertClusterNodeHealth(directory.ClusterNodeHealth{
		NodeID:     *nodeID,
		State:      cluster.HealthHealthy,
		LastOKAt:   time.Now().Unix(),
		ReportedBy: c.cfg.NodeIDValue(),
	}); err != nil {
		log.Fatalf("hermex-admin: cluster-ha reset-circuit: %v", err)
	}
	outf("node %d circuit reset to %s\n", *nodeID, cluster.HealthHealthy)
}

func computeCLIRebalancePlan(dir *directory.SQLDirectory) (cluster.RebalancePlan, directory.ClusterHASettings, error) {
	cfg, err := dir.GetClusterHASettings()
	if err != nil {
		return cluster.RebalancePlan{}, cfg, err
	}
	servers, err := dir.ListServers()
	if err != nil {
		return cluster.RebalancePlan{}, cfg, err
	}
	assigns, err := dir.ListNodeMailboxAssignments()
	if err != nil {
		return cluster.RebalancePlan{}, cfg, err
	}
	rows, err := dir.ListClusterNodeHealth()
	if err != nil {
		return cluster.RebalancePlan{}, cfg, err
	}
	hMap := make(map[int]cluster.NodeHealthSnapshot, len(rows))
	for i := range rows {
		r := rows[i]
		hMap[r.NodeID] = cluster.NodeHealthSnapshot{NodeID: r.NodeID, State: r.State}
	}
	return cluster.ComputeRebalancePlan(servers, assigns, hMap, cfg.RebalanceThresholdPct), cfg, nil
}

func runClusterHARebalancePlan(c *cmdContext) {
	plan, cfg, err := computeCLIRebalancePlan(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: cluster-ha rebalance-plan: %v", err)
	}
	pending, pErr := c.dir.CountPendingUndoSends()
	if pErr != nil {
		log.Fatalf("hermex-admin: cluster-ha rebalance-plan: %v", pErr)
	}
	printCLIJSON(map[string]any{
		"plan":                   plan,
		"pending_undo_sends":     pending,
		"auto_rebalance_enabled": cfg.AutoRebalanceEnabled,
	})
}

func runClusterHARebalanceExecute(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("cluster-ha rebalance-execute", flag.ContinueOnError)
	maxMoves := fs.Int("max-moves", 0, "maximum moves to queue in this batch")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: cluster-ha rebalance-execute: %v", err)
	}
	if *maxMoves < 0 || *maxMoves > 20 {
		log.Fatalf("hermex-admin: cluster-ha rebalance-execute: --max-moves must be 0..20")
	}
	jobs, plan, err := executeCLIRebalance(context.Background(), c.dir, *maxMoves)
	if err != nil {
		log.Fatalf("hermex-admin: cluster-ha rebalance-execute: %v", err)
	}
	printCLIJSON(map[string]any{
		"queued_jobs": jobs,
		"plan":        plan,
	})
}

func executeCLIRebalance(ctx context.Context, dir *directory.SQLDirectory, requestedMax int) ([]directory.MigrationJob, cluster.RebalancePlan, error) {
	unlock, locked, err := dir.TryLock(ctx, directory.LockClusterRebalance)
	if err != nil {
		return nil, cluster.RebalancePlan{}, err
	}
	if !locked {
		return nil, cluster.RebalancePlan{}, errors.New("cluster rebalance already locked")
	}
	defer unlock()
	plan, cfg, err := computeCLIRebalancePlan(dir)
	if err != nil {
		return nil, cluster.RebalancePlan{}, err
	}
	limit := resolveCLIRebalanceLimit(requestedMax, cfg.RebalanceMaxConcurrent)
	var jobs []directory.MigrationJob
	for i := range plan.Moves {
		if len(jobs) >= limit {
			break
		}
		job, queued, qErr := queueSingleCLIMove(dir, plan.Moves[i])
		if qErr != nil {
			return nil, plan, qErr
		}
		if queued {
			jobs = append(jobs, job)
		}
	}
	if len(jobs) > 0 {
		if rErr := dir.RecordLastRebalanceAt(time.Now().Unix()); rErr != nil {
			return nil, plan, rErr
		}
	}
	return jobs, plan, nil
}

func resolveCLIRebalanceLimit(requested, configured int) int {
	if requested > 0 {
		return min(requested, 20)
	}
	if configured > 0 {
		return configured
	}
	return 2
}

func queueSingleCLIMove(dir *directory.SQLDirectory, mv cluster.RebalanceMove) (directory.MigrationJob, bool, error) {
	active, aErr := dir.HasActivePodMove(mv.Email)
	if aErr != nil || active {
		return directory.MigrationJob{}, false, aErr
	}
	u, found, uErr := dir.GetUser(mv.Email)
	if uErr != nil || !found {
		return directory.MigrationJob{}, false, uErr
	}
	opts, mErr := json.Marshal(migrateops.PodMoveOptions{
		SourceNode: mv.SourceNode,
		TargetNode: mv.TargetNode,
		KeepSource: false,
	})
	if mErr != nil {
		return directory.MigrationJob{}, false, mErr
	}
	job := directory.MigrationJob{
		Kind:        directory.MigrationKindPodMove,
		DomainID:    u.DomainID,
		TargetEmail: u.Username,
		SourceHost:  "node-" + strconv.Itoa(mv.SourceNode) + " -> node-" + strconv.Itoa(mv.TargetNode),
		OptionsJSON: string(opts),
		CreatedBy:   "cli",
	}
	id, cErr := dir.CreateMigrationJob(job)
	if cErr != nil {
		return directory.MigrationJob{}, false, cErr
	}
	job.ID = id
	return job, true, nil
}
