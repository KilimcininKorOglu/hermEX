package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"strconv"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
)

var podDrainCommands = []command{
	{
		name:    "cluster-drain",
		args:    "<start|status|resume|history> [flags]...",
		note:    "gracefully drain a cluster pod into maintenance mode, inspect status, resume traffic, or view history",
		minArgs: 2,
		maxArgs: 0,
		run:     runClusterDrainCommand,
	},
}

func init() {
	commands = append(commands, podDrainCommands...)
}

func runClusterDrainCommand(c *cmdContext) {
	sub := c.args[1]
	rest := c.args[2:]
	switch sub {
	case "start":
		runClusterDrainStart(c, rest)
	case "status":
		runClusterDrainStatus(c, rest)
	case "resume":
		runClusterDrainResume(c, rest)
	case "history":
		runClusterDrainHistory(c, rest)
	default:
		log.Fatalf("hermex-admin: cluster-drain: unknown subcommand %q", sub)
	}
}

func newDrainAdminServer(c *cmdContext) *admin.Server {
	srv := admin.NewServer(c.dir, c.cfg, []byte(c.cfg.AdminSecret))
	srv.SetNodeID(c.cfg.NodeIDValue())
	if c.router != nil {
		srv.SetClusterRouter(c.router)
	}
	if c.bridge != nil {
		srv.SetBridge(c.bridge)
	}
	if c.repl != nil {
		srv.SetReplicationEngine(c.repl)
	}
	return srv
}

func parseClusterDrainStartFlags(args []string, defaultNode int) (admin.PodDrainOptions, error) {
	opts := admin.PodDrainOptions{
		NodeID:         defaultNode,
		Actor:          "cli",
		TimeoutSeconds: 300,
	}
	fs := flag.NewFlagSet("cluster-drain start", flag.ContinueOnError)
	node := fs.Int("node", defaultNode, "target backend node ID (0-255)")
	reason := fs.String("reason", "", "maintenance reason")
	timeout := fs.Int("timeout", 300, "drain timeout seconds (5-3600)")
	evac := fs.Bool("evacuate", false, "queue pod-move evacuations for non-DAG mailboxes")
	ignDef := fs.Bool("ignore-deferred", false, "ignore deferred remote relay entries during queue drain")
	force := fs.Bool("force", false, "enter maintenance mode even if queues or switchover time out")
	if err := fs.Parse(args); err != nil {
		return admin.PodDrainOptions{}, err
	}
	if len(fs.Args()) > 0 {
		return admin.PodDrainOptions{}, fmt.Errorf("unexpected positional args %v", fs.Args())
	}
	if *node < 0 || *node > 255 {
		return admin.PodDrainOptions{}, fmt.Errorf("--node %d must be 0..255", *node)
	}
	if *timeout < 5 || *timeout > 3600 {
		return admin.PodDrainOptions{}, fmt.Errorf("--timeout %d must be 5..3600", *timeout)
	}
	opts.NodeID = *node
	opts.Reason = *reason
	opts.TimeoutSeconds = *timeout
	opts.EvacuateMailboxes = *evac
	opts.IgnoreDeferredMail = *ignDef
	opts.Force = *force
	return opts, nil
}

func runClusterDrainStart(c *cmdContext, args []string) {
	opts, err := parseClusterDrainStartFlags(args, c.cfg.NodeIDValue())
	if err != nil {
		log.Fatalf("hermex-admin: cluster-drain start: %v", err)
	}
	srv := newDrainAdminServer(c)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(opts.TimeoutSeconds+30)*time.Second)
	defer cancel()
	run, dErr := srv.ExecutePodDrain(ctx, opts)
	if run.ID > 0 {
		printCLIJSON(run)
	}
	if dErr != nil {
		log.Fatalf("hermex-admin: cluster-drain start: %v", dErr)
	}
}

func runClusterDrainStatus(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("cluster-drain status", flag.ContinueOnError)
	node := fs.Int("node", c.cfg.NodeIDValue(), "target backend node ID (0-255)")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: cluster-drain status: %v", err)
	}
	if *node < 0 || *node > 255 {
		log.Fatalf("hermex-admin: cluster-drain status: --node 0..255 required")
	}
	srv := newDrainAdminServer(c)
	view, found, err := srv.BuildPodDrainStatusView(context.Background(), *node)
	if err != nil {
		log.Fatalf("hermex-admin: cluster-drain status: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: cluster-drain status: server %d not found", *node)
	}
	printCLIJSON(view)
}

func runClusterDrainResume(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("cluster-drain resume", flag.ContinueOnError)
	node := fs.Int("node", c.cfg.NodeIDValue(), "target backend node ID (0-255)")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: cluster-drain resume: %v", err)
	}
	if *node < 0 || *node > 255 {
		log.Fatalf("hermex-admin: cluster-drain resume: --node 0..255 required")
	}
	srv := newDrainAdminServer(c)
	updated, err := srv.ResumePodFromMaintenance(context.Background(), *node, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: cluster-drain resume: %v", err)
	}
	printCLIJSON(updated)
}

func runClusterDrainHistory(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("cluster-drain history", flag.ContinueOnError)
	node := fs.Int("node", -1, "optional node ID filter (0-255)")
	limit := fs.Int("limit", 25, "maximum rows (1-200)")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: cluster-drain history: %v", err)
	}
	if *limit < 1 || *limit > 200 {
		log.Fatalf("hermex-admin: cluster-drain history: --limit must be 1..200")
	}
	var nodePtr *int
	if *node >= 0 {
		if *node > 255 {
			log.Fatalf("hermex-admin: cluster-drain history: --node 0..255 required")
		}
		v := *node
		nodePtr = &v
	}
	rows, err := c.dir.ListPodDrainRuns(nodePtr, *limit)
	if err != nil {
		log.Fatalf("hermex-admin: cluster-drain history: %v", err)
	}
	if rows == nil {
		rows = []directory.PodDrainRun{}
	}
	printCLIJSON(map[string]any{"runs": rows})
}

func formatDrainStatusLabel(base, drainState string) string {
	ds := directory.NormalizePodDrainState(drainState)
	if base == "Up" && ds != directory.PodDrainStateActive {
		return "Up (" + ds + ")"
	}
	return base
}

func drainNodeArgLabel(node int) string {
	return strconv.Itoa(node)
}
