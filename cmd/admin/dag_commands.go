package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var dagCommands = []command{
	{
		name:    "dag",
		args:    "<policies|policy-set|policy-delete|copies|sync|switchover|failover|reseed|events> [flags]...",
		note:    "manage application-level DAG store replication policies, copies, switchover, failover, and reseed",
		minArgs: 2,
		maxArgs: 0,
		run:     runDAGCommand,
	},
}

func init() {
	commands = append(commands, dagCommands...)
}

func runDAGCommand(c *cmdContext) {
	sub := c.args[1]
	rest := c.args[2:]
	switch sub {
	case "policies":
		runDAGPoliciesList(c)
	case "policy-set":
		runDAGPolicySet(c, rest)
	case "policy-delete":
		runDAGPolicyDelete(c, rest)
	case "copies":
		runDAGCopiesList(c, rest)
	case "sync":
		runDAGSync(c, rest)
	case "switchover":
		runDAGSwitchover(c, rest)
	case "failover":
		runDAGFailover(c, rest)
	case "reseed":
		runDAGReseed(c, rest)
	case "events":
		runDAGEvents(c, rest)
	default:
		log.Fatalf("hermex-admin: dag: unknown subcommand %q", sub)
	}
}

func runDAGPoliciesList(c *cmdContext) {
	list, err := c.dir.ListDAGPolicies()
	if err != nil {
		log.Fatalf("hermex-admin: dag policies: %v", err)
	}
	printCLIJSON(list)
}

func runDAGPolicySet(c *cmdContext, args []string) {
	pol, err := parseDAGPolicySetFlags(c.dir, args)
	if err != nil {
		log.Fatalf("hermex-admin: dag policy-set: %v", err)
	}
	id, err := c.dir.UpsertDAGPolicy(pol)
	if err != nil {
		log.Fatalf("hermex-admin: dag policy-set: %v", err)
	}
	if c.repl != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if rErr := c.repl.ReconcileCopies(ctx); rErr != nil {
			log.Printf("hermex-admin: dag reconcile warn: %v", rErr)
		}
		cancel()
	}
	saved, found, gErr := c.dir.GetDAGPolicy(id)
	if gErr != nil || !found {
		pol.ID = id
		printCLIJSON(pol)
		return
	}
	printCLIJSON(saved)
}

func parseDAGPolicySetFlags(dir *directory.SQLDirectory, args []string) (directory.DAGPolicy, error) {
	fs := flag.NewFlagSet("dag policy-set", flag.ContinueOnError)
	name := fs.String("name", "", "policy name")
	scope := fs.String("scope", "global", "global or domain")
	domainName := fs.String("domain", "", "domain name when --scope=domain")
	nodesCSV := fs.String("target-nodes", "", "comma-separated target node IDs")
	copies := fs.Int("copies", 2, "target copy count (2..16)")
	interval := fs.Int("interval", 30, "sync interval seconds (5..86400)")
	pri := fs.Bool("primary", true, "replicate primary mailboxes")
	arch := fs.Bool("archive", true, "replicate online archives")
	pub := fs.Bool("public", true, "replicate domain public folders")
	enabled := fs.Bool("enabled", true, "policy enabled")
	if err := fs.Parse(args); err != nil {
		return directory.DAGPolicy{}, err
	}
	if len(fs.Args()) > 0 {
		return directory.DAGPolicy{}, fmt.Errorf("unexpected positional args %v", fs.Args())
	}
	nodes, err := parseOptionalCSVInts(*nodesCSV)
	if err != nil {
		return directory.DAGPolicy{}, err
	}
	domID, err := resolveOptionalDAGDomainID(dir, strings.ToLower(strings.TrimSpace(*scope)), strings.TrimSpace(*domainName))
	if err != nil {
		return directory.DAGPolicy{}, err
	}
	pol := directory.DAGPolicy{
		Name:                 strings.TrimSpace(*name),
		ScopeType:            strings.ToLower(strings.TrimSpace(*scope)),
		DomainID:             domID,
		Enabled:              *enabled,
		TargetNodes:          nodes,
		CopyCount:            *copies,
		SyncIntervalSeconds:  *interval,
		IncludePrimary:       *pri,
		IncludeArchive:       *arch,
		IncludePublicFolders: *pub,
	}
	return pol, directory.ValidateDAGPolicy(pol)
}

func parseOptionalCSVInts(raw string) ([]int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]int, 0, len(parts))
	for i := range parts {
		item := strings.TrimSpace(parts[i])
		if item == "" {
			continue
		}
		v, err := strconv.Atoi(item)
		if err != nil || v < 0 || v > 255 {
			return nil, fmt.Errorf("invalid node id %q", item)
		}
		out = append(out, v)
	}
	return out, nil
}

func resolveOptionalDAGDomainID(dir *directory.SQLDirectory, scope, domainName string) (int64, error) {
	if scope != directory.RuleScopeDomain {
		return 0, nil
	}
	if domainName == "" {
		return 0, fmt.Errorf("--domain is required when --scope=domain")
	}
	doms, err := dir.ListDomains()
	if err != nil {
		return 0, err
	}
	for i := range doms {
		if strings.EqualFold(doms[i].Name, domainName) {
			return doms[i].ID, nil
		}
	}
	return 0, fmt.Errorf("domain %q not found", domainName)
}

func runDAGPolicyDelete(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("dag policy-delete", flag.ContinueOnError)
	id := fs.Int64("id", 0, "DAG policy ID")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: dag policy-delete: %v", err)
	}
	if *id <= 0 {
		log.Fatalf("hermex-admin: dag policy-delete: positive --id required")
	}
	ok, err := c.dir.DeleteDAGPolicy(*id)
	if err != nil {
		log.Fatalf("hermex-admin: dag policy-delete: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: dag policy-delete: policy %d not found", *id)
	}
	outf("dag policy %d deleted\n", *id)
}

func runDAGCopiesList(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("dag copies", flag.ContinueOnError)
	store := fs.String("store", "", "filter by store key")
	kind := fs.String("kind", "", "primary, archive, or public")
	nodeID := fs.Int("node", -1, "filter by node ID")
	role := fs.String("role", "", "active or passive")
	status := fs.String("status", "", "healthy, seeding, syncing, lagging, failed, or fenced")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: dag copies: %v", err)
	}
	flt := directory.DAGCopyFilter{
		StoreKey:  strings.TrimSpace(*store),
		StoreKind: strings.TrimSpace(*kind),
		Role:      strings.TrimSpace(*role),
		Status:    strings.TrimSpace(*status),
	}
	if *nodeID >= 0 {
		nid := *nodeID
		flt.NodeID = &nid
	}
	list, err := c.dir.ListDAGCopies(flt)
	if err != nil {
		log.Fatalf("hermex-admin: dag copies: %v", err)
	}
	printCLIJSON(list)
}

func runDAGSync(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("dag sync", flag.ContinueOnError)
	store := fs.String("store", "", "canonical store key")
	targetNode := fs.Int("target-node", -1, "target passive node ID (-1 for all)")
	forceSeed := fs.Bool("force-seed", false, "force full SQLite + cid seed")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: dag sync: %v", err)
	}
	mustValidDAGStoreCLI(c, *store, "sync")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cn, bytesN, err := c.repl.SyncStoreCopies(ctx, *store, *targetNode, *forceSeed)
	if err != nil {
		log.Fatalf("hermex-admin: dag sync: %v", err)
	}
	printCLIJSON(map[string]any{"store_key": *store, "synced_cn": cn, "bytes": bytesN})
}

func runDAGSwitchover(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("dag switchover", flag.ContinueOnError)
	store := fs.String("store", "", "canonical store key")
	targetNode := fs.Int("target-node", -1, "target passive node ID")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: dag switchover: %v", err)
	}
	mustValidDAGStoreCLI(c, *store, "switchover")
	if *targetNode < 0 || *targetNode > 255 {
		log.Fatalf("hermex-admin: dag switchover: valid --target-node 0..255 required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ev, err := c.repl.Switchover(ctx, *store, *targetNode, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: dag switchover: %v", err)
	}
	printCLIJSON(ev)
}

func runDAGFailover(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("dag failover", flag.ContinueOnError)
	store := fs.String("store", "", "canonical store key")
	targetNode := fs.Int("target-node", -1, "target node ID (-1 for best copy selection)")
	force := fs.Bool("force", false, "allow promoting lagging passive copy")
	reason := fs.String("reason", "cli manual failover", "failover reason")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: dag failover: %v", err)
	}
	mustValidDAGStoreCLI(c, *store, "failover")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ev, err := c.repl.Failover(ctx, *store, *targetNode, *force, *reason, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: dag failover: %v", err)
	}
	printCLIJSON(ev)
}

func runDAGReseed(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("dag reseed", flag.ContinueOnError)
	store := fs.String("store", "", "canonical store key")
	targetNode := fs.Int("target-node", -1, "target node ID to reseed")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: dag reseed: %v", err)
	}
	mustValidDAGStoreCLI(c, *store, "reseed")
	if *targetNode < 0 || *targetNode > 255 {
		log.Fatalf("hermex-admin: dag reseed: valid --target-node 0..255 required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cn, err := c.repl.Reseed(ctx, *store, *targetNode, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: dag reseed: %v", err)
	}
	printCLIJSON(map[string]any{"store_key": *store, "target_node": *targetNode, "synced_cn": cn})
}

func runDAGEvents(c *cmdContext, args []string) {
	fs := flag.NewFlagSet("dag events", flag.ContinueOnError)
	store := fs.String("store", "", "filter by store key")
	limit := fs.Int("limit", 50, "max events (1..500)")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: dag events: %v", err)
	}
	list, err := c.dir.ListDAGFailoverEvents(*store, *limit)
	if err != nil {
		log.Fatalf("hermex-admin: dag events: %v", err)
	}
	printCLIJSON(list)
}

func mustValidDAGStoreCLI(c *cmdContext, key, sub string) {
	kind, owner, ok := directory.ParseStoreKey(key)
	if !ok || kind == "" || owner == "" {
		log.Fatalf("hermex-admin: dag %s: invalid --store key %q", sub, key)
	}
	if c.repl == nil {
		log.Fatalf("hermex-admin: dag %s: replication engine unavailable", sub)
	}
}
