package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/podbridge"
)

var configReloadCommands = []command{
	{
		name:    "show-config-epoch",
		note:    "print cluster settings_epoch, read-replica status, and probed daemon reload state as JSON",
		minArgs: 0, maxArgs: 0,
		run: runShowConfigEpoch,
	},
	{
		name:    "bump-config-epoch",
		args:    "[--reason=R]",
		note:    "increment settings_epoch so all daemons across all pods refresh DB-backed settings",
		minArgs: 1, maxArgs: 2,
		run: runBumpConfigEpoch,
	},
	{
		name:    "reload-config",
		args:    "[--node=N] [--local] [--no-bump] [--reason=R]",
		note:    "validate safe config.json fields, trigger cross-pod reload, and optionally bump settings_epoch",
		minArgs: 1, maxArgs: 5,
		run: runReloadConfigCLI,
	},
	{
		name:    "show-read-replica",
		note:    "print sanitized MariaDB read-replica configuration and connectivity status as JSON",
		minArgs: 0, maxArgs: 0,
		run: runShowReadReplica,
	},
}

func init() {
	commands = append(commands, configReloadCommands...)
}

func runShowConfigEpoch(c *cmdContext) {
	ep, err := c.dir.GetSettingsEpoch()
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	initClusterContext(c, nil)
	daemons := probeLocalReloadDaemons(c.dir, c.cfg)
	out := map[string]any{
		"epoch":   ep,
		"daemons": daemons,
	}
	printReloadJSON(out)
}

func probeLocalReloadDaemons(dir *directory.SQLDirectory, cfg *config.Config) []podbridge.HealthProbeItem {
	items, err := adminPodHealthProbe(dir, cfg)(context.Background())
	if err != nil {
		return []podbridge.HealthProbeItem{}
	}
	if items == nil {
		return []podbridge.HealthProbeItem{}
	}
	return items
}

func runBumpConfigEpoch(c *cmdContext) {
	reason := "cli"
	for _, a := range c.args {
		if v, ok := strings.CutPrefix(a, "--reason="); ok {
			reason = v
		} else {
			log.Fatalf("hermex-admin: unknown flag %q", a)
		}
	}
	ep, err := c.dir.BumpSettingsEpoch(reason, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	printReloadJSON(ep)
}

func parseReloadCLIFlags(args []string, localNode int) (nodeID *int, noBump bool, reason string) {
	reason = "cli"
	for _, a := range args {
		switch {
		case a == "--local":
			id := localNode
			nodeID = &id
		case a == "--no-bump":
			noBump = true
		case strings.HasPrefix(a, "--reason="):
			reason = strings.TrimPrefix(a, "--reason=")
		case strings.HasPrefix(a, "--node="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "--node="))
			if err != nil || n < 0 {
				log.Fatalf("hermex-admin: invalid --node value %q", a)
			}
			nodeID = &n
		default:
			log.Fatalf("hermex-admin: unknown flag %q", a)
		}
	}
	return nodeID, noBump, reason
}

func runReloadConfigCLI(c *cmdContext) {
	initClusterContext(c, nil)
	localNode := c.cfg.NodeIDValue()
	onlyNode, noBump, reason := parseReloadCLIFlags(c.args, localNode)
	ep, err := loadOrBumpEpochCLI(c.dir, noBump, reason)
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	targets := resolveCLIReloadTargets(c, onlyNode, localNode)
	results := make([]map[string]any, 0, len(targets))
	for _, nid := range targets {
		results = append(results, reloadCLIOneNode(c, nid, localNode, reason, ep.Epoch))
	}
	printReloadJSON(map[string]any{
		"epoch":   ep,
		"bumped":  !noBump,
		"results": results,
	})
}

func loadOrBumpEpochCLI(dir *directory.SQLDirectory, noBump bool, reason string) (directory.SettingsEpoch, error) {
	if noBump {
		return dir.GetSettingsEpoch()
	}
	return dir.BumpSettingsEpoch(reason, "cli")
}

func resolveCLIReloadTargets(c *cmdContext, onlyNode *int, localNode int) []int {
	if onlyNode != nil {
		return []int{*onlyNode}
	}
	targets := []int{localNode}
	servers, err := c.dir.ListServers()
	if err != nil {
		return targets
	}
	for i := range servers {
		srv := servers[i]
		if srv.Enabled && srv.ID != localNode {
			targets = append(targets, srv.ID)
		}
	}
	return targets
}

func reloadCLIOneNode(c *cmdContext, nodeID, localNode int, reason string, epoch uint64) map[string]any {
	if nodeID == localNode {
		res, err := config.Reload(c.cfgPath, c.cfg)
		if err != nil {
			return map[string]any{"node_id": nodeID, "ok": false, "epoch": epoch, "error": err.Error()}
		}
		changed := res.ChangedSafe
		if changed == nil {
			changed = []string{}
		}
		restart := res.RestartRequired
		if restart == nil {
			restart = []string{}
		}
		return map[string]any{
			"node_id":          nodeID,
			"ok":               true,
			"epoch":            epoch,
			"log_level":        config.NormalizeLogLevel(res.Config.LogLevel),
			"changed_safe":     changed,
			"restart_required": restart,
		}
	}
	if c.bridge == nil {
		return map[string]any{"node_id": nodeID, "ok": false, "epoch": epoch, "error": "podbridge unavailable"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.bridge.AdminReload(ctx, nodeID, reason)
	if err != nil {
		return map[string]any{"node_id": nodeID, "ok": false, "epoch": epoch, "error": err.Error()}
	}
	return map[string]any{
		"node_id":              nodeID,
		"ok":                   resp.LastError == "",
		"epoch":                resp.Epoch,
		"log_level":            resp.LogLevel,
		"read_replica_enabled": resp.ReadReplicaEnabled,
		"changed_safe":         nonNilStrings(resp.ChangedSafe),
		"restart_required":     nonNilStrings(resp.RestartRequired),
		"error":                resp.LastError,
	}
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func runShowReadReplica(c *cmdContext) {
	if strings.TrimSpace(c.cfg.ReadReplicaDSN) != "" {
		if err := c.dir.SetReadReplicaDSN(c.cfg.ReadReplicaDSN); err != nil {
			st := c.dir.ReadReplicaStatus()
			st.Configured = true
			st.LastError = err.Error()
			printReloadJSON(st)
			return
		}
		defer func() {
			if err := c.dir.CloseReadReplica(); err != nil {
				log.Printf("hermex-admin: close read replica: %v", err)
			}
		}()
	}
	printReloadJSON(c.dir.ReadReplicaStatus())
}

func printReloadJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		log.Fatalf("hermex-admin: encode json: %v", err)
	}
}
