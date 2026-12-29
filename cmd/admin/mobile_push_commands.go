package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mobilepush"
)

var mobilePushCommands = []command{
	{name: "show-mobile-push-config", args: "[domain_id]", note: "show global or domain mobile push config (secrets redacted)", minArgs: 1, maxArgs: 2, run: runShowMobilePushConfig},
	{name: "set-mobile-push-config", args: "<json-or-@file>", note: "upsert global or domain mobile push config from JSON", minArgs: 2, maxArgs: 2, run: runSetMobilePushConfig},
	{name: "delete-mobile-push-config", args: "<domain_id>", note: "delete a domain mobile push override", minArgs: 2, maxArgs: 2, run: runDeleteMobilePushConfig},
	{name: "list-mobile-push-devices", args: "[--domain-id=ID] [--user=ADDR] [--provider=P] [--status=S] [--limit=N]", note: "list registered mobile push devices", minArgs: 1, maxArgs: 6, run: runListMobilePushDevices},
	{name: "delete-mobile-push-device", args: "<id>", note: "delete a registered mobile push device", minArgs: 2, maxArgs: 2, run: runDeleteMobilePushDevice},
	{name: "test-mobile-push-device", args: "<id>", note: "send a synthetic wakeup push to a device", minArgs: 2, maxArgs: 2, run: runTestMobilePushDevice},
	{name: "list-mobile-push-deliveries", args: "[--domain-id=ID] [--user=ADDR] [--provider=P] [--status=S] [--limit=N]", note: "list queued and historical mobile push deliveries", minArgs: 1, maxArgs: 6, run: runListMobilePushDeliveries},
	{name: "dispatch-mobile-push", args: "[--limit=N]", note: "dispatch due mobile push deliveries now", minArgs: 1, maxArgs: 2, run: runDispatchMobilePush},
	{name: "prune-dead-mobile-push-devices", args: "[domain_id]", note: "remove invalid mobile push devices", minArgs: 1, maxArgs: 2, run: runPruneDeadMobilePushDevices},
	{name: "mobile-push-summary", args: "[domain_id]", note: "show mobile push device and delivery summary", minArgs: 1, maxArgs: 2, run: runMobilePushSummary},
}

func init() {
	commands = append(commands, mobilePushCommands...)
}

func printMobilePushJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		log.Fatalf("hermex-admin: encode json: %v", err)
	}
}

func parseCLIOptionalID(args []string, idx int) (int64, error) {
	if len(args) <= idx {
		return 0, nil
	}
	v, err := strconv.ParseInt(strings.TrimSpace(args[idx]), 10, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid id %q", args[idx])
	}
	return v, nil
}

func runShowMobilePushConfig(c *cmdContext) {
	domID, err := parseCLIOptionalID(c.args, 1)
	if err != nil {
		log.Fatalf("hermex-admin: show-mobile-push-config: %v", err)
	}
	scope := directory.MobilePushScopeGlobal
	if domID > 0 {
		scope = directory.MobilePushScopeDomain
	}
	cfg, found, gerr := c.dir.GetMobilePushConfig(scope, domID)
	if gerr != nil {
		log.Fatalf("hermex-admin: show-mobile-push-config: %v", gerr)
	}
	printMobilePushJSON(map[string]any{"found": found, "config": cfg.Redacted()})
}

func runSetMobilePushConfig(c *cmdContext) {
	raw := strings.TrimSpace(c.args[1])
	var data []byte
	var err error
	if after, ok := strings.CutPrefix(raw, "@"); ok {
		// #nosec G304 -- operator CLI @file argument
		data, err = os.ReadFile(after)
		if err != nil {
			log.Fatalf("hermex-admin: set-mobile-push-config: %v", err)
		}
	} else {
		data = []byte(raw)
	}
	var cfg directory.MobilePushConfig
	if uerr := json.Unmarshal(data, &cfg); uerr != nil {
		log.Fatalf("hermex-admin: set-mobile-push-config: %v", uerr)
	}
	saved, serr := c.dir.UpsertMobilePushConfig(cfg)
	if serr != nil {
		log.Fatalf("hermex-admin: set-mobile-push-config: %v", serr)
	}
	printMobilePushJSON(saved.Redacted())
}

func runDeleteMobilePushConfig(c *cmdContext) {
	domID, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || domID <= 0 {
		log.Fatalf("hermex-admin: delete-mobile-push-config: invalid domain_id %q", c.args[1])
	}
	deleted, derr := c.dir.DeleteMobilePushConfig(domID)
	if derr != nil {
		log.Fatalf("hermex-admin: delete-mobile-push-config: %v", derr)
	}
	printMobilePushJSON(map[string]bool{"deleted": deleted})
}

func parseMPFilterFlags(args []string) (domainID int64, user, provider, status string, limit int, err error) {
	limit = 100
	for i := 1; i < len(args); i++ {
		if v, ok := strings.CutPrefix(args[i], "--domain-id="); ok {
			domainID, err = strconv.ParseInt(v, 10, 64)
		} else if v, ok := strings.CutPrefix(args[i], "--user="); ok {
			user = v
		} else if v, ok := strings.CutPrefix(args[i], "--provider="); ok {
			provider = v
		} else if v, ok := strings.CutPrefix(args[i], "--status="); ok {
			status = v
		} else if v, ok := strings.CutPrefix(args[i], "--limit="); ok {
			limit, err = strconv.Atoi(v)
		} else {
			err = fmt.Errorf("unknown flag %q", args[i])
		}
		if err != nil {
			return 0, "", "", "", 0, err
		}
	}
	return domainID, user, provider, status, limit, nil
}

func runListMobilePushDevices(c *cmdContext) {
	domID, user, prov, st, lim, err := parseMPFilterFlags(c.args)
	if err != nil {
		log.Fatalf("hermex-admin: list-mobile-push-devices: %v", err)
	}
	devs, lerr := c.dir.ListMobilePushDevices(directory.MobilePushDeviceFilter{
		DomainID: domID, Username: user, Provider: prov, Status: st, Limit: lim,
	})
	if lerr != nil {
		log.Fatalf("hermex-admin: list-mobile-push-devices: %v", lerr)
	}
	out := make([]directory.MobilePushDevice, 0, len(devs))
	for i := range devs {
		out = append(out, devs[i].Redacted())
	}
	printMobilePushJSON(out)
}

func runDeleteMobilePushDevice(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-mobile-push-device: invalid id %q", c.args[1])
	}
	deleted, derr := c.dir.DeleteMobilePushDevice(id)
	if derr != nil {
		log.Fatalf("hermex-admin: delete-mobile-push-device: %v", derr)
	}
	printMobilePushJSON(map[string]bool{"deleted": deleted})
}

func runTestMobilePushDevice(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: test-mobile-push-device: invalid id %q", c.args[1])
	}
	dev, found, gerr := c.dir.GetMobilePushDevice(id)
	if gerr != nil || !found {
		log.Fatalf("hermex-admin: test-mobile-push-device: device %d not found", id)
	}
	disp := mobilepush.NewDispatcher(c.dir, c.cfg.Hostname, []byte(c.cfg.WebmailSecret), nil)
	res, serr := disp.SendTest(context.Background(), dev, time.Now().Unix())
	if serr != nil {
		log.Fatalf("hermex-admin: test-mobile-push-device: %v", serr)
	}
	printMobilePushJSON(res)
}

func runListMobilePushDeliveries(c *cmdContext) {
	domID, user, prov, st, lim, err := parseMPFilterFlags(c.args)
	if err != nil {
		log.Fatalf("hermex-admin: list-mobile-push-deliveries: %v", err)
	}
	items, lerr := c.dir.ListMobilePushDeliveries(directory.MobilePushDeliveryFilter{
		DomainID: domID, Username: user, Provider: prov, Status: st, Limit: lim,
	})
	if lerr != nil {
		log.Fatalf("hermex-admin: list-mobile-push-deliveries: %v", lerr)
	}
	printMobilePushJSON(items)
}

func runDispatchMobilePush(c *cmdContext) {
	limit := 50
	if len(c.args) > 1 {
		v, ok := strings.CutPrefix(c.args[1], "--limit=")
		if !ok {
			log.Fatalf("hermex-admin: dispatch-mobile-push: unknown flag %q", c.args[1])
		}
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed <= 0 {
			log.Fatalf("hermex-admin: dispatch-mobile-push: invalid limit %q", v)
		}
		limit = parsed
	}
	disp := mobilepush.NewDispatcher(c.dir, c.cfg.Hostname, []byte(c.cfg.WebmailSecret), nil)
	rep, err := disp.DispatchDue(context.Background(), limit, 4, time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: dispatch-mobile-push: %v", err)
	}
	printMobilePushJSON(rep)
}

func runPruneDeadMobilePushDevices(c *cmdContext) {
	domID, err := parseCLIOptionalID(c.args, 1)
	if err != nil {
		log.Fatalf("hermex-admin: prune-dead-mobile-push-devices: %v", err)
	}
	n, perr := c.dir.PruneInvalidMobilePushDevices(domID)
	if perr != nil {
		log.Fatalf("hermex-admin: prune-dead-mobile-push-devices: %v", perr)
	}
	printMobilePushJSON(map[string]int64{"pruned": n})
}

func runMobilePushSummary(c *cmdContext) {
	domID, err := parseCLIOptionalID(c.args, 1)
	if err != nil {
		log.Fatalf("hermex-admin: mobile-push-summary: %v", err)
	}
	sum, serr := c.dir.GetMobilePushSummary(domID, time.Now().Add(-24*time.Hour).Unix())
	if serr != nil {
		log.Fatalf("hermex-admin: mobile-push-summary: %v", serr)
	}
	printMobilePushJSON(sum)
}
