package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var transactionalCommands = []command{
	{name: "list-transactional-keys", args: "", note: "list scoped transactional mail API keys", minArgs: 0, maxArgs: 0, run: runListTxKeysCLI},
	{
		name:    "create-transactional-key",
		args:    "--name=<name> --scope=domain|org --scope-id=<id> [--senders=<a@d,*@d>] [--hourly-quota=<n>] [--priority=-9..9] [--expires-days=<n>]",
		note:    "create a transactional mail API key (raw key printed once)",
		minArgs: 4, maxArgs: 8,
		run: runCreateTxKeyCLI,
	},
	{name: "show-transactional-key", args: "<id> [--usage-hours=<1..168>]", note: "show one transactional mail API key and optional hourly usage", minArgs: 2, maxArgs: 3, run: runShowTxKeyCLI},
	{
		name:    "update-transactional-key",
		args:    "<id> [--name=<name>] [--senders=<csv>] [--hourly-quota=<n>] [--priority=-9..9] [--enabled=true|false] [--expires-at=<unix>]",
		note:    "update mutable fields of a transactional mail API key",
		minArgs: 2, maxArgs: 8,
		run: runUpdateTxKeyCLI,
	},
	{name: "set-transactional-key-status", args: "<id> <true|false>", note: "enable or disable a transactional mail API key", minArgs: 3, maxArgs: 3, run: runSetTxKeyStatusCLI},
	{name: "delete-transactional-key", args: "<id>", note: "revoke and delete a transactional mail API key", minArgs: 2, maxArgs: 2, run: runDeleteTxKeyCLI},
	{name: "prune-transactional-state", args: "", note: "prune expired hourly usage (>48h) and idempotency (>24h) rows", minArgs: 0, maxArgs: 0, run: runPruneTxStateCLI},
}

func init() {
	commands = append(commands, transactionalCommands...)
}

func splitCLISenders(csv string) []string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func runListTxKeysCLI(c *cmdContext) {
	items, err := c.dir.ListTransactionalKeys()
	if err != nil {
		log.Fatalf("hermex-admin: list-transactional-keys: %v", err)
	}
	printJSONCLI("list-transactional-keys", map[string]any{"keys": items})
}

func runCreateTxKeyCLI(c *cmdContext) {
	in := directory.TransactionalKeyCreateInput{HourlyQuota: directory.DefaultTransactionalHourlyQuota, CreatedBy: "cli"}
	expDays := 0
	for _, arg := range c.args[1:] {
		if err := applyCreateTxFlag(arg, &in, &expDays); err != nil {
			log.Fatalf("hermex-admin: create-transactional-key: %v", err)
		}
	}
	if expDays < 0 {
		log.Fatalf("hermex-admin: create-transactional-key: --expires-days must be >= 0")
	}
	if expDays > 0 {
		in.ExpiresAt = time.Now().Unix() + int64(expDays)*86400
	}
	raw, info, err := c.dir.CreateTransactionalKey(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-transactional-key: %v", err)
	}
	printJSONCLI("create-transactional-key", map[string]any{"key": raw, "info": info})
}

func applyCreateTxFlag(arg string, in *directory.TransactionalKeyCreateInput, expDays *int) error {
	switch {
	case strings.HasPrefix(arg, "--name="):
		in.Name = strings.TrimPrefix(arg, "--name=")
	case strings.HasPrefix(arg, "--scope="):
		in.ScopeType = strings.TrimPrefix(arg, "--scope=")
	case strings.HasPrefix(arg, "--senders="):
		in.AllowedSenders = splitCLISenders(strings.TrimPrefix(arg, "--senders="))
	default:
		return applyCreateTxIntFlag(arg, in, expDays)
	}
	return nil
}

func applyCreateTxIntFlag(arg string, in *directory.TransactionalKeyCreateInput, expDays *int) error {
	switch {
	case strings.HasPrefix(arg, "--scope-id="):
		n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--scope-id="), 10, 64)
		if err != nil {
			return err
		}
		in.ScopeID = n
	case strings.HasPrefix(arg, "--hourly-quota="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--hourly-quota="))
		if err != nil {
			return err
		}
		in.HourlyQuota = n
	case strings.HasPrefix(arg, "--priority="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--priority="))
		if err != nil {
			return err
		}
		in.DefaultPriority = n
	case strings.HasPrefix(arg, "--expires-days="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--expires-days="))
		if err != nil {
			return err
		}
		*expDays = n
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runShowTxKeyCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-transactional-key")
	info, found, err := c.dir.GetTransactionalKey(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-transactional-key: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-transactional-key: key %d not found", id)
	}
	resp := map[string]any{"info": info}
	if len(c.args) > 2 {
		raw, ok := strings.CutPrefix(c.args[2], "--usage-hours=")
		if !ok {
			log.Fatalf("hermex-admin: show-transactional-key: unknown option %q", c.args[2])
		}
		hours, hErr := strconv.Atoi(raw)
		if hErr != nil || hours < 1 || hours > 168 {
			log.Fatalf("hermex-admin: show-transactional-key: --usage-hours must be 1..168")
		}
		usage, _, uErr := c.dir.GetTransactionalKeyUsage(id, hours)
		if uErr != nil {
			log.Fatalf("hermex-admin: show-transactional-key: %v", uErr)
		}
		resp["usage"] = usage
	}
	printJSONCLI("show-transactional-key", resp)
}

func runUpdateTxKeyCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-transactional-key")
	var in directory.TransactionalKeyUpdateInput
	for _, arg := range c.args[2:] {
		if err := applyUpdateTxFlag(arg, &in); err != nil {
			log.Fatalf("hermex-admin: update-transactional-key: %v", err)
		}
	}
	info, found, err := c.dir.UpdateTransactionalKey(id, in)
	if err != nil {
		log.Fatalf("hermex-admin: update-transactional-key: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-transactional-key: key %d not found", id)
	}
	printJSONCLI("update-transactional-key", info)
}

func applyUpdateTxFlag(arg string, in *directory.TransactionalKeyUpdateInput) error {
	switch {
	case strings.HasPrefix(arg, "--name="):
		v := strings.TrimPrefix(arg, "--name=")
		in.Name = &v
	case strings.HasPrefix(arg, "--senders="):
		v := splitCLISenders(strings.TrimPrefix(arg, "--senders="))
		in.AllowedSenders = &v
	case strings.HasPrefix(arg, "--enabled="):
		b, err := strconv.ParseBool(strings.TrimPrefix(arg, "--enabled="))
		if err != nil {
			return err
		}
		in.Enabled = &b
	default:
		return applyUpdateTxIntFlag(arg, in)
	}
	return nil
}

func applyUpdateTxIntFlag(arg string, in *directory.TransactionalKeyUpdateInput) error {
	switch {
	case strings.HasPrefix(arg, "--hourly-quota="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--hourly-quota="))
		if err != nil {
			return err
		}
		in.HourlyQuota = &n
	case strings.HasPrefix(arg, "--priority="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--priority="))
		if err != nil {
			return err
		}
		in.DefaultPriority = &n
	case strings.HasPrefix(arg, "--expires-at="):
		n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--expires-at="), 10, 64)
		if err != nil {
			return err
		}
		in.ExpiresAt = &n
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runSetTxKeyStatusCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "set-transactional-key-status")
	enabled, err := strconv.ParseBool(strings.TrimSpace(c.args[2]))
	if err != nil {
		log.Fatalf("hermex-admin: set-transactional-key-status: %v", err)
	}
	found, err := c.dir.SetTransactionalKeyEnabled(id, enabled)
	if err != nil {
		log.Fatalf("hermex-admin: set-transactional-key-status: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: set-transactional-key-status: key %d not found", id)
	}
	printJSONCLI("set-transactional-key-status", map[string]any{"id": id, "enabled": enabled})
}

func runDeleteTxKeyCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-transactional-key")
	found, err := c.dir.DeleteTransactionalKey(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-transactional-key: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: delete-transactional-key: key %d not found", id)
	}
	printJSONCLI("delete-transactional-key", map[string]any{"id": id, "deleted": true})
}

func runPruneTxStateCLI(c *cmdContext) {
	uDel, iDel, err := c.dir.PruneTransactionalState(time.Now().UTC())
	if err != nil {
		log.Fatalf("hermex-admin: prune-transactional-state: %v", err)
	}
	printJSONCLI("prune-transactional-state", map[string]int64{"usage_deleted": uDel, "idempotency_deleted": iDel})
}
