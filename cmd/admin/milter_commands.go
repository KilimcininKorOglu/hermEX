package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var milterCommands = []command{
	{
		name:    "show-milter-settings",
		note:    "show Milter v6 server policy settings as JSON",
		minArgs: 0, maxArgs: 0,
		run: runShowMilterSettings,
	},
	{
		name:    "set-milter-settings",
		args:    "[--enabled=on|off] [--allowed-cidrs=CSV] [--run-antispam=on|off] [--run-antivirus=on|off] [--run-dlp=on|off] [--run-antibec=on|off] [--run-transport-rules=on|off]",
		note:    "update Milter v6 server policy settings",
		minArgs: 1, maxArgs: 8,
		run: runSetMilterSettings,
	},
	{
		name:    "list-milter-filters",
		note:    "list external Milter v6 client filters as JSON",
		minArgs: 0, maxArgs: 0,
		run: runListMilterFilters,
	},
	{
		name:    "create-milter-filter",
		args:    "--name=NAME --network=tcp|unix --address=ADDR [--priority=N] [--timeout-ms=MS] [--fail-mode=open|tempfail|closed] [--inbound=on|off] [--submission=on|off] [--enabled=on|off] [--actions=CSV] [--notes=TEXT]",
		note:    "create an external Milter v6 client filter",
		minArgs: 4, maxArgs: 12,
		run: runCreateMilterFilter,
	},
	{
		name:    "update-milter-filter",
		args:    "<id> [--name=NAME] [--network=tcp|unix] [--address=ADDR] [--priority=N] [--timeout-ms=MS] [--fail-mode=open|tempfail|closed] [--inbound=on|off] [--submission=on|off] [--enabled=on|off] [--actions=CSV] [--notes=TEXT]",
		note:    "update an external Milter v6 client filter",
		minArgs: 2, maxArgs: 13,
		run: runUpdateMilterFilter,
	},
	{
		name:    "delete-milter-filter",
		args:    "<id>",
		note:    "delete an external Milter v6 client filter",
		minArgs: 2, maxArgs: 2,
		run: runDeleteMilterFilter,
	},
}

func init() {
	commands = append(commands, milterCommands...)
}

func runShowMilterSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetMilterServerSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-milter-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultMilterServerSettings()
	}
	printJSONCLI("show-milter-settings", directory.NormalizeMilterServerSettings(cfg))
}

func runSetMilterSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetMilterServerSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-milter-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultMilterServerSettings()
	}
	for _, arg := range c.args[1:] {
		if fErr := applyMilterSettingFlag(&cfg, arg); fErr != nil {
			log.Fatalf("hermex-admin: set-milter-settings: %v", fErr)
		}
	}
	cfg = directory.NormalizeMilterServerSettings(cfg)
	if err := c.dir.SetMilterServerSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-milter-settings: %v", err)
	}
	printJSONCLI("set-milter-settings", cfg)
}

func applyMilterSettingFlag(cfg *directory.MilterServerSettings, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value", arg)
	}
	if k == "--allowed-cidrs" {
		cfg.AllowedCIDRs = parseLMTPCLICIDRs(v)
		return nil
	}
	targets := map[string]*bool{
		"--enabled":             &cfg.Enabled,
		"--run-antispam":        &cfg.RunAntispam,
		"--run-antivirus":       &cfg.RunAntivirus,
		"--run-dlp":             &cfg.RunDLP,
		"--run-antibec":         &cfg.RunAntiBEC,
		"--run-transport-rules": &cfg.RunTransportRules,
	}
	dst, ok := targets[k]
	if !ok {
		return fmt.Errorf("unknown option %q", k)
	}
	b, err := parseOnOffBool(v)
	if err != nil {
		return err
	}
	*dst = b
	return nil
}

func runListMilterFilters(c *cmdContext) {
	items, err := c.dir.ListMilterFilters()
	if err != nil {
		log.Fatalf("hermex-admin: list-milter-filters: %v", err)
	}
	if items == nil {
		items = []directory.MilterFilter{}
	}
	printJSONCLI("list-milter-filters", map[string]any{"filters": items})
}

func runCreateMilterFilter(c *cmdContext) {
	in := directory.MilterFilterInput{
		Priority:        100,
		TimeoutMS:       5000,
		FailMode:        directory.MilterFailOpen,
		ApplyInbound:    true,
		ApplySubmission: false,
		Enabled:         true,
		AllowedActions:  append([]string(nil), directory.AllMilterActions...),
	}
	for _, arg := range c.args[1:] {
		if err := applyMilterFilterFlag(&in, arg); err != nil {
			log.Fatalf("hermex-admin: create-milter-filter: %v", err)
		}
	}
	created, err := c.dir.CreateMilterFilter(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-milter-filter: %v", err)
	}
	printJSONCLI("create-milter-filter", created)
}

func runUpdateMilterFilter(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-milter-filter")
	cur, found, err := c.dir.GetMilterFilter(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-milter-filter: filter %d not found", id)
	}
	in := directory.MilterFilterInput{
		Name: cur.Name, Network: cur.Network, Address: cur.Address,
		Priority: cur.Priority, TimeoutMS: cur.TimeoutMS, FailMode: cur.FailMode,
		ApplyInbound: cur.ApplyInbound, ApplySubmission: cur.ApplySubmission,
		Enabled: cur.Enabled, AllowedActions: cur.AllowedActions, Notes: cur.Notes,
	}
	for _, arg := range c.args[2:] {
		if fErr := applyMilterFilterFlag(&in, arg); fErr != nil {
			log.Fatalf("hermex-admin: update-milter-filter: %v", fErr)
		}
	}
	updated, ok, err := c.dir.UpdateMilterFilter(id, in)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: update-milter-filter: %v", err)
	}
	printJSONCLI("update-milter-filter", updated)
}

func runDeleteMilterFilter(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-milter-filter")
	deleted, err := c.dir.DeleteMilterFilter(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-milter-filter: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-milter-filter: filter %d not found", id)
	}
	printJSONCLI("delete-milter-filter", map[string]any{"id": id, "deleted": true})
}

func applyMilterFilterFlag(in *directory.MilterFilterInput, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value", arg)
	}
	if handled, err := applyMilterFilterBoolFlag(in, k, v); handled {
		return err
	}
	if handled, err := applyMilterFilterIntFlag(in, k, v); handled {
		return err
	}
	return applyMilterFilterStrFlag(in, k, v)
}

func applyMilterFilterBoolFlag(in *directory.MilterFilterInput, k, v string) (bool, error) {
	targets := map[string]*bool{
		"--inbound":    &in.ApplyInbound,
		"--submission": &in.ApplySubmission,
		"--enabled":    &in.Enabled,
	}
	dst, ok := targets[k]
	if !ok {
		return false, nil
	}
	b, err := parseOnOffBool(v)
	if err != nil {
		return true, err
	}
	*dst = b
	return true, nil
}

func applyMilterFilterIntFlag(in *directory.MilterFilterInput, k, v string) (bool, error) {
	targets := map[string]*int{
		"--priority":   &in.Priority,
		"--timeout-ms": &in.TimeoutMS,
	}
	dst, ok := targets[k]
	if !ok {
		return false, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return true, fmt.Errorf("invalid integer for %s: %q", k, v)
	}
	*dst = n
	return true, nil
}

func applyMilterFilterStrFlag(in *directory.MilterFilterInput, k, v string) error {
	targets := map[string]*string{
		"--name":      &in.Name,
		"--network":   &in.Network,
		"--address":   &in.Address,
		"--fail-mode": &in.FailMode,
		"--notes":     &in.Notes,
	}
	if dst, ok := targets[k]; ok {
		*dst = strings.TrimSpace(v)
		return nil
	}
	if k == "--actions" {
		in.AllowedActions = splitCLICSV(v)
		return nil
	}
	return fmt.Errorf("unknown option %q", k)
}
