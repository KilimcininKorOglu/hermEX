package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var sensitivityCommands = []command{
	{name: "show-sensitivity-settings", args: "", note: "show enterprise sensitivity label settings", minArgs: 0, maxArgs: 0, run: runShowSensitivitySettings},
	{name: "set-sensitivity-settings", args: "[--enabled=bool] [--require-label=bool] [--default-label-id=UUID] [--auto-encrypt-enabled=bool]", note: "update sensitivity label settings", minArgs: 1, maxArgs: 5, run: runSetSensitivitySettings},
	{name: "list-sensitivity-labels", args: "", note: "list all enterprise sensitivity labels", minArgs: 0, maxArgs: 0, run: runListSensitivityLabels},
	{name: "create-sensitivity-label", args: "<name> [--description=TEXT] [--level=0..10] [--color=#RRGGBB] [--mapi-sensitivity=0..3] [--auto-encrypt=none|preferred|required] [--external=allow|warn|require_encrypt|block] [--watermark=bool] [--watermark-text=TEXT] [--sort-order=N] [--irm-template-uuid=UUID]", note: "create a custom sensitivity label", minArgs: 2, maxArgs: 12, run: runCreateSensitivityLabel},
	{name: "update-sensitivity-label", args: "<id> [--name=TEXT] [--description=TEXT] [--level=0..10] [--color=#RRGGBB] [--mapi-sensitivity=0..3] [--auto-encrypt=none|preferred|required] [--external=allow|warn|require_encrypt|block] [--watermark=bool] [--watermark-text=TEXT] [--enabled=bool] [--sort-order=N]", note: "update a sensitivity label", minArgs: 2, maxArgs: 13, run: runUpdateSensitivityLabel},
	{name: "delete-sensitivity-label", args: "<id>", note: "delete a non-builtin sensitivity label", minArgs: 2, maxArgs: 2, run: runDeleteSensitivityLabel},
}

func init() {
	commands = append(commands, sensitivityCommands...)
}

func runShowSensitivitySettings(c *cmdContext) {
	cfg, _, err := c.dir.GetSensitivityLabelSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-sensitivity-settings: %v", err)
	}
	printJSONCLI("show-sensitivity-settings", cfg)
}

func runSetSensitivitySettings(c *cmdContext) {
	cfg, _, err := c.dir.GetSensitivityLabelSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-sensitivity-settings: %v", err)
	}
	for _, arg := range c.args[1:] {
		if err := applySensitivitySettingFlag(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-sensitivity-settings: %v", err)
		}
	}
	if err := c.dir.SetSensitivityLabelSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-sensitivity-settings: %v", err)
	}
	updated, _, err := c.dir.GetSensitivityLabelSettings()
	if err != nil {
		printJSONCLI("set-sensitivity-settings", cfg)
		return
	}
	printJSONCLI("set-sensitivity-settings", updated)
}

func applySensitivitySettingFlag(arg string, cfg *directory.SensitivityLabelSettings) error {
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("expected --key=value, got %q", arg)
	}
	switch key {
	case "--default-label-id":
		cfg.DefaultLabelID = strings.TrimSpace(val)
		return nil
	case "--enabled", "--require-label", "--auto-encrypt-enabled":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid bool for %s: %q", key, val)
		}
		assignSensitivityBoolSetting(key, b, cfg)
		return nil
	default:
		return fmt.Errorf("unknown flag %q", key)
	}
}

func assignSensitivityBoolSetting(key string, b bool, cfg *directory.SensitivityLabelSettings) {
	switch key {
	case "--enabled":
		cfg.Enabled = b
	case "--require-label":
		cfg.RequireLabel = b
	case "--auto-encrypt-enabled":
		cfg.AutoEncryptEnabled = b
	}
}

func runListSensitivityLabels(c *cmdContext) {
	items, err := c.dir.ListSensitivityLabels()
	if err != nil {
		log.Fatalf("hermex-admin: list-sensitivity-labels: %v", err)
	}
	printJSONCLI("list-sensitivity-labels", map[string]any{"labels": items})
}

func runCreateSensitivityLabel(c *cmdContext) {
	in := directory.SensitivityLabel{Name: c.args[1], Enabled: true}
	for _, arg := range c.args[2:] {
		if err := applySensitivityLabelFlag(arg, &in); err != nil {
			log.Fatalf("hermex-admin: create-sensitivity-label: %v", err)
		}
	}
	created, err := c.dir.CreateSensitivityLabel(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-sensitivity-label: %v", err)
	}
	printJSONCLI("create-sensitivity-label", created)
}

func runUpdateSensitivityLabel(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-sensitivity-label: invalid id %q", c.args[1])
	}
	cur, found, err := c.dir.GetSensitivityLabel(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-sensitivity-label: label %d not found", id)
	}
	for _, arg := range c.args[2:] {
		if err := applySensitivityLabelFlag(arg, &cur); err != nil {
			log.Fatalf("hermex-admin: update-sensitivity-label: %v", err)
		}
	}
	updated, _, err := c.dir.UpdateSensitivityLabel(cur)
	if err != nil {
		log.Fatalf("hermex-admin: update-sensitivity-label: %v", err)
	}
	printJSONCLI("update-sensitivity-label", updated)
}

func runDeleteSensitivityLabel(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-sensitivity-label: invalid id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteSensitivityLabel(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-sensitivity-label: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-sensitivity-label: label %d not found", id)
	}
	printJSONCLI("delete-sensitivity-label", map[string]any{"deleted": true, "id": id})
}

func applySensitivityLabelFlag(arg string, l *directory.SensitivityLabel) error {
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("expected --key=value, got %q", arg)
	}
	if setSensitivityLabelStr(key, val, l) {
		return nil
	}
	return setSensitivityLabelTyped(key, val, l)
}

func setSensitivityLabelStr(key, val string, l *directory.SensitivityLabel) bool {
	switch key {
	case "--name":
		l.Name = strings.TrimSpace(val)
	case "--description":
		l.Description = strings.TrimSpace(val)
	case "--color":
		l.Color = strings.TrimSpace(val)
	case "--auto-encrypt":
		l.AutoEncryptMode = strings.TrimSpace(val)
	case "--external":
		l.ExternalPolicy = strings.TrimSpace(val)
	case "--watermark-text":
		l.WatermarkText = strings.TrimSpace(val)
	case "--irm-template-uuid":
		l.IRMTemplateUUID = strings.TrimSpace(val)
	default:
		return false
	}
	return true
}

func setSensitivityLabelTyped(key, val string, l *directory.SensitivityLabel) error {
	switch key {
	case "--level", "--mapi-sensitivity", "--sort-order":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %q", key, val)
		}
		assignSensitivityLabelInt(key, n, l)
		return nil
	case "--watermark", "--enabled":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid bool for %s: %q", key, val)
		}
		assignSensitivityLabelBool(key, b, l)
		return nil
	default:
		return fmt.Errorf("unknown flag %q", key)
	}
}

func assignSensitivityLabelInt(key string, n int, l *directory.SensitivityLabel) {
	switch key {
	case "--level":
		l.Level = n
	case "--mapi-sensitivity":
		l.MAPISensitivity = n
	case "--sort-order":
		l.SortOrder = n
	}
}

func assignSensitivityLabelBool(key string, b bool, l *directory.SensitivityLabel) {
	switch key {
	case "--watermark":
		l.WatermarkEnabled = b
	case "--enabled":
		l.Enabled = b
	}
}
