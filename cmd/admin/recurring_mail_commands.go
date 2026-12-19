package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var recurringMailCommands = []command{
	{
		name:    "recurring-mail-settings",
		args:    "[options]...",
		note:    "get or set recurring scheduled email policy (--enabled=on|off --allow-external=on|off --max-rules=N --min-interval-min=N --max-recipients=N --approval-timeout-min=N)",
		minArgs: 1, maxArgs: 0,
		run: runRecurringMailSettings,
	},
	{
		name:    "list-recurring-mail-rules",
		args:    "[user] [status] [limit]",
		note:    "list recurring scheduled email rules across users",
		minArgs: 1, maxArgs: 4,
		run: runListRecurringMailRules,
	},
}

func init() {
	commands = append(commands, recurringMailCommands...)
}

func loadRecurringMailSettingsCLI(dir *directory.SQLDirectory) (directory.RecurringMailSettings, error) {
	cur, found, err := dir.GetRecurringMailSettings()
	if err != nil {
		return directory.RecurringMailSettings{}, err
	}
	if !found {
		return directory.DefaultRecurringMailSettings(), nil
	}
	return cur, nil
}

func applyRecurringMailFlags(args []string, cur directory.RecurringMailSettings) (directory.RecurringMailSettings, error) {
	for i := range args {
		if err := applyOneRecurringMailFlag(args[i], &cur); err != nil {
			return directory.RecurringMailSettings{}, err
		}
	}
	if err := directory.ValidateRecurringMailSettings(cur); err != nil {
		return directory.RecurringMailSettings{}, err
	}
	return cur, nil
}

func applyOneRecurringMailFlag(arg string, dst *directory.RecurringMailSettings) error {
	if handled, err := applyRecurringBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyRecurringIntFlag(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyRecurringBoolFlag(arg string, dst *directory.RecurringMailSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--allow-external=", &dst.AllowExternal},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return true, err
			}
			*flags[i].target = *b
			return true, nil
		}
	}
	return false, nil
}

func applyRecurringIntFlag(arg string, dst *directory.RecurringMailSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *int
	}{
		{"--max-rules=", &dst.MaxRulesPerUser},
		{"--min-interval-min=", &dst.MinIntervalMinutes},
		{"--max-recipients=", &dst.MaxRecipientsPerRule},
		{"--approval-timeout-min=", &dst.DefaultApprovalTimeoutMinutes},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				return true, fmt.Errorf("invalid integer value %q", val)
			}
			*flags[i].target = n
			return true, nil
		}
	}
	return false, nil
}

func runRecurringMailSettings(c *cmdContext) {
	cur, err := loadRecurringMailSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: recurring-mail-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyRecurringMailFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: recurring-mail-settings: %v", parseErr)
		}
		if setErr := c.dir.SetRecurringMailSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: recurring-mail-settings: %v", setErr)
		}
		cur, err = loadRecurringMailSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: recurring-mail-settings: %v", err)
		}
	}
	raw, mErr := json.MarshalIndent(cur, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: recurring-mail-settings: %v", mErr)
	}
	outln(string(raw))
}

func runListRecurringMailRules(c *cmdContext) {
	userFilter, statusFilter, limit := "", "", 200
	if len(c.args) > 1 {
		userFilter = c.args[1]
	}
	if len(c.args) > 2 {
		statusFilter = c.args[2]
	}
	if len(c.args) > 3 {
		n, err := strconv.Atoi(c.args[3])
		if err != nil || n < 1 || n > 500 {
			log.Fatalf("hermex-admin: list-recurring-mail-rules: invalid limit %q", c.args[3])
		}
		limit = n
	}
	rules, err := c.dir.AdminListRecurringMailRules(userFilter, statusFilter, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-recurring-mail-rules: %v", err)
	}
	raw, mErr := json.MarshalIndent(rules, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: list-recurring-mail-rules: %v", mErr)
	}
	outln(string(raw))
}
