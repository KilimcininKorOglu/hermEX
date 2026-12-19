package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var maskedEmailCommands = []command{
	{
		name:    "masked-email-settings",
		args:    "[options]...",
		note:    "get or set masked email policy (--enabled=on|off --max-per-user=N --default-format=words|alnum --allow-prefix=on|off --allow-domain-aliases=on|off)",
		minArgs: 1, maxArgs: 0,
		run: runMaskedEmailSettings,
	},
	{
		name:    "list-masked-emails",
		args:    "[--domain-id=N] [--state=S] [--q=TEXT]",
		note:    "list disposable masked emails",
		minArgs: 1, maxArgs: 4,
		run: runListMaskedEmails,
	},
	{
		name:    "set-masked-email-state",
		args:    "<public-id> <pending|enabled|disabled|deleted>",
		note:    "change masked email lifecycle state",
		minArgs: 3, maxArgs: 3,
		run: runSetMaskedEmailState,
	},
}

func init() {
	commands = append(commands, maskedEmailCommands...)
}

func loadMaskedEmailSettingsCLI(dir *directory.SQLDirectory) (directory.MaskedEmailSettings, error) {
	cur, found, err := dir.GetMaskedEmailSettings()
	if err != nil {
		return directory.MaskedEmailSettings{}, err
	}
	if !found {
		return directory.DefaultMaskedEmailSettings(), nil
	}
	return cur, nil
}

func applyMaskedEmailFlags(args []string, cur directory.MaskedEmailSettings) (directory.MaskedEmailSettings, error) {
	for i := range args {
		if err := applyOneMaskedEmailFlag(args[i], &cur); err != nil {
			return directory.MaskedEmailSettings{}, err
		}
	}
	if err := directory.ValidateMaskedEmailSettings(cur); err != nil {
		return directory.MaskedEmailSettings{}, err
	}
	return cur, nil
}

func applyOneMaskedEmailFlag(arg string, dst *directory.MaskedEmailSettings) error {
	if handled, err := applyMaskedBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if val, ok := strings.CutPrefix(arg, "--max-per-user="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("invalid integer value %q", val)
		}
		dst.MaxPerUser = n
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--default-format="); ok {
		dst.DefaultFormat = strings.ToLower(strings.TrimSpace(val))
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyMaskedBoolFlag(arg string, dst *directory.MaskedEmailSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--allow-prefix=", &dst.AllowCustomPrefix},
		{"--allow-domain-aliases=", &dst.AllowDomainAliases},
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

func runMaskedEmailSettings(c *cmdContext) {
	cur, err := loadMaskedEmailSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: masked-email-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyMaskedEmailFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: masked-email-settings: %v", parseErr)
		}
		if setErr := c.dir.SetMaskedEmailSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: masked-email-settings: %v", setErr)
		}
		cur, err = loadMaskedEmailSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: masked-email-settings: %v", err)
		}
	}
	printMaskedJSON("masked-email-settings", cur)
}

func runListMaskedEmails(c *cmdContext) {
	var domainID int64
	var state, q string
	for _, arg := range c.args[1:] {
		if val, ok := strings.CutPrefix(arg, "--domain-id="); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
			if err != nil || n <= 0 {
				log.Fatalf("hermex-admin: list-masked-emails: invalid domain-id %q", val)
			}
			domainID = n
		} else if val, ok := strings.CutPrefix(arg, "--state="); ok {
			state = strings.TrimSpace(val)
		} else if val, ok := strings.CutPrefix(arg, "--q="); ok {
			q = strings.TrimSpace(val)
		} else {
			log.Fatalf("hermex-admin: list-masked-emails: unknown option %q", arg)
		}
	}
	items, err := c.dir.ListMaskedEmails(domainID, state, q, 200)
	if err != nil {
		log.Fatalf("hermex-admin: list-masked-emails: %v", err)
	}
	printMaskedJSON("list-masked-emails", items)
}

func runSetMaskedEmailState(c *cmdContext) {
	updated, err := c.dir.AdminSetMaskedEmailState(c.args[1], c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-masked-email-state: %v", err)
	}
	printMaskedJSON("set-masked-email-state", updated)
}

func printMaskedJSON(name string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", name, err)
	}
	outln(string(raw))
}
