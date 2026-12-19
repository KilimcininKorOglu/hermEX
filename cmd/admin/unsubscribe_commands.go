package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var unsubscribeCommands = []command{
	{
		name:    "unsubscribe-settings",
		args:    "[options]...",
		note:    "get or set RFC 8058 newsletter unsubscribe policy (--enabled=on|off --allow-one-click-http=on|off --allow-mailto=on|off --require-dkim=on|off --allow-internal-http=on|off --http-timeout=N --max-scan=N)",
		minArgs: 1, maxArgs: 0,
		run: runUnsubscribeSettings,
	},
}

func init() {
	commands = append(commands, unsubscribeCommands...)
}

func loadUnsubscribeSettingsCLI(dir *directory.SQLDirectory) (directory.UnsubscribeSettings, error) {
	cur, found, err := dir.GetUnsubscribeSettings()
	if err != nil {
		return directory.UnsubscribeSettings{}, err
	}
	if !found {
		return directory.DefaultUnsubscribeSettings(), nil
	}
	return cur, nil
}

func applyUnsubscribeFlags(args []string, cur directory.UnsubscribeSettings) (directory.UnsubscribeSettings, error) {
	for i := range args {
		if err := applyOneUnsubscribeFlag(args[i], &cur); err != nil {
			return directory.UnsubscribeSettings{}, err
		}
	}
	if err := directory.ValidateUnsubscribeSettings(cur); err != nil {
		return directory.UnsubscribeSettings{}, err
	}
	return cur, nil
}

func applyOneUnsubscribeFlag(arg string, dst *directory.UnsubscribeSettings) error {
	if handled, err := applyUnsubscribeBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyUnsubscribeIntFlag(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyUnsubscribeBoolFlag(arg string, dst *directory.UnsubscribeSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--allow-one-click-http=", &dst.AllowOneClickHTTP},
		{"--allow-mailto=", &dst.AllowMailto},
		{"--require-dkim=", &dst.RequireDKIM},
		{"--allow-internal-http=", &dst.AllowInternalHTTP},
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

func applyUnsubscribeIntFlag(arg string, dst *directory.UnsubscribeSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *int
	}{
		{"--http-timeout=", &dst.HTTPTimeoutSec},
		{"--max-scan=", &dst.MaxScanMessages},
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

func runUnsubscribeSettings(c *cmdContext) {
	cur, err := loadUnsubscribeSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: unsubscribe-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyUnsubscribeFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: unsubscribe-settings: %v", parseErr)
		}
		if setErr := c.dir.SetUnsubscribeSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: unsubscribe-settings: %v", setErr)
		}
		cur, err = loadUnsubscribeSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: unsubscribe-settings: %v", err)
		}
	}
	raw, mErr := json.MarshalIndent(cur, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: unsubscribe-settings: %v", mErr)
	}
	outln(string(raw))
}
