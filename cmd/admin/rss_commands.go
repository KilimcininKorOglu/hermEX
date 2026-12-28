package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var rssCommands = []command{
	{
		name:    "rss-settings",
		args:    "[options]...",
		note:    "get or set Webmail RSS/Atom feed policy (--enabled=on|off --allow-internal-http=on|off --http-timeout=N --min-refresh=N --default-refresh=N --max-bytes=N --max-feeds=N --max-items=N)",
		minArgs: 1, maxArgs: 0,
		run: runRSSSettings,
	},
}

func init() {
	commands = append(commands, rssCommands...)
}

func loadRSSSettingsCLI(dir *directory.SQLDirectory) (directory.RSSSettings, error) {
	cur, found, err := dir.GetRSSSettings()
	if err != nil {
		return directory.RSSSettings{}, err
	}
	if !found {
		return directory.DefaultRSSSettings(), nil
	}
	return cur, nil
}

func applyRSSFlags(args []string, cur directory.RSSSettings) (directory.RSSSettings, error) {
	for i := range args {
		if err := applyOneRSSFlag(args[i], &cur); err != nil {
			return directory.RSSSettings{}, err
		}
	}
	if err := directory.ValidateRSSSettings(cur); err != nil {
		return directory.RSSSettings{}, err
	}
	return cur, nil
}

func applyOneRSSFlag(arg string, dst *directory.RSSSettings) error {
	if handled, err := applyRSSBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyRSSIntFlag(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyRSSBoolFlag(arg string, dst *directory.RSSSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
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

func applyRSSIntFlag(arg string, dst *directory.RSSSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *int
	}{
		{"--http-timeout=", &dst.HTTPTimeoutSec},
		{"--min-refresh=", &dst.MinRefreshSec},
		{"--default-refresh=", &dst.DefaultRefreshSec},
		{"--max-bytes=", &dst.MaxFeedBytes},
		{"--max-feeds=", &dst.MaxFeedsPerUser},
		{"--max-items=", &dst.MaxItemsPerFeed},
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

func runRSSSettings(c *cmdContext) {
	cur, err := loadRSSSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: rss-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyRSSFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: rss-settings: %v", parseErr)
		}
		if setErr := c.dir.SetRSSSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: rss-settings: %v", setErr)
		}
		cur, err = loadRSSSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: rss-settings: %v", err)
		}
	}
	raw, mErr := json.MarshalIndent(cur, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: rss-settings: %v", mErr)
	}
	outln(string(raw))
}
