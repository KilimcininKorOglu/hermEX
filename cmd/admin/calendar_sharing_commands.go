package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var calendarSharingCommands = []command{
	{
		name:    "calendar-sharing-settings",
		args:    "[options]...",
		note:    "get or set calendar subscription and public sharing policy (--subscriptions-enabled=on|off --min-refresh=N --default-refresh=N --max-bytes=N --max-subs-per-user=N --allow-internal=on|off --public-enabled=on|off --public-max-detail=availability|limited|full --public-max-links=N)",
		minArgs: 1, maxArgs: 0,
		run: runCalendarSharingSettings,
	},
	{
		name:    "calendar-subscriptions",
		args:    "<list|delete> [id]",
		note:    "list external webcal/ICS subscriptions or delete one by ID",
		minArgs: 2, maxArgs: 3,
		run: runCalendarSubscriptions,
	},
	{
		name:    "calendar-public-links",
		args:    "<list|revoke> [id]",
		note:    "list public calendar share links or revoke one by ID",
		minArgs: 2, maxArgs: 3,
		run: runCalendarPublicLinks,
	},
}

func init() {
	commands = append(commands, calendarSharingCommands...)
}

func loadCalendarSharingCLI(dir *directory.SQLDirectory) (directory.CalendarSharingSettings, error) {
	cur, found, err := dir.GetCalendarSharingSettings()
	if err != nil {
		return directory.CalendarSharingSettings{}, err
	}
	if !found {
		return directory.DefaultCalendarSharingSettings(), nil
	}
	return cur, nil
}

func applyCalendarSharingFlags(args []string, cur directory.CalendarSharingSettings) (directory.CalendarSharingSettings, error) {
	for i := range args {
		if err := applyOneCalendarSharingFlag(args[i], &cur); err != nil {
			return directory.CalendarSharingSettings{}, err
		}
	}
	return cur, nil
}

func applyOneCalendarSharingFlag(arg string, dst *directory.CalendarSharingSettings) error {
	if handled, err := applyCalendarBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyCalendarIntFlag(arg, dst); handled || err != nil {
		return err
	}
	if val, ok := strings.CutPrefix(arg, "--public-max-detail="); ok {
		lvl := strings.ToLower(strings.TrimSpace(val))
		if !directory.ValidCalendarDetailLevel(lvl) {
			return fmt.Errorf("invalid public-max-detail %q", val)
		}
		dst.PublicMaxDetailLevel = lvl
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyCalendarBoolFlag(arg string, dst *directory.CalendarSharingSettings) (bool, error) {
	boolFlags := []struct {
		prefix string
		target *bool
	}{
		{"--subscriptions-enabled=", &dst.SubscriptionsEnabled},
		{"--allow-internal=", &dst.SubscriptionAllowInternal},
		{"--public-enabled=", &dst.PublicSharingEnabled},
	}
	for i := range boolFlags {
		if val, ok := strings.CutPrefix(arg, boolFlags[i].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return true, err
			}
			*boolFlags[i].target = *b
			return true, nil
		}
	}
	return false, nil
}

func applyCalendarIntFlag(arg string, dst *directory.CalendarSharingSettings) (bool, error) {
	intFlags := []struct {
		prefix string
		target *int
	}{
		{"--min-refresh=", &dst.SubscriptionMinRefreshSec},
		{"--default-refresh=", &dst.SubscriptionDefaultRefresh},
		{"--max-bytes=", &dst.SubscriptionMaxBytes},
		{"--max-subs-per-user=", &dst.SubscriptionMaxPerUser},
		{"--public-max-links=", &dst.PublicMaxLinksPerUser},
	}
	for i := range intFlags {
		if val, ok := strings.CutPrefix(arg, intFlags[i].prefix); ok {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				return true, fmt.Errorf("invalid integer value %q", val)
			}
			*intFlags[i].target = n
			return true, nil
		}
	}
	return false, nil
}

func printCalendarJSON(label string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", label, err)
	}
	outln(string(raw))
}

func runCalendarSharingSettings(c *cmdContext) {
	cur, err := loadCalendarSharingCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: calendar-sharing-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyCalendarSharingFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: calendar-sharing-settings: %v", parseErr)
		}
		if setErr := c.dir.SetCalendarSharingSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: calendar-sharing-settings: %v", setErr)
		}
		cur, err = loadCalendarSharingCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: calendar-sharing-settings: %v", err)
		}
	}
	printCalendarJSON("calendar-sharing-settings", cur)
}

func parsePositiveCLIID(raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid positive id %q", raw)
	}
	return id, nil
}

func runCalendarSubscriptions(c *cmdContext) {
	action := strings.ToLower(strings.TrimSpace(c.args[1]))
	switch action {
	case "list":
		subs, err := c.dir.AdminListCalendarSubscriptions(200)
		if err != nil {
			log.Fatalf("hermex-admin: calendar-subscriptions: %v", err)
		}
		if subs == nil {
			subs = []directory.CalendarSubscription{}
		}
		printCalendarJSON("calendar-subscriptions", subs)
	case "delete":
		if len(c.args) != 3 {
			log.Fatalf("hermex-admin: calendar-subscriptions delete requires <id>")
		}
		id, err := parsePositiveCLIID(c.args[2])
		if err != nil {
			log.Fatalf("hermex-admin: calendar-subscriptions: %v", err)
		}
		deleted, err := c.dir.DeleteCalendarSubscription(id, "")
		if err != nil {
			log.Fatalf("hermex-admin: calendar-subscriptions: %v", err)
		}
		if !deleted {
			log.Fatalf("hermex-admin: calendar-subscriptions: id %d not found", id)
		}
		outf("deleted subscription %d\n", id)
	default:
		log.Fatalf("hermex-admin: calendar-subscriptions: unknown subcommand %q", c.args[1])
	}
}

func runCalendarPublicLinks(c *cmdContext) {
	action := strings.ToLower(strings.TrimSpace(c.args[1]))
	switch action {
	case "list":
		links, err := c.dir.AdminListCalendarPublicLinks(200)
		if err != nil {
			log.Fatalf("hermex-admin: calendar-public-links: %v", err)
		}
		if links == nil {
			links = []directory.CalendarPublicLink{}
		}
		printCalendarJSON("calendar-public-links", links)
	case "revoke":
		if len(c.args) != 3 {
			log.Fatalf("hermex-admin: calendar-public-links revoke requires <id>")
		}
		id, err := parsePositiveCLIID(c.args[2])
		if err != nil {
			log.Fatalf("hermex-admin: calendar-public-links: %v", err)
		}
		deleted, err := c.dir.DeleteCalendarPublicLink(id, "")
		if err != nil {
			log.Fatalf("hermex-admin: calendar-public-links: %v", err)
		}
		if !deleted {
			log.Fatalf("hermex-admin: calendar-public-links: id %d not found", id)
		}
		outf("revoked public link %d\n", id)
	default:
		log.Fatalf("hermex-admin: calendar-public-links: unknown subcommand %q", c.args[1])
	}
}
