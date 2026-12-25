package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var statusPageCommands = []command{
	{
		name:    "status-page-settings",
		note:    "show public /status page settings",
		minArgs: 0, maxArgs: 0,
		run: runShowStatusPageSettings,
	},
	{
		name:    "set-status-page-settings",
		args:    "[options]...",
		note:    "update /status page settings: --enabled, --title, --desc, --refresh-seconds, --auto-incident, --auto-threshold, --history-days",
		minArgs: 1, maxArgs: 0,
		run: runSetStatusPageSettings,
	},
	{
		name:    "show-public-status",
		note:    "show sanitized public /status snapshot JSON",
		minArgs: 0, maxArgs: 0,
		run: runShowPublicStatus,
	},
	{
		name:    "refresh-public-status",
		note:    "probe health targets and refresh cached public /status component states",
		minArgs: 0, maxArgs: 0,
		run: runRefreshPublicStatus,
	},
	{
		name:    "list-status-incidents",
		args:    "[--kind=K] [--open-only] [--limit=N]",
		note:    "list public incidents and scheduled maintenance windows",
		minArgs: 1, maxArgs: 4,
		run: runListStatusIncidentsCLI,
	},
	{
		name:    "show-status-incident",
		args:    "<id>",
		note:    "show one incident or maintenance window with updates",
		minArgs: 2, maxArgs: 2,
		run: runShowStatusIncidentCLI,
	},
	{
		name:    "create-status-incident",
		args:    "<title> [options]...",
		note:    "publish incident or maintenance: --kind=incident|maintenance, --status=S, --impact=I, --components=csv, --message=M, --start=RFC3339, --end=RFC3339",
		minArgs: 2, maxArgs: 0,
		run: runCreateStatusIncidentCLI,
	},
	{
		name:    "update-status-incident",
		args:    "<id> [options]...",
		note:    "update incident/maintenance metadata: --title, --status, --impact, --components=csv, --start=RFC3339, --end=RFC3339",
		minArgs: 2, maxArgs: 0,
		run: runUpdateStatusIncidentCLI,
	},
	{
		name:    "add-status-incident-update",
		args:    "<id> <status> <message>",
		note:    "append a progress update and update incident/maintenance status",
		minArgs: 4, maxArgs: 4,
		run: runAddStatusIncidentUpdateCLI,
	},
	{
		name:    "delete-status-incident",
		args:    "<id>",
		note:    "delete an incident or maintenance announcement",
		minArgs: 2, maxArgs: 2,
		run: runDeleteStatusIncidentCLI,
	},
}

func init() {
	commands = append(commands, statusPageCommands...)
}

func writeStatusPageJSON(cmd string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: encode json: %v", cmd, err)
	}
	outln(string(raw))
}

func parsePositiveStatusID(cmd, raw string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: %s: invalid id %q", cmd, raw)
	}
	return id
}

func parseScheduleTimeMs(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return 0, err
	}
	return t.UTC().UnixMilli(), nil
}

func runShowStatusPageSettings(c *cmdContext) {
	st, _, err := c.dir.GetStatusPageSettings()
	if err != nil {
		log.Fatalf("hermex-admin: status-page-settings: %v", err)
	}
	writeStatusPageJSON("status-page-settings", st)
}

func runSetStatusPageSettings(c *cmdContext) {
	cur, _, err := c.dir.GetStatusPageSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-status-page-settings: %v", err)
	}
	if len(c.args) == 1 {
		writeStatusPageJSON("status-page-settings", cur)
		return
	}
	next, err := parseStatusPageSettingsFlags(c.args[1:], cur)
	if err != nil {
		log.Fatalf("hermex-admin: set-status-page-settings: %v", err)
	}
	if err := c.dir.SetStatusPageSettings(next); err != nil {
		log.Fatalf("hermex-admin: set-status-page-settings: %v", err)
	}
	updated, _, gErr := c.dir.GetStatusPageSettings()
	if gErr != nil {
		log.Fatalf("hermex-admin: set-status-page-settings: read back: %v", gErr)
	}
	writeStatusPageJSON("set-status-page-settings", updated)
}

type statusPageSettingsFlags struct {
	enabled       bool
	title         string
	desc          string
	refreshSec    int
	autoIncident  bool
	autoThreshold int
	historyDays   int
}

func parseStatusPageSettingsFlags(args []string, cur directory.StatusPageSettings) (directory.StatusPageSettings, error) {
	fs := flag.NewFlagSet("set-status-page-settings", flag.ContinueOnError)
	vals := statusPageSettingsFlags{
		enabled: cur.Enabled, title: cur.Title, desc: cur.Description,
		refreshSec: cur.RefreshSeconds, autoIncident: cur.AutoIncidentEnabled,
		autoThreshold: cur.AutoIncidentThreshold, historyDays: cur.IncidentHistoryDays,
	}
	fs.BoolVar(&vals.enabled, "enabled", cur.Enabled, "enable public /status page")
	fs.StringVar(&vals.title, "title", cur.Title, "status page title")
	fs.StringVar(&vals.desc, "desc", cur.Description, "status page description")
	fs.IntVar(&vals.refreshSec, "refresh-seconds", cur.RefreshSeconds, "snapshot refresh interval seconds")
	fs.BoolVar(&vals.autoIncident, "auto-incident", cur.AutoIncidentEnabled, "enable auto-incidents")
	fs.IntVar(&vals.autoThreshold, "auto-threshold", cur.AutoIncidentThreshold, "consecutive down threshold")
	fs.IntVar(&vals.historyDays, "history-days", cur.IncidentHistoryDays, "history retention days")
	if err := fs.Parse(args); err != nil {
		return cur, err
	}
	fs.Visit(func(f *flag.Flag) {
		applyStatusPageSettingFlag(f.Name, &cur, vals)
	})
	return cur, nil
}

func applyStatusPageSettingFlag(name string, cur *directory.StatusPageSettings, vals statusPageSettingsFlags) {
	switch name {
	case "enabled":
		cur.Enabled = vals.enabled
	case "title":
		cur.Title = strings.TrimSpace(vals.title)
	case "desc":
		cur.Description = strings.TrimSpace(vals.desc)
	case "refresh-seconds":
		cur.RefreshSeconds = vals.refreshSec
	case "auto-incident":
		cur.AutoIncidentEnabled = vals.autoIncident
	case "auto-threshold":
		cur.AutoIncidentThreshold = vals.autoThreshold
	case "history-days":
		cur.IncidentHistoryDays = vals.historyDays
	}
}

func runShowPublicStatus(c *cmdContext) {
	snap, err := c.dir.BuildPublicStatusSnapshot(time.Now().UnixMilli())
	if err != nil {
		log.Fatalf("hermex-admin: show-public-status: %v", err)
	}
	writeStatusPageJSON("show-public-status", snap)
}

func runRefreshPublicStatus(c *cmdContext) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv := newDNSSyncAdminServer(c)
	snap, err := srv.RefreshPublicStatusSnapshot(ctx)
	if err != nil {
		log.Fatalf("hermex-admin: refresh-public-status: %v", err)
	}
	writeStatusPageJSON("refresh-public-status", snap)
}

func runListStatusIncidentsCLI(c *cmdContext) {
	fs := flag.NewFlagSet("list-status-incidents", flag.ContinueOnError)
	kind := fs.String("kind", "", "incident or maintenance")
	openOnly := fs.Bool("open-only", false, "only open items")
	limit := fs.Int("limit", 50, "max rows")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: list-status-incidents: %v", err)
	}
	rows, err := c.dir.ListStatusIncidents(directory.StatusIncidentFilter{
		Kind: strings.TrimSpace(*kind), OpenOnly: *openOnly, Limit: *limit,
	})
	if err != nil {
		log.Fatalf("hermex-admin: list-status-incidents: %v", err)
	}
	writeStatusPageJSON("list-status-incidents", rows)
}

func runShowStatusIncidentCLI(c *cmdContext) {
	id := parsePositiveStatusID("show-status-incident", c.args[1])
	inc, found, err := c.dir.GetStatusIncident(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-status-incident: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-status-incident: %d not found", id)
	}
	writeStatusPageJSON("show-status-incident", inc)
}

func parseStatusIncidentFlags(title string, args []string, base directory.StatusIncidentInput) (directory.StatusIncidentInput, error) {
	fs := flag.NewFlagSet("status-incident", flag.ContinueOnError)
	kind := fs.String("kind", base.Kind, "incident or maintenance")
	status := fs.String("status", base.Status, "status")
	impact := fs.String("impact", base.Impact, "impact")
	comps := fs.String("components", "", "comma-separated component slugs")
	msg := fs.String("message", base.Message, "initial message")
	startStr := fs.String("start", "", "scheduled start RFC3339")
	endStr := fs.String("end", "", "scheduled end RFC3339")
	newTitle := fs.String("title", title, "updated title")
	if err := fs.Parse(args); err != nil {
		return base, err
	}
	base.Title = *newTitle
	base.Kind = *kind
	base.Status = *status
	base.Impact = *impact
	base.Message = *msg
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "components" {
			base.Components = splitTrimCSV(*comps)
		}
	})
	return applyScheduleFlagTimes(base, *startStr, *endStr)
}

func applyScheduleFlagTimes(in directory.StatusIncidentInput, startStr, endStr string) (directory.StatusIncidentInput, error) {
	if strings.TrimSpace(startStr) != "" {
		ms, err := parseScheduleTimeMs(startStr)
		if err != nil {
			return in, err
		}
		in.ScheduledStart = ms
	}
	if strings.TrimSpace(endStr) != "" {
		ms, err := parseScheduleTimeMs(endStr)
		if err != nil {
			return in, err
		}
		in.ScheduledEnd = ms
	}
	return in, nil
}

func runCreateStatusIncidentCLI(c *cmdContext) {
	in, err := parseStatusIncidentFlags(c.args[1], c.args[2:], directory.StatusIncidentInput{CreatedBy: "cli"})
	if err != nil {
		log.Fatalf("hermex-admin: create-status-incident: %v", err)
	}
	inc, err := c.dir.CreateStatusIncident(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-status-incident: %v", err)
	}
	writeStatusPageJSON("create-status-incident", inc)
}

func runUpdateStatusIncidentCLI(c *cmdContext) {
	id := parsePositiveStatusID("update-status-incident", c.args[1])
	cur, found, err := c.dir.GetStatusIncident(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-status-incident: id=%d found=%v err=%v", id, found, err)
	}
	base := directory.StatusIncidentInput{
		Kind: cur.Kind, Title: cur.Title, Status: cur.Status, Impact: cur.Impact,
		Components: cur.Components, ScheduledStart: cur.ScheduledStart, ScheduledEnd: cur.ScheduledEnd,
	}
	next, err := parseStatusIncidentFlags(cur.Title, c.args[2:], base)
	if err != nil {
		log.Fatalf("hermex-admin: update-status-incident: %v", err)
	}
	updated, foundUpd, uErr := c.dir.UpdateStatusIncident(id, next)
	if uErr != nil || !foundUpd {
		log.Fatalf("hermex-admin: update-status-incident: found=%v err=%v", foundUpd, uErr)
	}
	writeStatusPageJSON("update-status-incident", updated)
}

func runAddStatusIncidentUpdateCLI(c *cmdContext) {
	id := parsePositiveStatusID("add-status-incident-update", c.args[1])
	updated, found, err := c.dir.AddStatusIncidentUpdate(id, c.args[2], c.args[3], "cli")
	if err != nil || !found {
		log.Fatalf("hermex-admin: add-status-incident-update: found=%v err=%v", found, err)
	}
	writeStatusPageJSON("add-status-incident-update", updated)
}

func runDeleteStatusIncidentCLI(c *cmdContext) {
	id := parsePositiveStatusID("delete-status-incident", c.args[1])
	deleted, err := c.dir.DeleteStatusIncident(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-status-incident: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-status-incident: %d not found", id)
	}
	writeStatusPageJSON("delete-status-incident", map[string]any{"id": id, "deleted": true})
}
