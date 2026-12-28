package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var kanbanCommands = []command{
	{
		name:    "kanban-settings",
		args:    "[options]...",
		note:    "get or set follow-up board (Mini Kanban) policy (--enabled=on|off --sync-flag=on|off --include-flagged=on|off --todo-label=STR --waiting-label=STR --done-label=STR --max-items=N)",
		minArgs: 1, maxArgs: 0,
		run: runKanbanSettings,
	},
}

func init() {
	commands = append(commands, kanbanCommands...)
}

func loadKanbanSettingsCLI(dir *directory.SQLDirectory) (directory.KanbanSettings, error) {
	cur, found, err := dir.GetKanbanSettings()
	if err != nil {
		return directory.KanbanSettings{}, err
	}
	if !found {
		return directory.DefaultKanbanSettings(), nil
	}
	return cur, nil
}

func applyKanbanFlags(args []string, cur directory.KanbanSettings) (directory.KanbanSettings, error) {
	for i := range args {
		if err := applyOneKanbanFlag(args[i], &cur); err != nil {
			return directory.KanbanSettings{}, err
		}
	}
	cur.TodoLabel = strings.TrimSpace(cur.TodoLabel)
	cur.WaitingLabel = strings.TrimSpace(cur.WaitingLabel)
	cur.DoneLabel = strings.TrimSpace(cur.DoneLabel)
	if err := directory.ValidateKanbanSettings(cur); err != nil {
		return directory.KanbanSettings{}, err
	}
	return cur, nil
}

func applyOneKanbanFlag(arg string, dst *directory.KanbanSettings) error {
	if handled, err := applyKanbanBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyKanbanStringFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyKanbanIntFlag(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyKanbanBoolFlag(arg string, dst *directory.KanbanSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--sync-flag=", &dst.SyncFollowupFlag},
		{"--include-flagged=", &dst.IncludeFlagged},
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

func applyKanbanStringFlag(arg string, dst *directory.KanbanSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *string
	}{
		{"--todo-label=", &dst.TodoLabel},
		{"--waiting-label=", &dst.WaitingLabel},
		{"--done-label=", &dst.DoneLabel},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			*flags[i].target = strings.TrimSpace(val)
			return true, nil
		}
	}
	return false, nil
}

func applyKanbanIntFlag(arg string, dst *directory.KanbanSettings) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--max-items="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return true, fmt.Errorf("invalid integer value %q", val)
		}
		dst.MaxItems = n
		return true, nil
	}
	return false, nil
}

func runKanbanSettings(c *cmdContext) {
	cur, err := loadKanbanSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: kanban-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyKanbanFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: kanban-settings: %v", parseErr)
		}
		if setErr := c.dir.SetKanbanSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: kanban-settings: %v", setErr)
		}
		cur, err = loadKanbanSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: kanban-settings: %v", err)
		}
	}
	raw, mErr := json.MarshalIndent(cur, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: kanban-settings: %v", mErr)
	}
	outln(string(raw))
}
