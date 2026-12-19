package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var votingButtonCommands = []command{
	{
		name:    "voting-button-settings",
		args:    "[options]...",
		note:    "get or set Exchange Voting Buttons policy (--enabled=on|off --allow-custom=on|off --allow-external-tnef=on|off --allow-comment=on|off --max-options=N --max-option-len=N --max-comment-len=N)",
		minArgs: 1, maxArgs: 0,
		run: runVotingButtonSettings,
	},
	{
		name:    "list-voting-messages",
		args:    "[organizer] [limit]",
		note:    "list tracked Exchange Voting Buttons messages across organizers",
		minArgs: 1, maxArgs: 3,
		run: runListVotingMessages,
	},
}

func init() {
	commands = append(commands, votingButtonCommands...)
}

func loadVotingButtonSettingsCLI(dir *directory.SQLDirectory) (directory.VotingButtonSettings, error) {
	cur, found, err := dir.GetVotingButtonSettings()
	if err != nil {
		return directory.VotingButtonSettings{}, err
	}
	if !found {
		return directory.DefaultVotingButtonSettings(), nil
	}
	return cur, nil
}

func applyVotingButtonFlags(args []string, cur directory.VotingButtonSettings) (directory.VotingButtonSettings, error) {
	for i := range args {
		if err := applyOneVotingButtonFlag(args[i], &cur); err != nil {
			return directory.VotingButtonSettings{}, err
		}
	}
	if err := directory.ValidateVotingButtonSettings(cur); err != nil {
		return directory.VotingButtonSettings{}, err
	}
	return cur, nil
}

func applyOneVotingButtonFlag(arg string, dst *directory.VotingButtonSettings) error {
	if handled, err := applyVotingBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyVotingIntFlag(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyVotingBoolFlag(arg string, dst *directory.VotingButtonSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--allow-custom=", &dst.AllowCustomOptions},
		{"--allow-external-tnef=", &dst.AllowExternalTNEF},
		{"--allow-comment=", &dst.AllowResponseComment},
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

func applyVotingIntFlag(arg string, dst *directory.VotingButtonSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *int
	}{
		{"--max-options=", &dst.MaxOptions},
		{"--max-option-len=", &dst.MaxOptionLength},
		{"--max-comment-len=", &dst.MaxCommentLength},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			n, err := strconv.Atoi(val)
			if err != nil {
				return true, fmt.Errorf("invalid %s value %q", flags[i].prefix, val)
			}
			*flags[i].target = n
			return true, nil
		}
	}
	return false, nil
}

func runVotingButtonSettings(c *cmdContext) {
	cur, err := loadVotingButtonSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: voting-button-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyVotingButtonFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: voting-button-settings: %v", parseErr)
		}
		if setErr := c.dir.SetVotingButtonSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: voting-button-settings: %v", setErr)
		}
		cur, err = loadVotingButtonSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: voting-button-settings: %v", err)
		}
	}
	printVotingJSON("voting-button-settings", cur)
}

func runListVotingMessages(c *cmdContext) {
	org, limit := "", 200
	if len(c.args) > 1 {
		org = c.args[1]
	}
	if len(c.args) > 2 {
		n, err := strconv.Atoi(c.args[2])
		if err != nil || n < 1 || n > 500 {
			log.Fatalf("hermex-admin: list-voting-messages: invalid limit %q", c.args[2])
		}
		limit = n
	}
	msgs, err := c.dir.AdminListVotingMessages(org, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-voting-messages: %v", err)
	}
	printVotingJSON("list-voting-messages", map[string]any{"messages": msgs})
}

func printVotingJSON(cmdName string, v any) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, err)
	}
	if _, pErr := fmt.Println(string(out)); pErr != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, pErr)
	}
}
