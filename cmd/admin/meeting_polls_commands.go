package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var meetingPollCommands = []command{
	{
		name:    "meeting-poll-settings",
		args:    "[options]...",
		note:    "get or set Meeting Polls policy (--enabled=on|off --allow-external=on|off --allow-open=on|off --allow-holds=on|off --allow-auto=on|off --max-active=N --max-slots=N --max-participants=N --expiry-days=N)",
		minArgs: 1, maxArgs: 0,
		run: runMeetingPollSettings,
	},
	{
		name:    "list-meeting-polls",
		args:    "[organizer] [status] [limit]",
		note:    "list meeting scheduling polls across organizers",
		minArgs: 1, maxArgs: 4,
		run: runListMeetingPolls,
	},
}

func init() {
	commands = append(commands, meetingPollCommands...)
}

func loadMeetingPollSettingsCLI(dir *directory.SQLDirectory) (directory.MeetingPollSettings, error) {
	cur, found, err := dir.GetMeetingPollSettings()
	if err != nil {
		return directory.MeetingPollSettings{}, err
	}
	if !found {
		return directory.DefaultMeetingPollSettings(), nil
	}
	return cur, nil
}

func applyMeetingPollFlags(args []string, cur directory.MeetingPollSettings) (directory.MeetingPollSettings, error) {
	for i := range args {
		if err := applyOneMeetingPollFlag(args[i], &cur); err != nil {
			return directory.MeetingPollSettings{}, err
		}
	}
	if err := directory.ValidateMeetingPollSettings(cur); err != nil {
		return directory.MeetingPollSettings{}, err
	}
	return cur, nil
}

func applyOneMeetingPollFlag(arg string, dst *directory.MeetingPollSettings) error {
	if handled, err := applyMeetingPollBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyMeetingPollIntFlag(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyMeetingPollBoolFlag(arg string, dst *directory.MeetingPollSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--allow-external=", &dst.AllowExternalVoters},
		{"--allow-open=", &dst.AllowOpenVoting},
		{"--allow-holds=", &dst.AllowCalendarHolds},
		{"--allow-auto=", &dst.AllowAutoSchedule},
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

func applyMeetingPollIntFlag(arg string, dst *directory.MeetingPollSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *int
	}{
		{"--max-active=", &dst.MaxActivePollsPerUser},
		{"--max-slots=", &dst.MaxSlotsPerPoll},
		{"--max-participants=", &dst.MaxParticipantsPerPoll},
		{"--expiry-days=", &dst.DefaultExpiryDays},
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

func runMeetingPollSettings(c *cmdContext) {
	cur, err := loadMeetingPollSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: meeting-poll-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyMeetingPollFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: meeting-poll-settings: %v", parseErr)
		}
		if setErr := c.dir.SetMeetingPollSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: meeting-poll-settings: %v", setErr)
		}
		cur, err = loadMeetingPollSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: meeting-poll-settings: %v", err)
		}
	}
	printPollJSON("meeting-poll-settings", cur)
}

func runListMeetingPolls(c *cmdContext) {
	org, status, limit := "", "", 200
	if len(c.args) > 1 {
		org = c.args[1]
	}
	if len(c.args) > 2 {
		status = c.args[2]
	}
	if len(c.args) > 3 {
		n, err := strconv.Atoi(c.args[3])
		if err != nil || n < 1 || n > 500 {
			log.Fatalf("hermex-admin: list-meeting-polls: invalid limit %q", c.args[3])
		}
		limit = n
	}
	polls, err := c.dir.AdminListMeetingPolls(org, status, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-meeting-polls: %v", err)
	}
	printPollJSON("list-meeting-polls", map[string]any{"polls": polls})
}

func printPollJSON(cmdName string, v any) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, err)
	}
	if _, pErr := fmt.Println(string(out)); pErr != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, pErr)
	}
}
