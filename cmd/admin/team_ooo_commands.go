package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/webmailapi"
)

var teamOOOCommands = []command{
	{
		name:    "team-ooo-settings",
		args:    "[options]...",
		note:    "get or set Team OOO board policy (--enabled=on|off --require-approval=on|off --auto-calendar=on|off --auto-oof=on|off --show-working-elsewhere=on|off --max-window-days=N --max-members=N --max-leave-days=N)",
		minArgs: 1, maxArgs: 0,
		run: runTeamOOOSettings,
	},
	{
		name:    "leave-requests",
		args:    "[--status=STATUS] [--domain=DOMAIN] [--user=EMAIL]",
		note:    "list leave requests as JSON",
		minArgs: 1, maxArgs: 4,
		run: runLeaveRequestsCLI,
	},
	{
		name:    "leave-decide",
		args:    "<id> --decision=approved|rejected|cancelled [--note=TEXT] [--actor=ADMIN]",
		note:    "approve, reject, or cancel a leave request",
		minArgs: 3, maxArgs: 5,
		run: runLeaveDecideCLI,
	},
}

func init() {
	commands = append(commands, teamOOOCommands...)
}

func loadTeamOOOSettingsCLI(dir *directory.SQLDirectory) (directory.TeamOOOSettings, error) {
	cur, found, err := dir.GetTeamOOOSettings()
	if err != nil {
		return directory.TeamOOOSettings{}, err
	}
	if !found {
		return directory.DefaultTeamOOOSettings(), nil
	}
	return cur, nil
}

func applyTeamOOOFlags(args []string, cur directory.TeamOOOSettings) (directory.TeamOOOSettings, error) {
	for i := range args {
		if err := applyOneTeamOOOFlag(args[i], &cur); err != nil {
			return directory.TeamOOOSettings{}, err
		}
	}
	if err := directory.ValidateTeamOOOSettings(cur); err != nil {
		return directory.TeamOOOSettings{}, err
	}
	return cur, nil
}

func applyOneTeamOOOFlag(arg string, dst *directory.TeamOOOSettings) error {
	if handled, err := applyTeamOOOBoolFlag(arg, dst); handled || err != nil {
		return err
	}
	if handled, err := applyTeamOOOIntFlag(arg, dst); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyTeamOOOBoolFlag(arg string, dst *directory.TeamOOOSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &dst.Enabled},
		{"--require-approval=", &dst.RequireManagerApproval},
		{"--auto-calendar=", &dst.AutoCreateCalendarEvent},
		{"--auto-oof=", &dst.AutoEnableOOF},
		{"--show-working-elsewhere=", &dst.ShowWorkingElsewhere},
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

func applyTeamOOOIntFlag(arg string, dst *directory.TeamOOOSettings) (bool, error) {
	flags := []struct {
		prefix string
		target *int
	}{
		{"--max-window-days=", &dst.MaxWindowDays},
		{"--max-members=", &dst.MaxMembers},
		{"--max-leave-days=", &dst.MaxLeaveDays},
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

func runTeamOOOSettings(c *cmdContext) {
	cur, err := loadTeamOOOSettingsCLI(c.dir)
	if err != nil {
		log.Fatalf("hermex-admin: team-ooo-settings: %v", err)
	}
	if len(c.args) > 1 {
		next, parseErr := applyTeamOOOFlags(c.args[1:], cur)
		if parseErr != nil {
			log.Fatalf("hermex-admin: team-ooo-settings: %v", parseErr)
		}
		if setErr := c.dir.SetTeamOOOSettings(next); setErr != nil {
			log.Fatalf("hermex-admin: team-ooo-settings: %v", setErr)
		}
		cur, err = loadTeamOOOSettingsCLI(c.dir)
		if err != nil {
			log.Fatalf("hermex-admin: team-ooo-settings: %v", err)
		}
	}
	raw, mErr := json.MarshalIndent(cur, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: team-ooo-settings: %v", mErr)
	}
	outln(string(raw))
}

func parseLeaveListFilter(dir *directory.SQLDirectory, args []string) (directory.LeaveRequestFilter, error) {
	flt := directory.LeaveRequestFilter{Limit: 200}
	for i := range args {
		arg := args[i]
		if v, ok := strings.CutPrefix(arg, "--status="); ok {
			flt.Status = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(arg, "--user="); ok {
			flt.UserEmails = []string{strings.TrimSpace(v)}
		} else if v, ok := strings.CutPrefix(arg, "--domain="); ok {
			domID, found, err := dir.DomainID(strings.TrimSpace(v))
			if err != nil || !found {
				return flt, fmt.Errorf("domain %q not found", v)
			}
			flt.DomainID = domID
		} else {
			return flt, fmt.Errorf("unknown option %q", arg)
		}
	}
	return flt, nil
}

func runLeaveRequestsCLI(c *cmdContext) {
	flt, err := parseLeaveListFilter(c.dir, c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: leave-requests: %v", err)
	}
	rows, err := c.dir.ListLeaveRequests(flt)
	if err != nil {
		log.Fatalf("hermex-admin: leave-requests: %v", err)
	}
	raw, mErr := json.MarshalIndent(rows, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: leave-requests: %v", mErr)
	}
	outln(string(raw))
}

func parseLeaveDecideArgs(args []string) (id int64, decision, note, actor string, err error) {
	id, err = strconv.ParseInt(args[0], 10, 64)
	if err != nil || id <= 0 {
		return 0, "", "", "", fmt.Errorf("invalid leave request id %q", args[0])
	}
	actor = "cli"
	for i := 1; i < len(args); i++ {
		if v, ok := strings.CutPrefix(args[i], "--decision="); ok {
			decision = strings.ToLower(strings.TrimSpace(v))
		} else if v, ok := strings.CutPrefix(args[i], "--note="); ok {
			note = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(args[i], "--actor="); ok {
			actor = strings.TrimSpace(v)
		} else {
			return 0, "", "", "", fmt.Errorf("unknown option %q", args[i])
		}
	}
	if decision != directory.LeaveStatusApproved && decision != directory.LeaveStatusRejected && decision != directory.LeaveStatusCancelled {
		return 0, "", "", "", fmt.Errorf("decision must be approved, rejected, or cancelled")
	}
	return id, decision, note, actor, nil
}

func runLeaveDecideCLI(c *cmdContext) {
	id, decision, note, actor, err := parseLeaveDecideArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: leave-decide: %v", err)
	}
	cur, found, err := c.dir.GetLeaveRequest(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: leave-decide: request %d not found", id)
	}
	updated, ok, err := c.dir.DecideLeaveRequest(id, decision, actor, note)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: leave-decide: %v", err)
	}
	syncCLILeaveCalendar(c.dir, &updated, cur.CalendarEventID, decision)
	raw, mErr := json.MarshalIndent(updated, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: leave-decide: %v", mErr)
	}
	outln(string(raw))
}

func syncCLILeaveCalendar(dir *directory.SQLDirectory, lr *directory.LeaveRequest, oldEventID int64, decision string) {
	mbPath, ok := dir.Resolve(lr.UserEmail)
	if !ok {
		return
	}
	if decision == directory.LeaveStatusApproved {
		policy, pErr := loadTeamOOOSettingsCLI(dir)
		if pErr != nil {
			return
		}
		if evID, sErr := webmailapi.SyncLeaveCalendarEvent(mbPath, *lr, policy); sErr == nil && evID > 0 {
			lr.CalendarEventID = evID
			if uErr := dir.SetLeaveCalendarEventID(lr.ID, evID); uErr != nil {
				log.Printf("hermex-admin: leave-decide: save event id: %v", uErr)
			}
		}
	} else if decision == directory.LeaveStatusCancelled && oldEventID > 0 {
		if rErr := webmailapi.RemoveLeaveCalendarEvent(mbPath, oldEventID); rErr != nil {
			log.Printf("hermex-admin: leave-decide: remove event: %v", rErr)
		}
	}
}
