package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var approvalCommands = []command{
	{name: "show-approval-settings", args: "", note: "show four-eyes dual-control approval settings", minArgs: 0, maxArgs: 0, run: runShowApprovalSettingsCLI},
	{
		name:    "set-approval-settings",
		args:    "[--enabled=true|false] [--ttl-hours=N] [--min-reason-len=N] [--actions=csv]",
		note:    "update four-eyes dual-control approval settings",
		minArgs: 1, maxArgs: 5, run: runSetApprovalSettingsCLI,
	},
	{
		name:    "list-approvals",
		args:    "[--status=S] [--action=A] [--limit=N]",
		note:    "list four-eyes approval requests",
		minArgs: 1, maxArgs: 4, run: runListApprovalsCLI,
	},
	{name: "show-approval", args: "<id>", note: "show one four-eyes approval request", minArgs: 2, maxArgs: 2, run: runShowApprovalCLI},
	{
		name:    "approve-request",
		args:    "<id> --approver=<email> [--note=TEXT]",
		note:    "approve and execute a pending four-eyes approval request",
		minArgs: 3, maxArgs: 4, run: runApproveRequestCLI,
	},
	{
		name:    "deny-request",
		args:    "<id> --approver=<email> [--note=TEXT]",
		note:    "deny a pending four-eyes approval request",
		minArgs: 3, maxArgs: 4, run: runDenyRequestCLI,
	},
	{
		name:    "cancel-approval",
		args:    "<id> [--actor=<email>] [--note=TEXT]",
		note:    "cancel a pending four-eyes approval request",
		minArgs: 2, maxArgs: 4, run: runCancelApprovalCLI,
	},
}

func init() {
	commands = append(commands, approvalCommands...)
}

func runShowApprovalSettingsCLI(c *cmdContext) {
	cfg, found, err := c.dir.GetApprovalSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-approval-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultApprovalSettings()
	}
	printJSONCLI("show-approval-settings", cfg)
}

func runSetApprovalSettingsCLI(c *cmdContext) {
	cur, found, err := c.dir.GetApprovalSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-approval-settings: %v", err)
	}
	if !found {
		cur = directory.DefaultApprovalSettings()
	}
	for i := 1; i < len(c.args); i++ {
		if fErr := applyApprovalSettingFlag(c.args[i], &cur); fErr != nil {
			log.Fatalf("hermex-admin: set-approval-settings: %v", fErr)
		}
	}
	if err := c.dir.SetApprovalSettings(cur); err != nil {
		log.Fatalf("hermex-admin: set-approval-settings: %v", err)
	}
	updated, _, gErr := c.dir.GetApprovalSettings()
	if gErr != nil {
		log.Fatalf("hermex-admin: set-approval-settings: %v", gErr)
	}
	printJSONCLI("set-approval-settings", updated)
}

func runListApprovalsCLI(c *cmdContext) {
	f := directory.ApprovalFilter{Limit: 200}
	for i := 1; i < len(c.args); i++ {
		if err := applyApprovalListFlag(c.args[i], &f); err != nil {
			log.Fatalf("hermex-admin: list-approvals: %v", err)
		}
	}
	items, err := c.dir.ListApprovalRequests(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-approvals: %v", err)
	}
	printJSONCLI("list-approvals", map[string]any{"approvals": items})
}

func runShowApprovalCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-approval")
	req, found, err := c.dir.GetApprovalRequest(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-approval: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-approval: request %d not found", id)
	}
	printJSONCLI("show-approval", req)
}

func runApproveRequestCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "approve-request")
	approver, note, err := parseApprovalDecisionFlags(c.args[2:], "--approver=")
	if err != nil || approver == "" {
		log.Fatalf("hermex-admin: approve-request: --approver=<email> required (%v)", err)
	}
	uid, found, uErr := c.dir.UserID(approver)
	if uErr != nil || !found {
		log.Fatalf("hermex-admin: approve-request: approver %q not found (%v)", approver, uErr)
	}
	claimed, cErr := c.dir.ClaimApprovalForExecution(id, uid, approver, note, time.Now())
	if cErr != nil {
		log.Fatalf("hermex-admin: approve-request: %v", cErr)
	}
	resJSON, execErr := c.dir.ExecuteApprovalPayload(claimed)
	done, fErr := c.dir.CompleteApprovalExecution(id, resJSON, execErr)
	if fErr != nil {
		log.Fatalf("hermex-admin: approve-request: %v", fErr)
	}
	printJSONCLI("approve-request", done)
}

func runDenyRequestCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "deny-request")
	approver, note, err := parseApprovalDecisionFlags(c.args[2:], "--approver=")
	if err != nil || approver == "" {
		log.Fatalf("hermex-admin: deny-request: --approver=<email> required (%v)", err)
	}
	uid, found, uErr := c.dir.UserID(approver)
	if uErr != nil || !found {
		log.Fatalf("hermex-admin: deny-request: approver %q not found (%v)", approver, uErr)
	}
	denied, dErr := c.dir.DenyApprovalRequest(id, uid, approver, note, time.Now())
	if dErr != nil {
		log.Fatalf("hermex-admin: deny-request: %v", dErr)
	}
	printJSONCLI("deny-request", denied)
}

func runCancelApprovalCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "cancel-approval")
	actor, note, err := parseApprovalDecisionFlags(c.args[2:], "--actor=")
	if err != nil {
		log.Fatalf("hermex-admin: cancel-approval: %v", err)
	}
	var uid int64
	isSys := actor == ""
	if actor != "" {
		resolved, found, uErr := c.dir.UserID(actor)
		if uErr != nil || !found {
			log.Fatalf("hermex-admin: cancel-approval: actor %q not found (%v)", actor, uErr)
		}
		uid = resolved
	} else {
		actor = "cli"
	}
	cancelled, cErr := c.dir.CancelApprovalRequest(id, uid, actor, isSys, note, time.Now())
	if cErr != nil {
		log.Fatalf("hermex-admin: cancel-approval: %v", cErr)
	}
	printJSONCLI("cancel-approval", cancelled)
}

func applyApprovalSettingFlag(arg string, cfg *directory.ApprovalSettings) error {
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		v, err := strconv.ParseBool(strings.TrimPrefix(arg, "--enabled="))
		if err != nil {
			return fmt.Errorf("invalid --enabled: %w", err)
		}
		cfg.Enabled = v
	case strings.HasPrefix(arg, "--ttl-hours="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--ttl-hours="))
		if err != nil {
			return fmt.Errorf("invalid --ttl-hours: %w", err)
		}
		cfg.TTLHours = v
	case strings.HasPrefix(arg, "--min-reason-len="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--min-reason-len="))
		if err != nil {
			return fmt.Errorf("invalid --min-reason-len: %w", err)
		}
		cfg.MinReasonLen = v
	case strings.HasPrefix(arg, "--actions="):
		raw := strings.TrimSpace(strings.TrimPrefix(arg, "--actions="))
		if raw == "" {
			cfg.RequiredActions = []string{}
			return nil
		}
		cfg.RequiredActions = strings.Split(raw, ",")
	default:
		return fmt.Errorf("unknown flag %q", arg)
	}
	return nil
}

func applyApprovalListFlag(arg string, f *directory.ApprovalFilter) error {
	switch {
	case strings.HasPrefix(arg, "--status="):
		f.Status = strings.TrimPrefix(arg, "--status=")
	case strings.HasPrefix(arg, "--action="):
		f.Action = strings.TrimPrefix(arg, "--action=")
	case strings.HasPrefix(arg, "--limit="):
		v, err := strconv.Atoi(strings.TrimPrefix(arg, "--limit="))
		if err != nil || v <= 0 {
			return fmt.Errorf("invalid --limit: %q", arg)
		}
		f.Limit = v
	default:
		return fmt.Errorf("unknown flag %q", arg)
	}
	return nil
}

func parseApprovalDecisionFlags(args []string, actorPrefix string) (string, string, error) {
	var actor, note string
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, actorPrefix):
			actor = strings.TrimSpace(strings.TrimPrefix(arg, actorPrefix))
		case strings.HasPrefix(arg, "--note="):
			note = strings.TrimSpace(strings.TrimPrefix(arg, "--note="))
		default:
			return "", "", fmt.Errorf("unknown flag %q", arg)
		}
	}
	return actor, note, nil
}
