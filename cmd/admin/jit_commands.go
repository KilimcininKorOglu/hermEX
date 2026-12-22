package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var jitCommands = []command{
	{name: "show-jit-settings", args: "", note: "show global JIT privileged access policy", minArgs: 0, maxArgs: 0, run: runShowJITSettings},
	{
		name:    "set-jit-settings",
		args:    "[--enabled=true|false] [--default-duration=5..1440] [--max-duration=5..1440] [--min-reason=1..200] [--require-approval=true|false] [--notify=true|false] [--allowed=perm1,perm2]",
		note:    "update global JIT privileged access policy",
		minArgs: 1, maxArgs: 8,
		run: runSetJITSettings,
	},
	{name: "list-jit-eligibilities", args: "[--user=<email>]", note: "list standing JIT eligibilities", minArgs: 1, maxArgs: 2, run: runListJITEligibilities},
	{
		name:    "add-jit-eligibility",
		args:    "<email> <permission> [--params=<scope>] [--max-duration=<min>] [--require-approval=true|false] [--note=<text>]",
		note:    "grant standing JIT eligibility without permanent role assignment",
		minArgs: 3, maxArgs: 7,
		run: runAddJITEligibility,
	},
	{name: "delete-jit-eligibility", args: "<id>", note: "delete a standing JIT eligibility", minArgs: 2, maxArgs: 2, run: runDeleteJITEligibility},
	{name: "list-jit-grants", args: "[--status=<s>] [--user=<email>] [--permission=<p>]", note: "list JIT grants and requests", minArgs: 1, maxArgs: 4, run: runListJITGrants},
	{
		name:    "grant-jit-access",
		args:    "<email> <permission> <reason> [--params=<scope>] [--duration=<min>]",
		note:    "directly activate a temporary JIT privileged role",
		minArgs: 4, maxArgs: 6,
		run: runGrantJITAccess,
	},
	{name: "approve-jit-grant", args: "<id> <approver-email> [--note=<text>]", note: "approve a pending JIT request (no self-approval)", minArgs: 3, maxArgs: 4, run: runApproveJITGrant},
	{name: "deny-jit-grant", args: "<id> [--note=<text>]", note: "deny a pending JIT request", minArgs: 2, maxArgs: 3, run: runDenyJITGrant},
	{name: "revoke-jit-grant", args: "<id> [--note=<text>]", note: "revoke an active or pending JIT grant", minArgs: 2, maxArgs: 3, run: runRevokeJITGrant},
	{name: "run-jit-sweep", args: "", note: "expire overdue active JIT grants", minArgs: 0, maxArgs: 0, run: runJITSweepCLI},
}

func init() {
	commands = append(commands, jitCommands...)
}

func runShowJITSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetJITAccessSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-jit-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultJITAccessSettings()
	}
	printJSONCLI("show-jit-settings", cfg)
}

func runSetJITSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetJITAccessSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-jit-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultJITAccessSettings()
	}
	for _, arg := range c.args[1:] {
		if err := parseJITSettingFlag(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-jit-settings: %v", err)
		}
	}
	if err := c.dir.SetJITAccessSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-jit-settings: %v", err)
	}
	printJSONCLI("set-jit-settings", cfg)
}

func parseJITSettingFlag(arg string, cfg *directory.JITAccessSettings) error {
	if val, ok := strings.CutPrefix(arg, "--allowed="); ok {
		cfg.AllowedPermissions = strings.Split(val, ",")
		return nil
	}
	if matched, err := parseJITIntFlag(arg, cfg); matched {
		return err
	}
	return parseJITBoolFlag(arg, cfg)
}

func parseJITIntFlag(arg string, cfg *directory.JITAccessSettings) (bool, error) {
	ints := []struct {
		prefix string
		dst    *int
	}{
		{"--default-duration=", &cfg.DefaultDurationMin},
		{"--max-duration=", &cfg.MaxDurationMin},
		{"--min-reason=", &cfg.MinReasonLen},
	}
	for _, sp := range ints {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				return true, fmt.Errorf("invalid integer for %s: %q", sp.prefix, val)
			}
			*sp.dst = n
			return true, nil
		}
	}
	return false, nil
}

func parseJITBoolFlag(arg string, cfg *directory.JITAccessSettings) error {
	bools := []struct {
		prefix string
		dst    *bool
	}{
		{"--enabled=", &cfg.Enabled},
		{"--require-approval=", &cfg.RequireApproval},
		{"--notify=", &cfg.NotifyEnabled},
	}
	for _, sp := range bools {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			b, err := strconv.ParseBool(strings.TrimSpace(val))
			if err != nil {
				return fmt.Errorf("invalid boolean for %s: %q", sp.prefix, val)
			}
			*sp.dst = b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runListJITEligibilities(c *cmdContext) {
	var uid int64
	if len(c.args) > 1 {
		user := strings.TrimPrefix(c.args[1], "--user=")
		id, found, err := c.dir.UserID(strings.ToLower(strings.TrimSpace(user)))
		if err != nil || !found {
			log.Fatalf("hermex-admin: list-jit-eligibilities: user %q not found", user)
		}
		uid = id
	}
	items, err := c.dir.ListJITEligibilities(uid)
	if err != nil {
		log.Fatalf("hermex-admin: list-jit-eligibilities: %v", err)
	}
	printJSONCLI("list-jit-eligibilities", map[string]any{"eligibilities": items})
}

func runAddJITEligibility(c *cmdContext) {
	uid, found, err := c.dir.UserID(strings.ToLower(strings.TrimSpace(c.args[1])))
	if err != nil || !found {
		log.Fatalf("hermex-admin: add-jit-eligibility: user %q not found", c.args[1])
	}
	in := directory.JITEligibility{UserID: uid, Permission: c.args[2], CreatedBy: "cli"}
	for _, arg := range c.args[3:] {
		if err := applyJITEligArg(arg, &in); err != nil {
			log.Fatalf("hermex-admin: add-jit-eligibility: %v", err)
		}
	}
	created, err := c.dir.CreateJITEligibility(in)
	if err != nil {
		log.Fatalf("hermex-admin: add-jit-eligibility: %v", err)
	}
	printJSONCLI("add-jit-eligibility", created)
}

func applyJITEligArg(arg string, in *directory.JITEligibility) error {
	switch {
	case strings.HasPrefix(arg, "--params="):
		in.Params = strings.TrimPrefix(arg, "--params=")
	case strings.HasPrefix(arg, "--note="):
		in.Note = strings.TrimPrefix(arg, "--note=")
	case strings.HasPrefix(arg, "--max-duration="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--max-duration="))
		if err != nil {
			return err
		}
		in.MaxDurationMin = n
	case strings.HasPrefix(arg, "--require-approval="):
		b, err := strconv.ParseBool(strings.TrimPrefix(arg, "--require-approval="))
		if err != nil {
			return err
		}
		in.RequireApproval = b
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runDeleteJITEligibility(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-jit-eligibility: invalid id %q", c.args[1])
	}
	ok, err := c.dir.DeleteJITEligibility(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: delete-jit-eligibility: not deleted (ok=%v err=%v)", ok, err)
	}
	printJSONCLI("delete-jit-eligibility", map[string]any{"id": id, "deleted": true})
}

func runListJITGrants(c *cmdContext) {
	var f directory.JITGrantFilter
	for _, arg := range c.args[1:] {
		if err := applyJITFilterArg(c, arg, &f); err != nil {
			log.Fatalf("hermex-admin: list-jit-grants: %v", err)
		}
	}
	items, err := c.dir.ListJITGrants(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-jit-grants: %v", err)
	}
	printJSONCLI("list-jit-grants", map[string]any{"grants": items})
}

func applyJITFilterArg(c *cmdContext, arg string, f *directory.JITGrantFilter) error {
	switch {
	case strings.HasPrefix(arg, "--status="):
		f.Status = strings.TrimPrefix(arg, "--status=")
	case strings.HasPrefix(arg, "--permission="):
		f.Permission = strings.TrimPrefix(arg, "--permission=")
	case strings.HasPrefix(arg, "--user="):
		u := strings.TrimPrefix(arg, "--user=")
		id, found, err := c.dir.UserID(strings.ToLower(strings.TrimSpace(u)))
		if err != nil || !found {
			return fmt.Errorf("user %q not found", u)
		}
		f.UserID = id
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runGrantJITAccess(c *cmdContext) {
	uid, found, err := c.dir.UserID(strings.ToLower(strings.TrimSpace(c.args[1])))
	if err != nil || !found {
		log.Fatalf("hermex-admin: grant-jit-access: user %q not found", c.args[1])
	}
	perm := directory.Permission{Name: c.args[2]}
	dur := 0
	for _, arg := range c.args[4:] {
		switch {
		case strings.HasPrefix(arg, "--params="):
			perm.Params = strings.TrimPrefix(arg, "--params=")
		case strings.HasPrefix(arg, "--duration="):
			n, pErr := strconv.Atoi(strings.TrimPrefix(arg, "--duration="))
			if pErr != nil {
				log.Fatalf("hermex-admin: grant-jit-access: %v", pErr)
			}
			dur = n
		default:
			log.Fatalf("hermex-admin: grant-jit-access: unknown option %q", arg)
		}
	}
	g, err := c.dir.CreateDirectJITGrant(uid, perm, dur, c.args[3], "cli")
	if err != nil {
		log.Fatalf("hermex-admin: grant-jit-access: %v", err)
	}
	printJSONCLI("grant-jit-access", g)
}

func runApproveJITGrant(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: approve-jit-grant: invalid id %q", c.args[1])
	}
	approver := strings.ToLower(strings.TrimSpace(c.args[2]))
	aid, found, err := c.dir.UserID(approver)
	if err != nil || !found {
		log.Fatalf("hermex-admin: approve-jit-grant: approver %q not found", approver)
	}
	note := ""
	if len(c.args) > 3 {
		note = strings.TrimPrefix(c.args[3], "--note=")
	}
	g, err := c.dir.ApproveJITGrant(id, approver, aid, note)
	if err != nil {
		log.Fatalf("hermex-admin: approve-jit-grant: %v", err)
	}
	printJSONCLI("approve-jit-grant", g)
}

func runDenyJITGrant(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: deny-jit-grant: invalid id %q", c.args[1])
	}
	note := ""
	if len(c.args) > 2 {
		note = strings.TrimPrefix(c.args[2], "--note=")
	}
	g, err := c.dir.DenyJITGrant(id, "cli", note)
	if err != nil {
		log.Fatalf("hermex-admin: deny-jit-grant: %v", err)
	}
	printJSONCLI("deny-jit-grant", g)
}

func runRevokeJITGrant(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: revoke-jit-grant: invalid id %q", c.args[1])
	}
	note := ""
	if len(c.args) > 2 {
		note = strings.TrimPrefix(c.args[2], "--note=")
	}
	g, err := c.dir.RevokeJITGrant(id, "cli", note)
	if err != nil {
		log.Fatalf("hermex-admin: revoke-jit-grant: %v", err)
	}
	printJSONCLI("revoke-jit-grant", g)
}

func runJITSweepCLI(c *cmdContext) {
	expired, err := c.dir.ExpireDueJITGrants(time.Now().Unix(), 200)
	if err != nil {
		log.Fatalf("hermex-admin: run-jit-sweep: %v", err)
	}
	printJSONCLI("run-jit-sweep", map[string]any{"expired": len(expired), "grants": expired})
}
