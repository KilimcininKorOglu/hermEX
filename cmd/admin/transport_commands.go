package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/relay"
)

var transportCommands = []command{
	{
		name:    "list-transport-rules",
		args:    "[scope-type] [scope-id]",
		note:    "list mail flow rules, optionally filtered by scope (global|org|domain) and scope id",
		minArgs: 1, maxArgs: 3,
		run: runListTransportRules,
	},
	{
		name:    "show-transport-rule",
		args:    "<id>",
		note:    "print one transport rule as JSON",
		minArgs: 2, maxArgs: 2,
		run: runShowTransportRule,
	},
	{
		name:    "create-transport-rule",
		args:    "<json-or-file>",
		note:    "create a transport rule from inline JSON or @/path/to/rule.json (supports actions.apply_irm_template UUID)",
		minArgs: 2, maxArgs: 2,
		run: runCreateTransportRule,
	},
	{
		name:    "update-transport-rule",
		args:    "<id> <json-or-file>",
		note:    "update an existing transport rule with inline JSON or @/path/to/rule.json",
		minArgs: 3, maxArgs: 3,
		run: runUpdateTransportRule,
	},
	{
		name:    "delete-transport-rule",
		args:    "<id>",
		note:    "delete a transport rule by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteTransportRule,
	},
	{
		name:    "list-moderation",
		args:    "[status]",
		note:    "list moderation queue entries (pending|approved|rejected|expired|all)",
		minArgs: 1, maxArgs: 2,
		run: runListModeration,
	},
	{
		name:    "show-moderation",
		args:    "<id>",
		note:    "show moderation metadata and message preview by ID",
		minArgs: 2, maxArgs: 2,
		run: runShowModeration,
	},
	{
		name:    "approve-moderation",
		args:    "<id> [reason]",
		note:    "approve a pending moderated message and deliver it",
		minArgs: 2, maxArgs: 3,
		run: runApproveModeration,
	},
	{
		name:    "reject-moderation",
		args:    "<id> [reason]",
		note:    "reject a pending moderated message and emit RFC 3464 5.7.1 DSN",
		minArgs: 2, maxArgs: 3,
		run: runRejectModeration,
	},
	{
		name:    "set-moderation-settings",
		args:    "[expire-hours]",
		note:    "get or set default moderation expiration hours (0 = unlimited)",
		minArgs: 1, maxArgs: 2,
		run: runSetModerationSettings,
	},
}

func init() {
	commands = append(commands, transportCommands...)
}

type adminModerationExecutor struct {
	dir     *directory.SQLDirectory
	cfg     *config.Config
	logger  *logging.Logger
	forward *mta.Forwarding
}

func newModerationExecutor(dir *directory.SQLDirectory, cfg *config.Config, logger *logging.Logger) admin.ModerationExecutor {
	return &adminModerationExecutor{
		dir:     dir,
		cfg:     cfg,
		logger:  logger,
		forward: buildAdminForwarding(dir, cfg, logger),
	}
}

func buildAdminForwarding(dir *directory.SQLDirectory, cfg *config.Config, logger *logging.Logger) *mta.Forwarding {
	f := &mta.Forwarding{Keys: dir, AuthServID: cfg.Hostname, Logger: logger}
	secret := cfg.KeyWrapSecret()
	if len(secret) == 0 {
		return f
	}
	m := hmac.New(sha256.New, secret)
	if n, err := m.Write([]byte("srs")); err == nil && n > 0 {
		f.SRSSecret = m.Sum(nil)
	}
	return f
}

func (e *adminModerationExecutor) Approve(id int64, actor, reason string) error {
	sp, err := relay.OpenMariaDB(e.cfg.RelayDSN())
	if err != nil {
		return err
	}
	defer closeLogged("relay spool", sp)
	return mta.ApproveModeration(e.dir, sp, e.forward, e.dir, e.cfg.ModerationPath, id, actor, reason, time.Now())
}

func (e *adminModerationExecutor) Reject(id int64, actor, reason string) error {
	sp, err := relay.OpenMariaDB(e.cfg.RelayDSN())
	if err != nil {
		return err
	}
	defer closeLogged("relay spool", sp)
	return mta.RejectModeration(e.dir, sp, e.dir, e.cfg.ModerationPath, e.cfg.Hostname, id, actor, reason, time.Now())
}

func (e *adminModerationExecutor) Preview(id int64) (string, error) {
	return mta.PreviewModerationWithDir(e.dir, e.cfg.ModerationPath, id)
}

func runListTransportRules(c *cmdContext) {
	rules, err := c.dir.ListTransportRules()
	if err != nil {
		log.Fatalf("hermex-admin: list-transport-rules: %v", err)
	}
	rules = filterCLIRules(rules, c.args[1:])
	if len(rules) == 0 {
		outln("no transport rules configured")
		return
	}
	outf("%-6s %-8s %-10s %-10s %-8s %s\n", "ID", "PRIO", "SCOPE", "DIR", "STATE", "NAME")
	for i := range rules {
		r := rules[i]
		scope := fmt.Sprintf("%s:%d", r.ScopeType, r.ScopeID)
		state := "disabled"
		if r.Enabled {
			state = "enabled"
		}
		outf("%-6d %-8d %-10s %-10s %-8s %s\n", r.ID, r.Priority, scope, r.Direction, state, r.Name)
	}
}

func filterCLIRules(rules []directory.TransportRule, args []string) []directory.TransportRule {
	if len(args) == 0 {
		return rules
	}
	scopeType := strings.ToLower(strings.TrimSpace(args[0]))
	var hasID bool
	var scopeID int64
	if len(args) > 1 {
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			log.Fatalf("hermex-admin: list-transport-rules: invalid scope_id %q", args[1])
		}
		hasID, scopeID = true, id
	}
	var out []directory.TransportRule
	for i := range rules {
		if rules[i].ScopeType == scopeType && (!hasID || rules[i].ScopeID == scopeID) {
			out = append(out, rules[i])
		}
	}
	return out
}

func runShowTransportRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-transport-rule")
	rule, ok, err := c.dir.GetTransportRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-transport-rule: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-transport-rule: rule %d not found", id)
	}
	printCLIJSON(rule)
}

func runCreateTransportRule(c *cmdContext) {
	raw := readJSONArg(c.args[1], "create-transport-rule")
	var rule directory.TransportRule
	if err := json.Unmarshal(raw, &rule); err != nil {
		log.Fatalf("hermex-admin: create-transport-rule: invalid JSON: %v", err)
	}
	id, err := c.dir.CreateTransportRule(rule)
	if err != nil {
		log.Fatalf("hermex-admin: create-transport-rule: %v", err)
	}
	outf("transport rule %d created\n", id)
}

func runUpdateTransportRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-transport-rule")
	cur, found, err := c.dir.GetTransportRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-transport-rule: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-transport-rule: rule %d not found", id)
	}
	raw := readJSONArg(c.args[2], "update-transport-rule")
	if err := json.Unmarshal(raw, &cur); err != nil {
		log.Fatalf("hermex-admin: update-transport-rule: invalid JSON: %v", err)
	}
	cur.ID = id
	updated, err := c.dir.UpdateTransportRule(cur)
	if err != nil {
		log.Fatalf("hermex-admin: update-transport-rule: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-transport-rule: rule %d not found", id)
	}
	outf("transport rule %d updated\n", id)
}

func runDeleteTransportRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-transport-rule")
	deleted, err := c.dir.DeleteTransportRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-transport-rule: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-transport-rule: rule %d not found", id)
	}
	outf("transport rule %d deleted\n", id)
}

func runListModeration(c *cmdContext) {
	status := ""
	if len(c.args) > 1 && strings.ToLower(c.args[1]) != "all" {
		status = strings.ToLower(strings.TrimSpace(c.args[1]))
	}
	rows, err := c.dir.ListModeration(status, true, nil, nil, 200)
	if err != nil {
		log.Fatalf("hermex-admin: list-moderation: %v", err)
	}
	if len(rows) == 0 {
		outln("no moderation entries")
		return
	}
	outf("%-6s %-10s %-20s %-25s %s\n", "ID", "STATUS", "RULE", "FROM", "SUBJECT")
	for i := range rows {
		r := rows[i]
		outf("%-6d %-10s %-20s %-25s %s\n", r.ID, r.Status, r.RuleName, r.MailFrom, r.Subject)
	}
}

func runShowModeration(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-moderation")
	rec, ok, err := c.dir.GetModeration(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-moderation: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-moderation: item %d not found", id)
	}
	preview, prevErr := mta.PreviewModerationWithDir(c.dir, c.cfg.ModerationPath, id)
	if prevErr != nil {
		preview = ""
	}
	printCLIJSON(map[string]any{"record": rec, "preview": preview})
}

func runApproveModeration(c *cmdContext) {
	decideModerationCLI(c, true)
}

func runRejectModeration(c *cmdContext) {
	decideModerationCLI(c, false)
}

func decideModerationCLI(c *cmdContext, approve bool) {
	cmdName := "reject-moderation"
	if approve {
		cmdName = "approve-moderation"
	}
	id := parseCLIID(c.args[1], cmdName)
	reason := ""
	if len(c.args) > 2 {
		reason = strings.TrimSpace(c.args[2])
	}
	exec := newModerationExecutor(c.dir, c.cfg, nil)
	var err error
	if approve {
		err = exec.Approve(id, "cli", reason)
	} else {
		err = exec.Reject(id, "cli", reason)
	}
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, err)
	}
	if approve {
		outf("moderation item %d approved\n", id)
		return
	}
	outf("moderation item %d rejected\n", id)
}

func runSetModerationSettings(c *cmdContext) {
	if len(c.args) == 1 {
		cfg, found, err := c.dir.GetModerationSettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-moderation-settings: %v", err)
		}
		if !found {
			cfg.DefaultExpireHours = 48
		}
		outf("default_expire_hours=%d\n", cfg.DefaultExpireHours)
		return
	}
	hours, err := strconv.Atoi(strings.TrimSpace(c.args[1]))
	if err != nil {
		log.Fatalf("hermex-admin: set-moderation-settings: invalid hours %q", c.args[1])
	}
	if err := c.dir.SetModerationSettings(directory.ModerationSettings{DefaultExpireHours: hours}); err != nil {
		log.Fatalf("hermex-admin: set-moderation-settings: %v", err)
	}
	outf("moderation default_expire_hours set to %d\n", hours)
}

func parseCLIID(raw, cmdName string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: %s: invalid ID %q", cmdName, raw)
	}
	return id
}

func readJSONArg(arg, cmdName string) []byte {
	if path, isFile := strings.CutPrefix(arg, "@"); isFile {
		// #nosec G304 -- CLI operator explicitly passed @path for rule JSON input
		data, err := os.ReadFile(path)
		if err != nil {
			log.Fatalf("hermex-admin: %s: read %q: %v", cmdName, path, err)
		}
		return data
	}
	return []byte(arg)
}

func printCLIJSON(v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: encode json: %v", err)
	}
	outln(string(b))
}
