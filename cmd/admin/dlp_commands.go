package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dlp"
)

var dlpCommands = []command{
	{
		name:    "list-dlp-rules",
		args:    "[scope-type] [scope-id]",
		note:    "list DLP rules, optionally filtered by scope (global|org|domain) and scope id",
		minArgs: 1, maxArgs: 3,
		run: runListDLPRules,
	},
	{
		name:    "show-dlp-rule",
		args:    "<id>",
		note:    "print one DLP rule as JSON",
		minArgs: 2, maxArgs: 2,
		run: runShowDLPRule,
	},
	{
		name:    "create-dlp-rule",
		args:    "<json-or-file>",
		note:    "create a DLP rule from inline JSON or @/path/to/rule.json",
		minArgs: 2, maxArgs: 2,
		run: runCreateDLPRule,
	},
	{
		name:    "update-dlp-rule",
		args:    "<id> <json-or-file>",
		note:    "update an existing DLP rule from inline JSON or @/path/to/rule.json",
		minArgs: 3, maxArgs: 3,
		run: runUpdateDLPRule,
	},
	{
		name:    "delete-dlp-rule",
		args:    "<id>",
		note:    "delete a DLP rule by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteDLPRule,
	},
	{
		name:    "test-dlp",
		args:    "<sender> <recipient> <subject> <body-or-@file>",
		note:    "dry-run active DLP rules against sample content and print decision + masked matches as JSON",
		minArgs: 5, maxArgs: 5,
		run: runTestDLPRules,
	},
	{
		name:    "list-dlp-incidents",
		args:    "[action] [limit]",
		note:    "list masked DLP incident audit records, optionally filtered by action",
		minArgs: 1, maxArgs: 3,
		run: runListDLPIncidents,
	},
	{
		name:    "show-dlp-incident",
		args:    "<id>",
		note:    "print one masked DLP incident record as JSON",
		minArgs: 2, maxArgs: 2,
		run: runShowDLPIncident,
	},
	{
		name:    "purge-dlp-incidents",
		args:    "<days>",
		note:    "delete DLP incident records older than <days> days",
		minArgs: 2, maxArgs: 2,
		run: runPurgeDLPIncidents,
	},
}

func init() {
	commands = append(commands, dlpCommands...)
}

func runListDLPRules(c *cmdContext) {
	rules, err := c.dir.ListDLPRules()
	if err != nil {
		log.Fatalf("hermex-admin: list-dlp-rules: %v", err)
	}
	rules = filterCLIDLPRules(rules, c.args[1:])
	if len(rules) == 0 {
		outln("no DLP rules configured")
		return
	}
	outf("%-6s %-12s %-6s %-10s %-10s %-8s %s\n", "ID", "SCOPE", "PRIO", "DIR", "ACTION", "STATE", "NAME")
	for i := range rules {
		r := rules[i]
		state := "disabled"
		if r.Enabled {
			state = "enabled"
		}
		outf("%-6d %s:%-8d %-6d %-10s %-10s %-8s %s\n", r.ID, r.ScopeType, r.ScopeID, r.Priority, r.Direction, r.Action, state, r.Name)
	}
}

func filterCLIDLPRules(rules []directory.DLPRule, args []string) []directory.DLPRule {
	if len(args) == 0 {
		return rules
	}
	scopeType := strings.ToLower(strings.TrimSpace(args[0]))
	hasID := false
	var scopeID int64
	if len(args) > 1 {
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			log.Fatalf("hermex-admin: list-dlp-rules: invalid scope_id %q", args[1])
		}
		hasID, scopeID = true, id
	}
	var out []directory.DLPRule
	for i := range rules {
		if rules[i].ScopeType == scopeType && (!hasID || rules[i].ScopeID == scopeID) {
			out = append(out, rules[i])
		}
	}
	return out
}

func runShowDLPRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-dlp-rule")
	rule, ok, err := c.dir.GetDLPRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-dlp-rule: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-dlp-rule: rule %d not found", id)
	}
	printCLIJSON(rule)
}

func runCreateDLPRule(c *cmdContext) {
	raw := readJSONArg(c.args[1], "create-dlp-rule")
	var rule directory.DLPRule
	if err := json.Unmarshal(raw, &rule); err != nil {
		log.Fatalf("hermex-admin: create-dlp-rule: invalid JSON: %v", err)
	}
	id, err := c.dir.CreateDLPRule(rule)
	if err != nil {
		log.Fatalf("hermex-admin: create-dlp-rule: %v", err)
	}
	outf("dlp rule %d created\n", id)
}

func runUpdateDLPRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-dlp-rule")
	cur, found, err := c.dir.GetDLPRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-dlp-rule: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-dlp-rule: rule %d not found", id)
	}
	raw := readJSONArg(c.args[2], "update-dlp-rule")
	if err := json.Unmarshal(raw, &cur); err != nil {
		log.Fatalf("hermex-admin: update-dlp-rule: invalid JSON: %v", err)
	}
	cur.ID = id
	updated, err := c.dir.UpdateDLPRule(cur)
	if err != nil {
		log.Fatalf("hermex-admin: update-dlp-rule: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-dlp-rule: rule %d not found", id)
	}
	outf("dlp rule %d updated\n", id)
}

func runDeleteDLPRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-dlp-rule")
	deleted, err := c.dir.DeleteDLPRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-dlp-rule: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-dlp-rule: rule %d not found", id)
	}
	outf("dlp rule %d deleted\n", id)
}

type cliDLPDomainResolver struct {
	dir *directory.SQLDirectory
}

func (r cliDLPDomainResolver) ResolveDomain(domain string) (int64, int64, bool, error) {
	return r.dir.DomainScope(domain)
}

func runTestDLPRules(c *cmdContext) {
	sender := strings.TrimSpace(c.args[1])
	rcpts := strings.Split(c.args[2], ",")
	subject := c.args[3]
	bodyArg := c.args[4]
	raw := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		sender, strings.Join(rcpts, ", "), subject, bodyArg))
	if path, isFile := strings.CutPrefix(bodyArg, "@"); isFile {
		// #nosec G304 -- operator CLI @file argument
		b, err := os.ReadFile(path)
		if err != nil {
			log.Fatalf("hermex-admin: test-dlp: read file %s: %v", path, err)
		}
		raw = b
	}
	rules, err := c.dir.ListActiveDLPRules()
	if err != nil {
		log.Fatalf("hermex-admin: test-dlp: %v", err)
	}
	res, err := dlp.Evaluate(rules, dlp.EvalInput{
		Sender:     sender,
		Recipients: rcpts,
		Raw:        raw,
		Resolver:   cliDLPDomainResolver{dir: c.dir},
	})
	if err != nil {
		log.Fatalf("hermex-admin: test-dlp: %v", err)
	}
	printCLIJSON(res)
}

func runListDLPIncidents(c *cmdContext) {
	action, limit := parseDLPIncidentArgs(c.args[1:])
	items, err := c.dir.ListDLPIncidents(action, true, nil, nil, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-dlp-incidents: %v", err)
	}
	if len(items) == 0 {
		outln("no DLP incidents recorded")
		return
	}
	outf("%-6s %-10s %-10s %-26s %-26s %s\n", "ID", "ACTION", "DIR", "SENDER", "RULE", "MATCHES")
	for i := range items {
		inc := items[i]
		outf("%-6d %-10s %-10s %-26s %-26s %d\n", inc.ID, inc.Action, inc.Direction, inc.Sender, inc.RuleName, inc.TotalMatches)
	}
}

func parseDLPIncidentArgs(extra []string) (string, int) {
	action := ""
	limit := 100
	if len(extra) > 0 {
		if n, err := strconv.Atoi(strings.TrimSpace(extra[0])); err == nil && n > 0 {
			limit = n
		} else {
			action = strings.ToLower(strings.TrimSpace(extra[0]))
		}
	}
	if len(extra) > 1 {
		n, err := strconv.Atoi(strings.TrimSpace(extra[1]))
		if err != nil || n <= 0 {
			log.Fatalf("hermex-admin: list-dlp-incidents: invalid limit %q", extra[1])
		}
		limit = n
	}
	return action, limit
}

func runShowDLPIncident(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-dlp-incident")
	inc, ok, err := c.dir.GetDLPIncident(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-dlp-incident: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-dlp-incident: incident %d not found", id)
	}
	printCLIJSON(inc)
}

func runPurgeDLPIncidents(c *cmdContext) {
	days, err := strconv.Atoi(strings.TrimSpace(c.args[1]))
	if err != nil || days <= 0 || days > 3650 {
		log.Fatalf("hermex-admin: purge-dlp-incidents: days must be 1..3650")
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).Unix()
	removed, err := c.dir.PurgeDLPIncidents(cutoff)
	if err != nil {
		log.Fatalf("hermex-admin: purge-dlp-incidents: %v", err)
	}
	outf("purged %d dlp incident(s) older than %d days\n", removed, days)
}
