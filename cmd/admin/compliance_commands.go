package main

import (
	"encoding/json"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

var complianceCommands = []command{
	{
		name:    "list-journal-rules",
		args:    "[scope-type] [scope-id]",
		note:    "list MS-XJRNL compliance journal rules, optionally filtered by scope",
		minArgs: 1, maxArgs: 3,
		run: runListJournalRules,
	},
	{
		name:    "show-journal-rule",
		args:    "<id>",
		note:    "print one journal rule as JSON",
		minArgs: 2, maxArgs: 2,
		run: runShowJournalRule,
	},
	{
		name:    "create-journal-rule",
		args:    "<json-or-file>",
		note:    "create a compliance journal rule from inline JSON or @/path/to/rule.json",
		minArgs: 2, maxArgs: 2,
		run: runCreateJournalRule,
	},
	{
		name:    "update-journal-rule",
		args:    "<id> <json-or-file>",
		note:    "update a compliance journal rule from inline JSON or @/path/to/rule.json",
		minArgs: 3, maxArgs: 3,
		run: runUpdateJournalRule,
	},
	{
		name:    "delete-journal-rule",
		args:    "<id>",
		note:    "delete a compliance journal rule by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteJournalRule,
	},
	{
		name:    "list-litigation-holds",
		args:    "",
		note:    "list configured litigation holds across users, domains, and organizations",
		minArgs: 0, maxArgs: 0,
		run: runListLitigationHolds,
	},
	{
		name:    "show-litigation-hold",
		args:    "<id>",
		note:    "print one litigation hold record as JSON",
		minArgs: 2, maxArgs: 2,
		run: runShowLitigationHold,
	},
	{
		name:    "create-litigation-hold",
		args:    "<target-type> <target-label> [reason]",
		note:    "place a litigation hold on user, domain, or org",
		minArgs: 3, maxArgs: 4,
		run: runCreateLitigationHold,
	},
	{
		name:    "update-litigation-hold",
		args:    "<id> <json-or-file>",
		note:    "update a litigation hold's enabled flag, reason, or expires_at",
		minArgs: 3, maxArgs: 3,
		run: runUpdateLitigationHold,
	},
	{
		name:    "delete-litigation-hold",
		args:    "<id>",
		note:    "remove a litigation hold record by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteLitigationHold,
	},
	{
		name:    "check-litigation-hold",
		args:    "<email>",
		note:    "check whether a mailbox is currently protected by any active litigation hold",
		minArgs: 2, maxArgs: 2,
		run: runCheckLitigationHold,
	},
	{
		name:    "list-held-items",
		args:    "<email> [limit]",
		note:    "list soft-deleted (Recoverable) and user-purged (Purges) items in a mailbox",
		minArgs: 2, maxArgs: 3,
		run: runListHeldItems,
	},
	{
		name:    "export-held-item",
		args:    "<email> <message-id> [output-file] [--store=primary|archive]",
		note:    "export a held deleted item as raw RFC 5322 .eml to stdout or file",
		minArgs: 3, maxArgs: 5,
		run: runExportHeldItem,
	},
}

func init() {
	commands = append(commands, complianceCommands...)
}

func runListJournalRules(c *cmdContext) {
	rules, err := c.dir.ListJournalRules()
	if err != nil {
		log.Fatalf("hermex-admin: list-journal-rules: %v", err)
	}
	rules = filterCLIJournalRules(rules, c.args[1:])
	if len(rules) == 0 {
		outln("no journal rules configured")
		return
	}
	outf("%-6s %-12s %-10s %-30s %-8s %s\n", "ID", "SCOPE", "TRAFFIC", "ARCHIVE", "STATE", "NAME")
	for i := range rules {
		r := rules[i]
		state := "disabled"
		if r.Enabled {
			state = "enabled"
		}
		outf("%-6d %s:%-8d %-10s %-30s %-8s %s\n", r.ID, r.ScopeType, r.ScopeID, r.JournalScope, r.JournalEmail, state, r.Name)
	}
}

func filterCLIJournalRules(rules []directory.JournalRule, args []string) []directory.JournalRule {
	if len(args) == 0 {
		return rules
	}
	scopeType := strings.ToLower(strings.TrimSpace(args[0]))
	var hasID bool
	var scopeID int64
	if len(args) > 1 {
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			log.Fatalf("hermex-admin: list-journal-rules: invalid scope_id %q", args[1])
		}
		hasID, scopeID = true, id
	}
	var out []directory.JournalRule
	for i := range rules {
		if rules[i].ScopeType == scopeType && (!hasID || rules[i].ScopeID == scopeID) {
			out = append(out, rules[i])
		}
	}
	return out
}

func runShowJournalRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-journal-rule")
	rule, ok, err := c.dir.GetJournalRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-journal-rule: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-journal-rule: rule %d not found", id)
	}
	printCLIJSON(rule)
}

func runCreateJournalRule(c *cmdContext) {
	raw := readJSONArg(c.args[1], "create-journal-rule")
	var rule directory.JournalRule
	if err := json.Unmarshal(raw, &rule); err != nil {
		log.Fatalf("hermex-admin: create-journal-rule: invalid JSON: %v", err)
	}
	id, err := c.dir.CreateJournalRule(rule)
	if err != nil {
		log.Fatalf("hermex-admin: create-journal-rule: %v", err)
	}
	outf("journal rule %d created\n", id)
}

func runUpdateJournalRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-journal-rule")
	cur, found, err := c.dir.GetJournalRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-journal-rule: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-journal-rule: rule %d not found", id)
	}
	raw := readJSONArg(c.args[2], "update-journal-rule")
	if err := json.Unmarshal(raw, &cur); err != nil {
		log.Fatalf("hermex-admin: update-journal-rule: invalid JSON: %v", err)
	}
	cur.ID = id
	updated, err := c.dir.UpdateJournalRule(cur)
	if err != nil {
		log.Fatalf("hermex-admin: update-journal-rule: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-journal-rule: rule %d not found", id)
	}
	outf("journal rule %d updated\n", id)
}

func runDeleteJournalRule(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-journal-rule")
	deleted, err := c.dir.DeleteJournalRule(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-journal-rule: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-journal-rule: rule %d not found", id)
	}
	outf("journal rule %d deleted\n", id)
}

func runListLitigationHolds(c *cmdContext) {
	holds, err := c.dir.ListLitigationHolds()
	if err != nil {
		log.Fatalf("hermex-admin: list-litigation-holds: %v", err)
	}
	if len(holds) == 0 {
		outln("no litigation holds configured")
		return
	}
	outf("%-6s %-8s %-30s %-8s %s\n", "ID", "TYPE", "TARGET", "STATE", "REASON")
	for i := range holds {
		h := holds[i]
		state := "disabled"
		if h.Enabled {
			state = "active"
		}
		outf("%-6d %-8s %-30s %-8s %s\n", h.ID, h.TargetType, h.TargetLabel, state, h.Reason)
	}
}

func runShowLitigationHold(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-litigation-hold")
	hold, ok, err := c.dir.GetLitigationHold(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-litigation-hold: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-litigation-hold: hold %d not found", id)
	}
	printCLIJSON(hold)
}

func runCreateLitigationHold(c *cmdContext) {
	reason := ""
	if len(c.args) > 3 {
		reason = strings.TrimSpace(c.args[3])
	}
	id, err := c.dir.CreateLitigationHold(directory.LitigationHold{
		TargetType:  c.args[1],
		TargetLabel: c.args[2],
		Enabled:     true,
		Reason:      reason,
		CreatedBy:   "cli",
	})
	if err != nil {
		log.Fatalf("hermex-admin: create-litigation-hold: %v", err)
	}
	outf("litigation hold %d created\n", id)
}

func runUpdateLitigationHold(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-litigation-hold")
	cur, found, err := c.dir.GetLitigationHold(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-litigation-hold: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-litigation-hold: hold %d not found", id)
	}
	raw := readJSONArg(c.args[2], "update-litigation-hold")
	if err := json.Unmarshal(raw, &cur); err != nil {
		log.Fatalf("hermex-admin: update-litigation-hold: invalid JSON: %v", err)
	}
	cur.ID = id
	updated, err := c.dir.UpdateLitigationHold(cur)
	if err != nil {
		log.Fatalf("hermex-admin: update-litigation-hold: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-litigation-hold: hold %d not found", id)
	}
	outf("litigation hold %d updated\n", id)
}

func runDeleteLitigationHold(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-litigation-hold")
	deleted, err := c.dir.DeleteLitigationHold(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-litigation-hold: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-litigation-hold: hold %d not found", id)
	}
	outf("litigation hold %d deleted\n", id)
}

func runCheckLitigationHold(c *cmdContext) {
	email := strings.ToLower(strings.TrimSpace(c.args[1]))
	held, err := c.dir.IsMailboxUnderLitigationHold(email, time.Now())
	if err != nil {
		log.Fatalf("hermex-admin: check-litigation-hold: %v", err)
	}
	if held {
		outf("%s: litigation hold active\n", email)
		return
	}
	outf("%s: no active litigation hold\n", email)
}

func runListHeldItems(c *cmdContext) {
	u, found, err := c.dir.GetUser(c.args[1])
	if err != nil || !found {
		log.Fatalf("hermex-admin: list-held-items: unknown user %s", c.args[1])
	}
	limit := parseHeldLimitArg(c.args[2:])
	items, err := c.mailboxStore().ListHeldItems(u.Maildir, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-held-items: %v", err)
	}
	printHeldItemsTable("primary", items)
	if u.ArchiveMaildir != "" {
		archItems, aErr := c.mailboxStore().ListHeldItems(u.ArchiveMaildir, limit)
		if aErr == nil && len(archItems) > 0 {
			printHeldItemsTable("archive", archItems)
		}
	}
}

func parseHeldLimitArg(extra []string) int {
	if len(extra) == 0 {
		return 200
	}
	parsed, pErr := strconv.Atoi(strings.TrimSpace(extra[0]))
	if pErr != nil || parsed <= 0 {
		log.Fatalf("hermex-admin: list-held-items: invalid limit %q", extra[0])
	}
	return parsed
}

func printHeldItemsTable(storeName string, items []objectstore.HeldItem) {
	if len(items) == 0 {
		outf("no held deleted items found in %s\n", storeName)
		return
	}
	outf("%-8s %-9s %-12s %-25s %s\n", "ID", "STORE", "LAYER", "SENDER", "SUBJECT")
	for i := range items {
		it := items[i]
		layer := "recoverable"
		if it.State == objectstore.DeletedStatePurgedHeld {
			layer = "purges"
		}
		outf("%-8d %-9s %-12s %-25s %s\n", it.MessageID, storeName, layer, it.Sender, it.Subject)
	}
}

func parseExportHeldArgs(args []string, primaryDir, archiveDir string) (maildir, outFile string) {
	maildir = primaryDir
	for _, arg := range args {
		if storeVal, ok := strings.CutPrefix(arg, "--store="); ok {
			if strings.EqualFold(storeVal, "archive") {
				maildir = archiveDir
			}
			continue
		}
		if outFile == "" {
			outFile = arg
		}
	}
	return maildir, outFile
}

func runExportHeldItem(c *cmdContext) {
	u, found, err := c.dir.GetUser(c.args[1])
	if err != nil || !found {
		log.Fatalf("hermex-admin: export-held-item: unknown user %s", c.args[1])
	}
	mid := parseCLIID(c.args[2], "export-held-item")
	maildir, outFile := parseExportHeldArgs(c.args[3:], u.Maildir, u.ArchiveMaildir)
	if maildir == "" {
		log.Fatalf("hermex-admin: export-held-item: requested archive store is not provisioned")
	}
	raw, err := c.mailboxStore().ExportHeldItem(maildir, mid)
	if err != nil {
		log.Fatalf("hermex-admin: export-held-item: %v", err)
	}
	if outFile != "" {
		if wErr := atomicfile.WriteFile(outFile, raw, 0o600); wErr != nil {
			log.Fatalf("hermex-admin: export-held-item: write file: %v", wErr)
		}
		outf("exported message %d to %s (%d bytes)\n", mid, outFile, len(raw))
		return
	}
	outf("%s", raw)
}
