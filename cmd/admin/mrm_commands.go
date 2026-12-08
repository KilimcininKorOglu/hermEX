package main

import (
	"context"
	"encoding/json"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mrm"
)

var mrmCommands = []command{
	{
		name:    "list-retention-tags",
		note:    "list Exchange MRM retention tags",
		minArgs: 0, maxArgs: 0,
		run: runListRetentionTags,
	},
	{
		name:    "create-retention-tag",
		args:    "<json-or-file>",
		note:    "create a retention tag from inline JSON or @/path/to/tag.json",
		minArgs: 2, maxArgs: 2,
		run: runCreateRetentionTag,
	},
	{
		name:    "update-retention-tag",
		args:    "<id> <json-or-file>",
		note:    "update an existing retention tag from inline JSON or @/path/to/tag.json",
		minArgs: 3, maxArgs: 3,
		run: runUpdateRetentionTag,
	},
	{
		name:    "delete-retention-tag",
		args:    "<id>",
		note:    "delete a retention tag by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteRetentionTag,
	},
	{
		name:    "list-retention-policies",
		note:    "list MRM retention policies",
		minArgs: 0, maxArgs: 0,
		run: runListRetentionPolicies,
	},
	{
		name:    "show-retention-policy",
		args:    "<id>",
		note:    "print one retention policy as JSON",
		minArgs: 2, maxArgs: 2,
		run: runShowRetentionPolicy,
	},
	{
		name:    "create-retention-policy",
		args:    "<json-or-file>",
		note:    "create a retention policy from inline JSON or @/path/to/policy.json",
		minArgs: 2, maxArgs: 2,
		run: runCreateRetentionPolicy,
	},
	{
		name:    "update-retention-policy",
		args:    "<id> <json-or-file>",
		note:    "update a retention policy from inline JSON or @/path/to/policy.json",
		minArgs: 3, maxArgs: 3,
		run: runUpdateRetentionPolicy,
	},
	{
		name:    "delete-retention-policy",
		args:    "<id>",
		note:    "delete a retention policy by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteRetentionPolicy,
	},
	{
		name:    "set-domain-retention-policy",
		args:    "<domain> <policy-id|none>",
		note:    "assign or clear the default retention policy for a domain",
		minArgs: 3, maxArgs: 3,
		run: runSetDomainRetentionPolicy,
	},
	{
		name:    "show-user-retention",
		args:    "<email>",
		note:    "show a user's assigned/effective MRM retention policy and hold status",
		minArgs: 2, maxArgs: 2,
		run: runShowUserRetention,
	},
	{
		name:    "set-user-retention",
		args:    "<email> [--policy=ID|inherit] [--hold=on|off] [--comment=TEXT]",
		note:    "set user retention policy override and/or Retention Hold",
		minArgs: 2, maxArgs: 5,
		run: runSetUserRetention,
	},
	{
		name:    "show-user-archive",
		args:    "<email>",
		note:    "show a user's In-Place Online Archive status and usage",
		minArgs: 2, maxArgs: 2,
		run: runShowUserArchive,
	},
	{
		name:    "enable-user-archive",
		args:    "<email> [--name=NAME] [--quota-kb=N]",
		note:    "enable and provision Online Archive mailbox for a user",
		minArgs: 2, maxArgs: 4,
		run: runEnableUserArchive,
	},
	{
		name:    "disable-user-archive",
		args:    "<email>",
		note:    "soft-disable a user's Online Archive while preserving stored data",
		minArgs: 2, maxArgs: 2,
		run: runDisableUserArchive,
	},
	{
		name:    "update-user-archive",
		args:    "<email> [--name=NAME] [--quota-kb=N]",
		note:    "update Online Archive display name or quota",
		minArgs: 2, maxArgs: 4,
		run: runUpdateUserArchive,
	},
	{
		name:    "purge-user-archive",
		args:    "<email>",
		note:    "permanently purge a user's Online Archive store (blocked under Litigation Hold)",
		minArgs: 2, maxArgs: 2,
		run: runPurgeUserArchive,
	},
	{
		name:    "mrm-settings",
		args:    "[--enabled=on|off] [--interval=MIN] [--batch=N] [--dry-run=on|off]",
		note:    "show or update Managed Folder Assistant settings",
		minArgs: 1, maxArgs: 5,
		run: runMRMSettings,
	},
	{
		name:    "mrm-run",
		args:    "[--dry-run]",
		note:    "run Managed Folder Assistant pass now on local mailboxes",
		minArgs: 1, maxArgs: 2,
		run: runMRMNow,
	},
	{
		name:    "list-mrm-runs",
		args:    "[limit]",
		note:    "list recent Managed Folder Assistant run records",
		minArgs: 1, maxArgs: 2,
		run: runListMRMRuns,
	},
}

func init() {
	commands = append(commands, mrmCommands...)
}

func runListRetentionTags(c *cmdContext) {
	tags, err := c.dir.ListRetentionTags()
	if err != nil {
		log.Fatalf("hermex-admin: list-retention-tags: %v", err)
	}
	printCLIJSON(tags)
}

func runCreateRetentionTag(c *cmdContext) {
	raw := readJSONArg(c.args[1], "create-retention-tag")
	var tag directory.RetentionTag
	if err := json.Unmarshal(raw, &tag); err != nil {
		log.Fatalf("hermex-admin: create-retention-tag: invalid JSON: %v", err)
	}
	id, err := c.dir.CreateRetentionTag(tag)
	if err != nil {
		log.Fatalf("hermex-admin: create-retention-tag: %v", err)
	}
	outf("retention tag %d created\n", id)
}

func runUpdateRetentionTag(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-retention-tag")
	cur, found, err := c.dir.GetRetentionTag(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-retention-tag: tag %d not found (%v)", id, err)
	}
	raw := readJSONArg(c.args[2], "update-retention-tag")
	if err := json.Unmarshal(raw, &cur); err != nil {
		log.Fatalf("hermex-admin: update-retention-tag: invalid JSON: %v", err)
	}
	cur.ID = id
	if ok, uErr := c.dir.UpdateRetentionTag(cur); uErr != nil || !ok {
		log.Fatalf("hermex-admin: update-retention-tag: %v", uErr)
	}
	outf("retention tag %d updated\n", id)
}

func runDeleteRetentionTag(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-retention-tag")
	ok, err := c.dir.DeleteRetentionTag(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: delete-retention-tag: %v", err)
	}
	outf("retention tag %d deleted\n", id)
}

func runListRetentionPolicies(c *cmdContext) {
	policies, err := c.dir.ListRetentionPolicies()
	if err != nil {
		log.Fatalf("hermex-admin: list-retention-policies: %v", err)
	}
	printCLIJSON(policies)
}

func runShowRetentionPolicy(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-retention-policy")
	pol, found, err := c.dir.GetRetentionPolicy(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: show-retention-policy: policy %d not found (%v)", id, err)
	}
	printCLIJSON(pol)
}

func runCreateRetentionPolicy(c *cmdContext) {
	raw := readJSONArg(c.args[1], "create-retention-policy")
	var pol directory.RetentionPolicy
	if err := json.Unmarshal(raw, &pol); err != nil {
		log.Fatalf("hermex-admin: create-retention-policy: invalid JSON: %v", err)
	}
	id, err := c.dir.CreateRetentionPolicy(pol)
	if err != nil {
		log.Fatalf("hermex-admin: create-retention-policy: %v", err)
	}
	outf("retention policy %d created\n", id)
}

func runUpdateRetentionPolicy(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-retention-policy")
	cur, found, err := c.dir.GetRetentionPolicy(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-retention-policy: policy %d not found (%v)", id, err)
	}
	raw := readJSONArg(c.args[2], "update-retention-policy")
	if err := json.Unmarshal(raw, &cur); err != nil {
		log.Fatalf("hermex-admin: update-retention-policy: invalid JSON: %v", err)
	}
	cur.ID = id
	if ok, uErr := c.dir.UpdateRetentionPolicy(cur); uErr != nil || !ok {
		log.Fatalf("hermex-admin: update-retention-policy: %v", uErr)
	}
	outf("retention policy %d updated\n", id)
}

func runDeleteRetentionPolicy(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-retention-policy")
	ok, err := c.dir.DeleteRetentionPolicy(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: delete-retention-policy: %v", err)
	}
	outf("retention policy %d deleted\n", id)
}

func runSetDomainRetentionPolicy(c *cmdContext) {
	domains, err := c.dir.ListDomains()
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-retention-policy: %v", err)
	}
	var domID int64
	for _, d := range domains {
		if strings.EqualFold(d.Name, c.args[1]) || strconv.FormatInt(d.ID, 10) == c.args[1] {
			domID = d.ID
			break
		}
	}
	if domID == 0 {
		log.Fatalf("hermex-admin: set-domain-retention-policy: domain %s not found", c.args[1])
	}
	var pidPtr *int64
	if !strings.EqualFold(c.args[2], "none") && c.args[2] != "0" {
		id := parseCLIID(c.args[2], "set-domain-retention-policy")
		pidPtr = &id
	}
	if ok, sErr := c.dir.SetDomainDefaultRetentionPolicy(domID, pidPtr); sErr != nil || !ok {
		log.Fatalf("hermex-admin: set-domain-retention-policy: %v", sErr)
	}
	outln("domain retention policy updated")
}

func runShowUserRetention(c *cmdContext) {
	st, found, err := c.dir.GetUserRetentionState(c.args[1])
	if err != nil || !found {
		log.Fatalf("hermex-admin: show-user-retention: user %s not found (%v)", c.args[1], err)
	}
	printCLIJSON(st)
}

func parseUserRetentionFlags(args []string, cur directory.UserRetentionState) (pidPtr *int64, hold bool, comment string) {
	if cur.PolicyID > 0 {
		v := cur.PolicyID
		pidPtr = &v
	}
	hold = cur.RetentionHold
	comment = cur.HoldComment
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "--policy="):
			pidPtr = parseRetentionPolicyFlag(strings.TrimPrefix(arg, "--policy="))
		case strings.HasPrefix(arg, "--hold="):
			hold = parseBoolOption(strings.TrimPrefix(arg, "--hold="))
		case strings.HasPrefix(arg, "--comment="):
			comment = strings.TrimPrefix(arg, "--comment=")
		}
	}
	return pidPtr, hold, comment
}

func parseRetentionPolicyFlag(val string) *int64 {
	if strings.EqualFold(val, "inherit") || val == "0" || val == "" {
		return nil
	}
	id := parseCLIID(val, "set-user-retention")
	return &id
}

func runSetUserRetention(c *cmdContext) {
	email := c.args[1]
	cur, found, err := c.dir.GetUserRetentionState(email)
	if err != nil || !found {
		log.Fatalf("hermex-admin: set-user-retention: user %s not found (%v)", email, err)
	}
	pidPtr, hold, comment := parseUserRetentionFlags(c.args[2:], cur)
	if ok, sErr := c.dir.SetUserRetention(email, pidPtr, hold, comment); sErr != nil || !ok {
		log.Fatalf("hermex-admin: set-user-retention: %v", sErr)
	}
	outln("user retention updated")
}

func runShowUserArchive(c *cmdContext) {
	st, found, err := c.dir.GetUserArchiveStatus(c.args[1])
	if err != nil || !found {
		log.Fatalf("hermex-admin: show-user-archive: user %s not found (%v)", c.args[1], err)
	}
	printCLIJSON(st)
}

func parseArchiveFlags(args []string) (name string, quotaKB *int64) {
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "--name="):
			name = strings.TrimPrefix(arg, "--name=")
		case strings.HasPrefix(arg, "--quota-kb="):
			v, err := strconv.ParseInt(strings.TrimPrefix(arg, "--quota-kb="), 10, 64)
			if err != nil || v < 0 {
				log.Fatalf("hermex-admin: invalid --quota-kb value %q", arg)
			}
			quotaKB = &v
		}
	}
	return name, quotaKB
}

func runEnableUserArchive(c *cmdContext) {
	email := c.args[1]
	name, quotaKB := parseArchiveFlags(c.args[2:])
	st, err := c.dir.EnableUserArchive(email, c.cfg.ArchiveMaildirFor(email), name, quotaKB)
	if err != nil {
		log.Fatalf("hermex-admin: enable-user-archive: %v", err)
	}
	printCLIJSON(st)
}

func runDisableUserArchive(c *cmdContext) {
	ok, err := c.dir.DisableUserArchive(c.args[1])
	if err != nil || !ok {
		log.Fatalf("hermex-admin: disable-user-archive: %v", err)
	}
	outln("archive disabled")
}

func runUpdateUserArchive(c *cmdContext) {
	name, quotaKB := parseArchiveFlags(c.args[2:])
	ok, err := c.dir.UpdateUserArchive(c.args[1], name, quotaKB)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: update-user-archive: %v", err)
	}
	outln("archive updated")
}

func runPurgeUserArchive(c *cmdContext) {
	ok, err := c.dir.PurgeUserArchive(c.args[1])
	if err != nil || !ok {
		log.Fatalf("hermex-admin: purge-user-archive: %v", err)
	}
	outln("archive purged")
}

func runMRMSettings(c *cmdContext) {
	cur, found, err := c.dir.GetMRMSettings()
	if err != nil {
		log.Fatalf("hermex-admin: mrm-settings: %v", err)
	}
	if !found {
		cur = directory.MRMSettings{
			Enabled:         true,
			IntervalMinutes: directory.DefaultMRMIntervalMinutes,
			BatchSize:       directory.DefaultMRMBatchSize,
		}
	}
	if len(c.args) == 1 {
		printCLIJSON(cur)
		return
	}
	applyMRMSettingFlags(&cur, c.args[1:])
	if err := c.dir.SetMRMSettings(cur); err != nil {
		log.Fatalf("hermex-admin: mrm-settings: %v", err)
	}
	outln("MRM settings updated")
}

func applyMRMSettingFlags(cur *directory.MRMSettings, args []string) {
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "--enabled="):
			cur.Enabled = parseBoolOption(strings.TrimPrefix(arg, "--enabled="))
		case strings.HasPrefix(arg, "--dry-run="):
			cur.DryRun = parseBoolOption(strings.TrimPrefix(arg, "--dry-run="))
		case strings.HasPrefix(arg, "--interval="):
			v, err := strconv.Atoi(strings.TrimPrefix(arg, "--interval="))
			if err != nil {
				log.Fatalf("hermex-admin: mrm-settings: invalid --interval: %v", err)
			}
			cur.IntervalMinutes = v
		case strings.HasPrefix(arg, "--batch="):
			v, err := strconv.Atoi(strings.TrimPrefix(arg, "--batch="))
			if err != nil {
				log.Fatalf("hermex-admin: mrm-settings: invalid --batch: %v", err)
			}
			cur.BatchSize = v
		}
	}
}

func runMRMNow(c *cmdContext) {
	var dryPtr *bool
	if len(c.args) > 1 && c.args[1] == "--dry-run" {
		v := true
		dryPtr = &v
	}
	run, err := mrm.NewRunner(c.dir, c.cfg.NodeIDValue(), nil).RunOnce(context.Background(), "manual", "cli", dryPtr)
	if err != nil {
		log.Fatalf("hermex-admin: mrm-run: %v", err)
	}
	printCLIJSON(run)
}

func runListMRMRuns(c *cmdContext) {
	limit := 20
	if len(c.args) > 1 {
		parsed, err := strconv.Atoi(c.args[1])
		if err != nil || parsed <= 0 {
			log.Fatalf("hermex-admin: list-mrm-runs: invalid limit %q", c.args[1])
		}
		limit = parsed
	}
	runs, err := c.dir.ListMRMRuns(limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-mrm-runs: %v", err)
	}
	printCLIJSON(runs)
}

func parseBoolOption(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	return low == "1" || low == "true" || low == "on" || low == "yes"
}
