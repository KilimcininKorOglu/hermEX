package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/worm"
)

var wormCommands = []command{
	{name: "list-worm-targets", args: "[--json]", note: "list WORM compliance archive targets", minArgs: 1, maxArgs: 2, run: runListWORMTargets},
	{
		name:    "create-worm-target",
		args:    "--name=<n> --kind=s3|local_worm [--s3-endpoint=<u>] [--s3-region=<r>] [--s3-bucket=<b>] [--s3-prefix=<p>] [--s3-access-key=<k>] [--s3-secret-key=<s>] [--s3-path-style] [--local-path=<p>] [--allow-internal] [--lock-mode=COMPLIANCE|GOVERNANCE] [--retention-days=<d>] [--tsa-mode=external|self_signed|none] [--tsa-url=<u>] [--tsa-policy-oid=<o>] [--json]",
		note:    "create an S3 Object Lock or local read-only WORM storage target",
		minArgs: 3, maxArgs: 18,
		run: runCreateWORMTarget,
	},
	{name: "delete-worm-target", args: "<id>", note: "delete a WORM target with no active locked records", minArgs: 2, maxArgs: 2, run: runDeleteWORMTarget},
	{name: "test-worm-target", args: "<id>", note: "test Object Lock configuration and RFC 3161 TSA connectivity", minArgs: 2, maxArgs: 2, run: runTestWORMTarget},
	{name: "list-worm-policies", args: "[--json]", note: "list WORM archiving policies", minArgs: 1, maxArgs: 2, run: runListWORMPolicies},
	{
		name:    "create-worm-policy",
		args:    "--name=<n> --target-id=<id> [--scope=global|org|domain] [--scope-id=<id>] [--source=both|journaling|archive] [--journal-scope=all|internal|external] [--filter=<f>] [--lock-mode=COMPLIANCE|GOVERNANCE] [--retention-days=<d>] [--auto-legal-hold] [--json]",
		note:    "create a WORM archiving policy for journaling or Online Archive traffic",
		minArgs: 3, maxArgs: 12,
		run: runCreateWORMPolicy,
	},
	{name: "delete-worm-policy", args: "<id>", note: "delete a WORM archiving policy by ID", minArgs: 2, maxArgs: 2, run: runDeleteWORMPolicy},
	{name: "list-worm-records", args: "[--target-id=<id>] [--source=<s>] [--message-id=<m>] [--limit=<n>] [--json]", note: "list sealed WORM records", minArgs: 1, maxArgs: 6, run: runListWORMRecords},
	{
		name:    "seal-worm-eml",
		args:    "--target-id=<id> --file=<eml> [--policy-id=<id>] [--source=journaling|archive] [--scope=global|org|domain] [--scope-id=<id>] [--legal-hold] [--json]",
		note:    "timestamp and seal an .eml file directly into a WORM target",
		minArgs: 3, maxArgs: 9,
		run: runSealWORMEML,
	},
	{name: "verify-worm-record", args: "<id> [--json]", note: "verify remote SHA-256, Object Lock, and RFC 3161 token", minArgs: 2, maxArgs: 3, run: runVerifyWORMRecord},
	{name: "verify-worm-chain", args: "<target-id> [--json]", note: "verify the SHA-256 hash chain for a target", minArgs: 2, maxArgs: 3, run: runVerifyWORMChain},
	{name: "extend-worm-retention", args: "<id> <unix-ts>", note: "extend retain_until forward on a sealed record", minArgs: 3, maxArgs: 3, run: runExtendWORMRetention},
	{name: "set-worm-legal-hold", args: "<id> <on|off>", note: "set Object Lock legal hold on a sealed record", minArgs: 3, maxArgs: 3, run: runSetWORMLegalHold},
	{name: "flush-worm-queue", args: "[--limit=<n>] [--json]", note: "seal pending WORM queue items immediately", minArgs: 1, maxArgs: 3, run: runFlushWORMQueue},
}

func init() {
	commands = append(commands, wormCommands...)
}

func runListWORMTargets(c *cmdContext) {
	jsonOut := parseOptionalJSONFlag("list-worm-targets", c.args[1:])
	list, err := c.dir.ListWORMTargets()
	if err != nil {
		log.Fatalf("hermex-admin: list-worm-targets: %v", err)
	}
	if jsonOut {
		printWORMJSON(list)
		return
	}
	outf("%-4s %-24s %-11s %-11s %-12s %s\n", "ID", "NAME", "KIND", "LOCK", "TSA", "TEST")
	for i := range list {
		t := list[i]
		outf("%-4d %-24s %-11s %-11s %-12s ok=%t\n", t.ID, t.Name, t.Kind, t.LockMode, t.TSAMode, t.LastTestOK)
	}
}

func runCreateWORMTarget(c *cmdContext) {
	tgt, jsonOut, err := parseWORMTargetFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: create-worm-target: %v", err)
	}
	tgt.CreatedBy = "cli"
	saved, sErr := c.dir.CreateWORMTarget(tgt)
	if sErr != nil {
		log.Fatalf("hermex-admin: create-worm-target: %v", sErr)
	}
	if jsonOut {
		printWORMJSON(saved)
		return
	}
	outf("created worm target #%d (%s)\n", saved.ID, saved.Name)
}

func parseWORMTargetFlags(args []string) (directory.WORMTarget, bool, error) {
	tgt := directory.WORMTarget{Enabled: true, LockMode: directory.WORMLockModeCompliance, DefaultRetentionDays: directory.WORMDefaultRetentionDays, TSAMode: directory.WORMTSAModeExternal}
	jsonOut := false
	for i := range args {
		if args[i] == "--json" {
			jsonOut = true
			continue
		}
		if err := applyWORMTargetFlag(args[i], &tgt); err != nil {
			return tgt, false, err
		}
	}
	tgt = directory.NormalizeWORMTarget(tgt)
	return tgt, jsonOut, directory.ValidateWORMTarget(tgt)
}

func applyWORMTargetFlag(arg string, t *directory.WORMTarget) error {
	switch arg {
	case "--s3-path-style":
		t.S3PathStyle = true
		return nil
	case "--allow-internal":
		t.AllowInternal = true
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--retention-days="); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid --retention-days %q", v)
		}
		t.DefaultRetentionDays = n
		return nil
	}
	pairs := []struct {
		p string
		d *string
	}{
		{"--name=", &t.Name}, {"--kind=", &t.Kind}, {"--s3-endpoint=", &t.S3Endpoint},
		{"--s3-region=", &t.S3Region}, {"--s3-bucket=", &t.S3Bucket}, {"--s3-prefix=", &t.S3Prefix},
		{"--s3-access-key=", &t.S3AccessKey}, {"--s3-secret-key=", &t.S3SecretKey},
		{"--local-path=", &t.LocalPath}, {"--lock-mode=", &t.LockMode},
		{"--tsa-mode=", &t.TSAMode}, {"--tsa-url=", &t.TSAURL}, {"--tsa-policy-oid=", &t.TSAPolicyOID},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].p); ok {
			*pairs[i].d = v
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runDeleteWORMTarget(c *cmdContext) {
	id := mustParsePositiveID("delete-worm-target", c.args[1])
	ok, err := c.dir.DeleteWORMTarget(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-worm-target: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: delete-worm-target: target %d not found", id)
	}
	outf("deleted worm target #%d\n", id)
}

func runTestWORMTarget(c *cmdContext) {
	id := mustParsePositiveID("test-worm-target", c.args[1])
	if err := worm.TestTarget(context.Background(), c.dir, id, time.Now().UTC()); err != nil {
		log.Fatalf("hermex-admin: test-worm-target: %v", err)
	}
	outf("worm target #%d test passed\n", id)
}

func runListWORMPolicies(c *cmdContext) {
	jsonOut := parseOptionalJSONFlag("list-worm-policies", c.args[1:])
	list, err := c.dir.ListWORMPolicies()
	if err != nil {
		log.Fatalf("hermex-admin: list-worm-policies: %v", err)
	}
	if jsonOut {
		printWORMJSON(list)
		return
	}
	outf("%-4s %-24s %-12s %-11s %-11s %s\n", "ID", "NAME", "SCOPE", "SOURCE", "LOCK", "DAYS")
	for i := range list {
		p := list[i]
		outf("%-4d %-24s %-12s %-11s %-11s %d\n", p.ID, p.Name, fmt.Sprintf("%s:%d", p.ScopeType, p.ScopeID), p.SourceType, p.LockMode, p.RetentionDays)
	}
}

func runCreateWORMPolicy(c *cmdContext) {
	pol, jsonOut, err := parseWORMPolicyFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: create-worm-policy: %v", err)
	}
	pol.CreatedBy = "cli"
	saved, sErr := c.dir.CreateWORMPolicy(pol)
	if sErr != nil {
		log.Fatalf("hermex-admin: create-worm-policy: %v", sErr)
	}
	if jsonOut {
		printWORMJSON(saved)
		return
	}
	outf("created worm policy #%d (%s)\n", saved.ID, saved.Name)
}

func parseWORMPolicyFlags(args []string) (directory.WORMPolicy, bool, error) {
	p := directory.WORMPolicy{Enabled: true, ScopeType: directory.RuleScopeGlobal, SourceType: directory.WORMSourceBoth, JournalScope: directory.JournalScopeAll, LockMode: directory.WORMLockModeCompliance, RetentionDays: directory.WORMDefaultRetentionDays}
	jsonOut := false
	for i := range args {
		if args[i] == "--json" {
			jsonOut = true
			continue
		}
		if err := applyWORMPolicyFlag(args[i], &p); err != nil {
			return p, false, err
		}
	}
	p = directory.NormalizeWORMPolicy(p)
	return p, jsonOut, directory.ValidateWORMPolicy(p)
}

func applyWORMPolicyFlag(arg string, p *directory.WORMPolicy) error {
	if arg == "--auto-legal-hold" {
		p.AutoLegalHold = true
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--target-id="); ok {
		return parseInt64Into(v, "--target-id", &p.TargetID)
	}
	if v, ok := strings.CutPrefix(arg, "--scope-id="); ok {
		return parseInt64Into(v, "--scope-id", &p.ScopeID)
	}
	if v, ok := strings.CutPrefix(arg, "--retention-days="); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid --retention-days %q", v)
		}
		p.RetentionDays = n
		return nil
	}
	pairs := []struct {
		p string
		d *string
	}{
		{"--name=", &p.Name}, {"--scope=", &p.ScopeType}, {"--source=", &p.SourceType},
		{"--journal-scope=", &p.JournalScope}, {"--filter=", &p.RecipientFilter}, {"--lock-mode=", &p.LockMode},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].p); ok {
			*pairs[i].d = v
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseInt64Into(raw, flag string, dst *int64) error {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return fmt.Errorf("invalid %s %q", flag, raw)
	}
	*dst = n
	return nil
}

func runDeleteWORMPolicy(c *cmdContext) {
	id := mustParsePositiveID("delete-worm-policy", c.args[1])
	ok, err := c.dir.DeleteWORMPolicy(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-worm-policy: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: delete-worm-policy: policy %d not found", id)
	}
	outf("deleted worm policy #%d\n", id)
}

func runListWORMRecords(c *cmdContext) {
	f, jsonOut, err := parseWORMRecordListFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: list-worm-records: %v", err)
	}
	list, err := c.dir.ListWORMRecords(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-worm-records: %v", err)
	}
	if jsonOut {
		printWORMJSON(list)
		return
	}
	outf("%-4s %-11s %-14s %-11s %-11s %s\n", "ID", "SOURCE", "SHA256", "LOCK", "TSA", "HOLD")
	for i := range list {
		r := list[i]
		outf("%-4d %-11s %.12s   %-11s %-11s %t\n", r.ID, r.SourceType, r.SHA256, r.LockMode, r.TSAMode, r.LegalHold)
	}
}

func parseWORMRecordListFlags(args []string) (directory.WORMRecordFilter, bool, error) {
	f := directory.WORMRecordFilter{Limit: 100}
	jsonOut := false
	for i := range args {
		if args[i] == "--json" {
			jsonOut = true
			continue
		}
		if err := applyWORMRecordListFlag(args[i], &f); err != nil {
			return f, false, err
		}
	}
	return f, jsonOut, nil
}

func applyWORMRecordListFlag(arg string, f *directory.WORMRecordFilter) error {
	if v, ok := strings.CutPrefix(arg, "--target-id="); ok {
		return parseInt64Into(v, "--target-id", &f.TargetID)
	}
	if v, ok := strings.CutPrefix(arg, "--source="); ok {
		f.SourceType = v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--message-id="); ok {
		f.MessageID = v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--limit="); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			return fmt.Errorf("invalid --limit %q", v)
		}
		f.Limit = n
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runSealWORMEML(c *cmdContext) {
	item, filePath, jsonOut, err := parseWORMSealFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: seal-worm-eml: %v", err)
	}
	raw, rErr := os.ReadFile(filePath) // #nosec G304 -- operator-supplied CLI .eml path
	if rErr != nil {
		log.Fatalf("hermex-admin: seal-worm-eml: %v", rErr)
	}
	item.RawEML = raw
	rec, sErr := worm.SealItem(context.Background(), c.dir, item, time.Now().UTC())
	if sErr != nil {
		log.Fatalf("hermex-admin: seal-worm-eml: %v", sErr)
	}
	if jsonOut {
		printWORMJSON(rec)
		return
	}
	outf("sealed worm record #%d sha256=%s tsa=%s\n", rec.ID, rec.SHA256, rec.TSAMode)
}

func parseWORMSealFlags(args []string) (directory.WORMQueueItem, string, bool, error) {
	item := directory.WORMQueueItem{SourceType: directory.WORMSourceJournaling, ScopeType: directory.RuleScopeGlobal}
	var filePath string
	jsonOut := false
	for i := range args {
		if args[i] == "--json" {
			jsonOut = true
			continue
		}
		if args[i] == "--legal-hold" {
			item.LegalHold = true
			continue
		}
		if err := applyWORMSealFlag(args[i], &item, &filePath); err != nil {
			return item, "", false, err
		}
	}
	if item.TargetID <= 0 || filePath == "" {
		return item, "", false, fmt.Errorf("--target-id and --file are required")
	}
	return item, filePath, jsonOut, nil
}

func applyWORMSealFlag(arg string, item *directory.WORMQueueItem, filePath *string) error {
	if v, ok := strings.CutPrefix(arg, "--target-id="); ok {
		return parseInt64Into(v, "--target-id", &item.TargetID)
	}
	if v, ok := strings.CutPrefix(arg, "--policy-id="); ok {
		return parseInt64Into(v, "--policy-id", &item.PolicyID)
	}
	if v, ok := strings.CutPrefix(arg, "--scope-id="); ok {
		return parseInt64Into(v, "--scope-id", &item.ScopeID)
	}
	if v, ok := strings.CutPrefix(arg, "--file="); ok {
		*filePath = v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--source="); ok {
		item.SourceType = v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--scope="); ok {
		item.ScopeType = v
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runVerifyWORMRecord(c *cmdContext) {
	id := mustParsePositiveID("verify-worm-record", c.args[1])
	jsonOut := parseOptionalJSONFlag("verify-worm-record", c.args[2:])
	res, err := worm.VerifyRecord(context.Background(), c.dir, id, time.Now().UTC())
	if err != nil {
		log.Fatalf("hermex-admin: verify-worm-record: %v", err)
	}
	if jsonOut {
		printWORMJSON(res)
		return
	}
	outf("record #%d ok=%t hash=%t lock=%t tsa=%t hold=%t\n", res.RecordID, res.OK, res.HashOK, res.LockOK, res.TimestampOK, res.RemoteHold)
}

func runVerifyWORMChain(c *cmdContext) {
	targetID := mustParsePositiveID("verify-worm-chain", c.args[1])
	jsonOut := parseOptionalJSONFlag("verify-worm-chain", c.args[2:])
	check, err := c.dir.VerifyWORMHashChain(targetID)
	if err != nil {
		log.Fatalf("hermex-admin: verify-worm-chain: %v", err)
	}
	if jsonOut {
		printWORMJSON(check)
		return
	}
	outf("target #%d chain ok=%t count=%d broken=%d\n", check.TargetID, check.OK, check.Count, check.BrokenAtID)
}

func runExtendWORMRetention(c *cmdContext) {
	id := mustParsePositiveID("extend-worm-retention", c.args[1])
	until, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || until <= 0 {
		log.Fatalf("hermex-admin: extend-worm-retention: invalid unix timestamp %q", c.args[2])
	}
	if eErr := worm.ExtendRetention(context.Background(), c.dir, id, until); eErr != nil {
		log.Fatalf("hermex-admin: extend-worm-retention: %v", eErr)
	}
	outf("extended record #%d retain_until=%d\n", id, until)
}

func runSetWORMLegalHold(c *cmdContext) {
	id := mustParsePositiveID("set-worm-legal-hold", c.args[1])
	hold, err := parseOnOffBool(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-worm-legal-hold: %v", err)
	}
	if hErr := worm.UpdateLegalHold(context.Background(), c.dir, id, hold); hErr != nil {
		log.Fatalf("hermex-admin: set-worm-legal-hold: %v", hErr)
	}
	outf("set record #%d legal_hold=%t\n", id, hold)
}

func runFlushWORMQueue(c *cmdContext) {
	limit := 50
	jsonOut := false
	for i := 1; i < len(c.args); i++ {
		if c.args[i] == "--json" {
			jsonOut = true
			continue
		}
		if v, ok := strings.CutPrefix(c.args[i], "--limit="); ok {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 200 {
				log.Fatalf("hermex-admin: flush-worm-queue: invalid --limit %q", v)
			}
			limit = n
			continue
		}
		log.Fatalf("hermex-admin: flush-worm-queue: unknown option %q", c.args[i])
	}
	sealed, failed, err := worm.ProcessBatch(context.Background(), c.dir, limit, time.Now().UTC())
	if err != nil {
		log.Fatalf("hermex-admin: flush-worm-queue: %v", err)
	}
	if jsonOut {
		printWORMJSON(map[string]int{"sealed": sealed, "failed": failed})
		return
	}
	outf("flushed worm queue: sealed=%d failed=%d\n", sealed, failed)
}

func printWORMJSON(v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: marshal json: %v", err)
	}
	outln(string(raw))
}
