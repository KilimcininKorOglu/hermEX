package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/backup"
	"hermex/internal/directory"
)

var backupControlCommands = []command{
	{
		name:    "backup-targets",
		args:    "<list|create|update|delete|test|objects|delete-object> [args]...",
		note:    "manage off-site/local backup storage targets and inspect remote objects",
		minArgs: 2, maxArgs: 0,
		run: runBackupTargetsCLI,
	},
	{
		name:    "backup-policies",
		args:    "<list|create|update|delete|run> [args]...",
		note:    "manage scheduled backup policies and trigger manual backup runs",
		minArgs: 2, maxArgs: 0,
		run: runBackupPoliciesCLI,
	},
	{
		name:    "backup-runs",
		args:    "<list|show|verify> [args]...",
		note:    "inspect backup execution history and verify remote archives",
		minArgs: 2, maxArgs: 0,
		run: runBackupRunsCLI,
	},
	{
		name:    "backup-download",
		args:    "<target-id> <object-key> <dest-file>",
		note:    "download a remote backup artifact to a local file",
		minArgs: 4, maxArgs: 4,
		run: runBackupDownloadCLI,
	},
	{
		name:    "backup-decrypt",
		args:    "<src-enc> <dest-file> --passphrase=PASS",
		note:    "decrypt an encrypted HERMEXENC1 backup archive locally",
		minArgs: 4, maxArgs: 4,
		run: runBackupDecryptCLI,
	},
	{
		name:    "backup-drills",
		args:    "<list|show|run> [args]...",
		note:    "list, inspect, or run isolated backup restore drills",
		minArgs: 2, maxArgs: 0,
		run: runBackupDrillsCLI,
	},
	{
		name:    "backup-browse",
		args:    "<run-id> [options]...",
		note:    "inspect mailboxes, folders, and mail/PIM items inside a backup run archive",
		minArgs: 2, maxArgs: 0,
		run: runBackupBrowseCLI,
	},
	{
		name:    "backup-restores",
		args:    "<list> [options]...",
		note:    "list item-level and folder restore audit records",
		minArgs: 2, maxArgs: 0,
		run: runBackupRestoresCLI,
	},
}

func init() {
	commands = append(commands, backupControlCommands...)
}

func runBackupTargetsCLI(c *cmdContext) {
	sub := c.args[1]
	rest := c.args[2:]
	switch sub {
	case "list":
		cliListBackupTargets(c)
	case "create":
		cliCreateBackupTarget(c, rest)
	case "update":
		cliUpdateBackupTarget(c, rest)
	case "delete":
		cliDeleteBackupTarget(c, rest)
	case "test":
		cliTestBackupTarget(c, rest)
	case "objects":
		cliListBackupObjects(c, rest)
	case "delete-object":
		cliDeleteBackupObject(c, rest)
	default:
		log.Fatalf("hermex-admin: backup-targets: unknown subcommand %q", sub)
	}
}

func redactCLIBackupTarget(t directory.BackupTarget) directory.BackupTarget {
	t.S3AccessKeySet = t.S3AccessKey != "" || t.S3AccessKeySet
	t.S3SecretKeySet = t.S3SecretKey != "" || t.S3SecretKeySet
	t.SFTPPrivateKeySet = t.SFTPPrivateKey != "" || t.SFTPPrivateKeySet
	t.SFTPPasswordSet = t.SFTPPassword != "" || t.SFTPPasswordSet
	t.EncryptPassphraseSet = t.EncryptPassphrase != "" || t.EncryptPassphraseSet
	t.S3AccessKey = ""
	t.S3SecretKey = ""
	t.SFTPPrivateKey = ""
	t.SFTPPassword = ""
	t.EncryptPassphrase = ""
	return t
}

func cliListBackupTargets(c *cmdContext) {
	list, err := c.dir.ListBackupTargets()
	if err != nil {
		log.Fatalf("hermex-admin: backup-targets list: %v", err)
	}
	for i := range list {
		list[i] = redactCLIBackupTarget(list[i])
	}
	printCLIBackupJSON(list)
}

func cliCreateBackupTarget(c *cmdContext, args []string) {
	t := directory.BackupTarget{Enabled: true, SFTPPort: 22}
	for _, arg := range args {
		if err := applyTargetCLIFlag(arg, &t); err != nil {
			log.Fatalf("hermex-admin: backup-targets create: %v", err)
		}
	}
	if _, err := backup.NewObjectStore(t); err != nil {
		log.Fatalf("hermex-admin: backup-targets create: %v", err)
	}
	id, err := c.dir.CreateBackupTarget(t)
	if err != nil {
		log.Fatalf("hermex-admin: backup-targets create: %v", err)
	}
	created, ok, err := c.dir.GetBackupTarget(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: backup-targets create reload: %v", err)
	}
	printCLIBackupJSON(redactCLIBackupTarget(created))
}

func cliUpdateBackupTarget(c *cmdContext, args []string) {
	if len(args) < 1 {
		log.Fatal("hermex-admin: backup-targets update requires <target-id>")
	}
	id := parseBackupCLIID("backup-targets update", args[0])
	cur, ok, err := c.dir.GetBackupTarget(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: backup-targets update: target %d not found (err=%v)", id, err)
	}
	for _, arg := range args[1:] {
		if err := applyTargetCLIFlag(arg, &cur); err != nil {
			log.Fatalf("hermex-admin: backup-targets update: %v", err)
		}
	}
	if _, err := backup.NewObjectStore(cur); err != nil {
		log.Fatalf("hermex-admin: backup-targets update: %v", err)
	}
	if _, err := c.dir.UpdateBackupTarget(cur); err != nil {
		log.Fatalf("hermex-admin: backup-targets update: %v", err)
	}
	updated, _, err := c.dir.GetBackupTarget(id)
	if err != nil {
		log.Fatalf("hermex-admin: backup-targets update reload: %v", err)
	}
	printCLIBackupJSON(redactCLIBackupTarget(updated))
}

func applyTargetCLIFlag(arg string, t *directory.BackupTarget) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return applyTargetCLIBareFlag(arg, t)
	}
	if setStr, handled := targetStringFieldMap(t)[k]; handled {
		*setStr = strings.TrimSpace(v)
		return nil
	}
	return applyTargetTypedFlag(k, v, t)
}

func targetStringFieldMap(t *directory.BackupTarget) map[string]*string {
	return map[string]*string{
		"--name":               &t.Name,
		"--kind":               &t.Kind,
		"--s3-endpoint":        &t.S3Endpoint,
		"--s3-region":          &t.S3Region,
		"--s3-bucket":          &t.S3Bucket,
		"--s3-prefix":          &t.S3Prefix,
		"--s3-access-key":      &t.S3AccessKey,
		"--s3-secret-key":      &t.S3SecretKey,
		"--s3-sse":             &t.S3SSE,
		"--s3-kms-key":         &t.S3KMSKeyID,
		"--sftp-host":          &t.SFTPHost,
		"--sftp-user":          &t.SFTPUser,
		"--sftp-path":          &t.SFTPPath,
		"--sftp-host-key":      &t.SFTPHostKey,
		"--sftp-private-key":   &t.SFTPPrivateKey,
		"--sftp-password":      &t.SFTPPassword,
		"--local-path":         &t.LocalPath,
		"--encrypt-passphrase": &t.EncryptPassphrase,
	}
}

func applyTargetCLIBareFlag(arg string, t *directory.BackupTarget) error {
	switch arg {
	case "--clear-encrypt-passphrase":
		t.EncryptPassphrase = ""
		t.ClearEncryptPassphrase = true
		return nil
	case "--clear-s3-secret":
		t.S3SecretKey = ""
		t.ClearS3SecretKey = true
		return nil
	case "--clear-sftp-password":
		t.SFTPPassword = ""
		t.ClearSFTPPassword = true
		return nil
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
}

func applyTargetTypedFlag(k, v string, t *directory.BackupTarget) error {
	switch k {
	case "--enabled":
		return parseCLIBoolInto(v, &t.Enabled)
	case "--s3-path-style":
		return parseCLIBoolInto(v, &t.S3PathStyle)
	case "--allow-internal":
		return parseCLIBoolInto(v, &t.AllowInternal)
	case "--encrypt-enabled":
		return parseCLIBoolInto(v, &t.EncryptEnabled)
	case "--sftp-port":
		p, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || p <= 0 {
			return fmt.Errorf("invalid --sftp-port %q", v)
		}
		t.SFTPPort = p
		return nil
	default:
		return fmt.Errorf("unknown option %q", k)
	}
}

func cliDeleteBackupTarget(c *cmdContext, args []string) {
	if len(args) != 1 {
		log.Fatal("hermex-admin: backup-targets delete <target-id>")
	}
	id := parseBackupCLIID("backup-targets delete", args[0])
	ok, err := c.dir.DeleteBackupTarget(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: backup-targets delete: ok=%v err=%v", ok, err)
	}
	printCLIBackupJSON(map[string]any{"deleted": true, "id": id})
}

func cliTestBackupTarget(c *cmdContext, args []string) {
	if len(args) != 1 {
		log.Fatal("hermex-admin: backup-targets test <target-id>")
	}
	id := parseBackupCLIID("backup-targets test", args[0])
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := backup.NewRunner(backup.RunnerDeps{Dir: c.dir}).TestTarget(ctx, id, time.Now().UTC()); err != nil {
		log.Fatalf("hermex-admin: backup-targets test: %v", err)
	}
	printCLIBackupJSON(map[string]any{"ok": true, "id": id})
}

func cliListBackupObjects(c *cmdContext, args []string) {
	if len(args) < 1 || len(args) > 2 {
		log.Fatal("hermex-admin: backup-targets objects <target-id> [--prefix=P]")
	}
	id := parseBackupCLIID("backup-targets objects", args[0])
	prefix := ""
	if len(args) == 2 {
		prefix = strings.TrimPrefix(args[1], "--prefix=")
	}
	st := openCLITargetStore(c.dir, id)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	objs, err := st.List(ctx, prefix)
	if err != nil {
		log.Fatalf("hermex-admin: backup-targets objects: %v", err)
	}
	if objs == nil {
		objs = []backup.RemoteObject{}
	}
	printCLIBackupJSON(objs)
}

func cliDeleteBackupObject(c *cmdContext, args []string) {
	if len(args) != 2 {
		log.Fatal("hermex-admin: backup-targets delete-object <target-id> <object-key>")
	}
	id := parseBackupCLIID("backup-targets delete-object", args[0])
	st := openCLITargetStore(c.dir, id)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := st.Delete(ctx, args[1]); err != nil {
		log.Fatalf("hermex-admin: backup-targets delete-object: %v", err)
	}
	printCLIBackupJSON(map[string]any{"deleted": true, "key": args[1]})
}

func runBackupPoliciesCLI(c *cmdContext) {
	sub := c.args[1]
	rest := c.args[2:]
	switch sub {
	case "list":
		cliListBackupPolicies(c)
	case "create":
		cliCreateBackupPolicy(c, rest)
	case "update":
		cliUpdateBackupPolicy(c, rest)
	case "delete":
		cliDeleteBackupPolicy(c, rest)
	case "run":
		cliRunBackupPolicy(c, rest)
	default:
		log.Fatalf("hermex-admin: backup-policies: unknown subcommand %q", sub)
	}
}

func cliListBackupPolicies(c *cmdContext) {
	list, err := c.dir.ListBackupPolicies()
	if err != nil {
		log.Fatalf("hermex-admin: backup-policies list: %v", err)
	}
	printCLIBackupJSON(list)
}

func cliCreateBackupPolicy(c *cmdContext, args []string) {
	p := directory.BackupPolicy{
		Scope: "full", Compression: "zstd", SchedulePreset: "daily", CronExpr: "0 2 * * *",
		Timezone: "UTC", RetentionMode: "count_days", RetainCount: 14, RetainDays: 30,
		GFSDaily: 7, GFSWeekly: 4, GFSMonthly: 6, Enabled: true,
	}
	for _, arg := range args {
		if err := applyPolicyCLIFlag(arg, &p); err != nil {
			log.Fatalf("hermex-admin: backup-policies create: %v", err)
		}
	}
	finalizePolicyScheduleCLI(&p)
	id, err := c.dir.CreateBackupPolicy(p)
	if err != nil {
		log.Fatalf("hermex-admin: backup-policies create: %v", err)
	}
	created, _, err := c.dir.GetBackupPolicy(id)
	if err != nil {
		log.Fatalf("hermex-admin: backup-policies reload: %v", err)
	}
	printCLIBackupJSON(created)
}

func cliUpdateBackupPolicy(c *cmdContext, args []string) {
	if len(args) < 1 {
		log.Fatal("hermex-admin: backup-policies update <policy-id> [options...]")
	}
	id := parseBackupCLIID("backup-policies update", args[0])
	cur, ok, err := c.dir.GetBackupPolicy(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: backup-policies update: policy %d not found (err=%v)", id, err)
	}
	for _, arg := range args[1:] {
		if err := applyPolicyCLIFlag(arg, &cur); err != nil {
			log.Fatalf("hermex-admin: backup-policies update: %v", err)
		}
	}
	finalizePolicyScheduleCLI(&cur)
	if _, err := c.dir.UpdateBackupPolicy(cur); err != nil {
		log.Fatalf("hermex-admin: backup-policies update: %v", err)
	}
	updated, _, err := c.dir.GetBackupPolicy(id)
	if err != nil {
		log.Fatalf("hermex-admin: backup-policies reload: %v", err)
	}
	printCLIBackupJSON(updated)
}

func finalizePolicyScheduleCLI(p *directory.BackupPolicy) {
	expr, err := backup.ResolveCronExpr(p.SchedulePreset, p.CronExpr)
	if err != nil {
		log.Fatalf("hermex-admin: invalid schedule: %v", err)
	}
	p.CronExpr = expr
	if p.DrillMode == "" {
		p.DrillMode = backup.DrillDisabled
	}
	if !backup.ValidDrillMode(p.DrillMode) {
		log.Fatalf("hermex-admin: invalid --drill-mode %q", p.DrillMode)
	}
	p.DrillNextRunAt = backup.ComputeNextDrillRun(p.DrillMode, time.Now().UTC())
	nextAt, err := backup.ComputeNextRun(*p, time.Now().UTC())
	if err != nil {
		log.Fatalf("hermex-admin: compute next run: %v", err)
	}
	p.NextRunAt = nextAt
}

func applyPolicyCLIFlag(arg string, p *directory.BackupPolicy) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must use --flag=value", arg)
	}
	if ptr, hit := policyStringMap(p)[k]; hit {
		*ptr = strings.TrimSpace(v)
		return nil
	}
	return applyPolicyTypedFlag(k, v, p)
}

func policyStringMap(p *directory.BackupPolicy) map[string]*string {
	return map[string]*string{
		"--name":           &p.Name,
		"--scope":          &p.Scope,
		"--compression":    &p.Compression,
		"--preset":         &p.SchedulePreset,
		"--cron":           &p.CronExpr,
		"--timezone":       &p.Timezone,
		"--retention-mode": &p.RetentionMode,
		"--drill-mode":     &p.DrillMode,
	}
}

func applyPolicyTypedFlag(k, v string, p *directory.BackupPolicy) error {
	if k == "--target-id" {
		id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || id <= 0 {
			return fmt.Errorf("invalid --target-id %q", v)
		}
		p.TargetID = id
		return nil
	}
	if ptr, hit := policyBoolMap(p)[k]; hit {
		return parseCLIBoolInto(v, ptr)
	}
	if ptr, hit := policyIntMap(p)[k]; hit {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return fmt.Errorf("invalid %s %q", k, v)
		}
		*ptr = n
		return nil
	}
	return fmt.Errorf("unknown option %q", k)
}

func policyBoolMap(p *directory.BackupPolicy) map[string]*bool {
	return map[string]*bool{"--include-logs": &p.IncludeLogs, "--enabled": &p.Enabled}
}

func policyIntMap(p *directory.BackupPolicy) map[string]*int {
	return map[string]*int{
		"--retain-count": &p.RetainCount,
		"--retain-days":  &p.RetainDays,
		"--gfs-daily":    &p.GFSDaily,
		"--gfs-weekly":   &p.GFSWeekly,
		"--gfs-monthly":  &p.GFSMonthly,
	}
}

func cliDeleteBackupPolicy(c *cmdContext, args []string) {
	if len(args) != 1 {
		log.Fatal("hermex-admin: backup-policies delete <policy-id>")
	}
	id := parseBackupCLIID("backup-policies delete", args[0])
	ok, err := c.dir.DeleteBackupPolicy(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: backup-policies delete: ok=%v err=%v", ok, err)
	}
	printCLIBackupJSON(map[string]any{"deleted": true, "id": id})
}

func cliRunBackupPolicy(c *cmdContext, args []string) {
	if len(args) != 1 {
		log.Fatal("hermex-admin: backup-policies run <policy-id>")
	}
	id := parseBackupCLIID("backup-policies run", args[0])
	exec := newAdminBackupExecutor(c.dir, c.db, c.cfg, c.router, c.bridge, c.mailboxStore())
	run, err := exec.RunPolicy(context.Background(), id, "manual")
	if err != nil {
		log.Fatalf("hermex-admin: backup-policies run: %v", err)
	}
	printCLIBackupJSON(run)
}

func runBackupRunsCLI(c *cmdContext) {
	sub := c.args[1]
	rest := c.args[2:]
	switch sub {
	case "list":
		cliListBackupRuns(c, rest)
	case "show":
		cliShowBackupRun(c, rest)
	case "verify":
		cliVerifyBackupRun(c, rest)
	default:
		log.Fatalf("hermex-admin: backup-runs: unknown subcommand %q", sub)
	}
}

func cliListBackupRuns(c *cmdContext, args []string) {
	var flt directory.BackupRunFilter
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "--policy-id="):
			flt.PolicyID = parseBackupCLIID("backup-runs list", strings.TrimPrefix(arg, "--policy-id="))
		case strings.HasPrefix(arg, "--status="):
			flt.Status = strings.TrimSpace(strings.TrimPrefix(arg, "--status="))
		case strings.HasPrefix(arg, "--limit="):
			lim, err := strconv.Atoi(strings.TrimPrefix(arg, "--limit="))
			if err != nil || lim <= 0 {
				log.Fatalf("hermex-admin: invalid --limit %q", arg)
			}
			flt.Limit = lim
		default:
			log.Fatalf("hermex-admin: backup-runs list: unknown option %q", arg)
		}
	}
	runs, err := c.dir.ListBackupRuns(flt)
	if err != nil {
		log.Fatalf("hermex-admin: backup-runs list: %v", err)
	}
	printCLIBackupJSON(runs)
}

func cliShowBackupRun(c *cmdContext, args []string) {
	if len(args) != 1 {
		log.Fatal("hermex-admin: backup-runs show <run-id>")
	}
	id := parseBackupCLIID("backup-runs show", args[0])
	r, ok, err := c.dir.GetBackupRun(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: backup-runs show: run %d not found (err=%v)", id, err)
	}
	printCLIBackupJSON(r)
}

func cliVerifyBackupRun(c *cmdContext, args []string) {
	if len(args) != 1 {
		log.Fatal("hermex-admin: backup-runs verify <run-id>")
	}
	id := parseBackupCLIID("backup-runs verify", args[0])
	ok, msg, err := backup.NewRunner(backup.RunnerDeps{Dir: c.dir}).VerifyRun(context.Background(), id, time.Now().UTC())
	if err != nil || !ok {
		log.Fatalf("hermex-admin: backup-runs verify: ok=%v msg=%s err=%v", ok, msg, err)
	}
	printCLIBackupJSON(map[string]any{"ok": true, "id": id})
}

func runBackupDownloadCLI(c *cmdContext) {
	id := parseBackupCLIID("backup-download", c.args[1])
	key := c.args[2]
	dest := c.args[3]
	st := openCLITargetStore(c.dir, id)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := st.GetFile(ctx, key, dest); err != nil {
		log.Fatalf("hermex-admin: backup-download: %v", err)
	}
	outf("downloaded %s to %s\n", key, dest)
}

func runBackupDecryptCLI(c *cmdContext) {
	src := c.args[1]
	dst := c.args[2]
	passFlag := c.args[3]
	if !strings.HasPrefix(passFlag, "--passphrase=") {
		log.Fatal("hermex-admin: backup-decrypt requires --passphrase=VALUE")
	}
	passphrase := strings.TrimPrefix(passFlag, "--passphrase=")
	// #nosec G304 -- operator-supplied local archive path
	in, err := os.Open(src)
	if err != nil {
		log.Fatalf("hermex-admin: backup-decrypt open: %v", err)
	}
	defer closeLogged("decrypt input", in)
	if err := atomicfile.WriteFunc(dst, 0o600, func(w io.Writer) error {
		return backup.DecryptStream(w, in, passphrase)
	}); err != nil {
		log.Fatalf("hermex-admin: backup-decrypt: %v", err)
	}
	outf("decrypted %s to %s\n", src, dst)
}

func openCLITargetStore(dir *directory.SQLDirectory, id int64) backup.ObjectStore {
	t, ok, err := dir.GetBackupTarget(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: target %d not found (err=%v)", id, err)
	}
	st, err := backup.NewObjectStore(t)
	if err != nil {
		log.Fatalf("hermex-admin: open target store: %v", err)
	}
	return st
}

func parseBackupCLIID(op, raw string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: %s: invalid id %q", op, raw)
	}
	return id
}

func parseCLIBoolInto(raw string, dst *bool) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		*dst = true
		return nil
	case "0", "false", "no", "off":
		*dst = false
		return nil
	default:
		return fmt.Errorf("invalid boolean %q", raw)
	}
}

func printCLIBackupJSON(v any) {
	printCLIJSON(v)
}

func runBackupDrillsCLI(c *cmdContext) {
	sub := c.args[1]
	rest := c.args[2:]
	switch sub {
	case "list":
		cliListBackupDrills(c, rest)
	case "show":
		cliShowBackupDrill(c, rest)
	case "run":
		cliRunBackupDrill(c, rest)
	default:
		log.Fatalf("hermex-admin: backup-drills: unknown subcommand %q", sub)
	}
}

func cliListBackupDrills(c *cmdContext, args []string) {
	var flt directory.BackupDrillFilter
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "--policy-id="):
			flt.PolicyID = parseBackupCLIID("backup-drills list", strings.TrimPrefix(arg, "--policy-id="))
		case strings.HasPrefix(arg, "--run-id="):
			flt.RunID = parseBackupCLIID("backup-drills list", strings.TrimPrefix(arg, "--run-id="))
		case strings.HasPrefix(arg, "--status="):
			flt.Status = strings.TrimSpace(strings.TrimPrefix(arg, "--status="))
		case strings.HasPrefix(arg, "--limit="):
			lim, err := strconv.Atoi(strings.TrimPrefix(arg, "--limit="))
			if err != nil || lim <= 0 {
				log.Fatalf("hermex-admin: invalid --limit %q", arg)
			}
			flt.Limit = lim
		default:
			log.Fatalf("hermex-admin: backup-drills list: unknown option %q", arg)
		}
	}
	drills, err := c.dir.ListBackupRestoreDrills(flt)
	if err != nil {
		log.Fatalf("hermex-admin: backup-drills list: %v", err)
	}
	printCLIBackupJSON(drills)
}

func cliShowBackupDrill(c *cmdContext, args []string) {
	if len(args) != 1 {
		log.Fatal("hermex-admin: backup-drills show <drill-id>")
	}
	id := parseBackupCLIID("backup-drills show", args[0])
	dr, ok, err := c.dir.GetBackupRestoreDrill(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: backup-drills show: drill %d not found (err=%v)", id, err)
	}
	printCLIBackupJSON(dr)
}

func cliRunBackupDrill(c *cmdContext, args []string) {
	if len(args) != 1 {
		log.Fatal("hermex-admin: backup-drills run <run-id>")
	}
	id := parseBackupCLIID("backup-drills run", args[0])
	exec := newAdminBackupExecutor(c.dir, c.db, c.cfg, c.router, c.bridge, c.mailboxStore())
	dr, err := exec.RunRestoreDrill(context.Background(), id, "manual")
	if err != nil {
		log.Fatalf("hermex-admin: backup-drills run: %v (status=%s)", err, dr.Status)
	}
	printCLIBackupJSON(dr)
}

func runBackupBrowseCLI(c *cmdContext) {
	runID := parseBackupCLIID("backup-browse", c.args[1])
	var mailbox, kind, query string
	var folderID int64
	limit := 100
	for _, arg := range c.args[2:] {
		if err := applyBrowseCLIFlag(arg, &mailbox, &kind, &query, &folderID, &limit); err != nil {
			log.Fatalf("hermex-admin: backup-browse: %v", err)
		}
	}
	exec := newAdminBackupExecutor(c.dir, c.db, c.cfg, c.router, c.bridge, c.mailboxStore())
	if mailbox == "" {
		mbs, err := exec.InspectRunMailboxes(context.Background(), runID)
		if err != nil {
			log.Fatalf("hermex-admin: backup-browse mailboxes: %v", err)
		}
		printCLIBackupJSON(mbs)
		return
	}
	res, err := exec.BrowseRunMailbox(context.Background(), runID, mailbox, folderID, kind, query, limit)
	if err != nil {
		log.Fatalf("hermex-admin: backup-browse: %v", err)
	}
	printCLIBackupJSON(res)
}

func applyBrowseCLIFlag(arg string, mailbox, kind, query *string, folderID *int64, limit *int) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must use --flag=value", arg)
	}
	if ptr, hit := map[string]*string{"--mailbox": mailbox, "--kind": kind, "--q": query}[k]; hit {
		*ptr = strings.TrimSpace(v)
		return nil
	}
	return applyBrowseCLIIntFlag(k, v, folderID, limit)
}

func applyBrowseCLIIntFlag(k, v string, folderID *int64, limit *int) error {
	switch k {
	case "--folder-id":
		id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || id < 0 {
			return fmt.Errorf("invalid --folder-id %q", v)
		}
		*folderID = id
		return nil
	case "--limit":
		l, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || l <= 0 || l > 500 {
			return fmt.Errorf("invalid --limit %q", v)
		}
		*limit = l
		return nil
	default:
		return fmt.Errorf("unknown option %q", k)
	}
}

func runBackupRestoresCLI(c *cmdContext) {
	if c.args[1] != "list" {
		log.Fatalf("hermex-admin: backup-restores: unknown subcommand %q", c.args[1])
	}
	var flt directory.BackupItemRestoreFilter
	for _, arg := range c.args[2:] {
		switch {
		case strings.HasPrefix(arg, "--run-id="):
			flt.RunID = parseBackupCLIID("backup-restores list", strings.TrimPrefix(arg, "--run-id="))
		case strings.HasPrefix(arg, "--target="):
			flt.TargetMailbox = strings.TrimSpace(strings.TrimPrefix(arg, "--target="))
		case strings.HasPrefix(arg, "--limit="):
			lim, err := strconv.Atoi(strings.TrimPrefix(arg, "--limit="))
			if err != nil || lim <= 0 {
				log.Fatalf("hermex-admin: invalid --limit %q", arg)
			}
			flt.Limit = lim
		default:
			log.Fatalf("hermex-admin: backup-restores list: unknown option %q", arg)
		}
	}
	rows, err := c.dir.ListBackupItemRestores(flt)
	if err != nil {
		log.Fatalf("hermex-admin: backup-restores list: %v", err)
	}
	printCLIBackupJSON(rows)
}
