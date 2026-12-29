package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/atomicfile"
	"hermex/internal/contactio"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/mbox"
	"hermex/internal/migrateops"
	"hermex/internal/objectstore"
	"hermex/internal/oxmsg"
	"hermex/internal/podbridge"
	"hermex/internal/pst"
)

var migrationCommands = []command{
	{
		name:    "start-imap-migration",
		args:    "--email=<addr> --host=<host> --user=<u> --password=<p> [options]...",
		note:    "queue a one-shot imapsync-style IMAP mailbox migration job",
		minArgs: 5, maxArgs: 0,
		run: runStartIMAPMigration,
	},
	{
		name:    "list-migrations",
		args:    "[--limit=N]",
		note:    "list background IMAP migration jobs and counters",
		minArgs: 1, maxArgs: 2,
		run: runListMigrations,
	},
	{
		name:    "show-migration",
		args:    "<id>",
		note:    "show one migration job by ID",
		minArgs: 2, maxArgs: 2,
		run: runShowMigration,
	},
	{
		name:    "cancel-migration",
		args:    "<id>",
		note:    "cancel a pending, running, or paused migration job",
		minArgs: 2, maxArgs: 2,
		run: runCancelMigration,
	},
	{
		name:    "resume-migration",
		args:    "<id> [--password=<p>]",
		note:    "resume a paused, failed, or cancelled migration job",
		minArgs: 2, maxArgs: 3,
		run: runResumeMigration,
	},
	{
		name:    "export-mbox",
		args:    "<email> <dest-file> [--folder=<name>]",
		note:    "export a mailbox (or one folder) in RFC 4155 MBOXRD format",
		minArgs: 3, maxArgs: 4,
		run: runExportMBOX,
	},
	{
		name:    "import-mbox",
		args:    "<email> <src-file> [--folder=<name>] [--dry-run] [--skip-dedup]",
		note:    "import messages from an MBOX archive into a mailbox",
		minArgs: 3, maxArgs: 6,
		run: runImportMBOX,
	},
	{
		name:    "export-pst",
		args:    "<email> <dest-file>",
		note:    "export a mailbox in Unicode MS-PST format",
		minArgs: 3, maxArgs: 3,
		run: runExportPST,
	},
	{
		name:    "import-pst",
		args:    "<email> <src-file> [--dry-run] [--skip-dedup]",
		note:    "import mail and PIM items from an ANSI or Unicode MS-PST archive",
		minArgs: 3, maxArgs: 5,
		run: runImportPST,
	},
	{
		name:    "export-msg",
		args:    "<email> <folder> <uid> <dest-file>",
		note:    "export a single message in Outlook MS-OXMSG (.msg) format",
		minArgs: 5, maxArgs: 5,
		run: runExportMSG,
	},
	{
		name:    "import-msg",
		args:    "<email> <src-file> [--folder=<name>] [--dry-run] [--skip-dedup]",
		note:    "import a single Outlook MS-OXMSG (.msg) message into a mailbox",
		minArgs: 3, maxArgs: 6,
		run: runImportMSG,
	},
	{
		name:    "export-contacts",
		args:    "<email> <dest-file> [--format=vcf|csv] [--version=4.0|3.0]",
		note:    "export a mailbox's Contacts folder in vCard (.vcf) or CSV format",
		minArgs: 3, maxArgs: 5,
		run: runExportContacts,
	},
	{
		name:    "import-contacts",
		args:    "<email> <src-file> [--format=vcf|csv] [--duplicate-policy=skip|update|create] [--dry-run]",
		note:    "import vCard (.vcf) or CSV contacts into a mailbox's Contacts folder",
		minArgs: 3, maxArgs: 6,
		run: runImportContacts,
	},
	{
		name:    "bulk-create-users",
		args:    "<csv-file> [--dry-run]",
		note:    "bulk-create users, passwords, quotas, and mailboxes from RFC 4180 CSV",
		minArgs: 2, maxArgs: 3,
		run: runBulkCreateUsers,
	},
	{
		name:    "bulk-create-aliases",
		args:    "<csv-file> [--dry-run]",
		note:    "bulk-create email aliases from RFC 4180 CSV",
		minArgs: 2, maxArgs: 3,
		run: runBulkCreateAliases,
	},
	{
		name:    "set-migration-settings",
		args:    "[--max-upload-mb=N] [--max-concurrent-jobs=N] [--imap-batch-size=N]",
		note:    "get or set global migration upload and worker settings",
		minArgs: 1, maxArgs: 4,
		run: runSetMigrationSettings,
	},
	{
		name:    "move-mailbox",
		args:    "<email> <target-node-id> [--keep-source] [--wait] [--direct]",
		note:    "move a populated mailbox live to another enabled cluster pod",
		minArgs: 3, maxArgs: 6,
		run: runMoveMailbox,
	},
}

func init() {
	commands = append(commands, migrationCommands...)
}

func newCLIFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

type cliBulkDir struct {
	dir    *directory.SQLDirectory
	bridge *podbridge.Client
	store  admin.MailboxStore
}

func (b cliBulkDir) CreateUser(username, password, maildir string) (int64, error) {
	return b.dir.CreateUser(username, password, maildir)
}

func (b cliBulkDir) SetUserProperties(username string, props map[uint32]string) (bool, error) {
	return b.dir.SetUserProperties(username, props)
}

func (b cliBulkDir) RequirePasswordChange(username string, required bool) (bool, error) {
	return b.dir.RequirePasswordChange(username, required)
}

func (b cliBulkDir) CreateAlias(alias, main string) error {
	return b.dir.CreateAlias(alias, main)
}

func (b cliBulkDir) EnsureMailbox(maildir string) error {
	if b.bridge != nil {
		if hs, ok, err := b.dir.HomeserverForMaildir(maildir); err == nil && ok && !b.bridge.IsLocalNode(hs) {
			return b.bridge.ProvisionRemoteMailbox(hs, maildir)
		}
	}
	if err := os.MkdirAll(maildir, 0o700); err != nil {
		return err
	}
	st, err := objectstore.Open(maildir)
	if err != nil {
		return err
	}
	return st.Close()
}

func (b cliBulkDir) SetQuota(maildir string, q objectstore.QuotaLimits) error {
	if err := b.dir.SetUserAllocatedQuotaKBByMaildir(maildir, int64(q.StorageKB)); err != nil {
		return err
	}
	if b.store != nil {
		return b.store.SetQuota(maildir, q)
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return err
	}
	sErr := st.SetQuota(q)
	if cErr := st.Close(); sErr == nil {
		sErr = cErr
	}
	return sErr
}

type cliIMAPJobInput struct {
	email, host, tlsMode, user, pass, authMode string
	endpointID                                 int64
	port                                       int
	verify                                     bool
	accessTok, refreshTok, tokenURL            string
	clientID, clientSec, scopes                string
	syncInterval                               int
	cutoverAt                                  int64
	folder, excludeRaw                         string
	dryRun, skipDedup                          bool
}

func runStartIMAPMigration(c *cmdContext) {
	fs := newCLIFlagSet("start-imap-migration")
	email := fs.String("email", "", "target email")
	endpointID := fs.Int64("endpoint-id", 0, "optional migration endpoint ID")
	host := fs.String("host", "", "source IMAP host")
	port := fs.Int("port", 0, "source IMAP port")
	tlsMode := fs.String("tls", "ssl", "ssl|starttls|none")
	noVerify := fs.Bool("no-verify", false, "skip TLS cert verify")
	user := fs.String("user", "", "source username")
	pass := fs.String("password", "", "source password")
	authMode := fs.String("auth-mode", "password", "password|xoauth2|oauthbearer")
	accessToken := fs.String("access-token", "", "OAuth2 access token for XOAUTH2/OAUTHBEARER")
	refreshToken := fs.String("refresh-token", "", "OAuth2 refresh token")
	tokenURL := fs.String("token-url", "", "OAuth2 token endpoint URL")
	clientID := fs.String("client-id", "", "OAuth2 client ID")
	clientSecret := fs.String("client-secret", "", "OAuth2 client secret")
	scopes := fs.String("scopes", "", "OAuth2 scopes")
	syncInterval := fs.Int("sync-interval", 0, "delta sync interval in minutes (0 = one-shot)")
	cutoverAt := fs.Int64("cutover-at", 0, "scheduled cutover unix timestamp")
	folder := fs.String("folder", "", "folder prefix")
	dryRun := fs.Bool("dry-run", false, "dry run")
	skipDedup := fs.Bool("skip-dedup", false, "skip dedup")
	exclude := fs.String("exclude", "", "comma-separated exclude prefixes")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: start-imap-migration: %v", err)
	}
	job := buildCLIIMAPJob(c, cliIMAPJobInput{
		email: *email, endpointID: *endpointID, host: *host, port: *port, tlsMode: *tlsMode, verify: !*noVerify,
		user: *user, pass: *pass, authMode: *authMode, accessTok: *accessToken, refreshTok: *refreshToken,
		tokenURL: *tokenURL, clientID: *clientID, clientSec: *clientSecret, scopes: *scopes,
		syncInterval: *syncInterval, cutoverAt: *cutoverAt, folder: *folder, dryRun: *dryRun, skipDedup: *skipDedup, excludeRaw: *exclude,
	})
	id, err := c.dir.CreateMigrationJob(job)
	if err != nil {
		log.Fatalf("hermex-admin: start-imap-migration: %v", err)
	}
	outf("job=%d status=pending phase=%s target=%s\n", id, job.Phase, job.TargetEmail)
}

func buildCLIIMAPJob(c *cmdContext, in cliIMAPJobInput) directory.MigrationJob {
	normAuth := normalizeCLIIMAPAuthMode(in.authMode)
	u := resolveCLIIMAPUser(c, in.email, in.endpointID, in.host, in.user)
	normTLS, normPort := resolveCLIIMAPPort(in.tlsMode, in.port)
	if isOAuthIMAPMode(normAuth) && normTLS == "none" {
		log.Fatalf("hermex-admin: start-imap-migration: %s requires TLS (--tls=ssl or starttls)", normAuth)
	}
	sourcePass, oauthTok, tokIsRefresh := resolveCLIIMAPCreds(normAuth, in.pass, in.accessTok, in.refreshTok, in.clientSec)
	opts := marshalCLIIMAPOpts(in, tokIsRefresh)
	var nextSync int64
	if in.syncInterval > 0 {
		nextSync = time.Now().Unix()
	}
	return directory.MigrationJob{
		Kind: directory.MigrationKindIMAPSync, Phase: directory.MigrationPhaseInitial, DomainID: u.DomainID,
		EndpointID: in.endpointID, TargetEmail: u.Username, SourceHost: strings.TrimSpace(in.host),
		SourcePort: normPort, SourceTLS: normTLS, SourceVerify: in.verify, SourceUser: strings.TrimSpace(in.user),
		SourcePass: sourcePass, AuthMode: normAuth, OAuthToken: oauthTok,
		SyncIntervalMinutes: max(0, in.syncInterval), NextSyncAt: nextSync, CutoverAt: max(0, in.cutoverAt),
		OptionsJSON: opts, CreatedBy: "cli",
	}
}

func normalizeCLIIMAPAuthMode(raw string) string {
	m := strings.ToLower(strings.TrimSpace(raw))
	if m == "" {
		return directory.MigrationAuthPassword
	}
	return m
}

func isOAuthIMAPMode(m string) bool {
	return m == directory.MigrationAuthXOAUTH2 || m == directory.MigrationAuthOAuthBearer
}

func resolveCLIIMAPUser(c *cmdContext, email string, epID int64, host, user string) directory.UserDetail {
	if strings.TrimSpace(email) == "" || (epID <= 0 && (strings.TrimSpace(host) == "" || strings.TrimSpace(user) == "")) {
		log.Fatalf("hermex-admin: start-imap-migration: --email and (--host/--user or --endpoint-id) are required")
	}
	u, found, err := c.dir.GetUser(strings.TrimSpace(email))
	if err != nil || !found {
		log.Fatalf("hermex-admin: start-imap-migration: user %q not found (%v)", email, err)
	}
	return u
}

func resolveCLIIMAPCreds(normAuth, pass, accessTok, refreshTok, clientSec string) (string, string, bool) {
	sourcePass := pass
	if normAuth != directory.MigrationAuthPassword && strings.TrimSpace(clientSec) != "" {
		sourcePass = strings.TrimSpace(clientSec)
	}
	oauthTok := strings.TrimSpace(accessTok)
	tokIsRefresh := false
	if oauthTok == "" && strings.TrimSpace(refreshTok) != "" {
		oauthTok = strings.TrimSpace(refreshTok)
		tokIsRefresh = true
	}
	return sourcePass, oauthTok, tokIsRefresh
}

func marshalCLIIMAPOpts(in cliIMAPJobInput, tokIsRefresh bool) string {
	var excl []string
	for p := range strings.SplitSeq(in.excludeRaw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			excl = append(excl, t)
		}
	}
	opts, err := json.Marshal(struct {
		FolderPrefix        string   `json:"folder_prefix,omitempty"`
		DryRun              bool     `json:"dry_run,omitempty"`
		SkipDedup           bool     `json:"skip_dedup,omitempty"`
		Exclude             []string `json:"exclude,omitempty"`
		TokenURL            string   `json:"token_url,omitempty"`
		ClientID            string   `json:"client_id,omitempty"`
		Scopes              string   `json:"scopes,omitempty"`
		OAuthTokenIsRefresh bool     `json:"oauth_token_is_refresh,omitempty"`
	}{
		FolderPrefix: strings.TrimSpace(in.folder), DryRun: in.dryRun, SkipDedup: in.skipDedup, Exclude: excl,
		TokenURL: strings.TrimSpace(in.tokenURL), ClientID: strings.TrimSpace(in.clientID),
		Scopes: strings.TrimSpace(in.scopes), OAuthTokenIsRefresh: tokIsRefresh,
	})
	if err != nil {
		log.Fatalf("hermex-admin: start-imap-migration: %v", err)
	}
	return string(opts)
}

func resolveCLIIMAPPort(tlsMode string, port int) (string, int) {
	mode := strings.ToLower(strings.TrimSpace(tlsMode))
	switch mode {
	case "", "ssl", "tls":
		mode = "ssl"
		if port == 0 {
			port = 993
		}
	case "starttls", "none":
		if port == 0 {
			port = 143
		}
	default:
		log.Fatalf("hermex-admin: start-imap-migration: invalid --tls %q", tlsMode)
	}
	if port < 1 || port > 65535 {
		log.Fatalf("hermex-admin: start-imap-migration: invalid --port %d", port)
	}
	return mode, port
}

func runListMigrations(c *cmdContext) {
	limit := 100
	if len(c.args) == 2 {
		val, ok := strings.CutPrefix(c.args[1], "--limit=")
		n, err := strconv.Atoi(val)
		if !ok || err != nil || n < 1 || n > 500 {
			log.Fatalf("hermex-admin: list-migrations: invalid argument %q", c.args[1])
		}
		limit = n
	}
	jobs, err := c.dir.ListMigrationJobs(nil, true, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-migrations: %v", err)
	}
	outln("ID\tSTATUS\tTARGET\tSOURCE\tCOPIED/TOTAL\tERROR")
	for _, j := range jobs {
		outf("%d\t%s\t%s\t%s\t%d/%d\t%s\n", j.ID, j.Status, j.TargetEmail, j.SourceHost, j.Progress.CopiedItems, j.Progress.TotalItems, j.ErrorSummary)
	}
}

func parsePositiveJobID(cmdName, raw string) int64 {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: %s: invalid job id %q", cmdName, raw)
	}
	return id
}

func runShowMigration(c *cmdContext) {
	id := parsePositiveJobID("show-migration", c.args[1])
	job, found, err := c.dir.GetMigrationJob(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-migration: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-migration: job %d not found", id)
	}
	raw, err := json.MarshalIndent(job, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: show-migration: %v", err)
	}
	outln(string(raw))
}

func runCancelMigration(c *cmdContext) {
	id := parsePositiveJobID("cancel-migration", c.args[1])
	wasRunning, found, err := c.dir.CancelMigrationJob(id)
	if err != nil {
		log.Fatalf("hermex-admin: cancel-migration: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: cancel-migration: job %d not found", id)
	}
	outf("job=%d cancelled was_running=%t\n", id, wasRunning)
}

func runResumeMigration(c *cmdContext) {
	id := parsePositiveJobID("resume-migration", c.args[1])
	var pass string
	if len(c.args) == 3 {
		val, ok := strings.CutPrefix(c.args[2], "--password=")
		if !ok {
			log.Fatalf("hermex-admin: resume-migration: unknown option %q", c.args[2])
		}
		pass = val
	}
	ok, err := c.dir.ResumeMigrationJob(id, pass)
	if err != nil {
		log.Fatalf("hermex-admin: resume-migration: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: resume-migration: job %d not found", id)
	}
	outf("job=%d resumed status=pending\n", id)
}

type moveMailboxFlags struct {
	keepSource bool
	wait       bool
	direct     bool
}

func parseMoveMailboxFlags(args []string) moveMailboxFlags {
	var out moveMailboxFlags
	for i := range args {
		switch args[i] {
		case "--keep-source":
			out.keepSource = true
		case "--wait":
			out.wait = true
		case "--direct":
			out.direct = true
		default:
			log.Fatalf("hermex-admin: move-mailbox: unknown option %q", args[i])
		}
	}
	return out
}

func validateCLIMoveTarget(dir *directory.SQLDirectory, email string, targetNode int) (directory.UserDetail, directory.Server) {
	u, found, err := dir.GetUser(strings.TrimSpace(strings.ToLower(email)))
	if err != nil || !found {
		log.Fatalf("hermex-admin: move-mailbox: user %q not found (%v)", email, err)
	}
	if u.Homeserver == targetNode {
		log.Fatalf("hermex-admin: move-mailbox: %s is already on node %d", u.Username, targetNode)
	}
	dst, srvFound, sErr := dir.GetServer(targetNode)
	if sErr != nil || !srvFound || !dst.Enabled {
		log.Fatalf("hermex-admin: move-mailbox: target node %d does not exist or is disabled", targetNode)
	}
	active, aErr := dir.HasActivePodMove(u.Username)
	if aErr != nil {
		log.Fatalf("hermex-admin: move-mailbox: %v", aErr)
	}
	if active {
		log.Fatalf("hermex-admin: move-mailbox: an active pod move already exists for %s", u.Username)
	}
	return u, dst
}

func runMoveMailbox(c *cmdContext) {
	email := strings.TrimSpace(c.args[1])
	targetNode, err := strconv.Atoi(c.args[2])
	if err != nil || targetNode < 0 {
		log.Fatalf("hermex-admin: move-mailbox: invalid target node %q", c.args[2])
	}
	flags := parseMoveMailboxFlags(c.args[3:])
	u, dst := validateCLIMoveTarget(c.dir, email, targetNode)
	opts, jErr := json.Marshal(migrateops.PodMoveOptions{
		SourceNode: u.Homeserver,
		TargetNode: dst.ID,
		KeepSource: flags.keepSource,
	})
	if jErr != nil {
		log.Fatalf("hermex-admin: move-mailbox: %v", jErr)
	}
	job := directory.MigrationJob{
		Kind:        directory.MigrationKindPodMove,
		DomainID:    u.DomainID,
		TargetEmail: u.Username,
		SourceHost:  fmt.Sprintf("node-%d -> node-%d (%s)", u.Homeserver, dst.ID, dst.Name),
		OptionsJSON: string(opts),
		CreatedBy:   "cli",
	}
	id, cErr := c.dir.CreateMigrationJob(job)
	if cErr != nil {
		log.Fatalf("hermex-admin: move-mailbox: create job: %v", cErr)
	}
	job.ID = id
	finishCLIMoveMailbox(c, job, dst.ID, flags)
}

func finishCLIMoveMailbox(c *cmdContext, job directory.MigrationJob, dstID int, flags moveMailboxFlags) {
	if flags.direct {
		runCLIDirectPodMove(c, job, dstID)
		return
	}
	if flags.wait {
		waitCLIMigrationJob(c.dir, job.ID, job.TargetEmail, dstID)
		return
	}
	outf("job=%d status=pending email=%s target=node %d\n", job.ID, job.TargetEmail, dstID)
}

func runCLIDirectPodMove(c *cmdContext, job directory.MigrationJob, dstID int) {
	deps := migrateops.PodMoveDeps{
		Users:     c.dir,
		MoveStore: c.dir,
		Bridge:    c.bridge,
	}
	prog, err := migrateops.RunPodMove(context.Background(), deps, job, nil)
	if err != nil {
		if fErr := c.dir.FinishMigrationJob(job.ID, directory.MigrationStatusFailed, prog, err.Error()); fErr != nil {
			log.Printf("hermex-admin: move-mailbox: mark job %d failed: %v", job.ID, fErr)
		}
		log.Fatalf("hermex-admin: move-mailbox: %v", err)
	}
	if fErr := c.dir.FinishMigrationJob(job.ID, directory.MigrationStatusDone, prog, ""); fErr != nil {
		log.Fatalf("hermex-admin: move-mailbox: mark job %d done: %v", job.ID, fErr)
	}
	outf("job=%d status=done email=%s target=node %d copied=%d\n", job.ID, job.TargetEmail, dstID, prog.CopiedItems)
}

func waitCLIMigrationJob(dir *directory.SQLDirectory, jobID int64, email string, dstID int) {
	deadline := time.Now().Add(30 * time.Minute)
	for time.Now().Before(deadline) {
		job, found, err := dir.GetMigrationJob(jobID)
		if err != nil || !found {
			log.Fatalf("hermex-admin: move-mailbox: job %d unavailable (%v)", jobID, err)
		}
		if terminal, failed := checkMoveJobState(job, dstID); terminal {
			if failed {
				os.Exit(1)
			}
			return
		}
		time.Sleep(time.Second)
	}
	log.Fatalf("hermex-admin: move-mailbox: timed out waiting for job %d (%s)", jobID, email)
}

func checkMoveJobState(job directory.MigrationJob, dstID int) (bool, bool) {
	switch job.Status {
	case directory.MigrationStatusDone:
		outf("job=%d status=done email=%s target=node %d copied=%d\n", job.ID, job.TargetEmail, dstID, job.Progress.CopiedItems)
		return true, false
	case directory.MigrationStatusFailed, directory.MigrationStatusCancelled:
		outf("job=%d status=%s email=%s target=node %d error=%s\n", job.ID, job.Status, job.TargetEmail, dstID, job.ErrorSummary)
		return true, true
	default:
		return false, false
	}
}

func openCLIUserStore(c *cmdContext, email string) *objectstore.Store {
	u, found, err := c.dir.GetUser(strings.TrimSpace(email))
	if err != nil || !found {
		log.Fatalf("hermex-admin: user %q not found (%v)", email, err)
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		log.Fatalf("hermex-admin: open store %q: %v", email, err)
	}
	return st
}

func runExportMBOX(c *cmdContext) {
	folder := ""
	if len(c.args) == 4 {
		val, ok := strings.CutPrefix(c.args[3], "--folder=")
		if !ok {
			log.Fatalf("hermex-admin: export-mbox: unknown option %q", c.args[3])
		}
		folder = val
	}
	dest := filepath.Clean(c.args[2])
	if nodeID, remote := c.maint().remoteUserNode(c.args[1]); remote {
		u, found, err := c.dir.GetUser(strings.TrimSpace(c.args[1]))
		if err != nil || !found {
			log.Fatalf("hermex-admin: user %q not found (%v)", c.args[1], err)
		}
		if err := atomicfile.WriteFunc(dest, 0o600, func(w io.Writer) error {
			return c.bridge.AdminExportStream(context.Background(), nodeID, podbridge.ExportParams{
				Email: u.Username, Maildir: u.Maildir, Format: "mbox", Folder: folder,
			}, w)
		}); err != nil {
			log.Fatalf("hermex-admin: export-mbox: %v", err)
		}
		outf("exported mbox to %s\n", dest)
		return
	}
	st := openCLIUserStore(c, c.args[1])
	defer closeLogged(c.args[1], st)
	var stats mbox.Stats
	err := atomicfile.WriteFunc(dest, 0o600, func(w io.Writer) error {
		s, wErr := writeMBOXExport(st, folder, w)
		stats = s
		return wErr
	})
	if err != nil {
		log.Fatalf("hermex-admin: export-mbox: %v", err)
	}
	outf("exported mbox to %s copied=%d folders=%d\n", dest, stats.Copied, stats.Folders)
}

func writeMBOXExport(st *objectstore.Store, folder string, w io.Writer) (mbox.Stats, error) {
	if strings.TrimSpace(folder) == "" {
		return mbox.ExportMailbox(st, w)
	}
	folders, err := st.ListFolders()
	if err != nil {
		return mbox.Stats{}, err
	}
	for _, fld := range folders {
		if strings.EqualFold(fld.DisplayName, strings.TrimSpace(folder)) {
			return mbox.ExportFolder(st, fld.ID, w)
		}
	}
	return mbox.Stats{}, fmt.Errorf("folder %q not found", folder)
}

func runImportMBOX(c *cmdContext) {
	fs := newCLIFlagSet("import-mbox")
	folder := fs.String("folder", "", "default folder name")
	dryRun := fs.Bool("dry-run", false, "dry run")
	skipDedup := fs.Bool("skip-dedup", false, "skip deduplication")
	if err := fs.Parse(c.args[3:]); err != nil {
		log.Fatalf("hermex-admin: import-mbox: %v", err)
	}
	f, err := os.Open(filepath.Clean(c.args[2]))
	if err != nil {
		log.Fatalf("hermex-admin: import-mbox: %v", err)
	}
	defer closeLogged(c.args[2], f)
	if nodeID, remote := c.maint().remoteUserNode(c.args[1]); remote {
		u, found, uErr := c.dir.GetUser(strings.TrimSpace(c.args[1]))
		if uErr != nil || !found {
			log.Fatalf("hermex-admin: user %q not found (%v)", c.args[1], uErr)
		}
		stats, iErr := c.bridge.AdminImportStream(context.Background(), nodeID, podbridge.ImportParams{
			Email: u.Username, Maildir: u.Maildir, Format: "mbox",
			DefaultFolder: resolveRemoteCLIFolderID(c.mailboxStore(), u.Maildir, *folder),
			DryRun:        *dryRun, SkipDedup: *skipDedup,
		}, f)
		if iErr != nil {
			log.Fatalf("hermex-admin: import-mbox: %v", iErr)
		}
		outf("imported mbox total=%d copied=%d skipped=%d failed=%d dry_run=%t\n", stats.Total, stats.Copied, stats.Skipped, stats.Failed, *dryRun)
		return
	}
	st := openCLIUserStore(c, c.args[1])
	defer closeLogged(c.args[1], st)
	defID := resolveCLIFolderID(st, *folder)
	stats, err := mbox.Import(st, defID, f, mbox.ImportOptions{DryRun: *dryRun, SkipDedup: *skipDedup})
	if err != nil {
		log.Fatalf("hermex-admin: import-mbox: %v", err)
	}
	outf("imported mbox total=%d copied=%d skipped=%d failed=%d dry_run=%t\n", stats.Total, stats.Copied, stats.Skipped, stats.Failed, *dryRun)
}

func resolveRemoteCLIFolderID(ms admin.MailboxStore, maildir, name string) int64 {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || ms == nil {
		return 0
	}
	folders, err := ms.ListFolders(maildir)
	if err != nil {
		return 0
	}
	for _, f := range folders {
		if strings.EqualFold(f.DisplayName, trimmed) {
			return f.ID
		}
	}
	return 0
}

func resolveCLIFolderID(st *objectstore.Store, name string) int64 {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return 0
	}
	folders, err := st.ListFolders()
	if err != nil {
		return 0
	}
	for _, f := range folders {
		if strings.EqualFold(f.DisplayName, trimmed) {
			return f.ID
		}
	}
	return 0
}

func runExportPST(c *cmdContext) {
	dest := filepath.Clean(c.args[2])
	if nodeID, remote := c.maint().remoteUserNode(c.args[1]); remote {
		u, found, err := c.dir.GetUser(strings.TrimSpace(c.args[1]))
		if err != nil || !found {
			log.Fatalf("hermex-admin: user %q not found (%v)", c.args[1], err)
		}
		if err := atomicfile.WriteFunc(dest, 0o600, func(w io.Writer) error {
			return c.bridge.AdminExportStream(context.Background(), nodeID, podbridge.ExportParams{
				Email: u.Username, Maildir: u.Maildir, Format: "pst",
			}, w)
		}); err != nil {
			log.Fatalf("hermex-admin: export-pst: %v", err)
		}
		outf("exported pst to %s\n", dest)
		return
	}
	st := openCLIUserStore(c, c.args[1])
	defer closeLogged(c.args[1], st)
	var count int
	err := atomicfile.WriteFunc(dest, 0o600, func(w io.Writer) error {
		n, wErr := pst.ExportMailbox(st, w)
		count = n
		return wErr
	})
	if err != nil {
		log.Fatalf("hermex-admin: export-pst: %v", err)
	}
	outf("exported pst to %s items=%d\n", dest, count)
}

func runImportPST(c *cmdContext) {
	fs := newCLIFlagSet("import-pst")
	dryRun := fs.Bool("dry-run", false, "dry run")
	skipDedup := fs.Bool("skip-dedup", false, "skip deduplication")
	if err := fs.Parse(c.args[3:]); err != nil {
		log.Fatalf("hermex-admin: import-pst: %v", err)
	}
	f, err := os.Open(filepath.Clean(c.args[2]))
	if err != nil {
		log.Fatalf("hermex-admin: import-pst: %v", err)
	}
	defer closeLogged(c.args[2], f)
	if nodeID, remote := c.maint().remoteUserNode(c.args[1]); remote {
		u, found, uErr := c.dir.GetUser(strings.TrimSpace(c.args[1]))
		if uErr != nil || !found {
			log.Fatalf("hermex-admin: user %q not found (%v)", c.args[1], uErr)
		}
		stats, iErr := c.bridge.AdminImportStream(context.Background(), nodeID, podbridge.ImportParams{
			Email: u.Username, Maildir: u.Maildir, Format: "pst",
			DryRun: *dryRun, SkipDedup: *skipDedup,
		}, f)
		if iErr != nil {
			log.Fatalf("hermex-admin: import-pst: %v", iErr)
		}
		outf("imported pst copied=%d skipped=%d failed=%d dry_run=%t\n", stats.Copied, stats.Skipped, stats.Failed, *dryRun)
		return
	}
	st := openCLIUserStore(c, c.args[1])
	defer closeLogged(c.args[1], st)
	info, err := f.Stat()
	if err != nil {
		log.Fatalf("hermex-admin: import-pst: %v", err)
	}
	stats, err := pst.ImportMailbox(st, f, info.Size(), pst.ImportOptions{DryRun: *dryRun, SkipDedup: *skipDedup})
	if err != nil {
		log.Fatalf("hermex-admin: import-pst: %v", err)
	}
	outf("imported pst copied=%d skipped=%d failed=%d dry_run=%t\n", stats.Copied, stats.Skipped, stats.Failed, *dryRun)
}

func runExportMSG(c *cmdContext) {
	email := strings.TrimSpace(c.args[1])
	folder := strings.TrimSpace(c.args[2])
	uid64, err := strconv.ParseUint(strings.TrimSpace(c.args[3]), 10, 32)
	if err != nil || uid64 == 0 {
		log.Fatalf("hermex-admin: export-msg: positive uid is required")
	}
	dest := filepath.Clean(c.args[4])
	if nodeID, remote := c.maint().remoteUserNode(email); remote {
		exportRemoteMSG(c, nodeID, email, folder, uint32(uid64), dest)
		return
	}
	st := openCLIUserStore(c, email)
	defer closeLogged(email, st)
	fid := resolveCLIMSGFolder(st, folder)
	raw, err := oxmsg.ExportStoreMessage(st, fid, uint32(uid64))
	if err != nil {
		log.Fatalf("hermex-admin: export-msg: %v", err)
	}
	if err := atomicfile.WriteFile(dest, raw, 0o600); err != nil {
		log.Fatalf("hermex-admin: export-msg: %v", err)
	}
	outf("exported msg to %s bytes=%d\n", dest, len(raw))
}

func exportRemoteMSG(c *cmdContext, nodeID int, email, folder string, uid uint32, dest string) {
	u, found, err := c.dir.GetUser(email)
	if err != nil || !found {
		log.Fatalf("hermex-admin: user %q not found (%v)", email, err)
	}
	if err := atomicfile.WriteFunc(dest, 0o600, func(w io.Writer) error {
		return c.bridge.AdminExportStream(context.Background(), nodeID, podbridge.ExportParams{
			Email: u.Username, Maildir: u.Maildir, Format: "msg", Folder: folder, UID: uid,
		}, w)
	}); err != nil {
		log.Fatalf("hermex-admin: export-msg: %v", err)
	}
	outf("exported msg to %s\n", dest)
}

func resolveCLIMSGFolder(st *objectstore.Store, folder string) int64 {
	if folder == "" {
		return int64(mapi.PrivateFIDInbox)
	}
	folders, err := st.ListFolders()
	if err != nil {
		log.Fatalf("hermex-admin: export-msg: %v", err)
	}
	for _, f := range folders {
		if strings.EqualFold(f.DisplayName, folder) {
			return f.ID
		}
	}
	log.Fatalf("hermex-admin: export-msg: folder %q not found", folder)
	return 0
}

func runImportMSG(c *cmdContext) {
	fs := newCLIFlagSet("import-msg")
	folder := fs.String("folder", "", "target folder display name")
	dryRun := fs.Bool("dry-run", false, "dry run")
	skipDedup := fs.Bool("skip-dedup", false, "skip deduplication")
	if err := fs.Parse(c.args[3:]); err != nil {
		log.Fatalf("hermex-admin: import-msg: %v", err)
	}
	raw, err := os.ReadFile(filepath.Clean(c.args[2]))
	if err != nil {
		log.Fatalf("hermex-admin: import-msg: %v", err)
	}
	if nodeID, remote := c.maint().remoteUserNode(c.args[1]); remote {
		importRemoteMSG(c, nodeID, c.args[1], *folder, raw, *dryRun, *skipDedup)
		return
	}
	st := openCLIUserStore(c, c.args[1])
	defer closeLogged(c.args[1], st)
	fid := resolveCLIFolderID(st, *folder)
	stats, err := oxmsg.ImportStoreMessage(st, fid, raw, oxmsg.ImportOptions{DryRun: *dryRun, SkipDedup: *skipDedup})
	if err != nil {
		log.Fatalf("hermex-admin: import-msg: %v", err)
	}
	outf("imported msg copied=%d skipped=%d failed=%d dry_run=%t\n", stats.Copied, stats.Skipped, stats.Failed, *dryRun)
}

func importRemoteMSG(c *cmdContext, nodeID int, email, folder string, raw []byte, dryRun, skipDedup bool) {
	u, found, err := c.dir.GetUser(strings.TrimSpace(email))
	if err != nil || !found {
		log.Fatalf("hermex-admin: user %q not found (%v)", email, err)
	}
	defFID := resolveRemoteCLIFolderID(c.mailboxStore(), u.Maildir, folder)
	stats, iErr := c.bridge.AdminImportStream(context.Background(), nodeID, podbridge.ImportParams{
		Email: u.Username, Maildir: u.Maildir, Format: "msg", DefaultFolder: defFID,
		DryRun: dryRun, SkipDedup: skipDedup,
	}, strings.NewReader(string(raw)))
	if iErr != nil {
		log.Fatalf("hermex-admin: import-msg: %v", iErr)
	}
	outf("imported msg copied=%d skipped=%d failed=%d dry_run=%t\n", stats.Copied, stats.Skipped, stats.Failed, dryRun)
}

func runExportContacts(c *cmdContext) {
	normFmt, normVer := parseExportContactsArgs(c.args[3:])
	dest := filepath.Clean(c.args[2])
	if nodeID, remote := c.maint().remoteUserNode(c.args[1]); remote {
		exportRemoteContacts(c, nodeID, c.args[1], dest, normFmt, normVer)
		return
	}
	st := openCLIUserStore(c, c.args[1])
	defer closeLogged(c.args[1], st)
	res, err := contactio.Export(st, normFmt, normVer)
	if err != nil {
		log.Fatalf("hermex-admin: export-contacts: %v", err)
	}
	if err := atomicfile.WriteFile(dest, res.Data, 0o600); err != nil {
		log.Fatalf("hermex-admin: export-contacts: %v", err)
	}
	outf("exported contacts to %s format=%s count=%d\n", dest, res.Ext, res.Count)
}

func parseExportContactsArgs(args []string) (normFmt, normVer string) {
	fs := newCLIFlagSet("export-contacts")
	format := fs.String("format", "vcf", "vcf or csv")
	version := fs.String("version", "4.0", "4.0 or 3.0")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: export-contacts: %v", err)
	}
	var err error
	normFmt, err = contactio.NormalizeExportFormat(*format)
	if err != nil {
		log.Fatalf("hermex-admin: export-contacts: %v", err)
	}
	v3, err := contactio.NormalizeVCardVersion(*version)
	if err != nil {
		log.Fatalf("hermex-admin: export-contacts: %v", err)
	}
	if v3 {
		return normFmt, "3.0"
	}
	return normFmt, "4.0"
}

func exportRemoteContacts(c *cmdContext, nodeID int, email, dest, normFmt, normVer string) {
	u, found, uErr := c.dir.GetUser(strings.TrimSpace(email))
	if uErr != nil || !found {
		log.Fatalf("hermex-admin: user %q not found (%v)", email, uErr)
	}
	if err := atomicfile.WriteFunc(dest, 0o600, func(w io.Writer) error {
		return c.bridge.AdminExportStream(context.Background(), nodeID, podbridge.ExportParams{
			Email: u.Username, Maildir: u.Maildir, Format: normFmt, Version: normVer,
		}, w)
	}); err != nil {
		log.Fatalf("hermex-admin: export-contacts: %v", err)
	}
	outf("exported contacts to %s format=%s\n", dest, normFmt)
}

func runImportContacts(c *cmdContext) {
	fs := newCLIFlagSet("import-contacts")
	format := fs.String("format", "", "vcf or csv")
	policy := fs.String("duplicate-policy", "skip", "skip, update, or create")
	dryRun := fs.Bool("dry-run", false, "dry run")
	if err := fs.Parse(c.args[3:]); err != nil {
		log.Fatalf("hermex-admin: import-contacts: %v", err)
	}
	src := filepath.Clean(c.args[2])
	raw, err := os.ReadFile(src)
	if err != nil {
		log.Fatalf("hermex-admin: import-contacts: %v", err)
	}
	detFmt, err := contactio.DetectFormat(*format, src, raw)
	if err != nil {
		log.Fatalf("hermex-admin: import-contacts: %v", err)
	}
	if _, pErr := contactio.NormalizePolicy(*policy); pErr != nil {
		log.Fatalf("hermex-admin: import-contacts: %v", pErr)
	}
	sum := execCLIContactsImport(c, c.args[1], raw, src, detFmt, *policy, *dryRun)
	outf("imported contacts format=%s policy=%s total=%d created=%d updated=%d skipped=%d failed=%d dry_run=%t\n",
		sum.Format, sum.Policy, sum.Total, sum.Created, sum.Updated, sum.Skipped, sum.Failed, sum.DryRun)
}

func execCLIContactsImport(c *cmdContext, email string, raw []byte, filename, format, policy string, dryRun bool) contactio.ImportSummary {
	if nodeID, remote := c.maint().remoteUserNode(email); remote {
		u, found, uErr := c.dir.GetUser(strings.TrimSpace(email))
		if uErr != nil || !found {
			log.Fatalf("hermex-admin: user %q not found (%v)", email, uErr)
		}
		sum, err := c.bridge.AdminImportContactsStream(context.Background(), nodeID, podbridge.ImportParams{
			Email: u.Username, Maildir: u.Maildir, Format: format,
			Filename: filename, DuplicatePolicy: policy, DryRun: dryRun,
		}, strings.NewReader(string(raw)))
		if err != nil {
			log.Fatalf("hermex-admin: import-contacts: %v", err)
		}
		return sum
	}
	st := openCLIUserStore(c, email)
	defer closeLogged(email, st)
	sum, err := contactio.Import(st, raw, contactio.ImportOptions{
		Format: format, Filename: filename, DuplicatePolicy: policy, DryRun: dryRun,
	})
	if err != nil {
		log.Fatalf("hermex-admin: import-contacts: %v", err)
	}
	return sum
}

func runBulkCSV(c *cmdContext, aliases bool) {
	dryRun := false
	if len(c.args) == 3 {
		if c.args[2] != "--dry-run" {
			log.Fatalf("hermex-admin: %s: unknown option %q", c.args[0], c.args[2])
		}
		dryRun = true
	}
	f, err := os.Open(filepath.Clean(c.args[1]))
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", c.args[0], err)
	}
	defer closeLogged(c.args[1], f)
	minLen, _, mErr := c.dir.GetMinPasswordLength()
	if mErr != nil || minLen < 1 {
		minLen = directory.DefaultMinPasswordLength
	}
	opt := migrateops.CSVBulkOptions{DryRun: dryRun, MinPasswordLength: minLen, MaildirFor: c.cfg.MaildirFor}
	bulk := cliBulkDir{dir: c.dir, bridge: c.bridge, store: c.mailboxStore()}
	var sum migrateops.BulkSummary
	if aliases {
		sum, err = migrateops.ImportAliasesCSV(bulk, f, opt)
	} else {
		sum, err = migrateops.ImportUsersCSV(bulk, f, opt)
	}
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", c.args[0], err)
	}
	raw, jErr := json.Marshal(sum)
	if jErr != nil {
		log.Fatalf("hermex-admin: %s: %v", c.args[0], jErr)
	}
	outf("total=%d created=%d failed=%d dry_run=%t %s\n", sum.Total, sum.Created, sum.Failed, sum.DryRun, string(raw))
}

func runBulkCreateUsers(c *cmdContext) {
	runBulkCSV(c, false)
}

func runBulkCreateAliases(c *cmdContext) {
	runBulkCSV(c, true)
}

func runSetMigrationSettings(c *cmdContext) {
	cur, found, err := c.dir.GetMigrationSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-migration-settings: %v", err)
	}
	if !found {
		cur = directory.MigrationSettings{
			MaxUploadBytes:    directory.DefaultMigrationMaxUploadBytes,
			MaxConcurrentJobs: directory.DefaultMigrationMaxConcurrent,
			IMAPBatchSize:     directory.DefaultMigrationIMAPBatchSize,
		}
	}
	if len(c.args) > 1 {
		fs := newCLIFlagSet("set-migration-settings")
		upMB := fs.Int64("max-upload-mb", cur.MaxUploadBytes>>20, "max upload MB")
		conc := fs.Int("max-concurrent-jobs", cur.MaxConcurrentJobs, "max concurrent IMAP jobs")
		batch := fs.Int("imap-batch-size", cur.IMAPBatchSize, "IMAP batch size")
		if err := fs.Parse(c.args[1:]); err != nil {
			log.Fatalf("hermex-admin: set-migration-settings: %v", err)
		}
		cur.MaxUploadBytes = *upMB << 20
		cur.MaxConcurrentJobs = *conc
		cur.IMAPBatchSize = *batch
		if err := c.dir.SetMigrationSettings(cur); err != nil {
			log.Fatalf("hermex-admin: set-migration-settings: %v", err)
		}
	}
	raw, err := json.Marshal(cur)
	if err != nil {
		log.Fatalf("hermex-admin: set-migration-settings: %v", err)
	}
	outln(string(raw))
}
