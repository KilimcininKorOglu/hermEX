package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/migrateops"
)

var migrationCloudCommands = []command{
	{name: "list-migration-endpoints", args: "[--domain=<name>]", note: "list configured cloud/IMAP migration endpoints", minArgs: 1, maxArgs: 2, run: runListMigrationEndpoints},
	{name: "show-migration-endpoint", args: "<id>", note: "show one migration endpoint metadata record", minArgs: 2, maxArgs: 2, run: runShowMigrationEndpoint},
	{name: "create-migration-endpoint", args: "--name=<n> --provider=<p> [options]...", note: "create a reusable migration endpoint (m365_graph|exchange_ews|google_workspace|imap_xoauth2)", minArgs: 3, maxArgs: 0, run: runCreateMigrationEndpoint},
	{name: "update-migration-endpoint", args: "<id> [options]...", note: "update a migration endpoint while preserving omitted secrets", minArgs: 2, maxArgs: 0, run: runUpdateMigrationEndpoint},
	{name: "delete-migration-endpoint", args: "<id>", note: "delete an unused migration endpoint", minArgs: 2, maxArgs: 2, run: runDeleteMigrationEndpoint},
	{name: "test-migration-endpoint", args: "<id>", note: "verify OAuth and endpoint connectivity for a migration endpoint", minArgs: 2, maxArgs: 2, run: runTestMigrationEndpoint},
	{name: "list-migration-batches", args: "[--domain=<name>]", note: "list multi-user cloud and delta-sync migration batches", minArgs: 1, maxArgs: 2, run: runListMigrationBatches},
	{name: "show-migration-batch", args: "<id>", note: "show a migration batch and its member jobs", minArgs: 2, maxArgs: 2, run: runShowMigrationBatch},
	{name: "create-migration-batch", args: "--name=<n> --endpoint-id=<id> --map=<src:dst>... [options]", note: "create and start a multi-user migration batch", minArgs: 4, maxArgs: 0, run: runCreateMigrationBatch},
	{name: "start-cloud-migration", args: "--endpoint-id=<id> --source-user=<u> --email=<dst> [options]...", note: "queue a single-mailbox cloud migration job", minArgs: 4, maxArgs: 0, run: runStartCloudMigration},
	{name: "trigger-migration-delta", args: "<job-id>", note: "queue an immediate delta sync cycle for one job", minArgs: 2, maxArgs: 2, run: runTriggerMigrationDelta},
	{name: "trigger-migration-cutover", args: "<job-id> [--cutover-at=<unix>]", note: "schedule or run final cutover for one job", minArgs: 2, maxArgs: 3, run: runTriggerMigrationCutover},
	{name: "trigger-migration-batch-delta", args: "<batch-id>", note: "queue immediate delta sync across all synced jobs in a batch", minArgs: 2, maxArgs: 2, run: runTriggerMigrationBatchDelta},
	{name: "trigger-migration-batch-cutover", args: "<batch-id> [--cutover-at=<unix>]", note: "schedule or run final cutover across a batch", minArgs: 2, maxArgs: 3, run: runTriggerMigrationBatchCutover},
	{name: "pause-migration-batch", args: "<batch-id>", note: "pause pending/synced jobs in a batch", minArgs: 2, maxArgs: 2, run: runPauseMigrationBatch},
	{name: "resume-migration-batch", args: "<batch-id>", note: "resume paused or failed jobs in a batch", minArgs: 2, maxArgs: 2, run: runResumeMigrationBatch},
	{name: "cancel-migration-batch", args: "<batch-id>", note: "cancel all non-terminal jobs in a batch", minArgs: 2, maxArgs: 2, run: runCancelMigrationBatch},
	{name: "delete-migration-batch", args: "<batch-id>", note: "delete a migration batch record", minArgs: 2, maxArgs: 2, run: runDeleteMigrationBatch},
}

func init() {
	commands = append(commands, migrationCloudCommands...)
}

func mustParsePosID(cmdName, raw string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: %s: invalid positive ID %q", cmdName, raw)
	}
	return id
}

func findCLIDomainID(c *cmdContext, name string) int64 {
	trimmed := strings.ToLower(strings.TrimSpace(name))
	doms, err := c.dir.ListDomains()
	if err != nil {
		log.Fatalf("hermex-admin: list domains: %v", err)
	}
	for _, d := range doms {
		if strings.EqualFold(d.Name, trimmed) {
			return d.ID
		}
	}
	log.Fatalf("hermex-admin: unknown domain %q", trimmed)
	return 0
}

func resolveCLIDomainScope(c *cmdContext, domainName string) ([]int64, bool) {
	trimmed := strings.TrimSpace(domainName)
	if trimmed == "" {
		return nil, true
	}
	return []int64{findCLIDomainID(c, trimmed)}, false
}

func runListMigrationEndpoints(c *cmdContext) {
	fs := newCLIFlagSet("list-migration-endpoints")
	dom := fs.String("domain", "", "optional domain name filter")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: list-migration-endpoints: %v", err)
	}
	ids, all := resolveCLIDomainScope(c, *dom)
	eps, err := c.dir.ListMigrationEndpoints(ids, all)
	if err != nil {
		log.Fatalf("hermex-admin: list-migration-endpoints: %v", err)
	}
	for _, ep := range eps {
		outf("#%d %s provider=%s domain_id=%d auth=%s enabled=%t host=%s url=%s\n",
			ep.ID, ep.Name, ep.Provider, ep.DomainID, ep.AuthMode, ep.Enabled, ep.Host, ep.EndpointURL)
	}
}

func runShowMigrationEndpoint(c *cmdContext) {
	id := mustParsePosID("show-migration-endpoint", c.args[1])
	ep, found, err := c.dir.GetMigrationEndpoint(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-migration-endpoint: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-migration-endpoint: endpoint %d not found", id)
	}
	raw, err := json.MarshalIndent(ep, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: show-migration-endpoint: %v", err)
	}
	outf("%s\n", string(raw))
}

type endpointFlagRefs struct {
	name      *string
	provider  *string
	domain    *string
	host      *string
	port      *int
	tlsMode   *string
	noVerify  *bool
	url       *string
	tenantID  *string
	clientID  *string
	clientSec *string
	tokenURL  *string
	scopes    *string
	authMode  *string
	saFile    *string
	saEmail   *string
	username  *string
	password  *string
	disabled  *bool
}

func bindEndpointFlags(fs *flag.FlagSet) endpointFlagRefs {
	return endpointFlagRefs{
		name:      fs.String("name", "", "endpoint name"),
		provider:  fs.String("provider", "", "m365_graph|exchange_ews|google_workspace|imap_xoauth2"),
		domain:    fs.String("domain", "", "domain name (blank = global)"),
		host:      fs.String("host", "", "IMAP/EWS host"),
		port:      fs.Int("port", 0, "port"),
		tlsMode:   fs.String("tls", "ssl", "ssl|starttls|none"),
		noVerify:  fs.Bool("no-verify", false, "skip TLS verification"),
		url:       fs.String("endpoint-url", "", "API or EWS URL"),
		tenantID:  fs.String("tenant-id", "", "Microsoft Entra tenant ID"),
		clientID:  fs.String("client-id", "", "OAuth client ID"),
		clientSec: fs.String("client-secret", "", "OAuth client secret"),
		tokenURL:  fs.String("token-url", "", "OAuth token URL"),
		scopes:    fs.String("scopes", "", "OAuth scopes"),
		authMode:  fs.String("auth-mode", "", "client_credentials|refresh_token|service_account|xoauth2|oauthbearer|password"),
		saFile:    fs.String("service-account-file", "", "path to Google service account JSON file"),
		saEmail:   fs.String("service-account-email", "", "Google service account email"),
		username:  fs.String("user", "", "source username"),
		password:  fs.String("password", "", "password or refresh token"),
		disabled:  fs.Bool("disabled", false, "disable endpoint"),
	}
}

func buildEndpointFromFlags(c *cmdContext, f endpointFlagRefs) directory.MigrationEndpoint {
	var domID int64
	if strings.TrimSpace(*f.domain) != "" {
		domID = findCLIDomainID(c, *f.domain)
	}
	var saJSON string
	if strings.TrimSpace(*f.saFile) != "" {
		b, err := os.ReadFile(strings.TrimSpace(*f.saFile))
		if err != nil {
			log.Fatalf("hermex-admin: read service-account-file: %v", err)
		}
		saJSON = string(b)
	}
	return directory.MigrationEndpoint{
		Name:                strings.TrimSpace(*f.name),
		Provider:            strings.TrimSpace(*f.provider),
		DomainID:            domID,
		Host:                strings.TrimSpace(*f.host),
		Port:                *f.port,
		TLSMode:             strings.TrimSpace(*f.tlsMode),
		VerifyTLS:           !*f.noVerify,
		EndpointURL:         strings.TrimSpace(*f.url),
		TenantID:            strings.TrimSpace(*f.tenantID),
		ClientID:            strings.TrimSpace(*f.clientID),
		ClientSecret:        *f.clientSec,
		TokenURL:            strings.TrimSpace(*f.tokenURL),
		Scopes:              strings.TrimSpace(*f.scopes),
		AuthMode:            strings.TrimSpace(*f.authMode),
		ServiceAccountJSON:  saJSON,
		ServiceAccountEmail: strings.TrimSpace(*f.saEmail),
		Username:            strings.TrimSpace(*f.username),
		Password:            *f.password,
		Enabled:             !*f.disabled,
		CreatedBy:           "cli",
	}
}

func runCreateMigrationEndpoint(c *cmdContext) {
	fs := newCLIFlagSet("create-migration-endpoint")
	f := bindEndpointFlags(fs)
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: create-migration-endpoint: %v", err)
	}
	ep := buildEndpointFromFlags(c, f)
	id, err := c.dir.CreateMigrationEndpoint(ep)
	if err != nil {
		log.Fatalf("hermex-admin: create-migration-endpoint: %v", err)
	}
	outf("endpoint=%d name=%s provider=%s\n", id, ep.Name, ep.Provider)
}

func runUpdateMigrationEndpoint(c *cmdContext) {
	id := mustParsePosID("update-migration-endpoint", c.args[1])
	cur, found, err := c.dir.GetMigrationEndpoint(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-migration-endpoint: endpoint %d not found (%v)", id, err)
	}
	fs := newCLIFlagSet("update-migration-endpoint")
	f := bindEndpointFlags(fs)
	if err := fs.Parse(c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: update-migration-endpoint: %v", err)
	}
	upd := buildEndpointFromFlags(c, f)
	upd.ID = cur.ID
	if upd.Name == "" {
		upd.Name = cur.Name
	}
	if upd.Provider == "" {
		upd.Provider = cur.Provider
	}
	if upd.DomainID == 0 && strings.TrimSpace(*f.domain) == "" {
		upd.DomainID = cur.DomainID
	}
	ok, err := c.dir.UpdateMigrationEndpoint(upd)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: update-migration-endpoint: updated=%t err=%v", ok, err)
	}
	outf("endpoint=%d updated=true\n", id)
}

func runDeleteMigrationEndpoint(c *cmdContext) {
	id := mustParsePosID("delete-migration-endpoint", c.args[1])
	ok, err := c.dir.DeleteMigrationEndpoint(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: delete-migration-endpoint: deleted=%t err=%v", ok, err)
	}
	outf("endpoint=%d deleted=true\n", id)
}

func runTestMigrationEndpoint(c *cmdContext) {
	id := mustParsePosID("test-migration-endpoint", c.args[1])
	ep, found, err := c.dir.GetMigrationEndpointWithSecrets(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: test-migration-endpoint: endpoint %d not found (%v)", id, err)
	}
	fs, ok, fsErr := c.dir.GetFetchSettings()
	allowInternal := fsErr == nil && ok && fs.AllowInternalSources
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	info, err := migrateops.TestEndpointConnectivity(ctx, ep, allowInternal)
	if err != nil {
		log.Fatalf("hermex-admin: test-migration-endpoint: %v", err)
	}
	raw, jErr := json.Marshal(info)
	if jErr != nil {
		log.Fatalf("hermex-admin: test-migration-endpoint: %v", jErr)
	}
	outf("ok=true details=%s\n", string(raw))
}

func runListMigrationBatches(c *cmdContext) {
	fs := newCLIFlagSet("list-migration-batches")
	dom := fs.String("domain", "", "optional domain filter")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: list-migration-batches: %v", err)
	}
	ids, all := resolveCLIDomainScope(c, *dom)
	batches, err := c.dir.ListMigrationBatches(ids, all)
	if err != nil {
		log.Fatalf("hermex-admin: list-migration-batches: %v", err)
	}
	for _, b := range batches {
		outf("#%d %s status=%s endpoint=%d domain_id=%d interval=%dm\n",
			b.ID, b.Name, b.Status, b.EndpointID, b.DomainID, b.SyncIntervalMinutes)
	}
}

func runShowMigrationBatch(c *cmdContext) {
	id := mustParsePosID("show-migration-batch", c.args[1])
	det, found, err := c.dir.GetMigrationBatch(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: show-migration-batch: batch %d not found (%v)", id, err)
	}
	raw, err := json.MarshalIndent(det, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: show-migration-batch: %v", err)
	}
	outf("%s\n", string(raw))
}

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

func runCreateMigrationBatch(c *cmdContext) {
	fs := newCLIFlagSet("create-migration-batch")
	name := fs.String("name", "", "batch name")
	endpointID := fs.Int64("endpoint-id", 0, "migration endpoint ID")
	interval := fs.Int("sync-interval", 0, "delta sync interval in minutes")
	cutoverAt := fs.Int64("cutover-at", 0, "scheduled cutover unix timestamp")
	mirrorDeletes := fs.Bool("mirror-deletes", false, "mirror source deletions during delta")
	dryRun := fs.Bool("dry-run", false, "dry run")
	var rawMaps multiStringFlag
	fs.Var(&rawMaps, "map", "source_user:target_email mapping (repeatable)")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: create-migration-batch: %v", err)
	}
	if strings.TrimSpace(*name) == "" || *endpointID <= 0 || len(rawMaps) == 0 {
		log.Fatalf("hermex-admin: create-migration-batch: --name, --endpoint-id, and --map are required")
	}
	mappings, domID := parseCLIBatchMappings(c, rawMaps)
	b := directory.MigrationBatch{
		Name: strings.TrimSpace(*name), EndpointID: *endpointID, DomainID: domID,
		SyncIntervalMinutes: max(0, *interval), CutoverAt: max(0, *cutoverAt), AutoCutover: *cutoverAt > 0,
		SyncMail: true, SyncCalendar: true, SyncContacts: true, SyncTasks: true,
		SyncRules: true, SyncPermissions: true, SyncPublicFolders: true,
		MirrorDeletes: *mirrorDeletes, UpdateExisting: true, DryRun: *dryRun, CreatedBy: "cli",
	}
	id, err := c.dir.CreateMigrationBatch(b, mappings)
	if err != nil {
		log.Fatalf("hermex-admin: create-migration-batch: %v", err)
	}
	outf("batch=%d jobs=%d status=pending\n", id, len(mappings))
}

func parseCLIBatchMappings(c *cmdContext, raw []string) ([]directory.MigrationBatchMapping, int64) {
	var mappings []directory.MigrationBatchMapping
	var domID int64
	for _, entry := range raw {
		src, dst, ok := strings.Cut(strings.TrimSpace(entry), ":")
		if !ok {
			src, dst, ok = strings.Cut(strings.TrimSpace(entry), ",")
		}
		if !ok || strings.TrimSpace(src) == "" || strings.TrimSpace(dst) == "" {
			log.Fatalf("hermex-admin: invalid --map %q (want source_user:target_email)", entry)
		}
		u, found, err := c.dir.GetUser(strings.TrimSpace(dst))
		if err != nil || !found {
			log.Fatalf("hermex-admin: target user %q not found (%v)", dst, err)
		}
		if domID == 0 {
			domID = u.DomainID
		}
		mappings = append(mappings, directory.MigrationBatchMapping{SourceUser: strings.TrimSpace(src), TargetEmail: u.Username})
	}
	return mappings, domID
}

func runStartCloudMigration(c *cmdContext) {
	fs := newCLIFlagSet("start-cloud-migration")
	endpointID := fs.Int64("endpoint-id", 0, "migration endpoint ID")
	srcUser := fs.String("source-user", "", "remote mailbox identity")
	email := fs.String("email", "", "target local email")
	interval := fs.Int("sync-interval", 0, "delta sync interval in minutes")
	cutoverAt := fs.Int64("cutover-at", 0, "scheduled cutover unix timestamp")
	dryRun := fs.Bool("dry-run", false, "dry run")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: start-cloud-migration: %v", err)
	}
	ep, found, err := c.dir.GetMigrationEndpoint(*endpointID)
	if err != nil || !found {
		log.Fatalf("hermex-admin: start-cloud-migration: endpoint %d not found (%v)", *endpointID, err)
	}
	u, uFound, uErr := c.dir.GetUser(strings.TrimSpace(*email))
	if uErr != nil || !uFound {
		log.Fatalf("hermex-admin: start-cloud-migration: user %q not found (%v)", *email, uErr)
	}
	kind := directory.MigrationProviderJobKind(ep.Provider)
	optsBytes, mErr := json.Marshal(map[string]any{
		"dry_run": *dryRun, "sync_mail": true, "sync_calendar": true, "sync_contacts": true,
		"sync_tasks": true, "sync_rules": true, "sync_permissions": true, "sync_public_folders": true, "update_existing": true,
	})
	if mErr != nil {
		log.Fatalf("hermex-admin: start-cloud-migration: %v", mErr)
	}
	id, cErr := c.dir.CreateMigrationJob(directory.MigrationJob{
		Kind: kind, Phase: directory.MigrationPhaseInitial, DomainID: u.DomainID, EndpointID: ep.ID,
		TargetEmail: u.Username, SourceHost: firstNonEmptyCLI(ep.EndpointURL, ep.Host), SourcePort: ep.Port,
		SourceTLS: ep.TLSMode, SourceVerify: ep.VerifyTLS, SourceUser: strings.TrimSpace(*srcUser),
		AuthMode: ep.AuthMode, SyncIntervalMinutes: max(0, *interval), NextSyncAt: time.Now().Unix(),
		CutoverAt: max(0, *cutoverAt), OptionsJSON: string(optsBytes), CreatedBy: "cli",
	})
	if cErr != nil {
		log.Fatalf("hermex-admin: start-cloud-migration: %v", cErr)
	}
	outf("job=%d kind=%s target=%s status=pending\n", id, kind, u.Username)
}

func firstNonEmptyCLI(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func runTriggerMigrationDelta(c *cmdContext) {
	id := mustParsePosID("trigger-migration-delta", c.args[1])
	ok, err := c.dir.TriggerMigrationDelta(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: trigger-migration-delta: ok=%t err=%v", ok, err)
	}
	outf("job=%d delta=queued\n", id)
}

func runTriggerMigrationCutover(c *cmdContext) {
	id := mustParsePosID("trigger-migration-cutover", c.args[1])
	cutoverAt := parseOptionalCutoverFlag("trigger-migration-cutover", c.args[2:])
	ok, err := c.dir.TriggerMigrationCutover(id, cutoverAt)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: trigger-migration-cutover: ok=%t err=%v", ok, err)
	}
	outf("job=%d cutover=queued\n", id)
}

func runTriggerMigrationBatchDelta(c *cmdContext) {
	id := mustParsePosID("trigger-migration-batch-delta", c.args[1])
	n, err := c.dir.TriggerMigrationBatchDelta(id)
	if err != nil {
		log.Fatalf("hermex-admin: trigger-migration-batch-delta: %v", err)
	}
	outf("batch=%d delta_queued=%d\n", id, n)
}

func runTriggerMigrationBatchCutover(c *cmdContext) {
	id := mustParsePosID("trigger-migration-batch-cutover", c.args[1])
	cutoverAt := parseOptionalCutoverFlag("trigger-migration-batch-cutover", c.args[2:])
	n, err := c.dir.TriggerMigrationBatchCutover(id, cutoverAt)
	if err != nil {
		log.Fatalf("hermex-admin: trigger-migration-batch-cutover: %v", err)
	}
	outf("batch=%d cutover_queued=%d\n", id, n)
}

func parseOptionalCutoverFlag(cmdName string, args []string) int64 {
	fs := newCLIFlagSet(cmdName)
	at := fs.Int64("cutover-at", 0, "optional unix timestamp")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, err)
	}
	return max(0, *at)
}

func runPauseMigrationBatch(c *cmdContext) {
	id := mustParsePosID("pause-migration-batch", c.args[1])
	ok, err := c.dir.PauseMigrationBatch(id)
	if err != nil {
		log.Fatalf("hermex-admin: pause-migration-batch: %v", err)
	}
	outf("batch=%d paused=%t\n", id, ok)
}

func runResumeMigrationBatch(c *cmdContext) {
	id := mustParsePosID("resume-migration-batch", c.args[1])
	ok, err := c.dir.ResumeMigrationBatch(id)
	if err != nil {
		log.Fatalf("hermex-admin: resume-migration-batch: %v", err)
	}
	outf("batch=%d resumed=%t\n", id, ok)
}

func runCancelMigrationBatch(c *cmdContext) {
	id := mustParsePosID("cancel-migration-batch", c.args[1])
	ok, err := c.dir.CancelMigrationBatch(id)
	if err != nil {
		log.Fatalf("hermex-admin: cancel-migration-batch: %v", err)
	}
	outf("batch=%d cancelled=%t\n", id, ok)
}

func runDeleteMigrationBatch(c *cmdContext) {
	id := mustParsePosID("delete-migration-batch", c.args[1])
	ok, err := c.dir.DeleteMigrationBatch(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: delete-migration-batch: deleted=%t err=%v", ok, err)
	}
	outf("batch=%d deleted=true\n", id)
}
