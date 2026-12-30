package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/migrateops"
	"hermex/internal/objectstore"
)

var migrateSubcommands = []command{
	{
		name:    "migrate",
		args:    "verify --email=<addr> [--source=imap|m365_graph|google_workspace|pst] [options]...",
		note:    "run Shadow Parity verification comparing source mailbox against target hermEX store (exit 0=pass, 1=drift, 2=error)",
		minArgs: 3, maxArgs: 0,
		run: runMigrateSubcommand,
	},
}

func init() {
	commands = append(commands, migrateSubcommands...)
}

type migrateVerifyFlags struct {
	email      *string
	source     *string
	endpointID *int64
	jobID      *int64
	sourceUser *string
	host       *string
	port       *int
	tlsMode    *string
	noVerify   *bool
	pass       *string
	authMode   *string
	accessTok  *string
	refreshTok *string
	tokenURL   *string
	clientID   *string
	clientSec  *string
	scopes     *string
	baseURL    *string
	pstFile    *string
	folder     *string
	exclude    *string
	deep       *bool
	tolBytes   *int64
	tolPct     *float64
	jsonOut    *bool
}

func bindMigrateVerifyFlags(fs *flag.FlagSet) migrateVerifyFlags {
	return migrateVerifyFlags{
		email:      fs.String("email", "", "target hermEX email address"),
		source:     fs.String("source", "", "imap|m365_graph|google_workspace|pst"),
		endpointID: fs.Int64("endpoint-id", 0, "stored migration endpoint ID"),
		jobID:      fs.Int64("job-id", 0, "optional migration job ID"),
		sourceUser: fs.String("source-user", "", "source mailbox identity"),
		host:       fs.String("host", "", "source IMAP host"),
		port:       fs.Int("port", 0, "source IMAP port"),
		tlsMode:    fs.String("tls", "ssl", "ssl|starttls|none"),
		noVerify:   fs.Bool("no-verify", false, "skip TLS certificate verification"),
		pass:       fs.String("password", "", "source password"),
		authMode:   fs.String("auth-mode", "", "password|xoauth2|oauthbearer"),
		accessTok:  fs.String("access-token", "", "OAuth2 access token"),
		refreshTok: fs.String("refresh-token", "", "OAuth2 refresh token"),
		tokenURL:   fs.String("token-url", "", "OAuth2 token endpoint URL"),
		clientID:   fs.String("client-id", "", "OAuth2 client ID"),
		clientSec:  fs.String("client-secret", "", "OAuth2 client secret"),
		scopes:     fs.String("scopes", "", "OAuth2 scopes"),
		baseURL:    fs.String("base-url", "", "optional Graph or Gmail base URL override"),
		pstFile:    fs.String("pst-file", "", "local path to ANSI/Unicode PST archive"),
		folder:     fs.String("folder", "", "optional IMAP folder prefix"),
		exclude:    fs.String("exclude", "", "comma-separated excluded IMAP folder prefixes"),
		deep:       fs.Bool("deep", false, "include normalized body/attachment hash"),
		tolBytes:   fs.Int64("size-tolerance-bytes", 0, "allowed folder byte delta"),
		tolPct:     fs.Float64("size-tolerance-pct", 0, "allowed folder size delta percentage (0..100)"),
		jsonOut:    fs.Bool("json", false, "print JSON output"),
	}
}

func runMigrateSubcommand(c *cmdContext) {
	sub := strings.ToLower(strings.TrimSpace(c.args[1]))
	if sub != "verify" {
		log.Printf("hermex-admin: migrate: unknown subcommand %q (expected: verify)", c.args[1])
		os.Exit(2)
	}
	code := executeCLIMigrateVerify(c, c.args[2:])
	if code != 0 {
		os.Exit(code)
	}
}

func executeCLIMigrateVerify(c *cmdContext, args []string) int {
	fs := newCLIFlagSet("migrate verify")
	f := bindMigrateVerifyFlags(fs)
	if err := fs.Parse(args); err != nil {
		log.Printf("hermex-admin: migrate verify: %v", err)
		return 2
	}
	email := strings.ToLower(strings.TrimSpace(*f.email))
	if email == "" {
		log.Printf("hermex-admin: migrate verify: --email is required")
		return 2
	}
	u, found, err := c.dir.GetUser(email)
	if err != nil || !found {
		log.Printf("hermex-admin: migrate verify: user %q not found (%v)", email, err)
		return 2
	}
	startedAt := time.Now().UnixMilli()
	opts, closer, err := buildCLIVerifyOptions(c, u, f)
	if err != nil {
		log.Printf("hermex-admin: migrate verify: %v", err)
		return 2
	}
	defer closer()
	rep, vErr := runCLIVerifyAgainstTarget(c, u, opts)
	finishedAt := time.Now().UnixMilli()
	if vErr != nil {
		saveCLIVerificationError(c, u, *f.jobID, *f.endpointID, opts, vErr.Error(), startedAt, finishedAt)
		log.Printf("hermex-admin: migrate verify: %v", vErr)
		return 2
	}
	id := saveCLIVerificationReport(c, u, *f.jobID, *f.endpointID, rep, startedAt, finishedAt)
	printCLIVerifyOutput(id, rep, *f.jsonOut)
	if rep.Passed {
		return 0
	}
	return 1
}

func buildCLIVerifyOptions(c *cmdContext, u directory.UserDetail, f migrateVerifyFlags) (migrateops.VerifyOptions, func(), error) {
	noop := func() {}
	base := migrateops.VerifyOptions{
		TargetEmail:        u.Username,
		Deep:               *f.deep,
		SizeToleranceBytes: *f.tolBytes,
		SizeTolerancePct:   *f.tolPct,
		FolderPrefix:       strings.TrimSpace(*f.folder),
		Exclude:            splitCSVTrim(*f.exclude),
	}
	fs, ok, fsErr := c.dir.GetFetchSettings()
	allowInternal := fsErr == nil && ok && fs.AllowInternalSources
	if *f.endpointID > 0 {
		ep, found, err := c.dir.GetMigrationEndpointWithSecrets(*f.endpointID)
		if err != nil || !found {
			return migrateops.VerifyOptions{}, noop, fmt.Errorf("endpoint %d not found (%v)", *f.endpointID, err)
		}
		opts, oErr := migrateops.BuildVerifyOptionsFromEndpoint(ep, *f.sourceUser, *f.accessTok, allowInternal, base)
		return opts, noop, oErr
	}
	kind := inferCLIVerifySource(*f.source, *f.pstFile)
	if !directory.ValidMigrationVerifySource(kind) {
		return migrateops.VerifyOptions{}, noop, fmt.Errorf("unsupported --source %q (allowed: imap, m365_graph, google_workspace, pst)", kind)
	}
	return buildCLIVerifyInline(kind, f, allowInternal, base)
}

func inferCLIVerifySource(rawSource, pstFile string) string {
	s := strings.ToLower(strings.TrimSpace(rawSource))
	if s == "" && strings.TrimSpace(pstFile) != "" {
		return directory.MigrationVerifySourcePST
	}
	return s
}

func buildCLIVerifyInline(kind string, f migrateVerifyFlags, allowInternal bool, base migrateops.VerifyOptions) (migrateops.VerifyOptions, func(), error) {
	noop := func() {}
	base.SourceKind = kind
	switch kind {
	case directory.MigrationVerifySourcePST:
		return openPSTVerifySource(strings.TrimSpace(*f.pstFile), base)
	case directory.MigrationVerifySourceIMAP:
		opts, err := buildCLIIMAPVerifyOpts(f, allowInternal, base)
		return opts, noop, err
	case directory.MigrationVerifySourceGraph:
		opts, err := buildCLICloudVerifyOpts(kind, f, allowInternal, base)
		return opts, noop, err
	case directory.MigrationVerifySourceGoogle:
		opts, err := buildCLICloudVerifyOpts(kind, f, allowInternal, base)
		return opts, noop, err
	default:
		return migrateops.VerifyOptions{}, noop, errors.New("unsupported verification source")
	}
}

func openPSTVerifySource(rawPath string, base migrateops.VerifyOptions) (migrateops.VerifyOptions, func(), error) {
	if rawPath == "" {
		return migrateops.VerifyOptions{}, func() {}, errors.New("--pst-file is required for --source=pst")
	}
	clean := filepath.Clean(rawPath)
	fh, err := os.Open(clean)
	if err != nil {
		return migrateops.VerifyOptions{}, func() {}, err
	}
	info, sErr := fh.Stat()
	if sErr != nil {
		closeLogged(clean, fh)
		return migrateops.VerifyOptions{}, func() {}, sErr
	}
	base.SourceRef = filepath.Base(clean)
	base.PSTReader = fh
	base.PSTSize = info.Size()
	return base, func() { closeLogged(clean, fh) }, nil
}

func buildCLIIMAPVerifyOpts(f migrateVerifyFlags, allowInternal bool, base migrateops.VerifyOptions) (migrateops.VerifyOptions, error) {
	if strings.TrimSpace(*f.host) == "" || strings.TrimSpace(*f.sourceUser) == "" {
		return migrateops.VerifyOptions{}, errors.New("--host and --source-user are required for --source=imap")
	}
	mode, port := resolveCLIIMAPPort(*f.tlsMode, *f.port)
	tp, err := buildCLIVerifyTokenProvider(f, allowInternal)
	if err != nil {
		return migrateops.VerifyOptions{}, err
	}
	base.SourceRef = strings.TrimSpace(*f.host)
	base.IMAP = migrateops.IMAPSyncConfig{
		Host:          strings.TrimSpace(*f.host),
		Port:          port,
		TLSMode:       mode,
		VerifyTLS:     !*f.noVerify,
		User:          strings.TrimSpace(*f.sourceUser),
		Pass:          *f.pass,
		AuthMode:      normalizeCLIIMAPAuthMode(*f.authMode),
		AccessToken:   *f.accessTok,
		TokenSource:   tp,
		AllowInternal: allowInternal,
	}
	return base, nil
}

func buildCLICloudVerifyOpts(kind string, f migrateVerifyFlags, allowInternal bool, base migrateops.VerifyOptions) (migrateops.VerifyOptions, error) {
	if strings.TrimSpace(*f.sourceUser) == "" {
		return migrateops.VerifyOptions{}, errors.New("--source-user is required for cloud verification")
	}
	tp, err := buildCLIVerifyTokenProvider(f, allowInternal)
	if err != nil || tp == nil {
		return migrateops.VerifyOptions{}, errors.New("valid OAuth credentials are required for cloud verification")
	}
	base.SourceRef = firstNonEmptyCLI(*f.baseURL, kind)
	if kind == directory.MigrationVerifySourceGraph {
		base.Graph = migrateops.GraphConfig{
			BaseURL:       strings.TrimSpace(*f.baseURL),
			SourceUser:    strings.TrimSpace(*f.sourceUser),
			TokenSource:   tp,
			VerifyTLS:     !*f.noVerify,
			AllowInternal: allowInternal,
		}
		return base, nil
	}
	base.Google = migrateops.GoogleConfig{
		GmailBaseURL:  strings.TrimSpace(*f.baseURL),
		SourceUser:    strings.TrimSpace(*f.sourceUser),
		TokenSource:   tp,
		VerifyTLS:     !*f.noVerify,
		AllowInternal: allowInternal,
	}
	return base, nil
}

func buildCLIVerifyTokenProvider(f migrateVerifyFlags, allowInternal bool) (*migrateops.TokenProvider, error) {
	if strings.TrimSpace(*f.accessTok) == "" && strings.TrimSpace(*f.refreshTok) == "" && strings.TrimSpace(*f.clientSec) == "" {
		return nil, nil
	}
	return migrateops.NewTokenProvider(migrateops.OAuthConfig{
		Mode:          *f.authMode,
		TokenURL:      *f.tokenURL,
		ClientID:      *f.clientID,
		ClientSecret:  *f.clientSec,
		RefreshToken:  *f.refreshTok,
		AccessToken:   *f.accessTok,
		Scopes:        *f.scopes,
		VerifyTLS:     !*f.noVerify,
		AllowInternal: allowInternal,
	})
}

func runCLIVerifyAgainstTarget(c *cmdContext, u directory.UserDetail, opts migrateops.VerifyOptions) (migrateops.ParityReport, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if nodeID, remote := c.maint().remoteUserNode(u.Username); remote {
		opts.TargetSnapshotFunc = func(cCtx context.Context, deep bool, mode string) (objectstore.ParitySnapshot, error) {
			return c.bridge.AdminMigrationSnapshot(cCtx, nodeID, u.Maildir, deep, mode)
		}
		return migrateops.VerifyMigration(ctx, nil, opts)
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		return migrateops.ParityReport{}, err
	}
	defer closeLogged(u.Username, st)
	return migrateops.VerifyMigration(ctx, st, opts)
}

func saveCLIVerificationReport(c *cmdContext, u directory.UserDetail, jobID, epID int64, rep migrateops.ParityReport, startedAt, finishedAt int64) int64 {
	raw, err := json.Marshal(rep)
	if err != nil {
		raw = []byte("{}")
	}
	id, cErr := c.dir.CreateMigrationVerification(directory.MigrationVerification{
		DomainID: u.DomainID, JobID: jobID, EndpointID: epID,
		SourceKind: rep.SourceKind, SourceRef: rep.SourceRef, TargetEmail: u.Username,
		Status: rep.Status, Passed: rep.Passed, DeepMode: rep.DeepMode,
		SizeToleranceBytes: rep.SizeToleranceBytes, SizeTolerancePct: rep.SizeTolerancePct,
		FoldersMatched: rep.FoldersMatched, FoldersMissing: rep.FoldersMissing, FoldersExtra: rep.FoldersExtra,
		MessagesMatched: rep.MessagesMatched, MessagesMissing: rep.MessagesMissing, MessagesExtra: rep.MessagesExtra,
		HashMismatches: rep.HashMismatches, SizeMismatches: rep.SizeMismatches,
		SourceBytes: rep.SourceBytes, TargetBytes: rep.TargetBytes,
		ReportJSON: string(raw), Actor: "cli", StartedAt: startedAt, FinishedAt: finishedAt,
	})
	if cErr != nil {
		log.Printf("hermex-admin: migrate verify: save report: %v", cErr)
		return 0
	}
	return id
}

func saveCLIVerificationError(c *cmdContext, u directory.UserDetail, jobID, epID int64, opts migrateops.VerifyOptions, errMsg string, startedAt, finishedAt int64) {
	if _, cErr := c.dir.CreateMigrationVerification(directory.MigrationVerification{
		DomainID: u.DomainID, JobID: jobID, EndpointID: epID,
		SourceKind: opts.SourceKind, SourceRef: opts.SourceRef, TargetEmail: u.Username,
		Status: directory.MigrationVerifyStatusError, Passed: false, DeepMode: opts.Deep,
		SizeToleranceBytes: opts.SizeToleranceBytes, SizeTolerancePct: opts.SizeTolerancePct,
		ReportJSON: "{}", ErrorMessage: errMsg, Actor: "cli", StartedAt: startedAt, FinishedAt: finishedAt,
	}); cErr != nil {
		log.Printf("hermex-admin: migrate verify: save error report: %v", cErr)
	}
}

func printCLIVerifyOutput(id int64, rep migrateops.ParityReport, asJSON bool) {
	if asJSON {
		b, err := json.MarshalIndent(map[string]any{"id": id, "report": rep}, "", "  ")
		if err != nil {
			log.Printf("hermex-admin: migrate verify: marshal output: %v", err)
			return
		}
		outln(string(b))
		return
	}
	outf("verification=%d status=%s passed=%t source=%s target=%s deep=%t\n", id, rep.Status, rep.Passed, rep.SourceKind, rep.TargetEmail, rep.DeepMode)
	outf("folders: matched=%d missing=%d extra=%d\n", rep.FoldersMatched, rep.FoldersMissing, rep.FoldersExtra)
	outf("messages: matched=%d missing=%d extra=%d hash_mismatch=%d size_mismatch=%d bytes=%d/%d\n",
		rep.MessagesMatched, rep.MessagesMissing, rep.MessagesExtra, rep.HashMismatches, rep.SizeMismatches, rep.SourceBytes, rep.TargetBytes)
}

func splitCSVTrim(raw string) []string {
	var out []string
	for p := range strings.SplitSeq(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
