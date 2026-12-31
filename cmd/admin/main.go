// Command admin provisions the hermEX directory: it ensures the schema and
// creates domains, users, and aliases in the directory database, and serves the
// admin API.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/admin"
	"hermex/internal/atomicfile"
	"hermex/internal/authlimit"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/ediscovery"
	"hermex/internal/health"
	"hermex/internal/httplimit"
	"hermex/internal/ldapauth"
	"hermex/internal/ldapsync"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/migrateops"
	"hermex/internal/mrm"
	"hermex/internal/mta"
	"hermex/internal/notify"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/reload"
	"hermex/internal/replication"
	"hermex/internal/serve"
	"hermex/internal/tlscert"
	"hermex/internal/zap"
)

// The admin server consumes the directory through its own interface; this proves
// the concrete *SQLDirectory satisfies it.
var _ admin.Directory = (*directory.SQLDirectory)(nil)

// cmdContext is what a subcommand is handed: the opened directory and database,
// the loaded config, optional cluster routing handles, and the command line from the command name onward.
type cmdContext struct {
	dir     *directory.SQLDirectory
	cfg     *config.Config
	cfgPath string
	db      *sql.DB
	router  *cluster.Router
	bridge  *podbridge.Client
	repl    *replication.Engine
	args    []string
}

// command is one hermex-admin subcommand. The table below is the SINGLE source
// for both the dispatch and the help text: a command added to one is a command
// added to the other, so the help can never describe a command that is not
// there, nor omit one that is.
//
// minArgs and maxArgs count the command name itself. Zero means unchecked, which
// is what a command taking any number of arguments uses.
type command struct {
	name    string
	args    string // the argument summary shown after the name
	note    string // the parenthetical explanation, empty for none
	minArgs int
	maxArgs int
	run     func(c *cmdContext)
}

var commands = []command{
	{name: "ensure-schema", note: "apply pending directory migrations; every daemon does this at startup too",
		run: func(*cmdContext) { outln("schema ensured") }},
	{name: "create-domain", args: "<domainname> [--max-users=N]", minArgs: 2, maxArgs: 3, run: runCreateDomain},
	{name: "create-user", args: "<email> <password> <--name|--givenname+--surname> [options]...",
		note:    "create a user or shared mailbox: --name=N or --givenname=G --surname=S required; --shared, --status, --lang, --timezone",
		minArgs: 4, maxArgs: 0, run: runCreateUser},
	{name: "create-alias", args: "<alias-address> <user-email>", minArgs: 3, maxArgs: 3, run: runCreateAlias},
	{name: "provision-mailboxes", note: "create the mailbox of every account that has none on disk; existing mailboxes are not touched",
		run: runProvisionMailboxes},
	{name: "set-password", args: "<email> <password> [--no-force-change] [--keep-sessions]",
		note:    "reset a password; by default the account must change it at the next login and every live session ends",
		minArgs: 3, maxArgs: 5, run: runSetPassword},
	{name: "create-contact", args: "<email> <domain> [display-name]", note: "an org mail contact in the GAL",
		minArgs: 3, maxArgs: 4, run: runCreateContact},
	{name: "update-contact", args: "<email> <display-name>", note: "rename; an empty name clears it",
		minArgs: 3, maxArgs: 3, run: runUpdateContact},
	{name: "delete-contact", args: "<email>", minArgs: 2, maxArgs: 2, run: runDeleteContact},
	{name: "list-contacts", args: "[domain]", minArgs: 1, maxArgs: 2, run: runListContacts},
	{name: "check-mailbox", args: "<email|all> [--repair] [--recover]",
		note:    "report store damage; --repair rebuilds the IMAP index, --recover rebuilds a damaged database and LOSES the rows on its damaged pages",
		minArgs: 2, maxArgs: 4, run: runCheckMailbox},
	{name: "sweep-content", args: "<email>", note: "reclaim orphan content files; refuses while the mailbox is in use",
		minArgs: 2, maxArgs: 2, run: runSweepContent},
	{name: "prune-eml", args: "<email|all> [days]", note: "reclaim cached wire copies older than N days, default 30",
		minArgs: 2, maxArgs: 3, run: runPruneEML},
	{name: "backfill-previews", args: "<email|all>",
		note:    "fill the message-list snippet and attachment flag on rows indexed before those columns existed",
		minArgs: 2, maxArgs: 2, run: runBackfillPreviews},
	{name: "backfill-search", args: "<email|all> [--rebuild]",
		note:    "populate or rebuild the FTS5 full-text search index for existing messages",
		minArgs: 2, maxArgs: 3, run: runBackfillSearch},
	{name: "move-mail", args: "<email> <src-folder> <dst-folder> <uid>... [--copy]",
		note:    "relocate messages between two folders of one mailbox",
		minArgs: 5, run: runMoveMail},
	{name: "backup-mail", args: "<email|all> <dest-dir>", note: "consistent copy of mail content; safe on a live mailbox",
		minArgs: 3, maxArgs: 3, run: runBackupMail},
	{name: "export-dkim", args: "<domain>", note: "write the domain's DKIM private key to stdout",
		minArgs: 2, maxArgs: 2, run: func(c *cmdContext) { exportDKIM(c.dir, c.args[1]) }},
	{name: "ldap-sync", args: "<connection-id>", note: "import each bound domain's LDAP/AD accounts from the connection",
		minArgs: 2, maxArgs: 2, run: runLDAPSync},
	{name: "grant-admin", args: "<email> <system|org|domain> [scope-id]",
		note:    "give the account an admin role; scope-id is the org or domain id, omitted for system",
		minArgs: 3, maxArgs: 4, run: runGrantAdmin},
	{name: "list-sessions", args: "<email>", note: "the account's live webmail and panel sessions",
		minArgs: 2, maxArgs: 2, run: func(c *cmdContext) { listSessions(c.dir, c.args[1]) }},
	{name: "revoke-sessions", args: "<email>", note: "end every live session of the account; compromise response",
		minArgs: 2, maxArgs: 2, run: func(c *cmdContext) { revokeSessions(c.dir, c.args[1]) }},
	{name: "add-health-target", args: "<name> <url>",
		note:    "add a daemon to the Live status page; a name already present is left unchanged",
		minArgs: 3, maxArgs: 3, run: runAddHealthTarget},
	{name: "generate-dkim", args: "<domain> [selector] [--key-type=rsa|ed25519]",
		note:    "give the domain a DKIM key, stored disabled; a domain that has one keeps it",
		minArgs: 2, maxArgs: 4, run: runGenerateDKIM},
	{name: "enable-dkim", args: "<domain> [selector]", note: "start signing with the domain's key once its record is published",
		minArgs: 2, maxArgs: 3, run: runEnableDKIM},
	{name: "dns-records", args: "<domain>", note: "print the records the domain must publish: type, name, value per line",
		minArgs: 2, maxArgs: 2, run: runDNSRecords},
	{name: "set-av-scan", args: "<domain> <on|off|options>...", note: "turn antivirus scanning on or off (--inbound=on|off --outbound=on|off)",
		minArgs: 3, maxArgs: 0, run: runSetAVScan},
	{name: "set-tls-acme", args: "<email> --agree-tos [--ca-url=<url>]",
		note:    "obtain the front door's certificates from Let's Encrypt; takes effect when the gateway restarts",
		minArgs: 3, maxArgs: 4, run: runSetTLSACME},
	{name: "set-mtasts", args: "<off|testing|none|enforce> [max-age] [--confirm-enforce]",
		note:    "publish this server's MTA-STS policy, or stop with off; enforce needs --confirm-enforce",
		minArgs: 2, maxArgs: 4, run: runSetMTASTS},
	{name: "serve", note: "run the admin API HTTP server", run: runServe},
}

// closeLogged closes c and prints a failure, so a store, spool or database that
// could not release its lock or flush its last write leaves a line in the
// operator's output instead of a clean-looking run.
func closeLogged(what string, c interface{ Close() error }) {
	if err := c.Close(); err != nil {
		log.Printf("hermex-admin: close %s: %v", what, err)
	}
}

// lookup returns the command with that name.
func lookup(name string) (command, bool) {
	for _, c := range commands {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

// accepts reports whether the command takes this many arguments, counting the
// command name.
func (c command) accepts(n int) bool {
	if c.minArgs > 0 && n < c.minArgs {
		return false
	}
	return c.maxArgs <= 0 || n <= c.maxArgs
}

func usage() {
	errln("usage: hermex-admin -config <file> <command> [args]")
	errln("commands:")
	// The notes line up in a column, which is what makes a list this long
	// readable. The width comes from the table rather than from padding baked
	// into each string, so adding a command cannot leave the column ragged.
	width := 0
	for _, c := range commands {
		if c.note == "" {
			continue
		}
		if n := len(c.signature()); n > width {
			width = n
		}
	}
	for _, c := range commands {
		sig := c.signature()
		if c.note == "" {
			errln("  " + sig)
			continue
		}
		errf("  %-*s   (%s)\n", width, sig, c.note)
	}
	if err := outputErr(); err != nil {
		log.Printf("hermex-admin: usage text not delivered: %v", err)
	}
	os.Exit(2)
}

// signature is the command as it is typed: its name and its arguments.
func (c command) signature() string {
	if c.args == "" {
		return c.name
	}
	return c.name + " " + c.args
}

func main() {
	cfgPath := flag.String("config", "/etc/hermex/config.json", "path to the JSON config file")
	flag.Parse()
	args := flag.Args()
	if len(args) < 1 {
		usage()
	}
	if err := dropPrivilegesIfRoot(); err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	defer closeLogged("the directory database", db)
	dir := directory.NewSQL(db)
	// At-rest wrapping for the private keys the directory stores (DKIM signing
	// keys, uploaded TLS keys). An unset secret leaves them in plaintext and says
	// so on startup.
	dir.SetKeySecret(cfg.KeyWrapSecret())
	if err := dir.EnsureSchema(); err != nil {
		log.Fatalf("hermex-admin: schema: %v", err)
	}
	directory.RegisterHoldResolver(dir)
	directory.RegisterItemVersionResolver(dir)

	cmd, ok := lookup(args[0])
	if !ok || !cmd.accepts(len(args)) {
		usage()
	}
	cc := &cmdContext{dir: dir, cfg: cfg, cfgPath: *cfgPath, db: db, args: args}
	if cmd.name != "serve" {
		initClusterContext(cc, nil)
	}
	cmd.run(cc)
	if err := outputErr(); err != nil {
		log.Fatalf("hermex-admin: %s: the report was not delivered: %v", cmd.name, err)
	}
	recordCLIAudit(dir, cmd.name, args)
}

func parseCreateDomainMaxUsers(args []string) (int64, bool, error) {
	if len(args) == 0 {
		return 0, false, nil
	}
	if len(args) > 1 {
		return 0, false, fmt.Errorf("unexpected argument %q", args[1])
	}
	val, ok := strings.CutPrefix(args[0], "--max-users=")
	if !ok {
		return 0, false, fmt.Errorf("unknown option %q", args[0])
	}
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil || n < 0 {
		return 0, false, fmt.Errorf("invalid max-users %q", val)
	}
	return n, true, nil
}

func runCreateDomain(c *cmdContext) {
	domName := c.args[1]
	maxUsers, hasMax, err := parseCreateDomainMaxUsers(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: create-domain: %v", err)
	}
	id, err := c.dir.CreateDomain(domName, c.cfg.HomedirFor(domName))
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if hasMax {
		cur, ok, gErr := c.dir.GetDomain(id)
		if gErr != nil || !ok {
			log.Fatalf("hermex-admin: create-domain: read created domain: %v", gErr)
		}
		upd := directory.DomainUpdate{
			Status:               cur.Status,
			MaxUser:              maxUsers,
			Title:                cur.Title,
			Address:              cur.Address,
			AdminName:            cur.AdminName,
			Tel:                  cur.Tel,
			PlusAddressing:       cur.PlusAddressing,
			MTASTSEnabled:        cur.MTASTSEnabled,
			WKDEnabled:           cur.WKDEnabled,
			AutocryptEnabled:     cur.AutocryptEnabled,
			HKPEnabled:           cur.HKPEnabled,
			DANEEnabled:          cur.DANEEnabled,
			SieveRuleMode:        cur.SieveRuleMode,
			DefaultRelayPriority: cur.DefaultRelayPriority,
		}
		if updated, uErr := c.dir.UpdateDomain(id, upd); uErr != nil || !updated {
			if uErr != nil {
				log.Fatalf("hermex-admin: create-domain: set max-users: %v", uErr)
			}
			log.Fatalf("hermex-admin: create-domain: domain %d not found during max-users update", id)
		}
	}
	outf("domain %s created\n", domName)
}

func runCreateUser(c *cmdContext) {
	email, password := c.args[1], c.args[2]
	opts, err := parseUserUpdateOptions(c.args[3:])
	if err != nil {
		log.Fatalf("hermex-admin: create-user: %v", err)
	}
	props, err := validateCreateUserContact(opts)
	if err != nil {
		log.Fatalf("hermex-admin: create-user: %v", err)
	}
	maildir := c.cfg.MaildirFor(email)
	if _, err := c.dir.CreateUser(email, password, maildir); err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if ok, perr := c.dir.SetUserProperties(email, props); perr != nil || !ok {
		log.Fatalf("hermex-admin: create-user profile: updated=%t err=%v", ok, perr)
	}
	applyCreateUserDefaults(c, email, maildir)
	applyCreateUserOptions(c.dir, email, c.args[3:])
	maybeSendCLIWelcome(c.dir, c.cfg.Hostname, email, props[directory.PropDisplayName])
	outf("user %s created\n", email)
}

func runProvisionMailboxes(c *cmdContext) {
	created, skipped, totalCreated, totalSkipped, err := c.maint().provisionMailboxes(context.Background())
	for _, md := range created {
		outf("mailbox created: %s\n", md)
	}
	for _, md := range skipped {
		outf("skipped, not under a mounted data root: %s\n", md)
	}
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	outf("%d mailbox(es) created, %d skipped\n", totalCreated, totalSkipped)
}

func runCreateAlias(c *cmdContext) {
	if err := c.dir.CreateAlias(c.args[1], c.args[2]); err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	outf("alias %s -> %s created\n", c.args[1], c.args[2])
}

func runCreateContact(c *cmdContext) {
	name := ""
	if len(c.args) == 4 {
		name = c.args[3]
	}
	if _, err := c.dir.CreateContact(c.args[1], name, c.args[2]); err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	outf("contact %s created\n", c.args[1])
}

func runUpdateContact(c *cmdContext) {
	found, err := c.dir.UpdateContact(c.args[1], c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: no such contact: %s", c.args[1])
	}
	outf("contact %s updated\n", c.args[1])
}

func runDeleteContact(c *cmdContext) {
	removed, err := c.dir.DeleteContact(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if !removed {
		log.Fatalf("hermex-admin: no such contact: %s", c.args[1])
	}
	outf("contact %s deleted\n", c.args[1])
}

func runListContacts(c *cmdContext) {
	var contacts []directory.ContactInfo
	var err error
	if len(c.args) > 1 {
		domID, resErr := resolveDomainID(c.dir, c.args[1])
		if resErr != nil {
			log.Fatalf("hermex-admin: list-contacts: %v", resErr)
		}
		contacts, err = c.dir.ListContactsInDomain(domID)
	} else {
		contacts, err = c.dir.ListContacts()
	}
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	for _, ct := range contacts {
		outf("%s\t%s\t%s\t%s\n", ct.Address, ct.DisplayName, ct.Domain, ct.LDAPID)
	}
}

func runSweepContent(c *cmdContext) {
	removed, err := c.maint().sweepContent(context.Background(), c.args[1])
	if errors.Is(err, objectstore.ErrMailboxBusy) || (err != nil && strings.Contains(strings.ToLower(err.Error()), "busy")) {
		log.Fatalf("hermex-admin: %s is open by a running daemon or another session; "+
			"stop the mail services for this mailbox and retry", c.args[1])
	}
	if err != nil {
		log.Fatalf("hermex-admin: sweep: %v", err)
	}
	outf("swept %d orphan content file(s) from %s\n", removed, c.args[1])
}

func runPruneEML(c *cmdContext) {
	days := defaultEMLPruneDays
	if len(c.args) == 3 {
		n, err := strconv.Atoi(c.args[2])
		if err != nil || n < 0 {
			log.Fatalf("hermex-admin: days %q: want a non-negative whole number", c.args[2])
		}
		days = n
	}
	files, boxes, opened, reclaimed, first, err := c.maint().pruneEML(context.Background(), c.args[1], days, func(md string, wErr error) {
		log.Printf("hermex-admin: prune/open %s: %v", md, wErr)
	})
	if err != nil {
		log.Fatalf("hermex-admin: prune-eml: %v", err)
	}
	if opened == 0 && first != "" {
		log.Fatalf("hermex-admin: no mailbox opened; the first was %s. Run this where the mailbox paths resolve.", first)
	}
	outf("pruned %d cached wire copies (%d bytes) from %d mailbox(es)\n", files, reclaimed, boxes)
}

func runBackfillPreviews(c *cmdContext) {
	rows, boxes, opened, first, err := c.maint().backfillPreviews(context.Background(), c.args[1], func(md string, wErr error) {
		log.Printf("hermex-admin: backfill/open %s: %v", md, wErr)
	})
	if err != nil {
		log.Fatalf("hermex-admin: backfill-previews: %v", err)
	}
	if opened == 0 && first != "" {
		log.Fatalf("hermex-admin: no mailbox opened; the first was %s. Run this where the mailbox paths resolve.", first)
	}
	outf("filled %d message row(s) in %d mailbox(es)\n", rows, boxes)
}

func runBackfillSearch(c *cmdContext) {
	rebuild := false
	if len(c.args) == 3 {
		if c.args[2] != "--rebuild" {
			log.Fatalf("hermex-admin: backfill-search: unknown option %q (only --rebuild is accepted)", c.args[2])
		}
		rebuild = true
	}
	rows, boxes, opened, first, err := c.maint().backfillSearch(context.Background(), c.args[1], rebuild, func(md string, wErr error) {
		log.Printf("hermex-admin: backfill-search/open %s: %v", md, wErr)
	})
	if err != nil {
		log.Fatalf("hermex-admin: backfill-search: %v", err)
	}
	if opened == 0 && first != "" {
		log.Fatalf("hermex-admin: no mailbox opened; the first was %s. Run this where the mailbox paths resolve.", first)
	}
	outf("indexed %d message(s) in %d mailbox(es)\n", rows, boxes)
}

func runBackupMail(c *cmdContext) {
	target, dest := c.args[1], c.args[2]
	done, total, opened, firstSrc, sharedOK, err := c.maint().backupMail(context.Background(), target, dest)
	if err != nil {
		log.Fatalf("hermex-admin: backup-mail: %v", err)
	}
	if opened == 0 && total > 0 {
		log.Fatalf("hermex-admin: no mailbox opened; the first was %s. Run this where the mailbox paths resolve.", firstSrc)
	}
	outf("backed up %d of %d mailbox(es) to %s\n", done, total, dest)
	if done < total || (target == "all" && !sharedOK) {
		os.Exit(1)
	}
}

func runLDAPSync(c *cmdContext) {
	connID, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: connection id %q: %v", c.args[1], err)
	}
	bindings, err := c.dir.ListLDAPBindings(connID)
	if err != nil {
		log.Fatalf("hermex-admin: ldap bindings: %v", err)
	}
	if len(bindings) == 0 {
		log.Fatalf("hermex-admin: LDAP connection %d has no bound domain", connID)
	}
	ids := make([]int64, len(bindings))
	for i, b := range bindings {
		ids[i] = b.ID
	}
	summary, err := ldapsync.RunBindings(ids, c.dir, ldapauth.New(), c.dir, c.cfg.MaildirFor,
		func(f string, a ...any) { log.Printf("hermex-admin: "+f, a...) })
	if summary != "" {
		outf("ldap-sync connection %d: %s\n", connID, summary)
	}
	if err != nil {
		log.Fatalf("hermex-admin: ldap sync: %v", err)
	}
	now := time.Now().Unix()
	for idx := range ids {
		if recErr := c.dir.RecordLDAPBindingSynced(ids[idx], now); recErr != nil {
			log.Printf("hermex-admin: record sync time for binding %d: %v", ids[idx], recErr)
		}
	}
}

func runGrantAdmin(c *cmdContext) {
	uid, ok, err := c.dir.UserID(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: unknown user: %s", c.args[1])
	}
	var scope int64
	if len(c.args) == 4 {
		if scope, err = strconv.ParseInt(c.args[3], 10, 64); err != nil {
			log.Fatalf("hermex-admin: scope id %q: %v", c.args[3], err)
		}
	}
	if err := c.dir.GrantAdminRole(uid, c.args[2], scope); err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	outf("granted %s the %s admin role (scope %d)\n", c.args[1], c.args[2], scope)
}

// attachLogReader gives the panel its log viewer when a log store is
// configured. Returns nil when none is: the panel serves without one, because
// the log store is not something the mail path or the panel depends on.
func attachLogReader(srv *admin.Server, cfg *config.Config) *logging.Reader {
	dsn := cfg.LogDSN()
	if dsn == "" {
		return nil
	}
	reader, err := logging.NewReader(dsn)
	if err != nil {
		log.Fatalf("hermex-admin: log reader: %v", err)
	}
	srv.SetLogReader(reader)
	return reader
}

// runServe runs the admin API HTTP server until the process is signalled.
// importHealthTargets copies the legacy config.json health_targets list into
// the directory once, while the table is still empty, so an upgrade keeps the
// Live status monitor it had. After that the panel owns the list and the config
// value is ignored.
func importHealthTargets(dir *directory.SQLDirectory, cfg *config.Config) {
	if len(cfg.LegacyHealthTargets) == 0 {
		return
	}
	stored, err := dir.ListHealthTargets()
	if err != nil {
		log.Printf("hermex-admin: health_targets import skipped, cannot read the stored list: %v", err)
		return
	}
	if len(stored) > 0 {
		log.Printf("hermex-admin: config.json health_targets is ignored; manage the targets on the Live status page")
		return
	}
	for _, t := range cfg.LegacyHealthTargets {
		if _, err := dir.AddHealthTarget(directory.HealthTarget{Name: t.Name, URL: t.URL}); err != nil {
			log.Printf("hermex-admin: health_targets import of %q failed: %v", t.Name, err)
			continue
		}
		log.Printf("hermex-admin: imported health target %q from config.json; remove health_targets from the file", t.Name)
	}
}

func runServe(c *cmdContext) {
	cfg, dir, db := c.cfg, c.dir, c.db
	if cfg.AdminSecret == "" {
		log.Fatal("hermex-admin: admin_secret is required to serve the admin API")
	}
	addr := cfg.AdminAddr
	if addr == "" {
		addr = ":8081"
	}
	ldapVerifier := ldapauth.New()
	dir.SetLDAPVerifier(ldapVerifier) // an administrator may be LDAP-mastered
	logger, logClose := logging.Build("hermex-admin", cfg.LogDSN(), cfg.LogSpillDir)
	dir.SetLogger(logger)
	go logging.RunSpillLimit(context.Background(), "hermex-admin", logger, dir.GetLogSpillLimitMB)
	srv := admin.NewServer(dir, cfg, []byte(cfg.AdminSecret))
	// Failed-login lockout: read the stored tuning at startup and re-read it every
	// minute, so an operator can tighten it during a credential-stuffing wave, or
	// loosen it when legitimate users are being locked out, without a restart.
	authlimit.Apply("hermex-admin", logger, srv.Limiter(), dir.GetLoginLockoutSettings)
	go authlimit.RunMaintenance("hermex-admin", logger, srv.Limiter(), dir.GetLoginLockoutSettings)
	srv.SetLogger(logger)           // a failing request records its real error here, not in the response
	srv.SetLDAPSyncer(ldapVerifier) // enables the Directory Sync trigger
	srv.SetSMIMEWebmailSecret([]byte(cfg.WebmailSecret))
	initClusterContext(c, logger)
	router, bridge := c.router, c.bridge
	health.SetDrainStateProvider(router.LocalDrainState)
	srv.SetClusterRouter(router)
	srv.SetReplicationEngine(c.repl)
	hooks := newOperatorHooks(dir, db, cfg, router, bridge)
	hooks.Doctor = newDoctorHook(dir, db, cfg, c.cfgPath, bridge)
	srv.SetOperatorHooks(hooks)
	mta.EnableTransportRules(dir, cfg.ModerationPath, cfg.Hostname, logger)
	mta.EnableScanning(cfg.ClamdAddr, dir, cfg.QuarantinePath, cfg.Hostname, logger)
	mta.EnableArchivePolicy(dir, cfg.QuarantinePath, cfg.Hostname, logger)
	mta.EnableCentralSignatures(dir, logger)
	mta.EnableJournaling(dir, cfg.Hostname, logger)
	mta.EnableDLP(dir, cfg.ModerationPath, cfg.Hostname, logger)
	mta.EnableSensitivity(dir, logger)
	mta.EnableAntiBEC(dir, logger)
	mta.EnablePriorityLanes(dir, logger)
	mta.EnableVERP(dir, cfg.KeyWrapSecret(), cfg.Hostname, logger)
	mta.EnableSMIMELifecycle(dir, dir, []byte(cfg.WebmailSecret), logger)
	mta.EnableMessageTrace(dir, cfg.NodeIDValue(), "admin", logger)
	mta.EnableClusterDelivery(router, cfg.InternalPodSecretBytes(), logger)
	notify.EnableProducer(cfg.NotifyURL, cfg.NotifySecret, logger)
	srv.SetModerationExecutor(newModerationExecutor(dir, cfg, logger))
	srv.SetAVQuarantineExecutor(newAVQuarantineExecutor(dir, cfg, logger))
	// The panel reports the quarantine digest as unable to send without this,
	// rather than rendering the stored toggle as if it were the whole story.
	srv.SetDigestSigning(cfg.DigestSecret != "")
	srv.SetNodeID(cfg.NodeIDValue())
	srv.SetAlertMailSender(newAlertMailSender(dir, cfg))
	mbStore := admin.NewClusterMailboxStore(admin.NewMailboxStore(), bridge, dir)
	backupExec := newAdminBackupExecutor(dir, db, cfg, router, bridge, mbStore)
	srv.SetBackupExecutor(backupExec)
	srv.SetExecutiveBriefSender(newExecutiveBriefMailSender(dir, cfg))
	srv.SetSafetyNetReplayer(newSafetyNetReplayer(dir, cfg))
	srv.SetExpiringGrantSender(newExpiringGrantMailSender(dir, cfg), expiringGrantFromAddr(cfg))
	srv.SetPhishingSimDeliverer(newPhishingSimDeliverer(dir))
	podHandler := buildPodHandler(dir, cfg, router, logger, nil)
	srv.SetClusterHandler(podHandler)
	srv.SetBridge(bridge)
	importHealthTargets(dir, cfg)
	logReader := attachLogReader(srv, cfg)
	attachReadReplica(dir, logReader, cfg, logger)
	cleanups := []func() error{logClose, dir.CloseReadReplica}
	if logReader != nil {
		cleanups = append(cleanups, logReader.Close)
	}
	httpLimiter := httplimit.NewLimiter()
	httplimit.Apply("hermex-admin", logger, httpLimiter, dir.GetHTTPRateLimitSettings)
	go httplimit.RunMaintenance("hermex-admin", logger, httpLimiter, dir.GetHTTPRateLimitSettings)
	provider, err := tlscert.New(cfg, dir, logger)
	if err != nil {
		log.Fatalf("hermex-admin: tls: %v", err)
	}
	if provider.TLSEnabled() {
		go provider.RunMaintenance()
	}
	reloader := setupAdminReloader(c.cfgPath, cfg, dir, logReader, provider, srv, router, httpLimiter, logger)
	podHandler = buildPodHandler(dir, cfg, router, logger, reloader)
	srv.SetClusterHandler(podHandler)
	hs, err := serve.New(addr, srv.Handler(), provider, logger, logging.Admin, httpLimiter)
	if err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
	logger.Info(logging.Admin, "daemon.startup", logging.Fields{"daemon": "admin", "addr": addr})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "admin", dir, logger)
	cleanups = append(cleanups, db.Close, func() error { obsClose(); return nil })
	migMgr := startMigrationWorker(ctx, dir, cfg, cfg.NodeIDValue(), srv, bridge, logger)
	startEDiscoveryWorker(ctx, dir, cfg, srv, bridge, logger)
	startZAPWorker(ctx, dir, cfg, srv, bridge, logger)
	startAdminWorkers(ctx, srv, dir, cfg, backupExec, logReader, logger)
	log.Printf("hermex-admin serving the admin API on %s", addr)
	comps := appendPodAndHealthComponents(hs, c, migMgr, db, provider, podHandler, logger, httpLimiter, reloader)
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, cleanups...); err != nil {
		log.Fatalf("hermex-admin: %v", err)
	}
}

func attachReadReplica(dir *directory.SQLDirectory, logReader *logging.Reader, cfg *config.Config, logger *logging.Logger) {
	if strings.TrimSpace(cfg.ReadReplicaDSN) == "" {
		return
	}
	if err := dir.SetReadReplicaDSN(cfg.ReadReplicaDSN); err != nil {
		logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Directory, Name: "read_replica.init.fail", Err: err.Error()})
	}
	if logReader != nil && strings.TrimSpace(cfg.LogDatabaseDSN) == "" {
		if err := logReader.SetReadReplica(cfg.ReadReplicaDSN); err != nil {
			logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "read_replica.log_init.fail", Err: err.Error()})
		}
	}
}

func setupAdminReloader(
	cfgPath string,
	cfg *config.Config,
	dir *directory.SQLDirectory,
	logReader *logging.Reader,
	provider *tlscert.Provider,
	srv *admin.Server,
	router *cluster.Router,
	httpLimiter *httplimit.Limiter,
	logger *logging.Logger,
) *reload.Coordinator {
	var logRepFn func(string) error
	if logReader != nil {
		logRepFn = logReader.SetReadReplica
	}
	reloader := reload.New(reload.Options{
		Daemon:           "admin",
		ConfigPath:       cfgPath,
		Initial:          cfg,
		Logger:           logger,
		EpochReader:      dir.GetSettingsEpoch,
		TLS:              provider,
		ReadReplica:      dir.SetReadReplicaDSN,
		LogReaderReplica: logRepFn,
		OnRefresh: []func(){
			func() { authlimit.Apply("hermex-admin", logger, srv.Limiter(), dir.GetLoginLockoutSettings) },
			func() { httplimit.Apply("hermex-admin", logger, httpLimiter, dir.GetHTTPRateLimitSettings) },
			func() {
				if err := provider.Refresh(); err != nil {
					logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.TLS, Name: "certificate.reload", Err: err.Error()})
				}
			},
			func() {
				if err := router.RefreshHASettings(); err != nil {
					logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.ha.reload", Err: err.Error()})
				}
			},
		},
	})
	health.SetReloadInfoProvider(reloader.HealthInfo)
	srv.SetReloadCoordinator(reloader)
	return reloader
}

func startAdminWorkers(
	ctx context.Context,
	srv *admin.Server,
	dir *directory.SQLDirectory,
	cfg *config.Config,
	backupExec admin.BackupExecutor,
	logReader *logging.Reader,
	logger *logging.Logger,
) {
	go srv.RunTaskWorker(ctx, 5*time.Second)
	if logReader != nil {
		go runLogRetention(ctx, dir, logReader, cfg.LogRetentionDays)
	}
	go runRecoverableRetention(ctx, dir, cfg.NodeIDValue())
	go runMRMAssistant(ctx, dir, cfg.NodeIDValue(), logger)
	go runSQLiteMaintenanceWorker(ctx, srv, dir, cfg.NodeIDValue(), logger)
	go runMailReportRetention(ctx, dir)
	go runAuditRetention(ctx, dir)
	go runAdminSessionPrune(ctx, dir)
	go runAlertEvaluator(ctx, srv, dir, logger)
	go runAlertRetention(ctx, dir)
	go runWebhookDispatcher(ctx, dir, logger)
	go runWebhookRetention(ctx, dir)
	go runInboundRouteDispatcher(ctx, dir, logger)
	go runInboundRouteRetention(ctx, dir)
	go runSIEMStreamer(ctx, dir, cfg, logger)
	go runBackupScheduler(ctx, dir, backupExec, logger)
	go runDKIMRotationScheduler(ctx, dir, logger)
	go runExecutiveBriefScheduler(ctx, srv, dir, cfg, logger)
	go runStorageAnalyticsScheduler(ctx, srv, dir, logger)
	go runPhishingSimScheduler(ctx, dir, cfg, logger)
	go runWORMArchiveWorker(ctx, dir, logger)
	go runExpiringGrantsWorker(ctx, srv, dir, logger)
	go runJITGrantsWorker(ctx, srv, dir, logger)
	go runLoginAlertWorker(ctx, srv, dir, logger)
	srv.SetGeoIPUpdateConfig(cfg.NodeIDValue(), cfg.DataDir)
	go runGeoIPUpdaterWorker(ctx, srv, logger)
	go runTransactionalPruneWorker(ctx, dir, logger)
	go runSPFFlattenerWorker(ctx, srv, dir, logger)
	go runDNSSyncWorker(ctx, srv, dir, logger)
	go runDomainOnboardingWorker(ctx, srv, dir, logger)
	go runStatusPageWorker(ctx, srv, dir, logger)
	go runDNSBLMonitorWorker(ctx, srv, dir, logger)
	go runDeclarativeDriftWorker(ctx, srv, dir, logger)
	go runSMIMELifecycleWorker(ctx, dir, cfg, logger)
}

func appendPodAndHealthComponents(
	hs lifecycle.Component,
	c *cmdContext,
	migMgr *migrateops.Manager,
	db pinger,
	provider *tlscert.Provider,
	podHandler http.Handler,
	logger *logging.Logger,
	limiter *httplimit.Limiter,
	reloader *reload.Coordinator,
) []lifecycle.Component {
	comps := []lifecycle.Component{hs, lifecycle.Loop(c.router.RunMaintenance), lifecycle.Loop(reloader.Run)}
	if c.repl != nil {
		comps = append(comps, lifecycle.Loop(c.repl.Run))
	}
	comps = append(comps, lifecycle.Loop(func(ctx context.Context) {
		runAutoRebalanceLoop(ctx, c.dir, c.router, logger, migMgr.Wake)
	}))
	comps = append(comps,
		health.Components(c.cfg.HealthAddrFor("admin"), "admin", adminHealthChecks(db, provider)...)...)
	podComp, pErr := optionalInternalPodComponent(c.cfg, podHandler, provider, logger, limiter)
	if pErr != nil {
		log.Fatalf("hermex-admin: internal pod listener: %v", pErr)
	}
	if podComp != nil {
		comps = append(comps, podComp)
	}
	return comps
}

// startMigrationWorker resets node-scoped stale running jobs after restart and launches
// the background IMAP migration worker loop for nodeID.
func startMigrationWorker(ctx context.Context, dir *directory.SQLDirectory, cfg *config.Config, nodeID int, srv *admin.Server, bridge *podbridge.Client, logger *logging.Logger) *migrateops.Manager {
	if cleaned, cErr := dir.CleanExpiredMailboxMoveLocks(); cErr != nil {
		logger.Warn(logging.Admin, "migration.clean_move_locks", logging.Fields{"node_id": nodeID, "err": cErr.Error()})
	} else if cleaned > 0 {
		logger.Info(logging.Admin, "migration.clean_move_locks", logging.Fields{"node_id": nodeID, "count": cleaned})
	}
	if resetN, rErr := dir.ResetStaleRunningMigrationsForHomeserver(nodeID); rErr != nil {
		logger.Warn(logging.Admin, "migration.reset_stale", logging.Fields{"node_id": nodeID, "err": rErr.Error()})
	} else if resetN > 0 {
		logger.Info(logging.Admin, "migration.reset_stale", logging.Fields{"node_id": nodeID, "count": resetN})
	}
	migMgr := migrateops.NewManager(dir)
	migMgr.SetNodeID(nodeID)
	migMgr.SetPodMoveDeps(bridge, dir)
	if cfg != nil {
		migMgr.SetPublicFolderService(publicfolder.New(cfg))
	}
	srv.SetMigrationWorker(migMgr)
	go migMgr.Run(ctx)
	return migMgr
}

func startEDiscoveryWorker(ctx context.Context, dir *directory.SQLDirectory, cfg *config.Config, srv *admin.Server, bridge *podbridge.Client, logger *logging.Logger) {
	mgr := ediscovery.NewManager(dir, cfg, bridge, cfg.NodeIDValue(), logger)
	srv.SetEDiscoveryManager(mgr)
	go mgr.Run(ctx)
}

func startZAPWorker(ctx context.Context, dir *directory.SQLDirectory, cfg *config.Config, srv *admin.Server, bridge *podbridge.Client, logger *logging.Logger) {
	mgr := zap.NewManager(dir, cfg, bridge, cfg.NodeIDValue(), logger)
	srv.SetZAPManager(mgr)
	go mgr.RunClamAVLoop(ctx)
}

// pinger is the directory-connection probe the health endpoint reports. It is an
// interface so a test can supply a connection that fails.
type pinger interface {
	PingContext(ctx context.Context) error
}

// adminHealthChecks builds the probes the admin daemon's health endpoint reports:
// the directory connection every request depends on, and the serving certificate's
// remaining validity when TLS is on, so a renewal that failed shows as degraded
// before clients start failing handshakes. It matches what every other daemon
// reports.
func adminHealthChecks(db pinger, provider *tlscert.Provider) []health.Check {
	checks := []health.Check{{Name: "directory", Probe: db.PingContext}}
	if provider != nil && provider.TLSEnabled() {
		checks = append(checks, tlscert.ExpiryCheck(provider))
	}
	return checks
}

// runLogRetention enforces the operator's central-log retention window by pruning
// system_logs in MariaDB. Every minute it reads the configured window (in days)
// from the directory and deletes events older than that; a window of zero or less
// means keep forever. The directory row is seeded once from seedDays so an existing
// deployment keeps its behaviour, after which the admin panel is the source of truth,
// applied without a restart. It returns when ctx is cancelled.
func runLogRetention(ctx context.Context, dir *directory.SQLDirectory, reader *logging.Reader, seedDays int) {
	seedLogRetention(dir, seedDays)

	pruneLogs(ctx, dir, reader) // apply immediately at startup
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pruneLogs(ctx, dir, reader)
		}
	}
}

// seedLogRetention writes the config value into the directory once, so an existing
// deployment keeps its behaviour and the admin panel is the source of truth after.
func seedLogRetention(dir *directory.SQLDirectory, seedDays int) {
	days, found, err := dir.GetLogRetentionDays()
	if err != nil {
		log.Printf("hermex-admin: read log retention before seeding: %v", err)
		return
	}
	if found {
		log.Printf("hermex-admin: log retention stays at the stored %d days", days)
		return
	}
	if err := dir.SetLogRetentionDays(seedDays); err != nil {
		log.Printf("hermex-admin: seed log retention: %v", err)
	}
}

// retentionCutoff is the instant days before now that a prune deletes up to. It
// uses AddDate, not a Duration: days * 24h overflows int64 nanoseconds past about
// 106751 days and wraps into a cutoff in the future that deletes everything.
func retentionCutoff(now time.Time, days int) time.Time {
	return now.AddDate(0, 0, -days)
}

// pruneLogs deletes the events older than the stored window. A window of zero or less
// means keep forever, so nothing is pruned.
func pruneLogs(ctx context.Context, dir *directory.SQLDirectory, reader *logging.Reader) {
	days, found, err := dir.GetLogRetentionDays()
	if err != nil {
		log.Printf("hermex-admin: read log retention: %v", err)
		return
	}
	if !found || days <= 0 {
		return // no stored window, or keep forever: never prune
	}
	cutoff := retentionCutoff(time.Now(), days)
	pruneCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if n, err := reader.PruneOlderThan(pruneCtx, cutoff); err != nil {
		log.Printf("hermex-admin: prune logs: %v", err)
	} else if n > 0 {
		log.Printf("hermex-admin: pruned %d log events older than %d days", n, days)
	}
}

// runRecoverableRetention enforces the operator's Recoverable Items retention window
// by sweeping every mailbox's dumpster every minute, permanently purging soft-deleted
// items older than the window (default 14 days; 0 or less disables auto-purge). The
// window is read each run, so an admin-panel change applies without a restart. It
// returns when ctx is cancelled.
func runRecoverableRetention(ctx context.Context, dir *directory.SQLDirectory, nodeID int) {
	lockName := directory.NodeLockName(directory.LockRecoverableSweep, nodeID)
	sweep := func() {
		release, ok, lockErr := dir.TryLock(ctx, lockName)
		if lockErr != nil {
			log.Printf("hermex-admin: lock recoverable items: %v", lockErr)
			return
		}
		if !ok {
			return
		}
		defer release()
		if n, err := dir.SweepRecoverableItemsForHomeserver(time.Now(), nodeID); err != nil {
			log.Printf("hermex-admin: sweep recoverable items: %v", err)
		} else if n > 0 {
			log.Printf("hermex-admin: purged %d expired recoverable items", n)
		}
	}
	sweep() // apply immediately at startup
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sweep()
		}
	}
}

func runMRMSweepPass(ctx context.Context, dir *directory.SQLDirectory, runner *mrm.Runner, lockName string, lastRun *time.Time) {
	s, _, err := dir.GetMRMSettings()
	if err != nil || !s.Enabled {
		return
	}
	if !lastRun.IsZero() && time.Since(*lastRun) < time.Duration(s.IntervalMinutes)*time.Minute {
		return
	}
	release, ok, lockErr := dir.TryLock(ctx, lockName)
	if lockErr != nil || !ok {
		return
	}
	defer release()
	if _, err := runner.RunOnce(ctx, "scheduled", "system", nil); err != nil {
		log.Printf("hermex-admin: mrm sweep: %v", err)
		return
	}
	*lastRun = time.Now()
}

// runMRMAssistant periodically runs Managed Folder Assistant across local-node mailboxes.
func runMRMAssistant(ctx context.Context, dir *directory.SQLDirectory, nodeID int, logger *logging.Logger) {
	runner := mrm.NewRunner(dir, nodeID, logger)
	lockName := directory.NodeLockName(directory.LockMRMSweep, nodeID)
	lastRun := time.Time{}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			runMRMSweepPass(ctx, dir, runner, lockName, &lastRun)
		}
	}
}

// runMailReportRetention deletes the stored DMARC and TLS reports older than the
// operator's retention windows every minute. PruneMailReports reads the windows on
// each run, so an admin-panel change applies without a restart. It returns when
// ctx is cancelled.
func runMailReportRetention(ctx context.Context, dir *directory.SQLDirectory) {
	sweep := func() {
		if n, err := dir.PruneMailReports(time.Now()); err != nil {
			log.Printf("hermex-admin: prune mail reports: %v", err)
		} else if n > 0 {
			log.Printf("hermex-admin: deleted %d expired mail reports", n)
		}
	}
	sweep() // apply immediately at startup
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sweep()
		}
	}
}

// defaultEMLPruneDays is the age below which a cached wire copy is kept. Recent
// mail is what clients actually fetch, so sparing a month keeps the working set
// warm and still reclaims the long tail.
const defaultEMLPruneDays = 30

// pruneEML drops cached wire copies older than days from one mailbox, or from
// every mailbox when target is "all".
//
// The cache holds a second copy of every live message and roughly doubles the
// space a mailbox occupies, and nothing evicts it on its own: it is dropped when
// a message is deleted or moved, never while the message is still there. This is
// the operator's lever for reclaiming that space without deleting mail. Removing
// a cached copy is always safe because the store re-synthesizes it from the
// backupSource pairs a store directory with its path relative to the data root,
// which is where it is written under dest.
type backupSource struct{ dir, rel string }

func singleMailboxBackupSources(dir *directory.SQLDirectory, cfg *config.Config, target string) []backupSource {
	maildir, ok := dir.Resolve(target)
	if !ok {
		log.Fatalf("hermex-admin: unknown or unreceivable mailbox: %s", target)
	}
	sources := []backupSource{{maildir, backupRel(cfg, maildir)}}
	info, found, err := dir.GetArchiveInfo(target)
	if err == nil && found && info.Maildir != "" {
		if _, statErr := os.Stat(filepath.Join(info.Maildir, "objects.sqlite3")); statErr == nil {
			sources = append(sources, backupSource{info.Maildir, backupRel(cfg, info.Maildir)})
		}
	}
	return sources
}

// backupSources lists the stores the target covers: one mailbox, or every mailbox
// plus every domain's public store.
func backupSources(dir *directory.SQLDirectory, cfg *config.Config, target string) []backupSource {
	if target != "all" {
		return singleMailboxBackupSources(dir, cfg, target)
	}
	maildirs, err := dir.AllMaildirs()
	if err != nil {
		log.Fatalf("hermex-admin: list mailboxes: %v", err)
	}
	sources := make([]backupSource, 0, len(maildirs))
	for _, md := range maildirs {
		sources = append(sources, backupSource{md, backupRel(cfg, md)})
	}
	domains, err := dir.ListDomains()
	if err != nil {
		log.Fatalf("hermex-admin: list domains: %v", err)
	}
	for _, d := range domains {
		// A domain has a public store only once something is filed in it, so an
		// absent directory is normal rather than a fault.
		home := cfg.HomedirFor(d.Name)
		if _, err := os.Stat(filepath.Join(home, "objects.sqlite3")); err != nil {
			continue
		}
		sources = append(sources, backupSource{home, backupRel(cfg, home)})
	}
	return sources
}

// copyStores snapshots every listed store under dest, reporting how many were
// written and how many could be opened at all.
func copyStores(sources []backupSource, dest string) (done, opened int) {
	for _, src := range sources {
		store, err := objectstore.OpenExisting(src.dir)
		if err != nil {
			// One unreadable mailbox must not abandon the rest of the run: a backup
			// that covers all but one account is worth far more than none.
			log.Printf("hermex-admin: open mailbox %s: %v", src.dir, err)
			continue
		}
		opened++
		err = store.Backup(filepath.Join(dest, src.rel))
		closeLogged("mailbox "+src.dir, store)
		if err != nil {
			log.Printf("hermex-admin: back up %s: %v", src.dir, err)
			continue
		}
		done++
	}
	return done, opened
}

// backupSharedArtifacts captures the data_dir artifact trees no mailbox store
// holds: the quarantine and moderation .eml samples that directory rows reference.
func backupSharedArtifacts(cfg *config.Config, dest string) bool {
	ok := true
	if err := backupDirTree(filepath.Join(cfg.DataDir, "quarantine"), filepath.Join(dest, "quarantine")); err != nil {
		log.Printf("hermex-admin: back up quarantine: %v", err)
		ok = false
	}
	if err := backupDirTree(filepath.Join(cfg.DataDir, "moderation"), filepath.Join(dest, "moderation")); err != nil {
		log.Printf("hermex-admin: back up moderation: %v", err)
		ok = false
	}
	return ok
}

// backupDirTree copies an artifact tree (quarantine or moderation) into dest. A
// missing source tree is ignored because servers without held items omit it.
func backupDirTree(src, dest string) error {
	if _, err := os.Stat(src); os.IsNotExist(err) {
		return nil
	}
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dest, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		// #nosec G122 G304 -- a backup pass over the operator's own data directory; the path comes from WalkDir over that tree, never from a client
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		// target is dest joined with a path relative to src, so a copied file never leaves the backup root
		return atomicfile.WriteFile(target, data, 0o600)
	})
}

// backupRel maps a store directory to its path under the backup root. A store
// inside the data root keeps its own relative path; one on a separate placement
// partition keeps the tail that identifies it (user/<domain>/<local>), so two
// partitions never collide and the layout stays restorable by hand.
func backupRel(cfg *config.Config, storeDir string) string {
	if rel, err := filepath.Rel(cfg.DataDir, storeDir); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	parts := strings.Split(filepath.ToSlash(storeDir), "/")
	if n := len(parts); n >= 3 {
		return filepath.Join(parts[n-3], parts[n-2], parts[n-1])
	}
	return filepath.Base(storeDir)
}

// exportDKIM writes a domain's DKIM signing key to stdout as PEM, the operator's
// path for keeping a copy of key material the panel only ever generates inward.
//
// It writes nothing but the key to stdout, so the output can be redirected
// straight into a file; the selector and the reminder go to stderr. A key waiting
// on its DNS record is exported too: that is the state whose loss goes unnoticed
// the longest.
func exportDKIM(dir *directory.SQLDirectory, domain string) {
	privPEM, selector, found, err := dir.ExportDKIMKey(domain)
	if err != nil {
		log.Fatalf("hermex-admin: export dkim: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: %s has no DKIM key", domain)
	}
	errf("selector %s._domainkey.%s\n", selector, domain)
	errln("this is a private key: store it where the database backup is stored")
	if _, err := os.Stdout.Write(privPEM); err != nil {
		log.Fatalf("hermex-admin: writing key to stdout: %v", err)
	}
}

// listSessions prints an account's live sessions on both signed-in surfaces, so an
// operator can see what is connected before deciding to end it.
func listSessions(dir *directory.SQLDirectory, email string) {
	now := time.Now().Unix()
	web, err := dir.ListWebmailSessions(email, now)
	if err != nil {
		log.Fatalf("hermex-admin: list webmail sessions: %v", err)
	}
	panel, err := dir.ListAdminSessions(email, now)
	if err != nil {
		log.Fatalf("hermex-admin: list panel sessions: %v", err)
	}
	if len(web) == 0 && len(panel) == 0 {
		outf("%s has no live sessions\n", email)
		return
	}
	for _, s := range web {
		outf("webmail  %s  from %s  last active %s  expires %s\n",
			s.DeviceType, s.ClientIP,
			time.Unix(s.LastActive, 0).Format(time.RFC3339),
			time.Unix(s.ExpiresAt, 0).Format(time.RFC3339))
	}
	for _, s := range panel {
		outf("panel    signed in %s  expires %s\n",
			time.Unix(s.CreatedAt, 0).Format(time.RFC3339),
			time.Unix(s.ExpiresAt, 0).Format(time.RFC3339))
	}
}

// revokeSessions ends every session an account holds on both surfaces. It is the
// compromise-response lever: a stolen cookie is valid for the rest of its life
// however many times its password is changed elsewhere, and until now the only
// way to end one was to restart every daemon. Both surfaces are revoked together
// because an operator responding to a leak does not know which one leaked.
func revokeSessions(dir *directory.SQLDirectory, email string) {
	web, err := dir.DeleteWebmailSessionsFor(email)
	if err != nil {
		log.Fatalf("hermex-admin: revoke webmail sessions: %v", err)
	}
	panel, err := dir.CountedDeleteAdminSessionsFor(email)
	if err != nil {
		log.Fatalf("hermex-admin: revoke panel sessions: %v", err)
	}
	outf("revoked %d webmail and %d panel session(s) for %s\n", web, panel, email)
}

// runAdminSessionPrune deletes expired panel session rows once a minute, for the
// same reason the webmail sweep exists: every read already filters on expiry, so an
// expired row is inert, but nothing removed it and the table only grew. Guarded so
// several instances do not scan the same table at once; a refusal or a lock error
// simply skips this pass.
func runAdminSessionPrune(ctx context.Context, dir *directory.SQLDirectory) {
	sweep := func() {
		release, ok, err := dir.TryLock(ctx, directory.LockAdminSessionPrune)
		if err != nil {
			log.Printf("hermex-admin: session prune lock: %v", err)
			return
		}
		if !ok {
			return
		}
		defer release()
		if _, err := dir.PurgeExpiredAdminSessions(time.Now().Unix()); err != nil {
			log.Printf("hermex-admin: prune expired sessions: %v", err)
		}
		if _, err := dir.PruneExpiredSSOData(time.Now().Unix()); err != nil {
			log.Printf("hermex-admin: prune expired sso data: %v", err)
		}
	}
	sweep()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sweep()
		}
	}
}
