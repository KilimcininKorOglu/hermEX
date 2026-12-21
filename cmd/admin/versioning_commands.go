package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

var itemVersioningCommands = []command{
	{
		name:    "show-item-version-settings",
		args:    "",
		note:    "show global optimistic locking and item revision history settings",
		minArgs: 0, maxArgs: 0,
		run: runShowItemVersionSettings,
	},
	{
		name:    "set-item-version-settings",
		args:    "[--enabled=true|false] [--include-personal=true|false] [--require-lock=true|false] [--max-revisions=1..500] [--retention-days=1..3650]",
		note:    "configure optimistic locking and append-only item revision history policy",
		minArgs: 1, maxArgs: 6,
		run: runSetItemVersionSettings,
	},
	{
		name:    "list-item-revisions",
		args:    "[--mailbox=<email>|--domain=<domain>] --message-id=<id> [--limit=<n>]",
		note:    "list recorded revisions for one mailbox or domain public-folder item",
		minArgs: 2, maxArgs: 4,
		run: runListItemRevisions,
	},
	{
		name:    "prune-item-revisions",
		args:    "[--max-revisions=<n>] [--retention-days=<n>]",
		note:    "prune expired and excess item revisions across local mailbox and public-folder stores",
		minArgs: 1, maxArgs: 3,
		run: runPruneItemRevisions,
	},
}

func init() {
	commands = append(commands, itemVersioningCommands...)
}

func runShowItemVersionSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetItemVersionSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-item-version-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultItemVersionSettings()
	}
	printJSONCLI("show-item-version-settings", cfg)
}

func runSetItemVersionSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetItemVersionSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-item-version-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultItemVersionSettings()
	}
	for _, arg := range c.args[1:] {
		if err := parseItemVersionFlagCLI(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-item-version-settings: %v", err)
		}
	}
	if err := c.dir.SetItemVersionSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-item-version-settings: %v", err)
	}
	printJSONCLI("set-item-version-settings", cfg)
}

func parseItemVersionFlagCLI(arg string, cfg *directory.ItemVersionSettings) error {
	if val, ok := strings.CutPrefix(arg, "--max-revisions="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("invalid max-revisions %q", val)
		}
		cfg.MaxRevisionsPerItem = n
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--retention-days="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("invalid retention-days %q", val)
		}
		cfg.RetentionDays = n
		return nil
	}
	return parseItemVersionBoolCLI(arg, cfg)
}

func parseItemVersionBoolCLI(arg string, cfg *directory.ItemVersionSettings) error {
	specs := []struct {
		prefix string
		dst    *bool
	}{
		{"--enabled=", &cfg.Enabled},
		{"--include-personal=", &cfg.IncludePersonal},
		{"--require-lock=", &cfg.RequireLock},
	}
	for _, sp := range specs {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			b, err := strconv.ParseBool(strings.TrimSpace(val))
			if err != nil {
				return fmt.Errorf("invalid boolean for %s: %q", sp.prefix, val)
			}
			*sp.dst = b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

type listRevOpts struct {
	mailbox string
	domain  string
	msgID   int64
	limit   int
}

func parseListRevOpts(args []string) (listRevOpts, error) {
	opts := listRevOpts{limit: 50}
	for _, arg := range args {
		if err := applyListRevArg(arg, &opts); err != nil {
			return listRevOpts{}, err
		}
	}
	if opts.mailbox == "" && opts.domain == "" {
		return listRevOpts{}, fmt.Errorf("--mailbox or --domain is required")
	}
	if opts.msgID <= 0 {
		return listRevOpts{}, fmt.Errorf("--message-id must be positive")
	}
	return opts, nil
}

func applyListRevArg(arg string, opts *listRevOpts) error {
	switch {
	case strings.HasPrefix(arg, "--mailbox="):
		opts.mailbox = strings.TrimSpace(strings.TrimPrefix(arg, "--mailbox="))
	case strings.HasPrefix(arg, "--domain="):
		opts.domain = strings.TrimSpace(strings.TrimPrefix(arg, "--domain="))
	case strings.HasPrefix(arg, "--message-id="):
		v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(arg, "--message-id=")), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid --message-id: %w", err)
		}
		opts.msgID = v
	case strings.HasPrefix(arg, "--limit="):
		v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(arg, "--limit=")))
		if err != nil || v <= 0 || v > 200 {
			return fmt.Errorf("invalid --limit (1..200)")
		}
		opts.limit = v
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runListItemRevisions(c *cmdContext) {
	opts, err := parseListRevOpts(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: list-item-revisions: %v", err)
	}
	st := openCLIVersionStore(c, opts.mailbox, opts.domain)
	defer func() {
		if cErr := st.Close(); cErr != nil {
			log.Printf("hermex-admin: close store: %v", cErr)
		}
	}()
	revs, err := st.ListItemRevisions(opts.msgID, opts.limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-item-revisions: %v", err)
	}
	if revs == nil {
		revs = []objectstore.ItemRevisionMeta{}
	}
	stats, sErr := st.ItemVersionStats()
	if sErr != nil {
		stats = objectstore.ItemVersionStats{}
	}
	printJSONCLI("list-item-revisions", map[string]any{"revisions": revs, "stats": stats})
}

func openCLIVersionStore(c *cmdContext, mailbox, domain string) *objectstore.Store {
	if mailbox != "" {
		u, found, err := c.dir.GetUser(mailbox)
		if err != nil || !found || u.Maildir == "" {
			log.Fatalf("hermex-admin: list-item-revisions: mailbox %q not found", mailbox)
		}
		st, err := objectstore.OpenExisting(u.Maildir)
		if err != nil {
			log.Fatalf("hermex-admin: list-item-revisions: open mailbox: %v", err)
		}
		return st
	}
	pub := publicfolder.New(c.cfg)
	st, err := pub.OpenForDomain(domain)
	if err != nil {
		log.Fatalf("hermex-admin: list-item-revisions: open public folder store: %v", err)
	}
	return st
}

func runPruneItemRevisions(c *cmdContext) {
	cfg, found, err := c.dir.GetItemVersionSettings()
	if err != nil {
		log.Fatalf("hermex-admin: prune-item-revisions: %v", err)
	}
	if !found {
		cfg = directory.DefaultItemVersionSettings()
	}
	for _, arg := range c.args[1:] {
		if err := parseItemVersionFlagCLI(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: prune-item-revisions: %v", err)
		}
	}
	pruned, scanned := pruneLocalItemRevisionsCLI(c, cfg.MaxRevisionsPerItem, cfg.RetentionDays, time.Now())
	printJSONCLI("prune-item-revisions", map[string]any{
		"pruned":                 pruned,
		"stores_scanned":         scanned,
		"max_revisions_per_item": cfg.MaxRevisionsPerItem,
		"retention_days":         cfg.RetentionDays,
	})
}

func pruneLocalItemRevisionsCLI(c *cmdContext, maxKeep, retDays int, now time.Time) (int64, int) {
	uPruned, uScanned := pruneUsersRevisionsCLI(c, maxKeep, retDays, now)
	dPruned, dScanned := pruneDomainsRevisionsCLI(c, maxKeep, retDays, now)
	return uPruned + dPruned, uScanned + dScanned
}

func pruneUsersRevisionsCLI(c *cmdContext, maxKeep, retDays int, now time.Time) (int64, int) {
	users, err := c.dir.ListUsers()
	if err != nil {
		return 0, 0
	}
	var pruned int64
	var scanned int
	for _, u := range users {
		detail, found, dErr := c.dir.GetUser(u.Username)
		if dErr != nil || !found || detail.Maildir == "" {
			continue
		}
		if n, ok := pruneOneStoreRevisionsCLI(detail.Maildir, maxKeep, retDays, now); ok {
			pruned += n
			scanned++
		}
	}
	return pruned, scanned
}

func pruneDomainsRevisionsCLI(c *cmdContext, maxKeep, retDays int, now time.Time) (int64, int) {
	domains, err := c.dir.ListDomains()
	if err != nil {
		return 0, 0
	}
	pub := publicfolder.New(c.cfg)
	var pruned int64
	var scanned int
	for _, d := range domains {
		st, oErr := pub.OpenForDomain(d.Name)
		if oErr != nil {
			continue
		}
		n, pErr := st.PruneItemRevisions(maxKeep, retDays, now)
		if cErr := st.Close(); cErr != nil {
			log.Printf("hermex-admin: prune-item-revisions close %s: %v", d.Name, cErr)
		}
		if pErr == nil {
			pruned += n
			scanned++
		}
	}
	return pruned, scanned
}

func pruneOneStoreRevisionsCLI(maildir string, maxKeep, retDays int, now time.Time) (int64, bool) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return 0, false
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			log.Printf("hermex-admin: prune-item-revisions close %s: %v", maildir, cErr)
		}
	}()
	n, err := st.PruneItemRevisions(maxKeep, retDays, now)
	if err != nil {
		return 0, false
	}
	return n, true
}
