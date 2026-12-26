package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var ldapServerCommands = []command{
	{
		name:    "show-ldap-server-settings",
		note:    "show read-only LDAP/LDAPS GAL export server policy as JSON",
		minArgs: 0, maxArgs: 0,
		run: runShowLDAPServerSettings,
	},
	{
		name:    "set-ldap-server-settings",
		args:    "[--enabled=on|off] [--require-tls=on|off] [--allow-user-bind=on|off] [--allow-anonymous=on|off] [--max-results=N] [--max-search-seconds=N]",
		note:    "update read-only LDAP/LDAPS GAL export server policy",
		minArgs: 1, maxArgs: 7,
		run: runSetLDAPServerSettings,
	},
	{
		name:    "list-ldap-server-binds",
		args:    "[--org-id=N] [--domain=DOMAIN]",
		note:    "list scoped read-only LDAP service bind accounts",
		minArgs: 1, maxArgs: 3,
		run: runListLDAPServerBinds,
	},
	{
		name:    "create-ldap-server-bind",
		args:    "--name=NAME [--domain=DOMAIN] [--org-id=N] [--description=TEXT] [--password=PASS] [--enabled=on|off] [--contacts=on|off] [--rooms=on|off] [--groups=on|off]",
		note:    "create a scoped read-only LDAP service bind account and print its password once",
		minArgs: 2, maxArgs: 10,
		run: runCreateLDAPServerBind,
	},
	{
		name:    "update-ldap-server-bind",
		args:    "--id=ID [--description=TEXT] [--enabled=on|off] [--contacts=on|off] [--rooms=on|off] [--groups=on|off]",
		note:    "update a scoped read-only LDAP service bind account",
		minArgs: 2, maxArgs: 7,
		run: runUpdateLDAPServerBind,
	},
	{
		name:    "rotate-ldap-server-bind",
		args:    "--id=ID [--password=PASS]",
		note:    "rotate the password of an LDAP service bind account",
		minArgs: 2, maxArgs: 3,
		run: runRotateLDAPServerBind,
	},
	{
		name:    "delete-ldap-server-bind",
		args:    "--id=ID",
		note:    "delete a scoped read-only LDAP service bind account",
		minArgs: 2, maxArgs: 2,
		run: runDeleteLDAPServerBind,
	},
}

func init() {
	commands = append(commands, ldapServerCommands...)
}

func runShowLDAPServerSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetLDAPServerSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-ldap-server-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultLDAPServerSettings()
	}
	printJSONCLI("show-ldap-server-settings", cfg)
}

func runSetLDAPServerSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetLDAPServerSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-ldap-server-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultLDAPServerSettings()
	}
	for _, arg := range c.args[1:] {
		if err := applyLDAPServerSettingFlag(&cfg, arg); err != nil {
			log.Fatalf("hermex-admin: set-ldap-server-settings: %v", err)
		}
	}
	if err := c.dir.SetLDAPServerSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-ldap-server-settings: %v", err)
	}
	printJSONCLI("set-ldap-server-settings", cfg)
}

func applyLDAPServerSettingFlag(cfg *directory.LDAPServerSettings, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value", arg)
	}
	boolTargets := map[string]*bool{
		"--enabled":         &cfg.Enabled,
		"--require-tls":     &cfg.RequireTLS,
		"--allow-user-bind": &cfg.AllowUserBind,
		"--allow-anonymous": &cfg.AllowAnonymous,
	}
	if dst, exists := boolTargets[k]; exists {
		b, err := parseOnOffBool(v)
		if err != nil {
			return err
		}
		*dst = b
		return nil
	}
	return applyLDAPServerIntFlag(cfg, k, v)
}

func applyLDAPServerIntFlag(cfg *directory.LDAPServerSettings, k, v string) error {
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("invalid integer %q", v)
	}
	switch k {
	case "--max-results":
		cfg.MaxResults = n
	case "--max-search-seconds":
		cfg.MaxSearchSeconds = n
	default:
		return fmt.Errorf("unknown option %q", k)
	}
	return nil
}

func runListLDAPServerBinds(c *cmdContext) {
	var orgID, domID *int64
	for _, arg := range c.args[1:] {
		k, v, ok := strings.Cut(arg, "=")
		if !ok {
			log.Fatalf("hermex-admin: list-ldap-server-binds: unknown option %q", arg)
		}
		switch k {
		case "--org-id":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				log.Fatalf("hermex-admin: list-ldap-server-binds: invalid org_id %q", v)
			}
			orgID = &n
		case "--domain":
			domID = resolveOptionalGlobalDomainCLI(c, v)
		default:
			log.Fatalf("hermex-admin: list-ldap-server-binds: unknown option %q", k)
		}
	}
	items, err := c.dir.ListLDAPServiceBinds(orgID, domID)
	if err != nil {
		log.Fatalf("hermex-admin: list-ldap-server-binds: %v", err)
	}
	if items == nil {
		items = []directory.LDAPServiceBind{}
	}
	printJSONCLI("list-ldap-server-binds", map[string]any{"binds": items})
}

type ldapBindCLIOpts struct {
	id          int64
	domain      string
	in          directory.LDAPServiceBindInput
	hasEnabled  bool
	hasContacts bool
	hasRooms    bool
	hasGroups   bool
}

func parseLDAPBindCLIOpts(args []string) (ldapBindCLIOpts, error) {
	opts := ldapBindCLIOpts{
		in: directory.LDAPServiceBindInput{
			Enabled: true, IncludeContacts: true, IncludeRooms: true, IncludeGroups: true,
		},
	}
	for _, arg := range args {
		if err := applyLDAPBindCLIOption(&opts, arg); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyLDAPBindCLIOption(opts *ldapBindCLIOpts, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value", arg)
	}
	switch k {
	case "--id", "--org-id":
		return applyLDAPBindIDFlag(opts, k, v)
	case "--name":
		opts.in.Name = strings.TrimSpace(v)
	case "--domain":
		opts.domain = strings.TrimSpace(v)
	case "--description":
		opts.in.Description = strings.TrimSpace(v)
	case "--password":
		opts.in.Password = v
	default:
		return applyLDAPBindBoolFlag(opts, k, v)
	}
	return nil
}

func applyLDAPBindIDFlag(opts *ldapBindCLIOpts, k, v string) error {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid %s %q", k, v)
	}
	if k == "--id" {
		if n <= 0 {
			return fmt.Errorf("invalid id %q", v)
		}
		opts.id = n
		return nil
	}
	if n < 0 {
		return fmt.Errorf("invalid org_id %q", v)
	}
	opts.in.OrgID = n
	return nil
}

func applyLDAPBindBoolFlag(opts *ldapBindCLIOpts, k, v string) error {
	b, err := parseOnOffBool(v)
	if err != nil {
		return err
	}
	switch k {
	case "--enabled":
		opts.in.Enabled = b
		opts.hasEnabled = true
	case "--contacts":
		opts.in.IncludeContacts = b
		opts.hasContacts = true
	case "--rooms":
		opts.in.IncludeRooms = b
		opts.hasRooms = true
	case "--groups":
		opts.in.IncludeGroups = b
		opts.hasGroups = true
	default:
		return fmt.Errorf("unknown option %q", k)
	}
	return nil
}

func runCreateLDAPServerBind(c *cmdContext) {
	opts, err := parseLDAPBindCLIOpts(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: create-ldap-server-bind: %v", err)
	}
	if opts.domain != "" {
		domID := resolveOptionalGlobalDomainCLI(c, opts.domain)
		if domID != nil {
			opts.in.DomainID = *domID
		}
	}
	created, secret, err := c.dir.CreateLDAPServiceBind(opts.in)
	if err != nil {
		log.Fatalf("hermex-admin: create-ldap-server-bind: %v", err)
	}
	printJSONCLI("create-ldap-server-bind", map[string]any{"bind": created, "password": secret})
}

func mergeLDAPBindUpdate(cur directory.LDAPServiceBind, opts ldapBindCLIOpts) directory.LDAPServiceBindInput {
	in := directory.LDAPServiceBindInput{
		Description:     cur.Description,
		Enabled:         cur.Enabled,
		IncludeContacts: cur.IncludeContacts,
		IncludeRooms:    cur.IncludeRooms,
		IncludeGroups:   cur.IncludeGroups,
	}
	if opts.in.Description != "" {
		in.Description = opts.in.Description
	}
	if opts.hasEnabled {
		in.Enabled = opts.in.Enabled
	}
	if opts.hasContacts {
		in.IncludeContacts = opts.in.IncludeContacts
	}
	if opts.hasRooms {
		in.IncludeRooms = opts.in.IncludeRooms
	}
	if opts.hasGroups {
		in.IncludeGroups = opts.in.IncludeGroups
	}
	return in
}

func runUpdateLDAPServerBind(c *cmdContext) {
	opts, err := parseLDAPBindCLIOpts(c.args[1:])
	if err != nil || opts.id <= 0 {
		log.Fatalf("hermex-admin: update-ldap-server-bind: --id is required (%v)", err)
	}
	cur, found, err := c.dir.GetLDAPServiceBind(opts.id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-ldap-server-bind: bind not found")
	}
	updated, found, err := c.dir.UpdateLDAPServiceBind(opts.id, mergeLDAPBindUpdate(cur, opts))
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-ldap-server-bind: %v", err)
	}
	printJSONCLI("update-ldap-server-bind", updated)
}

func runRotateLDAPServerBind(c *cmdContext) {
	opts, err := parseLDAPBindCLIOpts(c.args[1:])
	if err != nil || opts.id <= 0 {
		log.Fatalf("hermex-admin: rotate-ldap-server-bind: --id is required (%v)", err)
	}
	secret, found, err := c.dir.RotateLDAPServiceBindPassword(opts.id, opts.in.Password)
	if err != nil || !found {
		log.Fatalf("hermex-admin: rotate-ldap-server-bind: %v", err)
	}
	printJSONCLI("rotate-ldap-server-bind", map[string]any{"id": opts.id, "password": secret})
}

func runDeleteLDAPServerBind(c *cmdContext) {
	opts, err := parseLDAPBindCLIOpts(c.args[1:])
	if err != nil || opts.id <= 0 {
		log.Fatalf("hermex-admin: delete-ldap-server-bind: --id is required (%v)", err)
	}
	deleted, err := c.dir.DeleteLDAPServiceBind(opts.id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-ldap-server-bind: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-ldap-server-bind: bind not found")
	}
	printJSONCLI("delete-ldap-server-bind", map[string]any{"id": opts.id, "deleted": true})
}
