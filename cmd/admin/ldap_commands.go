package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var ldapCommands = []command{
	{
		name:    "list-ldap-connections",
		note:    "list configured LDAP/AD directory connections",
		minArgs: 0, maxArgs: 0,
		run: runListLDAPConnections,
	},
	{
		name:    "create-ldap-connection",
		args:    "[options]...",
		note:    "create LDAP connection: --name= --uri= --bind-dn= --bind-pass= --base-dn= [--starttls] [--user-attr=]",
		minArgs: 1, maxArgs: 0,
		run: runCreateLDAPConnection,
	},
	{
		name:    "update-ldap-connection",
		args:    "<conn-id> [options]...",
		note:    "update LDAP connection: --name=, --uri=, --bind-dn=, --bind-pass=, --base-dn=, --starttls=on|off, --user-attr=",
		minArgs: 2, maxArgs: 0,
		run: runUpdateLDAPConnection,
	},
	{
		name:    "delete-ldap-connection",
		args:    "<conn-id>",
		note:    "delete an LDAP connection",
		minArgs: 2, maxArgs: 2,
		run: runDeleteLDAPConnection,
	},
	{
		name:    "list-ldap-bindings",
		args:    "[conn-id]",
		note:    "list domain LDAP bindings, optionally filtered by connection ID",
		minArgs: 1, maxArgs: 2,
		run: runListLDAPBindings,
	},
	{
		name:    "bind-ldap-domain",
		args:    "<conn-id> <domain> [--preset=ad|inetorgperson] [--base-dn=] [--sync-interval=<min>] [--hide-missing=on|off]",
		note:    "bind a domain to an LDAP connection for directory sync",
		minArgs: 3, maxArgs: 7,
		run: runBindLDAPDomain,
	},
	{
		name:    "update-ldap-binding",
		args:    "<binding-id> [options]...",
		note:    "update binding: --conn-id=, --base-dn=, --alias-attr=, --sync-groups=on|off, --group-base-dn=, --group-filter=, --sync-contacts=on|off, --contact-base-dn=, --contact-filter=, --sync-interval=, --hide-missing=on|off",
		minArgs: 2, maxArgs: 0,
		run: runUpdateLDAPBinding,
	},
	{
		name:    "reset-ldap-binding",
		args:    "<binding-id>",
		note:    "restore a binding's field mapping to its preset defaults",
		minArgs: 2, maxArgs: 2,
		run: runResetLDAPBinding,
	},
	{
		name:    "delete-ldap-binding",
		args:    "<binding-id>",
		note:    "unbind a domain from its LDAP connection",
		minArgs: 2, maxArgs: 2,
		run: runDeleteLDAPBinding,
	},
}

func init() {
	commands = append(commands, ldapCommands...)
}

func runListLDAPConnections(c *cmdContext) {
	conns, err := c.dir.ListLDAPConnections()
	if err != nil {
		log.Fatalf("hermex-admin: list-ldap-connections: %v", err)
	}
	if len(conns) == 0 {
		outln("no LDAP connections configured")
		return
	}
	outf("%-5s %-20s %-30s %-9s %-25s %s\n", "ID", "NAME", "URI", "STARTTLS", "BASE-DN", "ATTR")
	for idx := range conns {
		lc := conns[idx]
		outf("%-5d %-20s %-30s %-9t %-25s %s\n", lc.ID, lc.Name, lc.URI, lc.StartTLS, lc.BaseDN, lc.UsernameAttr)
	}
}

func parseLDAPConnFlag(arg string, lc *directory.LDAPConnection) error {
	if arg == "--starttls" {
		lc.StartTLS = true
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--starttls="); ok {
		b, err := parseOnOffFlag(val)
		if err != nil {
			return err
		}
		lc.StartTLS = *b
		return nil
	}
	return parseLDAPConnStringFlag(arg, lc)
}

func parseLDAPConnStringFlag(arg string, lc *directory.LDAPConnection) error {
	fields := []struct {
		prefix string
		target *string
	}{
		{"--name=", &lc.Name},
		{"--uri=", &lc.URI},
		{"--bind-dn=", &lc.BindDN},
		{"--bind-pass=", &lc.BindPassword},
		{"--base-dn=", &lc.BaseDN},
		{"--user-attr=", &lc.UsernameAttr},
	}
	for idx := range fields {
		if val, ok := strings.CutPrefix(arg, fields[idx].prefix); ok {
			*fields[idx].target = val
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runCreateLDAPConnection(c *cmdContext) {
	if len(c.args) < 2 {
		log.Fatal("hermex-admin: create-ldap-connection: connection options are required")
	}
	lc := directory.LDAPConnection{UsernameAttr: "mail"}
	for idx := range c.args[1:] {
		if err := parseLDAPConnFlag(c.args[1+idx], &lc); err != nil {
			log.Fatalf("hermex-admin: create-ldap-connection: %v", err)
		}
	}
	id, err := c.dir.CreateLDAPConnection(lc)
	if err != nil {
		log.Fatalf("hermex-admin: create-ldap-connection: %v", err)
	}
	outf("LDAP connection %q created with ID %d\n", lc.Name, id)
}

func runUpdateLDAPConnection(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-ldap-connection: at least one option is required")
	}
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-ldap-connection: invalid conn-id %q", c.args[1])
	}
	lc, found, err := c.dir.GetLDAPConnection(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-ldap-connection: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-ldap-connection: connection %d not found", id)
	}
	for idx := range c.args[2:] {
		if err := parseLDAPConnFlag(c.args[2+idx], &lc); err != nil {
			log.Fatalf("hermex-admin: update-ldap-connection: %v", err)
		}
	}
	updated, err := c.dir.UpdateLDAPConnection(lc)
	if err != nil {
		log.Fatalf("hermex-admin: update-ldap-connection: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-ldap-connection: connection %d not found", id)
	}
	outf("LDAP connection %d updated\n", id)
}

func runDeleteLDAPConnection(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-ldap-connection: invalid conn-id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteLDAPConnection(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-ldap-connection: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-ldap-connection: connection %d not found", id)
	}
	outf("LDAP connection %d deleted\n", id)
}

func runListLDAPBindings(c *cmdContext) {
	var connID int64
	if len(c.args) > 1 {
		id, err := strconv.ParseInt(c.args[1], 10, 64)
		if err != nil || id <= 0 {
			log.Fatalf("hermex-admin: list-ldap-bindings: invalid conn-id %q", c.args[1])
		}
		connID = id
	}
	bindings, err := c.dir.ListLDAPBindings(connID)
	if err != nil {
		log.Fatalf("hermex-admin: list-ldap-bindings: %v", err)
	}
	if len(bindings) == 0 {
		outln("no LDAP bindings configured")
		return
	}
	outf("%-6s %-8s %-25s %-12s %-10s %s\n", "ID", "CONN-ID", "DOMAIN", "PRESET", "INTERVAL", "BASE-DN")
	for idx := range bindings {
		b := bindings[idx]
		interval := "manual"
		if b.SyncIntervalMinutes > 0 {
			interval = fmt.Sprintf("%dm", b.SyncIntervalMinutes)
		}
		outf("%-6d %-8d %-25s %-12s %-10s %s\n", b.ID, b.ConnectionID, b.Domain, b.Preset, interval, b.Mapping.BaseDN)
	}
}

func runBindLDAPDomain(c *cmdContext) {
	connID, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || connID <= 0 {
		log.Fatalf("hermex-admin: bind-ldap-domain: invalid conn-id %q", c.args[1])
	}
	domID, err := resolveDomainID(c.dir, c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: bind-ldap-domain: %v", err)
	}
	b := directory.LDAPBinding{ConnectionID: connID, DomainID: domID}
	opts, err := parseBindLDAPDomainOpts(c.args[3:], &b)
	if err != nil {
		log.Fatalf("hermex-admin: bind-ldap-domain: %v", err)
	}
	if b.Preset != "" {
		m, ok := directory.LDAPPreset(b.Preset)
		if !ok {
			log.Fatalf("hermex-admin: bind-ldap-domain: unknown preset %q", b.Preset)
		}
		if opts.baseDN != "" {
			m.BaseDN = opts.baseDN
		}
		if opts.hideMissingSet {
			m.HideMissingUsers = opts.hideMissing
		}
		b.Mapping = m
	}
	id, err := c.dir.CreateLDAPBinding(b)
	if err != nil {
		log.Fatalf("hermex-admin: bind-ldap-domain: %v", err)
	}
	outf("domain %s bound to connection %d with binding ID %d\n", c.args[2], connID, id)
}

type bindLDAPOpts struct {
	baseDN         string
	hideMissingSet bool
	hideMissing    bool
}

func parseBindLDAPDomainOpts(args []string, b *directory.LDAPBinding) (bindLDAPOpts, error) {
	var opts bindLDAPOpts
	for idx := range args {
		a := args[idx]
		if err := applyBindLDAPOpt(a, b, &opts); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyBindLDAPOpt(a string, b *directory.LDAPBinding, opts *bindLDAPOpts) error {
	switch {
	case strings.HasPrefix(a, "--preset="):
		b.Preset = strings.TrimPrefix(a, "--preset=")
	case strings.HasPrefix(a, "--base-dn="):
		opts.baseDN = strings.TrimPrefix(a, "--base-dn=")
		b.Mapping.BaseDN = opts.baseDN
	case strings.HasPrefix(a, "--sync-interval="):
		return applySyncIntervalOpt(strings.TrimPrefix(a, "--sync-interval="), b)
	case strings.HasPrefix(a, "--hide-missing="):
		flag, err := parseOnOffFlag(strings.TrimPrefix(a, "--hide-missing="))
		if err != nil {
			return err
		}
		opts.hideMissingSet = true
		opts.hideMissing = *flag
		b.Mapping.HideMissingUsers = *flag
	default:
		return fmt.Errorf("unknown option %q", a)
	}
	return nil
}

func applySyncIntervalOpt(raw string, b *directory.LDAPBinding) error {
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("invalid --sync-interval %q: %w", raw, err)
	}
	if err := directory.ValidateLDAPSyncInterval(n); err != nil {
		return err
	}
	b.SyncIntervalMinutes = n
	return nil
}

func runResetLDAPBinding(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: reset-ldap-binding: invalid binding-id %q", c.args[1])
	}
	b, found, err := c.dir.GetLDAPBinding(id)
	if err != nil {
		log.Fatalf("hermex-admin: reset-ldap-binding: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: reset-ldap-binding: binding %d not found", id)
	}
	m, ok := directory.LDAPPreset(b.Preset)
	if !ok {
		log.Fatalf("hermex-admin: reset-ldap-binding: binding %d has no preset", id)
	}
	m.BaseDN = b.Mapping.BaseDN
	m.GroupBaseDN = b.Mapping.GroupBaseDN
	m.GroupFilter = b.Mapping.GroupFilter
	m.ContactBaseDN = b.Mapping.ContactBaseDN
	m.ContactFilter = b.Mapping.ContactFilter
	b.Mapping = m
	updated, err := c.dir.UpdateLDAPBinding(b)
	if err != nil {
		log.Fatalf("hermex-admin: reset-ldap-binding: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: reset-ldap-binding: binding %d not found", id)
	}
	outf("LDAP binding %d reset to preset %q\n", id, b.Preset)
}

func runDeleteLDAPBinding(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-ldap-binding: invalid binding-id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteLDAPBinding(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-ldap-binding: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-ldap-binding: binding %d not found", id)
	}
	outf("LDAP binding %d deleted\n", id)
}

func applyLDAPBindingOpt(arg string, b *directory.LDAPBinding) error {
	if val, ok := strings.CutPrefix(arg, "--conn-id="); ok {
		cid, err := strconv.ParseInt(val, 10, 64)
		if err != nil || cid <= 0 {
			return fmt.Errorf("invalid conn-id %q", val)
		}
		b.ConnectionID = cid
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--sync-interval="); ok {
		return applySyncIntervalOpt(val, b)
	}
	return parseLDAPBindingFlag(arg, &b.Mapping)
}

func runUpdateLDAPBinding(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-ldap-binding: at least one option is required")
	}
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-ldap-binding: invalid binding-id %q", c.args[1])
	}
	b, found, err := c.dir.GetLDAPBinding(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-ldap-binding: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-ldap-binding: binding %d not found", id)
	}
	for idx := range c.args[2:] {
		if err := applyLDAPBindingOpt(c.args[2+idx], &b); err != nil {
			log.Fatalf("hermex-admin: update-ldap-binding: %v", err)
		}
	}
	updated, err := c.dir.UpdateLDAPBinding(b)
	if err != nil {
		log.Fatalf("hermex-admin: update-ldap-binding: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-ldap-binding: binding %d not found", id)
	}
	outf("LDAP binding %d updated\n", id)
}

func parseLDAPBindingFlag(arg string, m *directory.LDAPMapping) error {
	if handled, err := parseLDAPBindingStringFlag(arg, m); handled || err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(arg, "--sync-groups="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--sync-groups="))
		if err != nil {
			return err
		}
		m.SyncGroups = *b
	case strings.HasPrefix(arg, "--sync-contacts="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--sync-contacts="))
		if err != nil {
			return err
		}
		m.SyncContacts = *b
	case strings.HasPrefix(arg, "--hide-missing="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--hide-missing="))
		if err != nil {
			return err
		}
		m.HideMissingUsers = *b
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func parseLDAPBindingStringFlag(arg string, m *directory.LDAPMapping) (bool, error) {
	fields := []struct {
		prefix string
		target *string
	}{
		{"--base-dn=", &m.BaseDN},
		{"--alias-attr=", &m.AliasAttr},
		{"--group-base-dn=", &m.GroupBaseDN},
		{"--group-filter=", &m.GroupFilter},
		{"--contact-base-dn=", &m.ContactBaseDN},
		{"--contact-filter=", &m.ContactFilter},
	}
	for idx := range fields {
		if val, ok := strings.CutPrefix(arg, fields[idx].prefix); ok {
			*fields[idx].target = val
			return true, nil
		}
	}
	return false, nil
}
