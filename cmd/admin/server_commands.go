package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var serverCommands = []command{
	{
		name:    "list-servers",
		args:    "",
		note:    "list registered cluster backend server nodes (0-255)",
		minArgs: 0, maxArgs: 0,
		run: runListServers,
	},
	{
		name:    "show-server",
		args:    "<node-id>",
		note:    "show full details for one registered backend server node",
		minArgs: 2, maxArgs: 2,
		run: runShowServer,
	},
	{
		name:    "create-server",
		args:    "<node-id> <name> [--hostname=H] [--http-url=U] [--imap=H:P] [--pop3=H:P] [--sieve=H:P] [--smtp=H:P] [--lmtp=H:P] [--weight=N] [--default=bool] [--enabled=bool] [--notes=TEXT]",
		note:    "register a new cluster backend server node",
		minArgs: 3, maxArgs: 14,
		run: runCreateServer,
	},
	{
		name:    "update-server",
		args:    "<node-id> [--name=N] [--hostname=H] [--http-url=U] [--imap=H:P] [--pop3=H:P] [--sieve=H:P] [--smtp=H:P] [--lmtp=H:P] [--weight=N] [--default=bool] [--enabled=bool] [--notes=TEXT]",
		note:    "update an existing cluster backend server node",
		minArgs: 2, maxArgs: 14,
		run: runUpdateServer,
	},
	{
		name:    "delete-server",
		args:    "<node-id>",
		note:    "delete an unreferenced non-primary server node",
		minArgs: 2, maxArgs: 2,
		run: runDeleteServer,
	},
}

func init() {
	commands = append(commands, serverCommands...)
}

func runListServers(c *cmdContext) {
	list, err := c.dir.ListServers()
	if err != nil {
		log.Fatalf("hermex-admin: list-servers: %v", err)
	}
	if len(list) == 0 {
		outln("no servers registered")
		return
	}
	outf("%-4s %-16s %-24s %-30s %-7s %-7s %-6s\n", "ID", "NAME", "HOSTNAME", "INTERNAL-HTTP", "ENABLED", "DEFAULT", "WEIGHT")
	for idx := range list {
		s := list[idx]
		outf("%-4d %-16s %-24s %-30s %-7t %-7t %-6d\n", s.ID, s.Name, s.Hostname, s.InternalHTTPURL, s.Enabled, s.IsDefault, s.Weight)
	}
}

func runShowServer(c *cmdContext) {
	id, err := parseServerNodeID(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-server: %v", err)
	}
	s, ok, err := c.dir.GetServer(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-server: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-server: server %d not found", id)
	}
	printCLIJSON(s)
}

func runCreateServer(c *cmdContext) {
	id, err := parseServerNodeID(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: create-server: %v", err)
	}
	if _, exists, gErr := c.dir.GetServer(id); gErr != nil {
		log.Fatalf("hermex-admin: create-server: %v", gErr)
	} else if exists {
		log.Fatalf("hermex-admin: create-server: server %d already exists", id)
	}
	srv := directory.Server{ID: id, Name: c.args[2], Enabled: true, Weight: 100}
	if err := applyServerFlagArgs(&srv, c.args[3:]); err != nil {
		log.Fatalf("hermex-admin: create-server: %v", err)
	}
	if err := c.dir.UpsertServer(srv); err != nil {
		log.Fatalf("hermex-admin: create-server: %v", err)
	}
	outf("server %d (%s) registered\n", srv.ID, srv.Name)
}

func runUpdateServer(c *cmdContext) {
	id, err := parseServerNodeID(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: update-server: %v", err)
	}
	srv, ok, err := c.dir.GetServer(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-server: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: update-server: server %d not found", id)
	}
	if err := applyServerFlagArgs(&srv, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: update-server: %v", err)
	}
	if err := c.dir.UpsertServer(srv); err != nil {
		log.Fatalf("hermex-admin: update-server: %v", err)
	}
	outf("server %d (%s) updated\n", srv.ID, srv.Name)
}

func runDeleteServer(c *cmdContext) {
	id, err := parseServerNodeID(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-server: %v", err)
	}
	deleted, err := c.dir.DeleteServer(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-server: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-server: server %d not found", id)
	}
	outf("server %d deleted\n", id)
}

func parseServerNodeID(raw string) (int, error) {
	id, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || id < 0 || id > 255 {
		return 0, fmt.Errorf("invalid server node id %q (must be 0..255)", raw)
	}
	return id, nil
}

func applyServerFlagArgs(srv *directory.Server, args []string) error {
	for idx := range args {
		if err := applyOneServerFlag(srv, args[idx]); err != nil {
			return err
		}
	}
	return nil
}

func applyOneServerFlag(srv *directory.Server, arg string) error {
	if handled, err := applyServerTextFlag(srv, arg); handled || err != nil {
		return err
	}
	return applyServerScalarFlag(srv, arg)
}

func applyServerTextFlag(srv *directory.Server, arg string) (bool, error) {
	fields := []struct {
		prefix string
		target *string
	}{
		{"--name=", &srv.Name},
		{"--hostname=", &srv.Hostname},
		{"--http-url=", &srv.InternalHTTPURL},
		{"--imap=", &srv.InternalIMAPAddr},
		{"--pop3=", &srv.InternalPOP3Addr},
		{"--sieve=", &srv.InternalSieveAddr},
		{"--smtp=", &srv.InternalSMTPAddr},
		{"--lmtp=", &srv.InternalLMTPAddr},
		{"--notes=", &srv.Notes},
	}
	for idx := range fields {
		if val, ok := strings.CutPrefix(arg, fields[idx].prefix); ok {
			*fields[idx].target = val
			return true, nil
		}
	}
	return false, nil
}

func applyServerScalarFlag(srv *directory.Server, arg string) error {
	switch {
	case strings.HasPrefix(arg, "--weight="):
		w, err := strconv.Atoi(strings.TrimPrefix(arg, "--weight="))
		if err != nil {
			return fmt.Errorf("invalid weight %q", arg)
		}
		srv.Weight = w
		return nil
	case strings.HasPrefix(arg, "--enabled="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--enabled="))
		if err != nil {
			return err
		}
		srv.Enabled = *b
		return nil
	case strings.HasPrefix(arg, "--default="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--default="))
		if err != nil {
			return err
		}
		srv.IsDefault = *b
		return nil
	default:
		return fmt.Errorf("unknown server option %q", arg)
	}
}
