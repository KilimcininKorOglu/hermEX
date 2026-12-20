package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/workspace"
)

var workspaceCommands = []command{
	{name: "list-workspaces", args: "[--status=active|archived] [--category=project|client|team] [--query=text]",
		note: "list team workspace bundles", minArgs: 1, maxArgs: 4, run: runListWorkspaces},
	{name: "show-workspace", args: "<id-or-address>",
		note: "show one team workspace bundle and its members", minArgs: 2, maxArgs: 2, run: runShowWorkspace},
	{name: "create-workspace", args: "<slug@domain> <name> [options]...",
		note: "create workspace bundle (--category=project|client|team --client=C --desc=D --copy-to-members=on|off --member-send-as=on|off --auto-sent-copy=on|off --members=a@d:owner,b@d:member)", minArgs: 3, maxArgs: 0, run: runCreateWorkspace},
	{name: "update-workspace", args: "<id-or-address> [options]...",
		note: "update workspace settings and resync ACLs", minArgs: 2, maxArgs: 0, run: runUpdateWorkspace},
	{name: "set-workspace-members", args: "<id-or-address> <email:role>...",
		note: "replace workspace members (email:owner|member|viewer) and resync ACLs", minArgs: 3, maxArgs: 0, run: runSetWorkspaceMembers},
	{name: "archive-workspace", args: "<id-or-address>",
		note: "archive workspace into read-only mode", minArgs: 2, maxArgs: 2, run: runArchiveWorkspace},
	{name: "unarchive-workspace", args: "<id-or-address>",
		note: "restore archived workspace to active mode", minArgs: 2, maxArgs: 2, run: runUnarchiveWorkspace},
	{name: "resync-workspace", args: "<id-or-address>",
		note: "resync workspace grants and folder ACLs onto its shared mailbox", minArgs: 2, maxArgs: 2, run: runResyncWorkspace},
	{name: "delete-workspace", args: "<id-or-address> [--delete-mailbox]",
		note: "delete workspace bundle (preserves mailbox unless --delete-mailbox)", minArgs: 2, maxArgs: 3, run: runDeleteWorkspace},
}

func init() {
	commands = append(commands, workspaceCommands...)
}

func runListWorkspaces(c *cmdContext) {
	flt := directory.TeamWorkspaceFilter{All: true}
	for _, arg := range c.args[1:] {
		if v, ok := strings.CutPrefix(arg, "--status="); ok {
			flt.Status = v
		} else if v, ok := strings.CutPrefix(arg, "--category="); ok {
			flt.Category = v
		} else if v, ok := strings.CutPrefix(arg, "--query="); ok {
			flt.Query = v
		}
	}
	list, err := c.dir.ListTeamWorkspaces(flt)
	if err != nil {
		log.Fatalf("hermex-admin: list-workspaces: %v", err)
	}
	printWorkspaceJSON(list)
}

func runShowWorkspace(c *cmdContext) {
	ws, found, err := c.dir.GetTeamWorkspace(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-workspace: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-workspace: workspace %q not found", c.args[1])
	}
	printWorkspaceJSON(ws)
}

func parseWorkspaceMemberSpecs(specs []string) ([]directory.TeamWorkspaceMember, error) {
	var out []directory.TeamWorkspaceMember
	for _, raw := range specs {
		for _, part := range strings.Split(raw, ",") {
			item := strings.TrimSpace(part)
			if item == "" {
				continue
			}
			email, role := item, directory.WorkspaceRoleMember
			if idx := strings.IndexByte(item, ':'); idx > 0 {
				email = strings.TrimSpace(item[:idx])
				role = strings.ToLower(strings.TrimSpace(item[idx+1:]))
			}
			if email == "" || !strings.Contains(email, "@") {
				return nil, fmt.Errorf("invalid member %q", item)
			}
			out = append(out, directory.TeamWorkspaceMember{Email: strings.ToLower(email), Role: role, CopyInbox: true})
		}
	}
	return out, nil
}

func runCreateWorkspace(c *cmdContext) {
	addr := strings.ToLower(strings.TrimSpace(c.args[1]))
	name := strings.TrimSpace(c.args[2])
	ws, err := parseCreateWorkspaceFlags(addr, name, c.args[3:])
	if err != nil {
		log.Fatalf("hermex-admin: create-workspace: %v", err)
	}
	pass, err := workspace.GenerateInternalPassword()
	if err != nil {
		log.Fatalf("hermex-admin: create-workspace: %v", err)
	}
	maildir := c.cfg.MaildirFor(ws.Address)
	provisionCLIWorkspaceUser(c, ws, maildir, pass)
	created, err := c.dir.CreateTeamWorkspaceRecord(ws)
	if err != nil {
		cleanupCLIWorkspaceUser(c.dir, ws.Address)
		log.Fatalf("hermex-admin: create-workspace: %v", err)
	}
	if err = workspace.SyncGrants(c.mailboxStore(), maildir, created); err != nil {
		log.Fatalf("hermex-admin: create-workspace: sync ACLs: %v", err)
	}
	printWorkspaceJSON(created)
}

func provisionCLIWorkspaceUser(c *cmdContext, ws directory.TeamWorkspace, maildir, pass string) {
	if _, err := c.dir.CreateUser(ws.Address, pass, maildir); err != nil {
		log.Fatalf("hermex-admin: create-workspace: create mailbox: %v", err)
	}
	upd := directory.UserUpdate{
		Status: directory.UserStatusShared, POP3IMAP: true, SMTP: true, Web: true,
		EAS: true, DAV: true, Sieve: true, JMAP: true,
	}
	if u, found, gErr := c.dir.GetUser(ws.Address); gErr == nil && found {
		upd = directory.UserUpdate{
			Status: directory.UserStatusShared, Lang: u.Lang, Timezone: u.Timezone, DisplayType: u.DisplayType,
			Homeserver: u.Homeserver, POP3IMAP: u.POP3IMAP, SMTP: u.SMTP, ChgPasswd: u.ChgPasswd,
			Web: u.Web, EAS: u.EAS, DAV: u.DAV, Sieve: u.Sieve, JMAP: u.JMAP,
		}
	}
	if ok, uErr := c.dir.UpdateUser(ws.Address, upd); uErr != nil || !ok {
		cleanupCLIWorkspaceUser(c.dir, ws.Address)
		log.Fatalf("hermex-admin: create-workspace: mark shared: %v", uErr)
	}
	if _, pErr := c.dir.SetUserProperties(ws.Address, map[uint32]string{
		directory.PropDisplayName: ws.Name,
		uint32(mapi.PrComment):    ws.Description,
	}); pErr != nil {
		cleanupCLIWorkspaceUser(c.dir, ws.Address)
		log.Fatalf("hermex-admin: create-workspace: set props: %v", pErr)
	}
}

func cleanupCLIWorkspaceUser(dir *directory.SQLDirectory, address string) {
	if _, err := dir.DeleteUser(address, true); err != nil {
		log.Printf("hermex-admin: rollback workspace user %s: %v", address, err)
	}
}

func parseCreateWorkspaceFlags(addr, name string, args []string) (directory.TeamWorkspace, error) {
	ws := directory.TeamWorkspace{
		Address: addr, Name: name, Category: directory.WorkspaceCategoryProject,
		MemberSendAs: true, AutoSentCopy: true, CreatedBy: "cli",
	}
	for _, arg := range args {
		if err := applyCreateWorkspaceFlag(arg, &ws); err != nil {
			return directory.TeamWorkspace{}, err
		}
	}
	return ws, nil
}

func applyCreateWorkspaceFlag(arg string, ws *directory.TeamWorkspace) error {
	if v, ok := strings.CutPrefix(arg, "--category="); ok {
		ws.Category = v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--client="); ok {
		ws.ClientName = v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--desc="); ok {
		ws.Description = v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--members="); ok {
		members, err := parseWorkspaceMemberSpecs([]string{v})
		ws.Members = members
		return err
	}
	return applyCreateWorkspaceBoolFlag(arg, ws)
}

func applyCreateWorkspaceBoolFlag(arg string, ws *directory.TeamWorkspace) error {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--copy-to-members=", &ws.CopyToMembers},
		{"--member-send-as=", &ws.MemberSendAs},
		{"--auto-sent-copy=", &ws.AutoSentCopy},
	}
	for i := range flags {
		if v, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			b, err := parseCLIBool(v)
			if err != nil {
				return err
			}
			*flags[i].target = b
			return nil
		}
	}
	return fmt.Errorf("unknown flag %q", arg)
}

func parseCLIBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes":
		return true, nil
	case "0", "false", "off", "no":
		return false, nil
	}
	return strconv.ParseBool(raw)
}

func runUpdateWorkspace(c *cmdContext) {
	var upd directory.TeamWorkspaceUpdate
	for _, arg := range c.args[2:] {
		if err := applyUpdateWorkspaceFlag(arg, &upd); err != nil {
			log.Fatalf("hermex-admin: update-workspace: %v", err)
		}
	}
	ws, found, err := c.dir.UpdateTeamWorkspace(c.args[1], upd)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-workspace: found=%t err=%v", found, err)
	}
	if err = syncCLIWorkspace(c, ws); err != nil {
		log.Fatalf("hermex-admin: update-workspace: sync: %v", err)
	}
	printWorkspaceJSON(ws)
}

func applyUpdateWorkspaceFlag(arg string, upd *directory.TeamWorkspaceUpdate) error {
	if v, ok := strings.CutPrefix(arg, "--name="); ok {
		upd.Name = &v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--category="); ok {
		upd.Category = &v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--client="); ok {
		upd.ClientName = &v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--desc="); ok {
		upd.Description = &v
		return nil
	}
	return applyUpdateWorkspaceBoolFlag(arg, upd)
}

func applyUpdateWorkspaceBoolFlag(arg string, upd *directory.TeamWorkspaceUpdate) error {
	flags := []struct {
		prefix string
		target **bool
	}{
		{"--copy-to-members=", &upd.CopyToMembers},
		{"--member-send-as=", &upd.MemberSendAs},
		{"--auto-sent-copy=", &upd.AutoSentCopy},
	}
	for i := range flags {
		if v, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			b, err := parseCLIBool(v)
			if err != nil {
				return err
			}
			*flags[i].target = &b
			return nil
		}
	}
	return fmt.Errorf("unknown flag %q", arg)
}

func runSetWorkspaceMembers(c *cmdContext) {
	members, err := parseWorkspaceMemberSpecs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: set-workspace-members: %v", err)
	}
	ws, removed, found, err := c.dir.SetTeamWorkspaceMembers(c.args[1], members, "cli")
	if err != nil || !found {
		log.Fatalf("hermex-admin: set-workspace-members: found=%t err=%v", found, err)
	}
	if err = syncCLIWorkspace(c, ws); err != nil {
		log.Fatalf("hermex-admin: set-workspace-members: sync: %v", err)
	}
	printWorkspaceJSON(map[string]any{"workspace": ws, "removed": removed})
}

func runArchiveWorkspace(c *cmdContext) {
	runSetWorkspaceStatusCLI(c, directory.WorkspaceStatusArchived, "archive-workspace")
}

func runUnarchiveWorkspace(c *cmdContext) {
	runSetWorkspaceStatusCLI(c, directory.WorkspaceStatusActive, "unarchive-workspace")
}

func runSetWorkspaceStatusCLI(c *cmdContext, status, cmdName string) {
	ws, found, err := c.dir.SetTeamWorkspaceStatus(c.args[1], status)
	if err != nil || !found {
		log.Fatalf("hermex-admin: %s: found=%t err=%v", cmdName, found, err)
	}
	if err = syncCLIWorkspace(c, ws); err != nil {
		log.Fatalf("hermex-admin: %s: sync: %v", cmdName, err)
	}
	printWorkspaceJSON(ws)
}

func runResyncWorkspace(c *cmdContext) {
	ws, found, err := c.dir.GetTeamWorkspace(c.args[1])
	if err != nil || !found {
		log.Fatalf("hermex-admin: resync-workspace: found=%t err=%v", found, err)
	}
	if err = syncCLIWorkspace(c, ws); err != nil {
		log.Fatalf("hermex-admin: resync-workspace: %v", err)
	}
	printWorkspaceJSON(ws)
}

func runDeleteWorkspace(c *cmdContext) {
	delMailbox := len(c.args) > 2 && c.args[2] == "--delete-mailbox"
	ws, found, err := c.dir.GetTeamWorkspace(c.args[1])
	if err != nil || !found {
		log.Fatalf("hermex-admin: delete-workspace: found=%t err=%v", found, err)
	}
	cleanupCLIWorkspaceMailbox(c, ws, delMailbox)
	if deleted, delFound, dErr := c.dir.DeleteTeamWorkspaceRecord(ws.ID); dErr != nil || !delFound || deleted.ID == "" {
		log.Fatalf("hermex-admin: delete-workspace: %v", dErr)
	}
	outf("deleted workspace %s (delete_mailbox=%t)\n", ws.Address, delMailbox)
}

func cleanupCLIWorkspaceMailbox(c *cmdContext, ws directory.TeamWorkspace, delMailbox bool) {
	if delMailbox {
		if _, err := c.dir.DeleteUser(ws.Address, true); err != nil {
			log.Fatalf("hermex-admin: delete-workspace: delete mailbox: %v", err)
		}
		return
	}
	u, uFound, uErr := c.dir.GetUser(ws.Address)
	if uErr != nil || !uFound || u.Maildir == "" {
		return
	}
	if err := workspace.StripGrants(c.mailboxStore(), u.Maildir); err != nil {
		log.Fatalf("hermex-admin: delete-workspace: strip grants: %v", err)
	}
}

func syncCLIWorkspace(c *cmdContext, ws directory.TeamWorkspace) error {
	u, found, err := c.dir.GetUser(ws.Address)
	if err != nil {
		return err
	}
	if !found || u.Maildir == "" {
		return nil
	}
	return workspace.SyncGrants(c.mailboxStore(), u.Maildir, ws)
}

func printWorkspaceJSON(v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: marshal json: %v", err)
	}
	outln(string(raw))
}
