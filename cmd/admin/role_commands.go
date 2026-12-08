package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var roleCommands = []command{
	{
		name:    "list-roles",
		note:    "list all custom RBAC roles with user and permission counts",
		minArgs: 0, maxArgs: 0,
		run: runListRoles,
	},
	{
		name:    "list-role-permissions",
		note:    "list assignable RBAC permission types and scopes",
		minArgs: 0, maxArgs: 0,
		run: runListRolePermissions,
	},
	{
		name:    "show-role",
		args:    "<role-id>",
		note:    "show details, permissions, and assigned users for a role",
		minArgs: 2, maxArgs: 2,
		run: runShowRole,
	},
	{
		name:    "create-role",
		args:    "<name> [options]...",
		note:    "create custom RBAC role: --desc=, --perm=type[:scope], --user=email",
		minArgs: 2, maxArgs: 0,
		run: runCreateRole,
	},
	{
		name:    "update-role",
		args:    "<role-id> [options]...",
		note:    "update custom RBAC role: --name=, --desc=, --perm=type[:scope], --clear-perms, --user=email, --clear-users",
		minArgs: 2, maxArgs: 0,
		run: runUpdateRole,
	},
	{
		name:    "delete-role",
		args:    "<role-id>",
		note:    "delete a custom RBAC role",
		minArgs: 2, maxArgs: 2,
		run: runDeleteRole,
	},
}

func init() {
	commands = append(commands, roleCommands...)
}

var assignableRolePerms = []struct {
	name  string
	scope string
}{
	{directory.PermSystemAdmin, "none"},
	{directory.PermSystemAdminRO, "none"},
	{directory.PermOrgAdmin, "org-id or *"},
	{directory.PermDomainAdmin, "domain-id or *"},
	{directory.PermDomainAdminRO, "domain-id or *"},
	{directory.PermDomainPurge, "none"},
	{directory.PermResetPasswd, "none"},
	{directory.PermDiscoveryManagement, "none"},
	{directory.PermComplianceAdmin, "none"},
	{directory.PermAuditReader, "none"},
	{directory.PermQueueOperator, "none"},
	{directory.PermQuarantineOperator, "none"},
	{directory.PermBackupOperator, "none"},
	{directory.PermImpersonation, "domain-id or *"},
}

func runListRoles(c *cmdContext) {
	roles, err := c.dir.ListRoles()
	if err != nil {
		log.Fatalf("hermex-admin: list-roles: %v", err)
	}
	if len(roles) == 0 {
		outln("no custom roles defined")
		return
	}
	outf("%-6s %-25s %-8s %-8s %s\n", "ID", "NAME", "USERS", "PERMS", "DESCRIPTION")
	for idx := range roles {
		r := roles[idx]
		outf("%-6d %-25s %-8d %-8d %s\n", r.ID, r.Name, r.UserCount, r.PermCount, r.Description)
	}
}

func runListRolePermissions(*cmdContext) {
	outf("%-26s %s\n", "PERMISSION", "SCOPE")
	for idx := range assignableRolePerms {
		p := assignableRolePerms[idx]
		outf("%-26s %s\n", p.name, p.scope)
	}
}

func runShowRole(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: show-role: invalid role-id %q", c.args[1])
	}
	role, found, err := c.dir.GetRole(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-role: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-role: role %d not found", id)
	}
	outf("ID:          %d\n", role.ID)
	outf("Name:        %s\n", role.Name)
	outf("Description: %s\n", role.Description)
	outf("Permissions (%d):\n", len(role.Permissions))
	for idx := range role.Permissions {
		p := role.Permissions[idx]
		outf("  - %s (scope: %q)\n", p.Name, p.Params)
	}
	outf("User IDs (%d): %v\n", len(role.UserIDs), role.UserIDs)
}

type roleFlags struct {
	name       string
	desc       string
	hasName    bool
	hasDesc    bool
	perms      []directory.Permission
	hasPerm    bool
	clearPerms bool
	userIDs    []int64
	hasUser    bool
	clearUsers bool
}

func parseRolePermSpec(spec string) (directory.Permission, error) {
	parts := strings.SplitN(spec, ":", 2)
	p := directory.Permission{Name: strings.TrimSpace(parts[0])}
	if len(parts) == 2 {
		p.Params = strings.TrimSpace(parts[1])
	}
	if p.Name == "" {
		return p, fmt.Errorf("empty permission name")
	}
	return p, nil
}

func parseRoleArgs(dir *directory.SQLDirectory, args []string) (roleFlags, error) {
	var rf roleFlags
	for idx := range args {
		if err := applyRoleArg(dir, args[idx], &rf); err != nil {
			return rf, err
		}
	}
	return rf, nil
}

func applyRoleArg(dir *directory.SQLDirectory, arg string, rf *roleFlags) error {
	switch {
	case arg == "--clear-perms":
		rf.clearPerms = true
	case arg == "--clear-users":
		rf.clearUsers = true
	case strings.HasPrefix(arg, "--name="):
		rf.name = strings.TrimPrefix(arg, "--name=")
		rf.hasName = true
	case strings.HasPrefix(arg, "--desc="):
		rf.desc = strings.TrimPrefix(arg, "--desc=")
		rf.hasDesc = true
	case strings.HasPrefix(arg, "--perm="):
		p, err := parseRolePermSpec(strings.TrimPrefix(arg, "--perm="))
		if err != nil {
			return err
		}
		rf.perms = append(rf.perms, p)
		rf.hasPerm = true
	case strings.HasPrefix(arg, "--user="):
		uid, err := resolveRoleUserID(dir, strings.TrimPrefix(arg, "--user="))
		if err != nil {
			return err
		}
		rf.userIDs = append(rf.userIDs, uid)
		rf.hasUser = true
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func resolveRoleUserID(dir *directory.SQLDirectory, val string) (int64, error) {
	if id, err := strconv.ParseInt(val, 10, 64); err == nil && id > 0 {
		return id, nil
	}
	uid, ok, err := dir.UserID(val)
	if err != nil || !ok {
		return 0, fmt.Errorf("unknown user %q", val)
	}
	return uid, nil
}

func runCreateRole(c *cmdContext) {
	name := strings.TrimSpace(c.args[1])
	rf, err := parseRoleArgs(c.dir, c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: create-role: %v", err)
	}
	if rf.hasName {
		log.Fatal("hermex-admin: create-role: pass role name as the first argument, not --name=")
	}
	if rf.clearPerms || rf.clearUsers {
		log.Fatal("hermex-admin: create-role: --clear-perms and --clear-users apply only to update-role")
	}
	id, err := c.dir.CreateRole(name, rf.desc, rf.perms, rf.userIDs)
	if err != nil {
		log.Fatalf("hermex-admin: create-role: %v", err)
	}
	outf("role %q created with ID %d\n", name, id)
}

func runUpdateRole(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-role: at least one option is required")
	}
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-role: invalid role-id %q", c.args[1])
	}
	existing, found, err := c.dir.GetRole(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-role: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-role: role %d not found", id)
	}
	rf, err := parseRoleArgs(c.dir, c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: update-role: %v", err)
	}
	name, desc, perms, users := mergeRoleUpdates(existing, rf)
	updated, err := c.dir.UpdateRole(id, name, desc, perms, users)
	if err != nil {
		log.Fatalf("hermex-admin: update-role: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-role: role %d not found", id)
	}
	outf("role %d updated\n", id)
}

func mergeRoleUpdates(existing directory.RoleDetail, rf roleFlags) (string, string, []directory.Permission, []int64) {
	name, desc := existing.Name, existing.Description
	perms, users := existing.Permissions, existing.UserIDs
	if rf.hasName {
		name = rf.name
	}
	if rf.hasDesc {
		desc = rf.desc
	}
	if rf.clearPerms {
		perms = []directory.Permission{}
	} else if rf.hasPerm {
		perms = rf.perms
	}
	if rf.clearUsers {
		users = []int64{}
	} else if rf.hasUser {
		users = rf.userIDs
	}
	return name, desc, perms, users
}

func runDeleteRole(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-role: invalid role-id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteRole(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-role: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-role: role %d not found", id)
	}
	outf("role %d deleted\n", id)
}
