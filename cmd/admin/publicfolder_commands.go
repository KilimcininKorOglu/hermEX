package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

var publicFolderCommands = []command{
	{
		name:    "list-public-folders",
		args:    "<domain>",
		note:    "list public folders and permissions in a domain",
		minArgs: 2, maxArgs: 2,
		run: runListPublicFolders,
	},
	{
		name:    "create-public-folder",
		args:    "<domain> <name> [--parent=<id>]",
		note:    "create a top-level or nested public folder in a domain",
		minArgs: 3, maxArgs: 4,
		run: runCreatePublicFolder,
	},
	{
		name:    "rename-public-folder",
		args:    "<domain> <folder-id> <new-name>",
		note:    "rename a non-structural public folder in a domain",
		minArgs: 4, maxArgs: 4,
		run: runRenamePublicFolder,
	},
	{
		name:    "delete-public-folder",
		args:    "<domain> <folder-id>",
		note:    "delete a public folder by numeric ID",
		minArgs: 3, maxArgs: 3,
		run: runDeletePublicFolder,
	},
	{
		name:    "grant-public-folder",
		args:    "<domain> <folder-id> <user> <rights>",
		note:    "grant rights on a public folder to a user or 'anyone'",
		minArgs: 5, maxArgs: 5,
		run: runGrantPublicFolder,
	},
	{
		name:    "revoke-public-folder",
		args:    "<domain> <folder-id> <user>",
		note:    "revoke access rights for a user or 'anyone' on a public folder",
		minArgs: 4, maxArgs: 4,
		run: runRevokePublicFolder,
	},
	{
		name:    "show-public-folder-mail",
		args:    "<domain> <folder-id>",
		note:    "show SMTP mail-enabled settings for a public folder",
		minArgs: 3, maxArgs: 3,
		run: runShowPublicFolderMail,
	},
	{
		name:    "set-public-folder-mail",
		args:    "<domain> <folder-id> <primary-email> [--display-name=TEXT] [--aliases=a,b] [--enabled=bool] [--require-auth=bool] [--hidden-from-gal=bool] [--copy-sent=bool] [--send-as=u1,u2]",
		note:    "enable or update SMTP delivery and Send As settings for a public folder",
		minArgs: 4, maxArgs: 11,
		run: runSetPublicFolderMail,
	},
	{
		name:    "disable-public-folder-mail",
		args:    "<domain> <folder-id>",
		note:    "disable and remove mail-enabled settings for a public folder",
		minArgs: 3, maxArgs: 3,
		run: runDisablePublicFolderMail,
	},
}

func init() {
	commands = append(commands, publicFolderCommands...)
}

var rightsLevelTable = []struct {
	name   string
	rights uint32
}{
	{"Owner", mapi.RightsOwner},
	{"Publishing Editor", mapi.RightsPublishingEditor},
	{"Editor", mapi.RightsEditor},
	{"Publishing Author", mapi.RightsPublishingAuthor},
	{"Author", mapi.RightsAuthor},
	{"Nonediting Author", mapi.RightsNoneditingAuthor},
	{"Reviewer", mapi.RightsReviewer},
	{"Contributor", mapi.RightsContributor},
	{"None", mapi.RightsNone},
}

func formatRightsLevel(rights uint32) string {
	for idx := range rightsLevelTable {
		if rightsLevelTable[idx].rights == rights {
			return rightsLevelTable[idx].name
		}
	}
	return fmt.Sprintf("Custom (0x%x)", rights)
}

var namedRights = map[string]uint32{
	"owner":             mapi.RightsOwner,
	"publishing_editor": mapi.RightsPublishingEditor,
	"publishing-editor": mapi.RightsPublishingEditor,
	"editor":            mapi.RightsEditor,
	"publishing_author": mapi.RightsPublishingAuthor,
	"publishing-author": mapi.RightsPublishingAuthor,
	"author":            mapi.RightsAuthor,
	"nonediting_author": mapi.RightsNoneditingAuthor,
	"nonediting-author": mapi.RightsNoneditingAuthor,
	"reviewer":          mapi.RightsReviewer,
	"contributor":       mapi.RightsContributor,
	"none":              mapi.RightsNone,
}

func parseFolderRights(val string) (uint32, error) {
	val = strings.ToLower(strings.TrimSpace(val))
	if r, ok := namedRights[val]; ok {
		return r, nil
	}
	n, err := strconv.ParseUint(val, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid rights %q (use owner, editor, author, reviewer, contributor, none or numeric)", val)
	}
	return uint32(n), nil
}

func resolveMemberID(pub *publicfolder.Service, domain string, fid int64, user string) (int64, error) {
	if user == "anyone" || user == "default" {
		return mapi.MemberIDDefault, nil
	}
	if mid, err := strconv.ParseInt(user, 10, 64); err == nil {
		return mid, nil
	}
	folders, err := pub.Folders(domain)
	if err != nil {
		return 0, err
	}
	for fIdx := range folders {
		if folders[fIdx].ID == fid {
			for gIdx := range folders[fIdx].Grants {
				g := folders[fIdx].Grants[gIdx]
				if strings.EqualFold(g.Name, user) {
					return g.MemberID, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("grantee %q not found on folder %d", user, fid)
}

func runListPublicFolders(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: list-public-folders: %v", err)
	}
	pub := c.publicFolder()
	folders, err := pub.Folders(domain)
	if err != nil {
		log.Fatalf("hermex-admin: list-public-folders: %v", err)
	}
	if len(folders) == 0 {
		outf("no public folders found for domain %s\n", domain)
		return
	}
	for fIdx := range folders {
		f := folders[fIdx]
		if f.ParentID != nil {
			outf("Folder #%d: %s (parent #%d)\n", f.ID, f.DisplayName, *f.ParentID)
		} else {
			outf("Folder #%d: %s\n", f.ID, f.DisplayName)
		}
		if len(f.Grants) == 0 {
			outln("  (no permissions configured)")
			continue
		}
		for gIdx := range f.Grants {
			g := f.Grants[gIdx]
			name := g.Name
			if g.MemberID == mapi.MemberIDDefault {
				name = "anyone"
			}
			outf("  - %-25s (member_id: %d): %s\n", name, g.MemberID, formatRightsLevel(g.Rights))
		}
	}
}

func parseCreatePublicFolderArgs(args []string) (domain, name string, parentID *int64, err error) {
	domain = strings.ToLower(strings.TrimSpace(args[1]))
	name = strings.TrimSpace(args[2])
	if domain == "" || name == "" {
		return "", "", nil, fmt.Errorf("domain and name are required")
	}
	if len(args) < 4 {
		return domain, name, nil, nil
	}
	flag := strings.TrimSpace(args[3])
	rawID, ok := strings.CutPrefix(flag, "--parent=")
	if !ok {
		return "", "", nil, fmt.Errorf("unknown flag %q (expected --parent=<id>)", flag)
	}
	id, parseErr := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
	if parseErr != nil || id <= 0 {
		return "", "", nil, fmt.Errorf("invalid parent folder id %q", rawID)
	}
	return domain, name, &id, nil
}

func runCreatePublicFolder(c *cmdContext) {
	domain, name, parentID, err := parseCreatePublicFolderArgs(c.args)
	if err != nil {
		log.Fatalf("hermex-admin: create-public-folder: %v", err)
	}
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: create-public-folder: %v", err)
	}
	pub := c.publicFolder()
	fid, err := pub.CreateSubfolder(domain, parentID, name)
	if err != nil {
		log.Fatalf("hermex-admin: create-public-folder: %v", err)
	}
	outf("public folder %q created with id %d in domain %s\n", name, fid, domain)
}

func runRenamePublicFolder(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: rename-public-folder: %v", err)
	}
	fid, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || fid <= 0 {
		log.Fatalf("hermex-admin: rename-public-folder: invalid folder-id %q", c.args[2])
	}
	newName := strings.TrimSpace(c.args[3])
	if newName == "" {
		log.Fatalf("hermex-admin: rename-public-folder: new-name is required")
	}
	pub := c.publicFolder()
	if err := pub.RenameFolder(domain, fid, newName); err != nil {
		log.Fatalf("hermex-admin: rename-public-folder: %v", err)
	}
	outf("public folder %d renamed to %q in domain %s\n", fid, newName, domain)
}

func runDeletePublicFolder(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: delete-public-folder: %v", err)
	}
	fid, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || fid <= 0 {
		log.Fatalf("hermex-admin: delete-public-folder: invalid folder-id %q", c.args[2])
	}
	pub := c.publicFolder()
	if err := pub.DeleteFolder(domain, fid); err != nil {
		log.Fatalf("hermex-admin: delete-public-folder: %v", err)
	}
	if _, dErr := c.dir.DeletePublicFolderMailConfig(domain, fid); dErr != nil {
		log.Fatalf("hermex-admin: delete-public-folder: cleanup mail config: %v", dErr)
	}
	outf("public folder %d deleted from domain %s\n", fid, domain)
}

func resolvePublicFolderGrantee(dir *directory.SQLDirectory, domain, user string, rights uint32) (objectstore.PermissionChange, error) {
	grantee := strings.ToLower(strings.TrimSpace(user))
	change := objectstore.PermissionChange{Op: objectstore.PermAdd, Rights: rights}
	if grantee == "anyone" || grantee == "default" {
		change.MemberID = mapi.MemberIDDefault
		return change, nil
	}
	if grantee == "" {
		return change, fmt.Errorf("grantee is required")
	}
	u, ok, err := dir.GetUser(grantee)
	if err != nil {
		return change, err
	}
	if !ok || u.ID == 0 {
		return change, fmt.Errorf("user %q not found", grantee)
	}
	if !strings.EqualFold(directory.AddressDomain(u.Username), domain) {
		return change, fmt.Errorf("user %q does not belong to domain %s", u.Username, domain)
	}
	change.Username = u.Username
	return change, nil
}

func runGrantPublicFolder(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: grant-public-folder: %v", err)
	}
	fid, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || fid <= 0 {
		log.Fatalf("hermex-admin: grant-public-folder: invalid folder-id %q", c.args[2])
	}
	user := strings.TrimSpace(c.args[3])
	rights, err := parseFolderRights(c.args[4])
	if err != nil {
		log.Fatalf("hermex-admin: grant-public-folder: %v", err)
	}
	change, err := resolvePublicFolderGrantee(c.dir, domain, user, rights)
	if err != nil {
		log.Fatalf("hermex-admin: grant-public-folder: %v", err)
	}
	pub := c.publicFolder()
	if err := pub.Grant(domain, fid, change); err != nil {
		log.Fatalf("hermex-admin: grant-public-folder: %v", err)
	}
	outf("granted %s (%s) on folder %d to %s\n", formatRightsLevel(rights), c.args[4], fid, user)
}

func runRevokePublicFolder(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: revoke-public-folder: %v", err)
	}
	fid, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || fid <= 0 {
		log.Fatalf("hermex-admin: revoke-public-folder: invalid folder-id %q", c.args[2])
	}
	user := strings.TrimSpace(c.args[3])
	pub := c.publicFolder()
	memberID, err := resolveMemberID(pub, domain, fid, user)
	if err != nil {
		log.Fatalf("hermex-admin: revoke-public-folder: resolve member: %v", err)
	}
	change := objectstore.PermissionChange{Op: objectstore.PermRemove, MemberID: memberID}
	if err := pub.Grant(domain, fid, change); err != nil {
		log.Fatalf("hermex-admin: revoke-public-folder: %v", err)
	}
	outf("revoked permissions for %s (member_id %d) on folder %d\n", user, memberID, fid)
}

func runShowPublicFolderMail(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: show-public-folder-mail: %v", err)
	}
	fid, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || fid <= 0 {
		log.Fatalf("hermex-admin: show-public-folder-mail: invalid folder-id %q", c.args[2])
	}
	cfg, found, err := c.dir.GetPublicFolderMailConfig(domain, fid)
	if err != nil {
		log.Fatalf("hermex-admin: show-public-folder-mail: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-public-folder-mail: mail config not found for folder %d", fid)
	}
	printJSONCLI("show-public-folder-mail", cfg)
}

func runSetPublicFolderMail(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: set-public-folder-mail: %v", err)
	}
	fid, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || fid <= 0 {
		log.Fatalf("hermex-admin: set-public-folder-mail: invalid folder-id %q", c.args[2])
	}
	cfg := directory.PublicFolderMailConfig{
		DomainName:   domain,
		FolderID:     fid,
		PrimaryEmail: strings.TrimSpace(c.args[3]),
		Enabled:      true,
		RequireAuth:  true,
	}
	for _, arg := range c.args[4:] {
		if err := applyPFMailCLIFlag(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-public-folder-mail: %v", err)
		}
	}
	saved, err := c.dir.SetPublicFolderMailConfig(cfg)
	if err != nil {
		log.Fatalf("hermex-admin: set-public-folder-mail: %v", err)
	}
	printJSONCLI("set-public-folder-mail", saved)
}

func runDisablePublicFolderMail(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: disable-public-folder-mail: %v", err)
	}
	fid, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || fid <= 0 {
		log.Fatalf("hermex-admin: disable-public-folder-mail: invalid folder-id %q", c.args[2])
	}
	deleted, err := c.dir.DeletePublicFolderMailConfig(domain, fid)
	if err != nil {
		log.Fatalf("hermex-admin: disable-public-folder-mail: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: disable-public-folder-mail: mail config not found for folder %d", fid)
	}
	printJSONCLI("disable-public-folder-mail", map[string]any{"deleted": true, "folder_id": fid})
}

func applyPFMailCLIFlag(arg string, cfg *directory.PublicFolderMailConfig) error {
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("expected --key=value, got %q", arg)
	}
	if setPFMailListOrText(key, val, cfg) {
		return nil
	}
	return setPFMailBoolFlag(key, val, cfg)
}

func setPFMailListOrText(key, val string, cfg *directory.PublicFolderMailConfig) bool {
	switch key {
	case "--display-name":
		cfg.DisplayName = strings.TrimSpace(val)
	case "--aliases":
		cfg.Aliases = splitPFMailCSV(val)
	case "--send-as":
		cfg.SendAsUsers = splitPFMailCSV(val)
	default:
		return false
	}
	return true
}

func setPFMailBoolFlag(key, val string, cfg *directory.PublicFolderMailConfig) error {
	b, err := strconv.ParseBool(val)
	if err != nil {
		return fmt.Errorf("invalid bool for %s: %q", key, val)
	}
	switch key {
	case "--enabled":
		cfg.Enabled = b
	case "--require-auth":
		cfg.RequireAuth = b
	case "--hidden-from-gal":
		cfg.HiddenFromGAL = b
	case "--copy-sent":
		cfg.CopySentToFolder = b
	default:
		return fmt.Errorf("unknown flag %q", key)
	}
	return nil
}

func splitPFMailCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
