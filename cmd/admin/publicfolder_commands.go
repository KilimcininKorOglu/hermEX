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
		args:    "<domain> <name>",
		note:    "create a top-level public folder in a domain",
		minArgs: 3, maxArgs: 3,
		run: runCreatePublicFolder,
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
	pub := publicfolder.New(c.cfg)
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
		outf("Folder #%d: %s\n", f.ID, f.DisplayName)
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

func runCreatePublicFolder(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: create-public-folder: %v", err)
	}
	name := strings.TrimSpace(c.args[2])
	pub := publicfolder.New(c.cfg)
	fid, err := pub.CreateFolder(domain, name)
	if err != nil {
		log.Fatalf("hermex-admin: create-public-folder: %v", err)
	}
	outf("public folder %q created with id %d in domain %s\n", name, fid, domain)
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
	pub := publicfolder.New(c.cfg)
	if err := pub.DeleteFolder(domain, fid); err != nil {
		log.Fatalf("hermex-admin: delete-public-folder: %v", err)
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
	pub := publicfolder.New(c.cfg)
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
	pub := publicfolder.New(c.cfg)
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
