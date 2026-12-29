package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	pgplib "hermex/internal/openpgp"
)

var userExtraCommands = []command{
	{
		name:    "list-user-folders",
		args:    "<email>",
		note:    "list all folders in a user's mailbox",
		minArgs: 2, maxArgs: 2,
		run: runListUserFolders,
	},
	{
		name:    "list-folder-perms",
		args:    "<email> <folder-id>",
		note:    "list permissions on a user's mailbox folder",
		minArgs: 3, maxArgs: 3,
		run: runListFolderPerms,
	},
	{
		name:    "set-folder-perm",
		args:    "<email> <folder-id> <grantee> <level|rights>",
		note:    "set folder permission (owner, editor, author, reviewer, contributor, none, or hex/int)",
		minArgs: 5, maxArgs: 5,
		run: runSetFolderPerm,
	},
	{
		name:    "remove-folder-perm",
		args:    "<email> <folder-id> <grantee>",
		note:    "remove a user's permission from a mailbox folder",
		minArgs: 4, maxArgs: 4,
		run: runRemoveFolderPerm,
	},
	{
		name:    "list-delegates",
		args:    "<email>",
		note:    "list mailbox delegates and their folder access levels",
		minArgs: 2, maxArgs: 2,
		run: runListDelegates,
	},
	{
		name:    "set-delegates",
		args:    "<email> <delegate>...",
		note:    "set mailbox public delegates ('none' to clear)",
		minArgs: 3, maxArgs: 0,
		run: runSetDelegates,
	},
	{
		name:    "set-delegate-access",
		args:    "<email> <grantee> <none|read|write>",
		note:    "set a delegate's access on delegate folders (none, read, or write)",
		minArgs: 4, maxArgs: 4,
		run: runSetDelegateAccess,
	},
	{
		name:    "set-delegate-settings",
		args:    "<email> [options]...",
		note:    "configure DeliverMeetingRequests and per-delegate/store-owner flags: --deliver-meeting-requests=<mode> --delegate=<addr> --receive-copies=on|off --view-private=on|off --auto-mapping=on|off",
		minArgs: 2, maxArgs: 0,
		run: runSetDelegateSettings,
	},
	{
		name:    "set-photo",
		args:    "<email> <image-file>",
		note:    "set user portrait photo from JPEG/PNG/GIF/WebP file (max 5 MiB)",
		minArgs: 3, maxArgs: 3,
		run: runSetPhoto,
	},
	{
		name:    "delete-photo",
		args:    "<email>",
		note:    "clear stored portrait photo for user",
		minArgs: 2, maxArgs: 2,
		run: runDeletePhoto,
	},
	{
		name:    "set-sent-copy",
		args:    "<email> [options]...",
		note:    "configure sent-copy: --send-as=on|off --send-on-behalf=on|off --exclusive=on|off",
		minArgs: 2, maxArgs: 0,
		run: runSetSentCopy,
	},
	{
		name:    "set-meeting-config",
		args:    "<email> [options]...",
		note:    "configure auto-meeting: --auto-accept, --decline-recurring, --decline-conflict, --remove-request, --leave-cancellations",
		minArgs: 2, maxArgs: 0,
		run: runSetMeetingConfig,
	},
	{
		name:    "show-user-contact",
		args:    "<email>",
		note:    "show GAL contact/detail fields for user",
		minArgs: 2, maxArgs: 2,
		run: runShowUserContact,
	},
	{
		name:    "set-user-contact",
		args:    "<email> [--field=value]...",
		note:    "set GAL contact fields (--title, --company, --department, --office, --office_phone, --mobile_phone, etc.)",
		minArgs: 2, maxArgs: 0,
		run: runSetUserContact,
	},
	{
		name:    "list-fetchmail",
		args:    "<email>",
		note:    "list external fetchmail poll configurations for user",
		minArgs: 2, maxArgs: 2,
		run: runListFetchmail,
	},
	{
		name:    "add-fetchmail",
		args:    "<email> [options]...",
		note:    "add fetchmail poll: --server= --port= --user= --password= --protocol=imap|pop3 [--folder=] [--fetchall] [--keep] [--ssl] [--ssl-verify] [--active=on|off]",
		minArgs: 2, maxArgs: 0,
		run: runAddFetchmail,
	},
	{
		name:    "delete-fetchmail",
		args:    "<email> <id>",
		note:    "delete a fetchmail poll configuration by ID",
		minArgs: 3, maxArgs: 3,
		run: runDeleteFetchmail,
	},
	{
		name:    "show-user-openpgp",
		args:    "<email>",
		note:    "show read-only OpenPGP key status for user (never prints private keys)",
		minArgs: 2, maxArgs: 2,
		run: runShowUserOpenPGP,
	},
	{
		name:    "clear-user-openpgp",
		args:    "<email>",
		note:    "clear a user's stored OpenPGP identity",
		minArgs: 2, maxArgs: 2,
		run: runClearUserOpenPGP,
	},
	{
		name:    "list-user-webauthn",
		args:    "<email>",
		note:    "list two-factor and WebAuthn passkeys registered for user",
		minArgs: 2, maxArgs: 2,
		run: runListUserWebAuthn,
	},
	{
		name:    "delete-user-webauthn",
		args:    "<email> <id>",
		note:    "delete one WebAuthn passkey or security key for user",
		minArgs: 3, maxArgs: 3,
		run: runDeleteUserWebAuthn,
	},
	{
		name:    "clear-user-2fa",
		args:    "<email>",
		note:    "clear TOTP, all WebAuthn passkeys, and recovery codes for user",
		minArgs: 2, maxArgs: 2,
		run: runClearUser2FA,
	},
}

func init() {
	commands = append(commands, userExtraCommands...)
}

func requireUserExists(dir *directory.SQLDirectory, cmdName, email string) directory.UserDetail {
	u, ok, err := dir.GetUser(email)
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, err)
	}
	if !ok {
		log.Fatalf("hermex-admin: %s: user %q not found", cmdName, email)
	}
	return u
}

func requireUserMaildir(dir *directory.SQLDirectory, cmdName, email string) string {
	return requireUserExists(dir, cmdName, email).Maildir
}

func runListUserFolders(c *cmdContext) {
	maildir := requireUserMaildir(c.dir, "list-user-folders", c.args[1])
	folders, err := c.mailboxStore().ListFolders(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: list-user-folders: %v", err)
	}
	if len(folders) == 0 {
		outln("no folders found")
		return
	}
	outf("%-10s %-10s %s\n", "ID", "PARENT", "NAME")
	for idx := range folders {
		f := folders[idx]
		parent := "-"
		if f.ParentID != nil {
			parent = strconv.FormatInt(*f.ParentID, 10)
		}
		outf("%-10d %-10s %s\n", f.ID, parent, f.DisplayName)
	}
}

func runListFolderPerms(c *cmdContext) {
	maildir := requireUserMaildir(c.dir, "list-folder-perms", c.args[1])
	fid, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: list-folder-perms: invalid folder-id %q", c.args[2])
	}
	perms, err := c.mailboxStore().ListFolderPermissions(maildir, fid)
	if err != nil {
		log.Fatalf("hermex-admin: list-folder-perms: %v", err)
	}
	if len(perms) == 0 {
		outln("no folder permissions found")
		return
	}
	outf("%-10s %-35s %-12s %s\n", "MEMBER-ID", "USER", "RIGHTS", "LEVEL")
	for idx := range perms {
		p := perms[idx]
		outf("%-10d %-35s 0x%08x  %s\n", p.MemberID, p.Name, p.Rights, folderRightsPresetName(p.Rights))
	}
}

func folderRightsPresetName(rights uint32) string {
	for name, val := range namedRights {
		if val == rights && !strings.Contains(name, "-") {
			return name
		}
	}
	return "custom"
}

func runSetFolderPerm(c *cmdContext) {
	email, fidStr, grantee, level := c.args[1], c.args[2], strings.ToLower(strings.TrimSpace(c.args[3])), c.args[4]
	maildir := requireUserMaildir(c.dir, "set-folder-perm", email)
	fid, err := strconv.ParseInt(fidStr, 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: set-folder-perm: invalid folder-id %q", fidStr)
	}
	granteeUser, ok, gErr := c.dir.GetUser(grantee)
	if gErr != nil || !ok || granteeUser.ID == 0 {
		log.Fatalf("hermex-admin: set-folder-perm: grantee %q not found", grantee)
	}
	rights, err := parseFolderRights(level)
	if err != nil {
		log.Fatalf("hermex-admin: set-folder-perm: %v", err)
	}
	rights &= mapi.RightsMaxROP
	if err := c.mailboxStore().SetFolderPermission(maildir, fid, grantee, rights); err != nil {
		log.Fatalf("hermex-admin: set-folder-perm: %v", err)
	}
	outf("folder %d permission for %s on %s set to 0x%08x\n", fid, grantee, email, rights)
}

func runRemoveFolderPerm(c *cmdContext) {
	email, fidStr, grantee := c.args[1], c.args[2], strings.ToLower(strings.TrimSpace(c.args[3]))
	maildir := requireUserMaildir(c.dir, "remove-folder-perm", email)
	fid, err := strconv.ParseInt(fidStr, 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: remove-folder-perm: invalid folder-id %q", fidStr)
	}
	ms := c.mailboxStore()
	perms, err := ms.ListFolderPermissions(maildir, fid)
	if err != nil {
		log.Fatalf("hermex-admin: remove-folder-perm: %v", err)
	}
	var memberID int64
	found := false
	for idx := range perms {
		if strings.EqualFold(perms[idx].Name, grantee) {
			memberID = perms[idx].MemberID
			found = true
			break
		}
	}
	if !found {
		log.Fatalf("hermex-admin: remove-folder-perm: grantee %q has no permission on folder %d", grantee, fid)
	}
	if err := ms.RemoveFolderPermission(maildir, fid, memberID); err != nil {
		log.Fatalf("hermex-admin: remove-folder-perm: %v", err)
	}
	outf("removed folder %d permission for %s on %s\n", fid, grantee, email)
}

func runListDelegates(c *cmdContext) {
	maildir := requireUserMaildir(c.dir, "list-delegates", c.args[1])
	ms := c.mailboxStore()
	list, err := ms.GetDelegates(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: list-delegates: %v", err)
	}
	owners, err := ms.GetStoreOwners(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: list-delegates: %v", err)
	}
	ds, dsErr := ms.GetDelegateSettings(maildir)
	if dsErr != nil {
		log.Fatalf("hermex-admin: list-delegates: %v", dsErr)
	}
	outf("DeliverMeetingRequests: %s\n", ds.DeliverMeetingRequests)
	printCLIDelegatesTable(ms, maildir, list, ds)
	printCLIStoreOwnersAutoMap(owners, ds)
}

func printCLIDelegatesTable(ms admin.MailboxStore, maildir string, list []string, ds objectstore.DelegateSettings) {
	if len(list) == 0 {
		outln("no delegates configured")
		return
	}
	access, err := ms.GetDelegateAccess(maildir, list)
	if err != nil {
		log.Fatalf("hermex-admin: list-delegates: %v", err)
	}
	outf("%-35s %-12s %-15s %-13s %s\n", "DELEGATE", "ACCESS", "MEETING-COPIES", "VIEW-PRIVATE", "AUTO-MAP")
	for idx := range list {
		d := list[idx]
		fl := ds.Flags[strings.ToLower(strings.TrimSpace(d))]
		outf("%-35s %-12s %-15t %-13t %t\n", d, string(access[d]), fl.ReceiveCopiesOfMeetingMessages, fl.ViewPrivateItems, fl.AutoMapEnabled())
	}
}

func printCLIStoreOwnersAutoMap(owners []string, ds objectstore.DelegateSettings) {
	if len(owners) == 0 {
		return
	}
	outf("\n%-35s %s\n", "STORE-OWNER", "AUTO-MAP")
	for idx := range owners {
		o := owners[idx]
		fl := ds.Flags[strings.ToLower(strings.TrimSpace(o))]
		outf("%-35s %t\n", o, fl.AutoMapEnabled())
	}
}

func runSetDelegates(c *cmdContext) {
	email := c.args[1]
	maildir := requireUserMaildir(c.dir, "set-delegates", email)
	list := canonicalGranteesCLI(c.dir, "set-delegates", cleanDelegateList(c.args[2:]))
	if err := c.mailboxStore().SetDelegates(maildir, list); err != nil {
		log.Fatalf("hermex-admin: set-delegates: %v", err)
	}
	outf("delegates for %s updated (%d delegates)\n", email, len(list))
}

func runSetDelegateAccess(c *cmdContext) {
	email, grantee, rawAccess := c.args[1], strings.TrimSpace(c.args[2]), strings.ToLower(strings.TrimSpace(c.args[3]))
	var access objectstore.DelegateAccess
	switch rawAccess {
	case "", "none":
		access = objectstore.DelegateNoAccess
	case string(objectstore.DelegateRead):
		access = objectstore.DelegateRead
	case string(objectstore.DelegateWrite):
		access = objectstore.DelegateWrite
	default:
		log.Fatalf("hermex-admin: set-delegate-access: invalid access %q (must be none, read, or write)", rawAccess)
	}
	maildir := requireUserMaildir(c.dir, "set-delegate-access", email)
	ms := c.mailboxStore()
	list, err := ms.GetDelegates(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: set-delegate-access: %v", err)
	}
	if !slices.ContainsFunc(list, func(d string) bool { return strings.EqualFold(d, grantee) }) {
		log.Fatalf("hermex-admin: set-delegate-access: %q is not in %s delegate list", grantee, email)
	}
	if err := ms.SetDelegateAccess(maildir, grantee, access); err != nil {
		log.Fatalf("hermex-admin: set-delegate-access: %v", err)
	}
	outf("delegate access for %s on %s set to %s\n", grantee, email, access)
}

type cliDelegateSettingsOpts struct {
	scope         string
	grantee       string
	receiveCopies *bool
	viewPrivate   *bool
	autoMapping   *bool
}

func runSetDelegateSettings(c *cmdContext) {
	email := c.args[1]
	opts, err := parseDelegateSettingsFlags(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: set-delegate-settings: %v", err)
	}
	maildir := requireUserMaildir(c.dir, "set-delegate-settings", email)
	ms := c.mailboxStore()
	ds, err := ms.GetDelegateSettings(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: set-delegate-settings: %v", err)
	}
	if opts.scope != "" {
		ds.DeliverMeetingRequests = opts.scope
	}
	if opts.grantee != "" {
		if !cliIsDelegateOrOwner(ms, maildir, opts.grantee) {
			log.Fatalf("hermex-admin: set-delegate-settings: %q is not in %s delegate or store-owner list", opts.grantee, email)
		}
		applyCLIDelegateFlags(&ds, opts)
	}
	if err := ms.SetDelegateSettings(maildir, ds); err != nil {
		log.Fatalf("hermex-admin: set-delegate-settings: %v", err)
	}
	outf("delegate settings for %s updated (DeliverMeetingRequests=%s)\n", email, ds.DeliverMeetingRequests)
}

func cliIsDelegateOrOwner(ms admin.MailboxStore, maildir, grantee string) bool {
	list, err := ms.GetDelegates(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: set-delegate-settings: %v", err)
	}
	if slices.ContainsFunc(list, func(d string) bool { return strings.EqualFold(d, grantee) }) {
		return true
	}
	owners, err := ms.GetStoreOwners(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: set-delegate-settings: %v", err)
	}
	return slices.ContainsFunc(owners, func(o string) bool { return strings.EqualFold(o, grantee) })
}

func parseDelegateSettingsFlags(args []string) (cliDelegateSettingsOpts, error) {
	var opts cliDelegateSettingsOpts
	for i := range args {
		if err := applyDelegateSettingsFlag(args[i], &opts); err != nil {
			return opts, err
		}
	}
	if opts.scope == "" && opts.grantee == "" {
		return opts, fmt.Errorf("specify --deliver-meeting-requests or --delegate")
	}
	if opts.grantee == "" && (opts.receiveCopies != nil || opts.viewPrivate != nil || opts.autoMapping != nil) {
		return opts, fmt.Errorf("--receive-copies, --view-private, and --auto-mapping require --delegate=<email>")
	}
	return opts, nil
}

func applyDelegateSettingsFlag(arg string, opts *cliDelegateSettingsOpts) error {
	switch {
	case strings.HasPrefix(arg, "--deliver-meeting-requests="):
		mode := strings.TrimPrefix(arg, "--deliver-meeting-requests=")
		if !objectstore.ValidDeliverMeetingRequests(mode) {
			return fmt.Errorf("invalid DeliverMeetingRequests %q", mode)
		}
		opts.scope = mode
	case strings.HasPrefix(arg, "--delegate="):
		opts.grantee = strings.TrimSpace(strings.TrimPrefix(arg, "--delegate="))
	case strings.HasPrefix(arg, "--receive-copies="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--receive-copies="))
		if err != nil {
			return err
		}
		opts.receiveCopies = v
	case strings.HasPrefix(arg, "--view-private="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--view-private="))
		if err != nil {
			return err
		}
		opts.viewPrivate = v
	case strings.HasPrefix(arg, "--auto-mapping="):
		v, err := parseOnOffFlag(strings.TrimPrefix(arg, "--auto-mapping="))
		if err != nil {
			return err
		}
		opts.autoMapping = v
	default:
		return fmt.Errorf("unknown flag %q", arg)
	}
	return nil
}

func applyCLIDelegateFlags(ds *objectstore.DelegateSettings, opts cliDelegateSettingsOpts) {
	if ds.Flags == nil {
		ds.Flags = map[string]objectstore.DelegateFlags{}
	}
	key := strings.ToLower(opts.grantee)
	cur := ds.Flags[key]
	if opts.receiveCopies != nil {
		cur.ReceiveCopiesOfMeetingMessages = *opts.receiveCopies
	}
	if opts.viewPrivate != nil {
		cur.ViewPrivateItems = *opts.viewPrivate
	}
	if opts.autoMapping != nil {
		v := *opts.autoMapping
		cur.AutoMap = &v
	}
	ds.Flags[key] = cur
}

func runSetPhoto(c *cmdContext) {
	email, filePath := c.args[1], c.args[2]
	// #nosec G304 -- operator CLI file argument
	raw, err := os.ReadFile(filePath)
	if err != nil {
		log.Fatalf("hermex-admin: set-photo: %v", err)
	}
	if len(raw) == 0 || len(raw) > 5<<20 {
		log.Fatalf("hermex-admin: set-photo: photo must be 1 byte..5 MiB")
	}
	switch http.DetectContentType(raw) {
	case "image/jpeg", "image/png", "image/gif", "image/webp":
	default:
		log.Fatalf("hermex-admin: set-photo: unsupported image type %s", http.DetectContentType(raw))
	}
	maildir := requireUserMaildir(c.dir, "set-photo", email)
	if err := c.mailboxStore().SetUserPhoto(maildir, raw); err != nil {
		log.Fatalf("hermex-admin: set-photo: %v", err)
	}
	outf("photo updated for %s (%d bytes)\n", email, len(raw))
}

func runDeletePhoto(c *cmdContext) {
	email := c.args[1]
	maildir := requireUserMaildir(c.dir, "delete-photo", email)
	if err := c.mailboxStore().SetUserPhoto(maildir, nil); err != nil {
		log.Fatalf("hermex-admin: delete-photo: %v", err)
	}
	outf("photo deleted for %s\n", email)
}

func runSetSentCopy(c *cmdContext) {
	email := c.args[1]
	maildir := requireUserMaildir(c.dir, "set-sent-copy", email)
	ms := c.mailboxStore()
	cfg, err := ms.GetSentCopyConfig(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: set-sent-copy: %v", err)
	}
	if len(c.args) == 2 {
		outf("sent-copy for %s: send-as=%t send-on-behalf=%t exclusive=%t\n", email, cfg.ForSendAs, cfg.ForSendOnBehalf, cfg.Exclusive)
		return
	}
	for idx := range c.args[2:] {
		if err := parseSentCopyFlag(c.args[2+idx], &cfg); err != nil {
			log.Fatalf("hermex-admin: set-sent-copy: %v", err)
		}
	}
	if err := ms.SetSentCopyConfig(maildir, cfg); err != nil {
		log.Fatalf("hermex-admin: set-sent-copy: %v", err)
	}
	outf("sent-copy updated for %s: send-as=%t send-on-behalf=%t exclusive=%t\n", email, cfg.ForSendAs, cfg.ForSendOnBehalf, cfg.Exclusive)
}

func parseSentCopyFlag(arg string, cfg *objectstore.SentCopyConfig) error {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--send-as=", &cfg.ForSendAs},
		{"--send-on-behalf=", &cfg.ForSendOnBehalf},
		{"--exclusive=", &cfg.Exclusive},
	}
	for idx := range flags {
		if val, ok := strings.CutPrefix(arg, flags[idx].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			*flags[idx].target = *b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runSetMeetingConfig(c *cmdContext) {
	email := c.args[1]
	maildir := requireUserMaildir(c.dir, "set-meeting-config", email)
	ms := c.mailboxStore()
	cfg, err := ms.GetMeetingConfig(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: set-meeting-config: %v", err)
	}
	if len(c.args) == 2 {
		outf("meeting config for %s: auto-accept=%t decline-recurring=%t decline-conflict=%t remove-request=%t leave-cancellations=%t allow-partial-series=%t max-conflict-instances=%d max-conflict-percent=%d conflict-horizon-days=%d\n",
			email, cfg.AutoAccept, cfg.DeclineRecurring, cfg.DeclineConflict, cfg.RemoveRequestOnResponse, cfg.LeaveCancellationsUnprocessed,
			cfg.AllowPartialSeriesAccept, cfg.MaxConflictInstances, cfg.MaxConflictPercent, cfg.ConflictHorizonDays)
		return
	}
	for idx := range c.args[2:] {
		if err := parseMeetingFlag(c.args[2+idx], &cfg); err != nil {
			log.Fatalf("hermex-admin: set-meeting-config: %v", err)
		}
	}
	if err := ms.SetMeetingConfig(maildir, cfg); err != nil {
		log.Fatalf("hermex-admin: set-meeting-config: %v", err)
	}
	outf("meeting config updated for %s\n", email)
}

func parseMeetingFlag(arg string, cfg *objectstore.MeetingConfig) error {
	if handled, err := parseMeetingBoolFlag(arg, cfg); handled {
		return err
	}
	return parseMeetingIntFlag(arg, cfg)
}

func parseMeetingBoolFlag(arg string, cfg *objectstore.MeetingConfig) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--auto-accept=", &cfg.AutoAccept},
		{"--decline-recurring=", &cfg.DeclineRecurring},
		{"--decline-conflict=", &cfg.DeclineConflict},
		{"--remove-request=", &cfg.RemoveRequestOnResponse},
		{"--leave-cancellations=", &cfg.LeaveCancellationsUnprocessed},
		{"--allow-partial-series=", &cfg.AllowPartialSeriesAccept},
	}
	for idx := range flags {
		if val, ok := strings.CutPrefix(arg, flags[idx].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return true, err
			}
			*flags[idx].target = *b
			return true, nil
		}
	}
	return false, nil
}

func parseMeetingIntFlag(arg string, cfg *objectstore.MeetingConfig) error {
	flags := []struct {
		prefix string
		minVal int32
		maxVal int32
		target *int32
	}{
		{"--max-conflict-instances=", 0, 0, &cfg.MaxConflictInstances},
		{"--max-conflict-percent=", 0, 100, &cfg.MaxConflictPercent},
		{"--conflict-horizon-days=", 0, objectstore.MaxConflictHorizonDays, &cfg.ConflictHorizonDays},
	}
	for idx := range flags {
		if val, ok := strings.CutPrefix(arg, flags[idx].prefix); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 32)
			if err != nil || int32(n) < flags[idx].minVal || (flags[idx].maxVal > 0 && int32(n) > flags[idx].maxVal) {
				return fmt.Errorf("invalid value %q for %s", val, strings.TrimSuffix(flags[idx].prefix, "="))
			}
			*flags[idx].target = int32(n)
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

var cliContactFields = []struct {
	field string
	tag   uint32
}{
	{"displayname", uint32(mapi.PrDisplayName)},
	{"phonetic_display_name", uint32(mapi.PrAddressBookPhoneticDisplayName)},
	{"nickname", uint32(mapi.PrNickname)},
	{"nameprefix", uint32(mapi.PrDisplayNamePrefix)},
	{"givenname", uint32(mapi.PrGivenName)},
	{"surname", uint32(mapi.PrSurname)},
	{"title", uint32(mapi.PrTitle)},
	{"company", uint32(mapi.PrCompanyName)},
	{"department", uint32(mapi.PrDepartmentName)},
	{"office", uint32(mapi.PrOfficeLocation)},
	{"office_phone", uint32(mapi.PrBusinessTelephoneNumber)},
	{"mobile_phone", uint32(mapi.PrMobileTelephoneNumber)},
	{"home_phone", uint32(mapi.PrHomeTelephoneNumber)},
	{"fax", uint32(mapi.PrBusinessFaxNumber)},
	{"pager", uint32(mapi.PrPagerTelephoneNumber)},
	{"comment", uint32(mapi.PrComment)},
}

func runShowUserContact(c *cmdContext) {
	email := c.args[1]
	requireUserExists(c.dir, "show-user-contact", email)
	props, err := c.dir.GetUserProperties(email)
	if err != nil {
		log.Fatalf("hermex-admin: show-user-contact: %v", err)
	}
	for idx := range cliContactFields {
		f := cliContactFields[idx]
		if v := props[f.tag]; v != "" {
			outf("%-15s %s\n", f.field+":", v)
		}
	}
}

func runSetUserContact(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: set-user-contact: at least one --field=value option is required")
	}
	email := c.args[1]
	updates := map[uint32]string{}
	for idx := range c.args[2:] {
		if err := parseContactPropFlag(c.args[2+idx], updates); err != nil {
			log.Fatalf("hermex-admin: set-user-contact: %v", err)
		}
	}
	found, err := c.dir.SetUserProperties(email, updates)
	if err != nil {
		log.Fatalf("hermex-admin: set-user-contact: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: set-user-contact: user %q not found", email)
	}
	outf("contact fields updated for %s\n", email)
}

func parseContactPropFlag(arg string, updates map[uint32]string) error {
	for idx := range cliContactFields {
		f := cliContactFields[idx]
		if val, ok := strings.CutPrefix(arg, "--"+f.field+"="); ok {
			updates[f.tag] = val
			return nil
		}
	}
	return fmt.Errorf("unknown contact field %q", arg)
}

func runListFetchmail(c *cmdContext) {
	requireUserExists(c.dir, "list-fetchmail", c.args[1])
	entries, err := c.dir.ListFetchmail(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: list-fetchmail: %v", err)
	}
	if len(entries) == 0 {
		outln("no fetchmail entries found")
		return
	}
	outf("%-6s %-25s %-6s %-25s %-8s %-6s %-6s\n", "ID", "SERVER", "PORT", "USER", "PROTO", "SSL", "ACTIVE")
	for idx := range entries {
		e := entries[idx]
		outf("%-6d %-25s %-6d %-25s %-8s %-6t %-6t\n", e.ID, e.SrcServer, e.SrcPort, e.SrcUser, e.Protocol, e.UseSSL, e.Active)
	}
}

func runAddFetchmail(c *cmdContext) {
	entry := directory.FetchmailEntry{
		Mailbox:   c.args[1],
		Protocol:  "imap",
		SrcFolder: "INBOX",
		Active:    true,
		UseSSL:    true,
		SSLVerify: true,
	}
	for idx := range c.args[2:] {
		if err := parseFetchmailFlag(c.args[2+idx], &entry); err != nil {
			log.Fatalf("hermex-admin: add-fetchmail: %v", err)
		}
	}
	id, err := c.dir.CreateFetchmail(entry)
	if err != nil {
		log.Fatalf("hermex-admin: add-fetchmail: %v", err)
	}
	outf("fetchmail entry %d created for %s\n", id, c.args[1])
}

func parseFetchmailFlag(arg string, e *directory.FetchmailEntry) error {
	if handled, err := parseFetchmailStringFlag(arg, e); handled || err != nil {
		return err
	}
	return parseFetchmailBoolFlag(arg, e)
}

func parseFetchmailStringFlag(arg string, e *directory.FetchmailEntry) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--server="):
		e.SrcServer = strings.TrimPrefix(arg, "--server=")
	case strings.HasPrefix(arg, "--port="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--port="))
		if err != nil || n <= 0 {
			return true, fmt.Errorf("invalid port %q", arg)
		}
		e.SrcPort = n
	case strings.HasPrefix(arg, "--user="):
		e.SrcUser = strings.TrimPrefix(arg, "--user=")
	case strings.HasPrefix(arg, "--password="):
		e.SrcPassword = strings.TrimPrefix(arg, "--password=")
	case strings.HasPrefix(arg, "--protocol="):
		e.Protocol = strings.TrimPrefix(arg, "--protocol=")
	case strings.HasPrefix(arg, "--folder="):
		e.SrcFolder = strings.TrimPrefix(arg, "--folder=")
	default:
		return false, nil
	}
	return true, nil
}

func parseFetchmailBoolFlag(arg string, e *directory.FetchmailEntry) error {
	switch {
	case arg == "--fetchall":
		e.FetchAll = true
	case arg == "--keep":
		e.Keep = true
	case arg == "--ssl":
		e.UseSSL = true
	case arg == "--no-ssl":
		e.UseSSL = false
	case arg == "--ssl-verify":
		e.SSLVerify = true
	case arg == "--no-ssl-verify":
		e.SSLVerify = false
	case strings.HasPrefix(arg, "--active="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--active="))
		if err != nil {
			return err
		}
		e.Active = *b
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runDeleteFetchmail(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-fetchmail: invalid id %q", c.args[2])
	}
	entries, err := c.dir.ListFetchmail(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-fetchmail: %v", err)
	}
	owned := slices.ContainsFunc(entries, func(e directory.FetchmailEntry) bool { return e.ID == id })
	if !owned {
		log.Fatalf("hermex-admin: delete-fetchmail: entry %d not found for %s", id, c.args[1])
	}
	deleted, err := c.dir.DeleteFetchmail(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-fetchmail: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-fetchmail: entry %d not found", id)
	}
	outf("fetchmail entry %d deleted\n", id)
}

func runShowUserOpenPGP(c *cmdContext) {
	u := requireUserExists(c.dir, "show-user-openpgp", c.args[1])
	id, ok, err := c.mailboxStore().GetOpenPGPIdentity(u.Maildir)
	if err != nil {
		log.Fatalf("hermex-admin: show-user-openpgp: %v", err)
	}
	if !ok || id.PublicKey == "" {
		outf("User:        %s\nConfigured:  false\n", u.Username)
		return
	}
	ent, info, err := pgplib.ParsePublicKey(id.PublicKey)
	if err != nil || ent == nil {
		outf("User:        %s\nConfigured:  true\nMode:        %s\n", u.Username, id.Mode)
		return
	}
	outf("User:        %s\nConfigured:  true\nMode:        %s\nFingerprint: %s\nKey ID:      %s\nAlgorithm:   %s (%d bit)\nRevoked:     %t\n",
		u.Username, id.Mode, info.Fingerprint, info.KeyID, info.Algorithm, info.Bits, info.Revoked)
}

func runClearUserOpenPGP(c *cmdContext) {
	u := requireUserExists(c.dir, "clear-user-openpgp", c.args[1])
	if err := c.mailboxStore().ClearOpenPGPIdentity(u.Maildir); err != nil {
		log.Fatalf("hermex-admin: clear-user-openpgp: %v", err)
	}
	outf("OpenPGP identity cleared for %s\n", u.Username)
}

func runListUserWebAuthn(c *cmdContext) {
	u := requireUserExists(c.dir, "list-user-webauthn", c.args[1])
	creds, err := c.dir.ListWebAuthnCredentials(u.Username)
	if err != nil {
		log.Fatalf("hermex-admin: list-user-webauthn: %v", err)
	}
	hasTOTP, hasWA, err := directory.SecondFactorKinds(c.dir, u.Username)
	if err != nil {
		log.Fatalf("hermex-admin: list-user-webauthn: %v", err)
	}
	rem, err := c.dir.RecoveryCodesRemaining(u.Username)
	if err != nil {
		log.Fatalf("hermex-admin: list-user-webauthn: %v", err)
	}
	outf("User: %s\nTOTP: %t\nWebAuthn: %t (%d)\nRecoveryRemaining: %d\n",
		u.Username, hasTOTP, hasWA, len(creds), rem)
	for _, cred := range creds {
		kind := "hardware"
		if cred.BackupEligible || cred.BackupState {
			kind = "synced"
		}
		outf("%d\t%s\t%s\t%s\t%d\n", cred.ID, cred.Name, cred.RPID, kind, cred.LastUsedAt)
	}
}

func runDeleteUserWebAuthn(c *cmdContext) {
	u := requireUserExists(c.dir, "delete-user-webauthn", c.args[1])
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: delete-user-webauthn: invalid id %q", c.args[2])
	}
	deleted, err := c.dir.DeleteWebAuthnCredential(u.Username, id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-user-webauthn: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-user-webauthn: credential %d not found for %s", id, u.Username)
	}
	outf("WebAuthn credential %d deleted for %s\n", id, u.Username)
}

func runClearUser2FA(c *cmdContext) {
	u := requireUserExists(c.dir, "clear-user-2fa", c.args[1])
	if err := c.dir.ClearUserSecondFactor(u.Username); err != nil {
		log.Fatalf("hermex-admin: clear-user-2fa: %v", err)
	}
	outf("Two-factor authentication cleared for %s\n", u.Username)
}
