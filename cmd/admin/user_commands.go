package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

var userCommands = []command{
	{
		name:    "list-users",
		args:    "[domain]",
		note:    "list users, optionally filtered by domain",
		minArgs: 1, maxArgs: 2,
		run: runListUsers,
	},
	{
		name:    "show-user",
		args:    "<email>",
		note:    "show user details, quotas, and permissions",
		minArgs: 2, maxArgs: 2,
		run: runShowUser,
	},
	{
		name:    "delete-user",
		args:    "<email>",
		note:    "delete user account from directory and mailbox",
		minArgs: 2, maxArgs: 2,
		run: runDeleteUser,
	},
	{
		name:    "update-user",
		args:    "<email> [options]...",
		note:    "update user: --name, --status, --lang",
		minArgs: 2, maxArgs: 0,
		run: runUpdateUser,
	},
	{
		name:    "set-quota",
		args:    "<email> <size>",
		note:    "set mailbox storage quota (e.g. 500M, 2G, or KiB)",
		minArgs: 3, maxArgs: 3,
		run: runSetQuota,
	},
	{
		name:    "set-forward",
		args:    "<email> [dest] [--keep-copy]",
		note:    "set or disable auto-forwarding for user",
		minArgs: 2, maxArgs: 4,
		run: runSetForward,
	},
	{
		name:    "set-oof",
		args:    "<email> [message]",
		note:    "set or disable out-of-office auto-reply",
		minArgs: 2, maxArgs: 3,
		run: runSetOOF,
	},
	{
		name:    "set-altnames",
		args:    "<email> <addr>...",
		note:    "set alternative email addresses for user",
		minArgs: 3, maxArgs: 0,
		run: runSetAltnames,
	},
	{
		name:    "set-send-as",
		args:    "<email> <delegate>...",
		note:    "grant send-as rights to delegates ('none' to clear)",
		minArgs: 3, maxArgs: 0,
		run: runSetSendAs,
	},
	{
		name:    "set-send-on-behalf",
		args:    "<email> <delegate>...",
		note:    "grant send-on-behalf rights to delegates ('none' to clear)",
		minArgs: 3, maxArgs: 0,
		run: runSetSendOnBehalf,
	},
	{
		name:    "set-store-owners",
		args:    "<email> <user>...",
		note:    "grant full mailbox access to users ('none' to clear)",
		minArgs: 3, maxArgs: 0,
		run: runSetStoreOwners,
	},
	{
		name:    "set-user-hide",
		args:    "<email> <on|off>",
		note:    "hide or unhide user from Global Address List (GAL)",
		minArgs: 3, maxArgs: 3,
		run: runSetUserHide,
	},
	{
		name:    "list-devices",
		args:    "<email>",
		note:    "list ActiveSync mobile devices for user",
		minArgs: 2, maxArgs: 2,
		run: runListDevices,
	},
	{
		name:    "wipe-device",
		args:    "<email> <device-id> [options]...",
		note:    "wipe device: --account-only, --cancel, or --delete",
		minArgs: 3, maxArgs: 0,
		run: runWipeDevice,
	},
	{
		name:    "user-quarantine",
		args:    "<email> [action] [uid]",
		note:    "manage user junk quarantine: list, release <uid>, or delete <uid>",
		minArgs: 2, maxArgs: 4,
		run: runUserQuarantine,
	},
	{
		name:    "revoke-admin",
		args:    "<email> <system|org|domain> [scope-id]",
		note:    "revoke an admin role from the account",
		minArgs: 3, maxArgs: 4,
		run: runRevokeAdmin,
	},
}

func init() {
	commands = append(commands, userCommands...)
}

func userStatusLabel(status int) string {
	if status == 0 {
		return "active"
	}
	return "suspended"
}

func runListUsers(c *cmdContext) {
	var users []directory.UserInfo
	var err error
	if len(c.args) > 1 {
		domID, resErr := resolveDomainID(c.dir, c.args[1])
		if resErr != nil {
			log.Fatalf("hermex-admin: list-users: %v", resErr)
		}
		users, err = c.dir.ListUsersInDomain(domID)
	} else {
		users, err = c.dir.ListUsers()
	}
	if err != nil {
		log.Fatalf("hermex-admin: list-users: %v", err)
	}
	printUserList(users)
}

func printUserList(users []directory.UserInfo) {
	if len(users) == 0 {
		outln("no users found")
		return
	}
	outf("%-6s %-35s %-10s %-8s\n", "ID", "USERNAME", "STATUS", "LDAP")
	for idx := range users {
		u := users[idx]
		outf("%-6d %-35s %-10s %-8t\n", u.ID, u.Username, userStatusLabel(u.Status), u.LDAP)
	}
}

func runShowUser(c *cmdContext) {
	email := c.args[1]
	u, ok, err := c.dir.GetUser(email)
	if err != nil {
		log.Fatalf("hermex-admin: show-user: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-user: user %q not found", email)
	}
	outf("Username:         %s (ID %d)\n", u.Username, u.ID)
	outf("Domain ID:        %d\n", u.DomainID)
	outf("Status:           %s\n", userStatusLabel(u.Status))
	outf("Maildir:          %s\n", u.Maildir)
	outf("Must Chg Passwd:  %t\n", u.MustChangePassword)
	showUserExtended(c.dir, email, u.Maildir)
}

func showUserExtended(dir *directory.SQLDirectory, email, maildir string) {
	showUserAddressing(dir, email)
	showUserGrants(dir, email, maildir)
}

func showUserAddressing(dir *directory.SQLDirectory, email string) {
	showUserForward(dir, email)
	showUserAltsAndProps(dir, email)
}

func showUserForward(dir *directory.SQLDirectory, email string) {
	if fwd, ok, err := dir.GetForward(email); err == nil && ok && fwd.Destination != "" {
		copyInfo := "redirect only"
		if fwd.Type == directory.ForwardCC {
			copyInfo = "keep copy"
		}
		outf("Forward:          %s (%s)\n", fwd.Destination, copyInfo)
	}
}

func showUserAltsAndProps(dir *directory.SQLDirectory, email string) {
	if alt, err := dir.ListAltnames(email); err == nil && len(alt) > 0 {
		outf("Alternative Addrs: %s\n", strings.Join(alt, ", "))
	}
	if aliases, err := dir.ListAliasesFor(email); err == nil && len(aliases) > 0 {
		outf("Aliases:          %s\n", strings.Join(aliases, ", "))
	}
	if props, err := dir.GetUserProperties(email); err == nil {
		if name := props[uint32(mapi.PrDisplayName)]; name != "" {
			outf("Display Name:     %s\n", name)
		}
		if mask := directory.HideMask(props); mask&1 != 0 {
			outf("GAL Visibility:   Hidden\n")
		}
	}
}

func showUserGrants(dir *directory.SQLDirectory, email, maildir string) {
	ms := admin.NewMailboxStore()
	if q, used, err := ms.GetQuota(maildir); err == nil {
		outf("Quota (Storage):  %d KiB (used: %d bytes)\n", q.StorageKB, used)
	}
	if oof, err := ms.GetOOFSettings(maildir); err == nil && oof.Enabled {
		outf("Out-of-Office:    Enabled (%q)\n", oof.InternalReply)
	}
	if sendAs, err := ms.GetSendAs(maildir); err == nil && len(sendAs) > 0 {
		outf("Send-As:          %s\n", strings.Join(sendAs, ", "))
	}
	if sob, err := ms.GetSendOnBehalf(maildir); err == nil && len(sob) > 0 {
		outf("Send-On-Behalf:   %s\n", strings.Join(sob, ", "))
	}
	if owners, err := ms.GetStoreOwners(maildir); err == nil && len(owners) > 0 {
		outf("Store Owners:     %s\n", strings.Join(owners, ", "))
	}
}

func runDeleteUser(c *cmdContext) {
	email := c.args[1]
	res, err := c.dir.DeleteUser(email, true)
	if err != nil {
		log.Fatalf("hermex-admin: delete-user: %v", err)
	}
	if !res {
		log.Fatalf("hermex-admin: delete-user: user %q not found", email)
	}
	outf("user %s deleted\n", email)
}

func parseUserUpdateFlags(args []string) (string, *int) {
	name := ""
	var st *int
	for idx := range args {
		a := args[idx]
		switch {
		case strings.HasPrefix(a, "--name="):
			name = strings.TrimPrefix(a, "--name=")
		case strings.HasPrefix(a, "--status="):
			val := 0
			if strings.TrimPrefix(a, "--status=") == "suspended" {
				val = 1
			}
			st = &val
		}
	}
	return name, st
}

func runUpdateUser(c *cmdContext) {
	email := c.args[1]
	name, st := parseUserUpdateFlags(c.args[2:])
	if name != "" {
		if updated, err := c.dir.SetUserProperties(email, map[uint32]string{uint32(mapi.PrDisplayName): name}); err != nil || !updated {
			log.Fatalf("hermex-admin: update-user display name: %v", err)
		}
	}
	if st != nil {
		u, ok, err := c.dir.GetUser(email)
		if err != nil || !ok {
			log.Fatalf("hermex-admin: update-user: user not found: %v", err)
		}
		upd := directory.UserUpdate{
			Status:      *st,
			Lang:        u.Lang,
			Timezone:    u.Timezone,
			DisplayType: u.DisplayType,
			Homeserver:  u.Homeserver,
			POP3IMAP:    u.POP3IMAP,
			SMTP:        u.SMTP,
			ChgPasswd:   u.ChgPasswd,
			Web:         u.Web,
			EAS:         u.EAS,
			DAV:         u.DAV,
		}
		if updated, err := c.dir.UpdateUser(email, upd); err != nil || !updated {
			log.Fatalf("hermex-admin: update-user status: %v", err)
		}
	}
	outf("user %s updated\n", email)
}

func parseSizeToKB(text string) (int64, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, fmt.Errorf("empty size")
	}
	unit := text[len(text)-1]
	numStr := text
	multiplier := int64(1)
	switch unit {
	case 'k', 'K':
		numStr = text[:len(text)-1]
		multiplier = 1
	case 'm', 'M':
		numStr = text[:len(text)-1]
		multiplier = 1024
	case 'g', 'G':
		numStr = text[:len(text)-1]
		multiplier = 1024 * 1024
	}
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n < 0 || (multiplier > 0 && n > (1<<32-1)/multiplier) {
		return 0, fmt.Errorf("invalid size %q", text)
	}
	return n * multiplier, nil
}

func runSetQuota(c *cmdContext) {
	email := c.args[1]
	kb, err := parseSizeToKB(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-quota: %v", err)
	}
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-quota: user not found: %v", err)
	}
	ms := admin.NewMailboxStore()
	// #nosec G115 -- kb is bounded by parseSizeToKB to fit in uint32
	if err := ms.SetQuota(u.Maildir, objectstore.QuotaLimits{StorageKB: uint32(kb)}); err != nil {
		log.Fatalf("hermex-admin: set-quota: %v", err)
	}
	outf("quota for %s set to %d KiB\n", email, kb)
}

func parseForwardArgs(args []string) (string, int) {
	dest := ""
	fwdType := directory.ForwardRedirect
	for idx := range args {
		a := args[idx]
		if a == "--keep-copy" {
			fwdType = directory.ForwardCC
		} else if !strings.HasPrefix(a, "--") && dest == "" {
			dest = a
		}
	}
	if dest == "off" || dest == "none" {
		dest = ""
	}
	return dest, fwdType
}

func runSetForward(c *cmdContext) {
	email := c.args[1]
	dest, fwdType := parseForwardArgs(c.args[2:])
	if setOK, err := c.dir.SetForward(email, fwdType, dest); err != nil || !setOK {
		log.Fatalf("hermex-admin: set-forward: %v", err)
	}
	if dest == "" {
		outf("auto-forward disabled for %s\n", email)
	} else {
		outf("auto-forward for %s set to %s (keep-copy: %t)\n", email, dest, fwdType == directory.ForwardCC)
	}
}

func runSetOOF(c *cmdContext) {
	email := c.args[1]
	msg := ""
	if len(c.args) > 2 {
		msg = c.args[2]
	}
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-oof: user not found: %v", err)
	}
	ms := admin.NewMailboxStore()
	oof := objectstore.OOFSettings{}
	if msg != "" && msg != "off" && msg != "none" {
		oof.Enabled = true
		oof.InternalReply = msg
		oof.ExternalReply = msg
		oof.ExternalEnabled = true
	}
	if err := ms.SetOOFSettings(u.Maildir, oof); err != nil {
		log.Fatalf("hermex-admin: set-oof: %v", err)
	}
	if oof.Enabled {
		outf("out-of-office enabled for %s\n", email)
	} else {
		outf("out-of-office disabled for %s\n", email)
	}
}

func runSetAltnames(c *cmdContext) {
	email := c.args[1]
	addrs := c.args[2:]
	if len(addrs) == 1 && (addrs[0] == "none" || addrs[0] == "empty") {
		addrs = []string{}
	}
	if existed, err := c.dir.SetAltnames(email, addrs); err != nil || !existed {
		log.Fatalf("hermex-admin: set-altnames: %v", err)
	}
	outf("alternative names updated for %s (%d addresses)\n", email, len(addrs))
}

func cleanDelegateList(list []string) []string {
	if len(list) == 1 && (list[0] == "none" || list[0] == "empty") {
		return []string{}
	}
	return list
}

func runSetSendAs(c *cmdContext) {
	email := c.args[1]
	delegates := cleanDelegateList(c.args[2:])
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-send-as: user not found: %v", err)
	}
	ms := admin.NewMailboxStore()
	if err := ms.SetSendAs(u.Maildir, delegates); err != nil {
		log.Fatalf("hermex-admin: set-send-as: %v", err)
	}
	outf("send-as delegates for %s updated (%d delegates)\n", email, len(delegates))
}

func runSetSendOnBehalf(c *cmdContext) {
	email := c.args[1]
	delegates := cleanDelegateList(c.args[2:])
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-send-on-behalf: user not found: %v", err)
	}
	ms := admin.NewMailboxStore()
	if err := ms.SetSendOnBehalf(u.Maildir, delegates); err != nil {
		log.Fatalf("hermex-admin: set-send-on-behalf: %v", err)
	}
	outf("send-on-behalf delegates for %s updated (%d delegates)\n", email, len(delegates))
}

func runSetStoreOwners(c *cmdContext) {
	email := c.args[1]
	owners := cleanDelegateList(c.args[2:])
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-store-owners: user not found: %v", err)
	}
	ms := admin.NewMailboxStore()
	if err := ms.SetStoreOwners(u.Maildir, owners); err != nil {
		log.Fatalf("hermex-admin: set-store-owners: %v", err)
	}
	outf("store owners for %s updated (%d users)\n", email, len(owners))
}

func runSetUserHide(c *cmdContext) {
	email := c.args[1]
	val := ""
	if c.args[2] == "on" || c.args[2] == "true" {
		val = "1"
	}
	if updated, err := c.dir.SetUserProperties(email, map[uint32]string{uint32(mapi.PrAttrHiddenMask): val}); err != nil || !updated {
		log.Fatalf("hermex-admin: set-user-hide: %v", err)
	}
	if val == "1" {
		outf("user %s hidden from GAL\n", email)
	} else {
		outf("user %s visible in GAL\n", email)
	}
}

func runListDevices(c *cmdContext) {
	email := c.args[1]
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: list-devices: user not found: %v", err)
	}
	ms := admin.NewMailboxStore()
	devs, err := ms.ListDevices(u.Maildir)
	if err != nil {
		log.Fatalf("hermex-admin: list-devices: %v", err)
	}
	if len(devs) == 0 {
		outln("no mobile devices found")
		return
	}
	outf("%-20s %-15s %-20s %-20s\n", "DEVICE ID", "TYPE", "USER AGENT", "LAST SYNC")
	for idx := range devs {
		d := devs[idx]
		syncTime := "never"
		if d.LastSync > 0 {
			syncTime = time.Unix(d.LastSync, 0).Format(time.RFC3339)
		}
		outf("%-20s %-15s %-20s %-20s\n", d.DeviceID, d.DeviceType, d.UserAgent, syncTime)
	}
}

func runWipeDevice(c *cmdContext) {
	email, deviceID := c.args[1], c.args[2]
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: wipe-device: user not found: %v", err)
	}
	ms := admin.NewMailboxStore()
	dispatchWipeAction(ms, u.Maildir, deviceID, c.args[3:])
}

func dispatchWipeAction(ms admin.MailboxStore, maildir, deviceID string, flags []string) {
	var err error
	action := "wipe"
	for idx := range flags {
		switch flags[idx] {
		case "--account-only":
			action = "wipe-account"
			err = ms.WipeDevice(maildir, deviceID, true)
		case "--cancel":
			action = "cancel"
			err = ms.CancelDeviceWipe(maildir, deviceID)
		case "--delete":
			action = "delete"
			err = ms.DeleteDevice(maildir, deviceID)
		}
	}
	if action == "wipe" {
		err = ms.WipeDevice(maildir, deviceID, false)
	}
	if err != nil {
		log.Fatalf("hermex-admin: wipe-device: %v", err)
	}
	outf("device %s action %q completed\n", deviceID, action)
}

func runUserQuarantine(c *cmdContext) {
	email := c.args[1]
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: user-quarantine: user not found: %v", err)
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		log.Fatalf("hermex-admin: user-quarantine: open store: %v", err)
	}
	defer closeLogged("the mailbox store", st)
	if len(c.args) == 2 {
		listJunkMessages(st)
		return
	}
	action := c.args[2]
	if len(c.args) < 4 {
		log.Fatalf("hermex-admin: user-quarantine: %s requires a message UID", action)
	}
	uidNum, err := strconv.ParseUint(c.args[3], 10, 32)
	if err != nil {
		log.Fatalf("hermex-admin: user-quarantine: invalid UID %q", c.args[3])
	}
	handleQuarantineAction(st, action, uint32(uidNum))
}

func listJunkMessages(st *objectstore.Store) {
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDJunk))
	if err != nil {
		log.Fatalf("hermex-admin: user-quarantine: list junk: %v", err)
	}
	if len(msgs) == 0 {
		outln("no quarantined messages found in Junk")
		return
	}
	outf("%-10s %-20s %-40s\n", "UID", "DATE", "SUBJECT")
	for idx := range msgs {
		m := msgs[idx]
		dateStr := m.InternalDate.Format("2006-01-02 15:04")
		outf("%-10d %-20s %-40s\n", m.UID, dateStr, m.Subject)
	}
}

func handleQuarantineAction(st *objectstore.Store, action string, uid uint32) {
	switch action {
	case "release":
		if movedMsg, err := st.MoveMessage(int64(mapi.PrivateFIDJunk), uid, int64(mapi.PrivateFIDInbox)); err != nil || movedMsg.UID == 0 {
			log.Fatalf("hermex-admin: user-quarantine release: %v", err)
		}
		outf("message %d released to Inbox\n", uid)
	case "delete":
		if err := st.DeleteMessage(int64(mapi.PrivateFIDJunk), uid); err != nil {
			log.Fatalf("hermex-admin: user-quarantine delete: %v", err)
		}
		outf("message %d deleted from Junk\n", uid)
	default:
		log.Fatalf("hermex-admin: user-quarantine: unknown action %q", action)
	}
}

func runRevokeAdmin(c *cmdContext) {
	uid, ok, err := c.dir.UserID(c.args[1])
	if err != nil || !ok {
		log.Fatalf("hermex-admin: revoke-admin: unknown user %s", c.args[1])
	}
	var scope int64
	if len(c.args) == 4 {
		if scope, err = strconv.ParseInt(c.args[3], 10, 64); err != nil {
			log.Fatalf("hermex-admin: revoke-admin: scope id %q: %v", c.args[3], err)
		}
	}
	if err := c.dir.RevokeAdminRole(uid, c.args[2], scope); err != nil {
		log.Fatalf("hermex-admin: revoke-admin: %v", err)
	}
	outf("revoked %s admin role from %s (scope %d)\n", c.args[2], c.args[1], scope)
}
