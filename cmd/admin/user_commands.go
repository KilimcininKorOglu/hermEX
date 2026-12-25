package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/easpolicy"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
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
		args:    "<email> [--keep-files]",
		note:    "delete user account from directory (and mailbox unless --keep-files)",
		minArgs: 2, maxArgs: 3,
		run: runDeleteUser,
	},
	{
		name:    "update-user",
		args:    "<email> [options]...",
		note:    "update user: --name, --status, --lang, --timezone, --custom-mail-tip, --web, --eas, --dav, --sieve, --jmap, --smtp, --pop3-imap",
		minArgs: 2, maxArgs: 0,
		run: runUpdateUser,
	},
	{
		name:    "set-user-status",
		args:    "<email> <active|suspended|shared>",
		note:    "set user status (active, suspended, or shared mailbox)",
		minArgs: 3, maxArgs: 3,
		run: runSetUserStatus,
	},
	{
		name:    "set-user-aliases",
		args:    "<email> <alias>...",
		note:    "replace email aliases for user ('none' to clear)",
		minArgs: 3, maxArgs: 0,
		run: runSetUserAliases,
	},
	{
		name:    "set-user-spam-threshold",
		args:    "<email> [score|inherit]",
		note:    "get or set per-user antispam kill threshold",
		minArgs: 2, maxArgs: 3,
		run: runSetUserSpamThreshold,
	},
	{
		name:    "set-user-syncpolicy",
		args:    "<email> [policy-json]",
		note:    "set or clear per-user ActiveSync device policy override",
		minArgs: 2, maxArgs: 3,
		run: runSetUserSyncPolicy,
	},
	{
		name:    "set-quota",
		args:    "<email> [size|options]...",
		note:    "get or set mailbox storage, send, and receive quotas (--storage=, --send=, --receive=)",
		minArgs: 2, maxArgs: 0,
		run: runSetQuota,
	},
	{
		name:    "set-forward",
		args:    "<email> [dest] [--keep-copy] [--expires-at=<rfc3339|unix|dur>] [--note=<text>]",
		note:    "set or disable auto-forwarding for user",
		minArgs: 2, maxArgs: 6,
		run: runSetForward,
	},
	{
		name:    "set-oof",
		args:    "<email> [message|options]...",
		note:    "set or disable out-of-office auto-reply (--start, --end, --internal-subject, --external, etc.)",
		minArgs: 2, maxArgs: 0,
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
		args:    "<email> <on|off|options>...",
		note:    "hide or unhide user from address-book surfaces (--gal=, --al=, --delegate=, --anr=)",
		minArgs: 3, maxArgs: 0,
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
		note:    "wipe or resync device: --account-only, --cancel, --delete, --resync",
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
	switch status {
	case directory.UserStatusActive:
		return "active"
	case directory.UserStatusShared:
		return "shared"
	case directory.UserStatusSuspended:
		return "suspended"
	default:
		return fmt.Sprintf("unknown(%d)", status)
	}
}

func parseUserStatus(val string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "active", "normal":
		return directory.UserStatusActive, nil
	case "suspended", "disabled":
		return directory.UserStatusSuspended, nil
	case "shared":
		return directory.UserStatusShared, nil
	default:
		return 0, fmt.Errorf("invalid status %q (must be active, suspended, or shared)", val)
	}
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
	outf("Status:           %s (display type: %d)\n", userStatusLabel(u.Status), u.DisplayType)
	outf("Lang / Timezone:  %q / %q\n", u.Lang, u.Timezone)
	outf("Maildir:          %s\n", u.Maildir)
	outf("LDAP Mastered:    %t\n", u.LDAP)
	outf("Must Chg Passwd:  %t\n", u.MustChangePassword)
	if u.CustomMailTip != "" {
		outf("Custom MailTip:   %s\n", u.CustomMailTip)
	}
	outf("Services:         web=%t eas=%t dav=%t sieve=%t jmap=%t smtp=%t pop3-imap=%t chgpasswd=%t\n",
		u.Web, u.EAS, u.DAV, u.Sieve, u.JMAP, u.SMTP, u.POP3IMAP, u.ChgPasswd)
	showUserExtended(c, u)
}

func showUserExtended(c *cmdContext, u directory.UserDetail) {
	showUserAddressing(c.dir, u.Username)
	showUserRoles(c.dir, u.ID)
	showUserGrants(c.mailboxStore(), u.Maildir)
}

func showUserRoles(dir *directory.SQLDirectory, uid int64) {
	if roles, err := dir.AdminRoles(uid); err == nil && len(roles) > 0 {
		parts := make([]string, len(roles))
		for i, r := range roles {
			parts[i] = fmt.Sprintf("%s:%d", r.Role, r.ScopeID)
		}
		outf("Admin Roles:      %s\n", strings.Join(parts, ", "))
	}
	if perms, err := dir.EffectivePermissions(uid); err == nil && len(perms) > 0 {
		parts := make([]string, len(perms))
		for i, p := range perms {
			if p.Params != "" {
				parts[i] = p.Name + ":" + p.Params
			} else {
				parts[i] = p.Name
			}
		}
		outf("Permissions:      %s\n", strings.Join(parts, ", "))
	}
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
		if fwd.ExpiresAt > 0 {
			outf("Forward:          %s (%s, expires %s)\n", fwd.Destination, copyInfo, time.Unix(fwd.ExpiresAt, 0).UTC().Format(time.RFC3339))
			return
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
	if th, err := dir.GetUserSpamThreshold(email); err == nil && th != nil {
		outf("Spam Threshold:   %d\n", *th)
	}
	showUserPropsDetails(dir, email)
}

func showUserPropsDetails(dir *directory.SQLDirectory, email string) {
	props, err := dir.GetUserProperties(email)
	if err != nil {
		return
	}
	if name := props[uint32(mapi.PrDisplayName)]; name != "" {
		outf("Display Name:     %s\n", name)
	}
	if mask := directory.HideMask(props); mask != 0 {
		outf("Address HideMask: 0x%x (gal=%t)\n", mask, mask&1 != 0)
	}
}

func showUserGrants(ms admin.MailboxStore, maildir string) {
	if q, used, err := ms.GetQuota(maildir); err == nil {
		outf("Quotas (KiB):     storage=%d send=%d receive=%d (used: %d bytes)\n",
			q.StorageKB, q.SendKB, q.ReceiveKB, used)
	}
	showUserDelegationGrants(ms, maildir)
	showUserAutoBehavior(ms, maildir)
}

func showUserDelegationGrants(ms admin.MailboxStore, maildir string) {
	if sendAs, err := ms.GetSendAs(maildir); err == nil && len(sendAs) > 0 {
		outf("Send-As:          %s\n", strings.Join(sendAs, ", "))
	}
	if sob, err := ms.GetSendOnBehalf(maildir); err == nil && len(sob) > 0 {
		outf("Send-On-Behalf:   %s\n", strings.Join(sob, ", "))
	}
	if owners, err := ms.GetStoreOwners(maildir); err == nil && len(owners) > 0 {
		outf("Store Owners:     %s\n", strings.Join(owners, ", "))
	}
	if delegates, err := ms.GetDelegates(maildir); err == nil && len(delegates) > 0 {
		outf("Delegates:        %s\n", strings.Join(delegates, ", "))
	}
	if ds, err := ms.GetDelegateSettings(maildir); err == nil {
		outf("Deliver-Meeting:  %s\n", ds.DeliverMeetingRequests)
		printAutoMapDisabled(ds)
	}
}

func printAutoMapDisabled(ds objectstore.DelegateSettings) {
	var disabled []string
	for grantee, fl := range ds.Flags {
		if !fl.AutoMapEnabled() {
			disabled = append(disabled, grantee)
		}
	}
	if len(disabled) > 0 {
		sort.Strings(disabled)
		outf("Auto-Map Off:     %s\n", strings.Join(disabled, ", "))
	}
}

func showUserAutoBehavior(ms admin.MailboxStore, maildir string) {
	if oof, err := ms.GetOOFSettings(maildir); err == nil && oof.Enabled {
		outf("Out-of-Office:    Enabled (%q)\n", oof.InternalReply)
	}
	if sc, err := ms.GetSentCopyConfig(maildir); err == nil && (sc.ForSendAs || sc.ForSendOnBehalf || sc.Exclusive) {
		outf("Sent Copy:        send-as=%t send-on-behalf=%t exclusive=%t\n", sc.ForSendAs, sc.ForSendOnBehalf, sc.Exclusive)
	}
	if mc, err := ms.GetMeetingConfig(maildir); err == nil && mc.AutoAccept {
		outf("Meeting Auto:     auto-accept=%t decline-recurring=%t decline-conflict=%t\n", mc.AutoAccept, mc.DeclineRecurring, mc.DeclineConflict)
	}
}

func runDeleteUser(c *cmdContext) {
	email := c.args[1]
	deleteFiles := true
	if len(c.args) > 2 {
		if c.args[2] != "--keep-files" {
			log.Fatalf("hermex-admin: delete-user: unknown option %q", c.args[2])
		}
		deleteFiles = false
	}
	res, err := c.dir.DeleteUser(email, deleteFiles)
	if err != nil {
		log.Fatalf("hermex-admin: delete-user: %v", err)
	}
	if !res {
		log.Fatalf("hermex-admin: delete-user: user %q not found", email)
	}
	outf("user %s deleted (delete-files=%t)\n", email, deleteFiles)
}

type userUpdateOpts struct {
	displayName   *string
	givenName     *string
	surname       *string
	status        *int
	lang          *string
	timezone      *string
	customMailTip *string
	displayType   *int
	homeserver    *int
	pop3IMAP      *bool
	smtp          *bool
	chgPasswd     *bool
	web           *bool
	eas           *bool
	dav           *bool
	sieve         *bool
	jmap          *bool
}

func parseOnOffFlag(val string) (*bool, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "on", "true", "1", "yes":
		b := true
		return &b, nil
	case "off", "false", "0", "no":
		b := false
		return &b, nil
	default:
		return nil, fmt.Errorf("invalid boolean value %q (use on or off)", val)
	}
}

func parseUserNameFlag(arg string, opts *userUpdateOpts) bool {
	nameFlags := []struct {
		prefix string
		target **string
	}{
		{"--name=", &opts.displayName},
		{"--givenname=", &opts.givenName},
		{"--first-name=", &opts.givenName},
		{"--surname=", &opts.surname},
		{"--last-name=", &opts.surname},
	}
	for i := range nameFlags {
		if val, ok := strings.CutPrefix(arg, nameFlags[i].prefix); ok {
			*nameFlags[i].target = &val
			return true
		}
	}
	return false
}

func parseUserFlag(arg string, opts *userUpdateOpts) error {
	if arg == "--shared" {
		st := directory.UserStatusShared
		opts.status = &st
		return nil
	}
	if parseUserNameFlag(arg, opts) {
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--status="); ok {
		st, err := parseUserStatus(val)
		if err != nil {
			return err
		}
		opts.status = &st
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--lang="); ok {
		opts.lang = &val
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--timezone="); ok {
		opts.timezone = &val
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--custom-mail-tip="); ok {
		opts.customMailTip = &val
		return nil
	}
	if handled, err := parseUserIntFlag(arg, opts); handled || err != nil {
		return err
	}
	return parseUserServiceFlag(arg, opts)
}

func parseUserIntFlag(arg string, opts *userUpdateOpts) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--display-type="); ok {
		n, err := strconv.Atoi(val)
		if err != nil {
			return true, fmt.Errorf("invalid display-type %q", val)
		}
		opts.displayType = &n
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--homeserver="); ok {
		n, err := strconv.Atoi(val)
		if err != nil {
			return true, fmt.Errorf("invalid homeserver %q", val)
		}
		opts.homeserver = &n
		return true, nil
	}
	return false, nil
}

func parseUserServiceFlag(arg string, opts *userUpdateOpts) error {
	boolFlags := []struct {
		prefix string
		target **bool
	}{
		{"--pop3-imap=", &opts.pop3IMAP},
		{"--smtp=", &opts.smtp},
		{"--chgpasswd=", &opts.chgPasswd},
		{"--web=", &opts.web},
		{"--eas=", &opts.eas},
		{"--dav=", &opts.dav},
		{"--sieve=", &opts.sieve},
		{"--jmap=", &opts.jmap},
	}
	for idx := range boolFlags {
		bf := boolFlags[idx]
		if val, ok := strings.CutPrefix(arg, bf.prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			*bf.target = b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseUserUpdateOptions(args []string) (userUpdateOpts, error) {
	var opts userUpdateOpts
	for idx := range args {
		if err := parseUserFlag(args[idx], &opts); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func validateCreateUserContact(opts userUpdateOpts) (map[uint32]string, error) {
	return directory.InitialContactProps(
		derefStr(opts.displayName),
		derefStr(opts.givenName),
		derefStr(opts.surname),
		"",
	)
}

func userUpdateContactProps(opts userUpdateOpts) map[uint32]string {
	props := map[uint32]string{}
	if opts.displayName != nil {
		props[directory.PropDisplayName] = *opts.displayName
	}
	if opts.givenName != nil {
		props[directory.PropGivenName] = *opts.givenName
	}
	if opts.surname != nil {
		props[directory.PropSurname] = *opts.surname
	}
	return props
}

func applyUserUpdate(dir *directory.SQLDirectory, email string, opts userUpdateOpts) error {
	if props := userUpdateContactProps(opts); len(props) > 0 {
		updated, err := dir.SetUserProperties(email, props)
		if err != nil {
			return fmt.Errorf("update profile properties: %w", err)
		}
		if !updated {
			return fmt.Errorf("user %q not found", email)
		}
	}
	if !opts.hasDirectoryFields() {
		return nil
	}
	u, ok, err := dir.GetUser(email)
	if err != nil {
		return fmt.Errorf("get user %q: %w", email, err)
	}
	if !ok {
		return fmt.Errorf("user %q not found", email)
	}
	upd := mergeUserUpdate(u, opts)
	updated, err := dir.UpdateUser(email, upd)
	if err != nil {
		return fmt.Errorf("update user: %w", err)
	}
	if !updated {
		return fmt.Errorf("user %q not found", email)
	}
	return nil
}

func (o userUpdateOpts) hasContactFields() bool {
	return o.displayName != nil || o.givenName != nil || o.surname != nil
}

func (o userUpdateOpts) hasAny() bool {
	return o.hasContactFields() || o.hasDirectoryFields()
}

func (o userUpdateOpts) hasDirectoryFields() bool {
	return o.status != nil || o.lang != nil || o.timezone != nil || o.customMailTip != nil ||
		o.displayType != nil || o.homeserver != nil || o.hasServiceFields()
}

func (o userUpdateOpts) hasServiceFields() bool {
	return o.pop3IMAP != nil || o.smtp != nil || o.chgPasswd != nil ||
		o.web != nil || o.eas != nil || o.dav != nil || o.sieve != nil || o.jmap != nil
}

func mergeUserUpdate(u directory.UserDetail, o userUpdateOpts) directory.UserUpdate {
	upd := directory.UserUpdate{
		Status:        u.Status,
		Lang:          u.Lang,
		Timezone:      u.Timezone,
		CustomMailTip: u.CustomMailTip,
		DisplayType:   u.DisplayType,
		Homeserver:    u.Homeserver,
		POP3IMAP:      u.POP3IMAP,
		SMTP:          u.SMTP,
		ChgPasswd:     u.ChgPasswd,
		Web:           u.Web,
		EAS:           u.EAS,
		DAV:           u.DAV,
		Sieve:         u.Sieve,
		JMAP:          u.JMAP,
	}
	if o.status != nil {
		upd.Status = *o.status
	}
	if o.lang != nil {
		upd.Lang = *o.lang
	}
	if o.timezone != nil {
		upd.Timezone = *o.timezone
	}
	if o.customMailTip != nil {
		upd.CustomMailTip = *o.customMailTip
	}
	if o.displayType != nil {
		upd.DisplayType = *o.displayType
	}
	if o.homeserver != nil {
		upd.Homeserver = *o.homeserver
	}
	applyBoolUpdates(&upd, o)
	return upd
}

func applyBoolUpdates(upd *directory.UserUpdate, o userUpdateOpts) {
	if o.pop3IMAP != nil {
		upd.POP3IMAP = *o.pop3IMAP
	}
	if o.smtp != nil {
		upd.SMTP = *o.smtp
	}
	if o.chgPasswd != nil {
		upd.ChgPasswd = *o.chgPasswd
	}
	if o.web != nil {
		upd.Web = *o.web
	}
	if o.eas != nil {
		upd.EAS = *o.eas
	}
	if o.dav != nil {
		upd.DAV = *o.dav
	}
	if o.sieve != nil {
		upd.Sieve = *o.sieve
	}
	if o.jmap != nil {
		upd.JMAP = *o.jmap
	}
}

func applyCreateUserDefaults(c *cmdContext, email, maildir string) {
	dir := c.dir
	u, ok, err := dir.GetUser(email)
	if err != nil || !ok {
		return
	}
	rd, err := dir.EffectiveUserDefaults(u.DomainID)
	if err != nil {
		return
	}
	if _, err := dir.UpdateUser(email, directory.UserUpdate{
		Status:      u.Status,
		Lang:        rd.Lang,
		Timezone:    u.Timezone,
		DisplayType: u.DisplayType,
		Homeserver:  u.Homeserver,
		POP3IMAP:    rd.POP3IMAP,
		SMTP:        rd.SMTP,
		ChgPasswd:   rd.ChgPasswd,
		Web:         rd.Web,
		EAS:         rd.EAS,
		DAV:         rd.DAV,
		Sieve:       rd.Sieve,
		JMAP:        rd.JMAP,
	}); err != nil {
		log.Fatalf("hermex-admin: create-user defaults: %v", err)
	}
	if rd.StorageKB > 0 || rd.ReceiveKB > 0 || rd.SendKB > 0 {
		if err := c.dir.SetUserAllocatedQuotaKB(email, rd.StorageKB); err != nil {
			log.Fatalf("hermex-admin: create-user quota defaults: %v", err)
		}
		// #nosec G115 -- quotas in ResolvedUserDefaults fit in uint32 KiB
		q := objectstore.QuotaLimits{StorageKB: uint32(rd.StorageKB), ReceiveKB: uint32(rd.ReceiveKB), SendKB: uint32(rd.SendKB)}
		if err := c.mailboxStore().SetQuota(maildir, q); err != nil {
			log.Fatalf("hermex-admin: create-user quota defaults: %v", err)
		}
	}
}

func applyCreateUserOptions(dir *directory.SQLDirectory, email string, args []string) {
	if len(args) == 0 {
		return
	}
	opts, err := parseUserUpdateOptions(args)
	if err != nil {
		log.Fatalf("hermex-admin: create-user: %v", err)
	}
	if err := applyUserUpdate(dir, email, opts); err != nil {
		log.Fatalf("hermex-admin: create-user: %v", err)
	}
}

func runUpdateUser(c *cmdContext) {
	email := c.args[1]
	opts, err := parseUserUpdateOptions(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: update-user: %v", err)
	}
	if !opts.hasAny() {
		log.Fatal("hermex-admin: update-user: at least one option is required")
	}
	if err := applyUserUpdate(c.dir, email, opts); err != nil {
		log.Fatalf("hermex-admin: update-user: %v", err)
	}
	outf("user %s updated\n", email)
}

func runSetUserStatus(c *cmdContext) {
	email := c.args[1]
	st, err := parseUserStatus(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-user-status: %v", err)
	}
	if err := applyUserUpdate(c.dir, email, userUpdateOpts{status: &st}); err != nil {
		log.Fatalf("hermex-admin: set-user-status: %v", err)
	}
	outf("user %s status set to %s\n", email, userStatusLabel(st))
}

func runSetUserAliases(c *cmdContext) {
	email := c.args[1]
	aliases := cleanDelegateList(c.args[2:])
	found, err := c.dir.SetAliasesFor(email, aliases)
	if err != nil {
		log.Fatalf("hermex-admin: set-user-aliases: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: set-user-aliases: user %q not found", email)
	}
	outf("aliases updated for %s (%d aliases)\n", email, len(aliases))
}

func parseSpamThresholdArg(val string) (*int, error) {
	val = strings.TrimSpace(val)
	if val == "inherit" || val == "none" || val == "clear" {
		return nil, nil
	}
	n, err := strconv.Atoi(val)
	if err != nil || n < 1 {
		return nil, fmt.Errorf("invalid score %q (must be >= 1 or inherit)", val)
	}
	return &n, nil
}

func runSetUserSpamThreshold(c *cmdContext) {
	email := c.args[1]
	u, ok, uErr := c.dir.GetUser(email)
	if uErr != nil {
		log.Fatalf("hermex-admin: set-user-spam-threshold: %v", uErr)
	}
	if !ok || u.ID == 0 {
		log.Fatalf("hermex-admin: set-user-spam-threshold: user %q not found", email)
	}
	if len(c.args) < 3 {
		th, err := c.dir.GetUserSpamThreshold(email)
		if err != nil {
			log.Fatalf("hermex-admin: set-user-spam-threshold: %v", err)
		}
		if th == nil {
			outf("spam threshold for %s: inherit\n", email)
			return
		}
		outf("spam threshold for %s: %d\n", email, *th)
		return
	}
	th, err := parseSpamThresholdArg(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-user-spam-threshold: %v", err)
	}
	if err := c.dir.SetUserSpamThreshold(email, th); err != nil {
		log.Fatalf("hermex-admin: set-user-spam-threshold: %v", err)
	}
	if th == nil {
		outf("spam threshold for %s reset to inherit\n", email)
		return
	}
	outf("spam threshold for %s set to %d\n", email, *th)
}

func printUserSyncPolicy(ms admin.MailboxStore, maildir string) {
	pol, err := ms.GetSyncPolicy(maildir)
	if err != nil {
		log.Fatalf("hermex-admin: set-user-syncpolicy: %v", err)
	}
	raw, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: set-user-syncpolicy: %v", err)
	}
	outln(string(raw))
}

func runSetUserSyncPolicy(c *cmdContext) {
	email := c.args[1]
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-user-syncpolicy: user %q not found: %v", email, err)
	}
	ms := c.mailboxStore()
	if len(c.args) < 3 {
		printUserSyncPolicy(ms, u.Maildir)
		return
	}
	var pol easpolicy.Policy
	if c.args[2] != "none" && c.args[2] != "clear" {
		if err := json.Unmarshal([]byte(c.args[2]), &pol); err != nil {
			log.Fatalf("hermex-admin: set-user-syncpolicy: invalid JSON: %v", err)
		}
		if err := pol.Validate(); err != nil {
			log.Fatalf("hermex-admin: set-user-syncpolicy: %v", err)
		}
	}
	if err := ms.SetSyncPolicy(u.Maildir, pol); err != nil {
		log.Fatalf("hermex-admin: set-user-syncpolicy: %v", err)
	}
	outf("sync policy updated for %s\n", email)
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

func applyQuotaArgs(args []string, q *objectstore.QuotaLimits) error {
	if len(args) == 0 {
		return nil
	}
	start := 0
	if !strings.HasPrefix(args[0], "--") {
		kb, err := parseSizeToKB(args[0])
		if err != nil {
			return err
		}
		// #nosec G115 -- kb is bounded by parseSizeToKB to fit in uint32
		q.StorageKB = uint32(kb)
		start = 1
	}
	for idx := range args[start:] {
		if err := parseQuotaFlag(args[start+idx], q); err != nil {
			return err
		}
	}
	return nil
}

func runSetQuota(c *cmdContext) {
	email := c.args[1]
	u, ok, err := c.dir.GetUser(email)
	if err != nil {
		log.Fatalf("hermex-admin: set-quota: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: set-quota: user %q not found", email)
	}
	ms := c.mailboxStore()
	q, usedBytes, err := ms.GetQuota(u.Maildir)
	if err != nil {
		log.Fatalf("hermex-admin: set-quota: read current: %v", err)
	}
	if len(c.args) == 2 {
		outf("quota for %s: storage=%d KiB send=%d KiB receive=%d KiB (used=%d bytes)\n", email, q.StorageKB, q.SendKB, q.ReceiveKB, usedBytes)
		return
	}
	if err := applyQuotaArgs(c.args[2:], &q); err != nil {
		log.Fatalf("hermex-admin: set-quota: %v", err)
	}
	if err := c.dir.SetUserAllocatedQuotaKB(u.Username, int64(q.StorageKB)); err != nil {
		log.Fatalf("hermex-admin: set-quota: %v", err)
	}
	if err := ms.SetQuota(u.Maildir, q); err != nil {
		log.Fatalf("hermex-admin: set-quota: %v", err)
	}
	outf("quota for %s updated: storage=%d KiB send=%d KiB receive=%d KiB (used=%d bytes)\n", email, q.StorageKB, q.SendKB, q.ReceiveKB, usedBytes)
}

func parseQuotaFlag(arg string, q *objectstore.QuotaLimits) error {
	flags := []struct {
		prefix string
		target *uint32
	}{
		{"--storage=", &q.StorageKB},
		{"--send=", &q.SendKB},
		{"--receive=", &q.ReceiveKB},
	}
	for idx := range flags {
		if val, ok := strings.CutPrefix(arg, flags[idx].prefix); ok {
			kb, err := parseSizeToKB(val)
			if err != nil {
				return err
			}
			// #nosec G115 -- kb is bounded by parseSizeToKB to fit in uint32
			*flags[idx].target = uint32(kb)
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseForwardArgs(args []string) (string, int, directory.ForwardOptions, error) {
	dest := ""
	fwdType := directory.ForwardRedirect
	var opts directory.ForwardOptions
	for idx := range args {
		a := args[idx]
		switch {
		case a == "--keep-copy":
			fwdType = directory.ForwardCC
		case strings.HasPrefix(a, "--expires-at="):
			exp, err := parseExpirySpec(strings.TrimPrefix(a, "--expires-at="), time.Now().UTC())
			if err != nil {
				return "", 0, opts, err
			}
			opts.ExpiresAt = exp
		case strings.HasPrefix(a, "--note="):
			opts.Note = strings.TrimPrefix(a, "--note=")
		case strings.HasPrefix(a, "--"):
			return "", 0, opts, fmt.Errorf("unknown option %q", a)
		case dest != "":
			return "", 0, opts, fmt.Errorf("unexpected argument %q", a)
		default:
			dest = a
		}
	}
	if dest == "off" || dest == "none" {
		dest = ""
	}
	return dest, fwdType, opts, nil
}

func runSetForward(c *cmdContext) {
	email := c.args[1]
	dest, fwdType, opts, err := parseForwardArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: set-forward: %v", err)
	}
	if dest != "" {
		if err := validateCLIGrantPolicy(c.dir, directory.GrantTypeForward, dest, opts.ExpiresAt); err != nil {
			log.Fatalf("hermex-admin: set-forward: %v", err)
		}
	}
	opts.CreatedBy = "cli"
	setOK, err := c.dir.SetForwardWithOptions(email, fwdType, dest, opts)
	if err != nil {
		log.Fatalf("hermex-admin: set-forward: %v", err)
	}
	if !setOK {
		log.Fatalf("hermex-admin: set-forward: user %q not found", email)
	}
	if dest == "" {
		outf("auto-forward disabled for %s\n", email)
	} else {
		outf("auto-forward for %s set to %s (keep-copy: %t)\n", email, dest, fwdType == directory.ForwardCC)
	}
}

func runSetOOF(c *cmdContext) {
	email := c.args[1]
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-oof: user not found: %v", err)
	}
	ms := c.mailboxStore()
	oof, err := ms.GetOOFSettings(u.Maildir)
	if err != nil {
		log.Fatalf("hermex-admin: set-oof: read current: %v", err)
	}
	applyOOFArgs(c.args[2:], &oof)
	if err := ms.SetOOFSettings(u.Maildir, oof); err != nil {
		log.Fatalf("hermex-admin: set-oof: %v", err)
	}
	if oof.Enabled {
		outf("out-of-office enabled for %s\n", email)
		return
	}
	outf("out-of-office disabled for %s\n", email)
}

func applyOOFArgs(args []string, oof *objectstore.OOFSettings) {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "off" || args[0] == "none")) {
		*oof = objectstore.OOFSettings{}
		return
	}
	if len(args) == 1 && !strings.HasPrefix(args[0], "--") {
		oof.Enabled = true
		oof.InternalReply = args[0]
		oof.ExternalReply = args[0]
		oof.ExternalEnabled = true
		return
	}
	for idx := range args {
		if err := parseOOFFlag(args[idx], oof); err != nil {
			log.Fatalf("hermex-admin: set-oof: %v", err)
		}
	}
}

func parseOOFFlag(arg string, oof *objectstore.OOFSettings) error {
	if handled, err := parseOOFStringFlag(arg, oof); handled || err != nil {
		return err
	}
	return parseOOFBoolTimeFlag(arg, oof)
}

func parseOOFStringFlag(arg string, oof *objectstore.OOFSettings) (bool, error) {
	fields := []struct {
		prefix string
		target *string
	}{
		{"--internal-subject=", &oof.InternalSubject},
		{"--internal-reply=", &oof.InternalReply},
		{"--external-subject=", &oof.ExternalSubject},
		{"--external-reply=", &oof.ExternalReply},
	}
	for idx := range fields {
		if val, ok := strings.CutPrefix(arg, fields[idx].prefix); ok {
			*fields[idx].target = val
			return true, nil
		}
	}
	return false, nil
}

func parseOOFBoolTimeFlag(arg string, oof *objectstore.OOFSettings) error {
	if handled, err := parseOOFBoolFlag(arg, oof); handled || err != nil {
		return err
	}
	return parseOOFTimeFlag(arg, oof)
}

func parseOOFBoolFlag(arg string, oof *objectstore.OOFSettings) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--enabled="))
		if err != nil {
			return true, err
		}
		oof.Enabled = *b
	case strings.HasPrefix(arg, "--external="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--external="))
		if err != nil {
			return true, err
		}
		oof.ExternalEnabled = *b
	case strings.HasPrefix(arg, "--known-only="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--known-only="))
		if err != nil {
			return true, err
		}
		if *b {
			oof.ExternalAudience = objectstore.OOFExternalKnown
		} else {
			oof.ExternalAudience = objectstore.OOFExternalAll
		}
	default:
		return false, nil
	}
	return true, nil
}

func parseOOFTimeFlag(arg string, oof *objectstore.OOFSettings) error {
	switch {
	case strings.HasPrefix(arg, "--start="):
		ts, err := parseOOFTime(strings.TrimPrefix(arg, "--start="))
		if err != nil {
			return err
		}
		oof.Start = ts
	case strings.HasPrefix(arg, "--end="):
		ts, err := parseOOFTime(strings.TrimPrefix(arg, "--end="))
		if err != nil {
			return err
		}
		oof.End = ts
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func parseOOFTime(val string) (int64, error) {
	if val == "" || val == "none" || val == "clear" {
		return 0, nil
	}
	if t, err := time.Parse(time.RFC3339, val); err == nil {
		return t.Unix(), nil
	}
	t, err := time.Parse("2006-01-02T15:04", val)
	if err != nil {
		return 0, err
	}
	return t.Unix(), nil
}

func runSetAltnames(c *cmdContext) {
	email := c.args[1]
	addrs := c.args[2:]
	if len(addrs) == 1 && (addrs[0] == "none" || addrs[0] == "empty") {
		addrs = []string{}
	}
	existed, err := c.dir.SetAltnames(email, addrs)
	if err != nil {
		log.Fatalf("hermex-admin: set-altnames: %v", err)
	}
	if !existed {
		log.Fatalf("hermex-admin: set-altnames: user %q not found", email)
	}
	outf("alternative names updated for %s (%d addresses)\n", email, len(addrs))
}

func cleanDelegateList(list []string) []string {
	if len(list) == 1 && (list[0] == "none" || list[0] == "empty") {
		return []string{}
	}
	return list
}

func canonicalGranteesCLI(dir *directory.SQLDirectory, cmdName string, list []string) []string {
	out := make([]string, 0, len(list))
	for idx := range list {
		g := strings.ToLower(strings.TrimSpace(list[idx]))
		if g == "" {
			continue
		}
		u, ok, err := dir.GetUser(g)
		if err != nil {
			log.Fatalf("hermex-admin: %s: %v", cmdName, err)
		}
		if !ok || u.ID == 0 {
			log.Fatalf("hermex-admin: %s: unknown user %q", cmdName, g)
		}
		out = append(out, g)
	}
	return out
}

func runSetSendAs(c *cmdContext) {
	email := c.args[1]
	delegates := canonicalGranteesCLI(c.dir, "set-send-as", cleanDelegateList(c.args[2:]))
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-send-as: user not found: %v", err)
	}
	ms := c.mailboxStore()
	if err := ms.SetSendAs(u.Maildir, delegates); err != nil {
		log.Fatalf("hermex-admin: set-send-as: %v", err)
	}
	outf("send-as delegates for %s updated (%d delegates)\n", email, len(delegates))
}

func runSetSendOnBehalf(c *cmdContext) {
	email := c.args[1]
	delegates := canonicalGranteesCLI(c.dir, "set-send-on-behalf", cleanDelegateList(c.args[2:]))
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-send-on-behalf: user not found: %v", err)
	}
	ms := c.mailboxStore()
	if err := ms.SetSendOnBehalf(u.Maildir, delegates); err != nil {
		log.Fatalf("hermex-admin: set-send-on-behalf: %v", err)
	}
	outf("send-on-behalf delegates for %s updated (%d delegates)\n", email, len(delegates))
}

func runSetStoreOwners(c *cmdContext) {
	email := c.args[1]
	owners := canonicalGranteesCLI(c.dir, "set-store-owners", cleanDelegateList(c.args[2:]))
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: set-store-owners: user not found: %v", err)
	}
	ms := c.mailboxStore()
	if err := ms.SetStoreOwners(u.Maildir, owners); err != nil {
		log.Fatalf("hermex-admin: set-store-owners: %v", err)
	}
	outf("store owners for %s updated (%d users)\n", email, len(owners))
}

func runSetUserHide(c *cmdContext) {
	email := c.args[1]
	mask, err := resolveUserHideMask(c.dir, email, c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: set-user-hide: %v", err)
	}
	val := ""
	if mask != 0 {
		val = strconv.FormatUint(uint64(mask), 10)
	}
	updated, err := c.dir.SetUserProperties(email, map[uint32]string{uint32(mapi.PrAttrHiddenMask): val})
	if err != nil {
		log.Fatalf("hermex-admin: set-user-hide: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: set-user-hide: user %q not found", email)
	}
	outf("user %s address-book hide mask set to 0x%x\n", email, mask)
}

func resolveUserHideMask(dir *directory.SQLDirectory, email string, args []string) (uint32, error) {
	if !strings.HasPrefix(args[0], "--") {
		if len(args) > 1 {
			return 0, fmt.Errorf("unexpected argument %q", args[1])
		}
		b, err := parseOnOffFlag(args[0])
		if err != nil {
			return 0, err
		}
		if *b {
			return 0x01, nil
		}
		return 0, nil
	}
	props, err := dir.GetUserProperties(email)
	if err != nil {
		return 0, err
	}
	mask := directory.HideMask(props)
	for idx := range args {
		if err := parseUserHideFlag(args[idx], &mask); err != nil {
			return 0, err
		}
	}
	return mask, nil
}

func parseUserHideFlag(arg string, mask *uint32) error {
	bits := []struct {
		prefix string
		bit    uint32
	}{
		{"--gal=", 0x01},
		{"--al=", 0x02},
		{"--delegate=", 0x04},
		{"--anr=", 0x08},
	}
	for idx := range bits {
		if val, ok := strings.CutPrefix(arg, bits[idx].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			if *b {
				*mask |= bits[idx].bit
			} else {
				*mask &^= bits[idx].bit
			}
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runListDevices(c *cmdContext) {
	email := c.args[1]
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: list-devices: user not found: %v", err)
	}
	ms := c.mailboxStore()
	devs, err := ms.ListDevices(u.Maildir)
	if err != nil {
		log.Fatalf("hermex-admin: list-devices: %v", err)
	}
	if len(devs) == 0 {
		outln("no mobile devices found")
		return
	}
	outf("%-20s %-15s %-18s %-18s %-20s %-20s\n", "DEVICE ID", "TYPE", "MODEL", "OS", "USER AGENT", "LAST SYNC")
	for idx := range devs {
		d := devs[idx]
		syncTime := "never"
		if d.LastSync > 0 {
			syncTime = time.Unix(d.LastSync, 0).Format(time.RFC3339)
		}
		outf("%-20s %-15s %-18s %-18s %-20s %-20s\n", d.DeviceID, d.DeviceType, d.Model, d.OS, d.UserAgent, syncTime)
	}
}

func runWipeDevice(c *cmdContext) {
	email, deviceID := c.args[1], c.args[2]
	action, err := parseWipeAction(c.args[3:])
	if err != nil {
		log.Fatalf("hermex-admin: wipe-device: %v", err)
	}
	u, ok, err := c.dir.GetUser(email)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: wipe-device: user %q not found: %v", email, err)
	}
	ms := c.mailboxStore()
	dispatchWipeAction(ms, u.Maildir, deviceID, action)
}

func parseWipeAction(flags []string) (string, error) {
	if len(flags) == 0 {
		return "wipe", nil
	}
	if len(flags) > 1 {
		return "", fmt.Errorf("only one action flag is allowed, got %q", flags[1])
	}
	switch flags[0] {
	case "--account-only":
		return "wipe-account", nil
	case "--cancel":
		return "cancel", nil
	case "--delete":
		return "delete", nil
	case "--resync":
		return "resync", nil
	default:
		return "", fmt.Errorf("unknown option %q", flags[0])
	}
}

func dispatchWipeAction(ms admin.MailboxStore, maildir, deviceID, action string) {
	var err error
	switch action {
	case "wipe-account":
		err = ms.WipeDevice(maildir, deviceID, true)
	case "cancel":
		err = ms.CancelDeviceWipe(maildir, deviceID)
	case "delete":
		err = ms.DeleteDevice(maildir, deviceID)
	case "resync":
		err = ms.ResyncDevice(maildir, deviceID)
	default:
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
	if nodeID, remote := c.maint().remoteUserNode(u.Username); remote {
		runRemoteUserQuarantine(c, nodeID, u)
		return
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		log.Fatalf("hermex-admin: user-quarantine: open store: %v", err)
	}
	defer closeLogged("the mailbox store", st)
	if len(c.args) == 2 || c.args[2] == "list" {
		if len(c.args) > 3 {
			log.Fatalf("hermex-admin: user-quarantine: list does not accept a message UID (%q)", c.args[3])
		}
		listJunkMessages(st)
		return
	}
	action := c.args[2]
	uid := parseQuarantineUIDArg(c.args[2:], action)
	handleQuarantineAction(c.dir, c.args[1], st, action, uid)
}

func parseQuarantineUIDArg(rest []string, action string) uint32 {
	if len(rest) < 2 {
		log.Fatalf("hermex-admin: user-quarantine: %s requires a message UID", action)
	}
	uidNum, err := strconv.ParseUint(rest[1], 10, 32)
	if err != nil || uidNum == 0 {
		log.Fatalf("hermex-admin: user-quarantine: invalid UID %q", rest[1])
	}
	return uint32(uidNum)
}

func runRemoteUserQuarantine(c *cmdContext, nodeID int, u directory.UserDetail) {
	op := "list"
	var uid uint32
	if len(c.args) > 2 && c.args[2] != "list" {
		op = c.args[2]
		if op != "release" && op != "delete" {
			log.Fatalf("hermex-admin: user-quarantine: unknown action %q", op)
		}
		uid = parseQuarantineUIDArg(c.args[2:], op)
	} else if len(c.args) > 3 {
		log.Fatalf("hermex-admin: user-quarantine: list does not accept a message UID (%q)", c.args[3])
	}
	resp, err := c.bridge.AdminQuarantine(context.Background(), nodeID, podbridge.AdminQuarantineReq{
		Op: op, Maildir: u.Maildir, UID: uid,
	})
	if err != nil {
		log.Fatalf("hermex-admin: user-quarantine %s: %v", op, err)
	}
	if op == "release" {
		outf("message %d released to Inbox\n", uid)
		return
	}
	if op == "delete" {
		outf("message %d deleted from Junk\n", uid)
		return
	}
	printRemoteQuarantineItems(resp.Items)
}

func printRemoteQuarantineItems(items []podbridge.QuarantineItem) {
	if len(items) == 0 {
		outln("no quarantined messages found in Junk")
		return
	}
	outf("%-10s %-20s %-40s\n", "UID", "DATE", "SUBJECT")
	for _, it := range items {
		outf("%-10d %-20s %-40s\n", it.UID, it.InternalDate.Format("2006-01-02 15:04"), it.Subject)
	}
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

func handleQuarantineAction(dir *directory.SQLDirectory, user string, st *objectstore.Store, action string, uid uint32) {
	switch action {
	case "release":
		movedMsg, err := st.MoveMessage(int64(mapi.PrivateFIDJunk), uid, int64(mapi.PrivateFIDInbox))
		if err != nil {
			log.Fatalf("hermex-admin: user-quarantine release: %v", err)
		}
		if movedMsg.UID == 0 {
			log.Fatalf("hermex-admin: user-quarantine release: message %d not moved", uid)
		}
		outf("message %d released to Inbox\n", uid)
	case "delete":
		held, err := dir.IsMailboxUnderLitigationHold(user, time.Now())
		if err != nil {
			log.Fatalf("hermex-admin: user-quarantine delete: hold check: %v", err)
		}
		if held {
			if err := st.SoftDeleteMessage(int64(mapi.PrivateFIDJunk), uid); err != nil {
				log.Fatalf("hermex-admin: user-quarantine delete: %v", err)
			}
			outf("message %d soft-deleted to recoverable items (litigation hold active)\n", uid)
			return
		}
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
