package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

var expiringGrantCommands = []command{
	{name: "list-expiring-grants", args: "[--owner=<addr>] [--type=<t>] [--status=<s>] [--json]", note: "list expiring forwards, delegates, send-as, and send-on-behalf grants", minArgs: 1, maxArgs: 5, run: runListExpiringGrants},
	{name: "create-expiring-grant", args: "--owner=<addr> --type=forward|delegate|send_as|send_on_behalf --target=<addr> --expires-at=<rfc3339|unix|dur> [--forward-type=cc|redirect] [--access=read|write|none] [--reason=<text>] [--json]", note: "create an expiring forward or mailbox grant", minArgs: 5, maxArgs: 9, run: runCreateExpiringGrant},
	{name: "extend-expiring-grant", args: "<id> <rfc3339|unix|dur>", note: "extend an active expiring grant forward", minArgs: 3, maxArgs: 3, run: runExtendExpiringGrant},
	{name: "revoke-expiring-grant", args: "<id>", note: "revoke an active expiring grant and remove its permission", minArgs: 2, maxArgs: 2, run: runRevokeExpiringGrant},
	{name: "run-expiring-grants-sweep", args: "[--limit=<n>] [--json]", note: "run pre-expiry warnings and expire due grants immediately", minArgs: 1, maxArgs: 3, run: runExpiringGrantsSweepCLI},
	{name: "show-expiring-grant-settings", args: "[--json]", note: "show expiration policy settings and guardrails", minArgs: 1, maxArgs: 2, run: runShowExpiringGrantSettings},
	{name: "set-expiring-grant-settings", args: "[--notifications=on|off] [--warning-hours=<n>] [--max-forward-days=<n>] [--max-delegate-days=<n>] [--require-expiry-external=on|off] [--allow-self-forward=on|off] [--allow-user-external=on|off]", note: "update expiration policy settings and guardrails", minArgs: 1, maxArgs: 8, run: runSetExpiringGrantSettings},
}

func init() {
	commands = append(commands, expiringGrantCommands...)
}

func parseExpirySpec(raw string, now time.Time) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty expiry specification")
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return n, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Unix(), nil
	}
	if strings.HasSuffix(strings.ToLower(s), "d") {
		days, err := strconv.Atoi(s[:len(s)-1])
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid day duration %q", raw)
		}
		return now.UTC().Add(time.Duration(days) * 24 * time.Hour).Unix(), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid expiry %q (use RFC3339, unix seconds, 24h, or 7d)", raw)
	}
	return now.UTC().Add(d).Unix(), nil
}

func runListExpiringGrants(c *cmdContext) {
	var f directory.ExpiringGrantFilter
	asJSON := false
	for _, arg := range c.args[1:] {
		switch {
		case arg == "--json":
			asJSON = true
		case strings.HasPrefix(arg, "--owner="):
			f.OwnerUsername = strings.TrimPrefix(arg, "--owner=")
		case strings.HasPrefix(arg, "--type="):
			f.GrantType = strings.TrimPrefix(arg, "--type=")
		case strings.HasPrefix(arg, "--status="):
			f.Status = strings.TrimPrefix(arg, "--status=")
		default:
			log.Fatalf("hermex-admin: list-expiring-grants: unknown option %q", arg)
		}
	}
	rows, err := c.dir.ListExpiringGrants(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-expiring-grants: %v", err)
	}
	if asJSON {
		printJSONOut(rows)
		return
	}
	for i := range rows {
		g := rows[i]
		outf("#%d %s %s -> %s status=%s expires=%s\n", g.ID, g.GrantType, g.OwnerUsername, g.Target, g.Status, time.Unix(g.ExpiresAt, 0).UTC().Format(time.RFC3339))
	}
}

type cliCreateGrantOpts struct {
	owner, gt, target, expRaw, fwdMode, access, reason string
	asJSON                                             bool
}

func parseCreateGrantOpts(args []string) (cliCreateGrantOpts, error) {
	var o cliCreateGrantOpts
	for _, arg := range args {
		if err := applyCreateGrantOpt(&o, arg); err != nil {
			return o, err
		}
	}
	if o.owner == "" || o.gt == "" || o.target == "" || o.expRaw == "" {
		return o, fmt.Errorf("--owner, --type, --target, and --expires-at are required")
	}
	return o, nil
}

func applyCreateGrantOpt(o *cliCreateGrantOpts, arg string) error {
	switch {
	case arg == "--json":
		o.asJSON = true
	case strings.HasPrefix(arg, "--owner="):
		o.owner = strings.TrimPrefix(arg, "--owner=")
	case strings.HasPrefix(arg, "--type="):
		o.gt = strings.TrimPrefix(arg, "--type=")
	case strings.HasPrefix(arg, "--target="):
		o.target = strings.TrimPrefix(arg, "--target=")
	case strings.HasPrefix(arg, "--expires-at="):
		o.expRaw = strings.TrimPrefix(arg, "--expires-at=")
	case strings.HasPrefix(arg, "--forward-type="):
		o.fwdMode = strings.TrimPrefix(arg, "--forward-type=")
	case strings.HasPrefix(arg, "--access="):
		o.access = strings.TrimPrefix(arg, "--access=")
	case strings.HasPrefix(arg, "--reason="):
		o.reason = strings.TrimPrefix(arg, "--reason=")
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runCreateExpiringGrant(c *cmdContext) {
	o, err := parseCreateGrantOpts(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: create-expiring-grant: %v", err)
	}
	expUnix, err := parseExpirySpec(o.expRaw, time.Now().UTC())
	if err != nil {
		log.Fatalf("hermex-admin: create-expiring-grant: %v", err)
	}
	u, found, err := c.dir.GetUser(o.owner)
	if err != nil || !found {
		log.Fatalf("hermex-admin: create-expiring-grant: owner not found: %v", err)
	}
	gt := strings.ToLower(strings.TrimSpace(o.gt))
	target := strings.ToLower(strings.TrimSpace(o.target))
	if !directory.ValidGrantType(gt) {
		log.Fatalf("hermex-admin: create-expiring-grant: invalid type %q", gt)
	}
	if err := validateCLIGrantPolicy(c.dir, gt, target, expUnix); err != nil {
		log.Fatalf("hermex-admin: create-expiring-grant: %v", err)
	}
	if gt == directory.GrantTypeForward {
		createCLIForwardGrant(c, u, target, expUnix, o)
		return
	}
	createCLIMailboxGrant(c, u, gt, target, expUnix, o)
}

func validateCLIGrantPolicy(dir *directory.SQLDirectory, gt, target string, expUnix int64) error {
	pol, err := dir.GetExpiringGrantSettings()
	if err != nil {
		return err
	}
	ext := false
	if gt == directory.GrantTypeForward {
		dom := directory.AddressDomain(target)
		local, lErr := dir.IsLocalDomain(dom)
		if lErr != nil {
			return lErr
		}
		ext = !local
	}
	return directory.ValidateExpiringGrantPolicy(pol, gt, ext, expUnix, time.Now().UTC().Unix(), false)
}

func createCLIForwardGrant(c *cmdContext, u directory.UserDetail, target string, expUnix int64, o cliCreateGrantOpts) {
	ft := directory.ForwardCC
	if strings.EqualFold(o.fwdMode, "redirect") {
		ft = directory.ForwardRedirect
	}
	if _, fErr := c.dir.SetForwardWithOptions(u.Username, ft, target, directory.ForwardOptions{
		ExpiresAt: expUnix, Note: o.reason, CreatedBy: "cli",
	}); fErr != nil {
		log.Fatalf("hermex-admin: create-expiring-grant: %v", fErr)
	}
	outf("expiring forward created for %s -> %s (expires %s)\n", u.Username, target, time.Unix(expUnix, 0).UTC().Format(time.RFC3339))
}

func createCLIMailboxGrant(c *cmdContext, u directory.UserDetail, gt, target string, expUnix int64, o cliCreateGrantOpts) {
	reach, err := directory.MayReach(c.dir, u.Username, target)
	if err != nil || !reach || strings.EqualFold(u.Username, target) {
		log.Fatalf("hermex-admin: create-expiring-grant: target %q must be another account in the same organization", target)
	}
	if err := applyCLIMailboxGrant(c.mailboxStore(), u.Maildir, gt, target, o.access); err != nil {
		log.Fatalf("hermex-admin: create-expiring-grant: %v", err)
	}
	g, err := c.dir.UpsertExpiringGrant(directory.ExpiringGrant{
		OwnerUsername: u.Username, DomainID: u.DomainID, GrantType: gt,
		Target: target, Reason: o.reason, ExpiresAt: expUnix, CreatedBy: "cli",
	})
	if err != nil {
		log.Fatalf("hermex-admin: create-expiring-grant: %v", err)
	}
	if o.asJSON {
		printJSONOut(g)
		return
	}
	outf("expiring grant #%d created (%s %s -> %s)\n", g.ID, g.GrantType, g.OwnerUsername, g.Target)
}

func applyCLIMailboxGrant(ms admin.MailboxStore, maildir, gt, target, rawAccess string) error {
	switch gt {
	case directory.GrantTypeDelegate:
		if err := addUniqueCLIGrant(ms.GetDelegates, ms.SetDelegates, maildir, target); err != nil {
			return err
		}
		acc := objectstore.DelegateRead
		switch strings.ToLower(strings.TrimSpace(rawAccess)) {
		case "write":
			acc = objectstore.DelegateWrite
		case "none":
			acc = objectstore.DelegateNoAccess
		}
		return ms.SetDelegateAccess(maildir, target, acc)
	case directory.GrantTypeSendAs:
		return addUniqueCLIGrant(ms.GetSendAs, ms.SetSendAs, maildir, target)
	default:
		return addUniqueCLIGrant(ms.GetSendOnBehalf, ms.SetSendOnBehalf, maildir, target)
	}
}

func addUniqueCLIGrant(get func(string) ([]string, error), set func(string, []string) error, maildir, target string) error {
	cur, err := get(maildir)
	if err != nil {
		return err
	}
	for _, existing := range cur {
		if strings.EqualFold(strings.TrimSpace(existing), target) {
			return nil
		}
	}
	return set(maildir, append(cur, target))
}

func removeCLIGrantFromList(get func(string) ([]string, error), set func(string, []string) error, maildir, target string) error {
	cur, err := get(maildir)
	if err != nil {
		return err
	}
	out := make([]string, 0, len(cur))
	for _, a := range cur {
		if !strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(target)) {
			out = append(out, a)
		}
	}
	if len(out) == len(cur) {
		return nil
	}
	return set(maildir, out)
}

func revokeCLIGrantUnderlying(c *cmdContext, g directory.ExpiringGrant) error {
	if g.GrantType == directory.GrantTypeForward {
		_, err := c.dir.ClearForwardIfMatches(g.OwnerUsername, g.Target, g.ExpiresAt)
		return err
	}
	u, ok, err := c.dir.GetUser(g.OwnerUsername)
	if err != nil || !ok || u.Maildir == "" {
		return err
	}
	return removeCLIMailboxGrant(c.mailboxStore(), u.Maildir, g.GrantType, g.Target)
}

func removeCLIMailboxGrant(ms admin.MailboxStore, maildir, gt, target string) error {
	switch gt {
	case directory.GrantTypeDelegate:
		if err := removeCLIGrantFromList(ms.GetDelegates, ms.SetDelegates, maildir, target); err != nil {
			return err
		}
		if err := ms.SetDelegateAccess(maildir, target, objectstore.DelegateNoAccess); err != nil {
			return err
		}
		ds, err := ms.GetDelegateSettings(maildir)
		if err != nil {
			return err
		}
		if ds.Flags != nil {
			delete(ds.Flags, strings.ToLower(strings.TrimSpace(target)))
		}
		return ms.SetDelegateSettings(maildir, ds)
	case directory.GrantTypeSendAs:
		return removeCLIGrantFromList(ms.GetSendAs, ms.SetSendAs, maildir, target)
	default:
		return removeCLIGrantFromList(ms.GetSendOnBehalf, ms.SetSendOnBehalf, maildir, target)
	}
}

func runExtendExpiringGrant(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: extend-expiring-grant: invalid id")
	}
	expUnix, err := parseExpirySpec(c.args[2], time.Now().UTC())
	if err != nil {
		log.Fatalf("hermex-admin: extend-expiring-grant: %v", err)
	}
	existing, found, err := c.dir.GetExpiringGrant(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: extend-expiring-grant: grant not found: %v", err)
	}
	if err := validateCLIGrantPolicy(c.dir, existing.GrantType, existing.Target, expUnix); err != nil {
		log.Fatalf("hermex-admin: extend-expiring-grant: %v", err)
	}
	g, ok, err := c.dir.ExtendExpiringGrant(id, expUnix, time.Now().UTC().Unix())
	if err != nil || !ok {
		log.Fatalf("hermex-admin: extend-expiring-grant: ok=%t err=%v", ok, err)
	}
	outf("extended grant #%d to %s\n", g.ID, time.Unix(g.ExpiresAt, 0).UTC().Format(time.RFC3339))
}

func runRevokeExpiringGrant(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: revoke-expiring-grant: invalid id")
	}
	g, found, err := c.dir.GetExpiringGrant(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: revoke-expiring-grant: grant not found: %v", err)
	}
	if err := revokeCLIGrantUnderlying(c, g); err != nil {
		log.Fatalf("hermex-admin: revoke-expiring-grant: remove permission: %v", err)
	}
	ok, err := c.dir.RevokeExpiringGrant(id, "cli", time.Now().UTC().Unix())
	if err != nil || !ok {
		log.Fatalf("hermex-admin: revoke-expiring-grant: ok=%t err=%v", ok, err)
	}
	outf("revoked grant #%d\n", id)
}

func runExpiringGrantsSweepCLI(c *cmdContext) {
	limit := 200
	asJSON := false
	for _, arg := range c.args[1:] {
		switch {
		case arg == "--json":
			asJSON = true
		case strings.HasPrefix(arg, "--limit="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--limit="))
			if err != nil || n <= 0 {
				log.Fatalf("hermex-admin: run-expiring-grants-sweep: invalid limit")
			}
			limit = n
		default:
			log.Fatalf("hermex-admin: run-expiring-grants-sweep: unknown option %q", arg)
		}
	}
	srv := admin.NewServer(c.dir, c.cfg, []byte("cli-local-expiring-grants-key"))
	srv.SetExpiringGrantSender(newExpiringGrantMailSender(c.dir, c.cfg), expiringGrantFromAddr(c.cfg))
	rep, err := srv.RunExpiringGrantsSweep(context.Background(), time.Now().UTC(), limit)
	if err != nil {
		log.Fatalf("hermex-admin: run-expiring-grants-sweep: %v", err)
	}
	if asJSON {
		printJSONOut(rep)
		return
	}
	outf("sweep complete: pre_notified=%d expired=%d notified=%d failed=%d\n", rep.PreNotified, rep.Expired, rep.Notified, rep.Failed)
}

func runShowExpiringGrantSettings(c *cmdContext) {
	asJSON := len(c.args) == 2 && c.args[1] == "--json"
	pol, err := c.dir.GetExpiringGrantSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-expiring-grant-settings: %v", err)
	}
	if asJSON {
		printJSONOut(pol)
		return
	}
	outf("notifications=%t warning_hours=%d max_forward_days=%d max_delegate_days=%d require_expiry_external=%t allow_self_forward=%t allow_user_external=%t\n",
		pol.NotificationsEnabled, pol.PreExpiryWarningHours, pol.MaxForwardDays, pol.MaxDelegateDays,
		pol.RequireExpiryExternalForward, pol.AllowUserSelfForward, pol.AllowUserExternalForward)
}

func runSetExpiringGrantSettings(c *cmdContext) {
	if len(c.args) < 2 {
		log.Fatalf("hermex-admin: set-expiring-grant-settings: specify at least one flag")
	}
	pol, err := c.dir.GetExpiringGrantSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-expiring-grant-settings: %v", err)
	}
	for _, arg := range c.args[1:] {
		if err := applyGrantSettingFlag(&pol, arg); err != nil {
			log.Fatalf("hermex-admin: set-expiring-grant-settings: %v", err)
		}
	}
	if err := c.dir.SetExpiringGrantSettings(pol, "cli"); err != nil {
		log.Fatalf("hermex-admin: set-expiring-grant-settings: %v", err)
	}
	outln("expiring grant settings updated")
}

func applyGrantSettingFlag(pol *directory.ExpiringGrantSettings, arg string) error {
	switch {
	case strings.HasPrefix(arg, "--notifications="):
		pol.NotificationsEnabled = parseBoolFlag(strings.TrimPrefix(arg, "--notifications="))
	case strings.HasPrefix(arg, "--warning-hours="):
		return parseIntFlag(strings.TrimPrefix(arg, "--warning-hours="), &pol.PreExpiryWarningHours)
	case strings.HasPrefix(arg, "--max-forward-days="):
		return parseIntFlag(strings.TrimPrefix(arg, "--max-forward-days="), &pol.MaxForwardDays)
	case strings.HasPrefix(arg, "--max-delegate-days="):
		return parseIntFlag(strings.TrimPrefix(arg, "--max-delegate-days="), &pol.MaxDelegateDays)
	case strings.HasPrefix(arg, "--require-expiry-external="):
		pol.RequireExpiryExternalForward = parseBoolFlag(strings.TrimPrefix(arg, "--require-expiry-external="))
	case strings.HasPrefix(arg, "--allow-self-forward="):
		pol.AllowUserSelfForward = parseBoolFlag(strings.TrimPrefix(arg, "--allow-self-forward="))
	case strings.HasPrefix(arg, "--allow-user-external="):
		pol.AllowUserExternalForward = parseBoolFlag(strings.TrimPrefix(arg, "--allow-user-external="))
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func parseBoolFlag(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "on", "true", "1", "yes":
		return true
	}
	return false
}

func parseIntFlag(raw string, target *int) error {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid integer %q", raw)
	}
	*target = n
	return nil
}

func printJSONOut(v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: json marshal: %v", err)
	}
	outln(string(b))
}
