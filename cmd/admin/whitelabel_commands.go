package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mta"
	"hermex/internal/systpl"
)

var whiteLabelCommands = []command{
	{name: "set-org-branding", args: "<org-id> [--name=] [--color=] [--accent=] [--logo=] [--favicon=] [--login-bg=] [--privacy=] [--terms=] [--support=] [--legal=] [--footer=]", note: "get or update organization white-label branding", minArgs: 2, maxArgs: 13, run: runSetOrgBranding},
	{name: "upload-branding-asset", args: "<org|domain> <id> <logo|favicon|login_bg> <file>", note: "upload a white-label image asset into the database", minArgs: 5, maxArgs: 5, run: runUploadBrandingAsset},
	{name: "delete-branding-asset", args: "<org|domain> <id> <logo|favicon|login_bg>", note: "delete an uploaded white-label image asset", minArgs: 4, maxArgs: 4, run: runDeleteBrandingAsset},
	{name: "show-system-email-settings", note: "show automatic welcome and quota warning settings", minArgs: 0, maxArgs: 0, run: runShowSystemEmailSettings},
	{name: "set-system-email-settings", args: "[--welcome-auto=true|false] [--quota-warn=true|false] [--threshold=50..100] [--thresholds=80,90,95] [--cooldown-hours=] [--interval-min=] [--notify-admin=true|false] [--admin-threshold=50..100] [--admin-email=]", note: "update automatic welcome and multi-threshold quota warning settings", minArgs: 1, maxArgs: 10, run: runSetSystemEmailSettings},
	{name: "list-system-email-templates", args: "[--scope=global|org|domain] [--scope-id=] [--kind=]", note: "list system email HTML/text template overrides", minArgs: 1, maxArgs: 4, run: runListSystemEmailTemplates},
	{name: "show-system-email-template", args: "<global|org|domain> <scope-id> <oof|quarantine|welcome|quota_warning|security_alert>", note: "show one system email template override or built-in default", minArgs: 4, maxArgs: 4, run: runShowSystemEmailTemplate},
	{name: "set-system-email-template", args: "<global|org|domain> <scope-id> <kind> [--enabled=true|false] [--subject=] [--html-file=] [--text-file=]", note: "validate and store a system email HTML/text template", minArgs: 4, maxArgs: 8, run: runSetSystemEmailTemplate},
	{name: "delete-system-email-template", args: "<global|org|domain> <scope-id> <kind>", note: "delete a system email template override", minArgs: 4, maxArgs: 4, run: runDeleteSystemEmailTemplate},
	{name: "preview-system-email-template", args: "<domain> <kind> [--subject=] [--html-file=] [--text-file=]", note: "render a preview of a system email template", minArgs: 3, maxArgs: 6, run: runPreviewSystemEmailTemplate},
}

func init() {
	commands = append(commands, whiteLabelCommands...)
}

func maybeSendCLIWelcome(dir *directory.SQLDirectory, hostname, email, displayName string) {
	settings, found, err := dir.GetSystemEmailSettings()
	if err != nil || !found || !settings.WelcomeAutoSend {
		return
	}
	now := time.Now()
	baseURL := ""
	if hostname != "" {
		baseURL = "https://" + strings.TrimSpace(hostname)
	}
	rendered, useTpl, rErr := systpl.RenderWelcome(dir, email, displayName, baseURL, now)
	if rErr != nil || !useTpl {
		return
	}
	from := "postmaster@" + directory.AddressDomain(email)
	raw, bErr := systpl.BuildMultipartEmail(from, email, rendered.Subject, rendered.Text, rendered.HTML, "auto-generated", "", now)
	if bErr != nil {
		return
	}
	if _, dErr := mta.DeliverDirect(dir, from, []string{email}, raw, now); dErr != nil {
		log.Printf("hermex-admin: welcome email failed for %s: %v", email, dErr)
	}
}

func runSetOrgBranding(c *cmdContext) {
	orgID, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || orgID <= 0 {
		log.Fatalf("hermex-admin: set-org-branding: invalid org-id %q", c.args[1])
	}
	b, found, err := c.dir.GetOrgBranding(orgID)
	if err != nil {
		log.Fatalf("hermex-admin: set-org-branding: %v", err)
	}
	if len(c.args) == 2 {
		if !found {
			outf("no branding configured for org %d\n", orgID)
			return
		}
		raw, mErr := json.MarshalIndent(b, "", "  ")
		if mErr != nil {
			log.Fatalf("hermex-admin: set-org-branding: %v", mErr)
		}
		outln(string(raw))
		return
	}
	if err := parseBrandingOptions(c.args[2:], &b); err != nil {
		log.Fatalf("hermex-admin: set-org-branding: %v", err)
	}
	ok, err := c.dir.SetOrgBranding(orgID, b)
	if err != nil {
		log.Fatalf("hermex-admin: set-org-branding: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: set-org-branding: org %d not found", orgID)
	}
	outf("branding for org %d updated\n", orgID)
}

func runUploadBrandingAsset(c *cmdContext) {
	scope := strings.ToLower(c.args[1])
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: upload-branding-asset: invalid id %q", c.args[2])
	}
	kind := strings.ToLower(c.args[3])
	raw, err := os.ReadFile(c.args[4])
	if err != nil {
		log.Fatalf("hermex-admin: upload-branding-asset: %v", err)
	}
	asset, err := c.dir.UpsertBrandingAsset(scope, id, kind, raw)
	if err != nil {
		log.Fatalf("hermex-admin: upload-branding-asset: %v", err)
	}
	outf("uploaded %s asset (%s, %d bytes): %s\n", asset.Kind, asset.ContentType, asset.SizeBytes, asset.URL)
}

func runDeleteBrandingAsset(c *cmdContext) {
	scope := strings.ToLower(c.args[1])
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-branding-asset: invalid id %q", c.args[2])
	}
	kind := strings.ToLower(c.args[3])
	deleted, err := c.dir.DeleteBrandingAsset(scope, id, kind)
	if err != nil {
		log.Fatalf("hermex-admin: delete-branding-asset: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-branding-asset: asset not found")
	}
	outf("deleted %s asset for %s/%d\n", kind, scope, id)
}

func runShowSystemEmailSettings(c *cmdContext) {
	set, _, err := c.dir.GetSystemEmailSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-system-email-settings: %v", err)
	}
	outf("welcome_auto_send=%t quota_warn_enabled=%t thresholds=%s cooldown_hours=%d interval_minutes=%d notify_admin=%t admin_threshold_pct=%d admin_email=%q\n",
		set.WelcomeAutoSend, set.QuotaWarnEnabled, directory.FormatQuotaWarnThresholds(set.QuotaWarnThresholds),
		set.QuotaWarnCooldownHours, set.QuotaWarnIntervalMinutes, set.QuotaWarnNotifyAdmin, set.QuotaWarnAdminThresholdPct, set.QuotaWarnAdminEmail)
}

func applySystemEmailSettingsFlags(args []string, set *directory.SystemEmailSettings) error {
	for i := range args {
		if err := applySystemEmailFlag(args[i], set); err != nil {
			return err
		}
	}
	return directory.ValidateSystemEmailSettings(*set)
}

func applySystemEmailFlag(arg string, set *directory.SystemEmailSettings) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("invalid option %q", arg)
	}
	if handled, err := applySystemEmailScalarFlag(k, v, set); handled {
		return err
	}
	return applySystemEmailThresholdFlag(k, v, set)
}

func applySystemEmailScalarFlag(k, v string, set *directory.SystemEmailSettings) (bool, error) {
	if k == "--admin-email" {
		set.QuotaWarnAdminEmail = strings.TrimSpace(v)
		return true, nil
	}
	boolFlags := map[string]*bool{"--welcome-auto": &set.WelcomeAutoSend, "--quota-warn": &set.QuotaWarnEnabled, "--notify-admin": &set.QuotaWarnNotifyAdmin}
	if dst, hit := boolFlags[k]; hit {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return true, err
		}
		*dst = b
		return true, nil
	}
	intFlags := map[string]*int{"--cooldown-hours": &set.QuotaWarnCooldownHours, "--interval-min": &set.QuotaWarnIntervalMinutes, "--admin-threshold": &set.QuotaWarnAdminThresholdPct}
	if dst, hit := intFlags[k]; hit {
		n, err := strconv.Atoi(v)
		if err != nil {
			return true, err
		}
		*dst = n
		return true, nil
	}
	return false, nil
}

func applySystemEmailThresholdFlag(k, v string, set *directory.SystemEmailSettings) error {
	if k == "--thresholds" {
		parsed, err := directory.ParseQuotaWarnThresholds(v)
		if err != nil || len(parsed) == 0 {
			return fmt.Errorf("invalid thresholds %q", v)
		}
		set.QuotaWarnThresholds = parsed
		set.QuotaWarnThresholdPct = parsed[0]
		return nil
	}
	if k == "--threshold" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return err
		}
		norm, nErr := directory.NormalizeQuotaWarnThresholds(nil, n)
		if nErr != nil {
			return nErr
		}
		set.QuotaWarnThresholds = norm
		set.QuotaWarnThresholdPct = norm[0]
		return nil
	}
	return fmt.Errorf("unknown option %q", k)
}

func runSetSystemEmailSettings(c *cmdContext) {
	set, _, err := c.dir.GetSystemEmailSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-system-email-settings: %v", err)
	}
	if err := applySystemEmailSettingsFlags(c.args[1:], &set); err != nil {
		log.Fatalf("hermex-admin: set-system-email-settings: %v", err)
	}
	if err := c.dir.SetSystemEmailSettings(set); err != nil {
		log.Fatalf("hermex-admin: set-system-email-settings: %v", err)
	}
	outln("system email settings updated")
}

func runListSystemEmailTemplates(c *cmdContext) {
	scope, kind := "", ""
	var scopeID int64
	for i := 1; i < len(c.args); i++ {
		k, v, ok := strings.Cut(c.args[i], "=")
		if !ok {
			log.Fatalf("hermex-admin: list-system-email-templates: invalid option %q", c.args[i])
		}
		switch k {
		case "--scope":
			scope = v
		case "--scope-id":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				log.Fatalf("hermex-admin: list-system-email-templates: %v", err)
			}
			scopeID = n
		case "--kind":
			kind = v
		}
	}
	rows, err := c.dir.ListSystemEmailTemplates(scope, scopeID, kind)
	if err != nil {
		log.Fatalf("hermex-admin: list-system-email-templates: %v", err)
	}
	for i := range rows {
		t := rows[i]
		outf("%s/%d %s enabled=%t subject=%q\n", t.ScopeType, t.ScopeID, t.Kind, t.Enabled, t.SubjectTemplate)
	}
}

func runShowSystemEmailTemplate(c *cmdContext) {
	scope := strings.ToLower(c.args[1])
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: show-system-email-template: %v", err)
	}
	kind := strings.ToLower(c.args[3])
	tpl, found, err := c.dir.GetSystemEmailTemplate(scope, id, kind)
	if err != nil {
		log.Fatalf("hermex-admin: show-system-email-template: %v", err)
	}
	if !found {
		def := systpl.DefaultTemplate(kind)
		outf("default %s enabled=%t subject=%q\n", kind, def.Enabled, def.Subject)
		return
	}
	outf("%s/%d %s enabled=%t subject=%q\n", tpl.ScopeType, tpl.ScopeID, tpl.Kind, tpl.Enabled, tpl.SubjectTemplate)
}

func parseTemplateContentFlags(args []string, enabled *bool, subject, htmlBody, textBody *string) error {
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return fmt.Errorf("invalid option %q", args[i])
		}
		if err := applyTemplateContentFlag(k, v, enabled, subject, htmlBody, textBody); err != nil {
			return err
		}
	}
	return nil
}

func applyTemplateContentFlag(k, v string, enabled *bool, subject, htmlBody, textBody *string) error {
	switch k {
	case "--enabled":
		if enabled == nil {
			return fmt.Errorf("unknown option %q", k)
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return err
		}
		*enabled = b
	case "--subject":
		*subject = v
	case "--html-file":
		raw, err := os.ReadFile(v)
		if err != nil {
			return err
		}
		*htmlBody = string(raw)
	case "--text-file":
		raw, err := os.ReadFile(v)
		if err != nil {
			return err
		}
		*textBody = string(raw)
	default:
		return fmt.Errorf("unknown option %q", k)
	}
	return nil
}

func runSetSystemEmailTemplate(c *cmdContext) {
	scope := strings.ToLower(c.args[1])
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: set-system-email-template: %v", err)
	}
	kind := strings.ToLower(c.args[3])
	enabled := true
	subject, htmlBody, textBody := "", "", ""
	if err := parseTemplateContentFlags(c.args[4:], &enabled, &subject, &htmlBody, &textBody); err != nil {
		log.Fatalf("hermex-admin: set-system-email-template: %v", err)
	}
	if err := systpl.ValidateTemplate(kind, subject, htmlBody, textBody); err != nil {
		log.Fatalf("hermex-admin: set-system-email-template: %v", err)
	}
	saved, err := c.dir.UpsertSystemEmailTemplate(directory.SystemEmailTemplate{
		ScopeType: scope, ScopeID: id, Kind: kind, Enabled: enabled,
		SubjectTemplate: subject, HTMLTemplate: htmlBody, TextTemplate: textBody, UpdatedBy: "cli",
	})
	if err != nil {
		log.Fatalf("hermex-admin: set-system-email-template: %v", err)
	}
	outf("saved template %s/%d/%s (id=%d)\n", saved.ScopeType, saved.ScopeID, saved.Kind, saved.ID)
}

func runDeleteSystemEmailTemplate(c *cmdContext) {
	scope := strings.ToLower(c.args[1])
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: delete-system-email-template: %v", err)
	}
	kind := strings.ToLower(c.args[3])
	deleted, err := c.dir.DeleteSystemEmailTemplate(scope, id, kind)
	if err != nil {
		log.Fatalf("hermex-admin: delete-system-email-template: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-system-email-template: template not found")
	}
	outf("deleted template %s/%d/%s\n", scope, id, kind)
}

func runPreviewSystemEmailTemplate(c *cmdContext) {
	domain := c.args[1]
	kind := strings.ToLower(c.args[2])
	subject, htmlBody, textBody := "", "", ""
	if err := parseTemplateContentFlags(c.args[3:], nil, &subject, &htmlBody, &textBody); err != nil {
		log.Fatalf("hermex-admin: preview-system-email-template: %v", err)
	}
	out, err := systpl.Preview(c.dir, domain, kind, subject, htmlBody, textBody)
	if err != nil {
		log.Fatalf("hermex-admin: preview-system-email-template: %v", err)
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: preview-system-email-template: %v", err)
	}
	outln(string(raw))
}
