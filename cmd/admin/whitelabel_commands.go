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
	{name: "list-system-email-templates", args: "[--scope=global|org|domain] [--scope-id=] [--kind=] [--lang=default|en|tr]", note: "list system email HTML/text template overrides", minArgs: 1, maxArgs: 5, run: runListSystemEmailTemplates},
	{name: "show-system-email-template", args: "<global|org|domain> <scope-id> <oof|quarantine|welcome|quota_warning|security_alert> [--lang=default|en|tr]", note: "show one system email template override or built-in default", minArgs: 4, maxArgs: 5, run: runShowSystemEmailTemplate},
	{name: "set-system-email-template", args: "<global|org|domain> <scope-id> <kind> [--lang=default|en|tr] [--enabled=true|false] [--subject=] [--html-file=] [--text-file=]", note: "validate and store a system email HTML/text template", minArgs: 4, maxArgs: 9, run: runSetSystemEmailTemplate},
	{name: "delete-system-email-template", args: "<global|org|domain> <scope-id> <kind> [--lang=default|en|tr]", note: "delete a system email template override", minArgs: 4, maxArgs: 5, run: runDeleteSystemEmailTemplate},
	{name: "preview-system-email-template", args: "<domain> <kind> [--lang=default|en|tr] [--subject=] [--html-file=] [--text-file=]", note: "render a preview of a system email template", minArgs: 3, maxArgs: 7, run: runPreviewSystemEmailTemplate},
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

func parseListTemplateFilters(args []string) (scope string, scopeID int64, kind, lang string, err error) {
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return "", 0, "", "", fmt.Errorf("invalid option %q", args[i])
		}
		switch k {
		case "--scope":
			scope = v
		case "--scope-id":
			n, pErr := strconv.ParseInt(v, 10, 64)
			if pErr != nil {
				return "", 0, "", "", pErr
			}
			scopeID = n
		case "--kind":
			kind = v
		case "--lang":
			if !directory.IsValidSystemTemplateLang(v) {
				return "", 0, "", "", fmt.Errorf("unsupported lang %q", v)
			}
			lang = v
		default:
			return "", 0, "", "", fmt.Errorf("unknown option %q", k)
		}
	}
	return scope, scopeID, kind, lang, nil
}

func parseOptionalLangArg(args []string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	k, v, ok := strings.Cut(args[0], "=")
	if !ok || k != "--lang" {
		return "", fmt.Errorf("invalid option %q", args[0])
	}
	norm, valid := directory.NormalizeSystemTemplateLang(v)
	if !valid {
		return "", fmt.Errorf("unsupported lang %q", v)
	}
	return norm, nil
}

func displayTemplateLang(lang string) string {
	if lang == "" {
		return "default"
	}
	return lang
}

func runListSystemEmailTemplates(c *cmdContext) {
	scope, scopeID, kind, lang, err := parseListTemplateFilters(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: list-system-email-templates: %v", err)
	}
	rows, err := c.dir.ListSystemEmailTemplates(scope, scopeID, kind, lang)
	if err != nil {
		log.Fatalf("hermex-admin: list-system-email-templates: %v", err)
	}
	for i := range rows {
		t := rows[i]
		outf("%s/%d %s lang=%s enabled=%t subject=%q\n", t.ScopeType, t.ScopeID, t.Kind, displayTemplateLang(t.Lang), t.Enabled, t.SubjectTemplate)
	}
}

func runShowSystemEmailTemplate(c *cmdContext) {
	scope := strings.ToLower(c.args[1])
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: show-system-email-template: %v", err)
	}
	kind := strings.ToLower(c.args[3])
	lang, lErr := parseOptionalLangArg(c.args[4:])
	if lErr != nil {
		log.Fatalf("hermex-admin: show-system-email-template: %v", lErr)
	}
	tpl, found, err := c.dir.GetSystemEmailTemplate(scope, id, kind, lang)
	if err != nil {
		log.Fatalf("hermex-admin: show-system-email-template: %v", err)
	}
	if !found {
		def := systpl.DefaultTemplateForLang(kind, lang)
		outf("default %s lang=%s enabled=%t subject=%q\n", kind, displayTemplateLang(lang), def.Enabled, def.Subject)
		return
	}
	outf("%s/%d %s lang=%s enabled=%t subject=%q\n", tpl.ScopeType, tpl.ScopeID, tpl.Kind, displayTemplateLang(tpl.Lang), tpl.Enabled, tpl.SubjectTemplate)
}

func parseTemplateContentFlags(args []string, lang *string, enabled *bool, subject, htmlBody, textBody *string) error {
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return fmt.Errorf("invalid option %q", args[i])
		}
		if err := applyTemplateContentFlag(k, v, lang, enabled, subject, htmlBody, textBody); err != nil {
			return err
		}
	}
	return nil
}

func applyTemplateContentFlag(k, v string, lang *string, enabled *bool, subject, htmlBody, textBody *string) error {
	if handled, err := applyTemplateMetaFlag(k, v, lang, enabled, subject); handled {
		return err
	}
	return applyTemplateFileFlag(k, v, htmlBody, textBody)
}

func applyTemplateMetaFlag(k, v string, lang *string, enabled *bool, subject *string) (bool, error) {
	switch k {
	case "--lang":
		norm, ok := directory.NormalizeSystemTemplateLang(v)
		if !ok {
			return true, fmt.Errorf("unsupported lang %q", v)
		}
		*lang = norm
		return true, nil
	case "--enabled":
		if enabled == nil {
			return true, fmt.Errorf("unknown option %q", k)
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return true, err
		}
		*enabled = b
		return true, nil
	case "--subject":
		*subject = v
		return true, nil
	default:
		return false, nil
	}
}

func applyTemplateFileFlag(k, v string, htmlBody, textBody *string) error {
	var dst *string
	switch k {
	case "--html-file":
		dst = htmlBody
	case "--text-file":
		dst = textBody
	default:
		return fmt.Errorf("unknown option %q", k)
	}
	// #nosec G304 -- operator CLI file argument
	raw, err := os.ReadFile(v)
	if err != nil {
		return err
	}
	*dst = string(raw)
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
	lang, subject, htmlBody, textBody := "", "", "", ""
	if err := parseTemplateContentFlags(c.args[4:], &lang, &enabled, &subject, &htmlBody, &textBody); err != nil {
		log.Fatalf("hermex-admin: set-system-email-template: %v", err)
	}
	if err := systpl.ValidateTemplateForLang(kind, lang, subject, htmlBody, textBody); err != nil {
		log.Fatalf("hermex-admin: set-system-email-template: %v", err)
	}
	saved, err := c.dir.UpsertSystemEmailTemplate(directory.SystemEmailTemplate{
		ScopeType: scope, ScopeID: id, Kind: kind, Lang: lang, Enabled: enabled,
		SubjectTemplate: subject, HTMLTemplate: htmlBody, TextTemplate: textBody, UpdatedBy: "cli",
	})
	if err != nil {
		log.Fatalf("hermex-admin: set-system-email-template: %v", err)
	}
	outf("saved template %s/%d/%s lang=%s (id=%d)\n", saved.ScopeType, saved.ScopeID, saved.Kind, displayTemplateLang(saved.Lang), saved.ID)
}

func runDeleteSystemEmailTemplate(c *cmdContext) {
	scope := strings.ToLower(c.args[1])
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: delete-system-email-template: %v", err)
	}
	kind := strings.ToLower(c.args[3])
	lang, lErr := parseOptionalLangArg(c.args[4:])
	if lErr != nil {
		log.Fatalf("hermex-admin: delete-system-email-template: %v", lErr)
	}
	deleted, err := c.dir.DeleteSystemEmailTemplate(scope, id, kind, lang)
	if err != nil {
		log.Fatalf("hermex-admin: delete-system-email-template: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-system-email-template: template not found")
	}
	outf("deleted template %s/%d/%s lang=%s\n", scope, id, kind, displayTemplateLang(lang))
}

func runPreviewSystemEmailTemplate(c *cmdContext) {
	domain := c.args[1]
	kind := strings.ToLower(c.args[2])
	lang, subject, htmlBody, textBody := "", "", "", ""
	if err := parseTemplateContentFlags(c.args[3:], &lang, nil, &subject, &htmlBody, &textBody); err != nil {
		log.Fatalf("hermex-admin: preview-system-email-template: %v", err)
	}
	out, err := systpl.Preview(c.dir, domain, kind, lang, subject, htmlBody, textBody)
	if err != nil {
		log.Fatalf("hermex-admin: preview-system-email-template: %v", err)
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: preview-system-email-template: %v", err)
	}
	outln(string(raw))
}
