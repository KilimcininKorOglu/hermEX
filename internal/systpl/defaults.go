package systpl

import (
	"time"

	"hermex/internal/directory"
)

const htmlLayoutStart = `<!DOCTYPE html>
<html lang="en">
<body style="margin:0;padding:24px;background:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#1e293b;">
<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">
<tr><td style="padding:20px 24px;background:{{.Branding.PrimaryColor}};color:#ffffff;">
{{if .Branding.LogoURL}}<img src="{{.Branding.LogoURL}}" alt="{{.Branding.AppName}}" style="max-height:32px;vertical-align:middle;margin-right:10px;">{{end}}
<strong style="font-size:18px;vertical-align:middle;">{{.Branding.AppName}}</strong>
</td></tr>
<tr><td style="padding:24px;font-size:14px;line-height:1.6;color:#1e293b;">
`

const htmlLayoutStartTR = `<!DOCTYPE html>
<html lang="tr">
<body style="margin:0;padding:24px;background:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#1e293b;">
<table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">
<tr><td style="padding:20px 24px;background:{{.Branding.PrimaryColor}};color:#ffffff;">
{{if .Branding.LogoURL}}<img src="{{.Branding.LogoURL}}" alt="{{.Branding.AppName}}" style="max-height:32px;vertical-align:middle;margin-right:10px;">{{end}}
<strong style="font-size:18px;vertical-align:middle;">{{.Branding.AppName}}</strong>
</td></tr>
<tr><td style="padding:24px;font-size:14px;line-height:1.6;color:#1e293b;">
`

const htmlLayoutEnd = `
</td></tr>
<tr><td style="padding:16px 24px;background:#f1f5f9;font-size:12px;color:#64748b;border-top:1px solid #e2e8f0;">
<div>{{.Branding.FooterText}}</div>
{{if .Branding.LegalNotice}}<div style="margin-top:4px;">{{.Branding.LegalNotice}}</div>{{end}}
<div style="margin-top:6px;">
{{if .Branding.PrivacyURL}}<a href="{{.Branding.PrivacyURL}}" style="color:{{.Branding.AccentColor}};margin-right:12px;">Privacy</a>{{end}}
{{if .Branding.TermsURL}}<a href="{{.Branding.TermsURL}}" style="color:{{.Branding.AccentColor}};margin-right:12px;">Terms</a>{{end}}
{{if .Branding.SupportURL}}<a href="{{.Branding.SupportURL}}" style="color:{{.Branding.AccentColor}};">Support</a>{{end}}
</div>
</td></tr>
</table>
</body>
</html>`

// DefaultTemplate returns the built-in responsive HTML/text template set for kind.
func DefaultTemplate(kind string) TemplateSet {
	switch kind {
	case directory.SystemTemplateOOF:
		return TemplateSet{
			Kind:    kind,
			Enabled: true,
			Subject: `{{.Subject}}`,
			HTML:    htmlLayoutStart + `<h2 style="margin:0 0 12px;font-size:18px;">Automatic Reply</h2><p style="margin:0;">{{nl2br .OOFMessage}}</p>` + htmlLayoutEnd,
			Text:    "{{.OOFMessage}}\n\n-- \n{{.Branding.FooterText}}",
		}
	case directory.SystemTemplateQuarantine:
		return TemplateSet{
			Kind:    kind,
			Enabled: true,
			Subject: `Quarantine summary: {{.Count}} new message(s)`,
			HTML: htmlLayoutStart +
				`<h2 style="margin:0 0 12px;font-size:18px;">Quarantine Summary</h2>` +
				`<p>{{.Count}} message(s) were filed to your Junk folder as suspected spam.</p>` +
				`<table role="presentation" cellpadding="6" cellspacing="0" width="100%" style="border-collapse:collapse;margin:16px 0;font-size:13px;">` +
				`{{range .Items}}<tr><td style="border-bottom:1px solid #e2e8f0;"><strong>{{.Subject}}</strong><br><span style="color:#64748b;">{{.Sender}} | {{.Date}}</span></td>` +
				`<td style="border-bottom:1px solid #e2e8f0;text-align:right;white-space:nowrap;"><a href="{{.ReleaseURL}}" style="color:{{$.Branding.AccentColor}};">Release</a></td></tr>{{end}}` +
				`</table><p style="font-size:12px;color:#64748b;">Release links expire on {{.ExpiryDate}}.</p>` + htmlLayoutEnd,
			Text: "{{.Count}} message(s) were filed to your Junk folder as suspected spam.\n\n{{range .Items}}- {{.Subject}} | {{.Sender}} | {{.Date}}\n  Release: {{.ReleaseURL}}\n\n{{end}}Links expire on {{.ExpiryDate}}.\n",
		}
	case directory.SystemTemplateWelcome:
		return TemplateSet{
			Kind:    kind,
			Enabled: true,
			Subject: `Welcome to {{.Branding.AppName}}`,
			HTML: htmlLayoutStart +
				`<h2 style="margin:0 0 12px;font-size:18px;">Welcome, {{.UserName}}</h2>` +
				`<p>Your mailbox <strong>{{.UserEmail}}</strong> is ready.</p>` +
				`{{if .WebmailURL}}<p><a href="{{.WebmailURL}}" style="display:inline-block;padding:10px 16px;background:{{.Branding.PrimaryColor}};color:#ffffff;text-decoration:none;border-radius:6px;">Open Webmail</a></p>{{end}}` +
				`<p style="color:#64748b;font-size:13px;">If you did not expect this account, contact your administrator.</p>` + htmlLayoutEnd,
			Text: "Welcome, {{.UserName}}!\n\nYour mailbox {{.UserEmail}} is ready.\n{{if .WebmailURL}}Webmail: {{.WebmailURL}}\n{{end}}\n-- \n{{.Branding.FooterText}}\n",
		}
	case directory.SystemTemplateQuotaWarn:
		return TemplateSet{
			Kind:    kind,
			Enabled: true,
			Subject: `Mailbox storage warning ({{.Percent}}% used)`,
			HTML: htmlLayoutStart +
				`<h2 style="margin:0 0 12px;font-size:18px;">Mailbox Storage Warning</h2>` +
				`<p>Hello {{.UserName}}, your mailbox <strong>{{.UserEmail}}</strong> has reached <strong>{{.Percent}}%</strong> of its {{.QuotaKind}} quota.</p>` +
				`<p>Usage: <strong>{{.UsedDisplay}}</strong> of <strong>{{.LimitDisplay}}</strong> (warning threshold: {{.ThresholdPercent}}%, level: {{.Severity}}).</p>` +
				`<p>Please archive or clean up older messages and large attachments to avoid delivery interruption.</p>` +
				`{{if .StorageURL}}<p><a href="{{.StorageURL}}" style="display:inline-block;padding:10px 16px;background:{{.Branding.PrimaryColor}};color:#ffffff;text-decoration:none;border-radius:6px;">Open Storage Assistant</a></p>` +
				`{{else if .WebmailURL}}<p><a href="{{.WebmailURL}}" style="display:inline-block;padding:10px 16px;background:{{.Branding.PrimaryColor}};color:#ffffff;text-decoration:none;border-radius:6px;">Manage Mailbox</a></p>{{end}}` + htmlLayoutEnd,
			Text: "Hello {{.UserName}},\n\nYour mailbox {{.UserEmail}} is at {{.Percent}}% of its {{.QuotaKind}} quota ({{.UsedDisplay}} / {{.LimitDisplay}}, threshold {{.ThresholdPercent}}%, level {{.Severity}}).\nPlease archive or delete older messages and large attachments.\n{{if .StorageURL}}Storage Assistant: {{.StorageURL}}\n{{else if .WebmailURL}}Webmail: {{.WebmailURL}}\n{{end}}",
		}
	case directory.SystemTemplateSecurityAlert:
		return DefaultTemplateForLang(kind, "en")
	default:
		return TemplateSet{Kind: kind, Enabled: false}
	}
}

// DefaultTemplateForLang returns the built-in template set localized for lang ("tr" or "en").
func DefaultTemplateForLang(kind, lang string) TemplateSet {
	if kind != directory.SystemTemplateSecurityAlert {
		return DefaultTemplate(kind)
	}
	if lang == "tr" {
		return securityAlertTemplateTR()
	}
	return securityAlertTemplateEN()
}

func securityAlertTemplateTR() TemplateSet {
	return TemplateSet{
		Kind:    directory.SystemTemplateSecurityAlert,
		Enabled: true,
		Subject: `Güvenlik uyarısı: {{.Protocol}} üzerinden {{.Reason}}`,
		HTML: htmlLayoutStartTR +
			`<h2 style="margin:0 0 12px;font-size:18px;">Hesabınızda güvenlik uyarısı</h2>` +
			`<p style="margin:0 0 16px;">Hesabınızda (<strong>{{.UserEmail}}</strong>) aşağıdaki giriş işlemi güvenlik uyarısı oluşturdu:</p>` +
			`<table role="presentation" cellpadding="6" cellspacing="0" width="100%" style="border-collapse:collapse;margin:0 0 16px;font-size:13px;">` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;width:150px;">Neden</td><td style="border-bottom:1px solid #e2e8f0;"><strong>{{.Reason}}</strong></td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Uygulama / Protokol</td><td style="border-bottom:1px solid #e2e8f0;">{{.Protocol}}</td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Giriş Yöntemi</td><td style="border-bottom:1px solid #e2e8f0;">{{.AuthMethod}}</td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">IP Adresi</td><td style="border-bottom:1px solid #e2e8f0;">{{.ClientIP}}</td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Konum</td><td style="border-bottom:1px solid #e2e8f0;">{{.Location}}</td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Cihaz</td><td style="border-bottom:1px solid #e2e8f0;">{{.Device}}</td></tr>` +
			`{{if .UserAgent}}<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">İstemci Bilgisi</td><td style="border-bottom:1px solid #e2e8f0;word-break:break-word;">{{.UserAgent}}</td></tr>{{end}}` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Tarih / Saat</td><td style="border-bottom:1px solid #e2e8f0;">{{.TimeLocal}} ({{.TimeUTC}})</td></tr>` +
			`</table>` +
			`<p style="margin:0 0 16px;">Bu işlemi siz yapmadıysanız hemen şifrenizi değiştirin ve tüm oturumları ile token'ları sonlandırın.</p>` +
			`{{if .SecurityURL}}<p style="margin:0;"><a href="{{.SecurityURL}}" style="display:inline-block;padding:10px 16px;background:{{.Branding.PrimaryColor}};color:#ffffff;text-decoration:none;border-radius:6px;">Güvenlik Merkezini Aç</a></p>{{else}}<p style="margin:0;color:#64748b;font-size:13px;">Webmail &gt; Ayarlar &gt; Güvenlik Merkezi</p>{{end}}` + htmlLayoutEnd,
		Text: "Hesabınızda ({{.UserEmail}}) aşağıdaki giriş işlemi güvenlik uyarısı oluşturdu:\n\n" +
			"Neden: {{.Reason}}\n" +
			"Uygulama / Protokol: {{.Protocol}}\n" +
			"Giriş Yöntemi: {{.AuthMethod}}\n" +
			"IP Adresi: {{.ClientIP}}\n" +
			"Konum: {{.Location}}\n" +
			"Cihaz: {{.Device}}\n" +
			"{{if .UserAgent}}İstemci Bilgisi: {{.UserAgent}}\n{{end}}" +
			"Tarih / Saat: {{.TimeLocal}} ({{.TimeUTC}})\n\n" +
			"Bu işlemi siz yapmadıysanız hemen şifrenizi değiştirin ve tüm oturumları ile token'ları sonlandırın.\n" +
			"{{if .SecurityURL}}Güvenlik Merkezi: {{.SecurityURL}}\n{{else}}Webmail > Ayarlar > Güvenlik Merkezi\n{{end}}",
	}
}

func securityAlertTemplateEN() TemplateSet {
	return TemplateSet{
		Kind:    directory.SystemTemplateSecurityAlert,
		Enabled: true,
		Subject: `Security alert: {{.Reason}} via {{.Protocol}}`,
		HTML: htmlLayoutStart +
			`<h2 style="margin:0 0 12px;font-size:18px;">Security alert on your account</h2>` +
			`<p style="margin:0 0 16px;">A sign-in event on <strong>{{.UserEmail}}</strong> triggered a security alert:</p>` +
			`<table role="presentation" cellpadding="6" cellspacing="0" width="100%" style="border-collapse:collapse;margin:0 0 16px;font-size:13px;">` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;width:150px;">Reason</td><td style="border-bottom:1px solid #e2e8f0;"><strong>{{.Reason}}</strong></td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Protocol</td><td style="border-bottom:1px solid #e2e8f0;">{{.Protocol}}</td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Sign-in method</td><td style="border-bottom:1px solid #e2e8f0;">{{.AuthMethod}}</td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">IP address</td><td style="border-bottom:1px solid #e2e8f0;">{{.ClientIP}}</td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Location</td><td style="border-bottom:1px solid #e2e8f0;">{{.Location}}</td></tr>` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Device</td><td style="border-bottom:1px solid #e2e8f0;">{{.Device}}</td></tr>` +
			`{{if .UserAgent}}<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Client details</td><td style="border-bottom:1px solid #e2e8f0;word-break:break-word;">{{.UserAgent}}</td></tr>{{end}}` +
			`<tr><td style="border-bottom:1px solid #e2e8f0;color:#64748b;">Time</td><td style="border-bottom:1px solid #e2e8f0;">{{.TimeLocal}} ({{.TimeUTC}})</td></tr>` +
			`</table>` +
			`<p style="margin:0 0 16px;">If this was not you, change your password immediately and revoke all sessions and tokens.</p>` +
			`{{if .SecurityURL}}<p style="margin:0;"><a href="{{.SecurityURL}}" style="display:inline-block;padding:10px 16px;background:{{.Branding.PrimaryColor}};color:#ffffff;text-decoration:none;border-radius:6px;">Open Security Center</a></p>{{else}}<p style="margin:0;color:#64748b;font-size:13px;">Webmail &gt; Settings &gt; Security Center</p>{{end}}` + htmlLayoutEnd,
		Text: "A sign-in event on {{.UserEmail}} triggered a security alert:\n\n" +
			"Reason: {{.Reason}}\n" +
			"Protocol: {{.Protocol}}\n" +
			"Sign-in method: {{.AuthMethod}}\n" +
			"IP address: {{.ClientIP}}\n" +
			"Location: {{.Location}}\n" +
			"Device: {{.Device}}\n" +
			"{{if .UserAgent}}Client details: {{.UserAgent}}\n{{end}}" +
			"Time: {{.TimeLocal}} ({{.TimeUTC}})\n\n" +
			"If this was not you, change your password immediately and revoke all sessions and tokens.\n" +
			"{{if .SecurityURL}}Security Center: {{.SecurityURL}}\n{{else}}Webmail > Settings > Security Center\n{{end}}",
	}
}

// SampleData returns deterministic preview and dry-run validation data for kind.
func SampleData(kind string) TemplateData {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	return TemplateData{
		Branding: BrandingData{
			AppName:      "hermEX",
			PrimaryColor: "#4f46e5",
			AccentColor:  "#4338ca",
			FooterText:   "hermEX Mail",
			PrivacyURL:   "https://example.com/privacy",
			TermsURL:     "https://example.com/terms",
			SupportURL:   "https://example.com/support",
			LegalNotice:  "Sample legal notice",
		},
		UserName:         "Alice Kaya",
		UserEmail:        "alice@example.com",
		Domain:           "example.com",
		WebmailURL:       "https://mail.example.com",
		StorageURL:       "https://mail.example.com/storage",
		Severity:         "warning",
		Subject:          "Automatic reply: Project sync",
		OOFMessage:       "I am out of office until Monday.\nPlease contact support for urgent issues.",
		OriginalSubject:  "Project sync",
		SenderEmail:      "bob@example.com",
		Count:            1,
		ExpiryDate:       now.Add(7 * 24 * time.Hour).Format(dateLayout),
		Items:            []QuarantineItem{{Subject: "Sample quarantined message", Sender: "sender@example.org", Date: now.Format(dateLayout), ReleaseURL: "https://mail.example.com/quarantine/release?t=sample"}},
		UsedDisplay:      "850 MiB",
		LimitDisplay:     "1000 MiB",
		Percent:          85,
		ThresholdPercent: 85,
		QuotaKind:        "warning",
		Date:             now.Format(dateLayout),
		Protocol:         "ActiveSync (EAS)",
		AuthMethod:       "Password",
		ClientIP:         "198.51.100.42",
		Location:         "Unknown location (external IP)",
		Device:           "Outlook on Android",
		UserAgent:        "Outlook-iOS-Android/1.0",
		Reason:           "Sign-in from a new device",
		TimeLocal:        "2026-12-20 13:00:00 +03",
		TimeUTC:          "2026-12-20 10:00:00 UTC",
		SecurityURL:      "https://mail.example.com/settings",
	}
}
