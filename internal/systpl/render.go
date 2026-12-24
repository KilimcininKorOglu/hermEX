package systpl

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
)

// TemplateDirectory is the narrow directory surface needed to resolve branding and templates.
type TemplateDirectory interface {
	GetEffectiveDomainBranding(domain string) (directory.DomainBranding, bool, error)
	ResolveSystemEmailTemplate(domain, kind string) (directory.SystemEmailTemplate, bool, error)
}

// ResolveForDomain loads effective branding and resolved template set for a domain and kind.
func ResolveForDomain(dir TemplateDirectory, domain, kind string) (BrandingData, TemplateSet, error) {
	var brand directory.DomainBranding
	var tpl directory.SystemEmailTemplate
	var foundTpl bool
	if dir != nil {
		b, hasBrand, bErr := dir.GetEffectiveDomainBranding(domain)
		if bErr != nil {
			return BrandingData{}, TemplateSet{}, bErr
		}
		if hasBrand {
			brand = b
		}
		t, hasTpl, tErr := dir.ResolveSystemEmailTemplate(domain, kind)
		if tErr != nil {
			return BrandingData{}, TemplateSet{}, tErr
		}
		tpl = t
		foundTpl = hasTpl
	}
	return FromDirectoryBranding(brand), ResolveTemplateSet(kind, tpl, foundTpl), nil
}

// RenderOOF renders an out-of-office auto-reply using domain branding and template override.
func RenderOOF(dir TemplateDirectory, selfAddr, sender, subject, body string, when time.Time) (RenderedEmail, bool, error) {
	dom := addrDomain(selfAddr)
	brand, set, err := ResolveForDomain(dir, dom, directory.SystemTemplateOOF)
	if err != nil {
		return RenderedEmail{}, false, err
	}
	if !set.Enabled {
		return RenderedEmail{}, false, nil
	}
	data := TemplateData{
		Branding:        brand,
		UserEmail:       selfAddr,
		Domain:          dom,
		Subject:         subject,
		OriginalSubject: subject,
		OOFMessage:      body,
		SenderEmail:     sender,
		Date:            when.UTC().Format(dateLayout),
	}
	out, err := Render(set, data)
	return out, err == nil, err
}

// RenderQuarantine renders the quarantine summary digest email.
func RenderQuarantine(dir TemplateDirectory, email string, items []QuarantineItem, expiry, when time.Time, baseURL string) (RenderedEmail, bool, error) {
	dom := addrDomain(email)
	brand, set, err := ResolveForDomain(dir, dom, directory.SystemTemplateQuarantine)
	if err != nil {
		return RenderedEmail{}, false, err
	}
	if !set.Enabled {
		return RenderedEmail{}, false, nil
	}
	data := TemplateData{
		Branding:   brand,
		UserEmail:  email,
		Domain:     dom,
		WebmailURL: strings.TrimRight(baseURL, "/"),
		Count:      len(items),
		ExpiryDate: expiry.UTC().Format(dateLayout),
		Items:      items,
		Date:       when.UTC().Format(dateLayout),
	}
	out, err := Render(set, data)
	return out, err == nil, err
}

// RenderWelcome renders a welcome message for a newly provisioned mailbox.
func RenderWelcome(dir TemplateDirectory, userEmail, userName, webmailURL string, when time.Time) (RenderedEmail, bool, error) {
	dom := addrDomain(userEmail)
	brand, set, err := ResolveForDomain(dir, dom, directory.SystemTemplateWelcome)
	if err != nil {
		return RenderedEmail{}, false, err
	}
	if !set.Enabled {
		return RenderedEmail{}, false, nil
	}
	if strings.TrimSpace(userName) == "" {
		userName = userEmail
	}
	data := TemplateData{
		Branding:   brand,
		UserName:   userName,
		UserEmail:  userEmail,
		Domain:     dom,
		WebmailURL: strings.TrimRight(webmailURL, "/"),
		Date:       when.UTC().Format(dateLayout),
	}
	out, err := Render(set, data)
	return out, err == nil, err
}

// RenderQuotaWarning renders a mailbox quota warning email.
func RenderQuotaWarning(dir TemplateDirectory, userEmail, userName, webmailURL, quotaKind string, usedBytes, limitBytes int64, pct, thresholdPct int, when time.Time) (RenderedEmail, bool, error) {
	dom := addrDomain(userEmail)
	brand, set, err := ResolveForDomain(dir, dom, directory.SystemTemplateQuotaWarn)
	if err != nil {
		return RenderedEmail{}, false, err
	}
	if !set.Enabled {
		return RenderedEmail{}, false, nil
	}
	if strings.TrimSpace(userName) == "" {
		userName = userEmail
	}
	base := strings.TrimRight(webmailURL, "/")
	storageURL := ""
	if base != "" {
		storageURL = base + "/storage"
	}
	severity := "warning"
	if thresholdPct >= 95 {
		severity = "critical"
	} else if thresholdPct >= 90 {
		severity = "high"
	}
	data := TemplateData{
		Branding:         brand,
		UserName:         userName,
		UserEmail:        userEmail,
		Domain:           dom,
		WebmailURL:       base,
		StorageURL:       storageURL,
		Severity:         severity,
		UsedDisplay:      formatBytes(usedBytes),
		LimitDisplay:     formatBytes(limitBytes),
		Percent:          pct,
		ThresholdPercent: thresholdPct,
		QuotaKind:        quotaKind,
		Date:             when.UTC().Format(dateLayout),
	}
	out, err := Render(set, data)
	return out, err == nil, err
}

// SecurityAlertInput carries the event fields rendered into a localized security alert email.
type SecurityAlertInput struct {
	UserEmail  string
	Protocol   string
	AuthMethod string
	ClientIP   string
	Location   string
	Device     string
	UserAgent  string
	Reason     string
	EventTime  time.Time
	BaseURL    string
	Lang       string
	Timezone   string
}

// RenderSecurityAlert renders a branded, localized security alert email using
// domain overrides when present or the built-in TR/EN defaults otherwise.
func RenderSecurityAlert(dir TemplateDirectory, in SecurityAlertInput) (RenderedEmail, bool, error) {
	dom := addrDomain(in.UserEmail)
	lang := normalizeAlertLang(in.Lang)
	brand, set, err := resolveSecurityAlertTemplate(dir, dom, lang)
	if err != nil {
		return RenderedEmail{}, false, err
	}
	if !set.Enabled {
		return RenderedEmail{}, false, nil
	}
	secURL := securitySettingsURL(in.BaseURL)
	timeLocal, timeUTC := formatAlertTimes(in.EventTime, lang, in.Timezone)
	data := TemplateData{
		Branding:    brand,
		UserEmail:   in.UserEmail,
		Domain:      dom,
		WebmailURL:  strings.TrimRight(strings.TrimSpace(in.BaseURL), "/"),
		SecurityURL: secURL,
		Protocol:    formatProtocolLabel(in.Protocol),
		AuthMethod:  formatAuthMethodLabel(in.AuthMethod, lang),
		ClientIP:    in.ClientIP,
		Location:    formatLocationLabel(in.Location, lang),
		Device:      formatDeviceLabel(in.Device, in.UserAgent, lang),
		UserAgent:   strings.TrimSpace(in.UserAgent),
		Reason:      formatAlertReasonLabel(in.Reason, lang),
		TimeLocal:   timeLocal,
		TimeUTC:     timeUTC,
		Date:        in.EventTime.UTC().Format(dateLayout),
	}
	out, err := Render(set, data)
	return out, err == nil, err
}

func resolveSecurityAlertTemplate(dir TemplateDirectory, dom, lang string) (BrandingData, TemplateSet, error) {
	var brand directory.DomainBranding
	var tpl directory.SystemEmailTemplate
	var foundTpl bool
	if dir != nil {
		b, hasBrand, bErr := dir.GetEffectiveDomainBranding(dom)
		if bErr != nil {
			return BrandingData{}, TemplateSet{}, bErr
		}
		if hasBrand {
			brand = b
		}
		t, hasTpl, tErr := dir.ResolveSystemEmailTemplate(dom, directory.SystemTemplateSecurityAlert)
		if tErr != nil {
			return BrandingData{}, TemplateSet{}, tErr
		}
		tpl = t
		foundTpl = hasTpl
	}
	def := DefaultTemplateForLang(directory.SystemTemplateSecurityAlert, lang)
	if !foundTpl {
		return FromDirectoryBranding(brand), def, nil
	}
	def.Enabled = tpl.Enabled
	if strings.TrimSpace(tpl.SubjectTemplate) != "" {
		def.Subject = tpl.SubjectTemplate
	}
	if strings.TrimSpace(tpl.HTMLTemplate) != "" {
		def.HTML = tpl.HTMLTemplate
	}
	if strings.TrimSpace(tpl.TextTemplate) != "" {
		def.Text = tpl.TextTemplate
	}
	return FromDirectoryBranding(brand), def, nil
}

func normalizeAlertLang(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "tr") {
		return "tr"
	}
	return "en"
}

func securitySettingsURL(baseURL string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ""
	}
	return base + "/settings"
}

func formatAlertTimes(t time.Time, lang, tz string) (localStr, utcStr string) {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	utc := t.UTC()
	utcStr = utc.Format("2006-01-02 15:04:05 UTC")
	zoneName := strings.TrimSpace(tz)
	if zoneName == "" && lang == "tr" {
		zoneName = "Europe/Istanbul"
	}
	if zoneName != "" {
		if loc, err := time.LoadLocation(zoneName); err == nil {
			if lang == "tr" {
				return utc.In(loc).Format("02.01.2006 15:04:05 MST"), utcStr
			}
			return utc.In(loc).Format("2006-01-02 15:04:05 MST"), utcStr
		}
	}
	if lang == "tr" {
		return utc.Format("02.01.2006 15:04:05 UTC"), utcStr
	}
	return utcStr, utcStr
}

var protocolDisplayLabels = map[string]string{
	"eas":     "ActiveSync (EAS)",
	"ews":     "EWS",
	"mapi":    "MAPI / Outlook",
	"dav":     "CalDAV / CardDAV",
	"jmap":    "JMAP",
	"imap":    "IMAP",
	"pop3":    "POP3",
	"smtp":    "SMTP",
	"sieve":   "Sieve",
	"webmail": "Webmail",
	"admin":   "Admin Panel",
}

func formatProtocolLabel(proto string) string {
	key := strings.ToLower(strings.TrimSpace(proto))
	if label, ok := protocolDisplayLabels[key]; ok {
		return label
	}
	return strings.ToUpper(key)
}

func formatAuthMethodLabel(method, lang string) string {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "password", "":
		if lang == "tr" {
			return "Şifre"
		}
		return "Password"
	case "oauth2":
		return "OAuth 2.0"
	case "passkey", "webauthn":
		return "Passkey"
	case "sso":
		return "SSO"
	default:
		return strings.TrimSpace(method)
	}
}

func formatLocationLabel(loc, lang string) string {
	s := strings.TrimSpace(loc)
	switch strings.ToLower(s) {
	case "", "public":
		if lang == "tr" {
			return "Konum bilinmiyor (harici IP)"
		}
		return "Unknown location (external IP)"
	case "private":
		if lang == "tr" {
			return "Özel ağ / dahili IP"
		}
		return "Private network"
	case "loopback":
		if lang == "tr" {
			return "Yerel sunucu"
		}
		return "Local server"
	default:
		return s
	}
}

func formatDeviceLabel(dev, ua, lang string) string {
	s := strings.TrimSpace(dev)
	if s != "" && !strings.EqualFold(s, "client") {
		return s
	}
	if strings.Contains(strings.ToLower(ua), "curl/") {
		return "curl"
	}
	if lang == "tr" {
		return "Bilinmeyen istemci"
	}
	return "Unknown client"
}

func formatAlertReasonLabel(reason, lang string) string {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "new_device":
		if lang == "tr" {
			return "Yeni cihazdan giriş"
		}
		return "Sign-in from a new device"
	case "after_failures":
		if lang == "tr" {
			return "Başarısız denemelerden sonra giriş"
		}
		return "Sign-in after failed attempts"
	case "new_device_after_failures":
		if lang == "tr" {
			return "Yeni cihazdan ve başarısız denemelerden sonra giriş"
		}
		return "Sign-in from a new device after failed attempts"
	default:
		return strings.TrimSpace(reason)
	}
}

// Preview renders sample output using branding and optional unsaved template text.
func Preview(dir TemplateDirectory, domain, kind, subjectTpl, htmlTpl, textTpl string) (RenderedEmail, error) {
	brand, _, err := ResolveForDomain(dir, domain, kind)
	if err != nil {
		return RenderedEmail{}, err
	}
	if err := ValidateTemplate(kind, subjectTpl, htmlTpl, textTpl); err != nil {
		return RenderedEmail{}, err
	}
	set := effectiveTemplateSet(kind, subjectTpl, htmlTpl, textTpl)
	data := SampleData(kind)
	data.Branding = brand
	if strings.TrimSpace(domain) != "" {
		data.Domain = domain
		data.UserEmail = "alice@" + domain
	}
	return Render(set, data)
}

func formatBytes(b int64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
