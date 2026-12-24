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
	ResolveSystemEmailTemplate(domain, kind, lang string) (directory.SystemEmailTemplate, bool, error)
}

type domainDefaultsDirectory interface {
	ListDomains() ([]directory.DomainInfo, error)
	EffectiveUserDefaults(domainID int64) (directory.ResolvedUserDefaults, error)
}

// ResolveRecipientLang returns the recipient's preferred template language ("tr" or "en")
// using user preferences, then domain create defaults, falling back to "en".
func ResolveRecipientLang(dir any, email string) string {
	if ps, ok := dir.(directory.UserPrefsStore); ok {
		if prefs, found, err := ps.GetUserPrefs(email); err == nil && found {
			if raw := strings.TrimSpace(prefs.Lang); raw != "" {
				return normalizeAlertLang(raw)
			}
		}
	}
	if dd, ok := dir.(domainDefaultsDirectory); ok {
		if raw := lookupDomainDefaultLang(dd, directory.AddressDomain(email)); raw != "" {
			return normalizeAlertLang(raw)
		}
	}
	return directory.SystemTemplateLangEN
}

func lookupDomainDefaultLang(dd domainDefaultsDirectory, dom string) string {
	if dom == "" {
		return ""
	}
	domains, err := dd.ListDomains()
	if err != nil {
		return ""
	}
	for i := range domains {
		if strings.EqualFold(domains[i].Name, dom) {
			if rd, dErr := dd.EffectiveUserDefaults(domains[i].ID); dErr == nil {
				return strings.TrimSpace(rd.Lang)
			}
			return ""
		}
	}
	return ""
}

// ResolveForDomain loads effective branding and resolved template set for a domain, kind, and language.
func ResolveForDomain(dir TemplateDirectory, domain, kind, lang string) (BrandingData, TemplateSet, error) {
	normLang := normalizeAlertLang(lang)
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
		t, hasTpl, tErr := dir.ResolveSystemEmailTemplate(domain, kind, normLang)
		if tErr != nil {
			return BrandingData{}, TemplateSet{}, tErr
		}
		tpl = t
		foundTpl = hasTpl
	}
	return FromDirectoryBranding(brand), ResolveTemplateSetForLang(kind, normLang, tpl, foundTpl), nil
}

// RenderOOF renders an out-of-office auto-reply using domain branding and template override.
func RenderOOF(dir TemplateDirectory, selfAddr, sender, subject, body string, when time.Time) (RenderedEmail, bool, error) {
	dom := addrDomain(selfAddr)
	lang := ResolveRecipientLang(dir, selfAddr)
	brand, set, err := ResolveForDomain(dir, dom, directory.SystemTemplateOOF, lang)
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
	lang := ResolveRecipientLang(dir, email)
	brand, set, err := ResolveForDomain(dir, dom, directory.SystemTemplateQuarantine, lang)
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
	lang := ResolveRecipientLang(dir, userEmail)
	brand, set, err := ResolveForDomain(dir, dom, directory.SystemTemplateWelcome, lang)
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
	lang := ResolveRecipientLang(dir, userEmail)
	brand, set, err := ResolveForDomain(dir, dom, directory.SystemTemplateQuotaWarn, lang)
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
	severity := quotaSeverity(thresholdPct)
	data := TemplateData{
		Branding:         brand,
		UserName:         userName,
		UserEmail:        userEmail,
		Domain:           dom,
		WebmailURL:       base,
		StorageURL:       storageURL,
		Severity:         formatSeverityLabel(severity, lang),
		UsedDisplay:      formatBytes(usedBytes),
		LimitDisplay:     formatBytes(limitBytes),
		Percent:          pct,
		ThresholdPercent: thresholdPct,
		QuotaKind:        formatQuotaKindLabel(quotaKind, lang),
		Date:             when.UTC().Format(dateLayout),
	}
	out, err := Render(set, data)
	return out, err == nil, err
}

func quotaSeverity(thresholdPct int) string {
	if thresholdPct >= 95 {
		return "critical"
	}
	if thresholdPct >= 90 {
		return "high"
	}
	return "warning"
}

func formatSeverityLabel(severity, lang string) string {
	if lang != directory.SystemTemplateLangTR {
		return severity
	}
	switch severity {
	case "critical":
		return "kritik"
	case "high":
		return "yüksek"
	default:
		return "uyarı"
	}
}

func formatQuotaKindLabel(kind, lang string) string {
	if lang != directory.SystemTemplateLangTR {
		return kind
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "receive":
		return "alım"
	case "warning", "":
		return "uyarı"
	default:
		return kind
	}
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
	lang := in.Lang
	if strings.TrimSpace(lang) == "" {
		lang = ResolveRecipientLang(dir, in.UserEmail)
	}
	lang = normalizeAlertLang(lang)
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
		t, hasTpl, tErr := dir.ResolveSystemEmailTemplate(dom, directory.SystemTemplateSecurityAlert, lang)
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

// Preview renders sample output using branding, language defaults, and optional unsaved template text.
func Preview(dir TemplateDirectory, domain, kind, lang, subjectTpl, htmlTpl, textTpl string) (RenderedEmail, error) {
	if !directory.IsValidSystemTemplateLang(lang) {
		return RenderedEmail{}, fmt.Errorf("%w: unsupported language %q", ErrUnsafeTemplate, lang)
	}
	renderLang := directory.SystemTemplateLangEN
	if strings.EqualFold(strings.TrimSpace(lang), directory.SystemTemplateLangTR) {
		renderLang = directory.SystemTemplateLangTR
	}
	brand, _, err := ResolveForDomain(dir, domain, kind, renderLang)
	if err != nil {
		return RenderedEmail{}, err
	}
	if err := ValidateTemplateForLang(kind, lang, subjectTpl, htmlTpl, textTpl); err != nil {
		return RenderedEmail{}, err
	}
	set := effectiveTemplateSetForLang(kind, renderLang, subjectTpl, htmlTpl, textTpl)
	data := SampleDataForLang(kind, renderLang)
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
