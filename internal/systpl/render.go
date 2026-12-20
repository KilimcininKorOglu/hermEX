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
