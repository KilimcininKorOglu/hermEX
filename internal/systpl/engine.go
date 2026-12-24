package systpl

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	htmltpl "html/template"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	texttpl "text/template"
	"time"

	"hermex/internal/directory"
)

const dateLayout = "Mon, 02 Jan 2006 15:04:05 -0700"

// ErrUnsafeTemplate reports a template that contains disallowed active HTML or invalid syntax.
var ErrUnsafeTemplate = errors.New("systpl: unsafe or invalid template")

var (
	dangerousTagRe   = regexp.MustCompile(`(?is)<\s*(script|iframe|object|embed|form|applet|meta|base|link)\b`)
	eventAttrRe      = regexp.MustCompile(`(?is)<[^>]*\bon[a-z]+\s*=`)
	dangerousProtoRe = regexp.MustCompile(`(?is)(?:href|src|action|xlink:href)\s*=\s*["']?\s*(?:javascript:|vbscript:|data:text/html)`)
)

// BrandingData exposes safe white-label fields to system email templates.
type BrandingData struct {
	AppName      string
	LogoURL      string
	PrimaryColor string
	AccentColor  string
	FooterText   string
	PrivacyURL   string
	TermsURL     string
	SupportURL   string
	LegalNotice  string
}

// QuarantineItem describes one quarantined message in a digest summary.
type QuarantineItem struct {
	Subject    string
	Sender     string
	Date       string
	ReleaseURL string
}

// TemplateData holds the complete typed data model passed to template rendering.
type TemplateData struct {
	Branding         BrandingData
	UserName         string
	UserEmail        string
	Domain           string
	WebmailURL       string
	StorageURL       string
	Severity         string
	Subject          string
	OOFMessage       string
	OriginalSubject  string
	SenderEmail      string
	Count            int
	ExpiryDate       string
	Items            []QuarantineItem
	UsedDisplay      string
	LimitDisplay     string
	Percent          int
	ThresholdPercent int
	QuotaKind        string
	Date             string
	Protocol         string
	AuthMethod       string
	ClientIP         string
	Location         string
	Device           string
	UserAgent        string
	Reason           string
	TimeLocal        string
	TimeUTC          string
	SecurityURL      string
}

// RenderedEmail is the compiled subject, HTML, and plain-text output.
type RenderedEmail struct {
	Subject string
	HTML    string
	Text    string
}

// TemplateSet pairs a resolved override with safe defaults for one kind.
type TemplateSet struct {
	Kind    string
	Enabled bool
	Subject string
	HTML    string
	Text    string
}

// FromDirectoryBranding converts directory branding with safe fallback defaults.
func FromDirectoryBranding(b directory.DomainBranding) BrandingData {
	app := strings.TrimSpace(b.AppName)
	if app == "" {
		app = "hermEX"
	}
	primary := sanitizeColor(b.PrimaryColor, "#4f46e5")
	accent := sanitizeColor(b.AccentColor, primary)
	footer := strings.TrimSpace(b.FooterText)
	if footer == "" {
		footer = app
	}
	return BrandingData{
		AppName:      app,
		LogoURL:      sanitizeHTTPSURL(b.LogoURL),
		PrimaryColor: primary,
		AccentColor:  accent,
		FooterText:   footer,
		PrivacyURL:   sanitizeHTTPSURL(b.PrivacyURL),
		TermsURL:     sanitizeHTTPSURL(b.TermsURL),
		SupportURL:   sanitizeHTTPSURL(b.SupportURL),
		LegalNotice:  strings.TrimSpace(b.LegalNotice),
	}
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func sanitizeColor(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	if (len(s) != 4 && len(s) != 7) || s[0] != '#' {
		return fallback
	}
	for i := 1; i < len(s); i++ {
		if !isHexDigit(s[i]) {
			return fallback
		}
	}
	return strings.ToLower(s)
}

func sanitizeHTTPSURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "/api/v1/branding/assets/") {
		return s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ""
	}
	return s
}

func htmlFuncMap() htmltpl.FuncMap {
	return htmltpl.FuncMap{
		"nl2br":      nl2brHTML,
		"upper":      strings.ToUpper,
		"lower":      strings.ToLower,
		"trim":       strings.TrimSpace,
		"formatDate": formatTimestamp,
	}
}

func textFuncMap() texttpl.FuncMap {
	return texttpl.FuncMap{
		"nl2br":      func(s string) string { return s },
		"upper":      strings.ToUpper,
		"lower":      strings.ToLower,
		"trim":       strings.TrimSpace,
		"formatDate": formatTimestamp,
	}
}

func nl2brHTML(s string) htmltpl.HTML {
	escaped := htmltpl.HTMLEscapeString(s)
	escaped = strings.ReplaceAll(escaped, "\r\n", "\n")
	escaped = strings.ReplaceAll(escaped, "\n", "<br>")
	// #nosec G203 -- input is explicitly escaped via HTMLEscapeString before inserting <br> tags.
	return htmltpl.HTML(escaped)
}

func formatTimestamp(ts time.Time) string {
	if ts.IsZero() {
		return ""
	}
	return ts.UTC().Format("2006-01-02 15:04 UTC")
}

// ValidateTemplate rejects dangerous HTML constructs and verifies Go template compilation
// plus dry-run execution against sample data for the given kind.
func ValidateTemplate(kind, subjectTpl, htmlTpl, textTpl string) error {
	return ValidateTemplateForLang(kind, directory.SystemTemplateLangDefault, subjectTpl, htmlTpl, textTpl)
}

// ValidateTemplateForLang validates template syntax, safety, kind, and language code.
func ValidateTemplateForLang(kind, lang, subjectTpl, htmlTpl, textTpl string) error {
	if !directory.IsValidSystemTemplateKind(kind) {
		return fmt.Errorf("%w: unknown kind %q", ErrUnsafeTemplate, kind)
	}
	if !directory.IsValidSystemTemplateLang(lang) {
		return fmt.Errorf("%w: unsupported language %q", ErrUnsafeTemplate, lang)
	}
	if strings.ContainsAny(subjectTpl, "\r\n") {
		return fmt.Errorf("%w: subject must not contain newlines", ErrUnsafeTemplate)
	}
	if err := checkHTMLSafety(htmlTpl); err != nil {
		return err
	}
	renderLang := directory.SystemTemplateLangEN
	if strings.EqualFold(strings.TrimSpace(lang), directory.SystemTemplateLangTR) {
		renderLang = directory.SystemTemplateLangTR
	}
	eff := effectiveTemplateSetForLang(kind, renderLang, subjectTpl, htmlTpl, textTpl)
	_, err := Render(eff, SampleDataForLang(kind, renderLang))
	return err
}

func checkHTMLSafety(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	if dangerousTagRe.MatchString(raw) {
		return fmt.Errorf("%w: disallowed HTML tag", ErrUnsafeTemplate)
	}
	if eventAttrRe.MatchString(raw) {
		return fmt.Errorf("%w: inline event handler attributes are disallowed", ErrUnsafeTemplate)
	}
	if dangerousProtoRe.MatchString(raw) {
		return fmt.Errorf("%w: unsafe URL scheme in HTML attribute", ErrUnsafeTemplate)
	}
	return nil
}

func effectiveTemplateSetForLang(kind, lang, subjectTpl, htmlTpl, textTpl string) TemplateSet {
	def := DefaultTemplateForLang(kind, lang)
	if strings.TrimSpace(subjectTpl) != "" {
		def.Subject = subjectTpl
	}
	if strings.TrimSpace(htmlTpl) != "" {
		def.HTML = htmlTpl
	}
	if strings.TrimSpace(textTpl) != "" {
		def.Text = textTpl
	}
	return def
}

// ResolveTemplateSet merges an optional directory override over English defaults.
func ResolveTemplateSet(kind string, override directory.SystemEmailTemplate, found bool) TemplateSet {
	return ResolveTemplateSetForLang(kind, directory.SystemTemplateLangEN, override, found)
}

// ResolveTemplateSetForLang merges an optional directory override over defaults for lang.
func ResolveTemplateSetForLang(kind, lang string, override directory.SystemEmailTemplate, found bool) TemplateSet {
	def := DefaultTemplateForLang(kind, lang)
	if !found {
		return def
	}
	def.Enabled = override.Enabled
	if strings.TrimSpace(override.SubjectTemplate) != "" {
		def.Subject = override.SubjectTemplate
	}
	if strings.TrimSpace(override.HTMLTemplate) != "" {
		def.HTML = override.HTMLTemplate
	}
	if strings.TrimSpace(override.TextTemplate) != "" {
		def.Text = override.TextTemplate
	}
	return def
}

// Render compiles and executes subject, HTML, and text templates safely.
func Render(set TemplateSet, data TemplateData) (RenderedEmail, error) {
	if err := checkHTMLSafety(set.HTML); err != nil {
		return RenderedEmail{}, err
	}
	subj, err := execTextTemplate("subject", set.Subject, data)
	if err != nil {
		return RenderedEmail{}, err
	}
	subj = sanitizeHeaderText(subj)
	htmlBody, err := execHTMLTemplate("html", set.HTML, data)
	if err != nil {
		return RenderedEmail{}, err
	}
	textBody, err := execTextTemplate("text", set.Text, data)
	if err != nil {
		return RenderedEmail{}, err
	}
	return RenderedEmail{Subject: subj, HTML: htmlBody, Text: textBody}, nil
}

func execTextTemplate(name, src string, data TemplateData) (string, error) {
	t, err := texttpl.New(name).Funcs(textFuncMap()).Option("missingkey=zero").Parse(src)
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrUnsafeTemplate, name, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrUnsafeTemplate, name, err)
	}
	return buf.String(), nil
}

func execHTMLTemplate(name, src string, data TemplateData) (string, error) {
	t, err := htmltpl.New(name).Funcs(htmlFuncMap()).Option("missingkey=zero").Parse(src)
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrUnsafeTemplate, name, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrUnsafeTemplate, name, err)
	}
	return buf.String(), nil
}

func sanitizeHeaderText(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s))
}

// BuildMultipartEmail assembles an RFC 5322 multipart/alternative email carrying
// quoted-printable UTF-8 text/plain and text/html parts.
func BuildMultipartEmail(from, to, subject, textBody, htmlBody, autoSubmitted, inReplyTo string, when time.Time) ([]byte, error) {
	boundary := "hermex_" + randomHex(12)
	var hdr bytes.Buffer
	if err := writeMultipartHeaders(&hdr, boundary, from, to, subject, autoSubmitted, inReplyTo, when); err != nil {
		return nil, err
	}
	if err := writeAltPart(&hdr, boundary, "text/plain; charset=utf-8", textBody); err != nil {
		return nil, err
	}
	if err := writeAltPart(&hdr, boundary, "text/html; charset=utf-8", htmlBody); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(&hdr, "--%s--\r\n", boundary); err != nil {
		return nil, err
	}
	return hdr.Bytes(), nil
}

func writeMultipartHeaders(hdr *bytes.Buffer, boundary, from, to, subject, autoSubmitted, inReplyTo string, when time.Time) error {
	fields := [][2]string{
		{"From", from},
		{"To", to},
		{"Subject", mime.QEncoding.Encode("utf-8", sanitizeHeaderText(subject))},
		{"Date", when.UTC().Format(dateLayout)},
		{"Message-ID", "<" + randomHex(16) + "@" + addrDomain(from) + ">"},
	}
	if inReplyTo != "" {
		fields = append(fields, [2]string{"In-Reply-To", inReplyTo}, [2]string{"References", inReplyTo})
	}
	if autoSubmitted != "" {
		fields = append(fields, [2]string{"Auto-Submitted", autoSubmitted})
	}
	fields = append(fields,
		[2]string{"MIME-Version", "1.0"},
		[2]string{"Content-Type", `multipart/alternative; boundary="` + boundary + `"`},
	)
	for i := range fields {
		if err := appendField(hdr, fields[i][0], fields[i][1]); err != nil {
			return err
		}
	}
	_, err := hdr.WriteString("\r\n")
	return err
}

func writeAltPart(dst *bytes.Buffer, boundary, contentType, body string) error {
	if _, err := fmt.Fprintf(dst, "--%s\r\nContent-Type: %s\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, contentType); err != nil {
		return err
	}
	qp := quotedprintable.NewWriter(dst)
	if _, err := qp.Write([]byte(body)); err != nil {
		return err
	}
	if err := qp.Close(); err != nil {
		return err
	}
	_, err := dst.WriteString("\r\n")
	return err
}

func appendField(dst *bytes.Buffer, name, value string) error {
	_, err := dst.WriteString(name + ": " + sanitizeHeaderText(value) + "\r\n")
	return err
}

func addrDomain(addr string) string {
	if parsed, err := mail.ParseAddress(strings.TrimSpace(addr)); err == nil && parsed.Address != "" {
		addr = parsed.Address
	}
	if i := strings.LastIndexByte(addr, '@'); i >= 0 && i < len(addr)-1 {
		return strings.TrimSpace(strings.TrimSuffix(addr[i+1:], ">"))
	}
	return "localhost"
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strings.Repeat("0", n*2)
	}
	return hex.EncodeToString(b)
}
