// Package unsubscribe parses RFC 2369, RFC 2919, RFC 6068, and RFC 8058
// mailing-list headers and executes guarded one-click HTTPS POST requests.
package unsubscribe

import (
	"bufio"
	"mime"
	"net/mail"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/emersion/go-msgauth/authres"
)

const (
	// MethodOneClick executes an RFC 8058 HTTPS POST request.
	MethodOneClick = "one_click"
	// MethodMailto sends an RFC 2369/6068 unsubscribe email.
	MethodMailto = "mailto"
	// MethodHTTPLink opens a web unsubscribe URL in the user's browser.
	MethodHTTPLink = "http_link"

	maxHeaderURLLen   = 4096
	maxMailtoSubject  = 512
	maxMailtoBody     = 2048
	oneClickPostValue = "List-Unsubscribe=One-Click"
)

// MailtoTarget holds a validated RFC 6068 mailto unsubscribe action.
type MailtoTarget struct {
	To      string `json:"to"`
	Subject string `json:"subject,omitempty"`
	Body    string `json:"body,omitempty"`
}

// ParsedHeaders summarizes list identity, actions, and RFC 8058 DKIM state.
type ParsedHeaders struct {
	HasListUnsubscribe bool          `json:"has_list_unsubscribe"`
	ListID             string        `json:"list_id,omitempty"`
	ListName           string        `json:"list_name,omitempty"`
	HTTPSURL           string        `json:"https_url,omitempty"`
	WebURL             string        `json:"web_url,omitempty"`
	Mailto             *MailtoTarget `json:"mailto,omitempty"`
	HasOneClickHeader  bool          `json:"has_one_click_header"`
	DKIMVerified       bool          `json:"dkim_verified"`
	DKIMDomain         string        `json:"dkim_domain,omitempty"`
	DKIMDomains        []string      `json:"dkim_domains,omitempty"`
}

// OneClickCapable reports whether headers advertise RFC 8058 one-click POST.
func (p ParsedHeaders) OneClickCapable() bool {
	return p.HasOneClickHeader && p.HTTPSURL != ""
}

// EffectiveMethod selects the best permitted unsubscribe mechanism for policy.
func (p ParsedHeaders) EffectiveMethod(allowOneClickHTTP, allowMailto, requireDKIM bool) string {
	if !p.HasListUnsubscribe {
		return ""
	}
	if p.OneClickCapable() && allowOneClickHTTP && (!requireDKIM || p.DKIMVerified) {
		return MethodOneClick
	}
	if allowMailto && p.Mailto != nil {
		return MethodMailto
	}
	if p.WebURL != "" {
		return MethodHTTPLink
	}
	return ""
}

// SubscriptionKey builds a stable deduplication key for a list or sender.
func SubscriptionKey(listID, fromEmail string) string {
	id := strings.ToLower(strings.TrimSpace(listID))
	if id != "" {
		return "list:" + id
	}
	return "sender:" + strings.ToLower(strings.TrimSpace(fromEmail))
}

// ParseHeaders extracts RFC 2369/2919/6068/8058 metadata from raw mail headers.
func ParseHeaders(rawHeaders, authServID string) ParsedHeaders {
	hdr := readHeaderBlock(rawHeaders)
	if len(hdr) == 0 {
		return ParsedHeaders{}
	}
	var out ParsedHeaders
	out.ListID, out.ListName = parseListID(hdr.Get("List-Id"))
	out.HasOneClickHeader = hasOneClickPostHeader(hdr.Values("List-Unsubscribe-Post"))

	if unsubVals := hdr.Values("List-Unsubscribe"); len(unsubVals) > 0 {
		uris := parseAngleBracketURIs(unsubVals[0])
		applyUnsubscribeURIs(&out, uris)
	}
	if out.HTTPSURL != "" || out.WebURL != "" || out.Mailto != nil {
		out.HasListUnsubscribe = true
	}
	if out.HasListUnsubscribe && out.OneClickCapable() {
		out.DKIMDomains, out.DKIMDomain, out.DKIMVerified = verifyOneClickDKIM(hdr, authServID)
	}
	return out
}

func readHeaderBlock(raw string) textproto.MIMEHeader {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	normalized := strings.ReplaceAll(trimmed, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\n", "\r\n")
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(normalized + "\r\n\r\n")))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil && len(hdr) == 0 {
		return nil
	}
	return hdr
}

func hasOneClickPostHeader(values []string) bool {
	if len(values) == 0 {
		return false
	}
	clean := strings.TrimSpace(stripHeaderComments(values[0]))
	return strings.EqualFold(clean, oneClickPostValue)
}

func applyUnsubscribeURIs(out *ParsedHeaders, uris []string) {
	for i := range uris {
		raw := uris[i]
		if len(raw) == 0 || len(raw) > maxHeaderURLLen {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		applySingleURI(out, u, raw)
	}
}

func applySingleURI(out *ParsedHeaders, u *url.URL, raw string) {
	switch strings.ToLower(u.Scheme) {
	case "https":
		applyHTTPSURI(out, u, raw)
	case "http":
		if u.Host != "" && out.WebURL == "" {
			out.WebURL = raw
		}
	case "mailto":
		if out.Mailto == nil {
			if target, ok := parseMailtoURI(u); ok {
				out.Mailto = target
			}
		}
	}
}

func applyHTTPSURI(out *ParsedHeaders, u *url.URL, raw string) {
	if u.Host == "" {
		return
	}
	if out.HTTPSURL == "" {
		out.HTTPSURL = raw
	}
	if out.WebURL == "" {
		out.WebURL = raw
	}
}

// parseAngleBracketURIs parses an RFC 2369 comma-separated list of angle-bracket
// URIs, skipping RFC 5322 comments and stripping whitespace inside brackets.
func parseAngleBracketURIs(field string) []string {
	var out []string
	pos := 0
	for {
		pos = skipWSAndComments(field, pos)
		if pos >= len(field) || field[pos] != '<' {
			break
		}
		uri, next, ok := readBracketedURI(field, pos)
		if !ok {
			break
		}
		if uri != "" {
			out = append(out, uri)
		}
		pos = skipWSAndComments(field, next)
		if pos >= len(field) || field[pos] != ',' {
			break
		}
		pos++
	}
	return out
}

func readBracketedURI(s string, start int) (string, int, bool) {
	end := strings.IndexByte(s[start+1:], '>')
	if end < 0 {
		return "", len(s), false
	}
	raw := s[start+1 : start+1+end]
	return stripASCIIWS(raw), start + 1 + end + 1, true
}

func stripASCIIWS(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if !isHeaderWS(s[i]) {
			out = append(out, s[i])
		}
	}
	return string(out)
}

func skipWSAndComments(s string, pos int) int {
	for pos < len(s) {
		if isHeaderWS(s[pos]) {
			pos++
			continue
		}
		if s[pos] == '(' {
			end := skipComment(s, pos)
			if end <= pos {
				return len(s)
			}
			pos = end
			continue
		}
		break
	}
	return pos
}

func skipComment(s string, start int) int {
	depth := 0
	for i := start; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '(' {
			depth++
			continue
		}
		if s[i] == ')' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return start
}

func stripHeaderComments(s string) string {
	out := make([]byte, 0, len(s))
	i := 0
	for i < len(s) {
		if s[i] == '(' {
			end := skipComment(s, i)
			if end <= i {
				break
			}
			i = end
			continue
		}
		out = append(out, s[i])
		i++
	}
	return string(out)
}

func isHeaderWS(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func parseMailtoURI(u *url.URL) (*MailtoTarget, bool) {
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, false
	}
	toRaw := strings.TrimSpace(u.Opaque)
	if toRaw == "" {
		toRaw = strings.TrimSpace(query.Get("to"))
	}
	addr, ok := validateSingleEmail(toRaw)
	if !ok {
		return nil, false
	}
	subject := query.Get("subject")
	body := query.Get("body")
	if containsCRLFOrNull(subject) || containsCRLFOrNull(body) {
		return nil, false
	}
	return &MailtoTarget{
		To:      addr,
		Subject: truncateString(subject, maxMailtoSubject),
		Body:    truncateString(body, maxMailtoBody),
	}, true
}

func validateSingleEmail(raw string) (string, bool) {
	if raw == "" || containsCRLFOrNull(raw) || strings.Contains(raw, ",") {
		return "", false
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil || parsed.Address == "" || !strings.Contains(parsed.Address, "@") {
		return "", false
	}
	if parsed.Name != "" || containsCRLFOrNull(parsed.Address) {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(parsed.Address)), true
}

func containsCRLFOrNull(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func parseListID(raw string) (listID, listName string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	openIdx := strings.LastIndexByte(trimmed, '<')
	closeIdx := strings.LastIndexByte(trimmed, '>')
	if openIdx < 0 || closeIdx <= openIdx+1 {
		return "", ""
	}
	id := strings.ToLower(strings.TrimSpace(stripASCIIWS(trimmed[openIdx+1 : closeIdx])))
	if id == "" || containsCRLFOrNull(id) {
		return "", ""
	}
	desc := strings.TrimSpace(trimmed[:openIdx])
	desc = strings.Trim(desc, `"`)
	if desc != "" {
		dec := new(mime.WordDecoder)
		if decoded, err := dec.DecodeHeader(desc); err == nil {
			desc = strings.TrimSpace(decoded)
		}
	}
	return id, desc
}

func verifyOneClickDKIM(hdr textproto.MIMEHeader, authServID string) (passing []string, matchedDomain string, verified bool) {
	passing = trustedPassingDKIMDomains(hdr.Values("Authentication-Results"), authServID)
	if len(passing) == 0 {
		return nil, "", false
	}
	sigs := hdr.Values("DKIM-Signature")
	for i := range sigs {
		dom, covers := parseDKIMSignatureCoverage(sigs[i])
		if covers && domainPasses(passing, dom) {
			return passing, dom, true
		}
	}
	return passing, "", false
}

func trustedPassingDKIMDomains(values []string, authServID string) []string {
	target := strings.TrimSpace(authServID)
	if target == "" {
		return nil
	}
	var domains []string
	seen := make(map[string]bool)
	for i := range values {
		servID, results, err := authres.Parse(values[i])
		if err != nil || !strings.EqualFold(strings.TrimSpace(servID), target) {
			continue
		}
		domains = appendPassingDKIM(domains, seen, results)
	}
	return domains
}

func appendPassingDKIM(domains []string, seen map[string]bool, results []authres.Result) []string {
	for i := range results {
		dkimRes, ok := results[i].(*authres.DKIMResult)
		if !ok || dkimRes.Value != authres.ResultPass {
			continue
		}
		dom := strings.ToLower(strings.TrimSpace(dkimRes.Domain))
		if dom == "" || seen[dom] {
			continue
		}
		seen[dom] = true
		domains = append(domains, dom)
	}
	return domains
}

func parseDKIMSignatureCoverage(sig string) (domain string, coversBoth bool) {
	var hasUnsub, hasPost bool
	parts := strings.Split(sig, ";")
	for i := range parts {
		k, v, ok := strings.Cut(parts[i], "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if key == "d" {
			domain = strings.ToLower(val)
		}
		if key == "h" {
			hasUnsub, hasPost = signedHeadersIncludeOneClick(val)
		}
	}
	return domain, domain != "" && hasUnsub && hasPost
}

func signedHeadersIncludeOneClick(hTag string) (hasUnsub, hasPost bool) {
	fields := strings.Split(hTag, ":")
	for i := range fields {
		name := strings.ToLower(strings.TrimSpace(fields[i]))
		if name == "list-unsubscribe" {
			hasUnsub = true
		}
		if name == "list-unsubscribe-post" {
			hasPost = true
		}
	}
	return hasUnsub, hasPost
}

func domainPasses(passing []string, domain string) bool {
	for i := range passing {
		if strings.EqualFold(passing[i], domain) {
			return true
		}
	}
	return false
}
