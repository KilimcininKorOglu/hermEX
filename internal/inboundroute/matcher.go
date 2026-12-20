package inboundroute

import (
	"regexp"
	"strings"

	"hermex/internal/directory"
)

// MatchRecipientPattern checks whether recipient matches pattern inside domain.
// Supported forms:
//   - exact address ("support+ticket@example.com")
//   - plus-wildcard ("support+*@example.com" or "support@example.com" matching "support+tag@example.com")
//   - domain wildcard ("*@example.com" or "*")
//   - single-level subdomain wildcard ("*@*.example.com")
//   - multi-level subdomain wildcard ("*@**.example.com")
//   - regex local-part ("re:^inv-[0-9]+$@example.com" or "re:^inv-[0-9]+$")
//   - local-part without domain ("support+ticket", "support+*")
func MatchRecipientPattern(pattern, domain, recipient string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	rcpt := strings.ToLower(strings.TrimSpace(recipient))
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if pat == "" || rcpt == "" {
		return false
	}
	rLocal, rDom, ok := splitEmail(rcpt)
	if !ok {
		return false
	}
	if !strings.Contains(pat, "@") {
		if dom != "" && rDom != dom {
			return false
		}
		return matchLocalPartPattern(pat, rLocal)
	}
	pLocal, pDom, ok := splitEmail(pat)
	if !ok || !matchInboundDomain(pDom, dom, rDom) {
		return false
	}
	return matchLocalPartPattern(pLocal, rLocal)
}

func matchInboundDomain(pDom, tenantDom, rDom string) bool {
	pDom = strings.TrimSuffix(pDom, ".")
	rDom = strings.TrimSuffix(rDom, ".")
	if pDom == "*" {
		return tenantDom == "" || rDom == tenantDom || strings.HasSuffix(rDom, "."+tenantDom)
	}
	if base, isMulti := strings.CutPrefix(pDom, "**."); isMulti {
		return matchWildcardInboundBase(base, tenantDom, rDom, true)
	}
	if base, isSingle := strings.CutPrefix(pDom, "*."); isSingle {
		return matchWildcardInboundBase(base, tenantDom, rDom, false)
	}
	if tenantDom != "" && rDom != tenantDom {
		return false
	}
	return pDom == rDom
}

func matchWildcardInboundBase(base, tenantDom, rDom string, multi bool) bool {
	if base == "" {
		return false
	}
	if tenantDom != "" && base != tenantDom && !strings.HasSuffix(base, "."+tenantDom) {
		return false
	}
	if !strings.HasSuffix(rDom, "."+base) {
		return false
	}
	sub := strings.TrimSuffix(rDom, "."+base)
	if sub == "" {
		return false
	}
	if !multi && strings.Contains(sub, ".") {
		return false
	}
	return validInboundSubdomain(sub)
}

func validInboundSubdomain(sub string) bool {
	parts := strings.Split(sub, ".")
	for i := range parts {
		if !directory.IsValidSubdomainLabel(parts[i]) {
			return false
		}
	}
	return true
}

func matchLocalPartPattern(pat, local string) bool {
	if pat == "*" || pat == local {
		return true
	}
	if expr, isRe := strings.CutPrefix(pat, "re:"); isRe {
		return matchLocalRegex(expr, local)
	}
	if strings.Contains(pat, "*") {
		return matchGlob(pat, local)
	}
	// An exact address without a +tag matches the base mailbox with any +tag (RFC 5233).
	if !strings.Contains(pat, "+") {
		base, _, hasTag := strings.Cut(local, "+")
		return hasTag && base == pat
	}
	return false
}

func matchLocalRegex(expr, local string) bool {
	if len(expr) == 0 || len(expr) > 256 {
		return false
	}
	re, err := regexp.Compile("(?i)^(?:" + expr + ")$")
	if err != nil {
		return false
	}
	return re.MatchString(local)
}

func matchGlob(pat, val string) bool {
	parts := strings.Split(pat, "*")
	if !strings.HasPrefix(val, parts[0]) {
		return false
	}
	rest := val[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(rest, parts[i])
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(parts[i]):]
	}
	return strings.HasSuffix(rest, parts[len(parts)-1])
}

func splitEmail(addr string) (local, dom string, ok bool) {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", "", false
	}
	return addr[:at], addr[at+1:], true
}

// MatchesConsumeRecipient reports whether any enabled consume route matches recipient.
func MatchesConsumeRecipient(routes []directory.InboundRoute, recipient string) bool {
	for i := range routes {
		r := routes[i]
		if !r.Enabled || r.Paused || r.DeliveryMode != directory.InboundDeliveryModeConsume {
			continue
		}
		if MatchRecipientPattern(r.RecipientPattern, r.DomainName, recipient) {
			return true
		}
	}
	return false
}

// MatchRoutes evaluates routes in priority order against parsed and spam classification,
// honoring skip_spam and stop_processing.
func MatchRoutes(routes []directory.InboundRoute, parsed ParsedMessage, isSpam bool) []directory.InboundRoute {
	var matched []directory.InboundRoute
	for i := range routes {
		r := routes[i]
		if !r.Enabled || r.Paused {
			continue
		}
		if r.SkipSpam && isSpam {
			continue
		}
		if !routeMatchesParsed(r, parsed) {
			continue
		}
		matched = append(matched, r)
		if r.StopProcessing {
			break
		}
	}
	return matched
}

func routeMatchesParsed(r directory.InboundRoute, parsed ParsedMessage) bool {
	if !MatchRecipientPattern(r.RecipientPattern, r.DomainName, parsed.Recipient) {
		return false
	}
	if r.RequireAttachment && len(parsed.Attachments) == 0 {
		return false
	}
	if strings.TrimSpace(r.SenderPattern) != "" && !matchSenderPattern(r.SenderPattern, parsed.EnvelopeFrom, parsed.From) {
		return false
	}
	if strings.TrimSpace(r.SubjectPattern) != "" && !matchTextPattern(r.SubjectPattern, parsed.Subject) {
		return false
	}
	return true
}

func matchSenderPattern(pattern, envFrom, headerFrom string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	env := strings.ToLower(strings.TrimSpace(envFrom))
	hdr := strings.ToLower(strings.TrimSpace(headerFrom))
	if expr, isRe := strings.CutPrefix(pat, "re:"); isRe {
		re, err := regexp.Compile("(?i)" + expr)
		if err != nil {
			return false
		}
		return re.MatchString(env) || re.MatchString(hdr)
	}
	if strings.Contains(pat, "*") {
		return matchGlob(pat, env) || matchGlob(pat, hdr)
	}
	return strings.Contains(env, pat) || strings.Contains(hdr, pat)
}

func matchTextPattern(pattern, value string) bool {
	trimmed := strings.TrimSpace(pattern)
	if expr, isRe := strings.CutPrefix(trimmed, "re:"); isRe {
		re, err := regexp.Compile("(?i)" + expr)
		if err != nil {
			return false
		}
		return re.MatchString(value)
	}
	return strings.Contains(strings.ToLower(value), strings.ToLower(trimmed))
}
