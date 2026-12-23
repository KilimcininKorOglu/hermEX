package transportrule

import (
	"regexp"
	"strconv"
	"strings"
	"sync"

	"hermex/internal/directory"
)

const maxRegexCache = 1024

var (
	rxMu    sync.Mutex
	rxCache = make(map[string]*regexp.Regexp)
)

func compileCached(pattern string) (*regexp.Regexp, bool) {
	if pattern == "" {
		return nil, false
	}
	rxMu.Lock()
	defer rxMu.Unlock()
	if re, ok := rxCache[pattern]; ok {
		return re, true
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, false
	}
	if len(rxCache) >= maxRegexCache {
		clear(rxCache)
	}
	rxCache[pattern] = re
	return re, true
}

// HasConditions reports whether c defines at least one predicate.
func HasConditions(c directory.TransportRuleConditions) bool {
	return hasParticipantConditions(c) || hasContentConditions(c) || hasAttachmentOrSizeConditions(c)
}

func hasParticipantConditions(c directory.TransportRuleConditions) bool {
	return len(c.Senders) > 0 || len(c.SenderDomains) > 0 ||
		len(c.Recipients) > 0 || len(c.RecipientDomains) > 0
}

func hasContentConditions(c directory.TransportRuleConditions) bool {
	return len(c.SubjectContains) > 0 || c.SubjectRegex != "" ||
		c.BodyRegex != "" || len(c.Headers) > 0
}

func hasAttachmentOrSizeConditions(c directory.TransportRuleConditions) bool {
	return len(c.AttachmentExtensions) > 0 || len(c.AttachmentTypes) > 0 ||
		c.AttachmentNameRegex != "" || c.MinSizeBytes > 0 || c.MaxSizeBytes > 0 ||
		c.MinSensitivityLevel != nil || len(c.SensitivityLabels) > 0
}

// MatchesConditions evaluates all non-empty predicates in c using logical AND.
// An empty TransportRuleConditions returns true (match-all); callers evaluating
// Exceptions should guard with HasConditions first.
func MatchesConditions(c directory.TransportRuleConditions, msg ExtractedMessage, sender, recipient string) bool {
	if !matchParticipantPredicates(c, sender, recipient) {
		return false
	}
	if !matchContentPredicates(c, msg) {
		return false
	}
	if !matchHeaderPredicates(c.Headers, msg) {
		return false
	}
	if !matchAttachmentPredicates(c, msg.Attachments) {
		return false
	}
	if !matchSensitivityPredicates(c, msg) {
		return false
	}
	return matchSizePredicates(c.MinSizeBytes, c.MaxSizeBytes, msg.RawSize)
}

func matchSensitivityPredicates(c directory.TransportRuleConditions, msg ExtractedMessage) bool {
	if c.MinSensitivityLevel != nil {
		lvlStr := strings.TrimSpace(msg.Headers.Get("X-Hermex-Sensitivity-Level"))
		lvl, err := strconv.Atoi(lvlStr)
		if err != nil || lvl < *c.MinSensitivityLevel {
			return false
		}
	}
	if len(c.SensitivityLabels) > 0 {
		lbl := strings.TrimSpace(msg.Headers.Get("X-Hermex-Sensitivity-Label"))
		if lbl == "" {
			return false
		}
		matched := false
		for i := range c.SensitivityLabels {
			if strings.EqualFold(strings.TrimSpace(c.SensitivityLabels[i]), lbl) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func matchParticipantPredicates(c directory.TransportRuleConditions, sender, recipient string) bool {
	if len(c.Senders) > 0 && !matchAddressPatterns(sender, c.Senders) {
		return false
	}
	if len(c.SenderDomains) > 0 && !matchDomainPatterns(domainOf(sender), c.SenderDomains) {
		return false
	}
	if len(c.Recipients) > 0 && !matchAddressPatterns(recipient, c.Recipients) {
		return false
	}
	if len(c.RecipientDomains) > 0 && !matchDomainPatterns(domainOf(recipient), c.RecipientDomains) {
		return false
	}
	return true
}

func matchContentPredicates(c directory.TransportRuleConditions, msg ExtractedMessage) bool {
	if len(c.SubjectContains) > 0 && !containsAnyFold(msg.Subject, c.SubjectContains) {
		return false
	}
	if c.SubjectRegex != "" {
		re, ok := compileCached(c.SubjectRegex)
		if !ok || !re.MatchString(msg.Subject) {
			return false
		}
	}
	if c.BodyRegex != "" {
		re, ok := compileCached(c.BodyRegex)
		if !ok || !re.MatchString(msg.BodyText) {
			return false
		}
	}
	return true
}

func matchHeaderPredicates(checks []directory.HeaderMatch, msg ExtractedMessage) bool {
	for i := range checks {
		if !matchOneHeader(checks[i], msg) {
			return false
		}
	}
	return true
}

func matchOneHeader(h directory.HeaderMatch, msg ExtractedMessage) bool {
	vals := msg.Headers.Values(h.Name)
	if len(vals) == 0 {
		return false
	}
	if h.Pattern == "" {
		return true
	}
	var re *regexp.Regexp
	if h.Regex {
		var ok bool
		re, ok = compileCached(h.Pattern)
		if !ok {
			return false
		}
	}
	lowPat := strings.ToLower(h.Pattern)
	for i := range vals {
		decoded := DecodeHeaderValue(vals[i])
		if re != nil && re.MatchString(decoded) {
			return true
		}
		if re == nil && strings.Contains(strings.ToLower(decoded), lowPat) {
			return true
		}
	}
	return false
}

func matchAttachmentPredicates(c directory.TransportRuleConditions, atts []AttachmentInfo) bool {
	if len(c.AttachmentExtensions) == 0 && len(c.AttachmentTypes) == 0 && c.AttachmentNameRegex == "" {
		return true
	}
	return len(atts) > 0 && matchAttachmentCriteria(c, atts)
}

func matchAttachmentCriteria(c directory.TransportRuleConditions, atts []AttachmentInfo) bool {
	if len(c.AttachmentExtensions) > 0 && !anyAttachmentExt(atts, c.AttachmentExtensions) {
		return false
	}
	if len(c.AttachmentTypes) > 0 && !anyAttachmentType(atts, c.AttachmentTypes) {
		return false
	}
	if c.AttachmentNameRegex != "" {
		re, ok := compileCached(c.AttachmentNameRegex)
		if !ok || !anyAttachmentNameRegex(atts, re) {
			return false
		}
	}
	return true
}

func anyAttachmentExt(atts []AttachmentInfo, exts []string) bool {
	for i := range atts {
		if atts[i].Extension == "" {
			continue
		}
		for j := range exts {
			if strings.EqualFold(atts[i].Extension, exts[j]) {
				return true
			}
		}
	}
	return false
}

func anyAttachmentType(atts []AttachmentInfo, types []string) bool {
	for i := range atts {
		for j := range types {
			if matchMediaTypePattern(atts[i].MediaType, types[j]) {
				return true
			}
		}
	}
	return false
}

func matchMediaTypePattern(mt, pat string) bool {
	pat = strings.ToLower(strings.TrimSpace(pat))
	if pat == mt {
		return true
	}
	if prefix, ok := strings.CutSuffix(pat, "/*"); ok {
		return strings.HasPrefix(mt, prefix+"/")
	}
	return false
}

func anyAttachmentNameRegex(atts []AttachmentInfo, re *regexp.Regexp) bool {
	for i := range atts {
		if atts[i].Filename != "" && re.MatchString(atts[i].Filename) {
			return true
		}
	}
	return false
}

func matchSizePredicates(minB, maxB, size int64) bool {
	if minB > 0 && size < minB {
		return false
	}
	if maxB > 0 && size > maxB {
		return false
	}
	return true
}

func matchAddressPatterns(addr string, patterns []string) bool {
	addr = strings.ToLower(strings.TrimSpace(addr))
	dom := domainOf(addr)
	for i := range patterns {
		pat := strings.ToLower(strings.TrimSpace(patterns[i]))
		switch {
		case pat == addr:
			return true
		case strings.HasPrefix(pat, "*@") && dom != "" && dom == pat[2:]:
			return true
		case !strings.Contains(pat, "@") && dom != "" && matchDomainPattern(dom, pat):
			return true
		}
	}
	return false
}

func matchDomainPatterns(dom string, patterns []string) bool {
	if dom == "" {
		return false
	}
	for i := range patterns {
		if matchDomainPattern(dom, patterns[i]) {
			return true
		}
	}
	return false
}

func matchDomainPattern(dom, pat string) bool {
	dom = strings.ToLower(strings.TrimSpace(dom))
	pat = strings.ToLower(strings.TrimSpace(pat))
	if dom == pat {
		return true
	}
	if sub, ok := strings.CutPrefix(pat, "*."); ok && sub != "" {
		return dom == sub || strings.HasSuffix(dom, "."+sub)
	}
	return false
}

func containsAnyFold(haystack string, needles []string) bool {
	low := strings.ToLower(haystack)
	for i := range needles {
		if strings.Contains(low, strings.ToLower(needles[i])) {
			return true
		}
	}
	return false
}

func domainOf(addr string) string {
	at := strings.LastIndex(addr, "@")
	if at < 0 || at == len(addr)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(addr[at+1:]))
}
