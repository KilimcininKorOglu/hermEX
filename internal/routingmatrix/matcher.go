// Package routingmatrix implements pure matching and template expansion for
// wildcard subdomain and regex recipient routing matrix rules.
package routingmatrix

import (
	"encoding/json"
	"maps"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

const (
	maxFolderDepth = 4
	maxFolderBytes = 128
	maxHeaderBytes = 256
)

// EvalInput supplies the message envelope facts evaluated against routing rules.
type EvalInput struct {
	Recipient  string
	Sender     string
	IsExisting bool
}

// MatchResult describes one matching routing rule and its expanded target metadata.
type MatchResult struct {
	Rule            directory.RecipientRoutingRule
	Subdomain       string
	LocalPart       string
	Domain          string
	ExpandedFolder  string
	ExpandedHeaders map[string]string
	Captures        map[string]string
}

// IsWildcardDomainRule reports whether r matches wildcard or regex subdomains.
func IsWildcardDomainRule(r directory.RecipientRoutingRule) bool {
	switch r.DomainMatchMode {
	case directory.RoutingDomainModeWildcardSingle,
		directory.RoutingDomainModeWildcardMulti,
		directory.RoutingDomainModeRegex:
		return true
	default:
		return false
	}
}

// Evaluate matches enabled rules in specificity order (exact domain first, longest
// base domain next, then priority ASC, id ASC). It stops at the first matching rule
// whose StopProcessing flag is true.
func Evaluate(rules []directory.RecipientRoutingRule, in EvalInput) []MatchResult {
	local, dom, ok := splitRecipient(in.Recipient)
	if !ok {
		return nil
	}
	ordered := sortBySpecificity(rules, dom)
	var out []MatchResult
	for i := range ordered {
		res, matched := matchOneRule(ordered[i], local, dom, in)
		if !matched {
			continue
		}
		out = append(out, res)
		if res.Rule.StopProcessing {
			break
		}
	}
	return out
}

func sortBySpecificity(rules []directory.RecipientRoutingRule, rcptDom string) []directory.RecipientRoutingRule {
	out := make([]directory.RecipientRoutingRule, len(rules))
	copy(out, rules)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := out[i], out[j]
		exactI := ri.DomainMatchMode == directory.RoutingDomainModeExact && strings.EqualFold(ri.DomainPattern, rcptDom)
		exactJ := rj.DomainMatchMode == directory.RoutingDomainModeExact && strings.EqualFold(rj.DomainPattern, rcptDom)
		if exactI != exactJ {
			return exactI
		}
		lenI, lenJ := len(ri.DomainName), len(rj.DomainName)
		if lenI != lenJ {
			return lenI > lenJ
		}
		if ri.Priority != rj.Priority {
			return ri.Priority < rj.Priority
		}
		return ri.ID < rj.ID
	})
	return out
}

func matchOneRule(r directory.RecipientRoutingRule, local, dom string, in EvalInput) (MatchResult, bool) {
	if !r.Enabled {
		return MatchResult{}, false
	}
	if in.IsExisting && !r.ApplyToExisting {
		return MatchResult{}, false
	}
	sub, domCaps, domOK := matchDomain(r, dom)
	if !domOK {
		return MatchResult{}, false
	}
	locCaps, locOK := matchLocal(r, local)
	if !locOK {
		return MatchResult{}, false
	}
	if strings.TrimSpace(r.SenderPattern) != "" && !matchSender(r.SenderPattern, in.Sender) {
		return MatchResult{}, false
	}
	caps := buildCaptures(local, dom, sub, in.Recipient, domCaps, locCaps)
	return MatchResult{
		Rule:            r,
		Subdomain:       sub,
		LocalPart:       local,
		Domain:          dom,
		ExpandedFolder:  SanitizeFolderPath(ExpandTemplate(r.TargetFolder, caps)),
		ExpandedHeaders: expandHeaders(r.AddHeadersJSON, caps),
		Captures:        caps,
	}, true
}

func matchDomain(r directory.RecipientRoutingRule, dom string) (subdomain string, caps map[string]string, ok bool) {
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.DomainName), "."))
	pat := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.DomainPattern), "."))
	switch r.DomainMatchMode {
	case directory.RoutingDomainModeExact:
		if pat == "" {
			pat = base
		}
		return "", nil, dom == pat
	case directory.RoutingDomainModeWildcardSingle:
		return matchWildcardDomain(pat, "*.", base, dom, false)
	case directory.RoutingDomainModeWildcardMulti:
		return matchWildcardDomain(pat, "**.", base, dom, true)
	case directory.RoutingDomainModeRegex:
		return matchRegexDomain(pat, base, dom)
	default:
		return "", nil, false
	}
}

func matchWildcardDomain(pat, prefix, base, dom string, multi bool) (string, map[string]string, bool) {
	targetBase := base
	if pat != "" {
		stripped, hasPrefix := strings.CutPrefix(pat, prefix)
		if !hasPrefix {
			return "", nil, false
		}
		targetBase = stripped
	}
	if targetBase == "" || !strings.HasSuffix(dom, "."+targetBase) {
		return "", nil, false
	}
	sub := strings.TrimSuffix(dom, "."+targetBase)
	if !multi && strings.Contains(sub, ".") {
		return "", nil, false
	}
	if !validSubdomainPrefix(sub) {
		return "", nil, false
	}
	return sub, nil, true
}

func matchRegexDomain(pat, base, dom string) (string, map[string]string, bool) {
	if pat == "" || base == "" || !strings.HasSuffix(dom, "."+base) {
		return "", nil, false
	}
	sub := strings.TrimSuffix(dom, "."+base)
	if !validSubdomainPrefix(sub) {
		return "", nil, false
	}
	re, err := regexp.Compile("(?i)^(?:" + pat + ")$")
	if err != nil {
		return "", nil, false
	}
	m := re.FindStringSubmatch(sub)
	if m == nil {
		return "", nil, false
	}
	caps := extractRegexCaps(re, m, "d")
	return sub, caps, true
}

func validSubdomainPrefix(sub string) bool {
	if sub == "" {
		return false
	}
	parts := strings.Split(sub, ".")
	for i := range parts {
		if !directory.IsValidSubdomainLabel(parts[i]) {
			return false
		}
	}
	return true
}

func matchLocal(r directory.RecipientRoutingRule, local string) (map[string]string, bool) {
	pat := strings.TrimSpace(r.LocalPattern)
	switch r.LocalMatchMode {
	case directory.RoutingLocalModeAny:
		return nil, true
	case directory.RoutingLocalModeExact:
		return nil, strings.EqualFold(pat, local)
	case directory.RoutingLocalModeGlob:
		return nil, matchGlob(strings.ToLower(pat), strings.ToLower(local))
	case directory.RoutingLocalModeRegex:
		return matchRegexLocal(pat, local)
	default:
		return nil, false
	}
}

func matchRegexLocal(pat, local string) (map[string]string, bool) {
	if pat == "" {
		return nil, false
	}
	re, err := regexp.Compile("(?i)^(?:" + pat + ")$")
	if err != nil {
		return nil, false
	}
	m := re.FindStringSubmatch(local)
	if m == nil {
		return nil, false
	}
	return extractRegexCaps(re, m, ""), true
}

func extractRegexCaps(re *regexp.Regexp, match []string, numPrefix string) map[string]string {
	if len(match) <= 1 {
		return nil
	}
	caps := make(map[string]string, len(match)-1)
	names := re.SubexpNames()
	for i := 1; i < len(match); i++ {
		idx := strconv.Itoa(i)
		caps[numPrefix+idx] = match[i]
		if i < len(names) && names[i] != "" {
			caps[names[i]] = match[i]
		}
	}
	return caps
}

func matchSender(pattern, sender string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	snd := strings.ToLower(strings.TrimSpace(sender))
	if expr, isRe := strings.CutPrefix(pat, "re:"); isRe {
		re, err := regexp.Compile("(?i)^(?:" + expr + ")$")
		if err != nil {
			return false
		}
		return re.MatchString(snd)
	}
	if strings.ContainsAny(pat, "*?") {
		return matchGlob(pat, snd)
	}
	return strings.Contains(snd, pat)
}

func matchGlob(pat, val string) bool {
	if pat == "*" {
		return true
	}
	pi, vi, starIdx, matchIdx := 0, 0, -1, 0
	for vi < len(val) {
		ok := stepGlobMatch(pat, val, &pi, &vi, &starIdx, &matchIdx)
		if !ok {
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

func stepGlobMatch(pat, val string, pi, vi, starIdx, matchIdx *int) bool {
	if *pi < len(pat) && (pat[*pi] == '?' || pat[*pi] == val[*vi]) {
		*pi++
		*vi++
		return true
	}
	if *pi < len(pat) && pat[*pi] == '*' {
		*starIdx = *pi
		*matchIdx = *vi
		*pi++
		return true
	}
	if *starIdx >= 0 {
		*pi = *starIdx + 1
		*matchIdx++
		*vi = *matchIdx
		return true
	}
	return false
}

func buildCaptures(local, dom, sub, rcpt string, domCaps, locCaps map[string]string) map[string]string {
	caps := map[string]string{
		"local":     local,
		"domain":    dom,
		"subdomain": sub,
		"recipient": strings.ToLower(strings.TrimSpace(rcpt)),
	}
	maps.Copy(caps, domCaps)
	maps.Copy(caps, locCaps)
	return caps
}

// ExpandTemplate replaces ${name}, ${1}..${9}, and $1..$9 tokens with captured values.
func ExpandTemplate(tmpl string, caps map[string]string) string {
	if tmpl == "" || !strings.Contains(tmpl, "$") {
		return tmpl
	}
	out := make([]byte, 0, len(tmpl))
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] != '$' || i+1 >= len(tmpl) {
			out = append(out, tmpl[i])
			continue
		}
		val, consumed, ok := consumeToken(tmpl[i+1:], caps)
		if ok {
			out = append(out, val...)
			i += consumed
			continue
		}
		out = append(out, tmpl[i])
	}
	return string(out)
}

func consumeToken(rest string, caps map[string]string) (val string, consumed int, ok bool) {
	if rest[0] == '{' {
		end := strings.IndexByte(rest, '}')
		if end <= 1 {
			return "", 0, false
		}
		key := rest[1:end]
		if v, exists := caps[key]; exists {
			return v, end + 1, true
		}
		return "", 0, false
	}
	if rest[0] >= '1' && rest[0] <= '9' {
		key := rest[:1]
		if v, exists := caps[key]; exists {
			return v, 1, true
		}
	}
	return "", 0, false
}

func expandHeaders(rawJSON string, caps map[string]string) map[string]string {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" || trimmed == "{}" {
		return nil
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil || len(parsed) == 0 {
		return nil
	}
	out := make(map[string]string, len(parsed))
	for k, v := range parsed {
		clean := SanitizeHeaderValue(ExpandTemplate(v, caps))
		if clean != "" {
			out[k] = clean
		}
	}
	return out
}

// SanitizeFolderPath normalizes a template-expanded mailbox folder path to block
// traversal segments, control bytes, excessive depth, and oversized names.
func SanitizeFolderPath(raw string) string {
	s := strings.ReplaceAll(raw, "\\", "/")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	parts := strings.Split(s, "/")
	clean := make([]string, 0, min(len(parts), maxFolderDepth))
	for i := range parts {
		seg := strings.TrimSpace(parts[i])
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		clean = append(clean, seg)
		if len(clean) >= maxFolderDepth {
			break
		}
	}
	joined := strings.Join(clean, "/")
	if len(joined) > maxFolderBytes {
		return joined[:maxFolderBytes]
	}
	return joined
}

// SanitizeHeaderValue removes CR, LF, and NUL bytes and caps header values.
func SanitizeHeaderValue(raw string) string {
	s := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, raw)
	s = strings.TrimSpace(s)
	if len(s) > maxHeaderBytes {
		return s[:maxHeaderBytes]
	}
	return s
}

func splitRecipient(addr string) (local, dom string, ok bool) {
	clean := strings.ToLower(strings.TrimSpace(addr))
	at := strings.LastIndexByte(clean, '@')
	if at <= 0 || at == len(clean)-1 {
		return "", "", false
	}
	return clean[:at], strings.TrimSuffix(clean[at+1:], "."), true
}
