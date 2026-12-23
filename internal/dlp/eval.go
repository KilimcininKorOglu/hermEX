package dlp

import (
	"bytes"
	stdmime "mime"
	"net/mail"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

const (
	// AlertHeaderName is stamped on messages allowed past a warn or overridden DLP rule.
	AlertHeaderName = "X-HermEX-DLP-Alert"
	// OverrideHeaderName records the user justification when a warn rule was overridden.
	OverrideHeaderName = "X-HermEX-DLP-Override"
)

// DomainResolver maps a mail domain name to its tenant IDs and locality.
type DomainResolver interface {
	ResolveDomain(domain string) (domainID, orgID int64, isLocal bool, err error)
}

// EvalInput provides the sender, recipients, raw RFC 5322 message, and domain
// resolver needed to evaluate active DLP rules.
type EvalInput struct {
	Sender     string
	Recipients []string
	Raw        []byte
	Resolver   DomainResolver
}

// MatchedRule describes one DLP rule whose detectors matched the message.
type MatchedRule struct {
	Rule         directory.DLPRule            `json:"rule"`
	Direction    string                       `json:"direction"`
	SenderDomID  int64                        `json:"sender_domain_id"`
	SenderOrgID  int64                        `json:"sender_org_id"`
	Matches      []directory.DLPIncidentMatch `json:"matches"`
	TotalMatches int                          `json:"total_matches"`
}

// EvalResult holds the aggregated DLP evaluation decision and all matched rules.
type EvalResult struct {
	Decision              string        `json:"decision"`
	AllowOverride         bool          `json:"allow_override"`
	ApplySensitivityLabel string        `json:"apply_sensitivity_label,omitempty"`
	RequireEncryption     bool          `json:"require_encryption,omitempty"`
	Matched               []MatchedRule `json:"matched"`
}

type domainMeta struct {
	domainID int64
	orgID    int64
	local    bool
}

// Evaluate inspects raw against rules in order (global -> org -> domain,
// priority ASC, id ASC) and computes the highest-severity effective decision:
// block > moderate > warn > audit.
func Evaluate(rules []directory.DLPRule, in EvalInput) (EvalResult, error) {
	if len(rules) == 0 || len(in.Recipients) == 0 {
		return EvalResult{}, nil
	}
	cache := make(map[string]domainMeta)
	senderDom, err := resolveCachedDomain(in.Resolver, cache, domainOf(in.Sender))
	if err != nil {
		return EvalResult{}, err
	}
	rcptDoms, err := resolveRecipientDomains(in.Resolver, cache, in.Recipients)
	if err != nil {
		return EvalResult{}, err
	}
	segsPlain := Extract(in.Raw, false)
	var segsFull []TextSegment

	res := EvalResult{}
	for i := range rules {
		r := rules[i]
		dir, applies := matchRuleTargetAndDirection(r, in.Sender, in.Recipients, senderDom, rcptDoms)
		if !applies {
			continue
		}
		segs := pickSegments(r.Detectors.ScanAttachments, in.Raw, segsPlain, &segsFull)
		matches, total, hit := evalDLPRuleMatch(r.Detectors, in.Raw, segs)
		if !hit {
			continue
		}
		res.Matched = append(res.Matched, MatchedRule{
			Rule:         r,
			Direction:    dir,
			SenderDomID:  senderDom.domainID,
			SenderOrgID:  senderDom.orgID,
			Matches:      matches,
			TotalMatches: total,
		})
		if r.StopProcessing {
			break
		}
	}
	finalizeDecision(&res)
	return res, nil
}

func evalDLPRuleMatch(det directory.DLPDetectors, raw []byte, segs []TextSegment) ([]directory.DLPIncidentMatch, int, bool) {
	if !matchesDLPSensitivity(det, raw) {
		return nil, 0, false
	}
	hasContent := len(det.Builtin) > 0 || len(det.Keywords) > 0 || len(det.Regexes) > 0
	if !hasContent {
		return []directory.DLPIncidentMatch{{Type: "sensitivity_label", Source: "header", MaskedPreview: "label", Count: 1}}, 1, true
	}
	matches, total := ScanSegments(det, segs)
	minHits := max(det.MinMatches, 1)
	if total < minHits {
		return nil, 0, false
	}
	return matches, total, true
}

func matchesDLPSensitivity(det directory.DLPDetectors, raw []byte) bool {
	if det.MinSensitivityLevel == nil && len(det.SensitivityLabels) == 0 {
		return true
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	if det.MinSensitivityLevel != nil {
		lvlStr := strings.TrimSpace(msg.Header.Get("X-Hermex-Sensitivity-Level"))
		lvl, err := strconv.Atoi(lvlStr)
		if err != nil || lvl < *det.MinSensitivityLevel {
			return false
		}
	}
	if len(det.SensitivityLabels) > 0 {
		lbl := strings.ToLower(strings.TrimSpace(msg.Header.Get("X-Hermex-Sensitivity-Label")))
		if lbl == "" || !containsFoldSlice(det.SensitivityLabels, lbl) {
			return false
		}
	}
	return true
}

func containsFoldSlice(list []string, target string) bool {
	for i := range list {
		if strings.EqualFold(strings.TrimSpace(list[i]), target) {
			return true
		}
	}
	return false
}

func pickSegments(scanAtt bool, raw []byte, plain []TextSegment, full *[]TextSegment) []TextSegment {
	if !scanAtt {
		return plain
	}
	if *full == nil {
		*full = Extract(raw, true)
	}
	return *full
}

func resolveCachedDomain(res DomainResolver, cache map[string]domainMeta, dom string) (domainMeta, error) {
	dom = strings.ToLower(strings.TrimSpace(dom))
	if dom == "" || res == nil {
		return domainMeta{}, nil
	}
	if m, ok := cache[dom]; ok {
		return m, nil
	}
	did, oid, local, err := res.ResolveDomain(dom)
	if err != nil {
		return domainMeta{}, err
	}
	m := domainMeta{domainID: did, orgID: oid, local: local}
	cache[dom] = m
	return m, nil
}

func resolveRecipientDomains(res DomainResolver, cache map[string]domainMeta, rcpts []string) ([]domainMeta, error) {
	out := make([]domainMeta, len(rcpts))
	for i := range rcpts {
		m, err := resolveCachedDomain(res, cache, domainOf(rcpts[i]))
		if err != nil {
			return nil, err
		}
		out[i] = m
	}
	return out, nil
}

func matchRuleTargetAndDirection(r directory.DLPRule, sender string, rcpts []string, senderDom domainMeta, rcptDoms []domainMeta) (string, bool) {
	if !r.Enabled || matchesExceptionSender(r.Exceptions, sender) {
		return "", false
	}
	matchedDir := ""
	for i := range rcpts {
		if matchesExceptionRecipient(r.Exceptions, rcpts[i]) {
			continue
		}
		dir := messageDirection(senderDom, rcptDoms[i])
		if !ruleMatchesScope(r, senderDom, rcptDoms[i]) || !ruleMatchesDirection(r.Direction, dir) {
			continue
		}
		if matchedDir == "" || dir == directory.RuleDirOutbound {
			matchedDir = dir
		}
	}
	return matchedDir, matchedDir != ""
}

func messageDirection(senderDom, rcptDom domainMeta) string {
	switch {
	case senderDom.local && rcptDom.local:
		return directory.RuleDirInternal
	case senderDom.local && !rcptDom.local:
		return directory.RuleDirOutbound
	default:
		return directory.RuleDirAny
	}
}

func ruleMatchesScope(r directory.DLPRule, senderDom, rcptDom domainMeta) bool {
	switch r.ScopeType {
	case directory.RuleScopeGlobal:
		return true
	case directory.RuleScopeOrg:
		return r.ScopeID > 0 && (senderDom.orgID == r.ScopeID || rcptDom.orgID == r.ScopeID)
	case directory.RuleScopeDomain:
		return r.ScopeID > 0 && (senderDom.domainID == r.ScopeID || rcptDom.domainID == r.ScopeID)
	default:
		return false
	}
}

func ruleMatchesDirection(ruleDir, actual string) bool {
	switch ruleDir {
	case "", directory.RuleDirAny:
		return true
	default:
		return ruleDir == actual
	}
}

func matchesExceptionSender(exc directory.DLPExceptions, sender string) bool {
	return matchAddrPatterns(exc.Senders, sender) || matchDomPatterns(exc.SenderDomains, domainOf(sender))
}

func matchesExceptionRecipient(exc directory.DLPExceptions, rcpt string) bool {
	return matchAddrPatterns(exc.Recipients, rcpt) || matchDomPatterns(exc.RecipientDomains, domainOf(rcpt))
}

func matchAddrPatterns(patterns []string, addr string) bool {
	low := strings.ToLower(strings.TrimSpace(addr))
	if low == "" {
		return false
	}
	for i := range patterns {
		if matchPattern(patterns[i], low) {
			return true
		}
	}
	return false
}

func matchDomPatterns(patterns []string, dom string) bool {
	low := strings.ToLower(strings.TrimSpace(dom))
	if low == "" {
		return false
	}
	for i := range patterns {
		if matchPattern(patterns[i], low) {
			return true
		}
	}
	return false
}

func matchPattern(pattern, target string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		base := p[1:]
		return target == p[2:] || strings.HasSuffix(target, base)
	}
	return p == target
}

func finalizeDecision(res *EvalResult) {
	if len(res.Matched) == 0 {
		return
	}
	bestRank := 0
	decision := ""
	allowOverride := false
	for i := range res.Matched {
		r := res.Matched[i].Rule
		rk := actionRank(r.Action)
		if rk > bestRank {
			bestRank = rk
			decision = r.Action
		}
		if r.ApplySensitivityLabel != "" && res.ApplySensitivityLabel == "" {
			res.ApplySensitivityLabel = r.ApplySensitivityLabel
		}
		if r.RequireEncryption {
			res.RequireEncryption = true
		}
	}
	if decision == directory.DLPActionWarn {
		allowOverride = allWarnRulesAllowOverride(res.Matched)
	}
	res.Decision = decision
	res.AllowOverride = allowOverride
}

func allWarnRulesAllowOverride(matched []MatchedRule) bool {
	for i := range matched {
		if matched[i].Rule.Action == directory.DLPActionWarn && !matched[i].Rule.AllowOverride {
			return false
		}
	}
	return len(matched) > 0
}

func actionRank(action string) int {
	switch action {
	case directory.DLPActionAudit:
		return 1
	case directory.DLPActionWarn:
		return 2
	case directory.DLPActionModerate:
		return 3
	case directory.DLPActionBlock:
		return 4
	default:
		return 0
	}
}

// PrimaryRule returns the first matched rule matching res.Decision.
func (r EvalResult) PrimaryRule() (MatchedRule, bool) {
	for i := range r.Matched {
		if r.Matched[i].Rule.Action == r.Decision {
			return r.Matched[i], true
		}
	}
	if len(r.Matched) > 0 {
		return r.Matched[0], true
	}
	return MatchedRule{}, false
}

// ApplyAlertHeaders prepends X-HermEX-DLP-Alert and optional X-HermEX-DLP-Override
// trace headers containing rule names and match counts without raw secret bytes.
func ApplyAlertHeaders(raw []byte, matched []MatchedRule, overrideReason string) []byte {
	if len(matched) == 0 {
		return raw
	}
	eol := detectEOL(raw)
	var prefix []byte
	for i := range matched {
		val := sanitizeHeaderText(matched[i].Rule.Name + ": " + FormatMatchSummary(matched[i].Matches))
		if val != "" {
			prefix = append(prefix, AlertHeaderName+": "+encodeHeaderWord(val)+eol...)
		}
	}
	cleanReason := sanitizeHeaderText(strings.TrimSpace(overrideReason))
	if cleanReason != "" {
		prefix = append(prefix, OverrideHeaderName+": "+encodeHeaderWord(cleanReason)+eol...)
	}
	if len(prefix) == 0 {
		return raw
	}
	out := make([]byte, 0, len(prefix)+len(raw))
	out = append(out, prefix...)
	out = append(out, raw...)
	return out
}

// StripUntrustedDLPHeaders removes any forged X-HermEX-DLP-* headers on
// unauthenticated intake while keeping all other headers and body intact.
func StripUntrustedDLPHeaders(raw []byte) []byte {
	const prefix = "x-hermex-dlp-"
	var out []byte
	copied := false
	i := 0
	for i < len(raw) {
		next := lineEnd(raw, i)
		line := raw[i:next]
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			if !copied {
				return raw
			}
			out = append(out, raw[i:]...)
			return out
		}
		if len(trimmed) >= len(prefix) && strings.HasPrefix(strings.ToLower(string(trimmed[:len(prefix)])), prefix) {
			if !copied {
				out = append([]byte(nil), raw[:i]...)
				copied = true
			}
			i = foldedHeaderEnd(raw, next)
			continue
		}
		if copied {
			out = append(out, line...)
		}
		i = next
	}
	if !copied {
		return raw
	}
	return out
}

func lineEnd(raw []byte, i int) int {
	for i < len(raw) && raw[i] != '\n' {
		i++
	}
	if i < len(raw) {
		i++
	}
	return i
}

func foldedHeaderEnd(raw []byte, end int) int {
	for end < len(raw) && (raw[end] == ' ' || raw[end] == '\t') {
		end = lineEnd(raw, end)
	}
	return end
}

func detectEOL(raw []byte) string {
	if bytes.Contains(raw, []byte("\r\n")) {
		return "\r\n"
	}
	return "\n"
}

func sanitizeHeaderText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\x00' {
			return -1
		}
		return r
	}, s)
}

func encodeHeaderWord(v string) string {
	for i := 0; i < len(v); i++ {
		if v[i] >= 0x80 {
			return stdmime.QEncoding.Encode("utf-8", v)
		}
	}
	return v
}

func domainOf(addr string) string {
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(addr[at+1:]))
}
