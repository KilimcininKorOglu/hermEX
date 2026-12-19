// Package antibec implements Exchange Set-ExternalInOutlook-style external
// sender tagging and warning banners alongside Anti-BEC display-name
// impersonation and IDN/lookalike domain detection.
package antibec

import (
	"bytes"
	"fmt"
	"mime"
	"net/mail"
	"regexp"
	"slices"
	"strings"

	"hermex/internal/directory"
)

// VIPCandidate represents one protected executive or directory user identity.
type VIPCandidate struct {
	DisplayName string
	Email       string
	Aliases     []string
}

// EvalInput holds the message metadata and scoped policy state for Anti-BEC evaluation.
type EvalInput struct {
	EnvelopeFrom    string
	RawMessage      []byte
	FromHeader      string
	ReplyToHeader   string
	Subject         string
	MessageID       string
	InternalDomains []string
	Policy          directory.AntiBECPolicy
	VIPs            []VIPCandidate
}

// EvalResult reports external classification, Anti-BEC detection details, and effective action.
type EvalResult struct {
	IsExternal    bool   `json:"is_external"`
	Allowlisted   bool   `json:"allowlisted"`
	BECMatched    bool   `json:"bec_matched"`
	MatchType     string `json:"match_type,omitempty"`
	MatchedTarget string `json:"matched_target,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Action        string `json:"action,omitempty"`
	SenderEmail   string `json:"sender_email"`
	SenderName    string `json:"sender_name,omitempty"`
	SenderDomain  string `json:"sender_domain,omitempty"`
	Subject       string `json:"subject,omitempty"`
	MessageID     string `json:"message_id,omitempty"`
	StampExternal bool   `json:"stamp_external"`
	ApplyBanner   bool   `json:"apply_banner"`
	SubjectPrefix string `json:"subject_prefix,omitempty"`
}

var emailInNameRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// Evaluate classifies whether a message is external and detects display-name
// spoofing, VIP impersonation, and lookalike/homograph sender or Reply-To domains.
func Evaluate(in EvalInput) EvalResult {
	meta := extractEvalMeta(in)
	res := EvalResult{
		SenderEmail:  meta.senderEmail,
		SenderName:   meta.senderName,
		SenderDomain: meta.senderDomain,
		Subject:      meta.subject,
		MessageID:    meta.messageID,
	}
	internalSet := normalizedDomainSet(in.InternalDomains)
	if isInternalSender(meta, internalSet) {
		return res
	}
	res.IsExternal = true
	if isAllowlisted(meta.senderEmail, meta.envEmail, in.Policy.Allowlist) {
		res.Allowlisted = true
		return res
	}
	applyExternalFlags(&res, in.Policy)
	if in.Policy.BECEnabled {
		evaluateAntiBECRules(&res, meta, in)
	}
	return res
}

type parsedEvalMeta struct {
	senderEmail  string
	senderName   string
	senderDomain string
	envEmail     string
	envDomain    string
	replyDomains []string
	subject      string
	messageID    string
}

func extractEvalMeta(in EvalInput) parsedEvalMeta {
	fromHdr, replyHdr, subj, msgID := in.FromHeader, in.ReplyToHeader, in.Subject, in.MessageID
	if len(in.RawMessage) > 0 {
		if msg, err := mail.ReadMessage(bytes.NewReader(in.RawMessage)); err == nil {
			if fromHdr == "" {
				fromHdr = msg.Header.Get("From")
			}
			if replyHdr == "" {
				replyHdr = msg.Header.Get("Reply-To")
			}
			if subj == "" {
				subj = decodeHeaderText(msg.Header.Get("Subject"))
			}
			if msgID == "" {
				msgID = strings.TrimSpace(msg.Header.Get("Message-ID"))
			}
		}
	}
	envEmail := strings.ToLower(strings.TrimSpace(in.EnvelopeFrom))
	senderName, senderEmail := parseFromNameAndEmail(fromHdr, envEmail)
	return parsedEvalMeta{
		senderEmail:  senderEmail,
		senderName:   senderName,
		senderDomain: emailDomainASCII(senderEmail),
		envEmail:     envEmail,
		envDomain:    emailDomainASCII(envEmail),
		replyDomains: extractReplyToDomains(replyHdr),
		subject:      strings.TrimSpace(subj),
		messageID:    strings.TrimSpace(msgID),
	}
}

func parseFromNameAndEmail(fromHdr, fallback string) (string, string) {
	if strings.TrimSpace(fromHdr) == "" {
		return "", fallback
	}
	if addr, err := mail.ParseAddress(fromHdr); err == nil {
		return strings.TrimSpace(decodeHeaderText(addr.Name)), strings.ToLower(strings.TrimSpace(addr.Address))
	}
	if list, err := mail.ParseAddressList(fromHdr); err == nil && len(list) > 0 {
		return strings.TrimSpace(decodeHeaderText(list[0].Name)), strings.ToLower(strings.TrimSpace(list[0].Address))
	}
	if m := emailInNameRe.FindString(fromHdr); m != "" {
		return "", strings.ToLower(strings.TrimSpace(m))
	}
	return "", fallback
}

func extractReplyToDomains(hdr string) []string {
	if strings.TrimSpace(hdr) == "" {
		return nil
	}
	list, err := mail.ParseAddressList(hdr)
	if err != nil {
		return nil
	}
	var out []string
	for i := range list {
		if d := emailDomainASCII(list[i].Address); d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

func decodeHeaderText(raw string) string {
	if raw == "" {
		return ""
	}
	dec, err := (&mime.WordDecoder{}).DecodeHeader(raw)
	if err != nil {
		return raw
	}
	return dec
}

func emailDomainASCII(addr string) string {
	local, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(addr)), "@")
	if !ok || local == "" || dom == "" {
		return ""
	}
	a, u := NormalizeDomain(dom)
	if a != "" {
		return a
	}
	return u
}

func normalizedDomainSet(doms []string) map[string]bool {
	out := make(map[string]bool, len(doms))
	for i := range doms {
		a, u := NormalizeDomain(doms[i])
		if a != "" {
			out[a] = true
		}
		if u != "" {
			out[u] = true
		}
	}
	return out
}

func isInternalSender(meta parsedEvalMeta, internalSet map[string]bool) bool {
	if len(internalSet) == 0 || meta.senderDomain == "" {
		return false
	}
	if !internalSet[meta.senderDomain] {
		return false
	}
	if meta.envDomain != "" && !internalSet[meta.envDomain] {
		return false
	}
	return true
}

func isAllowlisted(fromEmail, envEmail string, allowlist []string) bool {
	for i := range allowlist {
		pat := strings.ToLower(strings.TrimSpace(allowlist[i]))
		if matchesAllowPattern(pat, fromEmail) || (envEmail != "" && matchesAllowPattern(pat, envEmail)) {
			return true
		}
	}
	return false
}

func matchesAllowPattern(pat, addr string) bool {
	if pat == "" || addr == "" {
		return false
	}
	addr = strings.ToLower(strings.TrimSpace(addr))
	dom := emailDomainASCII(addr)
	if sub, ok := strings.CutPrefix(pat, "*."); ok {
		return dom == sub || strings.HasSuffix(dom, "."+sub)
	}
	if strings.Contains(pat, "@") {
		return addr == pat
	}
	return dom == pat
}

func applyExternalFlags(res *EvalResult, pol directory.AntiBECPolicy) {
	res.StampExternal = pol.ExternalTagEnabled
	res.ApplyBanner = pol.ExternalBannerEnabled
	res.SubjectPrefix = strings.TrimSpace(pol.ExternalSubjectPrefix)
}

func evaluateAntiBECRules(res *EvalResult, meta parsedEvalMeta, in EvalInput) {
	protected := buildProtectedDomains(in)
	if kind, target, reason := detectDisplayNameSpoof(meta, protected, in.VIPs); kind != "" {
		applyBECMatch(res, kind, target, reason, in.Policy.VIPAction)
	}
	if kind, target, reason := detectDomainSpoof(meta, protected, in.Policy.LookalikeMaxDistance); kind != "" {
		applyBECMatch(res, kind, target, reason, in.Policy.LookalikeAction)
	}
}

func buildProtectedDomains(in EvalInput) []string {
	var out []string
	if in.Policy.ProtectOwnDomains {
		out = appendNormalizedDomains(out, in.InternalDomains)
	}
	return appendNormalizedDomains(out, in.Policy.ProtectedDomains)
}

func appendNormalizedDomains(dst, raw []string) []string {
	for i := range raw {
		a, u := NormalizeDomain(raw[i])
		cand := a
		if cand == "" {
			cand = u
		}
		if cand != "" && !slices.Contains(dst, cand) {
			dst = append(dst, cand)
		}
	}
	return dst
}

func detectDisplayNameSpoof(meta parsedEvalMeta, protected []string, vips []VIPCandidate) (kind, target, reason string) {
	if meta.senderName == "" {
		return "", "", ""
	}
	if k, t, r := detectEmbeddedEmailSpoof(meta.senderName, meta.senderEmail, protected); k != "" {
		return k, t, r
	}
	normName := normalizePersonName(meta.senderName)
	if !eligiblePersonName(normName) {
		return "", "", ""
	}
	for i := range vips {
		if vipMatches(vips[i], normName, meta.senderEmail) {
			return MatchVIPImpersonation, vips[i].DisplayName, fmt.Sprintf("External sender display name %q impersonates %s", meta.senderName, vips[i].DisplayName)
		}
	}
	return "", "", ""
}

func detectEmbeddedEmailSpoof(displayName, actualEmail string, protected []string) (string, string, string) {
	matches := emailInNameRe.FindAllString(displayName, -1)
	for i := range matches {
		cand := strings.ToLower(strings.TrimSpace(matches[i]))
		candDom := emailDomainASCII(cand)
		if cand == actualEmail || candDom == "" {
			continue
		}
		if slices.Contains(protected, candDom) {
			return MatchDisplayEmailSpoof, cand, fmt.Sprintf("Display name embeds protected address %s from external sender %s", cand, actualEmail)
		}
	}
	return "", "", ""
}

func vipMatches(v VIPCandidate, normSenderName, senderEmail string) bool {
	if isVIPOwnAddress(v, senderEmail) {
		return false
	}
	if normalizePersonName(v.DisplayName) == normSenderName {
		return true
	}
	for i := range v.Aliases {
		if normalizePersonName(v.Aliases[i]) == normSenderName {
			return true
		}
	}
	return false
}

func isVIPOwnAddress(v VIPCandidate, senderEmail string) bool {
	if senderEmail == "" {
		return false
	}
	if v.Email != "" && strings.EqualFold(strings.TrimSpace(v.Email), senderEmail) {
		return true
	}
	for i := range v.Aliases {
		if strings.Contains(v.Aliases[i], "@") && strings.EqualFold(strings.TrimSpace(v.Aliases[i]), senderEmail) {
			return true
		}
	}
	return false
}

func normalizePersonName(raw string) string {
	folded := StripInvisibleAndFold(raw)
	fields := strings.Fields(folded)
	return strings.Join(fields, " ")
}

func eligiblePersonName(normName string) bool {
	if normName == "" {
		return false
	}
	if strings.Contains(normName, " ") {
		return true
	}
	return len([]rune(normName)) >= 5
}

func detectDomainSpoof(meta parsedEvalMeta, protected []string, maxDist int) (string, string, string) {
	candidates := []string{meta.senderDomain, meta.envDomain}
	candidates = append(candidates, meta.replyDomains...)
	for i := range candidates {
		dom := candidates[i]
		if dom == "" {
			continue
		}
		if k, t, r := MatchLookalike(dom, protected, maxDist); k != "" {
			return k, t, r
		}
	}
	return "", "", ""
}

func applyBECMatch(res *EvalResult, kind, target, reason, action string) {
	act := strings.ToLower(strings.TrimSpace(action))
	if !directory.ValidAntiBECAction(act) {
		act = directory.AntiBECActionTag
	}
	if !res.BECMatched || actionRank(act) > actionRank(res.Action) {
		res.BECMatched = true
		res.MatchType = kind
		res.MatchedTarget = target
		res.Reason = reason
		res.Action = act
	}
	if act == directory.AntiBECActionTag || act == directory.AntiBECActionJunk {
		res.ApplyBanner = true
	}
}

func actionRank(action string) int {
	switch action {
	case directory.AntiBECActionReject:
		return 4
	case directory.AntiBECActionQuarantine:
		return 3
	case directory.AntiBECActionJunk:
		return 2
	case directory.AntiBECActionTag:
		return 1
	default:
		return 0
	}
}
