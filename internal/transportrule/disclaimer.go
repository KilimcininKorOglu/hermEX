package transportrule

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"maps"
	stdmime "mime"
	"mime/quotedprintable"
	"net/textproto"
	"strconv"
	"strings"

	"hermex/internal/directory"
	hxmime "hermex/internal/mime"
	"hermex/internal/oxcmail"
	"hermex/internal/smime"
)

// DisclaimerOutcome classifies the result of applying disclaimers to one message.
type DisclaimerOutcome string

const (
	DisclaimerUnchanged     DisclaimerOutcome = "unchanged"
	DisclaimerApplied       DisclaimerOutcome = "applied"
	DisclaimerWrapped       DisclaimerOutcome = "wrapped"
	DisclaimerIgnored       DisclaimerOutcome = "ignored"
	DisclaimerSkippedDup    DisclaimerOutcome = "skipped_duplicate"
	DisclaimerSkippedSystem DisclaimerOutcome = "skipped_system"
	DisclaimerRejected      DisclaimerOutcome = "rejected"
)

// DisclaimerResult describes the rendered message bytes and disclaimer outcome.
type DisclaimerResult struct {
	Raw      []byte
	Outcome  DisclaimerOutcome
	RuleID   int64
	RuleName string
	Reason   string
}

var disclaimerPlaceholderKeys = []string{
	"name", "givenname", "surname", "title", "company",
	"department", "office", "office_phone", "mobile_phone",
	"email", "domain",
}

type renderedDisclaimer struct {
	ruleID   int64
	ruleName string
	op       directory.DisclaimerOp
	htmlDiv  string
	plainTxt string
	marker   string
}

// ApplyDisclaimers injects matched rule disclaimers into raw (or wraps/rejects
// protected messages per each rule's fallback policy). System auto-replies,
// DSN/MDN multipart/report messages, and null-sender messages are left intact.
func ApplyDisclaimers(raw []byte, sender string, profile map[string]string, disclaimers []directory.AppliedDisclaimer) DisclaimerResult {
	if len(disclaimers) == 0 {
		return DisclaimerResult{Raw: raw, Outcome: DisclaimerUnchanged}
	}
	if isSystemMail(raw, sender) {
		return DisclaimerResult{Raw: raw, Outcome: DisclaimerSkippedSystem}
	}
	cur := raw
	finalOutcome := DisclaimerUnchanged
	for i := range disclaimers {
		step := applyOneDisclaimer(cur, sender, profile, disclaimers[i])
		if step.Outcome == DisclaimerRejected {
			return DisclaimerResult{
				Raw:      raw,
				Outcome:  DisclaimerRejected,
				RuleID:   step.RuleID,
				RuleName: step.RuleName,
				Reason:   step.Reason,
			}
		}
		cur = step.Raw
		finalOutcome = mergeOutcome(finalOutcome, step.Outcome)
	}
	return DisclaimerResult{Raw: cur, Outcome: finalOutcome}
}

func mergeOutcome(prev, next DisclaimerOutcome) DisclaimerOutcome {
	if next == DisclaimerWrapped || prev == DisclaimerWrapped {
		return DisclaimerWrapped
	}
	if next == DisclaimerApplied || prev == DisclaimerApplied {
		return DisclaimerApplied
	}
	if prev == DisclaimerUnchanged {
		return next
	}
	return prev
}

func applyOneDisclaimer(raw []byte, sender string, profile map[string]string, item directory.AppliedDisclaimer) DisclaimerResult {
	rd := renderDisclaimerTemplate(item, profile)
	if rd.htmlDiv == "" && rd.plainTxt == "" {
		return DisclaimerResult{Raw: raw, Outcome: DisclaimerUnchanged}
	}
	p := parseForRewrite(raw)
	if wrappedAlready(p, rd) {
		return DisclaimerResult{Raw: raw, Outcome: DisclaimerSkippedDup, RuleID: rd.ruleID, RuleName: rd.ruleName}
	}
	if !isProtectedMessage(raw, p) {
		edited, state := rewriteEntity(p, rd, true)
		switch state {
		case treeDuplicate:
			return DisclaimerResult{Raw: raw, Outcome: DisclaimerSkippedDup, RuleID: rd.ruleID, RuleName: rd.ruleName}
		case treeEdited:
			return DisclaimerResult{Raw: edited, Outcome: DisclaimerApplied, RuleID: rd.ruleID, RuleName: rd.ruleName}
		}
	}
	return applyDisclaimerFallback(raw, p, sender, rd)
}

func renderDisclaimerTemplate(item directory.AppliedDisclaimer, profile map[string]string) renderedDisclaimer {
	subHTML := substitutePlaceholders(item.Op.HTML, profile, true)
	marker := disclaimerMarker(item.RuleID)
	div := `<div data-hermex-disclaimer="` + strconv.FormatInt(item.RuleID, 10) + `">` + subHTML + `</div>`
	plain := strings.TrimSpace(item.Op.Text)
	if plain != "" {
		plain = substitutePlaceholders(plain, profile, false)
	} else {
		plain = oxcmail.HTMLText(subHTML)
	}
	return renderedDisclaimer{
		ruleID:   item.RuleID,
		ruleName: item.RuleName,
		op:       item.Op,
		htmlDiv:  div,
		plainTxt: strings.TrimSpace(plain),
		marker:   marker,
	}
}

func disclaimerMarker(ruleID int64) string {
	return `data-hermex-disclaimer="` + strconv.FormatInt(ruleID, 10) + `"`
}

func substitutePlaceholders(tpl string, profile map[string]string, escapeHTML bool) string {
	out := tpl
	for i := range disclaimerPlaceholderKeys {
		k := disclaimerPlaceholderKeys[i]
		val := profile[k]
		if escapeHTML {
			val = html.EscapeString(val)
		}
		out = strings.ReplaceAll(out, "{"+k+"}", val)
	}
	return out
}

func isSystemMail(raw []byte, sender string) bool {
	if strings.TrimSpace(sender) == "" {
		return true
	}
	p := hxmime.ParseStructure(raw)
	if p.Type == "multipart" && p.Subtype == "report" {
		return true
	}
	autoSub := strings.TrimSpace(p.Header().Get("Auto-Submitted"))
	return autoSub != "" && !strings.EqualFold(autoSub, "no")
}

func parseForRewrite(raw []byte) *hxmime.Part {
	p := hxmime.ParseStructure(raw)
	if p.Type == "multipart" && len(p.Children) == 0 && !bytes.Contains(raw, []byte("\r\n")) {
		crlf := bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n"))
		return hxmime.ParseStructure(crlf)
	}
	return p
}

func isProtectedMessage(raw []byte, p *hxmime.Part) bool {
	if smime.IsSMIME(raw) {
		return true
	}
	return p.Type == "multipart" && p.Subtype == "encrypted"
}

func wrappedAlready(p *hxmime.Part, rd renderedDisclaimer) bool {
	if p.Type != "multipart" || p.Subtype != "mixed" || len(p.Children) < 2 {
		return false
	}
	return subtreeContainsDisclaimer(p.Children[0], rd)
}

func subtreeContainsDisclaimer(p *hxmime.Part, rd renderedDisclaimer) bool {
	if p == nil || p.Disposition == "attachment" {
		return false
	}
	if p.Type == "text" {
		return textPartHasDisclaimer(p, rd)
	}
	for i := range p.Children {
		if subtreeContainsDisclaimer(p.Children[i], rd) {
			return true
		}
	}
	return false
}

type treeEditState int

const (
	treeNoTextPart treeEditState = iota
	treeEdited
	treeDuplicate
)

func rewriteEntity(p *hxmime.Part, rd renderedDisclaimer, isRoot bool) ([]byte, treeEditState) {
	if !isRoot && p.Disposition == "attachment" {
		return fullPartBytes(p), treeNoTextPart
	}
	if p.Type == "text" {
		return rewriteTextLeaf(p, rd, isRoot)
	}
	if p.Type == "multipart" && len(p.Children) > 0 {
		return rewriteMultipart(p, rd)
	}
	return fullPartBytes(p), treeNoTextPart
}

func rewriteTextLeaf(p *hxmime.Part, rd renderedDisclaimer, isRoot bool) ([]byte, treeEditState) {
	switch p.Subtype {
	case "html":
		return rewriteHTMLPart(p, rd, isRoot)
	case "plain":
		return rewritePlainPart(p, rd, isRoot)
	default:
		return fullPartBytes(p), treeNoTextPart
	}
}

func rewriteHTMLPart(p *hxmime.Part, rd renderedDisclaimer, isRoot bool) ([]byte, treeEditState) {
	orig, err := p.DecodedText()
	if err != nil {
		return fullPartBytes(p), treeNoTextPart
	}
	if htmlHasDisclaimer(orig, rd) {
		return fullPartBytes(p), treeDuplicate
	}
	updated := injectHTMLDisclaimer(orig, rd.htmlDiv, rd.op.Location)
	return encodeUpdatedTextEntity(p, "text/html", updated, isRoot), treeEdited
}

func rewritePlainPart(p *hxmime.Part, rd renderedDisclaimer, isRoot bool) ([]byte, treeEditState) {
	if rd.plainTxt == "" {
		return fullPartBytes(p), treeNoTextPart
	}
	orig, err := p.DecodedText()
	if err != nil {
		return fullPartBytes(p), treeNoTextPart
	}
	if plainHasDisclaimer(orig, rd.plainTxt) {
		return fullPartBytes(p), treeDuplicate
	}
	updated := injectPlainDisclaimer(orig, rd.plainTxt, rd.op.Location)
	return encodeUpdatedTextEntity(p, "text/plain", updated, isRoot), treeEdited
}

func textPartHasDisclaimer(p *hxmime.Part, rd renderedDisclaimer) bool {
	txt, err := p.DecodedText()
	if err != nil {
		return false
	}
	if p.Subtype == "html" {
		return htmlHasDisclaimer(txt, rd)
	}
	if p.Subtype == "plain" {
		return plainHasDisclaimer(txt, rd.plainTxt)
	}
	return false
}

func htmlHasDisclaimer(orig string, rd renderedDisclaimer) bool {
	if strings.Contains(orig, rd.marker) {
		return true
	}
	if rd.plainTxt == "" {
		return false
	}
	return strings.Contains(collapseSpace(oxcmail.HTMLText(orig)), collapseSpace(rd.plainTxt))
}

func plainHasDisclaimer(orig, plainTxt string) bool {
	needle := collapseSpace(plainTxt)
	if needle == "" {
		return false
	}
	return strings.Contains(normalizeQuotedText(orig), needle)
}

func normalizeQuotedText(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimLeft(lines[i], "> \t")
	}
	return collapseSpace(strings.Join(lines, " "))
}

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func injectHTMLDisclaimer(orig, htmlDiv, location string) string {
	if location == directory.DisclaimerPrepend {
		if idx := findHTMLOpenEnd(orig, "<body"); idx >= 0 {
			return orig[:idx] + "\r\n" + htmlDiv + "\r\n" + orig[idx:]
		}
		if idx := findHTMLOpenEnd(orig, "<html"); idx >= 0 {
			return orig[:idx] + "\r\n" + htmlDiv + "\r\n" + orig[idx:]
		}
		return htmlDiv + "\r\n" + orig
	}
	low := strings.ToLower(orig)
	if idx := strings.LastIndex(low, "</body>"); idx >= 0 {
		return orig[:idx] + "\r\n" + htmlDiv + "\r\n" + orig[idx:]
	}
	if idx := strings.LastIndex(low, "</html>"); idx >= 0 {
		return orig[:idx] + "\r\n" + htmlDiv + "\r\n" + orig[idx:]
	}
	return orig + "\r\n" + htmlDiv
}

func findHTMLOpenEnd(s, prefix string) int {
	low := strings.ToLower(s)
	start := strings.Index(low, prefix)
	if start < 0 {
		return -1
	}
	pos := start + len(prefix)
	if pos < len(low) && low[pos] != '>' && low[pos] != ' ' && low[pos] != '\t' && low[pos] != '\r' && low[pos] != '\n' {
		return -1
	}
	rel := strings.IndexByte(s[start:], '>')
	if rel < 0 {
		return -1
	}
	return start + rel + 1
}

func injectPlainDisclaimer(orig, plainTxt, location string) string {
	trimmed := strings.TrimRight(orig, "\r\n")
	if location == directory.DisclaimerPrepend {
		if trimmed == "" {
			return plainTxt + "\r\n"
		}
		return plainTxt + "\r\n\r\n" + strings.TrimLeft(orig, "\r\n")
	}
	if trimmed == "" {
		return plainTxt + "\r\n"
	}
	return trimmed + "\r\n\r\n" + plainTxt + "\r\n"
}

func encodeUpdatedTextEntity(p *hxmime.Part, mediaType, text string, isRoot bool) []byte {
	hdr := rewriteEntityHeaders(p.RawHeader(), []headerKV{
		{name: "Content-Type", value: mediaType + `; charset="utf-8"`},
		{name: "Content-Transfer-Encoding", value: "quoted-printable"},
	}, isRoot)
	var body bytes.Buffer
	qpw := quotedprintable.NewWriter(&body)
	if n, err := qpw.Write([]byte(text)); err != nil || n != len(text) {
		return fullPartBytes(p)
	}
	if err := qpw.Close(); err != nil {
		return fullPartBytes(p)
	}
	out := make([]byte, 0, len(hdr)+body.Len())
	out = append(out, hdr...)
	out = append(out, body.Bytes()...)
	return out
}

func rewriteMultipart(p *hxmime.Part, rd renderedDisclaimer) ([]byte, treeEditState) {
	allChildren := p.Subtype == "alternative"
	parts := make([][]byte, len(p.Children))
	state := treeNoTextPart
	stopAfterEdit := false
	for i := range p.Children {
		if stopAfterEdit {
			parts[i] = fullPartBytes(p.Children[i])
			continue
		}
		cb, cs := rewriteEntity(p.Children[i], rd, false)
		parts[i] = cb
		state, stopAfterEdit = combineMultipartState(state, cs, allChildren)
	}
	if state != treeEdited {
		return fullPartBytes(p), state
	}
	return rebuildMultipart(p, parts), treeEdited
}

func combineMultipartState(cur, child treeEditState, editAll bool) (next treeEditState, stop bool) {
	if child == treeDuplicate {
		return treeDuplicate, true
	}
	if child == treeEdited {
		return treeEdited, !editAll
	}
	return cur, false
}

func rebuildMultipart(p *hxmime.Part, parts [][]byte) []byte {
	boundary := p.Params["boundary"]
	rawHdr := p.RawHeader()
	if boundary == "" || partsContainBoundary(parts, boundary) {
		newBoundary := safeBoundary(parts)
		rawHdr = updateContentTypeBoundary(rawHdr, "multipart/"+p.Subtype, p.Params, newBoundary)
		boundary = newBoundary
	}
	var out []byte
	out = append(out, rawHdr...)
	for i := range parts {
		out = append(out, "--"+boundary+"\r\n"...)
		out = append(out, parts[i]...)
		out = append(out, "\r\n"...)
	}
	out = append(out, "--"+boundary+"--\r\n"...)
	return out
}

func partsContainBoundary(parts [][]byte, boundary string) bool {
	marker := []byte("--" + boundary)
	for i := range parts {
		if bytes.Contains(parts[i], marker) {
			return true
		}
	}
	return false
}

func safeBoundary(parts [][]byte) string {
	for range 8 {
		b := randomHexBoundary("hmxd")
		if !partsContainBoundary(parts, b) {
			return b
		}
	}
	return randomHexBoundary("hmxwrap")
}

func randomHexBoundary(prefix string) string {
	var buf [12]byte
	if n, err := rand.Read(buf[:]); err != nil || n != len(buf) {
		return prefix + "-fallback-boundary"
	}
	return prefix + "-" + hex.EncodeToString(buf[:])
}

func fullPartBytes(p *hxmime.Part) []byte {
	hdr := p.RawHeader()
	body := p.RawBody()
	out := make([]byte, 0, len(hdr)+len(body))
	out = append(out, hdr...)
	out = append(out, body...)
	return out
}

type headerKV struct {
	name  string
	value string
}

func rewriteEntityHeaders(rawHdr []byte, replacements []headerKV, ensureMIMEVersion bool) []byte {
	eol := detectEOL(rawHdr)
	lines, blankLine := splitHeaderBlockLines(rawHdr)
	seen := make(map[string]bool, len(replacements))
	hasMIME := false
	out := make([]byte, 0, len(rawHdr)+64)
	for i := range lines {
		key := strings.ToLower(headerGroupName(lines[i]))
		if key == "mime-version" {
			hasMIME = true
		}
		if rep, ok := findReplacement(key, replacements); ok {
			if !seen[key] {
				out = append(out, rep.name+": "+rep.value+eol...)
				seen[key] = true
			}
			continue
		}
		out = append(out, lines[i]...)
	}
	out = appendMissingHeaders(out, replacements, seen, ensureMIMEVersion && !hasMIME, eol)
	out = append(out, blankLine...)
	return out
}

func appendMissingHeaders(out []byte, replacements []headerKV, seen map[string]bool, needMIME bool, eol string) []byte {
	if needMIME {
		out = append(out, "MIME-Version: 1.0"+eol...)
	}
	for i := range replacements {
		k := strings.ToLower(replacements[i].name)
		if !seen[k] {
			out = append(out, replacements[i].name+": "+replacements[i].value+eol...)
			seen[k] = true
		}
	}
	return out
}

func findReplacement(lowerKey string, replacements []headerKV) (headerKV, bool) {
	for i := range replacements {
		if strings.EqualFold(lowerKey, replacements[i].name) {
			return replacements[i], true
		}
	}
	return headerKV{}, false
}

func splitHeaderBlockLines(rawHdr []byte) (groups [][]byte, blank []byte) {
	i := 0
	for i < len(rawHdr) {
		next := lineEnd(rawHdr, i)
		trimmed := bytes.TrimRight(rawHdr[i:next], "\r\n")
		if len(trimmed) == 0 {
			return groups, rawHdr[i:next]
		}
		end := foldedHeaderEnd(rawHdr, next)
		groups = append(groups, rawHdr[i:end])
		i = end
	}
	return groups, []byte("\r\n")
}

func headerGroupName(group []byte) string {
	before, _, found := bytes.Cut(group, []byte{':'})
	if !found {
		return ""
	}
	return strings.TrimSpace(string(before))
}

func updateContentTypeBoundary(rawHdr []byte, mediaType string, params map[string]string, boundary string) []byte {
	merged := make(map[string]string, len(params)+1)
	maps.Copy(merged, params)
	merged["boundary"] = boundary
	formatted := stdmime.FormatMediaType(mediaType, merged)
	if formatted == "" {
		formatted = mediaType + `; boundary="` + boundary + `"`
	}
	return rewriteEntityHeaders(rawHdr, []headerKV{{name: "Content-Type", value: formatted}}, false)
}

func applyDisclaimerFallback(raw []byte, p *hxmime.Part, sender string, rd renderedDisclaimer) DisclaimerResult {
	switch rd.op.FallbackAction {
	case directory.DisclaimerFallbackReject:
		return DisclaimerResult{
			Raw:      raw,
			Outcome:  DisclaimerRejected,
			RuleID:   rd.ruleID,
			RuleName: rd.ruleName,
			Reason:   fmt.Sprintf("disclaimer required by transport rule %q cannot be applied to protected message", rd.ruleName),
		}
	case directory.DisclaimerFallbackWrap:
		return DisclaimerResult{
			Raw:      wrapOriginalWithDisclaimer(raw, p.Header(), sender, rd),
			Outcome:  DisclaimerWrapped,
			RuleID:   rd.ruleID,
			RuleName: rd.ruleName,
		}
	default:
		return DisclaimerResult{
			Raw:      raw,
			Outcome:  DisclaimerIgnored,
			RuleID:   rd.ruleID,
			RuleName: rd.ruleName,
		}
	}
}

var wrapCopiedHeaders = []string{
	"From", "To", "Cc", "Reply-To", "Sender", "Subject", "Date",
	"In-Reply-To", "References", "Thread-Topic", "Thread-Index",
	"Importance", "Authentication-Results", "X-Spam-Flag", "X-Spam-Status", "X-Spam-Score",
}

// wrapOriginalWithDisclaimer encloses an unmodifiable message in an RFC 5703 §6
// multipart/mixed wrapper carrying the disclaimer and an untouched message/rfc822 attachment.
func wrapOriginalWithDisclaimer(raw []byte, hdr textproto.MIMEHeader, sender string, rd renderedDisclaimer) []byte {
	mixB := safeBoundary([][]byte{raw})
	altB := randomHexBoundary("hmxalt")

	out := make([]byte, 0, len(raw)+1024)
	out = appendWrapOuterHeaders(out, hdr, sender, mixB)
	out = append(out, "\r\n--"+mixB+"\r\n"...)
	out = appendWrapDisclaimerPart(out, altB, rd)
	out = append(out, "--"+mixB+"\r\n"...)
	out = append(out, "Content-Type: message/rfc822; name=\"original.eml\"\r\n"...)
	out = append(out, "Content-Disposition: attachment; filename=\"original.eml\"\r\n"...)
	out = append(out, "Content-Transfer-Encoding: "+rfc822TransferEncoding(raw)+"\r\n\r\n"...)
	out = append(out, raw...)
	out = append(out, "\r\n--"+mixB+"--\r\n"...)
	return out
}

func appendWrapOuterHeaders(out []byte, hdr textproto.MIMEHeader, sender, mixB string) []byte {
	for i := range wrapCopiedHeaders {
		name := wrapCopiedHeaders[i]
		vals := hdr.Values(name)
		for j := range vals {
			line := formatASCIIOrRFC2047(name, vals[j])
			if line != "" {
				out = append(out, line...)
			}
		}
	}
	loops := hdr.Values(LoopHeaderName)
	for i := range loops {
		out = append(out, formatHeaderLine(LoopHeaderName, loops[i], "\r\n")...)
	}
	dom := domainOf(sender)
	if dom == "" {
		dom = "localhost"
	}
	out = append(out, "Message-ID: <"+randomHexBoundary("wrap")+"@"+dom+">\r\n"...)
	out = append(out, "MIME-Version: 1.0\r\n"...)
	out = append(out, "Content-Type: multipart/mixed; boundary=\""+mixB+"\"\r\n"...)
	return out
}

func formatASCIIOrRFC2047(name, val string) string {
	clean := sanitizeHeaderText(strings.TrimSpace(val))
	if clean == "" {
		return ""
	}
	if needsRFC2047(clean) && !strings.Contains(clean, "=?") {
		clean = stdmime.QEncoding.Encode("utf-8", clean)
	}
	return name + ": " + clean + "\r\n"
}

func appendWrapDisclaimerPart(out []byte, altB string, rd renderedDisclaimer) []byte {
	out = append(out, "Content-Type: multipart/alternative; boundary=\""+altB+"\"\r\n\r\n"...)
	if rd.plainTxt != "" {
		out = append(out, "--"+altB+"\r\n"...)
		out = append(out, "Content-Type: text/plain; charset=\"utf-8\"\r\n"...)
		out = append(out, "Content-Transfer-Encoding: quoted-printable\r\n\r\n"...)
		out = append(out, encodeQP(rd.plainTxt+"\r\n")...)
		out = append(out, "\r\n"...)
	}
	out = append(out, "--"+altB+"\r\n"...)
	out = append(out, "Content-Type: text/html; charset=\"utf-8\"\r\n"...)
	out = append(out, "Content-Transfer-Encoding: quoted-printable\r\n\r\n"...)
	out = append(out, encodeQP("<html><body>\r\n"+rd.htmlDiv+"\r\n</body></html>\r\n")...)
	out = append(out, "\r\n--"+altB+"--\r\n"...)
	return out
}

func encodeQP(s string) []byte {
	var b bytes.Buffer
	w := quotedprintable.NewWriter(&b)
	if n, err := w.Write([]byte(s)); err != nil || n != len(s) {
		return []byte(s)
	}
	if err := w.Close(); err != nil {
		return []byte(s)
	}
	return b.Bytes()
}

func rfc822TransferEncoding(raw []byte) string {
	for i := range len(raw) {
		if raw[i] > 127 {
			return "8bit"
		}
	}
	return "7bit"
}
