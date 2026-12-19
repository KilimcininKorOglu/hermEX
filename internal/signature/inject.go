package signature

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	stdmime "mime"
	"mime/quotedprintable"
	"net/textproto"
	"strings"

	"hermex/internal/directory"
	hxmime "hermex/internal/mime"
	"hermex/internal/smime"
)

// ApplyOutcome classifies the result of injecting central signatures and banners.
type ApplyOutcome string

const (
	OutcomeUnchanged     ApplyOutcome = "unchanged"
	OutcomeApplied       ApplyOutcome = "applied"
	OutcomeWrapped       ApplyOutcome = "wrapped"
	OutcomeIgnored       ApplyOutcome = "ignored"
	OutcomeSkippedDup    ApplyOutcome = "skipped_duplicate"
	OutcomeSkippedSystem ApplyOutcome = "skipped_system"
	OutcomeRejected      ApplyOutcome = "rejected"
)

// ApplyResult describes the rewritten message bytes and injection outcome.
type ApplyResult struct {
	Raw      []byte
	Outcome  ApplyOutcome
	Reason   string
	HasPhoto bool
}

type renderPayload struct {
	topHTML    []string
	bottomHTML []string
	topText    []string
	bottomText []string
	markers    []string
	photo      photoRef
}

// Apply injects the matched central signature and active campaign banners into
// raw, embedding {photo} as an RFC 2387/2392 multipart/related CID inline part.
func Apply(raw []byte, sender string, match MatchResult, photo []byte) ApplyResult {
	if match.Template == nil && len(match.Banners) == 0 {
		return ApplyResult{Raw: raw, Outcome: OutcomeUnchanged}
	}
	if isSystemMail(raw, sender) {
		return ApplyResult{Raw: raw, Outcome: OutcomeSkippedSystem}
	}
	pRef := buildPhotoRef(photo, sender, false)
	var sigBlock *RenderedBlock
	if match.Template != nil {
		b := renderSignatureBlock(*match.Template, sender, match.Profile, &pRef)
		sigBlock = &b
	}
	banners := renderBannerBlocks(match.Banners, sender, match.Profile, &pRef)
	p := parseForRewrite(raw)
	if isProtectedMessage(raw, p) {
		return applyProtectedFallback(raw, p, sender, match, sigBlock, banners, pRef)
	}
	return applyUnprotected(raw, p, sigBlock, banners, pRef)
}

func applyUnprotected(raw []byte, p *hxmime.Part, sig *RenderedBlock, banners []RenderedBlock, pRef photoRef) ApplyResult {
	existingHTML := collectSubtreeText(p, "html")
	payload := buildFilteredPayload(existingHTML, sig, banners, pRef)
	if len(payload.topHTML) == 0 && len(payload.bottomHTML) == 0 && len(payload.topText) == 0 && len(payload.bottomText) == 0 {
		return ApplyResult{Raw: raw, Outcome: OutcomeSkippedDup}
	}
	edited, editedState := rewriteTree(p, payload, true)
	if editedState == treeNoChange {
		return ApplyResult{Raw: raw, Outcome: OutcomeSkippedDup}
	}
	if payload.photo.used {
		edited = attachRelatedPhoto(edited, payload.photo)
	}
	return ApplyResult{Raw: edited, Outcome: OutcomeApplied, HasPhoto: payload.photo.used}
}

func buildFilteredPayload(existingHTML string, sig *RenderedBlock, banners []RenderedBlock, pRef photoRef) renderPayload {
	var pl renderPayload
	pl.photo = pRef
	top, above, below := partitionBanners(banners)
	for i := range top {
		if !strings.Contains(existingHTML, top[i].Marker) {
			pl.topHTML = append(pl.topHTML, top[i].HTML)
			pl.topText = appendNonEmpty(pl.topText, top[i].Text)
			pl.markers = append(pl.markers, top[i].Marker)
		}
	}
	for i := range above {
		if !strings.Contains(existingHTML, above[i].Marker) {
			pl.bottomHTML = append(pl.bottomHTML, above[i].HTML)
			pl.bottomText = appendNonEmpty(pl.bottomText, above[i].Text)
			pl.markers = append(pl.markers, above[i].Marker)
		}
	}
	if sig != nil && !strings.Contains(existingHTML, sig.Marker) {
		pl.bottomHTML = append(pl.bottomHTML, sig.HTML)
		pl.bottomText = appendNonEmpty(pl.bottomText, sig.Text)
		pl.markers = append(pl.markers, sig.Marker)
	}
	for i := range below {
		if !strings.Contains(existingHTML, below[i].Marker) {
			pl.bottomHTML = append(pl.bottomHTML, below[i].HTML)
			pl.bottomText = appendNonEmpty(pl.bottomText, below[i].Text)
			pl.markers = append(pl.markers, below[i].Marker)
		}
	}
	return pl
}

func appendNonEmpty(dst []string, val string) []string {
	if strings.TrimSpace(val) == "" {
		return dst
	}
	return append(dst, val)
}

func strictestFallback(match MatchResult) string {
	best := directory.SignatureFallbackIgnore
	consider := func(fb string) {
		if fb == directory.SignatureFallbackReject {
			best = directory.SignatureFallbackReject
		} else if fb == directory.SignatureFallbackWrap && best != directory.SignatureFallbackReject {
			best = directory.SignatureFallbackWrap
		}
	}
	if match.Template != nil {
		consider(match.Template.FallbackAction)
	}
	for i := range match.Banners {
		consider(match.Banners[i].FallbackAction)
	}
	return best
}

func applyProtectedFallback(raw []byte, p *hxmime.Part, sender string, match MatchResult, sig *RenderedBlock, banners []RenderedBlock, pRef photoRef) ApplyResult {
	switch strictestFallback(match) {
	case directory.SignatureFallbackReject:
		return ApplyResult{
			Raw:     raw,
			Outcome: OutcomeRejected,
			Reason:  "central signature policy rejects protected message that cannot be modified",
		}
	case directory.SignatureFallbackWrap:
		pl := buildFilteredPayload("", sig, banners, pRef)
		wrapped := wrapOriginal(raw, p.Header(), sender, pl)
		return ApplyResult{Raw: wrapped, Outcome: OutcomeWrapped, HasPhoto: pl.photo.used}
	default:
		return ApplyResult{Raw: raw, Outcome: OutcomeIgnored}
	}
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
		return hxmime.ParseStructure(bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n")))
	}
	return p
}

func isProtectedMessage(raw []byte, p *hxmime.Part) bool {
	return smime.IsSMIME(raw) || (p.Type == "multipart" && p.Subtype == "encrypted")
}

func collectSubtreeText(p *hxmime.Part, subtype string) string {
	if p == nil || p.Disposition == "attachment" {
		return ""
	}
	if p.Type == "text" && p.Subtype == subtype {
		txt, err := p.DecodedText()
		if err != nil {
			return ""
		}
		return txt
	}
	var b strings.Builder
	for i := range p.Children {
		if sub := collectSubtreeText(p.Children[i], subtype); sub != "" {
			if _, err := b.WriteString(sub); err != nil {
				return b.String()
			}
		}
	}
	return b.String()
}

type editState int

const (
	treeNoChange editState = iota
	treeChanged
)

func rewriteTree(p *hxmime.Part, pl renderPayload, isRoot bool) ([]byte, editState) {
	if !isRoot && p.Disposition == "attachment" {
		return fullPartBytes(p), treeNoChange
	}
	if p.Type == "text" {
		return rewriteTextPart(p, pl, isRoot)
	}
	if p.Type == "multipart" && len(p.Children) > 0 {
		return rewriteMultipartPart(p, pl)
	}
	return fullPartBytes(p), treeNoChange
}

func rewriteTextPart(p *hxmime.Part, pl renderPayload, isRoot bool) ([]byte, editState) {
	orig, err := p.DecodedText()
	if err != nil {
		return fullPartBytes(p), treeNoChange
	}
	switch p.Subtype {
	case "html":
		if len(pl.topHTML) == 0 && len(pl.bottomHTML) == 0 {
			return fullPartBytes(p), treeNoChange
		}
		updated := injectHTMLBlocks(orig, pl.topHTML, pl.bottomHTML)
		return encodeTextEntity(p, "text/html", updated, isRoot), treeChanged
	case "plain":
		if len(pl.topText) == 0 && len(pl.bottomText) == 0 {
			return fullPartBytes(p), treeNoChange
		}
		updated := injectPlainBlocks(orig, pl.topText, pl.bottomText)
		return encodeTextEntity(p, "text/plain", updated, isRoot), treeChanged
	default:
		return fullPartBytes(p), treeNoChange
	}
}

func injectHTMLBlocks(orig string, top, bottom []string) string {
	out := orig
	if len(top) > 0 {
		topStr := strings.Join(top, "\r\n")
		if idx := findHTMLOpenEnd(out, "<body"); idx >= 0 {
			out = out[:idx] + "\r\n" + topStr + "\r\n" + out[idx:]
		} else if idx := findHTMLOpenEnd(out, "<html"); idx >= 0 {
			out = out[:idx] + "\r\n" + topStr + "\r\n" + out[idx:]
		} else {
			out = topStr + "\r\n" + out
		}
	}
	if len(bottom) > 0 {
		botStr := strings.Join(bottom, "\r\n")
		low := strings.ToLower(out)
		if idx := strings.LastIndex(low, "</body>"); idx >= 0 {
			out = out[:idx] + "\r\n" + botStr + "\r\n" + out[idx:]
		} else if idx := strings.LastIndex(low, "</html>"); idx >= 0 {
			out = out[:idx] + "\r\n" + botStr + "\r\n" + out[idx:]
		} else {
			out = out + "\r\n" + botStr
		}
	}
	return out
}

func injectPlainBlocks(orig string, top, bottom []string) string {
	out := orig
	if len(top) > 0 {
		out = strings.Join(top, "\r\n\r\n") + "\r\n\r\n" + strings.TrimLeft(out, "\r\n")
	}
	if len(bottom) > 0 {
		trimmed := strings.TrimRight(out, "\r\n")
		if trimmed == "" {
			return strings.Join(bottom, "\r\n\r\n") + "\r\n"
		}
		out = trimmed + "\r\n\r\n" + strings.Join(bottom, "\r\n\r\n") + "\r\n"
	}
	return out
}

func findHTMLOpenEnd(s, prefix string) int {
	low := strings.ToLower(s)
	start := strings.Index(low, prefix)
	if start < 0 {
		return -1
	}
	pos := start + len(prefix)
	if pos < len(low) && !strings.ContainsRune("> \t\r\n", rune(low[pos])) {
		return -1
	}
	rel := strings.IndexByte(s[start:], '>')
	if rel < 0 {
		return -1
	}
	return start + rel + 1
}

func rewriteMultipartPart(p *hxmime.Part, pl renderPayload) ([]byte, editState) {
	editAll := p.Subtype == "alternative"
	parts := make([][]byte, len(p.Children))
	changed := false
	for i := range p.Children {
		if changed && !editAll {
			parts[i] = fullPartBytes(p.Children[i])
			continue
		}
		cb, cs := rewriteTree(p.Children[i], pl, false)
		parts[i] = cb
		if cs == treeChanged {
			changed = true
		}
	}
	if !changed {
		return fullPartBytes(p), treeNoChange
	}
	return rebuildMultipart(p, parts), treeChanged
}

// attachRelatedPhoto wraps the HTML/body entity in multipart/related (RFC 2387)
// with the sender photo attached via Content-ID (RFC 2392), preserving outer
// multipart/mixed attachments untouched.
func attachRelatedPhoto(raw []byte, pRef photoRef) []byte {
	p := parseForRewrite(raw)
	if p.Type == "multipart" && p.Subtype == "mixed" && len(p.Children) > 0 {
		parts := make([][]byte, len(p.Children))
		wrapped := false
		for i := range p.Children {
			if !wrapped && p.Children[i].Disposition != "attachment" && hasHTMLPart(p.Children[i]) {
				parts[i] = wrapEntityRelated(p.Children[i], pRef, false)
				wrapped = true
				continue
			}
			parts[i] = fullPartBytes(p.Children[i])
		}
		if wrapped {
			return rebuildMultipart(p, parts)
		}
		return raw
	}
	if hasHTMLPart(p) {
		return wrapEntityRelated(p, pRef, true)
	}
	return raw
}

func hasHTMLPart(p *hxmime.Part) bool {
	if p == nil || p.Disposition == "attachment" {
		return false
	}
	if p.Type == "text" && p.Subtype == "html" {
		return true
	}
	for i := range p.Children {
		if hasHTMLPart(p.Children[i]) {
			return true
		}
	}
	return false
}

func innerEntityBytes(p *hxmime.Part, isRoot bool) []byte {
	if !isRoot {
		return fullPartBytes(p)
	}
	var out []byte
	for _, k := range []string{"Content-Type", "Content-Transfer-Encoding", "Content-Disposition", "Content-ID"} {
		if v := p.Header().Get(k); v != "" {
			out = append(out, k+": "+v+"\r\n"...)
		}
	}
	out = append(out, "\r\n"...)
	return append(out, p.RawBody()...)
}

func wrapEntityRelated(p *hxmime.Part, pRef photoRef, isRoot bool) []byte {
	photoPart := buildCIDPhotoPart(pRef)
	if p.Type == "multipart" && p.Subtype == "related" && len(p.Children) > 0 {
		parts := make([][]byte, 0, len(p.Children)+1)
		for i := range p.Children {
			parts = append(parts, fullPartBytes(p.Children[i]))
		}
		parts = append(parts, photoPart)
		return rebuildMultipart(p, parts)
	}
	boundary := randomBoundary("hmxrel")
	outerCT := `multipart/related; boundary="` + boundary + `"`
	innerBytes := innerEntityBytes(p, isRoot)
	var out []byte
	if isRoot {
		out = rewriteHeaders(p.RawHeader(), []hdrKV{{name: "Content-Type", value: outerCT}, {name: "Content-Transfer-Encoding", value: ""}}, true)
	} else {
		out = []byte("Content-Type: " + outerCT + "\r\n\r\n")
	}
	out = append(out, "--"+boundary+"\r\n"...)
	out = append(out, innerBytes...)
	out = append(out, "\r\n--"+boundary+"\r\n"...)
	out = append(out, photoPart...)
	out = append(out, "\r\n--"+boundary+"--\r\n"...)
	return out
}

func buildCIDPhotoPart(pRef photoRef) []byte {
	var out bytes.Buffer
	_, err := fmt.Fprintf(&out,
		"Content-Type: %s; name=\"photo.%s\"\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <%s>\r\nContent-Disposition: inline; filename=\"photo.%s\"\r\n\r\n",
		pRef.mediaType, pRef.ext, pRef.cid, pRef.ext,
	)
	if err != nil {
		return nil
	}
	encoded := base64.StdEncoding.EncodeToString(pRef.data)
	for i := 0; i < len(encoded); i += 76 {
		end := min(i+76, len(encoded))
		if _, wErr := out.WriteString(encoded[i:end] + "\r\n"); wErr != nil {
			return nil
		}
	}
	return out.Bytes()
}

type hdrKV struct {
	name  string
	value string
}

func encodeTextEntity(p *hxmime.Part, mediaType, text string, isRoot bool) []byte {
	hdr := rewriteHeaders(p.RawHeader(), []hdrKV{
		{name: "Content-Type", value: mediaType + `; charset="utf-8"`},
		{name: "Content-Transfer-Encoding", value: "quoted-printable"},
	}, isRoot)
	var body bytes.Buffer
	w := quotedprintable.NewWriter(&body)
	if n, err := w.Write([]byte(text)); err != nil || n != len(text) {
		return fullPartBytes(p)
	}
	if err := w.Close(); err != nil {
		return fullPartBytes(p)
	}
	out := make([]byte, 0, len(hdr)+body.Len())
	out = append(out, hdr...)
	out = append(out, body.Bytes()...)
	return out
}

func rebuildMultipart(p *hxmime.Part, parts [][]byte) []byte {
	boundary := p.Params["boundary"]
	rawHdr := p.RawHeader()
	if boundary == "" || partsHaveBoundary(parts, boundary) {
		boundary = randomBoundary("hmxsig")
		merged := make(map[string]string, len(p.Params)+1)
		maps.Copy(merged, p.Params)
		merged["boundary"] = boundary
		ct := stdmime.FormatMediaType("multipart/"+p.Subtype, merged)
		if ct == "" {
			ct = "multipart/" + p.Subtype + `; boundary="` + boundary + `"`
		}
		rawHdr = rewriteHeaders(rawHdr, []hdrKV{{name: "Content-Type", value: ct}}, false)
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

func partsHaveBoundary(parts [][]byte, boundary string) bool {
	marker := []byte("--" + boundary)
	for i := range parts {
		if bytes.Contains(parts[i], marker) {
			return true
		}
	}
	return false
}

func detectHeaderEOL(rawHdr []byte) string {
	if !bytes.Contains(rawHdr, []byte("\r\n")) && bytes.Contains(rawHdr, []byte("\n")) {
		return "\n"
	}
	return "\r\n"
}

func appendMissingHdrReps(out []byte, reps []hdrKV, seen map[string]bool, needMIME bool, eol string) []byte {
	if needMIME {
		out = append(out, "MIME-Version: 1.0"+eol...)
	}
	for i := range reps {
		k := strings.ToLower(reps[i].name)
		if !seen[k] && reps[i].value != "" {
			out = append(out, reps[i].name+": "+reps[i].value+eol...)
		}
	}
	return out
}

func rewriteHeaders(rawHdr []byte, reps []hdrKV, ensureMIME bool) []byte {
	eol := detectHeaderEOL(rawHdr)
	lines, blank := splitHeaderGroups(rawHdr)
	seen := make(map[string]bool, len(reps))
	hasMIME := false
	out := make([]byte, 0, len(rawHdr)+64)
	for i := range lines {
		key := strings.ToLower(headerName(lines[i]))
		hasMIME = hasMIME || key == "mime-version"
		if rep, ok := findHdrRep(key, reps); ok {
			if !seen[key] && rep.value != "" {
				out = append(out, rep.name+": "+rep.value+eol...)
			}
			seen[key] = true
			continue
		}
		out = append(out, lines[i]...)
	}
	out = appendMissingHdrReps(out, reps, seen, ensureMIME && !hasMIME, eol)
	return append(out, blank...)
}

func findHdrRep(lowKey string, reps []hdrKV) (hdrKV, bool) {
	for i := range reps {
		if strings.EqualFold(lowKey, reps[i].name) {
			return reps[i], true
		}
	}
	return hdrKV{}, false
}

func splitHeaderGroups(raw []byte) (groups [][]byte, blank []byte) {
	lines := bytes.SplitAfter(raw, []byte("\n"))
	for i := range lines {
		trimmed := bytes.TrimRight(lines[i], "\r\n")
		if len(trimmed) == 0 {
			return groups, lines[i]
		}
		if len(groups) > 0 && (lines[i][0] == ' ' || lines[i][0] == '\t') {
			groups[len(groups)-1] = append(groups[len(groups)-1], lines[i]...)
			continue
		}
		groups = append(groups, lines[i])
	}
	return groups, []byte("\r\n")
}

func headerName(group []byte) string {
	before, _, ok := bytes.Cut(group, []byte{':'})
	if !ok {
		return ""
	}
	return strings.TrimSpace(string(before))
}

func fullPartBytes(p *hxmime.Part) []byte {
	hdr := p.RawHeader()
	body := p.RawBody()
	out := make([]byte, 0, len(hdr)+len(body))
	out = append(out, hdr...)
	out = append(out, body...)
	return out
}

func randomBoundary(prefix string) string {
	var buf [12]byte
	if n, err := rand.Read(buf[:]); err != nil || n != len(buf) {
		return prefix + "-fallback"
	}
	return prefix + "-" + hex.EncodeToString(buf[:])
}

func wrapOriginal(raw []byte, hdr textproto.MIMEHeader, sender string, pl renderPayload) []byte {
	mixB := randomBoundary("hmxmix")
	htmlAll := strings.Join(append(append([]string(nil), pl.topHTML...), pl.bottomHTML...), "\r\n")
	textAll := strings.Join(append(append([]string(nil), pl.topText...), pl.bottomText...), "\r\n\r\n")
	out := appendCopiedHeaders(nil, hdr, sender, mixB)
	out = append(out, "\r\n--"+mixB+"\r\n"...)
	out = append(out, buildWrappedAlt(htmlAll, textAll, pl.photo)...)
	out = append(out, "\r\n--"+mixB+"\r\n"...)
	out = append(out, "Content-Type: message/rfc822; name=\"original.eml\"\r\nContent-Disposition: attachment; filename=\"original.eml\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"...)
	out = append(out, raw...)
	out = append(out, "\r\n--"+mixB+"--\r\n"...)
	return out
}

func appendCopiedHeaders(out []byte, hdr textproto.MIMEHeader, sender, mixB string) []byte {
	keys := []string{"From", "To", "Cc", "Reply-To", "Subject", "Date", "In-Reply-To", "References"}
	for i := range keys {
		for _, v := range hdr.Values(keys[i]) {
			out = append(out, keys[i]+": "+sanitizeHeaderVal(v)+"\r\n"...)
		}
	}
	dom := domainOf(sender)
	if dom == "" {
		dom = "localhost"
	}
	out = append(out, "Message-ID: <"+randomBoundary("sigwrap")+"@"+dom+">\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\""+mixB+"\"\r\n"...)
	return out
}

func sanitizeHeaderVal(v string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(v))
}

func buildWrappedAlt(htmlBody, textBody string, pRef photoRef) []byte {
	altB := randomBoundary("hmxalt")
	var out []byte
	out = append(out, "Content-Type: multipart/alternative; boundary=\""+altB+"\"\r\n\r\n"...)
	out = append(out, "--"+altB+"\r\nContent-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"...)
	out = append(out, encodeQPBytes(textBody+"\r\n")...)
	out = append(out, "\r\n--"+altB+"\r\nContent-Type: text/html; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"...)
	out = append(out, encodeQPBytes("<html><body>\r\n"+htmlBody+"\r\n</body></html>\r\n")...)
	out = append(out, "\r\n--"+altB+"--\r\n"...)
	if pRef.used {
		return wrapEntityRelated(hxmime.ParseStructure(out), pRef, false)
	}
	return out
}

func encodeQPBytes(s string) []byte {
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
