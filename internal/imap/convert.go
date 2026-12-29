package imap

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/ianaindex"
	"hermex/internal/mime"
)

// supportedConversionPairs lists the RFC 5259 server-side conversions offered
// by pure-Go transcoding (charset conversion + HTML-to-plain text).
var supportedConversionPairs = []struct {
	src string
	dst string
}{
	{"text/plain", "text/plain"},
	{"text/html", "text/plain"},
	{"text/html", "text/html"},
	{"text/csv", "text/csv"},
	{"text/css", "text/css"},
	{"text/enriched", "text/enriched"},
	{"text/xml", "text/xml"},
}

var convertSupportedParams = `("charset" "unknown-character-replacement")`

// cmdConversions handles RFC 5259 CONVERSIONS <src-mime> <dst-mime>.
func (c *conn) cmdConversions(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	if len(args) != 2 {
		c.bad(tag, "CONVERSIONS requires source and target MIME types")
		return
	}
	src, ok1 := args[0].str()
	dst, ok2 := args[1].str()
	if !ok1 || !ok2 || !validMIMEPattern(src) || !validMIMEPattern(dst) {
		c.bad(tag, "invalid MIME type pattern")
		return
	}
	for _, pair := range supportedConversionPairs {
		if mimePatternMatch(src, pair.src) && mimePatternMatch(dst, pair.dst) {
			c.untagged("CONVERSION %s %s %s", quoteString(pair.src), quoteString(pair.dst), convertSupportedParams)
		}
	}
	c.ok(tag, "CONVERSIONS completed")
}

func validMIMEPattern(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "*" {
		return true
	}
	t, sub, ok := strings.Cut(s, "/")
	return ok && t != "" && sub != "" && !strings.Contains(sub, "/") && !strings.ContainsAny(s, " \t\r\n")
}

func validConcreteMIME(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	if strings.Contains(s, "*") {
		return false
	}
	return validMIMEPattern(s)
}

func mimePatternMatch(pattern, concrete string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	m := strings.ToLower(strings.TrimSpace(concrete))
	if p == "*" || p == m {
		return true
	}
	pt, ps, pok := strings.Cut(p, "/")
	mt, _, mok := strings.Cut(m, "/")
	return pok && mok && pt == mt && ps == "*"
}

type convertParams struct {
	targetMIME  string // "" represents NIL (default conversion)
	charset     string
	replacement string
	hasReplace  bool
	unknown     map[string]string
}

type convertItem struct {
	kind    string // UID, BINARY, BINARY.SIZE, BODYPARTSTRUCTURE, AVAILABLECONVERSIONS, HEADER, MIME
	section mime.Section
	name    string
	partial *[2]int
}

// cmdConvert handles RFC 5259 CONVERT and (byUID) UID CONVERT.
// Original mailbox data and the \Seen flag are never modified.
func (c *conn) cmdConvert(tag string, args []token, byUID bool) {
	if c.state != stateSelected {
		c.no(tag, "no mailbox selected")
		return
	}
	if len(args) < 3 {
		c.bad(tag, "CONVERT requires a sequence set, conversion parameters, and data items")
		return
	}
	set, ok := c.parseTaggedSeqArg(tag, args[0], byUID)
	if !ok {
		return
	}
	cur := &tokenCursor{toks: args[1:]}
	params, err := parseConvertParams(cur)
	if err != nil {
		c.bad(tag, err.Error())
		return
	}
	items, err := parseConvertItems(cur)
	if err != nil {
		c.bad(tag, err.Error())
		return
	}
	if !cur.empty() {
		c.bad(tag, "unexpected trailing CONVERT arguments")
		return
	}
	c.executeConvert(tag, set, byUID, params, items)
}

func (c *conn) executeConvert(tag string, set seqSet, byUID bool, params convertParams, items []convertItem) {
	idxs := c.countMatchingSelected(set, byUID)
	if limit := c.messageLimitCap(); limit > 0 && len(idxs) > limit {
		c.no(tag, fmt.Sprintf("[MAXCONVERTMESSAGES %d] CONVERT exceeds maximum message limit", limit))
		return
	}
	if byUID {
		items = ensureConvertUIDFirst(items)
	}
	items = orderConvertItems(items)
	anyOK, anyErr := c.emitConvertedMessages(tag, idxs, params, items)
	c.finishConvertReply(tag, byUID, anyOK, anyErr)
}

func (c *conn) emitConvertedMessages(tag string, idxs []int, params convertParams, items []convertItem) (anyOK, anyErr bool) {
	for _, i := range idxs {
		msg := c.sel.msgs[i]
		r := &fetchRenderer{c: c, msg: msg}
		parts, msgOK, msgErr := renderConvertItems(r, params, items)
		anyOK = anyOK || msgOK
		anyErr = anyErr || msgErr
		c.untagged("%d CONVERTED (TAG %s) (%s)", i+1, safeQuoted(tag), strings.Join(parts, " "))
		c.flush()
	}
	return anyOK, anyErr
}

func (c *conn) finishConvertReply(tag string, byUID, anyOK, anyErr bool) {
	verb := "CONVERT"
	if byUID {
		verb = "UID CONVERT"
	}
	if !anyOK && anyErr {
		c.no(tag, "All conversions failed")
		return
	}
	if anyErr {
		c.ok(tag, "Some conversions failed")
		return
	}
	c.ok(tag, verb+" completed")
}

func ensureConvertUIDFirst(items []convertItem) []convertItem {
	out := make([]convertItem, 0, len(items)+1)
	out = append(out, convertItem{kind: "UID"})
	for _, it := range items {
		if it.kind != "UID" {
			out = append(out, it)
		}
	}
	return out
}

// orderConvertItems keeps UID first and places BODYPARTSTRUCTURE before BINARY
// for the same section per RFC 5259 section 8.2.
func orderConvertItems(items []convertItem) []convertItem {
	out := slices.Clone(items)
	sort.SliceStable(out, func(i, j int) bool {
		return convertItemRank(out[i].kind) < convertItemRank(out[j].kind)
	})
	return out
}

func convertItemRank(kind string) int {
	switch kind {
	case "UID":
		return 0
	case "BODYPARTSTRUCTURE":
		return 1
	case "AVAILABLECONVERSIONS":
		return 2
	case "BINARY.SIZE":
		return 3
	default:
		return 4
	}
}

func parseConvertParams(cur *tokenCursor) (convertParams, error) {
	open, ok := cur.next()
	if !ok || open.kind != tLParen {
		return convertParams{}, fmt.Errorf("CONVERT requires parenthesized parameters")
	}
	targetTok, ok := cur.next()
	if !ok {
		return convertParams{}, fmt.Errorf("CONVERT missing target MIME type")
	}
	var p convertParams
	if !targetTok.isAtom("NIL") {
		mt, isStr := targetTok.str()
		if !isStr || !validConcreteMIME(mt) {
			return convertParams{}, fmt.Errorf("invalid target MIME type")
		}
		p.targetMIME = strings.ToLower(strings.TrimSpace(mt))
	}
	if err := readOptionalTranscodeParams(cur, &p); err != nil {
		return convertParams{}, err
	}
	return p, nil
}

func readOptionalTranscodeParams(cur *tokenCursor, p *convertParams) error {
	next, ok := cur.next()
	if !ok {
		return fmt.Errorf("unterminated CONVERT parameters")
	}
	if next.kind == tRParen {
		return nil
	}
	if next.kind != tLParen {
		return fmt.Errorf("invalid transcoding parameters list")
	}
	if err := readTranscodeParamPairs(cur, p); err != nil {
		return err
	}
	end, ok := cur.next()
	if !ok || end.kind != tRParen {
		return fmt.Errorf("unterminated CONVERT parameters")
	}
	return nil
}

func readTranscodeParamPairs(cur *tokenCursor, p *convertParams) error {
	for {
		tok, ok := cur.next()
		if !ok {
			return fmt.Errorf("unterminated transcoding parameters")
		}
		if tok.kind == tRParen {
			return nil
		}
		key, ok1 := tok.str()
		valTok, ok2 := cur.next()
		val, ok3 := "", false
		if ok2 {
			val, ok3 = valTok.str()
		}
		if !ok1 || !ok2 || !ok3 {
			return fmt.Errorf("invalid transcoding parameter pair")
		}
		assignTranscodeParam(p, strings.ToLower(key), val)
	}
}

func assignTranscodeParam(p *convertParams, key, val string) {
	switch key {
	case "charset":
		p.charset = strings.ToLower(strings.TrimSpace(val))
	case "unknown-character-replacement":
		p.replacement = val
		p.hasReplace = true
	default:
		if p.unknown == nil {
			p.unknown = make(map[string]string)
		}
		p.unknown[key] = val
	}
}

func parseConvertItems(cur *tokenCursor) ([]convertItem, error) {
	first, ok := cur.peek()
	if !ok {
		return nil, fmt.Errorf("CONVERT requires data items")
	}
	if first.kind != tLParen {
		it, err := parseOneConvertItem(cur)
		if err != nil {
			return nil, err
		}
		return []convertItem{it}, nil
	}
	cur.next()
	var items []convertItem
	for {
		tok, ok := cur.peek()
		if !ok {
			return nil, fmt.Errorf("unterminated CONVERT item list")
		}
		if tok.kind == tRParen {
			cur.next()
			if len(items) == 0 {
				return nil, fmt.Errorf("empty CONVERT item list")
			}
			return items, nil
		}
		it, err := parseOneConvertItem(cur)
		if err != nil {
			return nil, err
		}
		items = append(items, it)
	}
}

func parseOneConvertItem(cur *tokenCursor) (convertItem, error) {
	t, ok := cur.next()
	if !ok {
		return convertItem{}, fmt.Errorf("missing CONVERT data item")
	}
	name, ok := t.str()
	if !ok {
		return convertItem{}, fmt.Errorf("invalid CONVERT data item")
	}
	upper := strings.ToUpper(name)
	if upper == "UID" {
		return convertItem{kind: "UID"}, nil
	}
	return parseSectionConvertItem(cur, upper)
}

func parseSectionConvertItem(cur *tokenCursor, upper string) (convertItem, error) {
	if !sectionFollows(cur) {
		return convertItem{}, fmt.Errorf("CONVERT item %s requires a section", upper)
	}
	cur.next() // consume '['
	sec, err := parseSectionSpec(cur)
	if err != nil {
		return convertItem{}, err
	}
	end, ok := cur.next()
	if !ok || end.kind != tRBracket {
		return convertItem{}, fmt.Errorf("unterminated CONVERT section")
	}
	return buildConvertItem(cur, upper, sec)
}

func buildConvertItem(cur *tokenCursor, upper string, sec mime.Section) (convertItem, error) {
	switch upper {
	case "BINARY":
		if sec.Specifier != "" {
			return convertItem{}, fmt.Errorf("BINARY section must be numeric")
		}
		part, err := parseTrailingPartial(cur)
		if err != nil {
			return convertItem{}, err
		}
		name := "BINARY[" + sectionString(sec) + "]"
		if part != nil {
			name += fmt.Sprintf("<%d>", part[0])
		}
		return convertItem{kind: "BINARY", section: sec, name: name, partial: part}, nil
	case "BINARY.SIZE", "BODYPARTSTRUCTURE", "AVAILABLECONVERSIONS":
		if sec.Specifier != "" {
			return convertItem{}, fmt.Errorf("%s section must be numeric", upper)
		}
		return convertItem{kind: upper, section: sec, name: upper + "[" + sectionString(sec) + "]"}, nil
	case "BODY":
		return buildConvertBodyItem(sec)
	default:
		return convertItem{}, fmt.Errorf("unknown CONVERT item %s", upper)
	}
}

func buildConvertBodyItem(sec mime.Section) (convertItem, error) {
	if sec.Specifier != "HEADER" && sec.Specifier != "MIME" {
		return convertItem{}, fmt.Errorf("CONVERT BODY only supports HEADER or MIME sections")
	}
	kind := "HEADER"
	if sec.Specifier == "MIME" {
		kind = "MIME"
	}
	return convertItem{kind: kind, section: sec, name: "BODY[" + sectionString(sec) + "]"}, nil
}

func renderConvertItems(r *fetchRenderer, p convertParams, items []convertItem) (parts []string, anyOK, anyErr bool) {
	for _, it := range items {
		if it.kind == "UID" {
			parts = append(parts, fmt.Sprintf("UID %d", r.msg.UID))
			continue
		}
		field, ok := renderOneConvertItem(r, p, it)
		parts = append(parts, field)
		if ok {
			anyOK = true
		} else {
			anyErr = true
		}
	}
	return parts, anyOK, anyErr
}

func renderOneConvertItem(r *fetchRenderer, p convertParams, it convertItem) (string, bool) {
	switch it.kind {
	case "HEADER", "MIME":
		return renderConvertHeaderItem(r, p, it)
	case "AVAILABLECONVERSIONS":
		return renderAvailableConversions(r, p, it)
	}
	data, dstMIME, dstCharset, errPhrase := convertBodyPart(r, p, it.section.Path)
	if errPhrase != "" {
		return it.name + " " + errPhrase, false
	}
	return formatConvertedPartItem(it, data, dstMIME, dstCharset), true
}

func formatConvertedPartItem(it convertItem, data []byte, dstMIME, dstCharset string) string {
	switch it.kind {
	case "BINARY.SIZE":
		return fmt.Sprintf("%s %d", it.name, len(data))
	case "BODYPARTSTRUCTURE":
		return it.name + " " + renderConvertedPartStructure(dstMIME, dstCharset, len(data))
	default:
		return it.name + " " + binaryLiteral(applyPartial(data, it.partial))
	}
}

func renderConvertedPartStructure(dstMIME, dstCharset string, size int) string {
	mainType, subType, found := strings.Cut(dstMIME, "/")
	if !found {
		mainType, subType = "text", "plain"
	}
	params := map[string]string{}
	if dstCharset != "" {
		params["charset"] = strings.ToUpper(dstCharset)
	}
	lines := 0
	if mainType == "text" {
		lines = 1
	}
	p := &mime.Part{
		Type:     mainType,
		Subtype:  subType,
		Params:   params,
		Encoding: "8bit",
		Size:     size,
		Lines:    lines,
	}
	return renderBodyStructure(p, true)
}

func renderConvertHeaderItem(r *fetchRenderer, p convertParams, it convertItem) (string, bool) {
	if p.targetMIME != "" {
		return it.name + " " + convertError("BADPARAMETERS", "Header conversion requires NIL target", "NIL", p.targetMIME, "()"), false
	}
	if p.charset == "" {
		return it.name + " " + convertError("MISSINGPARAMETERS", "CHARSET must be specified for header conversions", "NIL", "NIL", "(CHARSET)"), false
	}
	if _, err := resolveTargetEncoding(p.charset); err != nil {
		return it.name + " " + convertError("BADPARAMETERS", "Unsupported target charset", "NIL", "NIL", fmt.Sprintf(`("charset" %s)`, quoteString(p.charset))), false
	}
	raw, found := r.need().Extract(it.section)
	if !found {
		return it.name + " " + convertError("BADPARAMETERS", "Section not found", "NIL", "NIL", "()"), false
	}
	converted, errMsg := convertEncodedWordsInHeaders(string(raw), p)
	if errMsg != "" {
		return it.name + " " + convertError("BADPARAMETERS", errMsg, "NIL", "NIL", fmt.Sprintf(`("charset" %s)`, quoteString(p.charset))), false
	}
	return it.name + " " + literalize(converted), true
}

func renderAvailableConversions(r *fetchRenderer, p convertParams, it convertItem) (string, bool) {
	part, ok := r.need().PartAt(it.section.Path)
	if !ok {
		return it.name + " " + convertError("BADPARAMETERS", "Body part not found", "NIL", "NIL", "()"), false
	}
	srcMIME := strings.ToLower(part.Type + "/" + part.Subtype)
	if len(p.unknown) > 0 {
		return it.name + " " + convertError("BADPARAMETERS", "Unsupported conversion parameter", srcMIME, targetOrDefault(p.targetMIME, srcMIME), formatUnknownParams(p.unknown)), false
	}
	targets := matchingTargetMIMEs(srcMIME, p.targetMIME)
	if len(targets) == 0 {
		return it.name + " " + convertError("BADPARAMETERS", "Conversion not supported", srcMIME, targetOrDefault(p.targetMIME, "NIL"), "()"), false
	}
	quoted := make([]string, len(targets))
	for i, tgt := range targets {
		quoted[i] = quoteString(tgt)
	}
	return fmt.Sprintf("%s (%s)", it.name, strings.Join(quoted, " ")), true
}

func matchingTargetMIMEs(srcMIME, wantMIME string) []string {
	var out []string
	for _, pair := range supportedConversionPairs {
		if pair.src != srcMIME {
			continue
		}
		if wantMIME != "" && pair.dst != wantMIME {
			continue
		}
		out = append(out, pair.dst)
	}
	return out
}

func convertBodyPart(r *fetchRenderer, p convertParams, path []int) (data []byte, dstMIME, dstCharset, errPhrase string) {
	part, ok := r.need().PartAt(path)
	if !ok {
		return nil, "", "", convertError("BADPARAMETERS", "Body part not found", "NIL", "NIL", "()")
	}
	srcMIME := strings.ToLower(part.Type + "/" + part.Subtype)
	dstMIME = pickConvertTarget(srcMIME, p.targetMIME)
	if errMsg := validateConvertRequest(srcMIME, dstMIME, p); errMsg != "" {
		return nil, "", "", errMsg
	}
	srcBytes, err := part.DecodedContent()
	if err != nil {
		return nil, "", "", convertError("BADPARAMETERS", "Cannot decode body part", srcMIME, dstMIME, "()")
	}
	utf8Text, ok := decodeBytesStrict(srcBytes, part.Params["charset"])
	if !ok {
		return nil, "", "", convertError("BADPARAMETERS", "Source charset decoding failed", srcMIME, dstMIME, "()")
	}
	if srcMIME == "text/html" && dstMIME == "text/plain" {
		utf8Text = htmlToPlainText(utf8Text)
	}
	dstCharset = p.charset
	if dstCharset == "" {
		dstCharset = "utf-8"
	}
	out, errMsg := encodeStringStrict(utf8Text, dstCharset, p.replacement, p.hasReplace)
	if errMsg != "" {
		return nil, "", "", convertError("BADPARAMETERS", errMsg, srcMIME, dstMIME, fmt.Sprintf(`("charset" %s)`, quoteString(dstCharset)))
	}
	return out, dstMIME, dstCharset, ""
}

func pickConvertTarget(srcMIME, reqMIME string) string {
	if reqMIME != "" {
		return reqMIME
	}
	if srcMIME == "text/html" {
		return "text/plain"
	}
	return srcMIME
}

func validateConvertRequest(srcMIME, dstMIME string, p convertParams) string {
	if len(p.unknown) > 0 {
		return convertError("BADPARAMETERS", "Unsupported conversion parameter", srcMIME, dstMIME, formatUnknownParams(p.unknown))
	}
	if p.hasReplace && len(p.replacement) > 4 {
		return convertError("BADPARAMETERS", "UNKNOWN-CHARACTER-REPLACEMENT limited to 4 bytes", srcMIME, dstMIME, fmt.Sprintf(`("unknown-character-replacement" %s)`, quoteString(p.replacement)))
	}
	if !isSupportedConversion(srcMIME, dstMIME) {
		return convertError("BADPARAMETERS", "Unsupported conversion pair", srcMIME, dstMIME, "()")
	}
	return ""
}

func isSupportedConversion(srcMIME, dstMIME string) bool {
	for _, pair := range supportedConversionPairs {
		if pair.src == srcMIME && pair.dst == dstMIME {
			return true
		}
	}
	return false
}

func targetOrDefault(t, fallback string) string {
	if t == "" {
		return fallback
	}
	return t
}

func formatUnknownParams(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		parts = append(parts, quoteString(k), quoteString(m[k]))
	}
	return "(" + strings.Join(parts, " ") + ")"
}

func convertError(code, desc, fromMIME, toMIME, params string) string {
	return fmt.Sprintf("(ERROR %s %s %s %s %s)", quoteString(desc), code, quoteString(fromMIME), quoteString(toMIME), params)
}

func resolveTargetEncoding(name string) (encoding.Encoding, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	switch norm {
	case "utf-8", "utf8":
		return nil, nil // nil signals native UTF-8
	case "us-ascii", "ascii":
		return encoding.Nop, nil // handled explicitly for 7-bit enforcement
	}
	if enc, err := htmlindex.Get(norm); err == nil && enc != nil {
		return enc, nil
	}
	return ianaindex.MIME.Encoding(norm)
}

func decodeBytesStrict(raw []byte, charset string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(charset))
	switch norm {
	case "", "utf-8", "utf8":
		return string(raw), utf8.Valid(raw)
	case "us-ascii", "ascii":
		return string(raw), isASCII(string(raw))
	}
	enc, err := resolveTargetEncoding(norm)
	if err != nil || enc == nil {
		return "", false
	}
	out, err := enc.NewDecoder().Bytes(raw)
	if err != nil {
		return "", false
	}
	return string(out), true
}

func encodeStringStrict(text, targetCharset, replacement string, hasReplace bool) ([]byte, string) {
	norm := strings.ToLower(strings.TrimSpace(targetCharset))
	switch norm {
	case "utf-8", "utf8":
		return []byte(text), ""
	case "us-ascii", "ascii":
		return encodeASCII(text, replacement, hasReplace)
	}
	enc, err := resolveTargetEncoding(norm)
	if err != nil || enc == nil {
		return nil, "Unsupported target charset"
	}
	return encodeWithTable(text, enc, replacement, hasReplace)
}

func encodeASCII(text, replacement string, hasReplace bool) ([]byte, string) {
	if hasReplace && !isASCII(replacement) {
		return nil, "Replacement text cannot be represented in us-ascii"
	}
	var out []byte
	for _, r := range text {
		if r < 0x80 {
			// #nosec G115 -- rune is bounded to ASCII byte range above
			out = append(out, byte(r))
			continue
		}
		if !hasReplace {
			return nil, "Source text has non us-ascii characters"
		}
		out = append(out, replacement...)
	}
	return out, ""
}

func encodeWithTable(text string, enc encoding.Encoding, replacement string, hasReplace bool) ([]byte, string) {
	var replBytes []byte
	if hasReplace {
		rb, err := enc.NewEncoder().Bytes([]byte(replacement))
		if err != nil {
			return nil, "Replacement text cannot be represented in target charset"
		}
		replBytes = rb
	}
	var out []byte
	for _, r := range text {
		b, err := enc.NewEncoder().Bytes([]byte(string(r)))
		if err != nil {
			if !hasReplace {
				return nil, "Source text contains characters unsupported by target charset"
			}
			out = append(out, replBytes...)
			continue
		}
		out = append(out, b...)
	}
	return out, ""
}

// htmlToPlainText converts HTML to readable plain text using golang.org/x/net/html.
func htmlToPlainText(src string) string {
	z := html.NewTokenizer(strings.NewReader(src))
	var out []byte
	skipDepth := 0
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return strings.TrimSpace(string(out))
		}
		out, skipDepth = stepHTMLPlainToken(z, tt, skipDepth, out)
	}
}

func stepHTMLPlainToken(z *html.Tokenizer, tt html.TokenType, skipDepth int, out []byte) ([]byte, int) {
	switch tt {
	case html.StartTagToken, html.SelfClosingTagToken:
		tag := strings.ToLower(z.Token().Data)
		if tag == "script" || tag == "style" {
			return out, skipDepth + 1
		}
		return appendHTMLTagBreak(tag, out), skipDepth
	case html.EndTagToken:
		tag := strings.ToLower(z.Token().Data)
		if (tag == "script" || tag == "style") && skipDepth > 0 {
			return out, skipDepth - 1
		}
		return appendHTMLTagBreak(tag, out), skipDepth
	case html.TextToken:
		if skipDepth == 0 {
			return append(out, z.Token().Data...), skipDepth
		}
	}
	return out, skipDepth
}

func appendHTMLTagBreak(tag string, out []byte) []byte {
	switch tag {
	case "br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6":
		if len(out) > 0 && out[len(out)-1] != '\n' {
			return append(out, '\n')
		}
	case "td", "th":
		if len(out) > 0 && out[len(out)-1] != '\t' && out[len(out)-1] != '\n' {
			return append(out, '\t')
		}
	}
	return out
}
