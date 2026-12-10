package sieve

import (
	"bytes"
	"encoding/base64"
	"io"
	stdmime "mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/text/encoding/ianaindex"
	"golang.org/x/text/transform"
)

const maxBodyDepth = 8

type bodyTransform struct {
	mode  string // "text", "raw", "content"
	types []string
}

func (sc *Script) validateBodyTest(t Test) error {
	if err := sc.requireCap(t.Line, "body"); err != nil {
		return err
	}
	i, err := sc.scanBodyTags(t)
	if err != nil {
		return err
	}
	if i+1 != len(t.Args) || !isStrOrList(t.Args[i]) {
		return &CompileError{Line: t.Line, Message: "body expects <key-list>"}
	}
	return nil
}

func (sc *Script) scanBodyTags(t Test) (int, error) {
	hasMatch, hasComp, hasTransform := false, false, false
	i := 0
	for i < len(t.Args) && t.Args[i].Kind == ArgTag {
		tag := t.Args[i].Text
		if tag == "raw" || tag == "text" || tag == "content" {
			step, err := checkBodyTransformTag(t, i, tag, &hasTransform)
			if err != nil {
				return 0, err
			}
			i += step
			continue
		}
		step, err := sc.trackMatchAndComp(t.Args, i, tag, t.Line, &hasMatch, &hasComp)
		if err != nil {
			return 0, err
		}
		i += step
	}
	return i, nil
}

func checkBodyTransformTag(t Test, i int, tag string, hasTransform *bool) (int, error) {
	if *hasTransform {
		return 0, &CompileError{Line: t.Line, Message: "conflicting body transform tags"}
	}
	*hasTransform = true
	if tag != "content" {
		return 1, nil
	}
	if i+1 >= len(t.Args) || !isStrOrList(t.Args[i+1]) {
		return 0, &CompileError{Line: t.Line, Message: "body :content requires content-type string list"}
	}
	return 2, nil
}

func (st *evalState) evalBody(args []Arg) (bool, error) {
	if !st.msg.hasBody {
		// RFC 5173 §3: a header-only message produces an empty part list.
		return false, nil
	}
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	tr := bodyTransform{mode: "text"}
	i, err := st.parseBodyRuntimeTags(&spec, &tr, args)
	if err != nil {
		return false, err
	}
	keys, err := st.expandList(argStrings(args[i]))
	if err != nil {
		return false, err
	}
	parts := extractBodyParts(st.msg.rawHeadersSlice(), st.msg.body, tr)
	return st.matchBodyValues(spec, parts, keys)
}

func (st *evalState) parseBodyRuntimeTags(spec *matchSpec, tr *bodyTransform, args []Arg) (int, error) {
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		tag := args[i].Text
		switch tag {
		case "raw", "text":
			tr.mode = tag
			i++
		case "content":
			types, err := st.expandList(argStrings(args[i+1]))
			if err != nil {
				return 0, err
			}
			tr.mode = "content"
			tr.types = types
			i += 2
		default:
			step, err := st.applyMatchTag(spec, args, i)
			if err != nil {
				return 0, err
			}
			i += step
		}
	}
	return i, nil
}

// matchBodyValues evaluates body test matches without setting ${0}..${9} (RFC 5173 §6).
func (st *evalState) matchBodyValues(spec matchSpec, vals, keys []string) (bool, error) {
	if spec.matchType == "count" {
		return st.matchCountValue(spec, len(vals), keys)
	}
	for _, v := range vals {
		for _, k := range keys {
			ok, caps, err := comparePair(spec, v, k)
			if err != nil {
				return false, err
			}
			if ok && len(caps) >= 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

func (m *parsedMessage) rawHeadersSlice() textproto.MIMEHeader {
	h := make(textproto.MIMEHeader)
	for _, f := range m.headers {
		h.Add(f.name, f.val)
	}
	return h
}

func extractBodyParts(hdr textproto.MIMEHeader, body []byte, tr bodyTransform) []string {
	if tr.mode == "raw" {
		return []string{string(capBodyBytes(body))}
	}
	var out []string
	var budget int64 = DefaultBodyScanLimit
	collectMIMEParts(hdr, body, tr, 0, &budget, &out)
	return out
}

func capBodyBytes(b []byte) []byte {
	if len(b) > DefaultBodyScanLimit {
		return b[:DefaultBodyScanLimit]
	}
	return b
}

func collectMIMEParts(hdr textproto.MIMEHeader, body []byte, tr bodyTransform, depth int, budget *int64, out *[]string) {
	if depth > maxBodyDepth || *budget <= 0 {
		return
	}
	ct := hdr.Get("Content-Type")
	mediaType, params, err := stdmime.ParseMediaType(ct)
	if err != nil || mediaType == "" {
		mediaType = "text/plain"
		params = nil
	}
	mediaType = strings.ToLower(mediaType)
	if strings.HasPrefix(mediaType, "multipart/") {
		collectMultipart(mediaType, params["boundary"], body, tr, depth, budget, out)
		return
	}
	if mediaType == "message/rfc822" {
		collectEmbeddedRFC822(mediaType, body, tr, depth, budget, out)
		return
	}
	collectLeafPart(mediaType, params["charset"], hdr.Get("Content-Transfer-Encoding"), body, tr, budget, out)
}

func collectMultipart(mediaType, boundary string, body []byte, tr bodyTransform, depth int, budget *int64, out *[]string) {
	if boundary == "" {
		return
	}
	if tr.mode == "content" && matchContentTypeList(mediaType, tr.types) {
		prologue, epilogue := splitMultipartFrame(body, boundary)
		appendBoundedPart(prologue, budget, out)
		appendBoundedPart(epilogue, budget, out)
	}
	mr := multipart.NewReader(bytes.NewReader(capBodyBytes(body)), boundary)
	for range 128 {
		part, err := mr.NextPart()
		if err != nil {
			return
		}
		data, readErr := readLimited(part, *budget)
		closeErr := part.Close()
		if readErr != nil && readErr != io.EOF {
			return
		}
		if closeErr != nil {
			return
		}
		collectMIMEParts(part.Header, data, tr, depth+1, budget, out)
	}
}

func splitMultipartFrame(body []byte, boundary string) (prologue, epilogue []byte) {
	dash := []byte("--" + boundary)
	if before, _, ok := bytes.Cut(body, dash); ok {
		prologue = before
	}
	endMarker := []byte("--" + boundary + "--")
	if last := bytes.LastIndex(body, endMarker); last >= 0 {
		after := body[last+len(endMarker):]
		after = bytes.TrimPrefix(after, []byte("\r\n"))
		epilogue = after
	}
	return prologue, epilogue
}

func collectEmbeddedRFC822(mediaType string, body []byte, tr bodyTransform, depth int, budget *int64, out *[]string) {
	innerHdr, innerBody, hasInnerBody, _ := splitHeaderAndBody(body)
	if tr.mode == "content" && matchContentTypeList(mediaType, tr.types) {
		appendBoundedPart(innerHdr, budget, out)
	}
	if !hasInnerBody {
		return
	}
	fields := parseHeaderFields(string(innerHdr))
	mh := make(textproto.MIMEHeader)
	for _, f := range fields {
		mh.Add(f.name, f.val)
	}
	collectMIMEParts(mh, innerBody, tr, depth+1, budget, out)
}

func collectLeafPart(mediaType, charset, cte string, body []byte, tr bodyTransform, budget *int64, out *[]string) {
	if tr.mode == "text" {
		if !strings.HasPrefix(mediaType, "text/") {
			return
		}
		text := decodeBodyContent(body, cte, charset, true)
		if mediaType == "text/html" {
			text = stripHTMLText(text)
		}
		appendBoundedPart([]byte(text), budget, out)
		return
	}
	if !matchContentTypeList(mediaType, tr.types) {
		return
	}
	decoded := decodeBodyContent(body, cte, charset, strings.HasPrefix(mediaType, "text/"))
	appendBoundedPart([]byte(decoded), budget, out)
}

func appendBoundedPart(data []byte, budget *int64, out *[]string) {
	if len(data) == 0 || *budget <= 0 {
		return
	}
	if int64(len(data)) > *budget {
		data = data[:*budget]
	}
	*budget -= int64(len(data))
	*out = append(*out, string(data))
}

func decodeBodyContent(raw []byte, cte, charset string, convertText bool) string {
	decoded := decodeCTE(raw, cte)
	if !convertText || charset == "" {
		return string(decoded)
	}
	enc, err := ianaindex.MIME.Encoding(charset)
	if err != nil || enc == nil {
		return string(decoded)
	}
	utf8Bytes, _, err := transform.Bytes(enc.NewDecoder(), decoded)
	if err != nil {
		return string(decoded)
	}
	return string(utf8Bytes)
}

func decodeCTE(raw []byte, cte string) []byte {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "quoted-printable":
		dec, err := readLimited(quotedprintable.NewReader(bytes.NewReader(raw)), DefaultBodyScanLimit)
		if err == nil {
			return dec
		}
	case "base64":
		clean := stripBase64Space(raw)
		if dec, err := base64.StdEncoding.DecodeString(string(clean)); err == nil {
			return dec
		}
		if dec, err := base64.RawStdEncoding.DecodeString(string(clean)); err == nil {
			return dec
		}
	}
	return raw
}

func stripBase64Space(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			out = append(out, c)
		}
	}
	return out
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, limit))
}

func stripHTMLText(raw string) string {
	doc, err := html.Parse(strings.NewReader(raw))
	if err != nil {
		return raw
	}
	var b strings.Builder
	extractHTMLTextNodes(doc, &b)
	return strings.TrimSpace(b.String())
}

func extractHTMLTextNodes(n *html.Node, b *strings.Builder) {
	if n.Type == html.ElementNode && (n.Data == "script" || n.Data == "style") {
		return
	}
	if n.Type == html.TextNode {
		txt := strings.TrimSpace(n.Data)
		if txt != "" {
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(txt)
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		extractHTMLTextNodes(c, b)
	}
}

func matchContentTypeList(actual string, patterns []string) bool {
	maj, min, hasSlash := strings.Cut(strings.ToLower(actual), "/")
	if !hasSlash {
		return false
	}
	for _, p := range patterns {
		if matchOneContentType(maj, min, p) {
			return true
		}
	}
	return false
}

func matchOneContentType(maj, min, pat string) bool {
	pat = strings.ToLower(strings.TrimSpace(pat))
	if pat == "" {
		return true
	}
	if strings.HasPrefix(pat, "/") || strings.HasSuffix(pat, "/") || strings.Count(pat, "/") > 1 {
		return false
	}
	pmaj, pmin, hasSlash := strings.Cut(pat, "/")
	if !hasSlash {
		return pmaj == maj
	}
	return pmaj == maj && pmin == min
}
