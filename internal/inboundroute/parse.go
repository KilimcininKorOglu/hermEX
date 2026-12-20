package inboundroute

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	stdmime "mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"hermex/internal/mime"
	"hermex/internal/oxcmail"
	"hermex/internal/subaddress"
)

var (
	reReplyOnWrote   = regexp.MustCompile(`(?i)^on .+wrote:\s*$`)
	reReplyTRWrote   = regexp.MustCompile(`(?i)tarihinde .+yazd[ıi]:\s*$`)
	reReplyDivider   = regexp.MustCompile(`^-{2,}\s*(original message|orijinal ileti|forwarded message|iletilen ileti)\s*-{2,}\s*$`)
	reOutlookDivider = regexp.MustCompile(`^_{10,}\s*$`)
)

// ParsedMessage holds structured headers, bodies, stripped reply text, and attachments.
type ParsedMessage struct {
	Recipient     string              `json:"recipient"`
	SubaddressTag string              `json:"subaddress_tag"`
	EnvelopeFrom  string              `json:"envelope_from"`
	MessageID     string              `json:"message_id"`
	InReplyTo     string              `json:"in_reply_to"`
	References    string              `json:"references"`
	Subject       string              `json:"subject"`
	From          string              `json:"from"`
	To            string              `json:"to"`
	Cc            string              `json:"cc"`
	ReplyTo       string              `json:"reply_to"`
	Date          string              `json:"date"`
	Headers       map[string][]string `json:"headers"`
	TextBody      string              `json:"text_body"`
	HTMLBody      string              `json:"html_body"`
	CleanText     string              `json:"clean_text"`
	Attachments   []ParsedAttachment  `json:"attachments"`
}

// ParsedAttachment holds extracted MIME attachment metadata and raw bytes.
type ParsedAttachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256"`
	ContentID   string `json:"content_id,omitempty"`
	Inline      bool   `json:"inline,omitempty"`
	Data        []byte `json:"-"`
}

// ParseMessage decodes an RFC 5322 message into structured fields, cleaned reply text, and attachments.
func ParseMessage(raw []byte, recipient, envelopeFrom string) (ParsedMessage, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ParsedMessage{}, err
	}
	sub := subaddress.Parse(recipient)
	pm := ParsedMessage{
		Recipient:     strings.ToLower(strings.TrimSpace(recipient)),
		SubaddressTag: sub.Tag,
		EnvelopeFrom:  strings.ToLower(strings.TrimSpace(envelopeFrom)),
		MessageID:     strings.TrimSpace(msg.Header.Get("Message-ID")),
		InReplyTo:     strings.TrimSpace(msg.Header.Get("In-Reply-To")),
		References:    strings.TrimSpace(msg.Header.Get("References")),
		Subject:       decodeHeaderValue(msg.Header.Get("Subject")),
		From:          decodeHeaderValue(msg.Header.Get("From")),
		To:            decodeHeaderValue(msg.Header.Get("To")),
		Cc:            decodeHeaderValue(msg.Header.Get("Cc")),
		ReplyTo:       decodeHeaderValue(msg.Header.Get("Reply-To")),
		Date:          strings.TrimSpace(msg.Header.Get("Date")),
		Headers:       collectHeaders(msg.Header),
		Attachments:   []ParsedAttachment{},
	}
	state := &parseState{pm: &pm}
	if err = state.walkEntity(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), msg.Header.Get("Content-Disposition"), msg.Header.Get("Content-ID"), msg.Body, 0); err != nil {
		return ParsedMessage{}, err
	}
	pm.TextBody = capRunes(strings.TrimSpace(pm.TextBody), MaxBodyTextChars)
	pm.HTMLBody = capRunes(strings.TrimSpace(pm.HTMLBody), MaxBodyTextChars)
	baseText := pm.TextBody
	if baseText == "" && pm.HTMLBody != "" {
		baseText = oxcmail.HTMLText(pm.HTMLBody)
	}
	pm.CleanText = capRunes(StripReplyQuotes(baseText), MaxBodyTextChars)
	return pm, nil
}

type parseState struct {
	pm         *ParsedMessage
	totalBytes int64
}

func (ps *parseState) walkEntity(ctHeader, cteHeader, cdHeader, cidHeader string, body io.Reader, depth int) error {
	if depth > 10 {
		return nil
	}
	mediaType, params := parseMediaTypeSafe(ctHeader)
	if strings.HasPrefix(mediaType, "multipart/") {
		return ps.walkMultipart(params["boundary"], body, depth+1)
	}
	data, err := readDecodedPart(body, cteHeader, MaxSingleAttachmentBytes+1)
	if err != nil {
		return err
	}
	disp, dispParams := parseMediaTypeSafe(cdHeader)
	filename := decodeHeaderValue(firstNonEmpty(dispParams["filename"], params["name"]))
	if isAttachmentPart(mediaType, disp, filename, cidHeader) {
		ps.appendAttachment(filename, mediaType, cidHeader, disp == "inline", data)
		return nil
	}
	ps.appendBodyPart(mediaType, params["charset"], data)
	return nil
}

func (ps *parseState) walkMultipart(boundary string, body io.Reader, depth int) error {
	if boundary == "" {
		return nil
	}
	mr := multipart.NewReader(body, boundary)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		err = ps.walkPart(part, depth)
		closeErr := part.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
}

func (ps *parseState) walkPart(part *multipart.Part, depth int) error {
	hdr := textproto.MIMEHeader(part.Header)
	return ps.walkEntity(
		hdr.Get("Content-Type"),
		hdr.Get("Content-Transfer-Encoding"),
		hdr.Get("Content-Disposition"),
		hdr.Get("Content-ID"),
		part,
		depth,
	)
}

func isAttachmentPart(mediaType, disp, filename, cid string) bool {
	if disp == "attachment" || filename != "" {
		return true
	}
	if mediaType == "text/plain" || mediaType == "text/html" {
		return false
	}
	return disp == "inline" || cid != "" || mediaType != ""
}

func (ps *parseState) appendAttachment(filename, mediaType, cidHeader string, inline bool, data []byte) {
	if len(ps.pm.Attachments) >= MaxParsedAttachments {
		return
	}
	if int64(len(data)) > MaxSingleAttachmentBytes || ps.totalBytes+int64(len(data)) > MaxTotalAttachmentBytes {
		return
	}
	sum := sha256.Sum256(data)
	cleanType := mediaType
	if cleanType == "" {
		cleanType = "application/octet-stream"
	}
	ps.totalBytes += int64(len(data))
	ps.pm.Attachments = append(ps.pm.Attachments, ParsedAttachment{
		Filename:    SanitizeFilename(filename),
		ContentType: cleanType,
		SizeBytes:   int64(len(data)),
		SHA256:      hex.EncodeToString(sum[:]),
		ContentID:   strings.Trim(strings.TrimSpace(cidHeader), "<>"),
		Inline:      inline,
		Data:        data,
	})
}

func (ps *parseState) appendBodyPart(mediaType, charsetName string, data []byte) {
	text := string(data)
	if charsetName != "" && !strings.EqualFold(charsetName, "utf-8") && !strings.EqualFold(charsetName, "us-ascii") {
		text = mime.DecodeCharset(data, charsetName)
	}
	if mediaType == "text/html" {
		ps.pm.HTMLBody = joinBody(ps.pm.HTMLBody, text)
		return
	}
	if mediaType == "" || mediaType == "text/plain" {
		ps.pm.TextBody = joinBody(ps.pm.TextBody, text)
	}
}

func joinBody(cur, add string) string {
	if cur == "" {
		return add
	}
	return cur + "\n" + add
}

func readDecodedPart(r io.Reader, cte string, limit int64) ([]byte, error) {
	enc := strings.ToLower(strings.TrimSpace(cte))
	switch enc {
	case "base64":
		return io.ReadAll(io.LimitReader(base64.NewDecoder(base64.StdEncoding, r), limit))
	case "quoted-printable":
		return io.ReadAll(io.LimitReader(quotedprintable.NewReader(r), limit))
	default:
		return io.ReadAll(io.LimitReader(r, limit))
	}
}

func parseMediaTypeSafe(raw string) (string, map[string]string) {
	if strings.TrimSpace(raw) == "" {
		return "", map[string]string{}
	}
	mt, params, err := stdmime.ParseMediaType(raw)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(strings.Split(raw, ";")[0])), map[string]string{}
	}
	return strings.ToLower(mt), params
}

func decodeHeaderValue(raw string) string {
	if raw == "" {
		return ""
	}
	dec := stdmime.WordDecoder{
		CharsetReader: func(label string, input io.Reader) (io.Reader, error) {
			b, err := io.ReadAll(input)
			if err != nil {
				return nil, err
			}
			return strings.NewReader(mime.DecodeCharset(b, label)), nil
		},
	}
	out, err := dec.DecodeHeader(raw)
	if err != nil {
		return strings.TrimSpace(raw)
	}
	return strings.TrimSpace(out)
}

func collectHeaders(hdr mail.Header) map[string][]string {
	out := make(map[string][]string, len(hdr))
	for k, vals := range hdr {
		if len(vals) > MaxHeaderValuesPerKey {
			vals = vals[:MaxHeaderValuesPerKey]
		}
		decoded := make([]string, len(vals))
		for i := range vals {
			decoded[i] = decodeHeaderValue(vals[i])
		}
		out[k] = decoded
	}
	return out
}

// SanitizeFilename strips path traversal, control bytes, and quotes from attachment filenames.
func SanitizeFilename(raw string) string {
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"))
	kept := make([]rune, 0, len(base))
	for _, r := range base {
		if isSafeFilenameRune(r) {
			kept = append(kept, r)
		}
	}
	name := strings.TrimSpace(string(kept))
	if name == "" || name == "." || name == "/" || name == ".." {
		return "attachment.bin"
	}
	return capRunes(name, 200)
}

func isSafeFilenameRune(r rune) bool {
	return r != '"' && r != ';' && r != '\r' && r != '\n' && !unicode.IsControl(r)
}

// StripReplyQuotes removes quoted reply history, forward dividers, and standard signatures.
func StripReplyQuotes(text string) string {
	norm := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(norm, "\n")
	kept := make([]string, 0, len(lines))
	for i := range lines {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if isReplyBoundary(lines, i, trimmed) {
			break
		}
		if strings.HasPrefix(trimmed, ">") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.TrimSpace(strings.Join(kept, "\n"))
}

func isReplyBoundary(lines []string, idx int, trimmed string) bool {
	if trimmed == "--" || lines[idx] == "-- " {
		return true
	}
	if reOutlookDivider.MatchString(trimmed) || reReplyDivider.MatchString(strings.ToLower(trimmed)) {
		return true
	}
	if reReplyOnWrote.MatchString(trimmed) || reReplyTRWrote.MatchString(trimmed) {
		return true
	}
	return isOutlookHeaderBlock(lines, idx, trimmed)
}

func isOutlookHeaderBlock(lines []string, idx int, trimmed string) bool {
	if !hasPrefixAny(strings.ToLower(trimmed), "from:", "kimden:") {
		return false
	}
	hasDate, hasRcpt := false, false
	end := min(idx+6, len(lines))
	for j := idx + 1; j < end; j++ {
		next := strings.ToLower(strings.TrimSpace(lines[j]))
		if hasPrefixAny(next, "sent:", "date:", "gönderildi:", "tarih:") {
			hasDate = true
		}
		if hasPrefixAny(next, "to:", "kime:", "subject:", "konu:") {
			hasRcpt = true
		}
	}
	return hasDate && hasRcpt
}

func hasPrefixAny(s string, prefixes ...string) bool {
	for i := range prefixes {
		if strings.HasPrefix(s, prefixes[i]) {
			return true
		}
	}
	return false
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func capRunes(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	return string(runes[:maxLen])
}
