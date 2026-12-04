package jmap

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"

	"hermex/internal/objectstore"
)

type parsedPart struct {
	partID      string
	blobID      string
	mimeType    string
	charset     string
	name        string
	disposition string
	cid         string
	size        int
	isText      bool
	isHTML      bool
	textContent string
	rawBytes    []byte
	subParts    []parsedPart
}

type parsedMessage struct {
	headers     mail.Header
	subject     string
	messageIDs  []string
	inReplyTo   []string
	references  []string
	from        []emailAddress
	sender      []emailAddress
	to          []emailAddress
	cc          []emailAddress
	bcc         []emailAddress
	replyTo     []emailAddress
	sentAt      string
	rootPart    parsedPart
	flatParts   []parsedPart
	textParts   []parsedPart
	htmlParts   []parsedPart
	attachments []parsedPart
	preview     string
}

type emailAddress struct {
	Name  *string `json:"name"`
	Email string  `json:"email"`
}

func parseRawEmail(fid int64, uid uint32, raw []byte) parsedMessage {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return parsedMessage{
			preview: trimPreview(string(raw)),
		}
	}
	body, err := io.ReadAll(msg.Body)
	if err != nil {
		body = nil
	}
	pm := parsedMessage{
		headers:    msg.Header,
		subject:    decodeRFC2047(msg.Header.Get("Subject")),
		messageIDs: parseMsgIDList(msg.Header.Get("Message-ID")),
		inReplyTo:  parseMsgIDList(msg.Header.Get("In-Reply-To")),
		references: parseMsgIDList(msg.Header.Get("References")),
		from:       parseAddressList(msg.Header.Get("From")),
		sender:     parseAddressList(msg.Header.Get("Sender")),
		to:         parseAddressList(msg.Header.Get("To")),
		cc:         parseAddressList(msg.Header.Get("Cc")),
		bcc:        parseAddressList(msg.Header.Get("Bcc")),
		replyTo:    parseAddressList(msg.Header.Get("Reply-To")),
	}
	if dt, err := msg.Header.Date(); err == nil {
		pm.sentAt = dt.UTC().Format("2006-01-02T15:04:05Z")
	}
	seq := 0
	pm.rootPart = walkMIMEPart(fid, uid, textproto.MIMEHeader(msg.Header), body, &seq, &pm)
	pm.preview = buildPreview(pm)
	return pm
}

func walkMIMEPart(fid int64, uid uint32, hdr textproto.MIMEHeader, body []byte, seq *int, pm *parsedMessage) parsedPart {
	ct := hdr.Get("Content-Type")
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mediaType = "application/octet-stream"
		params = map[string]string{}
	}
	mediaType = strings.ToLower(mediaType)
	if strings.HasPrefix(mediaType, "multipart/") && params["boundary"] != "" {
		return walkMultipart(fid, uid, mediaType, params["boundary"], body, seq, pm)
	}
	return buildLeafPart(fid, uid, hdr, mediaType, params, body, seq, pm)
}

func walkMultipart(fid int64, uid uint32, mediaType, boundary string, body []byte, seq *int, pm *parsedMessage) parsedPart {
	*seq++
	p := parsedPart{
		partID:   strconv.Itoa(*seq),
		mimeType: mediaType,
		size:     len(body),
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		sub, err := mr.NextRawPart()
		if err != nil {
			break
		}
		subBytes, rerr := io.ReadAll(sub)
		if cerr := sub.Close(); cerr != nil {
			rerr = cerr
		}
		if rerr != nil {
			continue
		}
		p.subParts = append(p.subParts, walkMIMEPart(fid, uid, sub.Header, subBytes, seq, pm))
	}
	return p
}

func buildLeafPart(fid int64, uid uint32, hdr textproto.MIMEHeader, mediaType string, params map[string]string, body []byte, seq *int, pm *parsedMessage) parsedPart {
	*seq++
	partID := strconv.Itoa(*seq)
	decoded := decodeTransferEncoding(hdr.Get("Content-Transfer-Encoding"), body)
	disp, dispParams, dErr := mime.ParseMediaType(hdr.Get("Content-Disposition"))
	if dErr != nil {
		disp = ""
		dispParams = map[string]string{}
	}
	name := decodeRFC2047(dispParams["filename"])
	if name == "" {
		name = decodeRFC2047(params["name"])
	}
	cid := strings.Trim(strings.TrimSpace(hdr.Get("Content-ID")), "<>")
	blob := ""
	if fid != 0 {
		blob = "p:" + strconv.FormatInt(fid, 10) + ":" + strconv.FormatUint(uint64(uid), 10) + ":" + partID
	}
	part := parsedPart{
		partID:      partID,
		blobID:      blob,
		mimeType:    mediaType,
		charset:     strings.ToLower(params["charset"]),
		name:        name,
		disposition: strings.ToLower(disp),
		cid:         cid,
		size:        len(decoded),
		rawBytes:    decoded,
	}
	classifyLeafPart(&part, pm)
	pm.flatParts = append(pm.flatParts, part)
	return part
}

func classifyLeafPart(part *parsedPart, pm *parsedMessage) {
	isAtt := part.disposition == "attachment" || part.name != "" || (!strings.HasPrefix(part.mimeType, "text/"))
	if part.mimeType == "text/plain" && !isAtt {
		part.isText = true
		part.textContent = string(part.rawBytes)
		pm.textParts = append(pm.textParts, *part)
		return
	}
	if part.mimeType == "text/html" && !isAtt {
		part.isHTML = true
		part.textContent = string(part.rawBytes)
		pm.htmlParts = append(pm.htmlParts, *part)
		return
	}
	pm.attachments = append(pm.attachments, *part)
}

func decodeTransferEncoding(enc string, raw []byte) []byte {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		clean := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' {
				return -1
			}
			return r
		}, string(raw))
		if b, err := base64.StdEncoding.DecodeString(clean); err == nil {
			return b
		}
	case "quoted-printable":
		if b, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw))); err == nil {
			return b
		}
	}
	return raw
}

func decodeRFC2047(s string) string {
	dec := new(mime.WordDecoder)
	out, err := dec.DecodeHeader(s)
	if err != nil {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(out)
}

func parseAddressList(v string) []emailAddress {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	addrs, err := mail.ParseAddressList(v)
	if err != nil {
		return nil
	}
	out := make([]emailAddress, 0, len(addrs))
	for i := range addrs {
		var namePtr *string
		if addrs[i].Name != "" {
			n := addrs[i].Name
			namePtr = &n
		}
		out = append(out, emailAddress{Name: namePtr, Email: addrs[i].Address})
	}
	return out
}

func parseMsgIDList(v string) []string {
	var out []string
	for _, f := range strings.Fields(v) {
		c := strings.Trim(f, "<> ,")
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

func buildPreview(pm parsedMessage) string {
	for i := range pm.textParts {
		if t := trimPreview(pm.textParts[i].textContent); t != "" {
			return t
		}
	}
	for i := range pm.htmlParts {
		if t := trimPreview(pm.htmlParts[i].textContent); t != "" {
			return t
		}
	}
	return ""
}

func trimPreview(s string) string {
	clean := strings.Join(strings.Fields(s), " ")
	if len(clean) > 256 {
		return clean[:256]
	}
	return clean
}

func loadPartBlobContent(st *objectstore.Store, blobID string) ([]byte, string, error) {
	parts := strings.Split(blobID, ":")
	if len(parts) != 4 || parts[0] != "p" {
		return nil, "", objectstore.ErrNotFound
	}
	fid, err1 := strconv.ParseInt(parts[1], 10, 64)
	uid, err2 := strconv.ParseUint(parts[2], 10, 32)
	if err1 != nil || err2 != nil {
		return nil, "", objectstore.ErrNotFound
	}
	raw, err := st.GetMessageRaw(fid, uint32(uid))
	if err != nil {
		return nil, "", err
	}
	pm := parseRawEmail(fid, uint32(uid), raw)
	for i := range pm.flatParts {
		if pm.flatParts[i].partID == parts[3] {
			return pm.flatParts[i].rawBytes, pm.flatParts[i].mimeType, nil
		}
	}
	return nil, "", objectstore.ErrNotFound
}
