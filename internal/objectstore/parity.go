package objectstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
)

// ParityMessage holds normalized mail identity, size, and digest fields used
// for cross-provider Shadow Parity verification.
type ParityMessage struct {
	FolderKey string `json:"folder_key"`
	MessageID string `json:"message_id"`
	Subject   string `json:"subject,omitempty"`
	From      string `json:"from,omitempty"`
	DateUnix  int64  `json:"date_unix,omitempty"`
	Size      int64  `json:"size"`
	BodyHash  string `json:"body_hash,omitempty"`
	Digest    string `json:"digest"`
}

// ParityFolder summarizes one mail folder inside a ParitySnapshot.
type ParityFolder struct {
	Key          string `json:"key"`
	Path         string `json:"path"`
	MessageCount int    `json:"message_count"`
	TotalBytes   int64  `json:"total_bytes"`
}

// ParitySnapshot captures a read-only folder, count, size, and digest inventory
// of a source or destination mailbox.
type ParitySnapshot struct {
	Folders    []ParityFolder  `json:"folders"`
	Messages   []ParityMessage `json:"messages"`
	TotalBytes int64           `json:"total_bytes"`
}

var parityFolderAliases = map[string]string{
	"inbox":                "inbox",
	"sent":                 "sent",
	"sent items":           "sent",
	"sent mail":            "sent",
	"sent messages":        "sent",
	"gönderilenler":        "sent",
	"gönderilmiş öğeler":   "sent",
	"draft":                "drafts",
	"drafts":               "drafts",
	"taslaklar":            "drafts",
	"trash":                "trash",
	"deleted":              "trash",
	"deleted items":        "trash",
	"deleted messages":     "trash",
	"bin":                  "trash",
	"çöp kutusu":           "trash",
	"silinmiş öğeler":      "trash",
	"junk":                 "junk",
	"junk e-mail":          "junk",
	"junk email":           "junk",
	"spam":                 "junk",
	"önemsiz e-posta":      "junk",
	"archive":              "archive",
	"arşiv":                "archive",
	"outbox":               "outbox",
	"snoozed":              "snoozed",
	"conversation history": "conversation history",
}

// NormalizeParityFolderPath maps provider-specific folder names and well-known
// localized names onto a canonical lowercase slash-separated path key.
func NormalizeParityFolderPath(raw string) string {
	trimmed := strings.Trim(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		seg := strings.ToLower(strings.TrimSpace(p))
		if seg == "" {
			continue
		}
		if len(clean) == 0 {
			if alias, ok := parityFolderAliases[seg]; ok {
				seg = alias
			}
		}
		clean = append(clean, seg)
	}
	if len(clean) == 0 {
		return ""
	}
	return strings.Join(clean, "/")
}

// NormalizeParitySubject collapses whitespace and lowercases a message subject.
func NormalizeParitySubject(raw string) string {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(raw)))
	return strings.Join(fields, " ")
}

// NormalizeParityAddress extracts a lowercase RFC 5322 email address when parseable.
func NormalizeParityAddress(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if addr, err := mail.ParseAddress(trimmed); err == nil && strings.TrimSpace(addr.Address) != "" {
		return strings.ToLower(strings.TrimSpace(addr.Address))
	}
	return strings.ToLower(strings.Trim(trimmed, "<> "))
}

// CanonicalMessageDigest computes a deterministic SHA-256 digest over normalized
// message metadata and optional normalized body hash.
func CanonicalMessageDigest(m ParityMessage, deep bool) string {
	h := sha256.New()
	writeHashString(h, "msg_id="+NormalizeDedupMessageID(m.MessageID)+"\n")
	writeHashString(h, "subject="+NormalizeParitySubject(m.Subject)+"\n")
	writeHashString(h, "from="+NormalizeParityAddress(m.From)+"\n")
	writeHashString(h, "date="+strconv.FormatInt(m.DateUnix, 10)+"\n")
	if deep && m.BodyHash != "" {
		writeHashString(h, "body="+strings.ToLower(strings.TrimSpace(m.BodyHash))+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CanonicalBodyHashFromParts computes a deterministic SHA-256 digest over
// normalized text body and sorted attachment metadata tokens.
func CanonicalBodyHashFromParts(bodyText string, attTokens []string) string {
	normText := normalizeParityText(bodyText)
	sorted := slices.Clone(attTokens)
	slices.Sort(sorted)
	h := sha256.New()
	writeHashString(h, "text="+normText+"\n")
	for _, tok := range sorted {
		writeHashString(h, "att="+strings.ToLower(strings.TrimSpace(tok))+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeHashString(w io.Writer, s string) {
	if _, err := io.WriteString(w, s); err != nil {
		return
	}
}

func normalizeParityText(raw string) string {
	replaced := strings.ReplaceAll(raw, "\r\n", "\n")
	replaced = strings.ReplaceAll(replaced, "\r", "\n")
	return strings.Join(strings.Fields(replaced), " ")
}

// ExtractEMLParityMeta parses RFC 5322 message headers and optional normalized
// body/attachment hash without mutating any store state.
func ExtractEMLParityMeta(folderKey string, raw []byte, deep bool) ParityMessage {
	pm := ParityMessage{FolderKey: NormalizeParityFolderPath(folderKey), Size: int64(len(raw))}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		if deep {
			pm.BodyHash = CanonicalBodyHashFromParts(string(raw), nil)
		}
		pm.Digest = CanonicalMessageDigest(pm, deep)
		return pm
	}
	pm.MessageID = NormalizeDedupMessageID(msg.Header.Get("Message-ID"))
	pm.Subject = NormalizeParitySubject(decodeMIMEWordSafe(msg.Header.Get("Subject")))
	pm.From = NormalizeParityAddress(msg.Header.Get("From"))
	if dt, dErr := msg.Header.Date(); dErr == nil && !dt.IsZero() {
		pm.DateUnix = dt.UTC().Unix()
	}
	if deep {
		pm.BodyHash = extractMIMEBodyHash(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), msg.Body)
	}
	pm.Digest = CanonicalMessageDigest(pm, deep)
	return pm
}

func decodeMIMEWordSafe(raw string) string {
	dec := new(mime.WordDecoder)
	out, err := dec.DecodeHeader(raw)
	if err != nil {
		return raw
	}
	return out
}

func extractMIMEBodyHash(contentType, transferEnc string, body io.Reader) string {
	data, err := io.ReadAll(io.LimitReader(body, 64<<20))
	if err != nil {
		return ""
	}
	mt, params, pErr := mime.ParseMediaType(contentType)
	if pErr != nil || !strings.HasPrefix(strings.ToLower(mt), "multipart/") || params["boundary"] == "" {
		decoded := decodeTransferEncoding(transferEnc, data)
		return CanonicalBodyHashFromParts(string(decoded), nil)
	}
	texts, atts := walkMultipartParity(params["boundary"], data)
	return CanonicalBodyHashFromParts(strings.Join(texts, "\n"), atts)
}

func decodeTransferEncoding(enc string, data []byte) []byte {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "quoted-printable":
		dec, err := io.ReadAll(io.LimitReader(quotedprintable.NewReader(bytes.NewReader(data)), 64<<20))
		if err != nil {
			return data
		}
		return dec
	case "base64":
		cleaned := strings.Map(stripMIMEWhitespace, string(data))
		dec, err := base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			return data
		}
		return dec
	default:
		return data
	}
}

func stripMIMEWhitespace(r rune) rune {
	if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
		return -1
	}
	return r
}

func walkMultipartParity(boundary string, data []byte) ([]string, []string) {
	mr := multipart.NewReader(bytes.NewReader(data), boundary)
	var texts []string
	var atts []string
	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		partBody, rErr := io.ReadAll(io.LimitReader(part, 32<<20))
		if cErr := part.Close(); cErr != nil && rErr == nil {
			rErr = cErr
		}
		if rErr != nil {
			continue
		}
		pTexts, pAtts := classifyMIMEPart(part, partBody)
		texts = append(texts, pTexts...)
		atts = append(atts, pAtts...)
	}
	return texts, atts
}

func classifyMIMEPart(part *multipart.Part, body []byte) ([]string, []string) {
	mt, params, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
	if err == nil && strings.HasPrefix(strings.ToLower(mt), "multipart/") && params["boundary"] != "" {
		return walkMultipartParity(params["boundary"], body)
	}
	decoded := decodeTransferEncoding(part.Header.Get("Content-Transfer-Encoding"), body)
	if fn := part.FileName(); fn != "" {
		return nil, []string{fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(fn)), len(decoded))}
	}
	if err == nil && strings.EqualFold(mt, "text/plain") {
		return []string{string(decoded)}, nil
	}
	return nil, nil
}

// Parity snapshot comparison modes for source-consistent deep body hashing.
const (
	ParityModeMIME = "mime"
	ParityModeMAPI = "mapi"
)

// BuildParitySnapshot constructs a read-only Shadow Parity snapshot across all
// mail folders in the store using MIME mode. It never writes cache files or modifies index rows.
func (s *Store) BuildParitySnapshot(deep bool) (ParitySnapshot, error) {
	return s.BuildParitySnapshotMode(deep, ParityModeMIME)
}

// BuildParitySnapshotMode constructs a read-only Shadow Parity snapshot using
// either MIME ("mime", matching IMAP/Graph/Google) or native MAPI ("mapi", matching MS-PST).
func (s *Store) BuildParitySnapshotMode(deep bool, mode string) (ParitySnapshot, error) {
	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "" {
		normMode = ParityModeMIME
	}
	if normMode != ParityModeMIME && normMode != ParityModeMAPI {
		return ParitySnapshot{}, fmt.Errorf("objectstore: unsupported parity mode %q", mode)
	}
	folders, err := s.MailFolderIDs()
	if err != nil {
		return ParitySnapshot{}, err
	}
	snap := ParitySnapshot{
		Folders:  make([]ParityFolder, 0, len(folders)),
		Messages: []ParityMessage{},
	}
	for _, fp := range folders {
		pf, msgs, fErr := s.buildFolderParity(fp, deep, normMode)
		if fErr != nil {
			return ParitySnapshot{}, fErr
		}
		snap.Folders = append(snap.Folders, pf)
		snap.Messages = append(snap.Messages, msgs...)
		snap.TotalBytes += pf.TotalBytes
	}
	return snap, nil
}

func (s *Store) buildFolderParity(fp FolderPathInfo, deep bool, mode string) (ParityFolder, []ParityMessage, error) {
	key := NormalizeParityFolderPath(fp.Path)
	msgs, err := s.ListMessages(fp.ID)
	if err != nil {
		return ParityFolder{}, nil, err
	}
	pf := ParityFolder{Key: key, Path: fp.Path, MessageCount: len(msgs)}
	out := make([]ParityMessage, 0, len(msgs))
	for _, m := range msgs {
		pm, pErr := s.buildMessageParity(fp.ID, key, m, deep, mode)
		if pErr != nil {
			return ParityFolder{}, nil, pErr
		}
		pf.TotalBytes += pm.Size
		out = append(out, pm)
	}
	return pf, out, nil
}

func (s *Store) buildMessageParity(folderID int64, folderKey string, m MessageInfo, deep bool, mode string) (ParityMessage, error) {
	props, err := s.GetMessageProperties(
		m.ID,
		mapi.PrInternetMessageID,
		mapi.PrSubject,
		mapi.PrSenderEmailAddress,
		mapi.PrSentRepresentingEmailAddress,
		mapi.PrClientSubmitTime,
		mapi.PrMessageDeliveryTime,
		mapi.PrCreationTime,
	)
	if err != nil {
		return ParityMessage{}, err
	}
	mid, hasMID := stringProp(props, mapi.PrInternetMessageID)
	if !hasMID {
		mid = ""
	}
	subj, hasSubj := stringProp(props, mapi.PrSubject)
	if !hasSubj {
		subj = m.Subject
	}
	pm := ParityMessage{
		FolderKey: folderKey,
		MessageID: NormalizeDedupMessageID(mid),
		Subject:   NormalizeParitySubject(subj),
		From:      NormalizeParityAddress(paritySenderFromProps(props, m.Sender)),
		DateUnix:  parityDateFromProps(props, m.InternalDate),
		Size:      m.Size,
	}
	if deep {
		bh, hErr := s.computeMessageBodyHash(folderID, m.ID, m.UID, folderKey, mode)
		if hErr != nil {
			return ParityMessage{}, hErr
		}
		pm.BodyHash = bh
	}
	pm.Digest = CanonicalMessageDigest(pm, deep)
	return pm, nil
}

func (s *Store) computeMessageBodyHash(folderID, messageID int64, uid uint32, folderKey, mode string) (string, error) {
	if mode == ParityModeMAPI {
		return s.computeMAPIBodyHash(messageID)
	}
	raw, err := s.ReadMessageRawReadOnly(folderID, uid)
	if err != nil {
		return "", err
	}
	return ExtractEMLParityMeta(folderKey, raw, true).BodyHash, nil
}

func (s *Store) computeMAPIBodyHash(messageID int64) (string, error) {
	msg, err := s.OpenMessage(messageID)
	if err != nil {
		return "", err
	}
	body, hasBody := stringProp(msg.Props, mapi.PrBody)
	if !hasBody {
		body = ""
	}
	var atts []string
	for _, a := range msg.Attachments {
		if tok, ok := mapiAttachParityToken(a.Props); ok {
			atts = append(atts, tok)
		}
	}
	return CanonicalBodyHashFromParts(body, atts), nil
}

func mapiAttachParityToken(props mapi.PropertyValues) (string, bool) {
	name, ok := stringProp(props, mapi.PrAttachLongFilename)
	if !ok || name == "" {
		name, ok = stringProp(props, mapi.PrAttachFilename)
		if !ok || name == "" {
			return "", false
		}
	}
	sz := 0
	if raw, has := props.Get(mapi.PrAttachDataBin); has {
		if b, okB := raw.([]byte); okB {
			sz = len(b)
		}
	}
	return fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(name)), sz), true
}

func paritySenderFromProps(props mapi.PropertyValues, fallback string) string {
	if s, ok := stringProp(props, mapi.PrSenderEmailAddress); ok && strings.TrimSpace(s) != "" {
		return s
	}
	if s, ok := stringProp(props, mapi.PrSentRepresentingEmailAddress); ok && strings.TrimSpace(s) != "" {
		return s
	}
	return fallback
}

func parityDateFromProps(props mapi.PropertyValues, fallback time.Time) int64 {
	for _, tag := range []mapi.PropTag{mapi.PrClientSubmitTime, mapi.PrMessageDeliveryTime, mapi.PrCreationTime} {
		if v, ok := props.Get(tag); ok {
			if nt, okT := v.(uint64); okT && nt > 0 {
				return mapi.NTTimeToUnix(nt).UTC().Unix()
			}
		}
	}
	if fallback.IsZero() {
		return 0
	}
	return fallback.UTC().Unix()
}
