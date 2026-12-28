package webmailapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"hermex/internal/directory"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"hermex/internal/antibec"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/objectstore"
	pgplib "hermex/internal/openpgp"
	"hermex/internal/smime"
)

// messageID encodes a folder slug and uid as the opaque id the SPA round-trips
// across read/flag/move/delete.
func messageID(folder string, uid uint32) string {
	return folder + ":" + strconv.FormatUint(uint64(uid), 10)
}

// parseMessageID splits a "<folder>:<uid>" message id back into its parts.
func parseMessageID(id string) (folder string, uid uint32, ok bool) {
	slug, num, found := strings.Cut(id, ":")
	if !found {
		return "", 0, false
	}
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return "", 0, false
	}
	return slug, uint32(n), true
}

// addrEmail renders an address as "local@host".
func addrEmail(a mime.Address) string {
	if a.Host == "" {
		return a.Mailbox
	}
	return a.Mailbox + "@" + a.Host
}

// addrEmails maps addresses to their "local@host" strings.
func addrEmails(as []mime.Address) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, addrEmail(a))
	}
	return out
}

// bestBody walks the MIME tree for the richest displayable body, text/html when
// present, else text/plain, returning the charset-decoded UTF-8 content and
// whether that content is HTML. A caller that renders the body in an HTML sink
// MUST escape it when isHTML is false, because a text body is not markup.
func bestBody(root *mime.Part) (body string, isHTML bool) {
	var plain, html string
	var walk func(p *mime.Part)
	walk = func(p *mime.Part) {
		if p == nil {
			return
		}
		collectBodyPart(p, &plain, &html)
		for _, ch := range p.Children {
			walk(ch)
		}
	}
	walk(root)
	if html != "" {
		return html, true
	}
	return plain, false
}

// bodyTypeName names a body's format for the reader. The reader escapes a "text"
// body before it renders it, so the name is part of the API contract rather than
// a hint.
func bodyTypeName(isHTML bool) string {
	if isHTML {
		return "html"
	}
	return "text"
}

// collectBodyPart records the first displayable text part of each subtype. A
// later part of the same subtype is an alternative rendering, not a replacement.
func collectBodyPart(p *mime.Part, plain, html *string) {
	if p.Type != "text" || p.Disposition == "attachment" {
		return
	}
	c, err := p.DecodedContent()
	if err != nil {
		return
	}
	switch {
	case p.Subtype == "html" && *html == "":
		*html = string(c)
	case p.Subtype == "plain" && *plain == "":
		*plain = string(c)
	}
}

// cidRef matches an <img> whose src is a cid: URL, capturing the tag text up to
// src= (1) and the bare Content-ID it references (2).
var cidRef = regexp.MustCompile(`(?i)(<img\b[^>]*?\bsrc=)["']cid:([^"'>\s]+)["']`)

// inlineCIDImages rewrites each cid: <img> src in the HTML body to the referenced
// part decoded into a data: URI, returning the rewritten body and the set of
// inlined Content-IDs (so they are dropped from the downloadable attachment list).
// An unresolvable or undecodable cid: is left untouched.
func inlineCIDImages(body string, root *mime.Part) (string, map[string]bool) {
	leaves := map[string]*mime.Part{}
	var walk func(p *mime.Part)
	walk = func(p *mime.Part) {
		if p == nil {
			return
		}
		if len(p.Children) > 0 {
			for _, ch := range p.Children {
				walk(ch)
			}
			return
		}
		if id := strings.Trim(p.ID, "<>"); id != "" {
			leaves[id] = p
		}
	}
	walk(root)
	if len(leaves) == 0 {
		return body, nil
	}
	inlined := map[string]bool{}
	out := cidRef.ReplaceAllStringFunc(body, func(match string) string {
		sub := cidRef.FindStringSubmatch(match)
		part, ok := leaves[sub[2]]
		if !ok {
			return match
		}
		content, err := part.DecodedContent()
		if err != nil {
			return match
		}
		inlined[sub[2]] = true
		ct := part.Type + "/" + part.Subtype
		return sub[1] + `"data:` + ct + ";base64," + base64.StdEncoding.EncodeToString(content) + `"`
	})
	return out, inlined
}

// attachmentJSON is the SPA's AttachmentInfo shape.
type attachmentJSON struct {
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Size        int    `json:"size"`
	Index       int    `json:"index"`
}

// collectAttachments walks the tree for non-inline attachment parts, assigning
// each a sequential index in walk order.
func collectAttachments(root *mime.Part, inlined map[string]bool) []attachmentJSON {
	var atts []attachmentJSON
	idx := 0
	var walk func(p *mime.Part)
	walk = func(p *mime.Part) {
		if p == nil {
			return
		}
		name := p.DispParams["filename"]
		if name == "" {
			name = p.Params["name"]
		}
		// An image already inlined into the body is not a separate download.
		cid := strings.Trim(p.ID, "<>")
		if cid != "" && inlined[cid] {
			for _, ch := range p.Children {
				walk(ch)
			}
			return
		}
		if p.Type != "multipart" && (p.Disposition == "attachment" || name != "") {
			atts = append(atts, attachmentJSON{
				Filename:    name,
				ContentType: p.Type + "/" + p.Subtype,
				Size:        p.Size,
				Index:       idx,
			})
			idx++
		}
		for _, ch := range p.Children {
			walk(ch)
		}
	}
	walk(root)
	return atts
}

// mailDetailJSON is the full Mail shape returned for a single message read.
type mailDetailJSON struct {
	ID                string           `json:"id"`
	From              string           `json:"from"`
	FromName          string           `json:"fromName"`
	To                []string         `json:"to"`
	Cc                []string         `json:"cc,omitempty"`
	Bcc               []string         `json:"bcc,omitempty"` // present on the author's own copy (a draft)
	Subject           string           `json:"subject"`
	Body              string           `json:"body"`
	BodyType          string           `json:"bodyType"` // "html" or "text"; a "text" body is escaped by the reader
	Preview           string           `json:"preview"`
	Date              string           `json:"date"`
	Read              bool             `json:"read"`
	Starred           bool             `json:"starred"`
	Folder            string           `json:"folder"`
	HasAttachments    bool             `json:"hasAttachments"`
	Size              int              `json:"size"`
	SenderTrusted     bool             `json:"senderTrusted,omitempty"` // sender is safe-listed → auto-load remote images
	Attachments       []attachmentJSON `json:"attachments,omitempty"`
	SmimeSigned       bool             `json:"smimeSigned,omitempty"`
	SmimeEncrypted    bool             `json:"smimeEncrypted,omitempty"`
	SmimeVerified     bool             `json:"smimeVerified,omitempty"`
	SmimeSignedBy     string           `json:"smimeSignedBy,omitempty"`
	PgpSigned         bool             `json:"pgpSigned,omitempty"`
	PgpEncrypted      bool             `json:"pgpEncrypted,omitempty"`
	PgpVerified       bool             `json:"pgpVerified,omitempty"`
	PgpSignedBy       string           `json:"pgpSignedBy,omitempty"`
	PgpKeyFingerprint string           `json:"pgpKeyFingerprint,omitempty"`
	PgpInline         bool             `json:"pgpInline,omitempty"`
	FollowupStatus    int32            `json:"followupStatus,omitempty"` // 0 none, 1 complete, 2 flagged
	FollowupColor     int32            `json:"followupColor,omitempty"`  // 1..6 (purple..red)
	FollowupDue       string           `json:"followupDue,omitempty"`    // RFC3339, empty when unset
	Labels            []string         `json:"labels,omitempty"`         // category labels (PidNameKeywords)
	PolicyTag         string           `json:"policyTag,omitempty"`
	RetentionDays     int32            `json:"retentionDays,omitempty"`
	RetentionDate     string           `json:"retentionDate,omitempty"`
	ArchiveTag        string           `json:"archiveTag,omitempty"`
	ArchiveDate       string           `json:"archiveDate,omitempty"`
	Annotatable       bool             `json:"annotatable"` // the mail has a Message-ID a note can link to
	// ReceiptRequested asks the reader whether to send the read receipt the message
	// is still waiting for; it is set only when the reader chose to be asked.
	ReceiptRequested bool                     `json:"receiptRequested,omitempty"`
	BIMI             *bimiJSON                `json:"bimi,omitempty"`
	Auth             *mailAuthJSON            `json:"auth,omitempty"`
	Unsubscribe      *mailUnsubscribeJSON     `json:"unsubscribe,omitempty"`
	Privacy          *mailPrivacyJSON         `json:"privacy,omitempty"`
	StructuredCards  *mailStructuredCardsJSON `json:"structuredCards,omitempty"`
	Voting           *mailVotingJSON          `json:"voting,omitempty"`
	IRM              *mailIRMJSON             `json:"irm,omitempty"`
	SensitivityLabel *mailSensitivityJSON     `json:"sensitivityLabel,omitempty"`
	External         bool                     `json:"external,omitempty"`
	BECAlert         string                   `json:"becAlert,omitempty"`
	BECReason        string                   `json:"becReason,omitempty"`
	BECTarget        string                   `json:"becTarget,omitempty"`
	BECAction        string                   `json:"becAction,omitempty"`
	Creator          string                   `json:"creator,omitempty"`
	MessageClass     string                   `json:"messageClass,omitempty"`
	CanEdit          bool                     `json:"canEdit,omitempty"`
	CanDelete        bool                     `json:"canDelete,omitempty"`
	CanReply         bool                     `json:"canReply,omitempty"`
	ETag             string                   `json:"etag,omitempty"`
	ChangeKey        string                   `json:"changeKey,omitempty"`
}

// handleMailMessage returns a single message's full detail and marks it read.
func (s *Server) handleMailMessage(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	folder, uid, ok := parseMessageID(r.URL.Query().Get("id"))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	fid, ok := resolveFolder(mb.st, folder)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
		return
	}
	folder = slugOf(fid)
	if !allowMailMessageRead(mb, fid, uid) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	st := mb.st
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}

	d := buildMailDetail(raw, folder, uid)
	d.Auth = extractMailAuth(raw, s.hostname)
	applySecurityHeaders(&d, raw)
	s.applyUnsubscribeInfo(&d, mb, raw)
	s.applySmimeStatus(&d, st, raw)
	s.applyOpenPGPStatus(&d, st, raw)
	callerEmail := mb.user
	if c, hasSess := s.session(r); hasSess {
		callerEmail = c.Email
	}
	// A safe-listed sender's remote images load automatically in the reader. The
	// match is computed server-side (against the shared allowlist) so the
	// security-relevant decision stays in tested Go, not client code.
	d.SenderTrusted = isSafeSender(safeSenders(st), d.From)
	s.applyStructuredCards(&d, mb, folder)
	s.applyPrivacyProtection(&d, mb, callerEmail)
	// A read-only delegate neither marks the message nor answers for its receipt.
	if m, becameRead := markReadOnOpen(&d, mb, fid, uid); m != nil && mb.writeAllowed(fid) {
		s.receiptOnRead(&d, mb, m.ID, becameRead)
	}
	addStoredProps(&d, st, fid, uid)
	s.applyVotingInfo(&d, st, fid, uid, raw, folder, callerEmail)
	s.applyMailIRM(&d, st, fid, uid, raw, callerEmail)
	s.applyMailSensitivity(&d, st, fid, uid, raw, callerEmail)
	// A note links to its mail by the Message-ID, so the reader offers one only
	// where handleCreateMailNote accepts it.
	d.Annotatable = mailLinkFor(st, fid, uid).status == 0
	s.recordMailboxAction(r, mb, directory.MailboxAuditActionRead, map[string]any{
		"message_id": folder + ":" + strconv.FormatUint(uint64(uid), 10),
		"subject":    d.Subject,
		"folder":     folder,
	})
	writeJSON(w, http.StatusOK, d)
}

func allowMailMessageRead(mb *mailboxCtx, fid int64, uid uint32) bool {
	if !mb.readAllowed(fid) {
		return false
	}
	if !mb.shared {
		return true
	}
	m, err := mb.st.MessageByUID(fid, uid)
	if err != nil {
		return true
	}
	return mb.canViewPrivateItem(m.ID)
}

// applySmimeStatus fills the S/MIME fields, decrypting in place for a
// server-mode reader.
//
// Signature verification needs no private key (only the message's embedded
// certificate), so the server always verifies signed mail. Decryption needs the
// key: a SERVER-mode reader's key is here (decrypt server-side); a browser-mode
// reader decrypts client-side, so the server only flags it.
func (s *Server) applySmimeStatus(d *mailDetailJSON, st *objectstore.Store, raw []byte) {
	d.SmimeSigned = smime.IsSigned(raw)
	d.SmimeEncrypted = smime.IsEncrypted(raw)
	switch {
	case d.SmimeEncrypted && isServerMode(st):
		content, sm := s.smimeOpen(st, raw, d.From)
		applyDecryptedMIME(d, content)
		d.SmimeVerified, d.SmimeSignedBy = sm.Verified, sm.SignedBy
	case d.SmimeSigned && !d.SmimeEncrypted:
		if smime.IsOpaqueSigned(raw) {
			if sig, err := smime.Verify(raw); err == nil {
				d.SmimeVerified = s.signerTrusted(sig, d.From)
				d.SmimeSignedBy = certEmail(sig.Signer)
				if len(sig.Content) > 0 {
					applyDecryptedMIME(d, sig.Content)
				}
				return
			}
		}
		d.SmimeVerified, d.SmimeSignedBy = s.smimeStatusFor(raw, d.From)
	}
}

func applyDecryptedMIME(d *mailDetailJSON, content []byte) {
	inner := mime.ParseStructure(content)
	innerBody, isHTML := bestBody(inner)
	body, inlined := inlineCIDImages(innerBody, inner)
	d.Body = body
	d.BodyType = bodyTypeName(isHTML)
	d.Attachments = collectAttachments(inner, inlined)
	d.HasAttachments = len(d.Attachments) > 0
}

func (s *Server) applyOpenPGPStatus(d *mailDetailJSON, st *objectstore.Store, raw []byte) {
	inlineEnc := pgplib.IsInlineEncrypted(raw)
	inlineSig := pgplib.IsInlineSigned(raw)
	d.PgpEncrypted = pgplib.IsEncrypted(raw) || inlineEnc
	d.PgpSigned = pgplib.IsSigned(raw) || inlineSig
	d.PgpInline = inlineEnc || inlineSig
	switch {
	case d.PgpEncrypted && isOpenPGPServerMode(st):
		content, ps := s.openpgpOpen(st, raw, d.From)
		applyDecryptedPGPContent(d, content, ps)
	case d.PgpSigned && !d.PgpEncrypted:
		_, ps := s.openpgpOpen(st, raw, d.From)
		d.PgpVerified = ps.Verified
		d.PgpSignedBy = ps.SignedBy
		d.PgpKeyFingerprint = ps.KeyFingerprint
	}
}

func applyDecryptedPGPContent(d *mailDetailJSON, content []byte, ps openpgpStatus) {
	if !bytesContainsPGPMessage(content) && !ps.Inline {
		inner := mime.ParseStructure(content)
		innerBody, isHTML := bestBody(inner)
		body, inlined := inlineCIDImages(innerBody, inner)
		d.Body = body
		d.BodyType = bodyTypeName(isHTML)
		d.Attachments = collectAttachments(inner, inlined)
		d.HasAttachments = len(d.Attachments) > 0
	} else if len(content) > 0 {
		d.Body = string(content)
		d.BodyType = "text"
	}
	if ps.Signed {
		d.PgpSigned = true
	}
	d.PgpVerified = ps.Verified
	d.PgpSignedBy = ps.SignedBy
	d.PgpKeyFingerprint = ps.KeyFingerprint
}

func bytesContainsPGPMessage(b []byte) bool {
	return len(b) > 0 && strings.Contains(string(b), "-----BEGIN PGP MESSAGE-----")
}

// markReadOnOpen reports the message's flags and marks it \Seen, preserving its
// other flags. In a shared mailbox it is marked only when the caller may change
// the folder's items, the right the flag endpoint asks for, as Exchange marks a
// delegate's read; a read-only grantee leaves it unread. It returns the message's index
// row (nil when it cannot be read) and whether this open took it from unread to
// read. A failed mark is logged and the message is reported as still unread.
func markReadOnOpen(d *mailDetailJSON, mb *mailboxCtx, fid int64, uid uint32) (*objectstore.MessageInfo, bool) {
	m, err := mb.st.MessageByUID(fid, uid)
	if err != nil {
		return nil, false
	}
	flags := m.Flags
	d.Read = flags&objectstore.FlagSeen != 0
	d.Starred = flags&objectstore.FlagFlagged != 0
	if d.Read || !mb.writeAllowed(fid) {
		return &m, false
	}
	if err := mb.st.SetMessageFlags(fid, uid, flags|objectstore.FlagSeen); err != nil {
		logError("mark-read-on-open", err, logging.Fields{"user": mb.user, "uid": uid})
		return &m, false
	}
	d.Read = true
	return &m, true
}

// addStoredProps surfaces what the stored message carries beyond its wire
// form: the rich follow-up flag and the category labels (PidNameKeywords), so
// a label set in the reader or by another client shows on the next read.
//
// The message itself was already read, so a failure here leaves the detail
// without its labels or flag rather than failing the read; each one is recorded,
// because a label that silently vanishes from the reader is otherwise invisible.
func addStoredProps(d *mailDetailJSON, st *objectstore.Store, fid int64, uid uint32) {
	m, err := st.MessageByUID(fid, uid)
	if err != nil {
		// A concurrent delete between the read and this lookup is not a failure.
		if !errors.Is(err, objectstore.ErrNotFound) {
			st.LogSwallowedError("mail.stored_props", err)
		}
		return
	}
	addFollowupFlag(d, st, m.ID)
	d.Labels = storedCategories(st, m.ID)
	addDetailRetention(d, st, m.ID)
}

// storedCategories reads a message's category list for a rendered view, and
// records a failed read rather than passing it off as "no categories".
func storedCategories(st *objectstore.Store, messageID int64) []string {
	cats, err := st.GetCategories(messageID)
	if err != nil {
		st.LogSwallowedError("categories.read", err)
		return nil
	}
	if len(cats) == 0 {
		return nil
	}
	return cats
}

// addFollowupFlag surfaces the rich follow-up flag (colour + due date +
// complete) so the reading view can show more than the plain \Flagged star.
func addFollowupFlag(d *mailDetailJSON, st *objectstore.Store, messageID int64) {
	f, err := st.GetFollowupFlag(messageID)
	if err != nil {
		st.LogSwallowedError("mail.followup_read", err)
		return
	}
	d.FollowupStatus = f.Status
	d.FollowupColor = f.Color
	if !f.DueBy.IsZero() {
		d.FollowupDue = f.DueBy.Format(time.RFC3339)
	}
}

// buildMailDetail builds a message's full detail JSON from its raw bytes: the
// richest body with inline cid: images resolved, the envelope fields, and the
// attachment list. It does NOT touch flags, the caller owns \Seen.
func buildMailDetail(raw []byte, folder string, uid uint32) mailDetailJSON {
	root := mime.ParseStructure(raw)
	content, isHTML := bestBody(root)
	body, inlined := inlineCIDImages(content, root)
	d := mailDetailJSON{
		ID:       messageID(folder, uid),
		Subject:  "(no subject)",
		Folder:   folder,
		Body:     body,
		BodyType: bodyTypeName(isHTML),
		Size:     len(raw),
	}
	if env, err := mime.ParseEnvelope(raw); err == nil {
		if env.Subject != "" {
			d.Subject = env.Subject
		}
		if len(env.From) > 0 {
			d.From = addrEmail(env.From[0])
			d.FromName = env.From[0].Name
			if d.FromName == "" {
				d.FromName = d.From
			}
		}
		d.To = addrEmails(env.To)
		d.Cc = addrEmails(env.Cc)
		d.Bcc = addrEmails(env.Bcc)
		if !env.Date.IsZero() {
			d.Date = env.Date.Format(time.RFC3339)
		}
	}
	d.Attachments = collectAttachments(root, inlined)
	d.HasAttachments = len(d.Attachments) > 0
	d.BIMI = extractBIMI(raw)
	return d
}

// folderAccess is the right a per-message operation needs on the message's
// folder.
type folderAccess int

const (
	accessRead folderAccess = iota
	accessWrite
)

// allowed reports whether the caller holds access on folder fid.
func (mb *mailboxCtx) allowed(fid int64, access folderAccess) bool {
	if access == accessWrite {
		return mb.writeAllowed(fid)
	}
	return mb.readAllowed(fid)
}

// locate resolves a message id to its store, folder id, and uid, writing the
// error response and reporting false when anything fails. The caller closes the
// returned store.
func (s *Server) locate(w http.ResponseWriter, r *http.Request, id string, access folderAccess) (*objectstore.Store, int64, uint32, bool) {
	mb, fid, uid, ok := s.locateMailbox(w, r, id, access)
	if !ok {
		return nil, 0, 0, false
	}
	return mb.st, fid, uid, true
}

// locateMailbox resolves a message id in the mailbox the request names: the
// caller's own, or a shared one named by ?owner= (see openMailbox). The caller
// must hold access on the message's folder. The caller closes mb.st.
func (s *Server) locateMailbox(w http.ResponseWriter, r *http.Request, id string, access folderAccess) (*mailboxCtx, int64, uint32, bool) {
	folder, uid, ok := parseMessageID(id)
	if !ok {
		if _, signed := s.session(r); !signed {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return nil, 0, 0, false
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return nil, 0, 0, false
	}
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return nil, 0, 0, false
	}
	// The folder may be a well-known slug or a custom folder's display name; the
	// store has to be open before a custom folder can be resolved by name.
	fid, ok := resolveFolder(mb.st, folder)
	if !ok {
		closeStore(mb.st)
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
		return nil, 0, 0, false
	}
	if !mb.allowed(fid, access) {
		closeStore(mb.st)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return nil, 0, 0, false
	}
	return mb, fid, uid, true
}

// handleMailFlag sets or clears a message's \Seen or \Flagged flag.
func (s *Server) handleMailFlag(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID    string `json:"id"`
		Flag  string `json:"flag"`
		Value bool   `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	var bit int64
	switch req.Flag {
	case `\Seen`:
		bit = objectstore.FlagSeen
	case `\Flagged`:
		bit = objectstore.FlagFlagged
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown flag"})
		return
	}
	mb, fid, uid, ok := s.locateMailbox(w, r, req.ID, accessWrite)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	m, err := mb.st.MessageByUID(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	cur := m.Flags
	if req.Value {
		cur |= bit
	} else {
		cur &^= bit
	}
	if err := mb.st.SetMessageFlags(fid, uid, cur); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "flag failed"})
		return
	}
	s.receiptOnRead(nil, mb, m.ID, becameRead(m.Flags, cur))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// becameRead reports whether a flag change took a message from unread to read.
func becameRead(before, after int64) bool {
	return before&objectstore.FlagSeen == 0 && after&objectstore.FlagSeen != 0
}

// handleMailFollowup sets a message's follow-up flag: a coloured flag with an
// optional due date, marking it complete, or clearing it: the richer follow-up
// the old webmail exposed and the plain \Flagged star cannot. It mirrors the old
// actions.go flag/flagcomplete/flagnone ops; SetFollowupFlag also syncs \Flagged.
func (s *Server) handleMailFollowup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"` // "flag" | "complete" | "clear"
		Color  int32  `json:"color"`  // 1..6 (purple..red), only for "flag"
		Due    string `json:"due"`    // RFC3339, optional, only for "flag"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	st, fid, uid, ok := s.locate(w, r, req.ID, accessWrite)
	if !ok {
		return
	}
	defer closeStore(st)
	m, err := st.MessageByUID(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	f, ok := followupFlagFor(req.Action, req.Color, req.Due)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown action, colour or due date"})
		return
	}
	if err := st.SetFollowupFlag(m.ID, f); err != nil {
		logError("mail-followup", err, logging.Fields{"folder": fid, "uid": uid})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot set flag"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// followupFlagFor builds the flag one action sets, reporting false for an
// action this endpoint does not implement or a flag it cannot store.
func followupFlagFor(action string, color int32, due string) (objectstore.FollowupFlag, bool) {
	switch action {
	case "flag":
		return flaggedFollowup(color, due)
	case "complete":
		return objectstore.FollowupFlag{Status: objectstore.FlagStatusComplete}, true
	case "clear":
		return objectstore.FollowupFlag{}, true
	}
	return objectstore.FollowupFlag{}, false
}

// flaggedFollowup builds a set follow-up flag. No colour (0) is Outlook's
// default red; a colour outside the MS-OXOFLAG palette or a due date that is
// not RFC 3339 is refused rather than stored as something the client did not ask
// for.
func flaggedFollowup(color int32, due string) (objectstore.FollowupFlag, bool) {
	if color == 0 {
		color = objectstore.FlagColorRed
	}
	if color < objectstore.FlagColorPurple || color > objectstore.FlagColorRed {
		return objectstore.FollowupFlag{}, false
	}
	f := objectstore.FollowupFlag{Status: objectstore.FlagStatusFlagged, Color: color, Request: "Follow up"}
	if due == "" {
		return f, true
	}
	t, err := time.Parse(time.RFC3339, due)
	if err != nil {
		return objectstore.FollowupFlag{}, false
	}
	f.DueBy = t
	return f, true
}

// handleMailMove moves a message to another folder.
func (s *Server) handleMailMove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
		To string `json:"to"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	mb, fid, uid, ok := s.locateMailbox(w, r, req.ID, accessWrite)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	dst, ok := resolveFolder(mb.st, req.To)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown target folder"})
		return
	}
	if !mb.writeAllowed(dst) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	if _, err := mb.st.MoveMessage(fid, uid, dst); err != nil {
		if errors.Is(err, objectstore.ErrReadOnlyFolder) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "folder is read-only"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "move failed"})
		return
	}
	s.recordMailboxAction(r, mb, directory.MailboxAuditActionMove, map[string]any{
		"message_id":  req.ID,
		"folder":      slugOf(fid),
		"destination": slugOf(dst),
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleMailCopy copies a message into another folder, leaving the original in
// place (the old webmail's copy-to-folder). The copy preserves the message's
// flags and internal date. The target may be a built-in slug or a custom folder
// name; copying onto the source folder is a no-op.
func (s *Server) handleMailCopy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
		To string `json:"to"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	// Copying only reads the source; the destination takes the write.
	mb, fid, uid, ok := s.locateMailbox(w, r, req.ID, accessRead)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	st := mb.st
	dst, ok := resolveFolder(st, req.To)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown target folder"})
		return
	}
	if !mb.writeAllowed(dst) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	if dst == fid {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	if refuseOverQuota(w, st) {
		return
	}
	if err := copyMessage(st, fid, uid, dst); err != nil {
		if errors.Is(err, objectstore.ErrReadOnlyFolder) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "folder is read-only"})
			return
		}
		if errors.Is(err, objectstore.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		logError("mail-copy", err, logging.Fields{"folder": fid, "uid": uid, "to": dst})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "copy failed"})
		return
	}
	s.recordMailboxAction(r, mb, directory.MailboxAuditActionMove, map[string]any{
		"message_id":  req.ID,
		"folder":      slugOf(fid),
		"destination": slugOf(dst),
		"op":          "copy",
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// copyMessage appends the message (fid, uid) to dst with its arrival date and
// flags, as IMAP COPY does (RFC 9051 section 6.4.7).
func copyMessage(st *objectstore.Store, fid int64, uid uint32, dst int64) error {
	m, err := st.MessageByUID(fid, uid)
	if err != nil {
		return err
	}
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		return err
	}
	cats, catErr := st.GetCategories(m.ID)
	if catErr != nil {
		logError("copy-categories-read", catErr, logging.Fields{"folder": fid, "uid": uid})
	}
	info, err := st.AppendMessage(dst, raw, m.InternalDate, m.Flags)
	if err != nil {
		return err
	}
	if info.UID == 0 {
		return errors.New("webmailapi: the copy was stored without a UID")
	}
	if catErr == nil && len(cats) > 0 {
		if setErr := st.SetCategories(info.ID, cats); setErr != nil {
			logError("copy-categories-write", setErr, logging.Fields{"folder": dst, "uid": info.UID})
		}
	}
	return nil
}

// handleMailDelete removes a message: from Trash it goes to the Recoverable Items
// dumpster (soft delete, recoverable until retention purges it), from any other
// folder it is moved to Deleted Items.
func (s *Server) handleMailDelete(w http.ResponseWriter, r *http.Request) {
	mb, fid, uid, ok := s.locateMailbox(w, r, r.URL.Query().Get("id"), accessWrite)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	st := mb.st
	if !mb.writeAllowed(mapi.PrivateFIDDeletedItems) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	var err error
	if fid == mapi.PrivateFIDDeletedItems {
		err = st.SoftDeleteMessage(fid, uid)
	} else {
		_, err = st.MoveMessage(fid, uid, mapi.PrivateFIDDeletedItems)
	}
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		logError("delete-mail", err, logging.Fields{"folder": fid})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "delete failed"})
		return
	}
	s.recordMailboxAction(r, mb, directory.MailboxAuditActionDelete, map[string]any{
		"message_id": r.URL.Query().Get("id"),
		"folder":     slugOf(fid),
		"hard":       fid == mapi.PrivateFIDDeletedItems,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func applySecurityHeaders(d *mailDetailJSON, raw []byte) {
	sec := antibec.ExtractSecurityHeaders(raw)
	d.External = sec.External
	d.BECAlert = sec.BECAlert
	d.BECReason = sec.BECReason
	d.BECTarget = sec.BECTarget
	d.BECAction = sec.BECAction
}
