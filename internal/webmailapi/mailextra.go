package webmailapi

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"hermex/internal/directory"
	"net/http"
	"net/mail"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"hermex/internal/irm"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxmsg"
)

// safeAttachmentName reduces a sender-supplied attachment filename to something
// safe to use as a zip entry name and inside a Content-Disposition header. The
// wire value is whatever the sender chose to write: Part.Filename is a faithful
// accessor for it and was never meant to yield a filesystem-safe name.
//
// Two sinks care. A zip entry named "../../../.ssh/authorized_keys" is written
// outside the extraction directory by any tool that honours relative paths, so an
// external sender would be choosing where files land on the recipient's machine.
// A quote inside a Content-Disposition parameter ends the quoted string early and
// hands the sender the rest of the header. Only the base name survives, and a name
// that reduces to nothing or to a dot segment falls back to the caller's own
// generated name.
func safeAttachmentName(raw, fallback string) string {
	// Senders send Windows paths too, and path.Base does not treat a backslash as
	// a separator.
	base := path.Base(strings.ReplaceAll(raw, "\\", "/"))
	if isEmptyName(base) || base == "/" {
		return fallback
	}
	name := strings.TrimSpace(sanitizeNameRunes(base))
	if isEmptyName(name) {
		return fallback
	}
	return name
}

// isEmptyName reports whether a name carries nothing usable: empty, or a dot
// segment that names a directory rather than a file.
func isEmptyName(name string) bool {
	return name == "" || name == "." || name == ".."
}

// sanitizeNameRunes drops control characters, replaces the quote that would end
// a Content-Disposition parameter early, and caps the length.
func sanitizeNameRunes(base string) string {
	var out []byte
	for _, r := range base {
		switch {
		case r < 0x20 || r == 0x7f:
			// drop control characters
		case r == '"':
			out = append(out, '_')
		default:
			out = utf8.AppendRune(out, r)
		}
		if len(out) >= 200 {
			break
		}
	}
	return string(out)
}

// servedAttachmentType picks the Content-Type an attachment is served with.
//
// The declared type is whatever the sender wrote, and the reader decides how to
// render an attachment from it: an image/* preview goes in an <img>, an
// application/pdf preview in an <object>. Passing the declaration through unchecked
// lets the sender choose how their bytes are treated, so it is honoured only when it
// names one of those two AND the bytes themselves agree. An image is served as the
// type the bytes actually are, not the one the sender claimed.
//
// Everything else is served opaque, which is what the response's
// Content-Disposition already says it is. That is deliberately narrow: a format the
// sniffer cannot confirm (SVG, TIFF, HEIC) stops previewing rather than being
// rendered on the sender's word.
// attachmentDisposition decides whether the browser renders the attachment or
// saves it. Rendering is offered only for the types servedAttachmentType lets
// through as themselves, a PDF or an image, because everything else is served as
// opaque bytes precisely so the browser does not interpret sender-controlled
// content in this origin. Saving stays the default, so a caller that does not
// ask still gets what it always got.
func attachmentDisposition(served, want, filename string) string {
	inline := want == "inline" && (served == "application/pdf" || strings.HasPrefix(served, "image/"))
	kind := "attachment"
	if inline {
		kind = "inline"
	}
	return kind + "; filename=\"" + filename + "\""
}

func servedAttachmentType(declared string, body []byte) string {
	const opaque = "application/octet-stream"
	sniffed, _, _ := strings.Cut(http.DetectContentType(body), ";")
	// RFC 2045 5.1: the type and subtype are case-insensitive and may be
	// followed by parameters, so compare only the lower-cased media type.
	declared, _, _ = strings.Cut(declared, ";")
	declared = strings.ToLower(strings.TrimSpace(declared))
	switch {
	case declared == "application/pdf" && sniffed == "application/pdf":
		return declared
	case strings.HasPrefix(declared, "image/") && strings.HasPrefix(sniffed, "image/"):
		return sniffed
	}
	return opaque
}

// maxImportBytes caps an imported .eml request body (base64 inflates ~33%, so
// this allows roughly a 30 MiB message).
const maxImportBytes = 40 << 20

// handleAttachment streams the Nth attachment of a message (the same walk order
// collectAttachments assigns).
func (s *Server) handleAttachment(w http.ResponseWriter, r *http.Request) {
	st, fid, uid, ok := s.locate(w, r, r.URL.Query().Get("id"), accessRead)
	if !ok {
		return
	}
	defer closeStore(st)
	// An absent index is the first attachment; one that is not a number is
	// refused rather than read as 0, which would serve an attachment the caller
	// did not ask for.
	index := 0
	if v := r.URL.Query().Get("index"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			http.Error(w, "bad attachment index", http.StatusBadRequest)
			return
		}
		index = n
	}
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.checkMessageIRMForHTTP(w, r, st, fid, uid, raw, irm.ActionExtract) {
		return
	}
	found := nthAttachment(mime.ParseStructure(raw), index)
	if found == nil {
		http.Error(w, "attachment not found", http.StatusNotFound)
		return
	}
	body, err := found.DecodedContent()
	if err != nil {
		http.Error(w, "cannot decode", http.StatusInternalServerError)
		return
	}
	filename := safeAttachmentName(found.Filename(), "attachment")
	served := servedAttachmentType(found.Type+"/"+found.Subtype, body)
	viewer := ""
	if c, hasSess := s.session(r); hasSess {
		viewer = c.Email
	}
	s.applyAttachmentSensitivityHeaders(w, st, fid, uid, raw, viewer)
	w.Header().Set("Content-Type", served)
	w.Header().Set("Content-Disposition", attachmentDisposition(served, r.URL.Query().Get("disposition"), filename))
	// #nosec G705 -- servedAttachmentType serves anything but a sniffer-confirmed PDF or image as opaque octet-stream, the daemon stamps X-Content-Type-Options: nosniff, and the Content-Type is set explicitly, so the bytes are never interpreted as a document
	writeBody(w, body)
}

// nthAttachment walks a MIME tree in the order collectAttachments assigns and
// returns the attachment at index, or nil when the message has fewer.
func nthAttachment(root *mime.Part, index int) *mime.Part {
	idx := 0
	var walk func(p *mime.Part) *mime.Part
	walk = func(p *mime.Part) *mime.Part {
		if p == nil {
			return nil
		}
		if isAttachmentPart(p) {
			if idx == index {
				return p
			}
			idx++
		}
		for _, ch := range p.Children {
			if found := walk(ch); found != nil {
				return found
			}
		}
		return nil
	}
	return walk(root)
}

// isAttachmentPart reports whether a MIME part counts as an attachment: a leaf
// part that either declares the disposition or carries a filename.
func isAttachmentPart(p *mime.Part) bool {
	if p.Type == "multipart" {
		return false
	}
	name := p.DispParams["filename"]
	if name == "" {
		name = p.Params["name"]
	}
	return p.Disposition == "attachment" || name != ""
}

// handleExport serves a message as a downloadable .eml (default) or .msg file.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	msgID := r.URL.Query().Get("id")
	mb, fid, uid, ok := s.locateMailbox(w, r, msgID, accessRead)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	format, ok := parseExportFormat(r.URL.Query().Get("format"))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported export format"})
		return
	}
	raw, err := mb.st.GetMessageRaw(fid, uid)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.checkMessageIRMForHTTP(w, r, mb.st, fid, uid, raw, irm.ActionExport) {
		return
	}
	payload, ct, filename, err := formatExportPayload(raw, format)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not export message"})
		return
	}
	s.recordMailboxAction(r, mb, directory.MailboxAuditActionExport, map[string]any{
		"message_id": msgID,
		"folder":     slugOf(fid),
		"format":     format,
	})
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	// #nosec G705 -- the daemon stamps X-Content-Type-Options: nosniff and the Content-Type is set explicitly, so the bytes are never interpreted as a document
	writeBody(w, payload)
}

func parseExportFormat(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "eml":
		return "eml", true
	case "msg":
		return "msg", true
	default:
		return "", false
	}
}

func formatExportPayload(raw []byte, format string) (payload []byte, ct, filename string, err error) {
	if format == "msg" {
		out, mErr := oxmsg.ExportMessage(raw)
		if mErr != nil {
			return nil, "", "", mErr
		}
		return out, "application/vnd.ms-outlook", "message.msg", nil
	}
	return raw, "message/rfc822", "message.eml", nil
}

// maxBulkExport caps a bulk EML export so one request cannot stream an unbounded zip.
const maxBulkExport = 200

// Search bounds. A search has no index behind it: it walks the folder listings
// and, for any filter that needs the message text, reads and parses the message
// itself. On a large mailbox an unbounded walk is a multi-second burst of disk
// reads and MIME parsing inside one interactive request, and it can answer with
// an arbitrarily large JSON array.
//
// maxSearchResults bounds the answer; maxSearchBodyReads bounds the expensive
// half, the per-message read and parse. Whichever is reached first stops the
// walk, and the reply says so rather than presenting a partial answer as whole.
const (
	maxSearchResults    = 200
	maxSearchQueryBytes = 4096
)

// handleExportBulk streams the selected messages as a zip of .eml files (the bulk
// RFC822 export). Messages are addressed by the same "<folder>:<uid>" ids the list
// view hands out and may span folders; each is gated by the folder's read
// permission and the count is capped at maxBulkExport. A streaming zip commits a
// 200 on the first byte, so every hard failure is reported before the zip starts
// and a per-message problem is skipped rather than surfaced.
func (s *Server) handleExportBulk(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	ids := r.URL.Query()["id"]
	if len(ids) == 0 {
		http.Error(w, "no messages selected", http.StatusBadRequest)
		return
	}
	if len(ids) > maxBulkExport {
		ids = ids[:maxBulkExport]
	}
	gates := newFolderGates(mb)

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=\"messages.zip\"")
	zw := zip.NewWriter(w)
	defer closeZip(zw)
	used := map[string]bool{}
	for _, id := range ids {
		if !exportOneZipMessage(zw, mb, gates, used, id) {
			return
		}
	}
	s.recordMailboxAction(r, mb, directory.MailboxAuditActionExport, map[string]any{
		"format": "zip",
		"count":  len(ids),
	})
}

func exportOneZipMessage(zw *zip.Writer, mb *mailboxCtx, gates *folderGates, used map[string]bool, id string) bool {
	folder, uid, ok := parseMessageID(id)
	if !ok {
		return true
	}
	fid, ok := gates.allowed(folder)
	if !ok {
		return true
	}
	if mb.shared {
		if m, mErr := mb.st.MessageByUID(fid, uid); mErr == nil && !mb.canViewPrivateItem(m.ID) {
			return true
		}
	}
	raw, err := mb.st.GetMessageRaw(fid, uid)
	if err != nil {
		logError("export-zip-read", err, logging.Fields{"folder": fid, "uid": uid})
		return true
	}
	f, err := zw.Create(uniqueEntryName(used, uid))
	if err != nil {
		logError("export-zip-write", err, logging.Fields{"uid": uid})
		return false
	}
	n, err := f.Write(raw)
	if err != nil || n < 0 {
		logError("export-zip-write", err, logging.Fields{"uid": uid})
		return false
	}
	return true
}

// closeZip finishes an archive streamed after the status was sent. A failure
// leaves the client a truncated archive, so it is recorded.
func closeZip(zw *zip.Writer) {
	if err := zw.Close(); err != nil {
		logError("zip-close", err, logging.Fields{})
	}
}

// folderGates resolves each folder slug (and its read verdict) once: a
// 200-message export must not run 200 ListFolders queries.
type folderGates struct {
	mb    *mailboxCtx
	seen  map[string]int64
	allow map[string]bool
}

func newFolderGates(mb *mailboxCtx) *folderGates {
	return &folderGates{mb: mb, seen: map[string]int64{}, allow: map[string]bool{}}
}

// allowed reports the folder id the slug names and whether the caller may read
// it.
func (g *folderGates) allowed(folder string) (int64, bool) {
	if fid, cached := g.seen[folder]; cached {
		return fid, g.allow[folder]
	}
	fid, ok := resolveFolder(g.mb.st, folder)
	if ok {
		ok = g.mb.readAllowed(fid)
	}
	g.seen[folder], g.allow[folder] = fid, ok
	return fid, ok
}

// uniqueEntryName names one zip entry. The same uid in two different folders
// would collide; disambiguate so neither message is silently overwritten.
func uniqueEntryName(used map[string]bool, uid uint32) string {
	base := "message-" + strconv.FormatUint(uint64(uid), 10)
	name := base + ".eml"
	for n := 2; used[name]; n++ {
		name = base + "-" + strconv.Itoa(n) + ".eml"
	}
	used[name] = true
	return name
}

// handleSource serves a message's raw RFC822 source as inline text/plain, for the
// "view source / show original" action.
func (s *Server) handleSource(w http.ResponseWriter, r *http.Request) {
	st, fid, uid, ok := s.locate(w, r, r.URL.Query().Get("id"), accessRead)
	if !ok {
		return
	}
	defer closeStore(st)
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.checkMessageIRMForHTTP(w, r, st, fid, uid, raw, irm.ActionExport) {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	// #nosec G705 -- the daemon stamps X-Content-Type-Options: nosniff and the Content-Type is set explicitly, so the bytes are never interpreted as a document
	writeBody(w, raw)
}

// handleHeaders serves only a message's internet (RFC822) header block (the bytes
// up to the first blank line) as inline text/plain, for a "view internet headers"
// action distinct from the full source.
func (s *Server) handleHeaders(w http.ResponseWriter, r *http.Request) {
	st, fid, uid, ok := s.locate(w, r, r.URL.Query().Get("id"), accessRead)
	if !ok {
		return
	}
	defer closeStore(st)
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.checkMessageIRMForHTTP(w, r, st, fid, uid, raw, irm.ActionExport) {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	// #nosec G705 -- the daemon stamps X-Content-Type-Options: nosniff and the Content-Type is set explicitly, so the bytes are never interpreted as a document
	writeBody(w, headerBlock(raw))
}

// headerBlock returns the RFC822 header section of raw: everything up to and
// including the CRLF (or LF) that ends the last header line, stopping at the blank
// line that separates headers from the body. A message with no blank line is all
// headers.
func headerBlock(raw []byte) []byte {
	// A message that opens with the blank line has no header section at all
	// (RFC 5322 section 2.1); what follows it is body.
	if bytes.HasPrefix(raw, []byte("\r\n")) || bytes.HasPrefix(raw, []byte("\n")) {
		return nil
	}
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return raw[:i+2]
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return raw[:i+1]
	}
	return raw
}

// handleAttachmentsZip streams every attachment of a message as a single .zip
// (the same walk order handleAttachment indexes).
func (s *Server) handleAttachmentsZip(w http.ResponseWriter, r *http.Request) {
	msgID := r.URL.Query().Get("id")
	mb, fid, uid, ok := s.locateMailbox(w, r, msgID, accessRead)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	raw, err := mb.st.GetMessageRaw(fid, uid)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.checkMessageIRMForHTTP(w, r, mb.st, fid, uid, raw, irm.ActionExtract) {
		return
	}
	parts := attachmentParts(mime.ParseStructure(raw))
	// Repeated index parameters narrow the archive to exactly those attachments,
	// numbered as the single-attachment endpoint numbers them. Without any, the
	// archive holds the whole message, as it always has.
	wanted, err := wantedAttachments(r.URL.Query()["index"], len(parts))
	if err != nil {
		// Refused before a byte is written: the response streams, so a bad index
		// discovered mid-archive would already have been answered 200 and the
		// reader would get a short archive that looks complete.
		http.Error(w, "bad attachment index", http.StatusBadRequest)
		return
	}
	s.recordMailboxAction(r, mb, directory.MailboxAuditActionExport, map[string]any{
		"message_id": msgID,
		"folder":     slugOf(fid),
		"format":     "attachments_zip",
		"count":      len(wanted),
	})

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=\"attachments.zip\"")
	zw := zip.NewWriter(w)
	defer closeZip(zw)
	for _, i := range wanted {
		body, err := parts[i].DecodedContent()
		if err != nil {
			logError("attachments-zip-decode", err, logging.Fields{"index": i})
			continue
		}
		fn := safeAttachmentName(parts[i].Filename(), "attachment-"+strconv.Itoa(i))
		fw, err := zw.Create(fn)
		if err != nil {
			logError("attachments-zip-write", err, logging.Fields{"index": i})
			return
		}
		if _, err := fw.Write(body); err != nil {
			logError("attachments-zip-write", err, logging.Fields{"index": i})
			return
		}
	}
}

// attachmentParts returns the message's attachment parts in the order the
// single-attachment endpoint numbers them, so an index means the same thing on
// both.
func attachmentParts(root *mime.Part) []*mime.Part {
	var out []*mime.Part
	var walk func(p *mime.Part)
	walk = func(p *mime.Part) {
		if p == nil {
			return
		}
		name := p.DispParams["filename"]
		if name == "" {
			name = p.Params["name"]
		}
		if p.Type != "multipart" && (p.Disposition == "attachment" || name != "") {
			out = append(out, p)
		}
		for _, ch := range p.Children {
			walk(ch)
		}
	}
	walk(root)
	return out
}

// wantedAttachments resolves the requested indexes against the message. No index
// asks for all of them. An index the message does not hold is an error rather
// than a silent omission, because the caller cannot tell a narrowed archive from
// one missing a file it asked for.
func wantedAttachments(values []string, total int) ([]int, error) {
	if len(values) == 0 {
		out := make([]int, total)
		for i := range out {
			out[i] = i
		}
		return out, nil
	}
	seen := make(map[int]bool, len(values))
	out := make([]int, 0, len(values))
	for _, v := range values {
		i, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || i < 0 || i >= total {
			return nil, fmt.Errorf("attachment index %q is not one of this message's %d", v, total)
		}
		if seen[i] {
			continue // asking twice yields one copy, not two entries of one name
		}
		seen[i] = true
		out = append(out, i)
	}
	return out, nil
}

func (s *Server) handleRecover(w http.ResponseWriter, r *http.Request) {
	mb, fid, uid, ok := s.locateMailbox(w, r, r.URL.Query().Get("id"), accessWrite)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if !mb.writeAllowed(mapi.PrivateFIDInbox) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	if _, err := mb.st.MoveMessage(fid, uid, mapi.PrivateFIDInbox); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "recover failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"folder": "inbox"})
}

// handleLabels sets a message's labels (stored as its categories).
func (s *Server) handleLabels(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string   `json:"id"`
		Labels []string `json:"labels"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	st, fid, uid, ok := s.locate(w, r, req.ID, accessWrite)
	if !ok {
		return
	}
	defer closeStore(st)
	info, err := st.MessageByUID(fid, uid)
	if errors.Is(err, objectstore.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		logError("labels-read", err, logging.Fields{"folder": fid, "uid": uid})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not set labels"})
		return
	}
	if err := st.SetCategories(info.ID, req.Labels); err != nil {
		logError("labels-write", err, logging.Fields{"folder": fid, "uid": uid})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not set labels"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleSearch queries the mailbox SQLite FTS5 index across readable mail
// folders (including custom folders and subfolders; excluding Spam and Trash
// unless explicitly scoped via in:spam, in:trash, or in:all).
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(raw) > maxSearchQueryBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "search query too long"})
		return
	}
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if raw == "" {
		writeJSON(w, http.StatusOK, map[string]any{"emails": []mailJSON{}, "total": 0, "query": raw})
		return
	}
	kql := parseKQLAt(raw, time.Now(), s.callerZone(r))
	fids, empty, err := resolveSearchFolders(mb, kql)
	if err != nil {
		logError("search-folders", err, logging.Fields{"user": mb.user})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "search failed"})
		return
	}
	if empty {
		writeJSON(w, http.StatusOK, map[string]any{"emails": []mailJSON{}, "total": 0, "query": raw, "truncated": false})
		return
	}
	res, err := mb.st.SearchMessages(r.Context(), toStoreSearchQuery(kql, fids, r.URL.Query().Get("sort")))
	if err != nil {
		logError("search-fts", err, logging.Fields{"user": mb.user})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "search failed"})
		return
	}
	emails := make([]mailJSON, 0, len(res.Hits))
	for i := range res.Hits {
		hit := res.Hits[i]
		if mb.shared && !mb.canViewPrivateItem(hit.Message.ID) {
			continue
		}
		emails = append(emails, searchHitJSON(hit))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"emails":    emails,
		"total":     len(emails),
		"query":     raw,
		"truncated": res.Truncated,
	})
}

func toStoreSearchQuery(kql kqlQuery, fids []int64, sortKey string) objectstore.SearchQuery {
	return objectstore.SearchQuery{
		FolderIDs:      fids,
		From:           kql.From,
		To:             kql.To,
		Cc:             kql.Cc,
		Bcc:            kql.Bcc,
		Subject:        kql.Subject,
		Body:           kql.Body,
		Categories:     kql.Category,
		Attachments:    kql.Attachment,
		General:        kql.General,
		NotFrom:        kql.NotFrom,
		NotTo:          kql.NotTo,
		NotCc:          kql.NotCc,
		NotBcc:         kql.NotBcc,
		NotSubject:     kql.NotSubject,
		NotBody:        kql.NotBody,
		NotCategories:  kql.NotCategory,
		NotAttachments: kql.NotAttachment,
		NotGeneral:     kql.NotGeneral,
		HasAttachment:  kql.HasAtt,
		Read:           kql.Read,
		Flagged:        kql.Starred,
		After:          kql.After,
		Before:         kql.Before,
		MinSize:        kql.MinSize,
		MaxSize:        kql.MaxSize,
		Limit:          maxSearchResults,
		Sort:           sortKey,
		WantSnippet:    true,
	}
}

func searchHitJSON(hit objectstore.SearchHit) mailJSON {
	slug := slugOf(hit.FolderID)
	m := hit.Message
	return mailJSON{
		ID:             messageID(slug, m.UID),
		From:           m.Sender,
		FromName:       m.Sender,
		Subject:        m.Subject,
		Preview:        m.Preview,
		Snippet:        hit.Snippet,
		HighlightTerms: hit.HighlightTerms,
		Date:           m.InternalDate.Format("2006-01-02T15:04:05Z07:00"),
		Read:           m.Flags&objectstore.FlagSeen != 0,
		Starred:        m.Flags&objectstore.FlagFlagged != 0,
		Folder:         slug,
		HasAttachments: m.HasAttachments,
		Size:           int(m.Size),
		Labels:         hit.Labels,
	}
}

func resolveSearchFolders(mb *mailboxCtx, kql kqlQuery) ([]int64, bool, error) {
	folders, err := mb.st.ListFolders()
	if err != nil {
		return nil, false, err
	}
	parent := make(map[int64]int64, len(folders))
	byID := make(map[int64]objectstore.FolderInfo, len(folders))
	for _, f := range folders {
		byID[f.ID] = f
		if f.ParentID != nil {
			parent[f.ID] = *f.ParentID
		}
	}
	if len(kql.In) > 0 {
		return filterScopedFolders(mb, folders, parent, byID, kql)
	}
	return filterDefaultFolders(mb, folders, parent, byID, kql)
}

func filterDefaultFolders(mb *mailboxCtx, folders []objectstore.FolderInfo, parent map[int64]int64, byID map[int64]objectstore.FolderInfo, kql kqlQuery) ([]int64, bool, error) {
	excluded := buildExcludedSet(folders, parent, byID, kql.ExcludeIn)
	var out []int64
	for _, f := range folders {
		if !isSearchableMailFolder(f) {
			continue
		}
		if !kql.IncludeAll && isExcludedByDefault(f.ID, parent) {
			continue
		}
		if excluded[f.ID] || !mb.readAllowed(f.ID) {
			continue
		}
		out = append(out, f.ID)
	}
	return out, len(out) == 0, nil
}

func filterScopedFolders(mb *mailboxCtx, folders []objectstore.FolderInfo, parent map[int64]int64, byID map[int64]objectstore.FolderInfo, kql kqlQuery) ([]int64, bool, error) {
	included := map[int64]bool{}
	for _, ref := range kql.In {
		for _, id := range matchFolderSubtree(folders, parent, byID, ref) {
			included[id] = true
		}
	}
	if kql.IncludeAll {
		for _, f := range folders {
			included[f.ID] = true
		}
	}
	excluded := buildExcludedSet(folders, parent, byID, kql.ExcludeIn)
	var out []int64
	for _, f := range folders {
		if !isSearchableMailFolder(f) || !included[f.ID] || excluded[f.ID] || !mb.readAllowed(f.ID) {
			continue
		}
		out = append(out, f.ID)
	}
	return out, len(out) == 0, nil
}

func buildExcludedSet(folders []objectstore.FolderInfo, parent map[int64]int64, byID map[int64]objectstore.FolderInfo, refs []string) map[int64]bool {
	excluded := make(map[int64]bool)
	for _, ref := range refs {
		for _, id := range matchFolderSubtree(folders, parent, byID, ref) {
			excluded[id] = true
		}
	}
	return excluded
}

func isSearchableMailFolder(f objectstore.FolderInfo) bool {
	if _, ok := builtinSlugs[f.ID]; ok {
		return true
	}
	return isUserFolderID(f.ID)
}

func isExcludedByDefault(fid int64, parent map[int64]int64) bool {
	if fid == mapi.PrivateFIDJunk || fid == mapi.PrivateFIDDeletedItems {
		return true
	}
	return underTrash(parent, fid)
}

func matchFolderSubtree(folders []objectstore.FolderInfo, parent map[int64]int64, byID map[int64]objectstore.FolderInfo, ref string) []int64 {
	var roots []int64
	if fid, ok := folderFID(ref); ok {
		roots = append(roots, fid)
	} else if fid, ok := parseCustomSlug(ref); ok && isUserFolderID(fid) {
		roots = append(roots, fid)
	} else {
		roots = matchFoldersByNameOrPath(folders, parent, byID, ref)
	}
	if len(roots) == 0 {
		return nil
	}
	var out []int64
	for _, f := range folders {
		if hasAnyAncestor(f.ID, parent, roots) {
			out = append(out, f.ID)
		}
	}
	return out
}

func matchFoldersByNameOrPath(folders []objectstore.FolderInfo, parent map[int64]int64, byID map[int64]objectstore.FolderInfo, ref string) []int64 {
	var roots []int64
	want := strings.ToLower(strings.Trim(ref, "/"))
	for _, f := range folders {
		if !isSearchableMailFolder(f) {
			continue
		}
		if strings.EqualFold(f.DisplayName, want) || strings.EqualFold(folderRelPath(f.ID, parent, byID), want) {
			roots = append(roots, f.ID)
		}
	}
	return roots
}

func folderRelPath(fid int64, parent map[int64]int64, byID map[int64]objectstore.FolderInfo) string {
	var parts []string
	cur := fid
	for range 16 {
		f, ok := byID[cur]
		if !ok || cur <= mapi.PrivateFIDIPMSubtree {
			break
		}
		parts = append(parts, f.DisplayName)
		p, hasP := parent[cur]
		if !hasP || p == cur {
			break
		}
		cur = p
	}
	slices.Reverse(parts)
	return strings.Join(parts, "/")
}

func hasAnyAncestor(fid int64, parent map[int64]int64, roots []int64) bool {
	if slices.Contains(roots, fid) {
		return true
	}
	cur := fid
	for range 16 {
		p, ok := parent[cur]
		if !ok || p == cur {
			return false
		}
		if slices.Contains(roots, p) {
			return true
		}
		cur = p
	}
	return false
}

// searchFolders is the default well-known mail folder list preserved for saved searches.
func searchFolders() []searchFolder {
	return []searchFolder{
		{"inbox", mapi.PrivateFIDInbox},
		{"sent", mapi.PrivateFIDSentItems},
		{"drafts", mapi.PrivateFIDDraft},
		{"spam", mapi.PrivateFIDJunk},
		{"trash", mapi.PrivateFIDDeletedItems},
	}
}

type searchFolder struct {
	slug string
	fid  int64
}

// handleImport stores an uploaded .eml or .msg (base64) into a folder of the caller's
// OWN mailbox (default Inbox), the same way AppendMessage imports delivered mail.
// Importing into a shared mailbox is not supported (mirrors webmail).
func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if state := bodyState(r); state != nil {
		r.Body = boundedBody(w, r.Body, maxImportBytes, state)
	}
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if mb.shared {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "import into a shared mailbox is not supported"})
		return
	}
	var req struct {
		File   string `json:"file"` // base64-encoded .eml or .msg
		Folder string `json:"folder"`
		Format string `json:"format"` // optional "eml" or "msg"
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "upload too large or malformed"})
		return
	}
	raw, format, errMsg := decodeAndConvertImport(req.File, req.Format)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errMsg})
		return
	}
	s.finishHandleImport(w, r, mb, req.Folder, raw, format)
}

func (s *Server) finishHandleImport(w http.ResponseWriter, r *http.Request, mb *mailboxCtx, folder string, raw []byte, format string) {
	if folder == "" {
		folder = "inbox"
	}
	fid, ok := folderFID(folder)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
		return
	}
	if !s.admitImport(w, r, mb.st, raw) {
		return
	}
	info, err := mb.st.AppendMessage(fid, raw, importDate(raw, time.Now()), 0)
	if err != nil {
		if errors.Is(err, objectstore.ErrReadOnlyFolder) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "folder is read-only"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not import message"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"uid": info.UID, "folder": folder, "format": format})
}

func decodeAndConvertImport(file, hint string) ([]byte, string, string) {
	format, ok := parseExportFormat(hint)
	if !ok {
		return nil, "", "unsupported import format"
	}
	raw, ok := decodeImportedEML(file)
	if !ok {
		if format == "msg" {
			return nil, "", "choose a valid .msg file"
		}
		return nil, "", "choose a valid .eml file"
	}
	if format == "msg" || (strings.TrimSpace(hint) == "" && oxmsg.IsMSG(raw)) {
		eml, err := oxmsg.ParseToEML(raw)
		if err != nil {
			return nil, "", "choose a valid .msg file"
		}
		return eml, "msg", ""
	}
	return raw, "eml", ""
}

// admitImport reports whether raw may enter st: the mailbox must be under its
// receive quota and the message must pass the virus scan. A refusal is answered
// on w.
func (s *Server) admitImport(w http.ResponseWriter, r *http.Request, st *objectstore.Store, raw []byte) bool {
	if refuseOverQuota(w, st) {
		return false
	}
	if !s.importPassesScan(r, raw) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the message was rejected: a virus was detected"})
		return false
	}
	return true
}

// decodeImportedEML decodes the uploaded file, reporting false for anything
// that is not a non-empty base64 body.
func decodeImportedEML(file string) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(file))
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}

// importPassesScan virus-scans an uploaded .eml. It carries whatever the
// uploader put in it and never passes through delivery, so it is scanned here or
// not at all.
func (s *Server) importPassesScan(r *http.Request, raw []byte) bool {
	owner := ""
	if c, ok := s.session(r); ok {
		owner = c.Email
	}
	return !mta.ScanStored(s.accounts, owner, "", raw, time.Now())
}

// importDate is the internal date an imported .eml is filed under. An import is a
// restore, so the message keeps the moment it was written rather than the moment it
// was uploaded: filing it under now would put a years-old archive message at the top
// of a date-ordered folder, which is where new mail belongs.
//
// RFC 5322 defines no receive time, so the Date header is the closest thing the file
// carries. A message with no usable Date falls back to now, which is also what IMAP
// APPEND does for a client that supplies no date.
func importDate(raw []byte, now time.Time) time.Time {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return now
	}
	sent, err := msg.Header.Date()
	if err != nil || sent.IsZero() {
		return now
	}
	return sent.UTC()
}

// handleThreads returns the inbox grouped into simple subject threads.
// threadJSON is one conversation: its messages plus the derived header fields the
// SPA renders (participants, last activity, unread count). Messages carry full
// rows so the conversation view needs no extra fetch.
type threadJSON struct {
	Key          string     `json:"key"`
	Subject      string     `json:"subject"`
	Messages     []mailJSON `json:"messages"`
	Participants []string   `json:"participants"`
	LastDate     string     `json:"lastDate"`
	Unread       int        `json:"unread"`
}

// reThreadPrefix strips one or more leading Re:/Fwd:/Fw: prefixes. Grouping is
// server-side only: the SPA renders the threads this endpoint returns and derives
// nothing from the subject itself, so this regex has no client-side counterpart to
// stay in step with.
var reThreadPrefix = regexp.MustCompile(`(?i)^(\s*(re|fwd|fw)\s*:\s*)+`)

// normalizeThreadSubject removes reply/forward prefixes so a reply groups with its
// original.
func normalizeThreadSubject(subject string) string {
	return strings.TrimSpace(reThreadPrefix.ReplaceAllString(subject, ""))
}

// groupThreads buckets messages by normalized subject (newest activity last within
// a bucket, since msgs arrives oldest-first), then orders buckets with the longest
// conversations first. The SPA used to do this client-side and no longer does.
func groupThreads(folder string, msgs []objectstore.MessageInfo) []threadJSON {
	order := make([]string, 0)
	buckets := make(map[string][]mailJSON)
	for _, m := range msgs {
		key := strings.ToLower(normalizeThreadSubject(m.Subject))
		if key == "" {
			key = "(no subject)"
		}
		if _, seen := buckets[key]; !seen {
			order = append(order, key)
		}
		buckets[key] = append(buckets[key], mailRow(folder, m))
	}
	threads := make([]threadJSON, 0, len(order))
	for _, key := range order {
		rows := buckets[key]
		seen := make(map[string]bool, len(rows))
		participants := make([]string, 0, len(rows))
		unread := 0
		for _, row := range rows {
			if !seen[row.From] {
				seen[row.From] = true
				participants = append(participants, row.From)
			}
			if !row.Read {
				unread++
			}
		}
		threads = append(threads, threadJSON{
			Key:          key,
			Subject:      normalizeThreadSubject(rows[0].Subject),
			Messages:     rows,
			Participants: participants,
			LastDate:     rows[len(rows)-1].Date,
			Unread:       unread,
		})
	}
	sort.SliceStable(threads, func(i, j int) bool {
		return len(threads[i].Messages) > len(threads[j].Messages)
	})
	return threads
}

// handleThreads groups the inbox into conversations server-side (?owner targets a
// shared mailbox), so both the conversations view and the threads page render from
// one grouped response instead of regrouping the flat list in the browser.
func (s *Server) handleThreads(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	fid, ok := resolveFolder(mb.st, "inbox")
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"threads": []threadJSON{}})
		return
	}
	if !mb.readAllowed(fid) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	msgs, err := mb.st.ListMessages(fid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "list failed"})
		return
	}
	msgs = mb.filterPrivateMessages(msgs)
	writeJSON(w, http.StatusOK, map[string]any{"threads": groupThreads("inbox", msgs)})
}

// handleMarkAllRead marks every unread message in a folder \Seen, in the caller's
// own or a shared mailbox (?owner), and reports how many it changed.
func (s *Server) handleMarkAllRead(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Folder string `json:"folder"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	fid, ok := folderFID(req.Folder)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
		return
	}
	// This is a bulk write, so it takes the write gate, not the read one: a
	// read-only grant on someone else's folder must not let the grantee clear
	// their unread state.
	if !mb.writeAllowed(fid) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	msgs, err := mb.st.ListMessages(fid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot read folder"})
		return
	}
	read, failed := markAllSeen(mb, fid, req.Folder, msgs)
	for _, id := range read {
		s.receiptOnRead(nil, mb, id, true)
	}
	marked := len(read)
	if failed > 0 {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": "some messages could not be marked", "marked": marked, "failed": failed})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"marked": marked})
}

// markAllSeen marks every unread message of msgs \Seen and returns the ids it
// marked and how many it could not.
func markAllSeen(mb *mailboxCtx, fid int64, folder string, msgs []objectstore.MessageInfo) (read []int64, failed int) {
	for _, m := range msgs {
		if m.Flags&objectstore.FlagSeen != 0 {
			continue
		}
		if err := mb.st.SetMessageFlags(fid, m.UID, m.Flags|objectstore.FlagSeen); err != nil {
			// A discarded error made a partial pass indistinguishable from a
			// folder that simply had less unread mail in it.
			failed++
			logError("mark-all-read", err, logging.Fields{"user": mb.user, "folder": folder, "uid": m.UID})
			continue
		}
		read = append(read, m.ID)
	}
	return read, failed
}
