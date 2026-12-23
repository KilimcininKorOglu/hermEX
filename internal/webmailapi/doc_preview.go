package webmailapi

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/conversation"
	"hermex/internal/directory"
	"hermex/internal/docpreview"
	"hermex/internal/irm"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/objectstore"
)

const (
	maxGalleryMessages = 500
	maxGalleryItems    = 1000
	maxGalleryZipItems = 100
	maxGalleryZipBytes = 100 << 20
)

type docPreviewSettingsProvider interface {
	GetDocumentPreviewSettings() (directory.DocumentPreviewSettings, bool, error)
}

type galleryAttachmentJSON struct {
	MessageID   string `json:"messageId"`
	Folder      string `json:"folder"`
	Subject     string `json:"subject"`
	From        string `json:"from"`
	FromEmail   string `json:"fromEmail"`
	Date        string `json:"date"`
	Index       int    `json:"index"`
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Size        int    `json:"size"`
	Kind        string `json:"kind"`
	Category    string `json:"category"`
	Previewable bool   `json:"previewable"`
}

type galleryPolicyJSON struct {
	Enabled      bool `json:"enabled"`
	MaxFileBytes int  `json:"maxFileBytes"`
	OnlyOffice   bool `json:"onlyoffice"`
}

type galleryZipItemReq struct {
	MessageID string `json:"messageId"`
	Index     int    `json:"index"`
}

type galleryZipReq struct {
	Items []galleryZipItemReq `json:"items"`
}

func (s *Server) effectiveDocPreviewSettings() directory.DocumentPreviewSettings {
	providers := []any{s.accounts, s.auth}
	for i := range providers {
		p, ok := providers[i].(docPreviewSettingsProvider)
		if !ok || p == nil {
			continue
		}
		cfg, found, err := p.GetDocumentPreviewSettings()
		if err != nil {
			logError("doc-preview-settings-read", err, logging.Fields{})
			return directory.DefaultDocumentPreviewSettings()
		}
		if found {
			return cfg
		}
		return directory.DefaultDocumentPreviewSettings()
	}
	return directory.DefaultDocumentPreviewSettings()
}

func docPreviewOptionsFromSettings(st directory.DocumentPreviewSettings) docpreview.Options {
	return docpreview.Options{
		MaxFileBytes:         st.MaxFileBytes,
		MaxCodeLines:         st.MaxCodeLines,
		AllowPDF:             st.AllowPDF,
		AllowOffice:          st.AllowOffice,
		AllowEML:             st.AllowEML,
		AllowCalendarContact: st.AllowCalendarContact,
		AllowCode:            st.AllowCode,
		AllowImages:          st.AllowImages,
	}
}

func (s *Server) handleAttachmentPreview(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	settings := s.effectiveDocPreviewSettings()
	if !settings.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "document preview disabled by policy"})
		return
	}
	mailID := strings.TrimSpace(r.URL.Query().Get("id"))
	index, idxOK := parseAttachmentIndex(r.URL.Query().Get("index"))
	if !idxOK {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad attachment index"})
		return
	}
	folder, uid, parsed := parseMessageID(mailID)
	if !parsed {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	fid, found := resolveFolder(mb.st, folder)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
		return
	}
	if !allowMailMessageRead(mb, fid, uid) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	s.serveAttachmentPreviewResult(w, r, mb, mailID, fid, uid, index, settings)
}

func (s *Server) serveAttachmentPreviewResult(w http.ResponseWriter, r *http.Request, mb *mailboxCtx, mailID string, fid int64, uid uint32, index int, settings directory.DocumentPreviewSettings) {
	raw, err := mb.st.GetMessageRaw(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	lic, hasIRM, blocked := s.resolvePreviewIRM(w, r, mb, fid, uid, raw)
	if blocked {
		return
	}
	part := nthAttachment(mime.ParseStructure(raw), index)
	if part == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "attachment not found"})
		return
	}
	body, err := part.DecodedContent()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot decode"})
		return
	}
	if len(body) > settings.MaxFileBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "file exceeds preview size limit"})
		return
	}
	filename := safeAttachmentName(part.Filename(), "attachment-"+strconv.Itoa(index))
	res := docpreview.Render(filename, part.Type+"/"+part.Subtype, body, docPreviewOptionsFromSettings(settings))
	if res.Reason == "preview disabled by policy" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": res.Reason, "kind": res.Kind, "previewable": false})
		return
	}
	s.writePreviewWithIRM(w, r, mb, mailID, index, filename, body, settings, res, lic, hasIRM, fid, uid, raw)
}

func (s *Server) resolvePreviewIRM(w http.ResponseWriter, r *http.Request, mb *mailboxCtx, fid int64, uid uint32, raw []byte) (irm.License, bool, bool) {
	viewer := mb.user
	if c, hasSess := s.session(r); hasSess {
		viewer = c.Email
	}
	var msgID int64
	if info, ierr := mb.st.MessageByUID(fid, uid); ierr == nil {
		msgID = info.ID
	}
	lic, hasIRM := irm.ResolveMessageLicense(s.irmProvider(), mb.st, msgID, raw, viewer, time.Now())
	if hasIRM && lic.Expired && !lic.IsOwner {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": irm.ErrIRMExpired.Error()})
		return irm.License{}, false, true
	}
	return lic, hasIRM, false
}

func (s *Server) writePreviewWithIRM(w http.ResponseWriter, r *http.Request, mb *mailboxCtx, mailID string, index int, filename string, body []byte, settings directory.DocumentPreviewSettings, res docpreview.Result, lic irm.License, hasIRM bool, fid int64, uid uint32, raw []byte) {
	if res.Previewable && settings.OnlyOfficeEnabled && settings.OnlyOfficeURL != "" {
		res.OnlyOffice = s.maybeBuildOnlyOfficeConfig(r, mb, mailID, index, filename, res.Kind, body, settings)
	}
	viewer := mb.user
	if c, hasSess := s.session(r); hasSess {
		viewer = c.Email
	}
	sensEff, hasSens := s.applyAttachmentSensitivityHeaders(w, mb.st, fid, uid, raw, viewer)
	if !hasIRM && !hasSens {
		writeJSON(w, http.StatusOK, res)
		return
	}
	out := previewWithIRMJSON{Result: res}
	if hasIRM {
		out.IRM = licenseToJSON(lic)
	}
	if hasSens {
		out.SensitivityLabel = effectiveToJSON(sensEff)
	}
	writeJSON(w, http.StatusOK, out)
}

type previewWithIRMJSON struct {
	docpreview.Result
	IRM              *mailIRMJSON         `json:"irm,omitempty"`
	SensitivityLabel *mailSensitivityJSON `json:"sensitivityLabel,omitempty"`
}

func (s *Server) docPreviewBaseOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = s.hostname
	}
	return scheme + "://" + host
}

func (s *Server) maybeBuildOnlyOfficeConfig(r *http.Request, mb *mailboxCtx, mailID string, index int, filename, kind string, body []byte, settings directory.DocumentPreviewSettings) *docpreview.OnlyOfficeConfig {
	if docpreview.OnlyOfficeDocumentType(kind) == "" {
		return nil
	}
	if err := docpreview.ValidateOnlyOfficeURL(settings.OnlyOfficeURL, settings.OnlyOfficeAllowInternal); err != nil {
		logError("onlyoffice-url-invalid", err, logging.Fields{"mail_id": mailID})
		return nil
	}
	claims := docpreview.FetchClaims{
		Owner:   mb.owner,
		MailID:  mailID,
		Index:   index,
		Mailbox: mb.st.Dir(),
		Exp:     time.Now().Add(docpreview.SignedFetchTTL).Unix(),
	}
	tok, err := docpreview.SignFetchToken(claims, s.secret)
	if err != nil {
		logError("onlyoffice-sign-fetch", err, logging.Fields{"mail_id": mailID})
		return nil
	}
	base := strings.TrimRight(strings.TrimSpace(settings.OnlyOfficePublicBaseURL), "/")
	if base == "" {
		base = s.docPreviewBaseOrigin(r)
	}
	fetchURL := base + "/api/v1/mail/attachment/signed/" + tok
	sum := sha256.Sum256([]byte(mb.st.Dir() + "|" + mailID + "|" + strconv.Itoa(index) + "|" + hex.EncodeToString(body[:min(len(body), 1024)])))
	docKey := hex.EncodeToString(sum[:10])
	oo, err := docpreview.BuildOnlyOfficeConfig(settings.OnlyOfficeURL, filename, kind, fetchURL, docKey, settings.OnlyOfficeJWTSecret)
	if err != nil {
		logError("onlyoffice-build-config", err, logging.Fields{"mail_id": mailID})
		return nil
	}
	return oo
}

func (s *Server) handleSignedAttachmentFetch(w http.ResponseWriter, r *http.Request) {
	settings := s.effectiveDocPreviewSettings()
	if !settings.OnlyOfficeEnabled {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	tok := r.PathValue("token")
	claims, err := docpreview.VerifyFetchToken(tok, s.secret, time.Now())
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); authHdr != "" && settings.OnlyOfficeJWTSecret != "" {
		jwtTok := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		if !docpreview.VerifyHS256JWT(jwtTok, settings.OnlyOfficeJWTSecret) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	s.streamSignedAttachment(w, claims)
}

func (s *Server) streamSignedAttachment(w http.ResponseWriter, claims docpreview.FetchClaims) {
	st, err := objectstore.OpenExisting(claims.Mailbox)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	defer closeStore(st)
	folder, uid, ok := parseMessageID(claims.MailID)
	if !ok {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	fid, found := resolveFolder(st, folder)
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	part := nthAttachment(mime.ParseStructure(raw), claims.Index)
	if part == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	body, err := part.DecodedContent()
	if err != nil {
		http.Error(w, "cannot decode", http.StatusInternalServerError)
		return
	}
	filename := safeAttachmentName(part.Filename(), "attachment")
	w.Header().Set("Content-Type", servedAttachmentType(part.Type+"/"+part.Subtype, body))
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// #nosec G705 -- servedAttachmentType allows only sniffed PDF/image else octet-stream with nosniff and attachment disposition
	writeBody(w, body)
}

func (s *Server) handleConversationAttachments(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	mailID := strings.TrimSpace(r.URL.Query().Get("id"))
	folder, uid, ok := parseMessageID(mailID)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	fid, found := resolveFolder(mb.st, folder)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
		return
	}
	if !allowMailMessageRead(mb, fid, uid) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	target, err := mb.st.MessageByUID(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	settings := s.effectiveDocPreviewSettings()
	items, err := collectConversationGallery(mb, fid, target, settings)
	if err != nil {
		logError("conversation-attachments-list", err, logging.Fields{"id": mailID})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load attachments"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"subject": conversation.NormalizeSubject(target.Subject),
		"total":   len(items),
		"items":   items,
		"policy": galleryPolicyJSON{
			Enabled:      settings.Enabled,
			MaxFileBytes: settings.MaxFileBytes,
			OnlyOffice:   settings.OnlyOfficeEnabled && settings.OnlyOfficeURL != "",
		},
	})
}

type galleryMsgRef struct {
	fid int64
	msg objectstore.MessageInfo
}

func collectConversationGallery(mb *mailboxCtx, targetFID int64, target objectstore.MessageInfo, settings directory.DocumentPreviewSettings) ([]galleryAttachmentJSON, error) {
	candidates, err := listReadableConversationCandidates(mb)
	if err != nil {
		return nil, err
	}
	targetRef := galleryMsgRef{fid: targetFID, msg: target}
	if len(candidates) == 0 {
		candidates = []galleryMsgRef{targetRef}
	}
	matched := matchConversationMessages(mb.st, targetRef, candidates)
	opts := docPreviewOptionsFromSettings(settings)
	items := make([]galleryAttachmentJSON, 0)
	for i := range matched {
		if len(items) >= maxGalleryItems {
			break
		}
		rowItems := extractMessageGalleryItems(mb.st, matched[i], settings, opts)
		items = append(items, rowItems...)
	}
	if len(items) > maxGalleryItems {
		items = items[:maxGalleryItems]
	}
	return items, nil
}

func listReadableConversationCandidates(mb *mailboxCtx) ([]galleryMsgRef, error) {
	folders, err := mb.st.ListFolders()
	if err != nil {
		return nil, err
	}
	var all []galleryMsgRef
	for _, f := range folders {
		if !isGalleryScanFolder(f.ID) || !mb.readAllowed(f.ID) {
			continue
		}
		msgs, lErr := mb.st.ListMessages(f.ID)
		if lErr != nil {
			continue
		}
		for i := range msgs {
			if len(all) >= maxGalleryMessages {
				break
			}
			if !mb.canViewPrivateItem(msgs[i].ID) {
				continue
			}
			all = append(all, galleryMsgRef{fid: f.ID, msg: msgs[i]})
		}
	}
	return all, nil
}

func isGalleryScanFolder(fid int64) bool {
	switch fid {
	case int64(mapi.PrivateFIDDeletedItems),
		int64(mapi.PrivateFIDJunk),
		int64(mapi.PrivateFIDDraft),
		int64(mapi.PrivateFIDOutbox),
		int64(mapi.PrivateFIDCalendar),
		int64(mapi.PrivateFIDContacts),
		int64(mapi.PrivateFIDQuickContacts),
		int64(mapi.PrivateFIDIMContactList),
		int64(mapi.PrivateFIDRecipientCache),
		int64(mapi.PrivateFIDTasks),
		int64(mapi.PrivateFIDNotes),
		int64(mapi.PrivateFIDJournal),
		int64(mapi.PrivateFIDConversationActionSettings):
		return false
	}
	return fid == int64(mapi.PrivateFIDInbox) ||
		fid == int64(mapi.PrivateFIDSentItems) ||
		fid == int64(mapi.PrivateFIDArchive) ||
		fid == int64(mapi.PrivateFIDConversationHistory) ||
		fid >= 0x100
}

func matchConversationMessages(st *objectstore.Store, target galleryMsgRef, candidates []galleryMsgRef) []galleryMsgRef {
	ids := make([]int64, 0, len(candidates)+1)
	ids = append(ids, target.msg.ID)
	for i := range candidates {
		ids = append(ids, candidates[i].msg.ID)
	}
	threading, err := st.ConversationThreading(ids)
	if err != nil {
		return []galleryMsgRef{target}
	}
	tgtTh := threading[target.msg.ID]
	tgtConv := conversation.Resolve(tgtTh.ConversationID, tgtTh.References, tgtTh.InReplyTo, tgtTh.MessageID, target.msg.Subject)
	tgtRefs := threadRefSet(tgtTh)
	tgtTopic := strings.ToLower(strings.TrimSpace(conversation.NormalizeSubject(target.msg.Subject)))

	seen := map[int64]bool{}
	var matched []galleryMsgRef
	for i := range candidates {
		ref := candidates[i]
		if seen[ref.msg.ID] {
			continue
		}
		if sameConversation(tgtConv, tgtRefs, tgtTopic, threading[ref.msg.ID], ref.msg.Subject) {
			seen[ref.msg.ID] = true
			matched = append(matched, ref)
		}
	}
	if !seen[target.msg.ID] {
		matched = append(matched, target)
	}
	slices.SortFunc(matched, func(a, b galleryMsgRef) int {
		if !b.msg.InternalDate.Equal(a.msg.InternalDate) {
			if b.msg.InternalDate.After(a.msg.InternalDate) {
				return 1
			}
			return -1
		}
		return int(a.msg.UID) - int(b.msg.UID)
	})
	return matched
}

func sameConversation(tgtConv []byte, tgtRefs map[string]bool, tgtTopic string, candTh objectstore.ThreadHeaders, candSubj string) bool {
	candConv := conversation.Resolve(candTh.ConversationID, candTh.References, candTh.InReplyTo, candTh.MessageID, candSubj)
	if len(tgtConv) == 16 && string(tgtConv) == string(candConv) {
		return true
	}
	candMID := strings.ToLower(strings.Trim(strings.TrimSpace(candTh.MessageID), "<>"))
	if candMID != "" && tgtRefs[candMID] {
		return true
	}
	for k := range threadRefSet(candTh) {
		if tgtRefs[k] {
			return true
		}
	}
	candTopic := strings.ToLower(strings.TrimSpace(conversation.NormalizeSubject(candSubj)))
	return tgtTopic != "" && candTopic == tgtTopic
}

func threadRefSet(th objectstore.ThreadHeaders) map[string]bool {
	out := map[string]bool{}
	addTokens := func(raw string) {
		for _, tok := range strings.Fields(raw) {
			norm := strings.ToLower(strings.Trim(strings.TrimSpace(tok), "<>"))
			if norm != "" {
				out[norm] = true
			}
		}
	}
	addTokens(th.MessageID)
	addTokens(th.InReplyTo)
	addTokens(th.References)
	return out
}

func extractMessageGalleryItems(st *objectstore.Store, ref galleryMsgRef, settings directory.DocumentPreviewSettings, opts docpreview.Options) []galleryAttachmentJSON {
	m := ref.msg
	raw, err := st.GetMessageRaw(ref.fid, m.UID)
	if err != nil {
		return nil
	}
	parts := attachmentParts(mime.ParseStructure(raw))
	if len(parts) == 0 {
		return nil
	}
	slug := slugOf(ref.fid)
	msgID := messageID(slug, m.UID)
	dateStr := ""
	if !m.InternalDate.IsZero() {
		dateStr = m.InternalDate.UTC().Format(time.RFC3339)
	}
	out := make([]galleryAttachmentJSON, 0, len(parts))
	for i, p := range parts {
		ct := strings.ToLower(strings.TrimSpace(p.Type + "/" + p.Subtype))
		fn := safeAttachmentName(p.Filename(), "attachment-"+strconv.Itoa(i))
		size := len(p.RawBody())
		if decoded, dErr := p.DecodedContent(); dErr == nil {
			size = len(decoded)
		}
		kind, cat := docpreview.ClassifyMeta(fn, ct)
		previewable := settings.Enabled && size > 0 && size <= settings.MaxFileBytes && docpreview.IsKindAllowed(kind, opts)
		out = append(out, galleryAttachmentJSON{
			MessageID:   msgID,
			Folder:      slug,
			Subject:     m.Subject,
			From:        m.Sender,
			FromEmail:   m.Sender,
			Date:        dateStr,
			Index:       i,
			Filename:    fn,
			ContentType: ct,
			Size:        size,
			Kind:        kind,
			Category:    cat,
			Previewable: previewable,
		})
	}
	return out
}

func (s *Server) handleConversationAttachmentsZip(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	var req galleryZipReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if len(req.Items) == 0 || len(req.Items) > maxGalleryZipItems {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "items must contain 1..100 entries"})
		return
	}
	viewer := mb.user
	if c, hasSess := s.session(r); hasSess {
		viewer = c.Email
	}
	files, status, errMsg := resolveGalleryZipEntries(s.irmProvider(), viewer, mb, req.Items)
	if errMsg != "" {
		writeJSON(w, status, map[string]string{"error": errMsg})
		return
	}
	writeGalleryZip(w, files)
}

func writeGalleryZip(w http.ResponseWriter, files []resolvedZipFile) {
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="conversation-attachments.zip"`)
	zw := zip.NewWriter(w)
	defer closeZip(zw)
	used := map[string]int{}
	for _, f := range files {
		entryName := uniqueZipName(f.filename, used)
		fw, err := zw.Create(entryName)
		if err != nil {
			return
		}
		if n, err := fw.Write(f.data); err != nil || n != len(f.data) {
			return
		}
	}
}

type resolvedZipFile struct {
	filename string
	data     []byte
}

func resolveGalleryZipEntries(prov irm.Provider, viewer string, mb *mailboxCtx, reqs []galleryZipItemReq) ([]resolvedZipFile, int, string) {
	out := make([]resolvedZipFile, 0, len(reqs))
	total := 0
	for _, item := range reqs {
		entry, status, errMsg := resolveOneGalleryZipEntry(prov, viewer, mb, item)
		if errMsg != "" {
			return nil, status, errMsg
		}
		total += len(entry.data)
		if total > maxGalleryZipBytes {
			return nil, http.StatusRequestEntityTooLarge, "archive exceeds size limit"
		}
		out = append(out, entry)
	}
	return out, http.StatusOK, ""
}

func resolveOneGalleryZipEntry(prov irm.Provider, viewer string, mb *mailboxCtx, item galleryZipItemReq) (resolvedZipFile, int, string) {
	if item.Index < 0 {
		return resolvedZipFile{}, http.StatusBadRequest, "bad attachment index"
	}
	folder, uid, ok := parseMessageID(item.MessageID)
	if !ok {
		return resolvedZipFile{}, http.StatusBadRequest, "bad id"
	}
	fid, found := resolveFolder(mb.st, folder)
	if !found {
		return resolvedZipFile{}, http.StatusNotFound, "unknown folder"
	}
	if !allowMailMessageRead(mb, fid, uid) {
		return resolvedZipFile{}, http.StatusForbidden, "forbidden"
	}
	raw, err := mb.st.GetMessageRaw(fid, uid)
	if err != nil {
		return resolvedZipFile{}, http.StatusNotFound, "not found"
	}
	if !allowGalleryZipItemIRM(prov, mb.st, fid, uid, raw, viewer) {
		return resolvedZipFile{}, http.StatusForbidden, irm.ErrIRMProhibited.Error()
	}
	part := nthAttachment(mime.ParseStructure(raw), item.Index)
	if part == nil {
		return resolvedZipFile{}, http.StatusNotFound, "attachment not found"
	}
	body, err := part.DecodedContent()
	if err != nil {
		return resolvedZipFile{}, http.StatusInternalServerError, "cannot decode"
	}
	fn := safeAttachmentName(part.Filename(), "attachment-"+strconv.Itoa(item.Index))
	return resolvedZipFile{filename: fn, data: body}, http.StatusOK, ""
}

func allowGalleryZipItemIRM(prov irm.Provider, st *objectstore.Store, fid int64, uid uint32, raw []byte, viewer string) bool {
	if prov == nil {
		return true
	}
	var msgID int64
	if info, err := st.MessageByUID(fid, uid); err == nil {
		msgID = info.ID
	}
	lic, ok := irm.ResolveMessageLicense(prov, st, msgID, raw, viewer, time.Now())
	if !ok {
		return true
	}
	return irm.CheckAction(lic, irm.ActionExtract) == nil
}

func uniqueZipName(name string, used map[string]int) string {
	key := strings.ToLower(name)
	used[key]++
	if used[key] == 1 {
		return name
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	return base + "-" + strconv.Itoa(used[key]) + ext
}

func parseAttachmentIndex(raw string) (int, bool) {
	if strings.TrimSpace(raw) == "" {
		return 0, true
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
