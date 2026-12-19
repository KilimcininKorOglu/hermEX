package webmailapi

import (
	"bytes"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/quarantine"
)

type quarantinePortalStore interface {
	ListUserAVQuarantine(email string, limit int) ([]directory.QuarantineRecord, error)
	GetQuarantine(id int64) (directory.QuarantineRecord, bool, error)
	RequestAVQuarantineRelease(id int64, requester, reason string, when int64) (bool, error)
	EffectiveDomainAVUserPolicy(domain string) (string, error)
	GetAVQuarantineSettings() (directory.AVQuarantineSettings, error)
	DomainID(domain string) (int64, bool, error)
	CreatePhishingReport(r directory.PhishingReport, raw []byte) (int64, error)
	MarkPhishingReportARFSent(id int64, target string) error
}

type portalSpamItem struct {
	ID      string `json:"id"`
	UID     uint32 `json:"uid"`
	From    string `json:"from"`
	Subject string `json:"subject"`
	Preview string `json:"preview"`
	Date    string `json:"date"`
	Size    int64  `json:"size"`
	Read    bool   `json:"read"`
}

type portalAVItem struct {
	ID                   int64    `json:"id"`
	Direction            string   `json:"direction"`
	From                 string   `json:"from"`
	Recipients           []string `json:"recipients"`
	Subject              string   `json:"subject"`
	VirusName            string   `json:"virus_name"`
	InfectedFile         string   `json:"infected_file"`
	SizeBytes            int64    `json:"size_bytes"`
	CreatedAt            int64    `json:"created_at"`
	ExpiresAt            int64    `json:"expires_at"`
	Status               string   `json:"status"`
	ReleaseRequestStatus string   `json:"release_request_status"`
	ReleaseRequestReason string   `json:"release_request_reason"`
	DecisionReason       string   `json:"decision_reason"`
}

func effectiveUserAVPolicy(auth Authenticator, email string) string {
	ps, ok := auth.(quarantinePortalStore)
	if !ok {
		return directory.AVUserPolicyRequestRelease
	}
	dom := directory.AddressDomain(email)
	pol, err := ps.EffectiveDomainAVUserPolicy(dom)
	if err != nil || !directory.ValidAVUserPolicy(pol, false) {
		return directory.AVUserPolicyRequestRelease
	}
	return pol
}

func (s *Server) handleQuarantineSummary(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	spamMsgs, err := st.ListMessages(int64(mapi.PrivateFIDJunk))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not inspect spam folder"})
		return
	}
	pol := effectiveUserAVPolicy(s.auth, c.Email)
	avHeld := 0
	if pol == directory.AVUserPolicyRequestRelease {
		if ps, hasPortal := s.auth.(quarantinePortalStore); hasPortal {
			if recs, qErr := ps.ListUserAVQuarantine(c.Email, 200); qErr == nil {
				for _, rec := range recs {
					if rec.Status == directory.AVStatusHeld {
						avHeld++
					}
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"spam_count": len(spamMsgs),
		"av_count":   avHeld,
		"av_policy":  pol,
	})
}

func (s *Server) handleQuarantineSpamList(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDJunk))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list spam quarantine"})
		return
	}
	items := make([]portalSpamItem, 0, len(msgs))
	for _, m := range msgs {
		items = append(items, portalSpamItem{
			ID:      messageID("spam", m.UID),
			UID:     m.UID,
			From:    m.Sender,
			Subject: m.Subject,
			Preview: m.Preview,
			Date:    m.InternalDate.UTC().Format(time.RFC3339),
			Size:    m.Size,
			Read:    m.Flags&objectstore.FlagSeen != 0,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type spamQuarantineActionReq struct {
	IDs         []string `json:"ids"`
	UID         uint32   `json:"uid"`
	AllowSender bool     `json:"allow_sender"`
}

func (s *Server) handleQuarantineSpamRelease(w http.ResponseWriter, r *http.Request) {
	var req spamQuarantineActionReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	uids, valid := parseSpamTargetUIDs(req)
	if !valid {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid spam ids or uid required"})
		return
	}
	st, c, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	released, allowed := s.releaseSpamUIDs(st, c.Email, uids, req.AllowSender)
	writeJSON(w, http.StatusOK, map[string]any{
		"released":        released,
		"allowed_senders": allowed,
	})
}

func (s *Server) releaseSpamUIDs(st *objectstore.Store, userEmail string, uids []uint32, allowSender bool) (int, []string) {
	released := 0
	var allowed []string
	seen := map[string]bool{}
	for _, uid := range uids {
		var senderAddr string
		if allowSender {
			if raw, err := st.GetMessageRaw(int64(mapi.PrivateFIDJunk), uid); err == nil {
				senderAddr = extractSenderEmail(raw)
			}
		}
		if _, err := st.MoveMessage(int64(mapi.PrivateFIDJunk), uid, int64(mapi.PrivateFIDInbox)); err != nil {
			continue
		}
		released++
		if allowSender && senderAddr != "" && !seen[senderAddr] {
			if saveUserSenderRule(s.auth, userEmail, senderAddr, directory.SenderAllow) {
				seen[senderAddr] = true
				allowed = append(allowed, senderAddr)
			}
		}
	}
	if allowed == nil {
		allowed = []string{}
	}
	return released, allowed
}

func (s *Server) handleQuarantineSpamDelete(w http.ResponseWriter, r *http.Request) {
	var req spamQuarantineActionReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	uids, valid := parseSpamTargetUIDs(req)
	if !valid {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid spam ids or uid required"})
		return
	}
	st, _, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	deleted := 0
	for _, uid := range uids {
		if err := st.HoldSafeDeleteUID(int64(mapi.PrivateFIDJunk), uid); err == nil {
			deleted++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func parseSpamTargetUIDs(req spamQuarantineActionReq) ([]uint32, bool) {
	var out []uint32
	if req.UID > 0 {
		out = append(out, req.UID)
	}
	for _, id := range req.IDs {
		folder, uid, ok := parseMessageID(strings.TrimSpace(id))
		if !ok || !strings.EqualFold(folder, "spam") || uid == 0 {
			return nil, false
		}
		out = append(out, uid)
	}
	return out, len(out) > 0
}

func (s *Server) handleQuarantineAVList(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if want := strings.TrimSpace(r.URL.Query().Get("owner")); want != "" && !strings.EqualFold(want, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	pol := effectiveUserAVPolicy(s.auth, c.Email)
	if pol == directory.AVUserPolicyAdminOnly {
		writeJSON(w, http.StatusOK, map[string]any{"policy": pol, "items": []portalAVItem{}})
		return
	}
	ps, ok := s.auth.(quarantinePortalStore)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"policy": pol, "items": []portalAVItem{}})
		return
	}
	recs, err := ps.ListUserAVQuarantine(c.Email, 200)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list antivirus quarantine"})
		return
	}
	items := make([]portalAVItem, 0, len(recs))
	for _, rec := range recs {
		items = append(items, portalAVItem{
			ID:                   rec.ID,
			Direction:            rec.Direction,
			From:                 rec.MailFrom,
			Recipients:           rec.Recipients,
			Subject:              rec.Subject,
			VirusName:            rec.VirusName,
			InfectedFile:         rec.InfectedFile,
			SizeBytes:            rec.SizeBytes,
			CreatedAt:            rec.CreatedAt,
			ExpiresAt:            rec.ExpiresAt,
			Status:               rec.Status,
			ReleaseRequestStatus: rec.ReleaseRequestStatus,
			ReleaseRequestReason: rec.ReleaseRequestReason,
			DecisionReason:       rec.DecisionReason,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": pol, "items": items})
}

func (s *Server) handleQuarantineAVRequestRelease(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if effectiveUserAVPolicy(s.auth, c.Email) == directory.AVUserPolicyAdminOnly {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "antivirus quarantine is administrator-only for your domain"})
		return
	}
	id, reason, ps, ok := s.parseAVRequestReleaseInput(w, r)
	if !ok {
		return
	}
	if !s.verifyAVRecordOwnership(w, ps, id, c.Email) {
		return
	}
	won, err := ps.RequestAVQuarantineRelease(id, c.Email, reason, time.Now().Unix())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not record release request"})
		return
	}
	if !won {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "item is already released or pending review"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "release_request_status": directory.AVReqPending})
}

func (s *Server) parseAVRequestReleaseInput(w http.ResponseWriter, r *http.Request) (int64, string, quarantinePortalStore, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid quarantine id"})
		return 0, "", nil, false
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return 0, "", nil, false
	}
	ps, ok := s.auth.(quarantinePortalStore)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "quarantine portal unsupported"})
		return 0, "", nil, false
	}
	return id, strings.TrimSpace(req.Reason), ps, true
}

func (s *Server) verifyAVRecordOwnership(w http.ResponseWriter, ps quarantinePortalStore, id int64, email string) bool {
	rec, found, err := ps.GetQuarantine(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not inspect quarantine record"})
		return false
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "quarantine item not found"})
		return false
	}
	if !avRecordOwnedByUser(rec, email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return false
	}
	return true
}

func avRecordOwnedByUser(rec directory.QuarantineRecord, email string) bool {
	if rec.Direction == "outbound" {
		return strings.EqualFold(strings.TrimSpace(rec.MailFrom), email)
	}
	for _, rcpt := range rec.Recipients {
		if strings.EqualFold(strings.TrimSpace(rcpt), email) {
			return true
		}
	}
	return false
}

type mailReportReq struct {
	ID          string `json:"id"`
	Comment     string `json:"comment"`
	BlockSender *bool  `json:"block_sender"`
	AllowSender *bool  `json:"allow_sender"`
	MoveTo      string `json:"move_to"`
}

func (s *Server) handleReportPhishing(w http.ResponseWriter, r *http.Request) {
	s.handleMailSecurityReport(w, r, directory.ReportTypePhishing)
}

func (s *Server) handleReportSpam(w http.ResponseWriter, r *http.Request) {
	s.handleMailSecurityReport(w, r, directory.ReportTypeSpam)
}

func (s *Server) handleReportNotSpam(w http.ResponseWriter, r *http.Request) {
	s.handleMailSecurityReport(w, r, directory.ReportTypeNotSpam)
}

func (s *Server) handleMailSecurityReport(w http.ResponseWriter, r *http.Request, kind string) {
	var req mailReportReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	mb, fid, uid, ok := s.locateMailbox(w, r, req.ID, accessRead)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	raw, err := mb.st.GetMessageRaw(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	folderSlug, uidParsed, okParsed := parseMessageID(req.ID)
	if !okParsed || uidParsed != uid {
		folderSlug = ""
	}
	prev := quarantine.InspectRaw(raw)
	if s.tryHandleSimulationReport(w, mb, fid, uid, kind, req, raw, prev) {
		return
	}
	sender := extractSenderEmail(raw)
	subject := extractHeaderValue(raw, "Subject")
	if subject == "" {
		subject = prev.MessageID
	}
	repID, arfSent := s.persistAndForwardReport(mb.user, folderSlug, uid, kind, sender, subject, req.Comment, prev, raw)
	ruleUpdated := s.applyReportSenderRule(kind, mb.user, sender, req)
	movedTo := s.applyReportFolderDisposition(mb, fid, uid, kind, req.MoveTo)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"report_id":    repID,
		"report_type":  kind,
		"arf_sent":     arfSent,
		"moved_to":     movedTo,
		"rule_updated": ruleUpdated,
	})
}

func (s *Server) persistAndForwardReport(reporter, folderSlug string, uid uint32, kind, sender, subject, comment string, prev quarantine.Preview, raw []byte) (int64, bool) {
	ps, ok := s.auth.(quarantinePortalStore)
	if !ok {
		return 0, false
	}
	domID, _, domErr := ps.DomainID(directory.AddressDomain(reporter))
	if domErr != nil {
		domID = 0
	}
	now := time.Now().UTC()
	repID, err := ps.CreatePhishingReport(directory.PhishingReport{
		ReportType:   kind,
		Reporter:     reporter,
		DomainID:     domID,
		FolderSlug:   folderSlug,
		SourceUID:    uid,
		MailFrom:     sender,
		Recipients:   []string{reporter},
		Subject:      subject,
		MessageIDHdr: prev.MessageID,
		SHA256:       prev.SHA256,
		SizeBytes:    int64(len(raw)),
		Comment:      strings.TrimSpace(comment),
		CreatedAt:    now.Unix(),
	}, raw)
	if err != nil {
		logError("mail-report-store", err, logging.Fields{"reporter": reporter, "type": kind})
		return 0, false
	}
	arfSent := s.deliverReportARF(ps, repID, kind, reporter, sender, subject, comment, prev, raw, now)
	return repID, arfSent
}

func (s *Server) deliverReportARF(ps quarantinePortalStore, repID int64, kind, reporter, sender, subject, comment string, prev quarantine.Preview, raw []byte, now time.Time) bool {
	cfg, err := ps.GetAVQuarantineSettings()
	target := strings.TrimSpace(cfg.PhishingReportingMailbox)
	if err != nil || !cfg.PhishingARFEnabled || target == "" {
		return false
	}
	arfRaw, err := quarantine.BuildARF(quarantine.ARFInput{
		ReportID:      repID,
		ReportType:    kind,
		Reporter:      reporter,
		TargetMailbox: target,
		Hostname:      s.hostname,
		OriginalFrom:  sender,
		OriginalTo:    reporter,
		Subject:       subject,
		MessageIDHdr:  prev.MessageID,
		SHA256:        prev.SHA256,
		Comment:       strings.TrimSpace(comment),
		OriginalRaw:   raw,
		ReportedAt:    now,
	})
	if err != nil {
		return false
	}
	unresolved, dErr := mta.Deliver(s.accounts, "", []string{target}, arfRaw, now)
	if dErr != nil || len(unresolved) > 0 {
		logError("mail-report-arf-deliver", dErr, logging.Fields{"report_id": repID, "target": target})
		return false
	}
	if mErr := ps.MarkPhishingReportARFSent(repID, target); mErr != nil {
		logError("mail-report-arf-mark", mErr, logging.Fields{"report_id": repID})
	}
	return true
}

func (s *Server) applyReportSenderRule(kind, user, sender string, req mailReportReq) string {
	action := desiredReportSenderAction(kind, req)
	if sender == "" || action == "" {
		return ""
	}
	if saveUserSenderRule(s.auth, user, sender, action) {
		return action
	}
	return ""
}

func desiredReportSenderAction(kind string, req mailReportReq) string {
	switch kind {
	case directory.ReportTypePhishing:
		if req.BlockSender != nil && *req.BlockSender {
			return directory.SenderBlock
		}
	case directory.ReportTypeSpam:
		if req.BlockSender == nil || *req.BlockSender {
			return directory.SenderBlock
		}
	case directory.ReportTypeNotSpam:
		if req.AllowSender != nil && *req.AllowSender {
			return directory.SenderAllow
		}
	}
	return ""
}

func (s *Server) applyReportFolderDisposition(mb *mailboxCtx, srcFID int64, uid uint32, kind, requested string) string {
	if mb.shared || mb.archive {
		return ""
	}
	dstSlug, dstFID := defaultReportTarget(kind, requested, srcFID)
	if dstFID == 0 || dstFID == srcFID {
		return ""
	}
	if !mb.writeAllowed(srcFID) || !mb.writeAllowed(dstFID) {
		return ""
	}
	if _, err := mb.st.MoveMessage(srcFID, uid, dstFID); err != nil {
		return ""
	}
	return dstSlug
}

func defaultReportTarget(kind, requested string, srcFID int64) (string, int64) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "none" {
		return "", 0
	}
	switch req {
	case "trash":
		return "trash", int64(mapi.PrivateFIDDeletedItems)
	case "spam":
		return "spam", int64(mapi.PrivateFIDJunk)
	case "inbox":
		return "inbox", int64(mapi.PrivateFIDInbox)
	}
	switch kind {
	case directory.ReportTypePhishing:
		return "trash", int64(mapi.PrivateFIDDeletedItems)
	case directory.ReportTypeSpam:
		return "spam", int64(mapi.PrivateFIDJunk)
	case directory.ReportTypeNotSpam:
		if srcFID == int64(mapi.PrivateFIDJunk) {
			return "inbox", int64(mapi.PrivateFIDInbox)
		}
	}
	return "", 0
}

func saveUserSenderRule(auth Authenticator, user, addr, action string) bool {
	store, ok := auth.(recipientRuleStore)
	if !ok || directory.ValidateAccessPattern(addr) != nil {
		return false
	}
	return store.SetRecipientRule(user, addr, action) == nil
}

func allowSenderFromRaw(auth Authenticator, user string, raw []byte) {
	if sender := extractSenderEmail(raw); sender != "" {
		saveUserSenderRule(auth, user, sender, directory.SenderAllow)
	}
}

func extractSenderEmail(raw []byte) string {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	addrs, err := m.Header.AddressList("From")
	if err != nil || len(addrs) == 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(addrs[0].Address))
}

func extractHeaderValue(raw []byte, key string) string {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(m.Header.Get(key))
}
