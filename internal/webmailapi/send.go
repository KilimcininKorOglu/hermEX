package webmailapi

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/sendas"
	"hermex/internal/sensitivity"
)

// mailAttachment is the SPA's MailAttachment (filename, content type, base64 body).
type mailAttachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Content     string `json:"content"`
}

// sendRequest is the subset of the SPA's SendMailRequest the send handler honors.
type sendRequest struct {
	To                     []string         `json:"to"`
	Cc                     []string         `json:"cc"`
	Bcc                    []string         `json:"bcc"`
	Subject                string           `json:"subject"`
	Body                   string           `json:"body"`
	IsHTML                 bool             `json:"is_html"`
	RequestReadReceipt     bool             `json:"requestReadReceipt"`
	RequestDeliveryReceipt bool             `json:"requestDeliveryReceipt"` // PR_ORIGINATOR_DELIVERY_REPORT_REQUESTED
	Importance             string           `json:"importance"`
	Sensitivity            string           `json:"sensitivity"` // "personal"|"private"|"confidential" → PR_SENSITIVITY
	Attachments            []mailAttachment `json:"attachments"`
	SendAt                 string           `json:"sendAt"`
	SignMessage            bool             `json:"signMessage"`     // server-mode S/MIME or OpenPGP sign
	EncryptMessage         bool             `json:"encryptMessage"`  // server-mode S/MIME or OpenPGP encrypt
	CryptoProtocol         string           `json:"cryptoProtocol"`  // "smime" (default) or "openpgp"
	AttachPublicKey        bool             `json:"attachPublicKey"` // attach sender's OpenPGP public key (.asc)
	From                   string           `json:"from"`            // chosen sender identity (send-as / on-behalf); empty = self
	DraftID                string           `json:"draftId"`         // the draft this message was composed from, removed once it is sent
	DLPOverride            bool             `json:"dlpOverride"`     // true when user overrides warn rules in webmail
	DLPOverrideReason      string           `json:"dlpOverrideReason"`
	VotingOptions          []string         `json:"votingOptions,omitempty"`
	VotingSendBehavior     string           `json:"votingSendBehavior,omitempty"`
	IRMTemplateID          string           `json:"irmTemplateId,omitempty"`
	SensitivityLabelID     string           `json:"sensitivityLabelId,omitempty"`
	AttachmentLabels       []string         `json:"attachmentLabels,omitempty"`
	SourceMessageID        string           `json:"sourceMessageId,omitempty"`
	ResponseAction         string           `json:"responseAction,omitempty"`
}

// badAttachmentError reports an attachment whose body could not be decoded. It is
// a fault in what the client sent, not in the server, so the send paths answer it
// with a client error naming the file rather than a generic failure.
type badAttachmentError struct{ name string }

func (e badAttachmentError) Error() string { return "attachment could not be decoded: " + e.name }

// writeBuildError answers a failed message build. An attachment the client sent
// that will not decode is the client's fault and names the file so it can be
// corrected; anything else is an internal failure and stays generic.
func writeBuildError(w http.ResponseWriter, err error, generic string) {
	if bad, ok := errors.AsType[badAttachmentError](err); ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not read attachment " + bad.name})
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": generic})
}

// decodeAttachment decodes an attachment body, accepting raw base64 or a data URL.
func decodeAttachment(content string) ([]byte, error) {
	if i := strings.Index(content, "base64,"); i >= 0 {
		content = content[i+len("base64,"):]
	}
	return base64.StdEncoding.DecodeString(content)
}

// handleMailSend builds the message through oxcmail.Export (the one proven path,
// never hand-rolled MIME), delivers it via the shared relay, and files a Sent
// copy. The From is the authenticated user, so the sender cannot be spoofed.
func (s *Server) handleMailSend(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req sendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	recipients, ok := validRecipients(w, req)
	if !ok {
		return
	}

	// Authorize the chosen From identity (fail-closed). The envelope sender stays
	// the authenticated caller so bounces return to them and the relay's own
	// send-as gate always passes; only the header From/Sender reflect the identity.
	representing, sender, ok := s.resolveSenderAudit(r, c, req.From)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you may not send as this address"})
		return
	}

	s.maybeAttachOpenPGPPublicKey(c.Mailbox, &req)
	if len(req.VotingOptions) > 0 {
		s.sendVotingMail(w, c, representing, sender, recipients, req)
		return
	}
	raw, ok := s.prepareOutgoingMail(w, c, representing, sender, recipients, req)
	if !ok {
		return
	}

	if s.tryDeferOrUndoSend(w, c, representing, recipients, raw, req) {
		return
	}

	_, keepOwnCopy, err := mta.SendAndRelayWithDLP(s.accounts, s.spool, c.Email, recipients, raw, time.Now(), mta.DLPSendOptions{
		Override:       req.DLPOverride,
		OverrideReason: req.DLPOverrideReason,
	})
	if err != nil {
		writeSendDeliveryError(w, "send-mail", c.Email, err)
		return
	}

	afterSend(c, raw, req.DraftID, "mail", keepOwnCopy)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) prepareOutgoingMail(w http.ResponseWriter, c sessionClaims, representing, sender string, recipients []string, req sendRequest) ([]byte, bool) {
	raw, err := s.buildOutgoing(representing, sender, req)
	if err != nil {
		writeBuildError(w, err, "could not build the message")
		return nil, false
	}
	raw, ok := s.signOutgoing(w, c, raw, recipients, req)
	if !ok {
		return nil, false
	}
	raw, ok = s.enforceWebmailSendSensitivity(w, c, raw, &req)
	if !ok {
		return nil, false
	}
	return s.enforceWebmailSendIRM(w, c, recipients, raw, req)
}

func (s *Server) tryDeferOrUndoSend(w http.ResponseWriter, c sessionClaims, representing string, recipients []string, raw []byte, req sendRequest) bool {
	if req.SendAt != "" {
		if rejectBlockedScheduledDLP(w, c.Email, recipients, raw) {
			return true
		}
		s.scheduleSend(w, c, raw, req.SendAt, req.DraftID)
		return true
	}
	return s.tryEnqueueMailUndo(w, c, representing, recipients, raw, req)
}

func (s *Server) tryEnqueueMailUndo(w http.ResponseWriter, c sessionClaims, representing string, recipients []string, raw []byte, req sendRequest) bool {
	delay := s.undoSendDelay(c.Mailbox)
	if delay <= 0 {
		return false
	}
	if !req.DLPOverride && rejectBlockedScheduledDLP(w, c.Email, recipients, raw) {
		return true
	}
	draftRaw, err := s.buildUndoDraftBytes(representing, raw, req)
	if err != nil {
		logError("undo-send-draft-build", err, logging.Fields{"user": c.Email})
		draftRaw = raw
	}
	dlpOpts := mta.DLPSendOptions{Override: req.DLPOverride, OverrideReason: req.DLPOverrideReason}
	s.enqueueUndoResponse(w, c, recipients, raw, draftRaw, req.DraftID, "mail", dlpOpts, delay)
	return true
}

func (s *Server) buildUndoDraftBytes(representing string, fallback []byte, req sendRequest) ([]byte, error) {
	if req.EncryptMessage || len(req.Bcc) == 0 {
		return fallback, nil
	}
	return s.buildDraft(representing, req)
}

// afterSend files the Sent copy of a delivered message and removes the draft it
// was composed from. keepOwnCopy is false when the mailbox the message was sent in
// the name of filed the only copy, and no Sent copy is then filed here. The message
// is already delivered, so neither step fails the request; a failure is recorded
// instead, because a retry would send it twice.
func afterSend(c sessionClaims, raw []byte, draftID, kind string, keepOwnCopy bool) {
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		logError("file-sent-copy", err, logging.Fields{"user": c.Email, "kind": kind})
		return
	}
	defer closeStore(st)
	if keepOwnCopy {
		fileSentCopy(st, raw, c.Email, kind)
	}
	removeSentDraft(st, draftID, c.Email)
}

// removeSentDraft deletes the draft a sent message was composed from, so the
// message does not stay in Drafts as if it were still unsent. Only an id in the
// caller's own Drafts folder is acted on; an empty id means no draft.
func removeSentDraft(st *objectstore.Store, draftID, user string) {
	folder, uid, ok := parseMessageID(draftID)
	if !ok || folder != "drafts" {
		return
	}
	if err := st.DeleteMessage(int64(mapi.PrivateFIDDraft), uid); err != nil {
		logError("remove-sent-draft", err, logging.Fields{"user": user})
	}
}

// validRecipients collects the envelope recipients, refusing an unusable
// address and a send with nobody to deliver to. It answers the client itself.
func validRecipients(w http.ResponseWriter, req sendRequest) ([]string, bool) {
	if bad, found := firstUnusableAddress(req.To, req.Cc, req.Bcc); found {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not a valid email address: " + bad})
		return nil, false
	}
	recipients := collectRecipients(req.To, req.Cc, req.Bcc)
	if len(recipients) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one recipient is required"})
		return nil, false
	}
	return recipients, true
}

func (s *Server) maybeAttachOpenPGPPublicKey(mailbox string, req *sendRequest) {
	if !req.AttachPublicKey {
		return
	}
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return
	}
	defer closeStore(st)
	id, ok, err := st.GetOpenPGPIdentity()
	if err != nil || !ok || id.PublicKey == "" {
		return
	}
	req.Attachments = append(req.Attachments, mailAttachment{
		Filename:    "publickey.asc",
		ContentType: "application/pgp-keys",
		Content:     base64.StdEncoding.EncodeToString([]byte(id.PublicKey)),
	})
}

// signOutgoing applies server-mode S/MIME or OpenPGP: sign and encrypt here with
// the server-held key. Browser-mode users do this in the browser and use
// /mail/send-raw, so they do not set these. It answers the client itself on
// failure and reports false.
func (s *Server) signOutgoing(w http.ResponseWriter, c sessionClaims, raw []byte, recipients []string, req sendRequest) ([]byte, bool) {
	if !req.SignMessage && !req.EncryptMessage {
		return raw, true
	}
	var signed []byte
	var err error
	if strings.EqualFold(strings.TrimSpace(req.CryptoProtocol), "openpgp") {
		gossipRcpts := append(append([]string(nil), req.To...), req.Cc...)
		signed, err = s.applyOpenPGP(c.Mailbox, raw, recipients, gossipRcpts, req.SignMessage, req.EncryptMessage)
	} else {
		signed, err = s.applySmime(c.Mailbox, raw, recipients, req.SignMessage, req.EncryptMessage)
	}
	if err != nil {
		// The wrapped error names the signing library's internals and, on the
		// encrypt path, a recipient's certificate/key state. The caller is told what
		// failed, not how.
		logError("crypto-apply", err, logging.Fields{"user": c.Email, "protocol": req.CryptoProtocol})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not sign or encrypt the message"})
		return nil, false
	}
	return signed, true
}

// scheduleSend files a built message in the Outbox with a deferred send time;
// the release worker delivers it when due. It answers the client itself.
func (s *Server) scheduleSend(w http.ResponseWriter, c sessionClaims, raw []byte, sendAt, draftID string) {
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return
	}
	defer closeStore(st)
	if err := scheduleOutbox(st, raw, sendAt); err != nil {
		logError("schedule-send", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not schedule the message"})
		return
	}
	// The Outbox now holds the message, so the draft it came from is done.
	removeSentDraft(st, draftID, c.Email)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scheduled": true})
}

// firstUnusableAddress returns the first entry that cannot be parsed as an
// address. Such a string must never be carried into the message: mail.Address's
// String() escapes the local part but concatenates the domain verbatim, so an
// entry holding a line break would splice headers of the sender's choosing into
// the outgoing message (or end the header block and push the rest into the body).
func firstUnusableAddress(groups ...[]string) (string, bool) {
	for _, group := range groups {
		for _, a := range group {
			if a = strings.TrimSpace(a); a == "" {
				continue
			}
			if _, err := mail.ParseAddress(a); err != nil {
				return a, true
			}
		}
	}
	return "", false
}

// collectRecipients flattens To/Cc/Bcc into a deduplicated-by-position address
// list. An entry that does not parse as an address is dropped rather than passed
// through raw: it cannot be delivered anyway, and the handlers reject one before
// reaching here.
func collectRecipients(groups ...[]string) []string {
	out := make([]string, 0)
	for _, group := range groups {
		for _, a := range group {
			if a = strings.TrimSpace(a); a == "" {
				continue
			}
			parsed, err := mail.ParseAddress(a)
			if err != nil {
				continue
			}
			out = append(out, parsed.Address)
		}
	}
	return out
}

func rejectBlockedScheduledDLP(w http.ResponseWriter, email string, recipients []string, raw []byte) bool {
	evalRes, matched, err := mta.CheckDLP(email, recipients, raw)
	if err != nil || !matched || evalRes.Decision != directory.DLPActionBlock {
		return false
	}
	primary, hasRule := evalRes.PrimaryRule()
	if !hasRule {
		return false
	}
	writeDLPBlockJSON(w, &mta.DLPBlockedError{
		RuleName:  primary.Rule.Name,
		Reason:    primary.Rule.RejectReason,
		PolicyTip: primary.Rule.PolicyTip,
		Matches:   primary.Matches,
	})
	return true
}

func writeSendDeliveryError(w http.ResponseWriter, label, user string, err error) {
	if dlpErr, ok := errors.AsType[*mta.DLPBlockedError](err); ok {
		writeDLPBlockJSON(w, dlpErr)
		return
	}
	if trErr, ok := errors.AsType[*mta.TransportRuleRejectedError](err); ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": trErr.Error()})
		return
	}
	if mta.IsOrgDailySendLimit(err) {
		now := time.Now().UTC()
		nextDay := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
		retryAfter := max(int(time.Until(nextDay).Seconds()), 1)
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "organization daily send limit reached",
			"code":  "org_daily_send_limit",
		})
		return
	}
	if mta.IsOrgStorageExceeded(err) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "organization storage quota exceeded",
			"code":  "org_storage_quota_exceeded",
		})
		return
	}
	if errors.Is(err, irm.ErrIRMExternalBlocked) || errors.Is(err, irm.ErrIRMProhibited) || errors.Is(err, irm.ErrIRMExpired) || errors.Is(err, irm.ErrIRMDisabled) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	logError(label, err, logging.Fields{"user": user})
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "delivery failed"})
}

func writeDLPBlockJSON(w http.ResponseWriter, dlpErr *mta.DLPBlockedError) {
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error":      dlpErr.Error(),
		"code":       "dlp_blocked",
		"rule":       dlpErr.RuleName,
		"policy_tip": dlpErr.PolicyTip,
	})
}

// handleMailBuild builds the outgoing MIME from the compose fields and returns it
// unsent (base64), so the SPA can S/MIME sign and/or encrypt it client-side before
// posting it back to /mail/send-raw. The private key never reaches the server.
func (s *Server) handleMailBuild(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req sendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if bad, found := firstUnusableAddress(req.To, req.Cc, req.Bcc); found {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not a valid email address: " + bad})
		return
	}
	representing, sender, ok := s.resolveSenderAudit(r, c, req.From)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you may not send as this address"})
		return
	}
	s.maybeAttachOpenPGPPublicKey(c.Mailbox, &req)
	raw, err := s.buildOutgoing(representing, sender, req)
	if err != nil {
		writeBuildError(w, err, "could not build the message")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"raw": base64.StdEncoding.EncodeToString(raw)})
}

// handleMailSendRaw relays a client-built (S/MIME signed and/or encrypted) raw
// message. The SPA supplies the recipients separately because an encrypted body
// cannot be parsed for them. A Sent copy of the exact bytes is filed.
func (s *Server) handleMailSendRaw(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		Raw     string   `json:"raw"`
		To      []string `json:"to"`
		Cc      []string `json:"cc"`
		Bcc     []string `json:"bcc"`
		DraftID string   `json:"draftId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Raw))
	if err != nil || len(raw) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid raw message"})
		return
	}
	// The bytes are client-built, so the identity they assert has to clear the same
	// send-as gate the two building handlers apply. The message is never rewritten
	// here (that would break an S/MIME signature), so the From header is read out
	// and authorized as-is; the outbound signer keys DKIM off this same header, so
	// an unauthorized From would otherwise be relayed DMARC-aligned.
	from, ok := rawFromAddress(raw)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid raw message"})
		return
	}
	if !s.allowRawSender(r, c, from) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you may not send as this address"})
		return
	}
	recipients, ok := validRecipients(w, sendRequest{To: req.To, Cc: req.Cc, Bcc: req.Bcc})
	if !ok {
		return
	}
	if delay := s.undoSendDelay(c.Mailbox); delay > 0 {
		s.enqueueUndoResponse(w, c, recipients, raw, raw, req.DraftID, "mail-raw", mta.DLPSendOptions{}, delay)
		return
	}
	_, keepOwnCopy, err := mta.SendAndRelay(s.accounts, s.spool, c.Email, recipients, raw, time.Now())
	if err != nil {
		writeSendDeliveryError(w, "send-raw", c.Email, err)
		return
	}
	afterSend(c, raw, req.DraftID, "mail-raw", keepOwnCopy)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleMailDraft saves (or replaces) a draft in the Drafts folder and returns
// its id so the SPA's autosave can replace the same draft on the next save.
// dropPreviousDraft replaces the previous draft so autosave does not accumulate
// copies. The previous draft may already be gone (sent or deleted elsewhere), so
// a failed delete does not refuse the save; it is recorded, since it leaves a
// duplicate draft behind.
func dropPreviousDraft(st *objectstore.Store, id string) {
	folder, uid, ok := parseMessageID(id)
	if !ok || folder != "drafts" {
		return
	}
	if err := st.DeleteMessage(int64(mapi.PrivateFIDDraft), uid); err != nil {
		logError("draft-replace-delete", err, logging.Fields{"uid": uid})
	}
}

func (s *Server) handleMailDraft(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		ID                 string           `json:"id"`
		To                 []string         `json:"to"`
		Cc                 []string         `json:"cc"`
		Bcc                []string         `json:"bcc"`
		Subject            string           `json:"subject"`
		Body               string           `json:"body"`
		IsHTML             bool             `json:"is_html"`
		Attachments        []mailAttachment `json:"attachments"`
		SensitivityLabelID string           `json:"sensitivityLabelId,omitempty"`
		AttachmentLabels   []string         `json:"attachmentLabels,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if bad, found := firstUnusableAddress(req.To, req.Cc, req.Bcc); found {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not a valid email address: " + bad})
		return
	}
	raw, err := s.buildDraft(c.Email, sendRequest{
		To: req.To, Cc: req.Cc, Bcc: req.Bcc, Subject: req.Subject, Body: req.Body,
		IsHTML: req.IsHTML, Attachments: req.Attachments,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not build the draft"})
		return
	}
	autoRes := s.runClassifySensitivity(c.Email, collectRecipients(req.To, req.Cc, req.Bcc), raw, req.SensitivityLabelID, req.AttachmentLabels)
	draftLblID := strings.TrimSpace(req.SensitivityLabelID)
	raw, appliedLbl := s.stampDraftSensitivity(raw, draftLblID, autoRes)
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return
	}
	defer closeStore(st)
	// Checked before the previous draft is dropped, so a refused save keeps it.
	if refuseOverQuota(w, st) {
		return
	}
	dropPreviousDraft(st, req.ID)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDDraft), raw, time.Now(), objectstore.FlagSeen)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save the draft"})
		return
	}
	if appliedLbl != nil {
		if lErr := sensitivity.SetItemLabel(st, info.ID, *appliedLbl); lErr != nil {
			logError("draft-sensitivity-label", lErr, logging.Fields{"user": c.Email})
		}
	}
	writeDraftSaveResponse(w, info.UID, autoRes)
}

func writeDraftSaveResponse(w http.ResponseWriter, uid uint32, autoRes sensitivityClassifyResponse) {
	resp := map[string]any{"id": messageID("drafts", uid)}
	if autoRes.Action != "" {
		resp["autoLabel"] = autoRes
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) stampDraftSensitivity(raw []byte, manualID string, autoRes sensitivityClassifyResponse) ([]byte, *directory.SensitivityLabel) {
	prov := s.sensitivityProvider()
	if prov == nil {
		return raw, nil
	}
	targetID := manualID
	autoRule := ""
	if autoRes.AppliedLabel != nil && autoRes.AppliedLabel.LabelID != "" {
		targetID = autoRes.AppliedLabel.LabelID
		autoRule = autoRes.RuleName
	}
	if targetID == "" {
		return raw, nil
	}
	lbl, ok, err := prov.GetSensitivityLabelByUUID(targetID)
	if err != nil || !ok || !lbl.Enabled {
		return raw, nil
	}
	stamped := sensitivity.StampMIMEHeaders(raw, lbl, time.Now())
	if autoRule != "" {
		stamped = sensitivity.StampAutoHeader(stamped, autoRule, directory.AutoLabelModeApply)
	}
	return stamped, &lbl
}

// rawFromAddress reads the single From identity a client-built raw message
// asserts, through the reader every send surface shares. A From list or a second
// From field is a way to hide an address beside the one that will actually be
// authorized, so exactly one field with one address is required. A message with
// no From is refused too: this route always posts a message the browser signed
// as the caller, so a missing From is malformed here.
func rawFromAddress(raw []byte) (string, bool) {
	from, claim := sendas.HeaderFrom(raw)
	return from, claim == sendas.FromOne
}

// resolveSender authorizes the caller's chosen From identity and returns the
// address to represent plus the address to name in Sender. /mail/send never
// traverses the authenticated SMTP path where the envelope gate runs, so this is
// what keeps a caller from writing mail under somebody else's identity. The
// decision lives in internal/sendas, shared with the other three surfaces that
// accept a client-chosen From, because a gate that drifts between them is a
// forgery waiting on whichever one drifted.
//
// oxcmail writes a Sender header only when the two differ, so a send-as grant
// returns them equal and an on-behalf grant returns the caller in sender.
func (s *Server) resolveSender(caller, want string) (representing, sender string, ok bool) {
	representing, sender, g := sendas.Resolve(s.accounts, caller, want)
	return representing, sender, g != sendas.GrantNone
}

// buildOutgoing exports the composed message to the RFC 5322 bytes that are
// sent. It carries no Bcc header: a Bcc recipient reaches the envelope only, so
// the other recipients never learn of it.
func (s *Server) buildOutgoing(representing, sender string, req sendRequest) ([]byte, error) {
	msg, err := s.outgoingMessage(representing, sender, req)
	if err != nil {
		return nil, err
	}
	return oxcmail.Export(msg, oxcmail.Options{})
}

// buildDraft exports a draft. A draft is the author's own copy and nobody
// receives it, so it keeps the Bcc list the send leaves out; without it the
// reopened draft has lost its Bcc recipients.
func (s *Server) buildDraft(author string, req sendRequest) ([]byte, error) {
	msg, err := s.outgoingMessage(author, author, req)
	if err != nil {
		return nil, err
	}
	msg.Recipients = append(msg.Recipients, rcptBags(req.Bcc, mapi.RecipBcc)...)
	return oxcmail.Export(msg, oxcmail.Options{})
}

// outgoingMessage maps the send fields onto a MAPI message, mirroring the
// server-rendered webmail's compose path. representing is the authorized From
// identity; sender is the real authenticated caller. When they differ
// (send-on-behalf) oxcmail emits a Sender header.
func (s *Server) outgoingMessage(representing, sender string, req sendRequest) (*oxcmail.Message, error) {
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, "IPM.Note")
	props.Set(mapi.PrSentRepresentingSmtpAddress, representing)
	props.Set(mapi.PrSentRepresentingEmailAddress, representing)
	props.Set(mapi.PrSentRepresentingAddrType, "SMTP")
	// Sender identifies the real author; oxcmail emits a Sender header only when
	// it differs from the representing address (on-behalf), never for a plain send.
	props.Set(mapi.PrSenderSmtpAddress, sender)
	props.Set(mapi.PrSenderEmailAddress, sender)
	props.Set(mapi.PrSenderAddrType, "SMTP")
	props.Set(mapi.PrSubject, req.Subject)
	props.Set(mapi.PrClientSubmitTime, mapi.UnixToNTTime(time.Now()))
	props.Set(mapi.PrInternetMessageID, "<"+randomHex()+"@"+s.hostname+">")
	setSendOptions(&props, req)
	// The SPA sends a single body; is_html marks it HTML. Export needs the plain
	// part too (the text/plain alternative), derived by stripping tags.
	// A picture pasted into the composer arrives as a data: URI. It has to become
	// an inline attachment before the body is stored, because Outlook and Gmail
	// refuse to render a data: image in a received message.
	var inlineImages []oxcmail.Attachment
	body := req.Body
	if req.IsHTML {
		rewritten, imgs, err := oxcmail.InlineDataURIs(body, func(n int) string {
			return fmt.Sprintf("img%d.%s@%s", n+1, randomHex(), s.hostname)
		})
		if err != nil {
			return nil, err
		}
		body, inlineImages = rewritten, imgs
		props.Set(mapi.PrHTML, []byte(toCRLF(body)))
		props.Set(mapi.PrBody, toCRLF(stripTags(body)))
	} else {
		props.Set(mapi.PrBody, toCRLF(body))
	}

	msg := &oxcmail.Message{Props: props}
	msg.Attachments = append(msg.Attachments, inlineImages...)
	msg.Recipients = append(rcptBags(req.To, mapi.RecipTo), rcptBags(req.Cc, mapi.RecipCc)...)
	attachments, err := sendAttachments(req.Attachments)
	if err != nil {
		return nil, err
	}
	msg.Attachments = append(msg.Attachments, attachments...)
	return msg, nil
}

// setSendOptions stamps the compose options that only set a property when they
// leave the default. oxcmail.Export emits importance as the Importance header
// and sensitivity as the RFC 2156 Sensitivity header.
func setSendOptions(props *mapi.PropertyValues, req sendRequest) {
	switch req.Importance {
	case "high":
		props.Set(mapi.PrImportance, int32(mapi.ImportanceHigh))
	case "low":
		props.Set(mapi.PrImportance, int32(mapi.ImportanceLow))
	}
	switch req.Sensitivity {
	case "personal":
		props.Set(mapi.PrSensitivity, int32(mapi.SensitivityPersonal))
	case "private":
		props.Set(mapi.PrSensitivity, int32(mapi.SensitivityPrivate))
	case "confidential":
		props.Set(mapi.PrSensitivity, int32(mapi.SensitivityConfidential))
	}
	if req.RequestReadReceipt {
		props.Set(mapi.PrReadReceiptRequested, true)
	}
	if req.RequestDeliveryReceipt {
		props.Set(mapi.PrOriginatorDeliveryReportRequested, true)
	}
}

// sendAttachments builds the attachment bags for the composed message.
//
// A file that will not decode fails the whole send. The sender attached it on
// purpose, so skipping it delivers a message the sender believes carries an
// attachment it does not, and answers with success. Refuse instead and name the
// file, so the failure is visible where it can be corrected.
func sendAttachments(list []mailAttachment) ([]oxcmail.Attachment, error) {
	var out []oxcmail.Attachment
	for _, a := range list {
		data, err := decodeAttachment(a.Content)
		if err != nil {
			return nil, badAttachmentError{name: a.Filename}
		}
		var p mapi.PropertyValues
		p.Set(mapi.PrAttachMethod, int32(mapi.AttachByValue))
		p.Set(mapi.PrAttachDataBin, data)
		if a.ContentType != "" {
			p.Set(mapi.PrAttachMimeTag, a.ContentType)
		}
		if a.Filename != "" {
			p.Set(mapi.PrAttachLongFilename, a.Filename)
		}
		out = append(out, oxcmail.Attachment{Props: p})
	}
	return out, nil
}

// rcptBags builds the per-recipient MAPI property bags for a To/Cc field.
func rcptBags(addrs []string, rcptType int32) []mapi.PropertyValues {
	var bags []mapi.PropertyValues
	for _, a := range addrs {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		// No raw fallback: an unparseable string is not an address, and using it as
		// one is what lets a line break reach the header block. The handlers reject
		// such an entry up front, so nothing legitimate is dropped here.
		parsed, err := mail.ParseAddress(a)
		if err != nil {
			continue
		}
		name, addr := parsed.Name, parsed.Address
		var bag mapi.PropertyValues
		bag.Set(mapi.PrRecipientType, rcptType)
		bag.Set(mapi.PrAddrType, "SMTP")
		bag.Set(mapi.PrEmailAddress, addr)
		bag.Set(mapi.PrSmtpAddress, addr)
		if name != "" {
			bag.Set(mapi.PrDisplayName, name)
		}
		bags = append(bags, bag)
	}
	return bags
}

var tagRE = regexp.MustCompile(`<[^>]*>`)

// stripTags removes HTML tags for a crude text/plain alternative of an HTML body.
func stripTags(s string) string {
	return strings.TrimSpace(tagRE.ReplaceAllString(s, ""))
}

// toCRLF normalizes line endings to CRLF for the wire/store.
func toCRLF(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

// maxScheduleAhead caps how far in the future a message may be scheduled, so a
// send-later cannot become a permanent dead letter occupying storage for years.
const maxScheduleAhead = 365 * 24 * time.Hour

// scheduleOutbox files a built message in the Outbox with a deferred send time
// (RFC3339), marked unsent, so the release worker delivers it when due. The time
// must be in the future and no more than maxScheduleAhead out, bounding both a
// past (immediately-due) and an absurd far-future schedule.
func scheduleOutbox(st *objectstore.Store, raw []byte, sendAt string) error {
	when, err := time.Parse(time.RFC3339, sendAt)
	if err != nil {
		return err
	}
	now := time.Now()
	if !when.After(now) {
		return fmt.Errorf("scheduled send time must be in the future")
	}
	if when.After(now.Add(maxScheduleAhead)) {
		return fmt.Errorf("scheduled send time is too far in the future (max 1 year)")
	}
	info, err := st.AppendMessage(int64(mapi.PrivateFIDOutbox), raw, time.Now(), objectstore.FlagSeen)
	if err != nil {
		return err
	}
	return st.SetMessageProperties(info.ID, mapi.PropertyValues{
		{Tag: mapi.PrDeferredSendTime, Value: mapi.UnixToNTTime(when)},
		{Tag: mapi.PrMessageFlags, Value: int32(mapi.MsgFlagUnsent)},
	})
}

// randomHex returns a short random hex token for a Message-ID local part.
func randomHex() string {
	b := make([]byte, 12)
	// crypto/rand.Read is documented never to fail (it crashes the process
	// instead); an id must never be built from an unfilled buffer, so a failure
	// here stops rather than returning zeros.
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
