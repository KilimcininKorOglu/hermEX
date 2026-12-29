package webmailapi

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/oxcmail"
	"hermex/internal/sendas"
)

// TransactionalMailStore is the optional directory capability backing POST /api/v1/transactional/send.
type TransactionalMailStore interface {
	AuthenticateTransactionalKey(rawKey string) (directory.TransactionalKeyAuth, bool, error)
	ConsumeTransactionalKeyQuota(keyID int64, count int, now time.Time) (remaining int, allowed bool, err error)
	RefundTransactionalKeyQuota(keyID int64, count int, now time.Time) error
	LookupTransactionalIdempotency(keyID int64, idemKey string, now time.Time) (directory.TransactionalIdempotencyRecord, bool, error)
	SaveTransactionalIdempotency(keyID int64, idemKey, messageID string, recipientCount int, now time.Time) error
}

type transactionalSendRequest struct {
	From           string            `json:"from"`
	FromName       string            `json:"from_name"`
	To             []string          `json:"to"`
	Cc             []string          `json:"cc"`
	Bcc            []string          `json:"bcc"`
	ReplyTo        string            `json:"reply_to"`
	Subject        string            `json:"subject"`
	Text           string            `json:"text"`
	HTML           string            `json:"html"`
	Raw            string            `json:"raw"`
	Headers        map[string]string `json:"headers"`
	Attachments    []mailAttachment  `json:"attachments"`
	Priority       *int              `json:"priority"`
	IdempotencyKey string            `json:"idempotency_key"`
}

type transactionalSendResponse struct {
	OK               bool     `json:"ok"`
	MessageID        string   `json:"message_id"`
	Recipients       int      `json:"recipients"`
	RemainingHourly  int      `json:"remaining_hourly"`
	Unresolved       []string `json:"unresolved,omitempty"`
	IdempotentReplay bool     `json:"idempotent_replay,omitempty"`
}

type preparedTxMessage struct {
	envelopeFrom string
	recipients   []string
	raw          []byte
	messageID    string
	priority     int
	prioritySet  bool
	idemKey      string
}

var forbiddenTxHeaders = map[string]bool{
	"from":                       true,
	"sender":                     true,
	"return-path":                true,
	"received":                   true,
	"to":                         true,
	"cc":                         true,
	"bcc":                        true,
	"subject":                    true,
	"date":                       true,
	"message-id":                 true,
	"dkim-signature":             true,
	"authentication-results":     true,
	"arc-seal":                   true,
	"arc-message-signature":      true,
	"arc-authentication-results": true,
	"mime-version":               true,
	"content-type":               true,
	"content-transfer-encoding":  true,
}

func (s *Server) txMailStore() (TransactionalMailStore, bool) {
	if st, ok := s.accounts.(TransactionalMailStore); ok {
		return st, true
	}
	if st, ok := s.auth.(TransactionalMailStore); ok {
		return st, true
	}
	return nil, false
}

func extractTransactionalAPIKey(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if tok, ok := strings.CutPrefix(auth, "Bearer "); ok {
			return strings.TrimSpace(tok)
		}
		if tok, ok := strings.CutPrefix(auth, "bearer "); ok {
			return strings.TrimSpace(tok)
		}
		return ""
	}
	return strings.TrimSpace(r.Header.Get("X-API-Key"))
}

// handleTransactionalSend handles POST /api/v1/transactional/send using scoped
// hxtx_ API keys (never browser cookies) and accepts either structured JSON or
// raw RFC 5322 MIME payloads.
func (s *Server) handleTransactionalSend(w http.ResponseWriter, r *http.Request) {
	store, ok := s.txMailStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "transactional mail unavailable"})
		return
	}
	rawKey := extractTransactionalAPIKey(r)
	if !strings.HasPrefix(rawKey, directory.TransactionalKeyPrefix) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	auth, found, err := store.AuthenticateTransactionalKey(rawKey)
	if err != nil {
		logError("tx-key-auth", err, nil)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authentication unavailable"})
		return
	}
	if !found {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req transactionalSendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	prep, status, msg := s.prepareTransactionalMessage(auth, req, time.Now().UTC())
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	s.executeTransactionalSend(w, store, auth, prep, time.Now().UTC())
}

func (s *Server) executeTransactionalSend(w http.ResponseWriter, store TransactionalMailStore, auth directory.TransactionalKeyAuth, prep preparedTxMessage, now time.Time) {
	if prep.idemKey != "" {
		rec, hit, err := store.LookupTransactionalIdempotency(auth.ID, prep.idemKey, now)
		if err != nil {
			logError("tx-idem-lookup", err, logging.Fields{"key": auth.Prefix})
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "idempotency unavailable"})
			return
		}
		if hit {
			writeJSON(w, http.StatusAccepted, transactionalSendResponse{
				OK: true, MessageID: rec.MessageID, Recipients: rec.RecipientCount, IdempotentReplay: true,
			})
			return
		}
	}
	rem, allowed, err := store.ConsumeTransactionalKeyQuota(auth.ID, len(prep.recipients), now)
	if err != nil {
		logError("tx-quota-consume", err, logging.Fields{"key": auth.Prefix})
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "quota unavailable"})
		return
	}
	setTxRateHeaders(w, auth.HourlyQuota, rem, now)
	if !allowed {
		retryAfter := max(int(3600-(now.Unix()%3600)), 1)
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "hourly recipient quota exceeded"})
		return
	}
	unres, err := mta.SendTransactional(s.accounts, s.spool, prep.envelopeFrom, prep.recipients, prep.raw, now, mta.TransactionalSendOptions{
		Priority:    prep.priority,
		PrioritySet: prep.prioritySet,
	})
	if err != nil {
		s.handleTxSendError(w, store, auth, prep, err, now)
		return
	}
	if prep.idemKey != "" {
		if sErr := store.SaveTransactionalIdempotency(auth.ID, prep.idemKey, prep.messageID, len(prep.recipients), now); sErr != nil {
			logError("tx-idem-save", sErr, logging.Fields{"key": auth.Prefix})
		}
	}
	writeJSON(w, http.StatusAccepted, transactionalSendResponse{
		OK: true, MessageID: prep.messageID, Recipients: len(prep.recipients), RemainingHourly: rem, Unresolved: unres,
	})
}

func (s *Server) handleTxSendError(w http.ResponseWriter, store TransactionalMailStore, auth directory.TransactionalKeyAuth, prep preparedTxMessage, err error, now time.Time) {
	_, isDLP := errors.AsType[*mta.DLPBlockedError](err)
	if !errors.Is(err, mta.ErrVirusBlocked) && !isDLP && !errors.Is(err, mta.ErrArchiveBlocked) {
		if rErr := store.RefundTransactionalKeyQuota(auth.ID, len(prep.recipients), now); rErr != nil {
			logError("tx-quota-refund", rErr, logging.Fields{"key": auth.Prefix})
		}
	}
	writeSendDeliveryError(w, "tx-send", "txkey:"+auth.Prefix, err)
}

func setTxRateHeaders(w http.ResponseWriter, limit, rem int, now time.Time) {
	reset := ((now.Unix() / 3600) + 1) * 3600
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
	w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(max(rem, 0)))
	w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset, 10))
}

func (s *Server) prepareTransactionalMessage(auth directory.TransactionalKeyAuth, req transactionalSendRequest, now time.Time) (preparedTxMessage, int, string) {
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	if len(idemKey) > 128 || strings.ContainsAny(idemKey, "\r\n") {
		return preparedTxMessage{}, http.StatusBadRequest, "invalid idempotency_key"
	}
	prio, prioSet := auth.DefaultPriority, auth.DefaultPriority != 0
	if req.Priority != nil {
		if *req.Priority < -9 || *req.Priority > 9 {
			return preparedTxMessage{}, http.StatusBadRequest, "priority must be between -9 and 9"
		}
		prio, prioSet = *req.Priority, true
	}
	if strings.TrimSpace(req.Raw) != "" {
		return s.prepareRawTxMessage(auth, req, prio, prioSet, idemKey, now)
	}
	return s.prepareStructuredTxMessage(auth, req, prio, prioSet, idemKey, now)
}

func (s *Server) prepareRawTxMessage(auth directory.TransactionalKeyAuth, req transactionalSendRequest, prio int, prioSet bool, idemKey string, now time.Time) (preparedTxMessage, int, string) {
	if hasStructuredTxFields(req) {
		return preparedTxMessage{}, http.StatusBadRequest, "raw cannot be combined with structured message fields"
	}
	rawBytes := normalizeCRLF([]byte(req.Raw))
	hdrFrom, claim := sendas.HeaderFrom(rawBytes)
	if claim != sendas.FromOne {
		return preparedTxMessage{}, http.StatusBadRequest, "raw message must contain exactly one valid From header"
	}
	envFrom := strings.TrimSpace(req.From)
	if envFrom == "" {
		envFrom = hdrFrom
	}
	parsedEnv, err := mail.ParseAddress(envFrom)
	if err != nil {
		return preparedTxMessage{}, http.StatusBadRequest, "invalid from address"
	}
	if !auth.AllowsSender(parsedEnv.Address) || !auth.AllowsSender(hdrFrom) {
		return preparedTxMessage{}, http.StatusForbidden, "sender address is not allowed for this API key"
	}
	rcpts, msgID, status, msg := extractRawTxRecipientsAndID(rawBytes, req, s.hostname, now)
	if status != 0 {
		return preparedTxMessage{}, status, msg
	}
	cleaned, msgID := ensureTxMessageIDAndStripBcc(rawBytes, msgID)
	return preparedTxMessage{
		envelopeFrom: strings.ToLower(parsedEnv.Address),
		recipients:   rcpts,
		raw:          cleaned,
		messageID:    msgID,
		priority:     prio,
		prioritySet:  prioSet,
		idemKey:      idemKey,
	}, 0, ""
}

func hasStructuredTxFields(req transactionalSendRequest) bool {
	return req.FromName != "" || req.ReplyTo != "" || req.Subject != "" ||
		req.Text != "" || req.HTML != "" || len(req.Headers) > 0 || len(req.Attachments) > 0
}

func extractRawTxRecipientsAndID(raw []byte, req transactionalSendRequest, hostname string, now time.Time) ([]string, string, int, string) {
	hdr := readRawMIMEHeader(raw)
	if len(req.To)+len(req.Cc)+len(req.Bcc) > 0 {
		rcpts, ok := validTxRecipients(req.To, req.Cc, req.Bcc)
		if !ok {
			return nil, "", http.StatusBadRequest, "invalid or missing recipients"
		}
		return rcpts, resolveTxMsgID(hdr.Get("Message-ID"), hostname, now), 0, ""
	}
	var toList, ccList []string
	for _, field := range []string{"To", "Cc"} {
		for _, v := range hdr.Values(field) {
			parsed, err := mail.ParseAddressList(v)
			if err != nil {
				return nil, "", http.StatusBadRequest, "invalid recipient header in raw message"
			}
			for _, addr := range parsed {
				if field == "To" {
					toList = append(toList, addr.Address)
				} else {
					ccList = append(ccList, addr.Address)
				}
			}
		}
	}
	rcpts, ok := validTxRecipients(toList, ccList, nil)
	if !ok {
		return nil, "", http.StatusBadRequest, "at least one recipient is required"
	}
	return rcpts, resolveTxMsgID(hdr.Get("Message-ID"), hostname, now), 0, ""
}

func (s *Server) prepareStructuredTxMessage(auth directory.TransactionalKeyAuth, req transactionalSendRequest, prio int, prioSet bool, idemKey string, now time.Time) (preparedTxMessage, int, string) {
	parsedFrom, rcpts, replyTo, status, msg := validateStructuredTxFields(auth, req)
	if status != 0 {
		return preparedTxMessage{}, status, msg
	}
	fromName := strings.TrimSpace(req.FromName)
	if fromName == "" {
		fromName = parsedFrom.Name
	}
	raw, msgID, bErr := s.buildStructuredTxMIME(parsedFrom.Address, fromName, replyTo, req, now)
	if bErr != nil {
		return preparedTxMessage{}, http.StatusBadRequest, bErr.Error()
	}
	return preparedTxMessage{
		envelopeFrom: strings.ToLower(parsedFrom.Address),
		recipients:   rcpts,
		raw:          raw,
		messageID:    msgID,
		priority:     prio,
		prioritySet:  prioSet,
		idemKey:      idemKey,
	}, 0, ""
}

func validateStructuredTxFields(auth directory.TransactionalKeyAuth, req transactionalSendRequest) (*mail.Address, []string, string, int, string) {
	parsedFrom, err := mail.ParseAddress(strings.TrimSpace(req.From))
	if err != nil || strings.ContainsAny(req.From+req.FromName, "\r\n") {
		return nil, nil, "", http.StatusBadRequest, "valid from address is required"
	}
	if !auth.AllowsSender(parsedFrom.Address) {
		return nil, nil, "", http.StatusForbidden, "sender address is not allowed for this API key"
	}
	rcpts, ok := validTxRecipients(req.To, req.Cc, req.Bcc)
	if !ok {
		return nil, nil, "", http.StatusBadRequest, "invalid or missing recipients"
	}
	if strings.TrimSpace(req.Subject) == "" || strings.ContainsAny(req.Subject, "\r\n") {
		return nil, nil, "", http.StatusBadRequest, "valid subject is required"
	}
	if err := validateTxHeaders(req.Headers); err != nil {
		return nil, nil, "", http.StatusBadRequest, err.Error()
	}
	replyTo, okReply := validOptionalReplyTo(req.ReplyTo)
	if !okReply {
		return nil, nil, "", http.StatusBadRequest, "invalid reply_to address"
	}
	return parsedFrom, rcpts, replyTo, 0, ""
}

func validOptionalReplyTo(raw string) (string, bool) {
	replyTo := strings.TrimSpace(raw)
	if replyTo == "" {
		return "", true
	}
	if _, err := mail.ParseAddress(replyTo); err != nil || strings.ContainsAny(replyTo, "\r\n") {
		return "", false
	}
	return replyTo, true
}

func (s *Server) buildStructuredTxMIME(fromEmail, fromName, replyTo string, req transactionalSendRequest, now time.Time) ([]byte, string, error) {
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, "IPM.Note")
	props.Set(mapi.PrSubject, req.Subject)
	props.Set(mapi.PrSentRepresentingSmtpAddress, fromEmail)
	props.Set(mapi.PrSentRepresentingEmailAddress, fromEmail)
	props.Set(mapi.PrSentRepresentingAddrType, "SMTP")
	props.Set(mapi.PrSenderSmtpAddress, fromEmail)
	props.Set(mapi.PrSenderEmailAddress, fromEmail)
	props.Set(mapi.PrSenderAddrType, "SMTP")
	if fromName != "" {
		props.Set(mapi.PrSenderName, fromName)
		props.Set(mapi.PrSentRepresentingName, fromName)
	}
	msgID := newTxMessageID(s.hostname, now)
	props.Set(mapi.PrInternetMessageID, msgID)
	props.Set(mapi.PrClientSubmitTime, mapi.UnixToNTTime(now))
	if req.HTML != "" {
		props.Set(mapi.PrHTML, []byte(toCRLF(req.HTML)))
	}
	textBody := req.Text
	if textBody == "" && req.HTML != "" {
		textBody = stripTags(req.HTML)
	}
	props.Set(mapi.PrBody, toCRLF(textBody))

	msg := &oxcmail.Message{Props: props}
	msg.Recipients = append(rcptBags(req.To, mapi.RecipTo), rcptBags(req.Cc, mapi.RecipCc)...)
	atts, err := sendAttachments(req.Attachments)
	if err != nil {
		return nil, "", errors.New("could not read attachment")
	}
	msg.Attachments = append(msg.Attachments, atts...)
	raw, err := oxcmail.Export(msg, oxcmail.Options{})
	if err != nil {
		return nil, "", errors.New("could not build message")
	}
	raw = prependTxCustomHeaders(raw, replyTo, req.Headers)
	return raw, msgID, nil
}

func validateTxHeaders(hdrs map[string]string) error {
	if len(hdrs) > 32 {
		return errors.New("too many custom headers (max 32)")
	}
	for k, v := range hdrs {
		name := strings.TrimSpace(k)
		if name == "" || strings.ContainsAny(name, ": \t\r\n") || strings.ContainsAny(v, "\r\n") {
			return errors.New("invalid custom header")
		}
		low := strings.ToLower(name)
		if forbiddenTxHeaders[low] || strings.HasPrefix(low, "x-spam-") {
			return fmt.Errorf("header %q is reserved", name)
		}
	}
	return nil
}

func prependTxCustomHeaders(raw []byte, replyTo string, hdrs map[string]string) []byte {
	var prefix []byte
	if replyTo != "" {
		prefix = append(prefix, "Reply-To: "...)
		prefix = append(prefix, replyTo...)
		prefix = append(prefix, "\r\n"...)
	}
	for k, v := range hdrs {
		prefix = append(prefix, strings.TrimSpace(k)...)
		prefix = append(prefix, ": "...)
		prefix = append(prefix, strings.TrimSpace(v)...)
		prefix = append(prefix, "\r\n"...)
	}
	if len(prefix) == 0 {
		return raw
	}
	return append(prefix, raw...)
}

func validTxRecipients(to, cc, bcc []string) ([]string, bool) {
	if bad, found := firstUnusableAddress(to, cc, bcc); found && bad != "" {
		return nil, false
	}
	rcpts := collectRecipients(to, cc, bcc)
	return rcpts, len(rcpts) > 0
}

func normalizeCRLF(b []byte) []byte {
	norm := bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(norm, []byte("\n"), []byte("\r\n"))
}

func readRawMIMEHeader(raw []byte) textproto.MIMEHeader {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	hdrBytes := raw
	if idx >= 0 {
		hdrBytes = raw[:idx+4]
	}
	tp := textproto.NewReader(bufio.NewReader(bytes.NewReader(hdrBytes)))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil && len(hdr) == 0 {
		return textproto.MIMEHeader{}
	}
	return hdr
}

func resolveTxMsgID(existing, hostname string, now time.Time) string {
	trimmed := strings.TrimSpace(existing)
	if trimmed != "" && !strings.ContainsAny(trimmed, "\r\n") {
		return trimmed
	}
	return newTxMessageID(hostname, now)
}

func newTxMessageID(hostname string, now time.Time) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("<tx-%d@%s>", now.UnixNano(), txHost(hostname))
	}
	return fmt.Sprintf("<tx-%d-%s@%s>", now.UnixNano(), hex.EncodeToString(b[:]), txHost(hostname))
}

func txHost(hostname string) string {
	h := strings.TrimSpace(hostname)
	if h == "" {
		return "localhost"
	}
	return h
}

func ensureTxMessageIDAndStripBcc(raw []byte, msgID string) ([]byte, string) {
	sep := []byte("\r\n\r\n")
	idx := bytes.Index(raw, sep)
	head, body := raw, []byte(nil)
	if idx >= 0 {
		head, body = raw[:idx], raw[idx+len(sep):]
	}
	lines := strings.Split(string(head), "\r\n")
	kept := make([]string, 0, len(lines)+1)
	skipCont := false
	hasMsgID := false
	for _, ln := range lines {
		if skipCont && (strings.HasPrefix(ln, " ") || strings.HasPrefix(ln, "\t")) {
			continue
		}
		skipCont = false
		low := strings.ToLower(ln)
		if strings.HasPrefix(low, "bcc:") {
			skipCont = true
			continue
		}
		if strings.HasPrefix(low, "message-id:") {
			hasMsgID = true
		}
		kept = append(kept, ln)
	}
	if !hasMsgID {
		kept = append([]string{"Message-ID: " + msgID}, kept...)
	}
	out := make([]byte, 0, len(raw)+len(msgID)+16)
	out = append(out, strings.Join(kept, "\r\n")...)
	out = append(out, sep...)
	out = append(out, body...)
	return out, msgID
}
