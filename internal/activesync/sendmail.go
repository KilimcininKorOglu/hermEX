package activesync

import (
	"bytes"
	"errors"
	"io"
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
	"hermex/internal/sendas"
	"hermex/internal/serve"
	"hermex/internal/wbxml"
)

// handleSendMail answers SendMail, SmartReply, and SmartForward. The device
// composes the complete message (the reply/forward already includes any quoted
// source), so all three reduce to: extract the MIME, deliver it to the
// recipients in its headers, and save a copy to Sent. Success is a bare HTTP 200
// with no body (MS-ASCMD). For a reply or forward, the source message is then
// marked replied/forwarded so the icon survives across devices.
func (s *Server) handleSendMail(w http.ResponseWriter, r *http.Request, sess *session) {
	body, err := serve.ReadBody(r.Body, maxBodyLimit())
	if err != nil {
		s.composeFail(w, r, sess, "sendmail.read.fail", err, statusInvalidContent)
		return
	}
	cm, err := extractComposeMail(body)
	if err != nil {
		s.composeFail(w, r, sess, "sendmail.parse.fail", err, parseStatus(err))
		return
	}
	if s.dispatchSmartForwardPrecheck(w, r, sess, cm) {
		return
	}
	s.deliverComposeMail(w, r, sess, cm)
}

func (s *Server) dispatchSmartForwardPrecheck(w http.ResponseWriter, r *http.Request, sess *session, cm composeMail) bool {
	if sess.req.cmd != "SmartForward" {
		return false
	}
	if cm.hasForwardees || cm.hasBody {
		s.handleCalendarForward(w, r, sess, cm)
		return true
	}
	if cm.instanceID != "" {
		if _, ok := parseInstanceIDTime(cm.instanceID); !ok {
			s.composeFail(w, r, sess, "sendmail.instance.invalid", errInvalidInstanceID, statusInvalidDateTime)
			return true
		}
	}
	return false
}

func (s *Server) deliverComposeMail(w http.ResponseWriter, r *http.Request, sess *session, cm composeMail) {
	recipients := recipientsOf(cm.mime)
	if len(recipients) == 0 {
		s.composeFail(w, r, sess, "sendmail.no-recipient", errNoRecipient, statusMessageHasNoRecipient)
		return
	}

	// The device composes the whole MIME, so the From header is client-controlled
	// and the DKIM signer keys on its domain. Authorize it against the caller the
	// same way every other send path does, and fail closed rather than relay a
	// DKIM-aligned message the caller may not send as. The status table has no
	// sender row; AccessDenied is its answer for a request the user may not make.
	if !s.authorizedFromReq(r, sess.user, cm.mime) {
		s.composeFail(w, r, sess, "sendmail.sender.denied", errUnauthorizedFrom, statusAccessDenied)
		return
	}

	// A reply or forward whose source is not in the mailbox, or whose original
	// cannot be added, is refused before anything leaves ([MS-ASCMD] 2.2.2: 150
	// ItemNotFound, 121 MessageReplyFailed).
	src, status, err := prepareSmartResponse(sess, &cm, r)
	if status != 0 {
		s.composeFail(w, r, sess, "sendmail.source.fail", err, status)
		return
	}
	if irmStatus, irmErr := s.enforceComposeIRM(sess, &cm, src, recipients); irmStatus != 0 {
		s.composeFail(w, r, sess, "sendmail.irm.denied", irmErr, irmStatus)
		return
	}

	// Deliver with Bcc stripped so recipients never see the blind list; the
	// saved copy keeps the full headers for the sender's record.
	_, keepOwnCopy, err := mta.SendAndRelay(s.accounts, s.Spool, sess.user, recipients, stripBcc(cm.mime), time.Now())
	if err != nil {
		s.composeFail(w, r, sess, "sendmail.delivery.fail", err, statusForIRMError(err))
		return
	}

	// The mailbox the message was sent in the name of may have filed the only copy.
	cm.saveToSent = cm.saveToSent && keepOwnCopy
	s.fileSentCopy(sess, cm, src)
	w.WriteHeader(http.StatusOK)
}

// replySource is the resolved source message of a SmartReply or SmartForward.
type replySource struct {
	fid     int64
	uid     uint32 // a mail item's IMAP uid
	objID   int64  // an object-store item's id (calendar, contact, task, note)
	forward bool
}

// errSourceNotFound is returned when a reply or forward names no message of the
// caller's own mailbox.
var errSourceNotFound = errors.New("reply/forward source not found")

// findSource resolves the message a SmartReply or SmartForward references, in
// the WBXML Source or the URL query, and confirms it exists in the caller's own
// mailbox. Resolving only against sess.mailbox keeps the reference scoped to the
// authenticated identity (OWASP A01). A plain SendMail has no source (nil).
func findSource(sess *session, cm composeMail, r *http.Request) (_ *replySource, err error) {
	forward := sess.req.cmd == "SmartForward"
	if !forward && sess.req.cmd != "SmartReply" {
		return nil, nil
	}
	folderID, itemID := resolveSource(cm, r)
	fid, err := strconv.ParseInt(folderID, 10, 64)
	if err != nil {
		return nil, errSourceNotFound
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}()
	src, err := locateSource(st, fid, itemID)
	if err != nil {
		return nil, err
	}
	src.forward = forward
	return src, nil
}

// locateSource finds the item a Sync handed the device under (folder, ServerId).
// A mail folder's ServerId is the item's IMAP uid; a calendar, contact, task or
// note folder's is the object id, which must lie in that folder.
func locateSource(st *objectstore.Store, fid int64, itemID string) (*replySource, error) {
	_, isObject, err := objectClassFor(st, fid)
	if err != nil {
		return nil, errSourceNotFound
	}
	if isObject {
		id, perr := strconv.ParseInt(itemID, 10, 64)
		if perr != nil {
			return nil, errSourceNotFound
		}
		if parent, ferr := st.MessageFolder(id); ferr != nil || parent != fid {
			return nil, errSourceNotFound
		}
		return &replySource{fid: fid, objID: id}, nil
	}
	uid, err := strconv.ParseUint(itemID, 10, 32)
	if err != nil {
		return nil, errSourceNotFound
	}
	if _, err := st.MessageByUID(fid, uint32(uid)); err != nil {
		return nil, errSourceNotFound
	}
	return &replySource{fid: fid, uid: uint32(uid)}, nil
}

// fileSentCopy saves the sent copy the device asked for and marks the source of a
// reply or forward, so the icon survives across devices. Both are best-effort: the
// message is already delivered, so a store that will not open is not a send
// failure.
func (s *Server) fileSentCopy(sess *session, cm composeMail, src *replySource) {
	if !cm.saveToSent && src == nil {
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.recordSwallowed(sess, "sent_copy.open", err)
		return
	}
	defer func() {
		if err := st.Close(); err != nil {
			s.recordSwallowed(sess, "sent_copy.close", err)
		}
	}()
	if cm.saveToSent {
		if info, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), cm.mime, time.Now(), objectstore.FlagSeen); err != nil {
			st.LogSwallowedError("activesync.sent-copy", err)
		} else {
			s.applyComposedIRMIfNeeded(st, info.ID, cm, sess.user)
		}
	}
	if src != nil {
		if err := markReplyForwardSource(st, *src); err != nil {
			st.LogSwallowedError("activesync.source-mark", err)
		}
	}
}

// recordSwallowed records a failure the send path absorbs because the message is
// already delivered, so the operator still sees it.
func (s *Server) recordSwallowed(sess *session, name string, err error) {
	s.Logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.ActiveSync,
		Name:      name,
		User:      sess.user,
		Fields:    logging.Fields{"error": err.Error()},
	})
}

// closeStore closes a mailbox store a request opened and records a failed close.
// The reply is already decided by then, so the failure goes to the operator's
// log rather than to the device.
func (s *Server) closeStore(user string, st *objectstore.Store) {
	if err := st.Close(); err != nil {
		s.Logger.Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.ActiveSync,
			Name:      "store.close.fail",
			User:      user,
			Fields:    logging.Fields{"error": err.Error()},
		})
	}
}

// ComposeMail failure statuses ([MS-ASCMD] 2.2.2 Common Status Codes). Every
// served protocol version is 14.0 or later, where a failure is an HTTP 200 whose
// body is the command element carrying this Status (2.2.3.177.14, .16).
const (
	statusInvalidContent        = 101
	statusInvalidWBXML          = 102
	statusInvalidXML            = 103
	statusInvalidDateTime       = 104
	statusMessageHasNoRecipient = 119
	statusMailSubmissionFailed  = 120
	statusMessageReplyFailed    = 121
	statusAccessDenied          = 130
	statusNotRecurring          = 146
	statusItemNotFound          = 150
	statusInvalidMimeBodyCombo  = 178
	statusInvalidSmartFwdParams = 179
)

var (
	errNoRecipient = errors.New("message has no recipient")
	errNoMIME      = errors.New("ComposeMail request carries no MIME element")
)

// parseStatus maps an extractComposeMail failure to its status: an empty body is
// invalid content, a request without the MIME element breaks the schema, and
// anything else is WBXML that did not decode.
func parseStatus(err error) int {
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF):
		return statusInvalidContent
	case errors.Is(err, errNoMIME):
		return statusInvalidXML
	}
	return statusInvalidWBXML
}

// composeRoot names the response element of the command being answered.
func composeRoot(cmd string) wbxml.Tag {
	switch cmd {
	case "SmartForward":
		return wbxml.CMSmartForward
	case "SmartReply":
		return wbxml.CMSmartReply
	}
	return wbxml.CMSendMail
}

// composeFail logs the full error and answers the device with the command element
// and a Status, never the error text.
func (s *Server) composeFail(w http.ResponseWriter, r *http.Request, sess *session, op string, err error, status int) {
	level := logging.LevelWarn
	if status == statusMailSubmissionFailed {
		level = logging.LevelError
	}
	s.Logger.Emit(logging.Event{
		Level:      level,
		Subsystem:  logging.ActiveSync,
		Name:       op,
		User:       sess.user,
		RemoteAddr: serve.ClientAddr(r),
		Err:        err.Error(),
	})
	writeWBXML(w, wbxml.Elem(composeRoot(sess.req.cmd), wbxml.Str(wbxml.CMStatus, strconv.Itoa(status))))
}

// errUnauthorizedFrom is returned when a SendMail message carries a From header
// the authenticated caller is not allowed to send as.
var errUnauthorizedFrom = errors.New("message From not authorized for caller")

// authorizedFrom reports whether the authenticated caller may put the message's
// From header on the wire. A message with no From field is allowed: it claims no
// identity and delivery keeps the caller as sender. A From that does not resolve
// to exactly one address is refused, because a list, a second field or text the
// parser cannot read can name an address this gate never checks. The one address
// is decided by internal/sendas, shared with the other surfaces that accept a
// client-chosen From, because a gate that drifts between them is a forgery waiting
// on whichever one drifted.
//
// The device composed the MIME itself, so the Sender header is already whatever it
// wrote: this decides the permission, not the headers.
func (s *Server) authorizedFromReq(r *http.Request, caller string, mime []byte) bool {
	from, claim := sendas.HeaderFrom(mime)
	switch claim {
	case sendas.FromAbsent:
		return true
	case sendas.FromOne:
		if strings.TrimSpace(from) == "" {
			return false
		}
		repr, snd, g := sendas.Resolve(s.accounts, caller, from)
		s.auditActiveSyncSendAs(r, caller, from, g)
		return g != sendas.GrantNone && repr != "" && snd != ""
	}
	return false
}

func (s *Server) auditActiveSyncSendAs(r *http.Request, caller, want string, g sendas.Grant) {
	if g == sendas.GrantOwn {
		return
	}
	action, outcome := "mailbox.send_as", directory.AuditOutcomeSuccess
	switch g {
	case sendas.GrantOnBehalf:
		action = "mailbox.send_on_behalf"
	case sendas.GrantNone:
		outcome = directory.AuditOutcomeDenied
	}
	ev := directory.AuditEvent{
		Source: directory.AuditSourceActiveSync, Category: "mailbox", Action: action, Outcome: outcome,
		Actor: caller, ActorType: directory.AuditActorDelegate, AuthMethod: "basic",
		TargetType: "mailbox", Target: want, DetailsJSON: `{"from":"` + strings.ReplaceAll(want, `"`, "") + `"}`,
	}
	if r != nil {
		ev.RemoteIP = serve.ClientAddr(r)
	}
	if recorded, err := directory.RecordScopedAudit(s.accounts, ev, want); err != nil && !recorded {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.ActiveSync, Name: "audit.fail", User: caller, Err: err.Error()})
	} else if err != nil {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.ActiveSync, Name: "audit.fail", User: caller, Err: err.Error()})
	}
}

// composeMail is a decoded ComposeMail request: the message MIME, whether to save
// a Sent copy, and the source-message identity a reply/forward references (all
// source fields empty for a plain SendMail).
type composeMail struct {
	mime          []byte
	saveToSent    bool
	replaceMime   bool // the device sent the whole message; add no original
	srcFolder     string
	srcItem       string
	srcLongID     string
	instanceID    string
	hasMIME       bool
	hasSaveInSent bool
	hasTemplateID bool
	templateID    string
	irmExpiresAt  time.Time
	hasForwardees bool
	forwardees    []forwardee
	hasBody       bool
	bodyNode      *wbxml.Node
}

// extractComposeMail decodes a ComposeMail request. EAS 14.x wraps the MIME in a
// WBXML envelope (carrying SaveInSentItems and, for a reply/forward, the Source);
// older clients POST raw MIME directly (detected by the absent WBXML version byte).
func extractComposeMail(body []byte) (composeMail, error) {
	if len(body) == 0 {
		return composeMail{}, io.ErrUnexpectedEOF
	}
	if body[0] != 0x03 { // not WBXML: legacy raw-MIME SendMail
		return composeMail{mime: body, saveToSent: true}, nil
	}
	root, err := wbxml.Unmarshal(body)
	if err != nil {
		return composeMail{}, err
	}
	cm := composeMail{
		saveToSent:    root.Child(wbxml.CMSaveInSentItems) != nil,
		hasSaveInSent: root.Child(wbxml.CMSaveInSentItems) != nil,
		replaceMime:   root.Child(wbxml.CMReplaceMime) != nil,
		hasTemplateID: root.Child(wbxml.RMTemplateID) != nil,
		templateID:    strings.TrimSpace(root.ChildText(wbxml.RMTemplateID)),
	}
	extractComposeSource(root, &cm)
	extractForwardFields(root, &cm)
	m := root.Child(wbxml.CMMIME)
	if m == nil {
		if root.Tag == wbxml.CMSmartForward && (cm.hasForwardees || cm.hasBody) {
			return cm, nil
		}
		return composeMail{}, errNoMIME
	}
	cm.hasMIME = true
	cm.mime = m.Opaque
	if cm.mime == nil {
		cm.mime = []byte(m.Text)
	}
	return cm, nil
}

func extractComposeSource(root *wbxml.Node, cm *composeMail) {
	if src := root.Child(wbxml.CMSource); src != nil {
		cm.srcFolder = src.ChildText(wbxml.CMFolderID)
		cm.srcItem = src.ChildText(wbxml.CMItemID)
		cm.srcLongID = src.ChildText(wbxml.CMLongId)
		cm.instanceID = src.ChildText(wbxml.CMInstanceID)
	}
	if cm.instanceID == "" {
		cm.instanceID = root.ChildText(wbxml.CMInstanceID)
	}
}

func extractForwardFields(root *wbxml.Node, cm *composeMail) {
	if bn := root.Child(wbxml.ABBody); bn != nil {
		cm.hasBody = true
		cm.bodyNode = bn
	}
	fn := root.Child(wbxml.CMForwardees)
	if fn == nil {
		return
	}
	cm.hasForwardees = true
	for _, ch := range fn.Children {
		if ch.Tag == wbxml.CMForwardee {
			cm.forwardees = append(cm.forwardees, forwardee{
				name:  ch.ChildText(wbxml.CMName),
				email: ch.ChildText(wbxml.CMEmail),
			})
		}
	}
}

// resolveSource resolves the source message a reply/forward references, mirroring
// the reference precedence: the WBXML envelope's Source, then the URL query
// (ItemId/CollectionId, the only carrier for a legacy raw-MIME reply), and finally
// a LongId, which overrides both by splitting into folder and item on the colon
// the Search/Find result render joins them with.
func resolveSource(cm composeMail, r *http.Request) (folderID, itemID string) {
	folderID, itemID = cm.srcFolder, cm.srcItem
	q := r.URL.Query()
	if itemID == "" {
		itemID = q.Get("ItemId")
	}
	if folderID == "" {
		folderID = q.Get("CollectionId")
	}
	if cm.srcLongID != "" {
		if f, i, ok := strings.Cut(cm.srcLongID, ":"); ok {
			folderID, itemID = f, i
		}
	}
	return folderID, itemID
}

// markReplyForwardSource stamps the reply/forward verb on the source message so a
// client renders the replied/forwarded icon (PidTagLastVerbExecuted, MS-OXOMSG). A
// reply also sets the \Answered IMAP flag, the marker IMAP and webmail surface,
// merged into the current flags so the read state survives (SetMessageFlags
// rewrites the whole mask). Best-effort: a source removed since findSource is
// skipped, never failing a send whose mail already left.
func markReplyForwardSource(st *objectstore.Store, src replySource) error {
	verb := mapi.NoteVerbReplyToSender
	if src.forward {
		verb = mapi.NoteVerbForward
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrLastVerbExecuted, verb)
	props.Set(mapi.PrLastVerbExecutionTime, mapi.UnixToNTTime(time.Now()))
	if src.objID != 0 {
		// An object-store item has no IMAP flags; the verb is its whole mark.
		return st.ModifyMessageProperties(src.objID, props)
	}
	info, err := st.MessageByUID(src.fid, src.uid)
	if err != nil {
		return err
	}
	if err := st.ModifyMessageProperties(info.ID, props); err != nil {
		return err
	}
	if !src.forward {
		return st.SetMessageFlags(src.fid, src.uid, info.Flags|objectstore.FlagAnswered)
	}
	return nil
}

// recipientsOf collects the To, Cc, and Bcc addresses from a message's headers.
func recipientsOf(raw []byte) []string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	var out []string
	for _, field := range []string{"To", "Cc", "Bcc"} {
		list, err := msg.Header.AddressList(field)
		if err != nil {
			continue
		}
		for _, a := range list {
			out = append(out, a.Address)
		}
	}
	return out
}

// stripBcc removes the Bcc header field, including any folded continuation
// lines, from a message's header block. It leaves the body untouched. A message
// without a body (RFC 5322 3.5) has no empty line, so all of it is header.
func stripBcc(raw []byte) []byte {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx < 0 {
		idx = bytes.Index(raw, []byte("\n\n"))
	}
	header, body := raw, []byte(nil)
	if idx >= 0 {
		header, body = raw[:idx], raw[idx:]
	}
	var kept [][]byte
	skipping := false
	for line := range bytes.SplitSeq(header, []byte("\n")) {
		trimmed := bytes.TrimRight(line, "\r")
		folded := len(trimmed) > 0 && (trimmed[0] == ' ' || trimmed[0] == '\t')
		if skipping {
			if folded {
				continue
			}
			skipping = false
		}
		if isBccField(trimmed) {
			skipping = true
			continue
		}
		kept = append(kept, line)
	}
	return append(bytes.Join(kept, []byte("\n")), body...)
}

// isBccField reports whether a header line begins the Bcc field: the name up to
// the colon, without the whitespace the obsolete syntax of RFC 5322 4.5.3
// allows before it, is "Bcc" in any case. A continuation line is never a field.
func isBccField(line []byte) bool {
	if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
		return false
	}
	name, _, found := bytes.Cut(line, []byte(":"))
	return found && bytes.EqualFold(bytes.TrimRight(name, " \t"), []byte("Bcc"))
}
