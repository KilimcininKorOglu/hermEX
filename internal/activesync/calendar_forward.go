package activesync

import (
	"errors"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
	"hermex/internal/wbxml"
)

type forwardee struct {
	name  string
	email string
}

var (
	errInvalidForwardCombo  = errors.New("forward combines incompatible MIME and Forwardees/Body fields")
	errInvalidForwardParams = errors.New("forward requires valid Forwardees")
	errInvalidInstanceID    = errors.New("forward InstanceId is not a valid date-time")
	errForwardNotCalendar   = errors.New("forward source is not a calendar item")
	errForwardNotRecurring  = errors.New("forward InstanceId targets a non-recurring item")
	errForwardProtoVersion  = errors.New("calendar forward requires ActiveSync 16.0 or newer")
)

func (s *Server) handleCalendarForward(w http.ResponseWriter, r *http.Request, sess *session, cm composeMail) {
	if status, err := validateCalendarForwardReq(sess.protocol, cm); status != 0 {
		s.composeFail(w, r, sess, "calendar_forward.invalid", err, status)
		return
	}
	src, err := findSource(sess, cm, r)
	if err != nil {
		stCode := statusMailSubmissionFailed
		if errors.Is(err, errSourceNotFound) {
			stCode = statusItemNotFound
		}
		s.composeFail(w, r, sess, "calendar_forward.source", err, stCode)
		return
	}
	status, err := s.executeCalendarForward(sess, cm, src)
	if status != 0 {
		s.composeFail(w, r, sess, "calendar_forward.exec", err, status)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func validateCalendarForwardReq(protocol string, cm composeMail) (int, error) {
	if protocol < "16.0" {
		return statusInvalidXML, errForwardProtoVersion
	}
	if hasIncompatibleForwardField(cm) {
		return statusInvalidMimeBodyCombo, errInvalidForwardCombo
	}
	if !validateForwardees(cm) {
		return statusInvalidSmartFwdParams, errInvalidForwardParams
	}
	if cm.instanceID != "" {
		if _, ok := parseInstanceIDTime(cm.instanceID); !ok {
			return statusInvalidDateTime, errInvalidInstanceID
		}
	}
	return 0, nil
}

func hasIncompatibleForwardField(cm composeMail) bool {
	return cm.hasMIME || cm.hasSaveInSent || cm.replaceMime || cm.hasTemplateID
}

func validateForwardees(cm composeMail) bool {
	if !cm.hasForwardees || len(cm.forwardees) == 0 {
		return false
	}
	for _, f := range cm.forwardees {
		if !validForwardeeEmail(f.email) {
			return false
		}
	}
	return true
}

func validForwardeeEmail(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return false
	}
	addr, err := mail.ParseAddress(trimmed)
	return err == nil && addr.Address != "" && strings.Contains(addr.Address, "@")
}

func parseInstanceIDTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, easContactDate, "20060102T150405Z"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func (s *Server) executeCalendarForward(sess *session, cm composeMail, src *replySource) (int, error) {
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		return statusMailSubmissionFailed, err
	}
	defer s.closeStore(sess.user, st)

	msgID, orig, status, err := openForwardSource(st, src)
	if status != 0 {
		return status, err
	}
	ical, status, err := buildForwardICal(st, orig, cm.instanceID)
	if status != 0 {
		return status, err
	}
	raw, recipients, err := buildForwardMessage(st, sess.user, orig, msgID, ical, cm)
	if err != nil {
		return statusMailSubmissionFailed, err
	}
	_, keepOwnCopy, err := mta.SendAndRelay(s.accounts, s.Spool, sess.user, recipients, stripBcc(raw), time.Now())
	if err != nil {
		return statusMailSubmissionFailed, err
	}
	finishCalendarForward(st, src, raw, keepOwnCopy)
	s.notifyOrganizerOfForward(sess, orig, cm.forwardees)
	return 0, nil
}

func openForwardSource(st *objectstore.Store, src *replySource) (int64, *oxcmail.Message, int, error) {
	msgID := src.objID
	if msgID == 0 {
		info, err := st.MessageByUID(src.fid, src.uid)
		if err != nil {
			return 0, nil, statusItemNotFound, err
		}
		msgID = info.ID
	}
	orig, err := st.OpenMessage(msgID)
	if err != nil {
		return 0, nil, statusItemNotFound, err
	}
	if !isCalendarMessageClass(orig.Props) {
		return 0, nil, statusMessageReplyFailed, errForwardNotCalendar
	}
	return msgID, orig, 0, nil
}

func finishCalendarForward(st *objectstore.Store, src *replySource, raw []byte, keepOwnCopy bool) {
	if keepOwnCopy {
		if _, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), raw, time.Now().UTC(), objectstore.FlagSeen); err != nil {
			st.LogSwallowedError("activesync.cal-fwd-sent-copy", err)
		}
	}
	if err := markReplyForwardSource(st, *src); err != nil {
		st.LogSwallowedError("activesync.cal-fwd-mark", err)
	}
}

func isCalendarMessageClass(props mapi.PropertyValues) bool {
	cls := strings.ToLower(stringProp(props, mapi.PrMessageClass))
	return strings.HasPrefix(cls, "ipm.appointment") || strings.HasPrefix(cls, "ipm.schedule.meeting")
}

func buildForwardICal(st *objectstore.Store, orig *oxcmail.Message, instanceID string) ([]byte, int, error) {
	if instanceID != "" {
		at, ok := parseInstanceIDTime(instanceID)
		if !ok {
			return nil, statusInvalidDateTime, errInvalidInstanceID
		}
		stored, hasOrig := bytesProp(orig.Props, mapi.PrIcalOriginal)
		if !hasOrig || len(stored) == 0 {
			return nil, statusNotRecurring, errForwardNotRecurring
		}
		inst, ok := oxcical.InstanceBody(stored, at, "REQUEST", oxcical.Sequence(stored, &at))
		if !ok {
			return nil, statusNotRecurring, errForwardNotRecurring
		}
		return inst, 0, nil
	}
	exported, err := oxcical.Export(orig, oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		return nil, statusMessageReplyFailed, err
	}
	if withMethod, ok := oxcical.WithMethod(exported, "REQUEST"); ok {
		return withMethod, 0, nil
	}
	return exported, 0, nil
}

func buildForwardMessage(st *objectstore.Store, sender string, orig *oxcmail.Message, msgID int64, ical []byte, cm composeMail) ([]byte, []string, error) {
	subj := forwardSubject(stringProp(orig.Props, mapi.PrSubject))
	fwd := &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrSenderName, Value: sender},
			{Tag: mapi.PrSenderSmtpAddress, Value: sender},
			{Tag: mapi.PrSentRepresentingName, Value: sender},
			{Tag: mapi.PrSentRepresentingSmtpAddress, Value: sender},
			{Tag: mapi.PrMessageClass, Value: "IPM.Schedule.Meeting.Request"},
			{Tag: mapi.PrSubject, Value: subj},
			{Tag: mapi.PrNormalizedSubject, Value: subj},
		},
	}
	recipients := make([]string, 0, len(cm.forwardees))
	for _, f := range cm.forwardees {
		addr := strings.TrimSpace(f.email)
		name := strings.TrimSpace(f.name)
		if name == "" {
			name = addr
		}
		fwd.Recipients = append(fwd.Recipients, mapi.PropertyValues{
			{Tag: mapi.PrDisplayName, Value: name},
			{Tag: mapi.PrSmtpAddress, Value: addr},
			{Tag: mapi.PrRecipientType, Value: int32(mapi.RecipTo)},
		})
		recipients = append(recipients, addr)
	}
	applyForwardBody(fwd, orig, cm.bodyNode)
	appendCalendarForwardAttachments(st, fwd, msgID)
	raw, err := oxcmail.Export(fwd, oxcmail.Options{
		CalendarBody:   ical,
		CalendarMethod: "REQUEST",
	})
	if err != nil {
		return nil, nil, err
	}
	return raw, recipients, nil
}

func forwardSubject(subj string) string {
	lower := strings.ToLower(strings.TrimSpace(subj))
	if strings.HasPrefix(lower, "fw:") || strings.HasPrefix(lower, "fwd:") {
		return subj
	}
	if subj == "" {
		return "Fw:"
	}
	return "Fw: " + subj
}

func applyForwardBody(fwd, orig *oxcmail.Message, bodyNode *wbxml.Node) {
	origText := stringProp(orig.Props, mapi.PrBody)
	if bodyNode == nil {
		fwd.Props.Set(mapi.PrBody, origText)
		return
	}
	wrapper := wbxml.Elem(wbxml.ASData, bodyNode)
	userText := airSyncBody(wrapper)
	if bodyNode.ChildText(wbxml.ABType) == airSyncBodyHTML {
		htmlDoc := userText
		if origText != "" {
			htmlDoc += "<hr><pre>" + origText + "</pre>"
		}
		fwd.Props.Set(mapi.PrHTML, []byte(htmlDoc))
		return
	}
	if userText != "" && origText != "" {
		fwd.Props.Set(mapi.PrBody, userText+"\r\n\r\n"+origText)
		return
	}
	if userText != "" {
		fwd.Props.Set(mapi.PrBody, userText)
		return
	}
	fwd.Props.Set(mapi.PrBody, origText)
}

func appendCalendarForwardAttachments(st *objectstore.Store, fwd *oxcmail.Message, msgID int64) {
	items, err := st.ListCalendarAttachments(msgID)
	if err != nil {
		st.LogSwallowedError("activesync.cal-fwd-atts", err)
		return
	}
	for _, it := range items {
		_, data, del, found, ferr := st.FindManagedAttachment(it.ManagedID)
		if ferr != nil || !found || del {
			continue
		}
		ct := it.MimeType
		if ct == "" {
			ct = "application/octet-stream"
		}
		fwd.Attachments = append(fwd.Attachments, oxcmail.Attachment{
			Props: mapi.PropertyValues{
				{Tag: mapi.PrAttachFilename, Value: it.Filename},
				{Tag: mapi.PrAttachLongFilename, Value: it.Filename},
				{Tag: mapi.PrAttachMimeTag, Value: ct},
				{Tag: mapi.PrAttachMethod, Value: int32(mapi.AttachByValue)},
				{Tag: mapi.PrAttachDataBin, Value: data},
			},
		})
	}
}

func (s *Server) notifyOrganizerOfForward(sess *session, orig *oxcmail.Message, fws []forwardee) {
	organizer := meetingOrganizer(orig.Props)
	if organizer == "" || strings.EqualFold(organizer, sess.user) {
		return
	}
	addrs := make([]string, 0, len(fws))
	for _, f := range fws {
		addrs = append(addrs, f.email)
	}
	subj := "Meeting Forward Notification: " + stringProp(orig.Props, mapi.PrSubject)
	body := sess.user + " forwarded your meeting invitation to: " + strings.Join(addrs, ", ") + ".\r\n"
	note := &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrSenderName, Value: sess.user},
			{Tag: mapi.PrSenderSmtpAddress, Value: sess.user},
			{Tag: mapi.PrSentRepresentingName, Value: sess.user},
			{Tag: mapi.PrSentRepresentingSmtpAddress, Value: sess.user},
			{Tag: mapi.PrMessageClass, Value: "IPM.Note"},
			{Tag: mapi.PrSubject, Value: subj},
			{Tag: mapi.PrNormalizedSubject, Value: subj},
			{Tag: mapi.PrBody, Value: body},
		},
		Recipients: []mapi.PropertyValues{{
			{Tag: mapi.PrDisplayName, Value: organizer},
			{Tag: mapi.PrSmtpAddress, Value: organizer},
			{Tag: mapi.PrRecipientType, Value: int32(mapi.RecipTo)},
		}},
	}
	raw, err := oxcmail.Export(note, oxcmail.Options{})
	if err != nil {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.ActiveSync, Name: "cal_forward.notify_export", User: sess.user, Err: err.Error()})
		return
	}
	if _, _, err := mta.SendAndRelay(s.accounts, s.Spool, sess.user, []string{organizer}, raw, time.Now()); err != nil {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.ActiveSync, Name: "cal_forward.notify_send", User: sess.user, Err: err.Error(), Fields: logging.Fields{"count": strconv.Itoa(len(addrs))}})
	}
}
