package ews

import (
	"net/mail"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
)

func (s *Server) recallOptions() mta.RecallOptions {
	return mta.RecallOptions{
		Bridge:          s.Bridge,
		UseGlobalBridge: s.Bridge == nil,
		LogError: func(stage, addr string, err error) {
			if s.Logger == nil {
				return
			}
			s.Logger.Emit(logging.Event{
				Level: logging.LevelWarn, Subsystem: logging.EWS, Name: "recall." + stage + ".fail",
				User: addr, Err: err.Error(),
			})
		},
	}
}

func (s *Server) tryCreateItemRecall(st *objectstore.Store, m createMessage, msg *oxcmail.Message, representing string) (itemResponseMessage, bool) {
	class := firstNonEmptyStr(m.ItemClass, ewsStrProp(msg.Props, mapi.PrMessageClass))
	if !mta.IsRecallClass(class) {
		return itemResponseMessage{}, false
	}
	subject := firstNonEmptyStr(m.Subject, ewsStrProp(msg.Props, mapi.PrSubject))
	return s.executeEWSRecall(st, representing, subject, msg.Props, nil, recipientEmails(m)), true
}

func (s *Server) tryMimeRecall(st *objectstore.Store, sess *session, m createMessage, ext mapi.PropertyValues, raw []byte, mimeFrom string, mimeRecips []string) (itemResponseMessage, bool) {
	class := firstNonEmptyStr(m.ItemClass, ewsStrProp(ext, mapi.PrMessageClass))
	if !mta.IsRecallClass(class) {
		return itemResponseMessage{}, false
	}
	candidate := firstNonEmptyStr(strings.TrimSpace(m.From.Mailbox.EmailAddress), strings.TrimSpace(mimeFrom))
	representing, sender, ok := s.resolveSender(sess.user, candidate)
	if !ok {
		return itemError("ErrorSendAsDenied"), true
	}
	if representing == "" {
		representing = sender
	}
	subject := firstNonEmptyStr(m.Subject, mimeHeaderSubject(raw))
	recips := mergeRecipients(mimeRecips, recipientEmails(m))
	return s.executeEWSRecall(st, representing, subject, ext, raw, recips), true
}

func (s *Server) trySendItemRecall(st *objectstore.Store, sess *session, id oxews.ItemID) (itemResponseMessage, bool) {
	msg, err := st.OpenMessage(id.MessageID)
	if err != nil {
		return itemError("ErrorItemNotFound"), true
	}
	if !mta.IsRecallClass(ewsStrProp(msg.Props, mapi.PrMessageClass)) {
		return itemResponseMessage{}, false
	}
	if !s.stampDraftSender(&msg.Props, sess.user) {
		return itemError("ErrorSendAsDenied"), true
	}
	recips := collectDraftRecallRecipients(msg.Recipients)
	representing := firstNonEmptyStr(ewsStrProp(msg.Props, mapi.PrSentRepresentingSmtpAddress), sess.user)
	subject := ewsStrProp(msg.Props, mapi.PrSubject)
	rm := s.executeEWSRecall(st, representing, subject, msg.Props, nil, recips)
	if rm.ResponseCode == "NoError" {
		if dErr := st.DeleteMessage(id.FolderID, id.UID); dErr != nil {
			return itemError("ErrorInternalServerError"), true
		}
	}
	return rm, true
}

func collectDraftRecallRecipients(bags []mapi.PropertyValues) []string {
	plainTo, richTo, wire := splitRecipients(bags)
	recips := append(plainTo, richTo...)
	if len(recips) > 0 {
		return recips
	}
	for _, bag := range wire {
		if addr := recipientSMTP(bag); addr != "" {
			recips = append(recips, addr)
		}
	}
	return recips
}

func (s *Server) executeEWSRecall(st *objectstore.Store, representing, subject string, props mapi.PropertyValues, raw []byte, recips []string) itemResponseMessage {
	targetID := mta.ExtractRecallTargetID(props, raw)
	if targetID == "" {
		return itemError("ErrorInvalidPropertySet")
	}
	if len(recips) == 0 {
		return itemError("ErrorInvalidRecipients")
	}
	results, recalled := mta.ExecuteRecall(s.accounts, representing, targetID, recips, s.recallOptions())
	if err := mta.BuildAndFileRecallReport(st, representing, subject, targetID, results, recalled, time.Now()); err != nil {
		st.LogSwallowedError("ews.recall.report", err)
	}
	return itemResponseMessage{ResponseClass: "Success", ResponseCode: "NoError", Items: &itemsWrap{}}
}

func mimeHeaderSubject(raw []byte) string {
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(msg.Header.Get("Subject"))
}

func firstNonEmptyStr(values ...string) string {
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
