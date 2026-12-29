package webmailapi

import (
	"net/http"
	"strings"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
)

type recallResult = mta.RecallResult

// handleRecall retracts a message the caller sent. For each local recipient the
// caller's copy is deleted from their inbox if still unread (status "recalled"),
// left untouched if already read ("read"); external or non-local recipients are
// reported "unavailable". Only the message's own author may recall it: the id must
// resolve to a message in the mailbox the request names (the caller's own, or a
// shared one with write access) whose author is that mailbox, so a recipient cannot
// recall a message addressed to them (403).
func (s *Server) handleRecall(w http.ResponseWriter, r *http.Request) {
	mb, fid, uid, ok := s.locateMailbox(w, r, r.URL.Query().Get("id"), accessWrite)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	st := mb.st
	m, err := st.MessageByUID(fid, uid)
	if err != nil {
		// Not a message in the caller's mailbox: they did not send it.
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you can only recall messages you sent"})
		return
	}
	msg, err := st.OpenMessage(m.ID)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you can only recall messages you sent"})
		return
	}
	// Authorization: the message's author must be the mailbox it is recalled from
	// (the caller, or the shared mailbox a delegate sent it as), so a recipient
	// holding their own copy of the message still cannot recall it.
	sender := senderOf(msg.Props)
	if sender == "" || !strings.EqualFold(sender, mb.identity()) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you can only recall messages you sent"})
		return
	}
	messageID := propStr(msg.Props, mapi.PrInternetMessageID)
	recips := recipientAddrs(msg.Recipients)
	results, recalled := mta.ExecuteRecall(s.accounts, sender, messageID, recips, s.recallOptions())
	writeJSON(w, http.StatusOK, map[string]any{"recalled": recalled, "total": len(recips), "results": results})
}

func (s *Server) recallOptions() mta.RecallOptions {
	return mta.RecallOptions{
		Bridge:    s.Bridge,
		HoldCheck: s.isHoldActive,
		LogError: func(stage, addr string, lErr error) {
			logError("recall-"+stage, lErr, logging.Fields{"recipient": addr})
		},
	}
}

func (s *Server) recallFromRecipient(addr, messageID, sender string) string {
	results, count := mta.ExecuteRecall(s.accounts, sender, messageID, []string{addr}, s.recallOptions())
	if count == 0 && len(results) == 0 {
		return "unavailable"
	}
	return results[0].Status
}

// recipientAddrs returns the distinct SMTP recipient addresses of a message.
func recipientAddrs(recips []mapi.PropertyValues) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range recips {
		addr := firstNonEmpty(r, mapi.PrSmtpAddress, mapi.PrEmailAddress)
		if addr == "" {
			continue
		}
		key := strings.ToLower(addr)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, addr)
	}
	return out
}

// senderOf returns a message's author address, preferring the sent-representing
// identity (the From header per MS-OXCMAIL) over the sender, in SMTP then legacy form.
func senderOf(pv mapi.PropertyValues) string {
	return firstNonEmpty(pv,
		mapi.PrSentRepresentingSmtpAddress, mapi.PrSenderSmtpAddress,
		mapi.PrSentRepresentingEmailAddress, mapi.PrSenderEmailAddress)
}

// firstNonEmpty returns the first non-empty string property among the given tags.
func firstNonEmpty(pv mapi.PropertyValues, tags ...mapi.PropTag) string {
	for _, tag := range tags {
		if v := propStr(pv, tag); v != "" {
			return v
		}
	}
	return ""
}
