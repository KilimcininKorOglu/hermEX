package webmailapi

import (
	"context"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type recallResult struct {
	Recipient string `json:"recipient"`
	Status    string `json:"status"` // recalled | read | unavailable
}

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
	results := make([]recallResult, 0, len(recips))
	recalled := 0
	if messageID != "" {
		for _, addr := range recips {
			status := s.recallFromRecipient(addr, messageID, sender)
			if status == "recalled" {
				recalled++
			}
			results = append(results, recallResult{Recipient: addr, Status: status})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"recalled": recalled, "total": len(recips), "results": results})
}

// recallFromRecipient removes a local recipient's unread copy of the message and
// reports the outcome. The copy is matched by internet message id in the recipient's
// inbox AND confirmed to carry the original sender before deletion, so a recall can
// never delete an unrelated message that happens to share a message id.
func (s *Server) recallFromRecipient(addr, messageID, sender string) string {
	path, ok := s.accounts.Resolve(addr)
	if !ok {
		return "unavailable" // external or unknown recipient: out of our reach
	}
	// A recipient in another organization is outside the sender's reach, as a
	// recall in Exchange works inside the organization only.
	reach, err := directory.MayReach(s.accounts, sender, addr)
	if err != nil {
		logError("recall-reach", err, logging.Fields{"recipient": addr})
	}
	if err != nil || !reach {
		return "unavailable"
	}
	if nodeID, remote := s.remoteUserNode(addr); remote {
		status, rErr := s.Bridge.RecallMessage(context.Background(), nodeID, podbridge.RecallReq{
			Target: addr, MessageID: messageID, Sender: sender,
		})
		if rErr != nil {
			logError("recall-remote", rErr, logging.Fields{"recipient": addr, "node_id": nodeID})
			return "unavailable"
		}
		return status
	}
	return s.localRecallFromRecipient(path, addr, messageID, sender)
}

func (s *Server) localRecallFromRecipient(path, addr, messageID, sender string) string {
	rst, ok := openOtherMailbox(path, "recall-open", addr)
	if !ok {
		return "unavailable"
	}
	defer closeStore(rst)
	objs, err := rst.ListFolderObjects(mapi.PrivateFIDInbox)
	if err != nil {
		logError("recall-list", err, logging.Fields{"recipient": addr})
		return "unavailable"
	}
	for _, o := range objs {
		if !isRecallTarget(rst, o.ID, messageID, sender) {
			continue
		}
		held, hErr := s.isHoldActive(addr, rst.Dir())
		if hErr != nil {
			logError("recall-hold-check", hErr, logging.Fields{"recipient": addr, "id": o.ID})
			return "unavailable"
		}
		return recallCopy(rst, o.ID, held)
	}
	return "unavailable"
}

// isRecallTarget reports whether one stored object is the copy being recalled:
// it carries the original message id AND, as defence in depth, was written by
// the original author.
func isRecallTarget(rst *objectstore.Store, id int64, messageID, sender string) bool {
	props, err := rst.GetMessageProperties(id, mapi.PrInternetMessageID,
		mapi.PrSentRepresentingSmtpAddress, mapi.PrSenderSmtpAddress,
		mapi.PrSentRepresentingEmailAddress, mapi.PrSenderEmailAddress)
	if err != nil {
		logError("recall-match", err, logging.Fields{"store": rst.Dir(), "id": id})
		return false
	}
	if !strings.EqualFold(propStr(props, mapi.PrInternetMessageID), messageID) {
		return false
	}
	return strings.EqualFold(senderOf(props), sender)
}

// recallCopy removes an unread copy: soft-deleting to Recoverable Items when
// preserve is set (litigation hold active), or hard-deleting otherwise.
func recallCopy(rst *objectstore.Store, id int64, preserve bool) string {
	read, err := rst.GetMessageReadState(id)
	if err != nil {
		logError("recall-read-state", err, logging.Fields{"store": rst.Dir(), "id": id})
		return "unavailable"
	}
	if read {
		return "read" // already seen: too late to recall
	}
	var delErr error
	if preserve {
		delErr = rst.SoftDeleteObject(id)
	} else {
		delErr = rst.DeleteObject(id)
	}
	if delErr != nil {
		logError("recall-delete", delErr, logging.Fields{"store": rst.Dir(), "id": id})
		return "unavailable"
	}
	return "recalled"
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
