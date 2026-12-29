package objectstore

import (
	"strings"

	"hermex/internal/mapi"
)

const (
	// RecallStatusRecalled indicates an unread target copy was removed (or soft-deleted under hold).
	RecallStatusRecalled = "recalled"
	// RecallStatusRead indicates the target copy was already read and left untouched.
	RecallStatusRead = "read"
	// RecallStatusUnavailable indicates no matching copy was removed (missing, wrong sender, or error).
	RecallStatusUnavailable = "unavailable"
)

// RecallHooks supplies optional litigation-hold resolution and error reporting
// when executing an inbox recall against an open Store.
type RecallHooks struct {
	HoldCheck func() (bool, error)
	LogError  func(stage string, id int64, err error)
}

func (h RecallHooks) log(stage string, id int64, err error) {
	if h.LogError != nil && err != nil {
		h.LogError(stage, id, err)
	}
}

// RecallFromInbox removes an unread copy in Inbox matching both messageID and
// sender (case-insensitive trimmed equality). Already-read copies stay intact.
// When HoldCheck returns true the copy is soft-deleted into Recoverable Items;
// a HoldCheck error aborts without deleting and returns RecallStatusUnavailable.
func RecallFromInbox(st *Store, messageID, sender string, hooks RecallHooks) string {
	wantMsgID := strings.TrimSpace(messageID)
	wantSender := strings.TrimSpace(sender)
	if st == nil || wantMsgID == "" || wantSender == "" {
		return RecallStatusUnavailable
	}
	objs, err := st.ListFolderObjects(mapi.PrivateFIDInbox)
	if err != nil {
		hooks.log("list", 0, err)
		return RecallStatusUnavailable
	}
	for _, o := range objs {
		if !matchRecallObject(st, o.ID, wantMsgID, wantSender, hooks) {
			continue
		}
		return applyRecallToObject(st, o.ID, hooks)
	}
	return RecallStatusUnavailable
}

func applyRecallToObject(st *Store, id int64, hooks RecallHooks) string {
	preserve := false
	if hooks.HoldCheck != nil {
		held, err := hooks.HoldCheck()
		if err != nil {
			hooks.log("hold-check", id, err)
			return RecallStatusUnavailable
		}
		preserve = held
	}
	read, err := st.GetMessageReadState(id)
	if err != nil {
		hooks.log("read-state", id, err)
		return RecallStatusUnavailable
	}
	if read {
		return RecallStatusRead
	}
	var delErr error
	if preserve {
		delErr = st.SoftDeleteObject(id)
	} else {
		delErr = st.DeleteObject(id)
	}
	if delErr != nil {
		hooks.log("delete", id, delErr)
		return RecallStatusUnavailable
	}
	return RecallStatusRecalled
}

func matchRecallObject(st *Store, id int64, messageID, sender string, hooks RecallHooks) bool {
	props, err := st.GetMessageProperties(id, mapi.PrInternetMessageID,
		mapi.PrSentRepresentingSmtpAddress, mapi.PrSenderSmtpAddress,
		mapi.PrSentRepresentingEmailAddress, mapi.PrSenderEmailAddress)
	if err != nil {
		hooks.log("match", id, err)
		return false
	}
	gotMsgID := strings.TrimSpace(recallPropStr(props, mapi.PrInternetMessageID))
	if !strings.EqualFold(gotMsgID, messageID) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(recallSenderOf(props)), sender)
}

func recallPropStr(props mapi.PropertyValues, tag mapi.PropTag) string {
	for _, p := range props {
		if p.Tag == tag {
			if s, ok := p.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

func recallSenderOf(props mapi.PropertyValues) string {
	for _, tag := range []mapi.PropTag{
		mapi.PrSentRepresentingSmtpAddress, mapi.PrSenderSmtpAddress,
		mapi.PrSentRepresentingEmailAddress, mapi.PrSenderEmailAddress,
	} {
		if v := recallPropStr(props, tag); v != "" {
			return v
		}
	}
	return ""
}
