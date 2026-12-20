package mta

import (
	"bytes"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// MobilePushEnqueuer is optionally implemented by account directories to enqueue
// mobile push wakeup notifications without affecting mail delivery outcomes.
type MobilePushEnqueuer interface {
	EnqueueMobilePushNotification(username, mailbox, sender, subject string, unread int, now int64) (int, error)
}

func enqueueMobilePushDelivery(accounts directory.Accounts, st *objectstore.Store, from, rcptAddr string, raw []byte, folder int64, received time.Time) {
	if folder != int64(mapi.PrivateFIDInbox) || accounts == nil {
		return
	}
	enq, ok := accounts.(MobilePushEnqueuer)
	if !ok {
		return
	}
	unread := 0
	if st != nil {
		if _, u, err := st.CountMessages(mapi.PrivateFIDInbox); err == nil {
			unread = u
		}
	}
	sender := strings.TrimSpace(from)
	subject := ""
	if msg, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
		if hFrom := strings.TrimSpace(msg.Header.Get("From")); hFrom != "" {
			sender = hFrom
		}
		subject = strings.TrimSpace(msg.Header.Get("Subject"))
	}
	if _, err := enq.EnqueueMobilePushNotification(rcptAddr, "INBOX", sender, subject, unread, received.Unix()); err != nil {
		logPassFailure("mobile-push-enqueue", rcptAddr, nil, err)
	}
}
