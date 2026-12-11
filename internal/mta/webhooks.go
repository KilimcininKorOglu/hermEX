package mta

import (
	"bytes"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
)

// WebhookEmitter is optionally implemented by account directories (such as *directory.SQLDirectory)
// to persist event-driven mail webhooks without failing delivery on errors.
type WebhookEmitter interface {
	EmitWebhookEvent(ev directory.WebhookEvent)
}

type webhookDomainScoper interface {
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
}

// EmitWebhookEvent resolves domain scope best-effort and delivers ev to accounts if it implements WebhookEmitter.
func EmitWebhookEvent(accounts directory.Accounts, ev directory.WebhookEvent) {
	if accounts == nil {
		return
	}
	emitter, ok := accounts.(WebhookEmitter)
	if !ok {
		return
	}
	if ev.DomainID == 0 && ev.DomainName != "" {
		if scoper, hasScope := accounts.(webhookDomainScoper); hasScope {
			if domID, orgID, found, err := scoper.DomainScope(ev.DomainName); err == nil && found && orgID >= 0 {
				ev.DomainID = domID
			}
		}
	}
	emitter.EmitWebhookEvent(ev)
}

func extractWebhookMsgMeta(raw []byte) (subject, msgID string) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", ""
	}
	return strings.TrimSpace(msg.Header.Get("Subject")), strings.TrimSpace(msg.Header.Get("Message-ID"))
}

func emitInboundDeliveryWebhook(accounts directory.Accounts, from, rcptAddr string, raw []byte, folder int64, received time.Time) {
	if _, ok := accounts.(WebhookEmitter); !ok {
		return
	}
	subj, msgID := extractWebhookMsgMeta(raw)
	dom := domainPart(rcptAddr)
	EmitWebhookEvent(accounts, directory.WebhookEvent{
		EventType:  directory.WebhookEventMailDeliveredInbound,
		DomainName: dom,
		Actor:      rcptAddr,
		Subject:    subj,
		OccurredAt: received.Unix(),
		Data: map[string]any{
			"mail_from":   from,
			"recipient":   rcptAddr,
			"folder_id":   folder,
			"size_bytes":  len(raw),
			"message_id":  msgID,
			"null_sender": from == "",
		},
	})
	if folder == int64(mapi.PrivateFIDJunk) {
		EmitWebhookEvent(accounts, directory.WebhookEvent{
			EventType:  directory.WebhookEventQuarantineSpamHeld,
			DomainName: dom,
			Actor:      from,
			Subject:    subj,
			OccurredAt: received.Unix(),
			Data: map[string]any{
				"mail_from":  from,
				"recipient":  rcptAddr,
				"size_bytes": len(raw),
				"message_id": msgID,
			},
		})
	}
}

func emitRuleBounceWebhook(accounts directory.Accounts, owner, envelopeFrom, reason string, received time.Time) {
	EmitWebhookEvent(accounts, directory.WebhookEvent{
		EventType:  directory.WebhookEventMailBounced,
		DomainName: domainPart(owner),
		Actor:      owner,
		OccurredAt: received.Unix(),
		Data: map[string]any{
			"mail_from": envelopeFrom,
			"recipient": owner,
			"reason":    reason,
			"source":    "inbox_rule",
		},
	})
}
