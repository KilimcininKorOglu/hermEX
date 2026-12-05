package webmailapi

import (
	"encoding/json"
	"net/http"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/sendas"
	"hermex/internal/serve"
)

func (s *Server) recordWebmailAudit(r *http.Request, sessionID, actor, actorType, action, outcome, target string, details map[string]any) {
	rawDetails := "{}"
	if len(details) > 0 {
		if b, err := json.Marshal(details); err == nil {
			rawDetails = string(b)
		}
	}
	ev := directory.AuditEvent{
		Source:      directory.AuditSourceWebmail,
		Category:    "mailbox",
		Action:      action,
		Outcome:     outcome,
		Actor:       actor,
		ActorType:   actorType,
		AuthMethod:  "webmail_cookie",
		SessionID:   sessionID,
		TargetType:  "mailbox",
		Target:      target,
		DetailsJSON: rawDetails,
	}
	if r != nil {
		ev.RemoteIP = serve.ClientAddr(r)
	}
	if recorded, err := directory.RecordScopedAudit(s.accounts, ev, target); err != nil && !recorded {
		logError("audit-record", err, logging.Fields{"action": action, "target": target})
	} else if err != nil {
		logError("audit-record", err, logging.Fields{"action": action, "target": target})
	}
}

func sharedAccessAction(r *http.Request) string {
	if r == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return "mailbox.delegate_read"
	}
	return "mailbox.delegate_write"
}

func (s *Server) resolveSenderAudit(r *http.Request, c sessionClaims, want string) (representing, sender string, ok bool) {
	representing, sender, g := sendas.Resolve(s.accounts, c.Email, want)
	switch g {
	case sendas.GrantSendAs:
		s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorDelegate, "mailbox.send_as", directory.AuditOutcomeSuccess, representing, map[string]any{"from": want})
		return representing, sender, true
	case sendas.GrantOnBehalf:
		s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorDelegate, "mailbox.send_on_behalf", directory.AuditOutcomeSuccess, representing, map[string]any{"from": want})
		return representing, sender, true
	case sendas.GrantNone:
		s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorDelegate, "mailbox.send_as", directory.AuditOutcomeDenied, want, map[string]any{"from": want})
		return "", "", false
	default:
		return representing, sender, true
	}
}

func (s *Server) allowRawSender(r *http.Request, c sessionClaims, want string) bool {
	reprAddr, sndAddr, allowed := s.resolveSenderAudit(r, c, want)
	return allowed && (reprAddr != "" || sndAddr != "")
}
