package ews

import (
	"hermex/internal/directory"
	"hermex/internal/logging"
)

func (s *Server) auditEWSMailboxAction(sess *session, targetMailbox string, isOwn bool, action string, details map[string]any) {
	if s == nil || sess == nil {
		return
	}
	actor := sess.realUser
	actorType := directory.AuditActorOwner
	target := sess.user
	if sess.impersonating != "" {
		actorType = directory.AuditActorImpersonation
		target = sess.impersonating
	} else if !isOwn && targetMailbox != "" {
		actorType = directory.AuditActorDelegate
		target = targetMailbox
	}
	ev := directory.AuditEvent{
		Source:     directory.AuditSourceEWS,
		Category:   "mailbox",
		Action:     action,
		Outcome:    directory.AuditOutcomeSuccess,
		Actor:      actor,
		ActorType:  actorType,
		AuthMethod: "ews",
		TargetType: "mailbox",
		Target:     target,
	}
	if _, err := directory.RecordMailboxAudit(s.accounts, ev, details, target); err != nil {
		s.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.EWS, Name: "mailbox_audit.fail",
			User: actor, Err: err.Error(), Fields: logging.Fields{"action": action, "target": target},
		})
	}
}
