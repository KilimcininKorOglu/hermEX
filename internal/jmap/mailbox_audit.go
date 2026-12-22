package jmap

import (
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

func (s *Server) auditJMAPMailboxAction(ctx *methodCtx, reqAcct, action string, details map[string]any) {
	if s == nil || ctx == nil {
		return
	}
	actor := ctx.caller.email
	actorType := directory.AuditActorOwner
	target := actor
	if reqAcct != "" && !strings.EqualFold(reqAcct, ctx.caller.accountID) {
		if acc, ok := ctx.caller.shared[reqAcct]; ok && !acc.isPersonal {
			actorType = directory.AuditActorDelegate
			target = acc.email
		}
	}
	ev := directory.AuditEvent{
		Source:     directory.AuditSourceJMAP,
		Category:   "mailbox",
		Action:     action,
		Outcome:    directory.AuditOutcomeSuccess,
		Actor:      actor,
		ActorType:  actorType,
		AuthMethod: "jmap",
		TargetType: "mailbox",
		Target:     target,
	}
	if _, err := directory.RecordMailboxAudit(s.accounts, ev, details, target); err != nil {
		s.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.JMAP, Name: "mailbox_audit.fail",
			User: actor, Err: err.Error(), Fields: logging.Fields{"action": action, "target": target},
		})
	}
}
