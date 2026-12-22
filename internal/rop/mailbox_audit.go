package rop

import (
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

func (s *Session) auditROPDelete(folder *object, count int) {
	if count <= 0 || folder == nil {
		return
	}
	s.auditROPMailboxAction(folder.store, directory.MailboxAuditActionDelete, map[string]any{
		"folder": strconv.FormatInt(folder.folderID, 10),
		"count":  count,
	})
}

func (s *Session) auditROPMoveCopy(src, dst *object, count int, move bool) {
	if count <= 0 || src == nil || dst == nil {
		return
	}
	op := "copy"
	if move {
		op = "move"
	}
	s.auditROPMailboxAction(src.store, directory.MailboxAuditActionMove, map[string]any{
		"folder":      strconv.FormatInt(src.folderID, 10),
		"destination": strconv.FormatInt(dst.folderID, 10),
		"count":       count,
		"op":          op,
	})
}

func (s *Session) auditROPMailboxAction(st *objectstore.Store, action string, details map[string]any) {
	if s == nil || s.accounts == nil || s.owner == "" || st == nil {
		return
	}
	actorType := directory.AuditActorOwner
	target := s.owner
	if delOwner := s.delegateOwners[st]; delOwner != "" && !strings.EqualFold(delOwner, s.owner) {
		actorType = directory.AuditActorDelegate
		target = delOwner
	}
	ev := directory.AuditEvent{
		Source:     directory.AuditSourceMAPI,
		Category:   "mailbox",
		Action:     action,
		Outcome:    directory.AuditOutcomeSuccess,
		Actor:      s.owner,
		ActorType:  actorType,
		AuthMethod: "mapi",
		TargetType: "mailbox",
		Target:     target,
	}
	if _, err := directory.RecordMailboxAudit(s.accounts, ev, details, target); err != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.MAPI, Name: "mailbox_audit.fail",
			User: s.owner, Err: err.Error(), Fields: logging.Fields{"action": action, "target": target},
		})
	}
}
