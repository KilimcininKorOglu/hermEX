package imap

import (
	"net"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

func (c *conn) auditMailboxAction(action string, details map[string]any) {
	if c == nil || c.srv == nil || c.selPublic || c.selRemotePub {
		return
	}
	acct := c.imapAuditAccount()
	if acct == nil {
		return
	}
	actorType, target := c.imapAuditIdentity()
	ev := directory.AuditEvent{
		Source:     directory.AuditSourceIMAP,
		Category:   "mailbox",
		Action:     action,
		Outcome:    directory.AuditOutcomeSuccess,
		Actor:      c.user,
		ActorType:  actorType,
		AuthMethod: "imap",
		RemoteIP:   imapRemoteIP(c.nc),
		TargetType: "mailbox",
		Target:     target,
	}
	if _, err := directory.RecordMailboxAudit(acct, ev, details, target); err != nil {
		c.srv.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.IMAP, Name: "mailbox_audit.fail",
			User: c.user, Err: err.Error(), Fields: logging.Fields{"action": action, "target": target},
		})
	}
}

func (c *conn) imapAuditAccount() any {
	if c.srv.Accounts != nil {
		return c.srv.Accounts
	}
	return c.srv.Auth
}

func (c *conn) imapAuditIdentity() (string, string) {
	if c.selShared && c.selSharedOwner != "" {
		return directory.AuditActorDelegate, c.selSharedOwner
	}
	return directory.AuditActorOwner, c.user
}

func imapRemoteIP(nc net.Conn) string {
	if nc == nil || nc.RemoteAddr() == nil {
		return ""
	}
	raw := nc.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return host
	}
	return raw
}
