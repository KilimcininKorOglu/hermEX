package ews

import (
	"encoding/json"
	"net/http"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

func (s *Server) recordEWSAudit(r *http.Request, actor, actorType, action, outcome, target string, details map[string]any) {
	rawDetails := "{}"
	if len(details) > 0 {
		if b, err := json.Marshal(details); err == nil {
			rawDetails = string(b)
		}
	}
	ev := directory.AuditEvent{
		Source: directory.AuditSourceEWS, Category: "mailbox", Action: action, Outcome: outcome,
		Actor: actor, ActorType: actorType, AuthMethod: "basic",
		TargetType: "mailbox", Target: target, DetailsJSON: rawDetails,
	}
	if r != nil {
		ev.RemoteIP = serve.ClientAddr(r)
	}
	if recorded, err := directory.RecordScopedAudit(s.accounts, ev, target); err != nil && recorded {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.EWS, Name: "audit.fail", User: actor, Err: err.Error()})
	} else if err != nil {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.EWS, Name: "audit.fail", User: actor, Err: err.Error()})
	}
}

// impersonationTarget is the resolved intent of an ExchangeImpersonation header:
// the address to impersonate, or a flag that only an unsupported SID was supplied.
type impersonationTarget struct {
	addr  string
	isSID bool
}

// applyImpersonation gates and applies an ExchangeImpersonation header. It returns
// true to proceed (with sess swapped to the target on success) and false when it
// has already written a SOAP Fault. A nil target means no header was present.
func (s *Server) applyImpersonation(w http.ResponseWriter, r *http.Request, sess *session, imp *impersonationTarget) bool {
	if imp == nil {
		return true
	}
	if imp.isSID {
		s.recordEWSAudit(r, sess.realUser, directory.AuditActorImpersonation, "mailbox.impersonate", directory.AuditOutcomeDenied, "", map[string]any{"reason": "sid_unsupported"})
		writeSOAPFault(w, "ErrorImpersonationFailed", "ExchangeImpersonation: SID-based ConnectingSID is not supported")
		return false
	}
	if imp.addr == "" || s.isOwnMailbox(sess, imp.addr) {
		return true
	}
	targetPath, ok := s.accounts.Resolve(imp.addr)
	if !ok {
		s.recordEWSAudit(r, sess.realUser, directory.AuditActorImpersonation, "mailbox.impersonate", directory.AuditOutcomeDenied, imp.addr, map[string]any{"reason": "unknown_target"})
		writeSOAPFault(w, "ErrorImpersonateUserDenied", "ExchangeImpersonation: not permitted")
		return false
	}
	imper, hasCap := s.accounts.(directory.Impersonator)
	if !hasCap {
		s.recordEWSAudit(r, sess.realUser, directory.AuditActorImpersonation, "mailbox.impersonate", directory.AuditOutcomeDenied, imp.addr, map[string]any{"reason": "no_capability"})
		writeSOAPFault(w, "ErrorImpersonateUserDenied", "ExchangeImpersonation: not permitted")
		return false
	}
	allowed, err := imper.MayImpersonate(sess.realUser, imp.addr)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return false
	}
	if !allowed {
		s.recordEWSAudit(r, sess.realUser, directory.AuditActorImpersonation, "mailbox.impersonate", directory.AuditOutcomeDenied, imp.addr, map[string]any{"reason": "role_denied"})
		writeSOAPFault(w, "ErrorImpersonateUserDenied", "ExchangeImpersonation: not permitted")
		return false
	}
	sess.user = imp.addr
	sess.mailbox = targetPath
	sess.impersonating = imp.addr
	s.recordEWSAudit(r, sess.realUser, directory.AuditActorImpersonation, "mailbox.impersonate", directory.AuditOutcomeSuccess, imp.addr, nil)
	return true
}

// operationFields builds the audit fields for an operation event: the op name plus,
// when the request is impersonated, the target so the log shows the real principal
// (Event.User) acting as the target.
func operationFields(op string, sess *session) logging.Fields {
	f := logging.Fields{"op": op}
	if sess.impersonating != "" {
		f["impersonating"] = sess.impersonating
	}
	return f
}
