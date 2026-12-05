package ews

import (
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/sendas"
)

func (s *Server) resolveSender(caller, want string) (representing, sender string, ok bool) {
	representing, sender, g := sendas.Resolve(s.accounts, caller, want)
	switch g {
	case sendas.GrantSendAs:
		s.recordEWSAudit(nil, caller, directory.AuditActorDelegate, "mailbox.send_as", directory.AuditOutcomeSuccess, representing, map[string]any{"from": want})
		return representing, sender, true
	case sendas.GrantOnBehalf:
		s.recordEWSAudit(nil, caller, directory.AuditActorDelegate, "mailbox.send_on_behalf", directory.AuditOutcomeSuccess, representing, map[string]any{"from": want})
		return representing, sender, true
	case sendas.GrantNone:
		s.recordEWSAudit(nil, caller, directory.AuditActorDelegate, "mailbox.send_as", directory.AuditOutcomeDenied, want, map[string]any{"from": want})
		return "", "", false
	default:
		return representing, sender, true
	}
}

// stampDraftSender authorizes the From a saved draft carries and rewrites the
// representing and sender identities the grant yields, so an on-behalf send names
// the caller in Sender whoever wrote the draft. It reports false when the caller
// holds no claim to that From.
func (s *Server) stampDraftSender(props *mapi.PropertyValues, caller string) bool {
	v, _ := props.Get(mapi.PrSentRepresentingSmtpAddress)
	want, _ := v.(string)
	representing, sender, ok := s.resolveSender(caller, want)
	if !ok {
		return false
	}
	props.Set(mapi.PrSentRepresentingSmtpAddress, representing)
	props.Set(mapi.PrSentRepresentingEmailAddress, representing)
	props.Set(mapi.PrSentRepresentingAddrType, "SMTP")
	props.Set(mapi.PrSenderSmtpAddress, sender)
	props.Set(mapi.PrSenderEmailAddress, sender)
	props.Set(mapi.PrSenderAddrType, "SMTP")
	return true
}
