package rop

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/sendas"
)

func (s *Session) tryHandleRecallSubmit(out *ext.Push, st *objectstore.Store, nm *newMessageState, representing, sender string, ropID, hindex uint8, isTransport bool) bool {
	if !mta.IsRecallClass(stringProp(nm.props, mapi.PrMessageClass)) {
		return false
	}
	repr, ec := s.resolveRecallIdentity(nm.props, representing, sender)
	if ec != ecSuccess {
		writeErr(out, ropID, hindex, ec)
		return true
	}
	targetID := mta.ExtractRecallTargetID(nm.props, nil)
	if targetID == "" {
		writeErr(out, ropID, hindex, ecInvalidParam)
		return true
	}
	recips := collectRecallRecipients(nm.recipients)
	if len(recips) == 0 {
		writeErr(out, ropID, hindex, ecNotFound)
		return true
	}
	s.runROPRecallAndReport(st, nm, repr, targetID, recips)
	writeROPRecallOK(out, ropID, hindex, isTransport)
	return true
}

func (s *Session) resolveRecallIdentity(props mapi.PropertyValues, representing, sender string) (string, uint32) {
	if sender != "" {
		return representing, ecSuccess
	}
	want := strings.TrimSpace(stringProp(props, mapi.PrSentRepresentingSmtpAddress))
	if want == "" {
		return s.owner, ecSuccess
	}
	repr, snd, g := sendas.Resolve(s.accounts, s.owner, want)
	if g == sendas.GrantNone {
		s.recordROPAudit("mailbox.recall", directory.AuditOutcomeDenied, want, want)
		return "", ecAccessDenied
	}
	if repr == "" {
		return snd, ecSuccess
	}
	return repr, ecSuccess
}

func collectRecallRecipients(bags []mapi.PropertyValues) []string {
	out := make([]string, 0, len(bags))
	for _, bag := range bags {
		if addr := recipientSMTP(bag); addr != "" {
			out = append(out, addr)
		}
	}
	return out
}

func (s *Session) runROPRecallAndReport(st *objectstore.Store, nm *newMessageState, representing, targetID string, recips []string) {
	results, recalled := mta.ExecuteRecall(s.accounts, representing, targetID, recips, mta.RecallOptions{
		UseGlobalBridge: true,
		LogError: func(stage, addr string, err error) {
			s.logger.Emit(logging.Event{
				Level: logging.LevelWarn, Subsystem: logging.MAPI, Name: "recall." + stage + ".fail",
				User: addr, Err: err.Error(),
			})
		},
	})
	subj := stringProp(nm.props, mapi.PrSubject)
	if err := mta.BuildAndFileRecallReport(st, representing, subj, targetID, results, recalled, time.Now()); err != nil {
		s.logSubmitFollowUp(st, "recall.report.fail", nm.savedID, err)
	}
	if nm.saved && nm.savedID != 0 {
		if err := st.DeleteObject(nm.savedID); err != nil {
			s.logSubmitFollowUp(st, "recall.draft.delete.fail", nm.savedID, err)
		}
	}
	nm.saved = false
}

func writeROPRecallOK(out *ext.Push, ropID, hindex uint8, isTransport bool) {
	out.Uint8(ropID)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	if isTransport {
		out.Uint8(1)
	}
}
