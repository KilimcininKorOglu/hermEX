package activesync

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

// IRMProvider supplies global IRM activation status and template definitions.
// directory.SQLDirectory satisfies this interface.
type IRMProvider interface {
	GetIRMSettings() (directory.IRMSettings, bool, error)
	ListEnabledIRMTemplates() ([]directory.IRMTemplate, error)
	GetIRMTemplateByUUID(uuid string) (directory.IRMTemplate, bool, error)
}

const (
	statusIRMDisabled        = 168
	statusInvalidIRMTemplate = 171
	statusIRMProhibited      = 172
)

func appendMessageRMLicense(rc mailRender, data *wbxml.Node, msgID int64) {
	lic, ok := irm.ResolveMessageLicense(rc.irm, rc.st, msgID, nil, rc.user, time.Now())
	if !ok {
		return
	}
	data.Children = append(data.Children, buildRMLicenseFromEffective(lic))
}

func buildRMLicenseFromEffective(lic irm.License) *wbxml.Node {
	expiry := "9999-12-30T23:59:59.000Z"
	if lic.ContentExpiryDate != "" {
		if t, err := time.Parse(time.RFC3339, lic.ContentExpiryDate); err == nil {
			expiry = formatEASISO(t)
		}
	}
	return wbxml.Elem(wbxml.RMRightsManagementLicense,
		wbxml.Str(wbxml.RMEditAllowed, boolStr(lic.EditAllowed)),
		wbxml.Str(wbxml.RMReplyAllowed, boolStr(lic.ReplyAllowed)),
		wbxml.Str(wbxml.RMReplyAllAllowed, boolStr(lic.ReplyAllAllowed)),
		wbxml.Str(wbxml.RMForwardAllowed, boolStr(lic.ForwardAllowed)),
		wbxml.Str(wbxml.RMModifyRecipientsAllowed, boolStr(lic.ModifyRecipientsAllowed)),
		wbxml.Str(wbxml.RMExtractAllowed, boolStr(lic.ExtractAllowed)),
		wbxml.Str(wbxml.RMPrintAllowed, boolStr(lic.PrintAllowed)),
		wbxml.Str(wbxml.RMExportAllowed, boolStr(lic.ExportAllowed)),
		wbxml.Str(wbxml.RMProgrammaticAccessAllowed, boolStr(lic.ProgrammaticAccessAllowed)),
		wbxml.Str(wbxml.RMOwner, boolStr(lic.IsOwner)),
		wbxml.Str(wbxml.RMContentExpiryDate, expiry),
		wbxml.Str(wbxml.RMTemplateID, lic.TemplateID),
		wbxml.Str(wbxml.RMTemplateName, lic.TemplateName),
		wbxml.Str(wbxml.RMTemplateDescription, lic.TemplateDescription),
		wbxml.Str(wbxml.RMContentOwner, lic.ContentOwner),
	)
}

func (s *Server) enforceComposeIRM(sess *session, cm *composeMail, src *replySource, recipients []string) (int, error) {
	if src != nil {
		if status, err := s.enforceSourceIRM(sess, cm, src, recipients); status != 0 {
			return status, err
		}
	}
	if cm.templateID == "" {
		cm.mime = irm.StripClientIRMHeaders(cm.mime)
		return 0, nil
	}
	_, tpl, err := irm.ResolveEnabledTemplate(s.IRM, cm.templateID)
	if err != nil {
		if err == irm.ErrIRMDisabled {
			return statusIRMDisabled, err
		}
		return statusInvalidIRMTemplate, err
	}
	cm.irmExpiresAt = irm.ComputeExpiry(tpl, time.Now())
	cm.mime = irm.StampMIMEHeaders(cm.mime, tpl, sess.user, cm.irmExpiresAt)
	return 0, nil
}

func (s *Server) enforceSourceIRM(sess *session, cm *composeMail, src *replySource, recipients []string) (int, error) {
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		return 0, nil
	}
	defer s.closeStore(sess.user, st)
	msgID := src.objID
	if msgID == 0 {
		info, ierr := st.MessageByUID(src.fid, src.uid)
		if ierr != nil {
			return 0, nil
		}
		msgID = info.ID
	}
	raw, rerr := st.GetMessageRaw(src.fid, src.uid)
	if rerr != nil {
		raw = nil
	}
	lic, ok := irm.ResolveMessageLicense(s.IRM, st, msgID, raw, sess.user, time.Now())
	if !ok {
		return 0, nil
	}
	origSender, origRcpts := readSourceEnvelope(st, msgID, raw)
	if err := irm.CheckResponseRecipients(lic, src.forward, origSender, origRcpts, recipients); err != nil {
		return statusIRMProhibited, err
	}
	if cm.templateID == "" && !lic.ExportAllowed && !lic.IsOwner {
		cm.templateID = lic.TemplateID
	}
	return 0, nil
}

func readSourceEnvelope(st *objectstore.Store, msgID int64, raw []byte) (string, []string) {
	sender := ""
	pv, err := st.GetMessageProperties(msgID, mapi.PrSenderSmtpAddress, mapi.PrSentRepresentingSmtpAddress)
	if err == nil {
		sender = stringProp(pv, mapi.PrSentRepresentingSmtpAddress)
		if sender == "" {
			sender = stringProp(pv, mapi.PrSenderSmtpAddress)
		}
	}
	if len(raw) > 0 {
		return sender, recipientsOf(raw)
	}
	return sender, nil
}

func canRemoveMessageIRM(prov IRMProvider, st *objectstore.Store, msgID int64, viewer string) bool {
	if prov == nil {
		return true
	}
	lic, ok := irm.ResolveMessageLicense(prov, st, msgID, nil, viewer, time.Now())
	if !ok {
		return true
	}
	return irm.CheckAction(lic, irm.ActionRemoveProtection) == nil
}

func statusForIRMError(err error) int {
	switch err {
	case irm.ErrIRMDisabled:
		return statusIRMDisabled
	case irm.ErrIRMInvalidTemplate:
		return statusInvalidIRMTemplate
	case irm.ErrIRMProhibited, irm.ErrIRMExpired, irm.ErrIRMExternalBlocked:
		return statusIRMProhibited
	default:
		return statusMailSubmissionFailed
	}
}

func (s *Server) applyComposedIRMIfNeeded(st *objectstore.Store, msgID int64, cm composeMail, owner string) {
	if strings.TrimSpace(cm.templateID) == "" || msgID <= 0 {
		return
	}
	if err := irm.SetMessageIRM(st, msgID, irm.Metadata{
		TemplateUUID: cm.templateID,
		Owner:        owner,
		ExpiresAt:    cm.irmExpiresAt,
	}); err != nil {
		st.LogSwallowedError("activesync.irm-stamp", err)
	}
}
