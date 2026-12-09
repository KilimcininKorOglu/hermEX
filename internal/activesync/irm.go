package activesync

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/wbxml"
)

// IRMProvider supplies global IRM activation status and template definitions.
// directory.SQLDirectory satisfies this interface.
type IRMProvider interface {
	GetIRMSettings() (directory.IRMSettings, bool, error)
	ListEnabledIRMTemplates() ([]directory.IRMTemplate, error)
	GetIRMTemplateByUUID(uuid string) (directory.IRMTemplate, bool, error)
}

func appendMessageRMLicense(rc mailRender, data *wbxml.Node, msgID int64) {
	tplUUID := messageIRMTemplateID(rc.st, msgID)
	if tplUUID == "" {
		return
	}
	cfg, found, err := rc.irm.GetIRMSettings()
	if err != nil || !found || !cfg.Enabled {
		return
	}
	tpl, ok, err := rc.irm.GetIRMTemplateByUUID(tplUUID)
	if err != nil || !ok || !tpl.Enabled {
		return
	}
	sender := readMessageSenderAddr(rc, msgID)
	data.Children = append(data.Children, buildRMLicenseNode(tpl, sender, rc.user))
}

func readMessageSenderAddr(rc mailRender, msgID int64) string {
	pv, err := rc.st.GetMessageProperties(msgID, mapi.PrSenderSmtpAddress, mapi.PrSentRepresentingSmtpAddress)
	if err != nil {
		return rc.user
	}
	if addr := stringProp(pv, mapi.PrSentRepresentingSmtpAddress); addr != "" {
		return addr
	}
	if addr := stringProp(pv, mapi.PrSenderSmtpAddress); addr != "" {
		return addr
	}
	return rc.user
}

func buildRMLicenseNode(tpl directory.IRMTemplate, ownerAddr, viewerAddr string) *wbxml.Node {
	isOwner := strings.EqualFold(strings.TrimSpace(ownerAddr), strings.TrimSpace(viewerAddr)) && viewerAddr != ""
	expiry := "9999-12-30T23:59:59.000Z"
	if tpl.ContentExpiryDays > 0 {
		base := tpl.CreatedAt
		if base <= 0 {
			base = time.Now().Unix()
		}
		expiry = formatEASISO(time.Unix(base, 0).AddDate(0, 0, tpl.ContentExpiryDays))
	}
	return wbxml.Elem(wbxml.RMRightsManagementLicense,
		wbxml.Str(wbxml.RMEditAllowed, boolStr(tpl.EditAllowed)),
		wbxml.Str(wbxml.RMReplyAllowed, boolStr(tpl.ReplyAllowed)),
		wbxml.Str(wbxml.RMReplyAllAllowed, boolStr(tpl.ReplyAllAllowed)),
		wbxml.Str(wbxml.RMForwardAllowed, boolStr(tpl.ForwardAllowed)),
		wbxml.Str(wbxml.RMModifyRecipientsAllowed, boolStr(tpl.ModifyRecipientsAllowed)),
		wbxml.Str(wbxml.RMExtractAllowed, boolStr(tpl.ExtractAllowed)),
		wbxml.Str(wbxml.RMPrintAllowed, boolStr(tpl.PrintAllowed)),
		wbxml.Str(wbxml.RMExportAllowed, boolStr(tpl.ExportAllowed)),
		wbxml.Str(wbxml.RMProgrammaticAccessAllowed, boolStr(tpl.ProgrammaticAccessAllowed)),
		wbxml.Str(wbxml.RMOwner, boolStr(isOwner)),
		wbxml.Str(wbxml.RMContentExpiryDate, expiry),
		wbxml.Str(wbxml.RMTemplateID, tpl.TemplateUUID),
		wbxml.Str(wbxml.RMTemplateName, tpl.Name),
		wbxml.Str(wbxml.RMTemplateDescription, tpl.Description),
		wbxml.Str(wbxml.RMContentOwner, ownerAddr),
	)
}
