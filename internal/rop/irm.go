package rop

import (
	"slices"
	"strings"
	"time"

	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// SetIRMProvider installs an explicit IRM provider on the ROP session.
// When unset, the session falls back to s.accounts when it implements irm.Provider.
func (s *Session) SetIRMProvider(p irm.Provider) {
	s.mu.Lock()
	s.irmProvider = p
	s.mu.Unlock()
}

func (s *Session) resolveIRMProvider() irm.Provider {
	if s.irmProvider != nil {
		return s.irmProvider
	}
	if p, ok := s.accounts.(irm.Provider); ok {
		return p
	}
	return nil
}

func (s *Session) viewerEmail(st *objectstore.Store) string {
	if caller, ok := s.delegateCallers[st]; ok && caller != "" {
		return caller
	}
	return s.owner
}

func (s *Session) checkMessageIRMAction(obj *object, action irm.Action) uint32 {
	if obj == nil || obj.kind != kindMessage || obj.store == nil || obj.messageID <= 0 {
		return ecSuccess
	}
	prov := s.resolveIRMProvider()
	if prov == nil {
		return ecSuccess
	}
	lic, ok := irm.ResolveMessageLicense(prov, obj.store, obj.messageID, nil, s.viewerEmail(obj.store), time.Now())
	if !ok {
		return ecSuccess
	}
	if err := irm.CheckAction(lic, action); err != nil {
		return ecAccessDenied
	}
	return ecSuccess
}

func (s *Session) appendSynthesizedDRMLicense(obj *object, cols []mapi.PropTag, props mapi.PropertyValues) mapi.PropertyValues {
	lic, ok := s.resolveMessageDRMLicense(obj)
	if !ok {
		return props
	}
	ids, err := obj.store.GetNamedPropIDs(true, []mapi.PropertyName{irm.PropNameRightsManagementLicense})
	if err != nil || len(ids) == 0 || ids[0] == 0 {
		return props
	}
	drmTag := mapi.MakeTag(ids[0], mapi.PtMvBinary)
	if len(cols) > 0 && !slices.Contains(cols, drmTag) {
		return props
	}
	encoded, err := irm.EncodeUseLicenseProperty(lic)
	if err != nil {
		return props
	}
	out := append(mapi.PropertyValues(nil), props...)
	out.Set(drmTag, encoded)
	return out
}

func (s *Session) resolveMessageDRMLicense(obj *object) (irm.License, bool) {
	if obj == nil || obj.kind != kindMessage || obj.store == nil || obj.messageID <= 0 {
		return irm.License{}, false
	}
	prov := s.resolveIRMProvider()
	if prov == nil {
		return irm.License{}, false
	}
	return irm.ResolveMessageLicense(prov, obj.store, obj.messageID, nil, s.viewerEmail(obj.store), time.Now())
}

func (s *Session) enforceSubmitIRM(st *objectstore.Store, nm *newMessageState, props *mapi.PropertyValues, plainTo, richTo []string) error {
	prov := s.resolveIRMProvider()
	if prov == nil {
		return nil
	}
	inheritedTpl, err := s.checkReferencedIRM(st, prov, *props, append(slices.Clone(plainTo), richTo...))
	if err != nil {
		return err
	}
	tplID := readDraftIRMTemplateID(st, nm.savedID, *props)
	if tplID == "" {
		tplID = inheritedTpl
	}
	if tplID == "" {
		return nil
	}
	cfg, tpl, err := irm.ResolveEnabledTemplate(prov, tplID)
	if err != nil {
		return err
	}
	if cfg.ExternalPolicy == "block_external" && s.hasExternalRecipient(append(slices.Clone(plainTo), richTo...)) {
		return irm.ErrIRMExternalBlocked
	}
	exp := irm.ComputeExpiry(tpl, time.Now())
	if err := stampIRMPropsInBag(st, props, tpl.TemplateUUID, s.owner, exp); err != nil {
		return err
	}
	return irm.SetMessageIRM(st, nm.savedID, irm.Metadata{
		TemplateUUID: tpl.TemplateUUID,
		Owner:        s.owner,
		ExpiresAt:    exp,
	})
}

func stampIRMPropsInBag(st *objectstore.Store, props *mapi.PropertyValues, tplUUID, owner string, exp time.Time) error {
	names := []mapi.PropertyName{irm.PropNameTemplateID, irm.PropNameContentOwner, irm.PropNameContentExpiry}
	ids, err := st.GetNamedPropIDs(true, names)
	if err != nil || len(ids) < 3 {
		return err
	}
	props.Set(mapi.MakeTag(ids[0], mapi.PtUnicode), strings.TrimSpace(tplUUID))
	props.Set(mapi.MakeTag(ids[1], mapi.PtUnicode), strings.TrimSpace(owner))
	expStr := ""
	if !exp.IsZero() {
		expStr = exp.UTC().Format(time.RFC3339)
	}
	props.Set(mapi.MakeTag(ids[2], mapi.PtUnicode), expStr)
	return nil
}

func (s *Session) checkReferencedIRM(st *objectstore.Store, prov irm.Provider, props mapi.PropertyValues, newRcpts []string) (string, error) {
	refID := stringPropVal(props, mapi.PrInReplyToID)
	if refID == "" {
		return "", nil
	}
	subj := strings.ToLower(strings.TrimSpace(stringPropVal(props, mapi.PrSubject)))
	isForward := strings.HasPrefix(subj, "fw:") || strings.HasPrefix(subj, "fwd:") || strings.HasPrefix(subj, "ilet:")
	srcID, found := findMessageByInternetID(st, refID)
	if !found {
		return "", nil
	}
	lic, ok := irm.ResolveMessageLicense(prov, st, srcID, nil, s.viewerEmail(st), time.Now())
	if !ok {
		return "", nil
	}
	origSender, origRcpts := readROPSourceEnvelope(st, srcID)
	if err := irm.CheckResponseRecipients(lic, isForward, origSender, origRcpts, newRcpts); err != nil {
		return "", err
	}
	if !lic.ExportAllowed && !lic.IsOwner {
		return lic.TemplateID, nil
	}
	return "", nil
}

func findMessageByInternetID(st *objectstore.Store, msgID string) (int64, bool) {
	clean := strings.TrimSpace(msgID)
	if clean == "" {
		return 0, false
	}
	folders := []int64{int64(mapi.PrivateFIDInbox), int64(mapi.PrivateFIDSentItems)}
	for _, fid := range folders {
		list, err := st.ListMessages(fid)
		if err != nil {
			continue
		}
		for i := range list {
			pv, perr := st.GetMessageProperties(list[i].ID, mapi.PrInternetMessageID)
			if perr == nil && strings.EqualFold(strings.TrimSpace(stringPropVal(pv, mapi.PrInternetMessageID)), clean) {
				return list[i].ID, true
			}
		}
	}
	return 0, false
}

func readROPSourceEnvelope(st *objectstore.Store, srcID int64) (string, []string) {
	sender := ""
	pv, err := st.GetMessageProperties(srcID, mapi.PrSentRepresentingSmtpAddress, mapi.PrSenderSmtpAddress)
	if err == nil {
		sender = stringPropVal(pv, mapi.PrSentRepresentingSmtpAddress)
		if sender == "" {
			sender = stringPropVal(pv, mapi.PrSenderSmtpAddress)
		}
	}
	var rcpts []string
	msg, err := st.OpenMessage(srcID)
	if err == nil {
		for i := range msg.Recipients {
			if addr := recipientSMTP(msg.Recipients[i]); addr != "" {
				rcpts = append(rcpts, addr)
			}
		}
	}
	return sender, rcpts
}

func readDraftIRMTemplateID(st *objectstore.Store, savedID int64, props mapi.PropertyValues) string {
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{irm.PropNameTemplateID})
	if err == nil && len(ids) > 0 && ids[0] != 0 {
		if s := stringPropVal(props, mapi.MakeTag(ids[0], mapi.PtUnicode)); s != "" {
			return s
		}
	}
	return irm.ReadMessageIRM(st, savedID).TemplateUUID
}

type domainChecker interface {
	HasDomain(domain string) bool
}

func (s *Session) hasExternalRecipient(rcpts []string) bool {
	if s.accounts == nil {
		return false
	}
	dc, hasDC := s.accounts.(domainChecker)
	for i := range rcpts {
		addr := strings.TrimSpace(rcpts[i])
		if addr == "" {
			continue
		}
		if _, local := s.accounts.Resolve(addr); local {
			continue
		}
		_, dom, ok := strings.Cut(addr, "@")
		if !ok || !hasDC || !dc.HasDomain(strings.ToLower(strings.TrimSpace(dom))) {
			return true
		}
	}
	return false
}

func stringPropVal(pv mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := pv.Get(tag)
	if !ok || v == nil {
		return ""
	}
	str, isStr := v.(string)
	if !isStr {
		return ""
	}
	return strings.TrimSpace(str)
}
