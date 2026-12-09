package nspi

import (
	"crypto/x509"
	"errors"
	"slices"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type userPropsWriter interface {
	SetUserProperties(username string, props map[uint32]string) (existed bool, err error)
}

type modPropsRequest struct {
	stat        stat
	hasPropTags bool
	propTags    []mapi.PropTag
	hasRow      bool
	row         mapi.PropertyValues
}

// ModProps handles NspiModProps ([MS-OXNSPI] 3.1.4.1.14 / [MS-OXCMAPIHTTP]
// 2.2.5.11) over MAPI/HTTP; both MAPI/HTTP and RPC/HTTP share modPropsCore.
func (s *Server) ModProps(body []byte, caller string) []byte {
	req, err := pullModProps(body)
	if err != nil {
		return encodeModProps(ecError)
	}
	return encodeModProps(s.modPropsCore(req, caller))
}

func pullModProps(body []byte) (modPropsRequest, error) {
	p := ext.NewPull(body, abkFlags)
	var r modPropsRequest
	if err := p.Skip(4); err != nil { // Reserved
		return r, err
	}
	if err := pullModPropsStatAndTags(p, &r); err != nil {
		return r, err
	}
	hasVals, err := p.Uint8()
	if err != nil {
		return r, err
	}
	if hasVals != 0 {
		r.hasRow = true
		if r.row, err = p.PropertyValuesLong(); err != nil {
			return r, err
		}
	}
	return r, skipAuxIn(p)
}

func pullModPropsStatAndTags(p *ext.Pull, r *modPropsRequest) error {
	hasStat, err := p.Uint8()
	if err != nil {
		return err
	}
	if hasStat != 0 {
		if r.stat, err = pullStat(p); err != nil {
			return err
		}
	}
	hasTags, err := p.Uint8()
	if err != nil {
		return err
	}
	if hasTags != 0 {
		r.hasPropTags = true
		r.propTags, err = p.PropTagsLong()
	}
	return err
}

func encodeModProps(result uint32) []byte {
	p := ext.NewPush(abkFlags)
	p.Uint32(0)      // StatusCode
	p.Uint32(result) // ErrorCode
	p.Uint32(0)      // AuxiliaryBufferSize
	return p.Bytes()
}

type modPropsPlan struct {
	userProps map[uint32]string
	setCert   bool
	certDER   []byte
}

func (s *Server) modPropsCore(req modPropsRequest, caller string) uint32 {
	if req.stat.codePage == cpWinUnicode {
		return ecNotSupported
	}
	if !req.hasPropTags || req.stat.curRec == 0 {
		return ecInvalidParam
	}
	g := s.snapshot(caller)
	target, ok := g.byMID(req.stat.curRec)
	if !ok {
		return ecInvalidParam
	}
	if code := s.authorizeModPropsTarget(target, caller); code != ecSuccess {
		return code
	}
	plan, code := buildModPropsPlan(target, req)
	if code != ecSuccess {
		return code
	}
	return s.applyModPropsPlan(target, plan)
}

func (s *Server) authorizeModPropsTarget(target galUser, caller string) uint32 {
	switch target.dt {
	case dtMailuser:
		if !callerMatchesAccount(s.gal, caller, target.smtp) {
			return ecAccessDenied
		}
		return ecSuccess
	case dtDistlist:
		if target.listType != 0 {
			return ecInvalidObject
		}
		if target.owner == "" || !callerMatchesAccount(s.gal, caller, target.owner) {
			return ecAccessDenied
		}
		return ecSuccess
	default:
		return ecInvalidObject
	}
}

func buildModPropsPlan(target galUser, req modPropsRequest) (modPropsPlan, uint32) {
	plan := modPropsPlan{userProps: map[uint32]string{}}
	for i := range req.propTags {
		if code := planRemoveProp(&plan, target, req.propTags[i]); code != ecSuccess {
			return modPropsPlan{}, code
		}
	}
	for i := range req.row {
		if code := planSetProp(&plan, target, req.row[i]); code != ecSuccess {
			return modPropsPlan{}, code
		}
	}
	return plan, ecSuccess
}

func isEditableUserTextTag(tag mapi.PropTag) (uint32, bool) {
	canonical := mapi.PropTag((uint32(tag) & 0xFFFF0000) | uint32(mapi.PtUnicode))
	if tag.Type() != mapi.PtUnicode && tag.Type() != mapi.PtString8 {
		return 0, false
	}
	if canonical == mapi.PrDisplayName || slices.Contains(galProfileProptags, canonical) {
		return uint32(canonical), true
	}
	return 0, false
}

func isCertPropTag(tag mapi.PropTag) bool {
	return tag == mapi.PrUserX509Certificate || tag == mapi.PrEmsAbX509Cert
}

func planRemoveProp(plan *modPropsPlan, target galUser, tag mapi.PropTag) uint32 {
	if target.dt == dtDistlist {
		canonical, ok := isEditableUserTextTag(tag)
		if !ok || canonical != uint32(mapi.PrDisplayName) {
			return ecAccessDenied
		}
		plan.userProps[canonical] = ""
		return ecSuccess
	}
	if canonical, ok := isEditableUserTextTag(tag); ok {
		plan.userProps[canonical] = ""
		return ecSuccess
	}
	if isCertPropTag(tag) {
		plan.setCert = true
		plan.certDER = nil
		return ecSuccess
	}
	return ecAccessDenied
}

func planSetProp(plan *modPropsPlan, target galUser, tv mapi.TaggedPropVal) uint32 {
	if target.dt == dtDistlist {
		canonical, ok := isEditableUserTextTag(tv.Tag)
		if !ok || canonical != uint32(mapi.PrDisplayName) {
			return ecAccessDenied
		}
		s, ok := tv.Value.(string)
		if !ok {
			return ecInvalidParam
		}
		plan.userProps[canonical] = s
		return ecSuccess
	}
	if canonical, ok := isEditableUserTextTag(tv.Tag); ok {
		s, ok := tv.Value.(string)
		if !ok {
			return ecInvalidParam
		}
		plan.userProps[canonical] = s
		return ecSuccess
	}
	if isCertPropTag(tv.Tag) {
		der, ok := extractValidDERCert(tv.Value)
		if !ok {
			return ecInvalidParam
		}
		plan.setCert = true
		plan.certDER = der
		return ecSuccess
	}
	return ecAccessDenied
}

func extractValidDERCert(val any) ([]byte, bool) {
	list, ok := val.([][]byte)
	if !ok {
		return nil, false
	}
	if len(list) == 0 {
		return nil, true
	}
	if len(list[0]) == 0 {
		return nil, false
	}
	if cert, err := x509.ParseCertificate(list[0]); err != nil || len(cert.Raw) == 0 {
		return nil, false
	}
	return append([]byte(nil), list[0]...), true
}

func (s *Server) applyModPropsPlan(target galUser, plan modPropsPlan) uint32 {
	if len(plan.userProps) > 0 {
		writer, ok := s.gal.(userPropsWriter)
		if !ok {
			return ecAccessDenied
		}
		existed, err := writer.SetUserProperties(target.smtp, plan.userProps)
		if err != nil || !existed {
			return ecAccessDenied
		}
	}
	if plan.setCert {
		if err := setUserX509Cert(target.storePath, plan.certDER); err != nil {
			return ecAccessDenied
		}
	}
	return ecSuccess
}

func setUserX509Cert(storePath string, certDER []byte) (err error) {
	if storePath == "" {
		return errors.New("nspi: mailbox path missing for certificate update")
	}
	st, err := objectstore.OpenExisting(storePath)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, st.Close())
	}()
	id, ok, err := st.GetSmimeIdentity()
	if err != nil {
		return err
	}
	if !ok {
		id = objectstore.SmimeIdentity{Mode: "browser"}
	}
	id.Cert = certDER
	if len(id.P12) == 0 && len(id.Cert) == 0 && len(id.Vault) == 0 {
		return st.ClearSmimeIdentity()
	}
	return st.SetSmimeIdentity(id)
}
