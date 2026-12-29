package nspi

import (
	"encoding/binary"
	"errors"
	"strings"

	"hermex/internal/ext"
	"hermex/internal/mapi"
)

const (
	tiEMT             uint32 = 0x00000010
	ecInvalidCodePage uint32 = 0x8004011E

	abktCtrlLabel     uint32 = 0x00000000
	abktCtrlEdit      uint32 = 0x00000001
	abktCtrlListBox   uint32 = 0x00000002
	abktCtrlTabbedPg  uint32 = 0x00000008
	abktFlagEditable  uint32 = 0x00000002
	abktFlagMultiline uint32 = 0x00000001
	abktFlagRequired  uint32 = 0x00000004
)

type getTemplateInfoRequest struct {
	flags    uint32
	dispType uint32
	hasDN    bool
	dn       string
	codePage uint32
	localeID uint32
}

type getTemplateInfoResult struct {
	result   uint32
	codePage uint32
	hasRow   bool
	row      mapi.PropertyValues
}

type abktControl struct {
	xPos, deltaX, yPos, deltaY uint32
	ctrlType, ctrlFlags        uint32
	dwType, ulSize             uint32
	text                       string
}

// GetTemplateInfo handles NspiGetTemplateInfo ([MS-OXNSPI] 3.1.4.1.18 /
// [MS-OXCMAPIHTTP] 2.2.5.9 / [MS-OXOABKT]) over MAPI/HTTP.
func (s *Server) GetTemplateInfo(body []byte) []byte {
	req, err := pullGetTemplateInfo(body)
	if err != nil {
		return encodeGetTemplateInfo(getTemplateInfoResult{result: ecError})
	}
	return encodeGetTemplateInfo(s.getTemplateInfoCore(req))
}

func pullGetTemplateInfo(body []byte) (getTemplateInfoRequest, error) {
	p := ext.NewPull(body, abkFlags)
	var r getTemplateInfoRequest
	var err error
	if r.flags, err = p.Uint32(); err != nil {
		return r, err
	}
	if r.dispType, err = p.Uint32(); err != nil {
		return r, err
	}
	hasDN, err := p.Uint8()
	if err != nil {
		return r, err
	}
	if hasDN != 0 {
		r.hasDN = true
		if r.dn, err = pullASCIIZ(p); err != nil {
			return r, err
		}
	}
	if r.codePage, err = p.Uint32(); err != nil {
		return r, err
	}
	if r.localeID, err = p.Uint32(); err != nil {
		return r, err
	}
	return r, skipAuxIn(p)
}

func pullASCIIZ(p *ext.Pull) (string, error) {
	var buf []byte
	for {
		b, err := p.Uint8()
		if err != nil {
			return "", err
		}
		if b == 0 {
			return string(buf), nil
		}
		buf = append(buf, b)
		if len(buf) > 4096 {
			return "", errors.New("nspi: template DN exceeds limit")
		}
	}
}

func encodeGetTemplateInfo(r getTemplateInfoResult) []byte {
	p := ext.NewPush(abkFlags)
	p.Uint32(0) // StatusCode
	p.Uint32(r.result)
	p.Uint32(r.codePage)
	if r.result != ecSuccess || !r.hasRow {
		p.Uint8(0)
	} else {
		p.Uint8(0xFF)
		if err := p.PropertyValuesLong(r.row); err != nil {
			return encodeGetTemplateInfo(getTemplateInfoResult{result: ecError, codePage: r.codePage})
		}
	}
	p.Uint32(0) // AuxiliaryBufferSize
	return p.Bytes()
}

func supportedTemplateCodePage(cp uint32) bool {
	switch cp {
	case 0, 1252, 1254, 20127, 65001:
		return true
	default:
		return false
	}
}

func resolveTemplateKind(req getTemplateInfoRequest) (uint32, bool) {
	if req.hasDN && req.dn != "" {
		low := strings.ToLower(req.dn)
		if strings.Contains(low, "mailuser") || strings.Contains(low, "smtp") {
			return dtMailuser, true
		}
		if strings.Contains(low, "distlist") || strings.Contains(low, "dl") {
			return dtDistlist, true
		}
		return 0, false
	}
	return req.dispType, req.dispType == dtMailuser || req.dispType == dtDistlist
}

func (s *Server) getTemplateInfoCore(req getTemplateInfoRequest) getTemplateInfoResult {
	outCP := req.codePage
	if outCP == 0 {
		outCP = 1252
	}
	if req.codePage == cpWinUnicode || !supportedTemplateCodePage(req.codePage) {
		return getTemplateInfoResult{result: ecInvalidCodePage, codePage: outCP}
	}
	kind, ok := resolveTemplateKind(req)
	if !ok {
		return getTemplateInfoResult{result: ecUnknownLcid, codePage: outCP}
	}
	var row mapi.PropertyValues
	if req.flags&tiTemplate != 0 {
		row = append(row, mapi.TaggedPropVal{Tag: mapi.PrTemplateData, Value: encodeTemplateTRowSet(kind)})
	}
	if req.flags&tiScript != 0 {
		row = append(row, mapi.TaggedPropVal{Tag: mapi.PrScriptData, Value: encodeHaltScript()})
	}
	if req.flags&tiEMT != 0 {
		addrTag := mapi.PropTag((uint32(mapi.PrAddrType) & 0xFFFF0000) | uint32(mapi.PtString8))
		row = append(row, mapi.TaggedPropVal{Tag: addrTag, Value: "SMTP"})
	}
	return getTemplateInfoResult{
		result:   ecSuccess,
		codePage: outCP,
		hasRow:   true,
		row:      row,
	}
}

func mailUserTemplateControls() []abktControl {
	return []abktControl{
		{xPos: 0, deltaX: 0, yPos: 0, deltaY: 0, ctrlType: abktCtrlTabbedPg, text: "General"},
		{xPos: 12, deltaX: 80, yPos: 16, deltaY: 12, ctrlType: abktCtrlLabel, text: "&Display Name:"},
		{xPos: 100, deltaX: 180, yPos: 14, deltaY: 14, ctrlType: abktCtrlEdit, ctrlFlags: abktFlagEditable | abktFlagRequired, dwType: uint32(mapi.PrDisplayName), ulSize: 255, text: "*"},
		{xPos: 12, deltaX: 80, yPos: 34, deltaY: 12, ctrlType: abktCtrlLabel, text: "&E-mail:"},
		{xPos: 100, deltaX: 180, yPos: 32, deltaY: 14, ctrlType: abktCtrlEdit, dwType: uint32(mapi.PrSmtpAddress), ulSize: 320, text: "*"},
		{xPos: 12, deltaX: 80, yPos: 52, deltaY: 12, ctrlType: abktCtrlLabel, text: "&Title:"},
		{xPos: 100, deltaX: 180, yPos: 50, deltaY: 14, ctrlType: abktCtrlEdit, ctrlFlags: abktFlagEditable, dwType: uint32(mapi.PrTitle), ulSize: 128, text: "*"},
		{xPos: 12, deltaX: 80, yPos: 70, deltaY: 12, ctrlType: abktCtrlLabel, text: "De&partment:"},
		{xPos: 100, deltaX: 180, yPos: 68, deltaY: 14, ctrlType: abktCtrlEdit, ctrlFlags: abktFlagEditable, dwType: uint32(mapi.PrDepartmentName), ulSize: 128, text: "*"},
		{xPos: 12, deltaX: 80, yPos: 88, deltaY: 12, ctrlType: abktCtrlLabel, text: "&Phone:"},
		{xPos: 100, deltaX: 180, yPos: 86, deltaY: 14, ctrlType: abktCtrlEdit, ctrlFlags: abktFlagEditable | abktFlagMultiline, dwType: uint32(mapi.PrBusinessTelephoneNumber), ulSize: 64, text: "*"},
	}
}

func distListTemplateControls() []abktControl {
	return []abktControl{
		{xPos: 0, deltaX: 0, yPos: 0, deltaY: 0, ctrlType: abktCtrlTabbedPg, text: "General"},
		{xPos: 12, deltaX: 80, yPos: 16, deltaY: 12, ctrlType: abktCtrlLabel, text: "&Group Name:"},
		{xPos: 100, deltaX: 180, yPos: 14, deltaY: 14, ctrlType: abktCtrlEdit, ctrlFlags: abktFlagEditable | abktFlagRequired, dwType: uint32(mapi.PrDisplayName), ulSize: 255, text: "*"},
		{xPos: 12, deltaX: 80, yPos: 34, deltaY: 12, ctrlType: abktCtrlLabel, text: "&E-mail:"},
		{xPos: 100, deltaX: 180, yPos: 32, deltaY: 14, ctrlType: abktCtrlEdit, dwType: uint32(mapi.PrSmtpAddress), ulSize: 320, text: "*"},
		{xPos: 12, deltaX: 80, yPos: 52, deltaY: 12, ctrlType: abktCtrlLabel, text: "&Members:"},
		{xPos: 12, deltaX: 268, yPos: 68, deltaY: 96, ctrlType: abktCtrlListBox, dwType: uint32(mapi.PrEmsAbMember), text: "*"},
	}
}

func encodeTemplateTRowSet(dispType uint32) []byte {
	ctrls := mailUserTemplateControls()
	if dispType == dtDistlist {
		ctrls = distListTemplateControls()
	}
	// #nosec G115 -- control count is a static template definition
	baseOff := uint32(8 + 36*len(ctrls))
	strTable := make([]byte, 0, 128)
	buf := make([]byte, 8, int(baseOff)+128)
	binary.LittleEndian.PutUint32(buf[0:4], 1) // TRowSet Type = 1
	// #nosec G115 -- control template row count is <= 11
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(ctrls)))
	for i := range ctrls {
		c := ctrls[i]
		// #nosec G115 -- total string table size is < 512 bytes
		strOff := baseOff + uint32(len(strTable))
		strTable = append(append(strTable, c.text...), 0)
		buf = appendTRow(buf, c, strOff)
	}
	return append(buf, strTable...)
}

func appendTRow(dst []byte, c abktControl, strOff uint32) []byte {
	vals := [9]uint32{c.xPos, c.deltaX, c.yPos, c.deltaY, c.ctrlType, c.ctrlFlags, c.dwType, c.ulSize, strOff}
	for i := range vals {
		dst = binary.LittleEndian.AppendUint32(dst, vals[i])
	}
	return dst
}

// encodeHaltScript encodes a [MS-OXOABKT] 2.2.2.2 script holding 1 DWORD (Halt = 0x00000000).
func encodeHaltScript() []byte {
	var b [8]byte
	binary.LittleEndian.PutUint32(b[0:4], 1) // Size: 1 instruction DWORD
	binary.LittleEndian.PutUint32(b[4:8], 0) // Halt (0x00000000)
	return b[:]
}
