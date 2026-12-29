package oab

import (
	"bytes"
	"fmt"
	"strings"
)

const oabV4Version uint32 = 0x00000020

const (
	oabHeaderBytes     = 12
	oabStringTruncMax  = 3400 // [MS-OXOAB] §2.9.2.2.1 maximum string limit
	propTypeInt32      = 0x0003
	propTypeBool       = 0x000B
	propTypeString8    = 0x001E
	propTypeString     = 0x001F
	propTypeBinary     = 0x0102
	propTypeMultiInt32 = 0x1003
	propTypeMultiStr8  = 0x101E
	propTypeMultiStr   = 0x101F
	propTypeMultiBin   = 0x1102
)

const (
	flagANR        uint32 = 0x01
	flagPrimaryKey uint32 = 0x02
)

const (
	tagOABName             uint32 = 0x6800001F
	tagOABDN               uint32 = 0x6804001E
	tagOABSequence         uint32 = 0x68010003
	tagOABContainerGUID    uint32 = 0x6802001E
	tagEmailAddress        uint32 = 0x3003001E
	tagSMTPAddress         uint32 = 0x39FE001F
	tagDisplayName         uint32 = 0x3001001F
	tagAccount             uint32 = 0x3A00001F
	tagSurname             uint32 = 0x3A11001F
	tagGivenName           uint32 = 0x3A06001F
	tagProxyAddresses      uint32 = 0x800F101F
	tagOfficeLocation      uint32 = 0x3A19001F
	tagDisplayType         uint32 = 0x39000003
	tagObjectType          uint32 = 0x0FFE0003
	tagSendRichInfo        uint32 = 0x3A40000B
	tagBusTel              uint32 = 0x3A08001F
	tagInitials            uint32 = 0x3A0A001F
	tagStreet              uint32 = 0x3A29001F
	tagLocality            uint32 = 0x3A27001F
	tagState               uint32 = 0x3A28001F
	tagPostalCode          uint32 = 0x3A2A001F
	tagCountry             uint32 = 0x3A26001F
	tagTitle               uint32 = 0x3A17001F
	tagCompany             uint32 = 0x3A16001F
	tagAssistant           uint32 = 0x3A30001F
	tagDepartment          uint32 = 0x3A18001F
	tagTargetAddr          uint32 = 0x8011001F
	tagHomeTel             uint32 = 0x3A09001F
	tagBus2Tel             uint32 = 0x3A1B101F
	tagHome2Tel            uint32 = 0x3A2F101F
	tagPrimaryFax          uint32 = 0x3A23001F
	tagMobileTel           uint32 = 0x3A1C001F
	tagAsstTel             uint32 = 0x3A2E001F
	tagPagerTel            uint32 = 0x3A21001F
	tagComment             uint32 = 0x3004001F
	tagUserCert            uint32 = 0x3A220102
	tagUserX509Cert        uint32 = 0x3A701102
	tagABX509Cert          uint32 = 0x8C6A1102
	tagHomeMDB             uint32 = 0x8006001E
	tagDispNamePrint       uint32 = 0x39FF001E
	tagDisplayTypeEx       uint32 = 0x39050003
	tagRoomCapacity        uint32 = 0x08070003
	tagManagerDN           uint32 = 0x8005001E
	tagSeniorityIndex      uint32 = 0x8CA00003
	tagIsHierarchicalGroup uint32 = 0x8CDD000B
	tagTruncatedProps      uint32 = 0x68051003
)

// HeaderMeta holds the mandatory OAL metadata attributes ([MS-OXOAB] §2.9.2.1).
type HeaderMeta struct {
	Name          string
	DN            string
	Seq           uint32
	ContainerGUID string
}

// Record represents one Address Book object encoded in an OABv4 Details file.
type Record struct {
	EmailAddress         string
	SMTPAddress          string
	DisplayName          string
	Account              string
	Surname              string
	GivenName            string
	ProxyAddresses       []string
	OfficeLocation       string
	DisplayType          uint32
	ObjectType           uint32
	SendRichInfo         *bool
	BusinessTelephone    string
	Initials             string
	StreetAddress        string
	Locality             string
	StateOrProvince      string
	PostalCode           string
	Country              string
	Title                string
	CompanyName          string
	Assistant            string
	DepartmentName       string
	TargetAddress        string
	HomeTelephone        string
	Business2Telephones  []string
	Home2Telephones      []string
	PrimaryFax           string
	MobileTelephone      string
	AssistantTelephone   string
	PagerTelephone       string
	Comment              string
	DisplayNamePrintable string
	DisplayTypeEx        *uint32
	RoomCapacity         *uint32
	ManagerDN            string
	SeniorityIndex       *int32
	IsHierarchicalGroup  *bool
	TruncatedProperties  []uint32
}

// PropDef is one entry in rgHdrAtts or rgOabAtts.
type PropDef struct {
	Tag   uint32
	Flags uint32
}

// ParsedFullDetails is the decoded representation of an uncompressed OABv4 Full Details file.
type ParsedFullDetails struct {
	Version   uint32
	Serial    uint32
	TotalRecs uint32
	HdrAtts   []PropDef
	OabAtts   []PropDef
	Header    map[uint32]any
	Records   []map[uint32]any
}

var defaultHdrSchema = []PropDef{
	{Tag: tagOABName, Flags: 0},
	{Tag: tagOABDN, Flags: 0},
	{Tag: tagOABSequence, Flags: 0},
	{Tag: tagOABContainerGUID, Flags: 0},
}

// defaultOabSchema includes all 36 required attributes from [MS-OXOAB] §2.9.2.2
// with PidTagEmailAddress first and PidTagSmtpAddress second.
var defaultOabSchema = []PropDef{
	{Tag: tagEmailAddress, Flags: flagPrimaryKey},
	{Tag: tagSMTPAddress, Flags: flagPrimaryKey},
	{Tag: tagDisplayName, Flags: flagANR},
	{Tag: tagAccount, Flags: flagANR},
	{Tag: tagSurname, Flags: flagANR},
	{Tag: tagGivenName, Flags: flagANR},
	{Tag: tagProxyAddresses, Flags: flagANR},
	{Tag: tagOfficeLocation, Flags: flagANR},
	{Tag: tagDisplayType, Flags: 0},
	{Tag: tagObjectType, Flags: 0},
	{Tag: tagSendRichInfo, Flags: 0},
	{Tag: tagBusTel, Flags: 0},
	{Tag: tagInitials, Flags: 0},
	{Tag: tagStreet, Flags: 0},
	{Tag: tagLocality, Flags: 0},
	{Tag: tagState, Flags: 0},
	{Tag: tagPostalCode, Flags: 0},
	{Tag: tagCountry, Flags: 0},
	{Tag: tagTitle, Flags: 0},
	{Tag: tagCompany, Flags: 0},
	{Tag: tagAssistant, Flags: 0},
	{Tag: tagDepartment, Flags: 0},
	{Tag: tagTargetAddr, Flags: 0},
	{Tag: tagHomeTel, Flags: 0},
	{Tag: tagBus2Tel, Flags: 0},
	{Tag: tagHome2Tel, Flags: 0},
	{Tag: tagPrimaryFax, Flags: 0},
	{Tag: tagMobileTel, Flags: 0},
	{Tag: tagAsstTel, Flags: 0},
	{Tag: tagPagerTel, Flags: 0},
	{Tag: tagComment, Flags: 0},
	{Tag: tagUserCert, Flags: 0},
	{Tag: tagUserX509Cert, Flags: 0},
	{Tag: tagABX509Cert, Flags: 0},
	{Tag: tagHomeMDB, Flags: 0},
	{Tag: tagDispNamePrint, Flags: 0},
	{Tag: tagDisplayTypeEx, Flags: 0},
	{Tag: tagRoomCapacity, Flags: 0},
	{Tag: tagManagerDN, Flags: 0},
	{Tag: tagSeniorityIndex, Flags: 0},
	{Tag: tagIsHierarchicalGroup, Flags: 0},
	{Tag: tagTruncatedProps, Flags: 0},
}

// BuildFullDetails serializes an uncompressed OABv4 Details file ([MS-OXOAB] §2.9).
func BuildFullDetails(hdr HeaderMeta, records []Record) ([]byte, error) {
	if hdr.Name == "" || hdr.DN == "" || hdr.ContainerGUID == "" {
		return nil, fmt.Errorf("oab: header metadata requires name, dn, and container_guid")
	}
	var body []byte
	body = appendMetadata(body, defaultHdrSchema, defaultOabSchema)
	body = appendV4Record(body, defaultHdrSchema, headerPropMap(hdr))
	for i := range records {
		props, err := recordPropMap(records[i])
		if err != nil {
			return nil, err
		}
		body = appendV4Record(body, defaultOabSchema, props)
	}
	out := make([]byte, 0, oabHeaderBytes+len(body))
	out = appendU32(out, oabV4Version)
	out = appendU32(out, oabCRC32(body))
	// #nosec G115 -- address book record count fits unsigned 32-bit OAB header
	out = appendU32(out, uint32(len(records)))
	return append(out, body...), nil
}

func headerPropMap(hdr HeaderMeta) map[uint32]any {
	return map[uint32]any{
		tagOABName:          hdr.Name,
		tagOABDN:            hdr.DN,
		tagOABSequence:      hdr.Seq,
		tagOABContainerGUID: hdr.ContainerGUID,
	}
}

func recordPropMap(r Record) (map[uint32]any, error) {
	if strings.TrimSpace(r.EmailAddress) == "" || strings.TrimSpace(r.SMTPAddress) == "" {
		return nil, fmt.Errorf("oab: record requires both EmailAddress and SMTPAddress")
	}
	m := map[uint32]any{
		tagEmailAddress:  r.EmailAddress,
		tagSMTPAddress:   r.SMTPAddress,
		tagDisplayType:   r.DisplayType,
		tagObjectType:    r.ObjectType,
		tagDispNamePrint: r.DisplayNamePrintable,
	}
	trunc := append([]uint32(nil), r.TruncatedProperties...)
	setStringProp(m, tagDisplayName, r.DisplayName, &trunc)
	setStringProp(m, tagAccount, r.Account, &trunc)
	setStringProp(m, tagSurname, r.Surname, &trunc)
	setStringProp(m, tagGivenName, r.GivenName, &trunc)
	setStringProp(m, tagOfficeLocation, r.OfficeLocation, &trunc)
	setStringProp(m, tagBusTel, r.BusinessTelephone, &trunc)
	setStringProp(m, tagInitials, r.Initials, &trunc)
	setStringProp(m, tagStreet, r.StreetAddress, &trunc)
	setStringProp(m, tagLocality, r.Locality, &trunc)
	setStringProp(m, tagState, r.StateOrProvince, &trunc)
	setStringProp(m, tagPostalCode, r.PostalCode, &trunc)
	setStringProp(m, tagCountry, r.Country, &trunc)
	setStringProp(m, tagTitle, r.Title, &trunc)
	setStringProp(m, tagCompany, r.CompanyName, &trunc)
	setStringProp(m, tagAssistant, r.Assistant, &trunc)
	setStringProp(m, tagDepartment, r.DepartmentName, &trunc)
	setStringProp(m, tagTargetAddr, r.TargetAddress, &trunc)
	setStringProp(m, tagHomeTel, r.HomeTelephone, &trunc)
	setStringProp(m, tagPrimaryFax, r.PrimaryFax, &trunc)
	setStringProp(m, tagMobileTel, r.MobileTelephone, &trunc)
	setStringProp(m, tagAsstTel, r.AssistantTelephone, &trunc)
	setStringProp(m, tagPagerTel, r.PagerTelephone, &trunc)
	setStringProp(m, tagComment, r.Comment, &trunc)
	setMultiStrProp(m, tagProxyAddresses, r.ProxyAddresses)
	setMultiStrProp(m, tagBus2Tel, r.Business2Telephones)
	setMultiStrProp(m, tagHome2Tel, r.Home2Telephones)
	if r.SendRichInfo != nil {
		m[tagSendRichInfo] = *r.SendRichInfo
	}
	if r.DisplayTypeEx != nil {
		m[tagDisplayTypeEx] = *r.DisplayTypeEx
	}
	if r.RoomCapacity != nil {
		m[tagRoomCapacity] = *r.RoomCapacity
	}
	setStringProp(m, tagManagerDN, r.ManagerDN, &trunc)
	if r.SeniorityIndex != nil {
		m[tagSeniorityIndex] = *r.SeniorityIndex
	}
	if r.IsHierarchicalGroup != nil {
		m[tagIsHierarchicalGroup] = *r.IsHierarchicalGroup
	}
	if len(trunc) > 0 {
		m[tagTruncatedProps] = trunc
	}
	return m, nil
}

func setStringProp(m map[uint32]any, tag uint32, val string, trunc *[]uint32) {
	if val == "" {
		return
	}
	clean := strings.ReplaceAll(val, "\x00", "")
	if len(clean) > oabStringTruncMax {
		clean = truncateUTF8(clean, oabStringTruncMax)
		*trunc = append(*trunc, tag)
	}
	if clean != "" {
		m[tag] = clean
	}
}

func truncateUTF8(s string, maxBytes int) string {
	for i := range s {
		if i > maxBytes {
			return s[:prevRuneStart(s, i)]
		}
	}
	if len(s) > maxBytes {
		return s[:maxBytes]
	}
	return s
}

func prevRuneStart(s string, end int) int {
	for i := end - 1; i >= 0; i-- {
		if (s[i] & 0xC0) != 0x80 {
			return i
		}
	}
	return 0
}

func setMultiStrProp(m map[uint32]any, tag uint32, vals []string) {
	seen := map[string]bool{}
	var out []string
	for i := range vals {
		v := strings.ReplaceAll(strings.TrimSpace(vals[i]), "\x00", "")
		if v == "" {
			continue
		}
		lk := strings.ToLower(v)
		if seen[lk] {
			continue
		}
		seen[lk] = true
		out = append(out, v)
	}
	if len(out) > 0 {
		m[tag] = out
	}
}

func appendMetadata(dst []byte, hdrSchema, oabSchema []PropDef) []byte {
	var inner []byte
	inner = appendPropTable(inner, hdrSchema)
	inner = appendPropTable(inner, oabSchema)
	// #nosec G115 -- metadata size fits uint32
	dst = appendU32(dst, uint32(4+len(inner)))
	return append(dst, inner...)
}

func appendPropTable(dst []byte, props []PropDef) []byte {
	// #nosec G115 -- schema count < 100
	dst = appendU32(dst, uint32(len(props)))
	for i := range props {
		dst = appendU32(dst, props[i].Tag)
		dst = appendU32(dst, props[i].Flags)
	}
	return dst
}

func appendV4Record(dst []byte, schema []PropDef, props map[uint32]any) []byte {
	presBytes := (len(schema) + 7) / 8
	presence := make([]byte, presBytes)
	var data []byte
	for i := range schema {
		val, ok := props[schema[i].Tag]
		if !ok {
			continue
		}
		var nextData []byte
		var wrote bool
		nextData, wrote = appendPropValue(data, schema[i].Tag, val)
		if wrote {
			data = nextData
			presence[i/8] |= 1 << (7 - (i % 8))
		}
	}
	// #nosec G115 -- single record size fits uint32
	dst = appendU32(dst, uint32(4+len(presence)+len(data)))
	dst = append(dst, presence...)
	return append(dst, data...)
}

func appendPropValue(dst []byte, tag uint32, val any) ([]byte, bool) {
	switch tag & 0xFFFF {
	case propTypeInt32:
		switch v := val.(type) {
		case uint32:
			return appendV4Uint32(dst, v), true
		case int32:
			// #nosec G115 -- signed PtypInteger32 (e.g. SeniorityIndex) round-trips as two's-complement uint32
			return appendV4Uint32(dst, uint32(v)), true
		}
	case propTypeBool:
		if v, ok := val.(bool); ok {
			if v {
				return append(dst, 1), true
			}
			return append(dst, 0), true
		}
	case propTypeString8, propTypeString:
		return appendV4String(dst, val)
	case propTypeMultiStr, propTypeMultiStr8:
		return appendV4MultiString(dst, val)
	case propTypeMultiInt32:
		return appendV4MultiUint32(dst, val)
	}
	return dst, false
}

func appendV4String(dst []byte, val any) ([]byte, bool) {
	s, ok := val.(string)
	if !ok || s == "" {
		return dst, false
	}
	dst = append(dst, strings.ReplaceAll(s, "\x00", "")...)
	return append(dst, 0), true
}

func appendV4MultiString(dst []byte, val any) ([]byte, bool) {
	items, ok := val.([]string)
	if !ok || len(items) == 0 {
		return dst, false
	}
	// #nosec G115 -- multi-string count fits uint32
	dst = appendV4Uint32(dst, uint32(len(items)))
	for i := range items {
		dst = append(dst, strings.ReplaceAll(items[i], "\x00", "")...)
		dst = append(dst, 0)
	}
	return dst, true
}

func appendV4MultiUint32(dst []byte, val any) ([]byte, bool) {
	items, ok := val.([]uint32)
	if !ok || len(items) == 0 {
		return dst, false
	}
	// #nosec G115 -- truncated property tag count fits uint32
	dst = appendV4Uint32(dst, uint32(len(items)))
	for i := range items {
		dst = appendV4Uint32(dst, items[i])
	}
	return dst, true
}

// appendV4Uint32 encodes PtypInteger32 per [MS-OXOAB] §2.9.6.1.
func appendV4Uint32(dst []byte, v uint32) []byte {
	switch {
	case v <= 0x7F:
		return append(dst, byte(v))
	case v <= 0xFF:
		return append(dst, 0x81, byte(v))
	case v <= 0xFFFF:
		// #nosec G115 -- [MS-OXOAB] 2-byte little-endian count encoding
		return append(dst, 0x82, byte(v), byte(v>>8))
	case v <= 0xFFFFFF:
		// #nosec G115 -- [MS-OXOAB] 3-byte little-endian count encoding
		return append(dst, 0x83, byte(v), byte(v>>8), byte(v>>16))
	default:
		// #nosec G115 -- [MS-OXOAB] 4-byte little-endian count encoding
		return append(dst, 0x84, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
	}
}

// ParseFullDetails decodes an uncompressed OABv4 Full Details payload ([MS-OXOAB] §2.9).
func ParseFullDetails(data []byte) (ParsedFullDetails, error) {
	if len(data) < oabHeaderBytes {
		return ParsedFullDetails{}, fmt.Errorf("oab: v4 header truncated")
	}
	res := ParsedFullDetails{
		Version:   readU32(data[0:4]),
		Serial:    readU32(data[4:8]),
		TotalRecs: readU32(data[8:12]),
	}
	if res.Version != oabV4Version {
		return ParsedFullDetails{}, fmt.Errorf("oab: unexpected v4 version %d", res.Version)
	}
	if want := oabCRC32(data[12:]); res.Serial != want {
		return ParsedFullDetails{}, fmt.Errorf("oab: v4 serial %#08x != %#08x", res.Serial, want)
	}
	off := oabHeaderBytes
	hdrAtts, oabAtts, nextOff, err := parseMetadata(data, off)
	if err != nil {
		return ParsedFullDetails{}, err
	}
	res.HdrAtts = hdrAtts
	res.OabAtts = oabAtts
	off = nextOff

	hdrProps, nextOff, err := parseV4Record(data, off, hdrAtts)
	if err != nil {
		return ParsedFullDetails{}, err
	}
	res.Header = hdrProps
	off = nextOff

	res.Records = make([]map[uint32]any, res.TotalRecs)
	for i := uint32(0); i < res.TotalRecs; i++ {
		recProps, nextOff, err := parseV4Record(data, off, oabAtts)
		if err != nil {
			return ParsedFullDetails{}, err
		}
		res.Records[i] = recProps
		off = nextOff
	}
	return res, nil
}

func parseMetadata(data []byte, off int) (hdrAtts, oabAtts []PropDef, nextOff int, err error) {
	if off+4 > len(data) {
		return nil, nil, 0, fmt.Errorf("oab: metadata cbSize truncated")
	}
	cbSize := int(readU32(data[off : off+4]))
	end := off + cbSize
	if cbSize < 12 || end > len(data) {
		return nil, nil, 0, fmt.Errorf("oab: invalid metadata cbSize %d", cbSize)
	}
	pos := off + 4
	hdrAtts, pos, err = parsePropTable(data, pos, end)
	if err != nil {
		return nil, nil, 0, err
	}
	oabAtts, pos, err = parsePropTable(data, pos, end)
	if err != nil {
		return nil, nil, 0, err
	}
	if pos > end {
		return nil, nil, 0, fmt.Errorf("oab: metadata table overrun")
	}
	return hdrAtts, oabAtts, end, nil
}

func parsePropTable(data []byte, off, limit int) ([]PropDef, int, error) {
	if off+4 > limit {
		return nil, 0, fmt.Errorf("oab: prop table count truncated")
	}
	cAtts := int(readU32(data[off : off+4]))
	off += 4
	if cAtts < 0 || off+cAtts*8 > limit {
		return nil, 0, fmt.Errorf("oab: prop table entries exceed metadata bounds")
	}
	out := make([]PropDef, cAtts)
	for i := range cAtts {
		out[i] = PropDef{
			Tag:   readU32(data[off : off+4]),
			Flags: readU32(data[off+4 : off+8]),
		}
		off += 8
	}
	return out, off, nil
}

func parseV4Record(data []byte, off int, schema []PropDef) (map[uint32]any, int, error) {
	presBytes := (len(schema) + 7) / 8
	if off+4 > len(data) {
		return nil, 0, fmt.Errorf("oab: record cbSize truncated at %d", off)
	}
	cbSize := int(readU32(data[off : off+4]))
	end := off + cbSize
	if cbSize < 4+presBytes || end > len(data) {
		return nil, 0, fmt.Errorf("oab: invalid record cbSize %d at %d", cbSize, off)
	}
	pres := data[off+4 : off+4+presBytes]
	pos := off + 4 + presBytes
	out := map[uint32]any{}
	for i := range schema {
		if (pres[i/8] & (1 << (7 - (i % 8)))) == 0 {
			continue
		}
		val, nextPos, err := readPropValue(data, pos, end, schema[i].Tag)
		if err != nil {
			return nil, 0, err
		}
		out[schema[i].Tag] = val
		pos = nextPos
	}
	return out, end, nil
}

func readPropValue(data []byte, pos, end int, tag uint32) (any, int, error) {
	switch tag & 0xFFFF {
	case propTypeInt32:
		return readV4Uint32(data, pos, end)
	case propTypeBool:
		if pos+1 > end {
			return nil, 0, fmt.Errorf("oab: bool truncated at %d", pos)
		}
		return data[pos] != 0, pos + 1, nil
	case propTypeString8, propTypeString:
		return readV4CString(data, pos, end)
	case propTypeMultiStr, propTypeMultiStr8:
		return readV4MultiString(data, pos, end)
	case propTypeMultiInt32:
		return readV4MultiUint32(data, pos, end)
	case propTypeBinary:
		return readV4Binary(data, pos, end)
	case propTypeMultiBin:
		return readV4MultiBinary(data, pos, end)
	default:
		return nil, 0, fmt.Errorf("oab: unsupported prop type %#04x", tag&0xFFFF)
	}
}

func readV4Uint32(data []byte, pos, end int) (uint32, int, error) {
	if pos >= end {
		return 0, 0, fmt.Errorf("oab: uint32 truncated at %d", pos)
	}
	first := data[pos]
	if first <= 0x7F {
		return uint32(first), pos + 1, nil
	}
	cnt := int(first & 0x7F)
	if cnt < 1 || cnt > 4 || pos+1+cnt > end {
		return 0, 0, fmt.Errorf("oab: invalid uint32 byte count %#x", first)
	}
	var out uint32
	for i := range cnt {
		out |= uint32(data[pos+1+i]) << (8 * i)
	}
	return out, pos + 1 + cnt, nil
}

func readV4CString(data []byte, pos, end int) (string, int, error) {
	idx := bytes.IndexByte(data[pos:end], 0)
	if idx < 0 {
		return "", 0, fmt.Errorf("oab: unterminated string at %d", pos)
	}
	return string(data[pos : pos+idx]), pos + idx + 1, nil
}

func readV4MultiString(data []byte, pos, end int) ([]string, int, error) {
	cnt, pos, err := readV4Uint32(data, pos, end)
	if err != nil {
		return nil, 0, err
	}
	out := make([]string, cnt)
	for i := range out {
		s, next, err := readV4CString(data, pos, end)
		if err != nil {
			return nil, 0, err
		}
		out[i] = s
		pos = next
	}
	return out, pos, nil
}

func readV4MultiUint32(data []byte, pos, end int) ([]uint32, int, error) {
	cnt, pos, err := readV4Uint32(data, pos, end)
	if err != nil {
		return nil, 0, err
	}
	out := make([]uint32, cnt)
	for i := range out {
		v, next, err := readV4Uint32(data, pos, end)
		if err != nil {
			return nil, 0, err
		}
		out[i] = v
		pos = next
	}
	return out, pos, nil
}

func readV4Binary(data []byte, pos, end int) ([]byte, int, error) {
	sz, pos, err := readV4Uint32(data, pos, end)
	if err != nil {
		return nil, 0, err
	}
	if pos+int(sz) > end {
		return nil, 0, fmt.Errorf("oab: binary truncated at %d", pos)
	}
	out := append([]byte(nil), data[pos:pos+int(sz)]...)
	return out, pos + int(sz), nil
}

func readV4MultiBinary(data []byte, pos, end int) ([][]byte, int, error) {
	cnt, pos, err := readV4Uint32(data, pos, end)
	if err != nil {
		return nil, 0, err
	}
	out := make([][]byte, cnt)
	for i := range out {
		b, next, err := readV4Binary(data, pos, end)
		if err != nil {
			return nil, 0, err
		}
		out[i] = b
		pos = next
	}
	return out, pos, nil
}
