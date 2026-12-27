package oxmsg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"

	"hermex/internal/cfb"
	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// IsMSG reports whether data starts with an MS-CFB compound file signature.
func IsMSG(data []byte) bool {
	return cfb.HasSignature(data)
}

// NamedPropEntry describes one mapping entry inside __nameid_version1.0.
type NamedPropEntry struct {
	PropID uint16
	Name   mapi.PropertyName
}

// ParsedMSG holds the decoded MAPI message alongside its named property table.
type ParsedMSG struct {
	Message    *oxcmail.Message
	NamedProps map[uint16]mapi.PropertyName
}

// Parse decodes an MS-OXMSG compound file into an oxcmail.Message.
func Parse(data []byte) (*oxcmail.Message, error) {
	parsed, err := ParseWithNamedProps(data)
	if err != nil {
		return nil, err
	}
	return parsed.Message, nil
}

// ParseWithNamedProps decodes an MS-OXMSG compound file and preserves its named property map.
func ParseWithNamedProps(data []byte) (*ParsedMSG, error) {
	cf, err := cfb.Read(data)
	if err != nil {
		return nil, fmt.Errorf("oxmsg: %w", err)
	}
	if cf.Root.Child(propsStreamName) == nil {
		return nil, errors.New("oxmsg: missing top-level property stream")
	}
	named := parseNameIDStorage(cf.Root.Child(nameidStorageName))
	msg, err := parseMessageStorage(cf.Root, topLevelHeaderLen, 0)
	if err != nil {
		return nil, err
	}
	applyRTFFallback(msg)
	return &ParsedMSG{Message: msg, NamedProps: named}, nil
}

// ParseToEML decodes an MS-OXMSG file and renders it as RFC 5322 / MIME bytes via oxcmail.Export.
func ParseToEML(data []byte) ([]byte, error) {
	parsed, err := ParseWithNamedProps(data)
	if err != nil {
		return nil, err
	}
	opt := oxcmail.Options{
		PropName: func(id uint16) (mapi.PropertyName, bool, error) {
			name, ok := parsed.NamedProps[id]
			return name, ok, nil
		},
	}
	return oxcmail.Export(parsed.Message, opt)
}

func parseNameIDStorage(st *cfb.Entry) map[uint16]mapi.PropertyName {
	out := map[uint16]mapi.PropertyName{}
	if st == nil || !st.IsStorage {
		return out
	}
	guidsEntry := st.Child("__substg1.0_00020102")
	entriesEntry := st.Child("__substg1.0_00030102")
	stringsEntry := st.Child("__substg1.0_00040102")
	if entriesEntry == nil || len(entriesEntry.Data) < 8 {
		return out
	}
	guids := parseGUIDStream(guidsEntry)
	var strBytes []byte
	if stringsEntry != nil {
		strBytes = stringsEntry.Data
	}
	count := len(entriesEntry.Data) / 8
	for i := range count {
		off := i * 8
		nameVal := binary.LittleEndian.Uint32(entriesEntry.Data[off : off+4])
		idxKind := binary.LittleEndian.Uint32(entriesEntry.Data[off+4 : off+8])
		guidIdx := (idxKind >> 1) & 0x7FFF
		isStr := idxKind&1 == 1
		guid, ok := resolveNamedGUID(guidIdx, guids)
		if !ok {
			continue
		}
		propID := uint16(0x8000 + i)
		if !isStr {
			out[propID] = mapi.PropertyName{Kind: mapi.MnidID, GUID: guid, LID: nameVal}
			continue
		}
		if s, sOk := readNameIDString(strBytes, nameVal); sOk {
			out[propID] = mapi.PropertyName{Kind: mapi.MnidString, GUID: guid, Name: s}
		}
	}
	return out
}

func parseGUIDStream(e *cfb.Entry) []mapi.GUID {
	if e == nil || len(e.Data) < 16 {
		return nil
	}
	n := len(e.Data) / 16
	out := make([]mapi.GUID, n)
	for i := range n {
		out[i] = bytesGUID(e.Data[i*16 : i*16+16])
	}
	return out
}

func resolveNamedGUID(idx uint32, guids []mapi.GUID) (mapi.GUID, bool) {
	switch idx {
	case 1:
		return psMapi, true
	case 2:
		return mapi.PsPublicStrings, true
	default:
		pos := int(idx) - 3
		if pos < 0 || pos >= len(guids) {
			return mapi.GUID{}, false
		}
		return guids[pos], true
	}
}

func readNameIDString(buf []byte, off uint32) (string, bool) {
	if uint64(off)+4 > uint64(len(buf)) {
		return "", false
	}
	byteLen := binary.LittleEndian.Uint32(buf[off : off+4])
	end := uint64(off) + 4 + uint64(byteLen)
	if end > uint64(len(buf)) {
		return "", false
	}
	return decodeUTF16LE(buf[off+4 : end]), true
}

func parseMessageStorage(st *cfb.Entry, hdrLen, depth int) (*oxcmail.Message, error) {
	if depth > 8 {
		return nil, errors.New("oxmsg: embedded message nesting exceeds limit")
	}
	props, _, err := parseObjectProps(st, hdrLen)
	if err != nil {
		return nil, err
	}
	msg := &oxcmail.Message{Props: props}
	if err := parseRecipients(st, msg); err != nil {
		return nil, err
	}
	if err := parseAttachments(st, msg, depth); err != nil {
		return nil, err
	}
	return msg, nil
}

func parseRecipients(st *cfb.Entry, msg *oxcmail.Message) error {
	for i := range st.Children {
		c := st.Children[i]
		if !c.IsStorage || !strings.HasPrefix(strings.ToLower(c.Name), recipStoragePrefix) {
			continue
		}
		if len(msg.Recipients) >= maxRecipients {
			return errors.New("oxmsg: recipient count exceeds limit")
		}
		props, _, err := parseObjectProps(c, subObjHeaderLen)
		if err != nil {
			return err
		}
		msg.Recipients = append(msg.Recipients, props)
	}
	return nil
}

func parseAttachments(st *cfb.Entry, msg *oxcmail.Message, depth int) error {
	for i := range st.Children {
		c := st.Children[i]
		if !c.IsStorage || !strings.HasPrefix(strings.ToLower(c.Name), attachStoragePrefix) {
			continue
		}
		if len(msg.Attachments) >= maxAttachments {
			return errors.New("oxmsg: attachment count exceeds limit")
		}
		att, err := parseOneAttachment(c, depth)
		if err != nil {
			return err
		}
		msg.Attachments = append(msg.Attachments, att)
	}
	return nil
}

func parseOneAttachment(st *cfb.Entry, depth int) (oxcmail.Attachment, error) {
	props, _, err := parseObjectProps(st, subObjHeaderLen)
	if err != nil {
		return oxcmail.Attachment{}, err
	}
	if method, ok := props.Get(prAttachMethod); ok {
		if m, isInt := method.(int32); isInt && m == attachEmbeddedMsg {
			if sub := st.Child(embedStorageName); sub != nil && sub.IsStorage {
				em, emErr := parseMessageStorage(sub, embeddedHeaderLen, depth+1)
				if emErr != nil {
					return oxcmail.Attachment{}, emErr
				}
				if rawEML, eErr := oxcmail.Export(em, oxcmail.Options{}); eErr == nil {
					props.Set(mapi.PrAttachDataBin, rawEML)
				}
			}
		}
	}
	return oxcmail.Attachment{Props: props}, nil
}

func parseObjectProps(st *cfb.Entry, hdrLen int) (mapi.PropertyValues, uint32, error) {
	propStream := st.Child(propsStreamName)
	if propStream == nil || len(propStream.Data) < hdrLen {
		return nil, 0, errors.New("oxmsg: invalid or missing property stream")
	}
	data := propStream.Data[hdrLen:]
	count := len(data) / propEntryLen
	var out mapi.PropertyValues
	codepage := detectCodepage(data, count)
	for i := range count {
		off := i * propEntryLen
		tag := mapi.PropTag(binary.LittleEndian.Uint32(data[off : off+4]))
		rawVal := data[off+8 : off+16]
		if val, ok := decodePropertyValue(st, tag, rawVal, codepage); ok {
			out.Set(tag, val)
		}
	}
	return out, codepage, nil
}

func detectCodepage(data []byte, count int) uint32 {
	for i := range count {
		off := i * propEntryLen
		tag := mapi.PropTag(binary.LittleEndian.Uint32(data[off : off+4]))
		if tag == prInternetCPID {
			return binary.LittleEndian.Uint32(data[off+8 : off+12])
		}
	}
	return 1252
}

func decodePropertyValue(st *cfb.Entry, tag mapi.PropTag, rawVal []byte, cp uint32) (any, bool) {
	pt := tag.Type()
	if isFixedType(pt) {
		return decodeFixedValue(pt, rawVal)
	}
	if pt == mapi.PtObject {
		return nil, false
	}
	if isMultiValueType(pt) {
		return decodeMultiValue(st, tag, cp)
	}
	return decodeVariableValue(st, tag, cp)
}

func decodeFixedValue(pt mapi.PropType, b []byte) (any, bool) {
	switch pt {
	case mapi.PtShort:
		return int16(binary.LittleEndian.Uint16(b[0:2])), true
	case mapi.PtLong:
		return int32(binary.LittleEndian.Uint32(b[0:4])), true
	case mapi.PtError:
		return binary.LittleEndian.Uint32(b[0:4]), true
	case mapi.PtBoolean:
		return b[0] != 0, true
	case mapi.PtFloat:
		return math.Float32frombits(binary.LittleEndian.Uint32(b[0:4])), true
	case mapi.PtDouble, mapi.PtAppTime:
		return math.Float64frombits(binary.LittleEndian.Uint64(b[0:8])), true
	case mapi.PtCurrency, mapi.PtI8:
		return int64(binary.LittleEndian.Uint64(b[0:8])), true
	case mapi.PtSysTime:
		return binary.LittleEndian.Uint64(b[0:8]), true
	default:
		return nil, false
	}
}

func decodeVariableValue(st *cfb.Entry, tag mapi.PropTag, cp uint32) (any, bool) {
	entry := st.Child(substgPrefix + hexTag(tag))
	if entry == nil {
		return nil, false
	}
	switch tag.Type() {
	case mapi.PtUnicode:
		return decodeUTF16LE(entry.Data), true
	case mapi.PtString8:
		return decodeString8(entry.Data, cp), true
	case mapi.PtBinary:
		return entry.Data, true
	case mapi.PtCLSID:
		if len(entry.Data) < 16 {
			return nil, false
		}
		return bytesGUID(entry.Data), true
	default:
		return nil, false
	}
}

func decodeMultiValue(st *cfb.Entry, tag mapi.PropTag, cp uint32) (any, bool) {
	pt := tag.Type()
	if isMultiVarType(pt) {
		return decodeMultiVar(st, tag, cp)
	}
	entry := st.Child(substgPrefix + hexTag(tag))
	if entry == nil || len(entry.Data) == 0 {
		return nil, false
	}
	switch pt {
	case mapi.PtMvLong:
		n := len(entry.Data) / 4
		out := make([]int32, n)
		for i := range n {
			out[i] = int32(binary.LittleEndian.Uint32(entry.Data[i*4 : i*4+4]))
		}
		return out, true
	case mapi.PtMvI8:
		n := len(entry.Data) / 8
		out := make([]int64, n)
		for i := range n {
			out[i] = int64(binary.LittleEndian.Uint64(entry.Data[i*8 : i*8+8]))
		}
		return out, true
	default:
		return nil, false
	}
}

func decodeMultiVar(st *cfb.Entry, tag mapi.PropTag, cp uint32) (any, bool) {
	lenEntry := st.Child(substgPrefix + hexTag(tag))
	if lenEntry == nil {
		return nil, false
	}
	prefix := substgPrefix + hexTag(tag) + "-"
	switch tag.Type() {
	case mapi.PtMvUnicode:
		return readMultiStrings(st, prefix, len(lenEntry.Data)/4, decodeUTF16LE), true
	case mapi.PtMvString8:
		return readMultiStrings(st, prefix, len(lenEntry.Data)/4, func(b []byte) string {
			return decodeString8(b, cp)
		}), true
	case mapi.PtMvBinary:
		return readMultiBinary(st, prefix, len(lenEntry.Data)/8), true
	default:
		return nil, false
	}
}

func readMultiStrings(st *cfb.Entry, prefix string, n int, decode func([]byte) string) []string {
	out := make([]string, 0, n)
	for i := range n {
		if e := st.Child(prefix + hexIdx(i)); e != nil {
			out = append(out, decode(e.Data))
		}
	}
	return out
}

func readMultiBinary(st *cfb.Entry, prefix string, n int) [][]byte {
	out := make([][]byte, 0, n)
	for i := range n {
		if e := st.Child(prefix + hexIdx(i)); e != nil {
			out = append(out, e.Data)
		}
	}
	return out
}

func applyRTFFallback(msg *oxcmail.Message) {
	hasPlain := propNonEmptyString(msg.Props, mapi.PrBody)
	hasHTML := msg.Props.Has(mapi.PrHTML)
	if hasPlain || hasHTML {
		return
	}
	v, ok := msg.Props.Get(prRtfCompressed)
	if !ok {
		return
	}
	raw, isBytes := v.([]byte)
	if !isBytes || len(raw) == 0 {
		return
	}
	rtf := decompressRTF(raw)
	if len(rtf) == 0 {
		return
	}
	plain, html := extractTextFromRTF(rtf)
	if html != "" {
		msg.Props.Set(mapi.PrHTML, []byte(html))
	}
	if plain != "" {
		msg.Props.Set(mapi.PrBody, plain)
	}
}

func propNonEmptyString(pv mapi.PropertyValues, tag mapi.PropTag) bool {
	v, ok := pv.GetAnyCharset(tag)
	if !ok || v == nil {
		return false
	}
	s, isStr := v.(string)
	return isStr && strings.TrimSpace(s) != ""
}
