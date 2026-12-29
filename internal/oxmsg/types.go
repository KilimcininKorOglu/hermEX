// Package oxmsg implements a pure-Go Microsoft Outlook (.msg / MS-OXMSG)
// reader, writer, and objectstore import/export bridge built on internal/cfb
// and internal/oxcmail.
package oxmsg

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"

	"hermex/internal/mapi"
	hxmime "hermex/internal/mime"
)

// MS-OXMSG constants ([MS-OXMSG] Sections 2.1, 2.2, and 2.4).
const (
	StoreUnicodeOK = uint32(0x00040000)

	propAttrMandatory = uint32(0x00000001)
	propAttrReadable  = uint32(0x00000002)
	propAttrWritable  = uint32(0x00000004)
	defaultPropFlags  = propAttrMandatory | propAttrReadable | propAttrWritable

	topLevelHeaderLen = 32
	embeddedHeaderLen = 24
	subObjHeaderLen   = 8
	propEntryLen      = 16

	maxRecipients  = 2048
	maxAttachments = 2048

	attachByValue     = int32(1)
	attachEmbeddedMsg = int32(5)
	attachStorage     = int32(6)

	propsStreamName     = "__properties_version1.0"
	substgPrefix        = "__substg1.0_"
	nameidStorageName   = "__nameid_version1.0"
	recipStoragePrefix  = "__recip_version1.0_#"
	attachStoragePrefix = "__attach_version1.0_#"
	embedStorageName    = "__substg1.0_3701000D"
)

var (
	prStoreSupportMask = mapi.MakeTag(0x340D, mapi.PtLong)
	prRtfCompressed    = mapi.MakeTag(0x1009, mapi.PtBinary)
	prInternetCPID     = mapi.MakeTag(0x3FDE, mapi.PtLong)
	prAttachMethod     = mapi.PrAttachMethod
	prRowID            = mapi.MakeTag(0x3000, mapi.PtLong)
	prAttachNum        = mapi.MakeTag(0x0E21, mapi.PtLong)
	prRecipientType    = mapi.PrRecipientType
)

func isFixedType(pt mapi.PropType) bool {
	switch pt {
	case mapi.PtShort, mapi.PtLong, mapi.PtFloat, mapi.PtDouble,
		mapi.PtCurrency, mapi.PtAppTime, mapi.PtError, mapi.PtBoolean,
		mapi.PtI8, mapi.PtSysTime:
		return true
	default:
		return false
	}
}

func isMultiValueType(pt mapi.PropType) bool {
	return pt.IsMultivalue()
}

func isMultiVarType(pt mapi.PropType) bool {
	return pt == mapi.PtMvBinary || pt == mapi.PtMvString8 || pt == mapi.PtMvUnicode
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], u[i])
	}
	return out
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, 0, n)
	for i := range n {
		c := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func decodeString8(b []byte, codepage uint32) string {
	trim := b
	for i := range trim {
		if trim[i] == 0 {
			trim = trim[:i]
			break
		}
	}
	charset := codepageCharset(codepage)
	return hxmime.DecodeCharset(trim, charset)
}

func codepageCharset(cp uint32) string {
	switch cp {
	case 65001:
		return "utf-8"
	case 1254:
		return "windows-1254"
	case 28599:
		return "iso-8859-9"
	case 28591:
		return "iso-8859-1"
	case 1250:
		return "windows-1250"
	case 1251:
		return "windows-1251"
	default:
		return "windows-1252"
	}
}

func msOXMSGRefCRC32(data []byte) uint32 {
	var tbl [256]uint32
	for i := range 256 {
		c := uint32(i)
		for range 8 {
			if c&1 != 0 {
				c = 0xEDB88320 ^ (c >> 1)
			} else {
				c >>= 1
			}
		}
		tbl[i] = c
	}
	var crc uint32
	for i := range data {
		crc = tbl[(crc^uint32(data[i]))&0xFF] ^ (crc >> 8)
	}
	return crc
}

func namedStreamCRC(guid mapi.GUID, name string) uint32 {
	key := name
	if guid == mapi.PsInternetHeaders {
		key = strings.ToLower(name)
	}
	return msOXMSGRefCRC32(encodeUTF16LE(key))
}

func hexTag(tag mapi.PropTag) string {
	const hexChars = "0123456789ABCDEF"
	v := uint32(tag)
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = hexChars[v&0xF]
		v >>= 4
	}
	return string(b[:])
}

func hexIdx(idx int) string {
	const hexChars = "0123456789ABCDEF"
	// #nosec G115 -- attachment/recipient index fits in uint32 per [MS-OXMSG]
	v := uint32(idx)
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = hexChars[v&0xF]
		v >>= 4
	}
	return string(b[:])
}

// psMapi {00020328-0000-0000-C000-000000000046} per [MS-OXPROPS] Section 1.3.2.
var psMapi = mapi.GUID{Data1: 0x00020328, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}

func guidBytes(g mapi.GUID) [16]byte {
	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:4], g.Data1)
	binary.LittleEndian.PutUint16(out[4:6], g.Data2)
	binary.LittleEndian.PutUint16(out[6:8], g.Data3)
	copy(out[8:16], g.Data4[:])
	return out
}

func bytesGUID(b []byte) mapi.GUID {
	var g mapi.GUID
	g.Data1 = binary.LittleEndian.Uint32(b[0:4])
	g.Data2 = binary.LittleEndian.Uint16(b[4:6])
	g.Data3 = binary.LittleEndian.Uint16(b[6:8])
	copy(g.Data4[:], b[8:16])
	return g
}
