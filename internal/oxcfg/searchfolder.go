package oxcfg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"unicode/utf16"

	"hermex/internal/mapi"
)

// SearchFolderDefClass is the FAI message class of a persistent search folder
// definition stored in the mailbox's Common Views folder ([MS-OXOSRCH] 2.2.1.1.1).
const SearchFolderDefClass = "IPM.Microsoft.WunderBar.SFInfo"

// SearchFolderDefVersion is the wire version of PidTagSearchFolderDefinition
// in network byte order ([MS-OXOSRCH] 2.2.1.2.8).
const SearchFolderDefVersion uint32 = 0x04100000

// SearchFolderTemplateCustom is the custom search template ID ([MS-OXOSRCH] 2.2.3.15).
const SearchFolderTemplateCustom int32 = 1

// PidTagSearchFolderStorageType flag bits ([MS-OXOSRCH] 2.2.1.2.6).
const (
	SFStorageFlagB uint32 = 0x00000040 // FolderList2 present
	SFStorageFlagC uint32 = 0x00000020 // FolderList1 present
	SFStorageFlagD uint32 = 0x00000010 // AdvancedSearch present
	SFStorageFlagE uint32 = 0x00000008 // SearchRestriction present
	SFStorageFlagF uint32 = 0x00000004 // Addresses present
	SFStorageFlagG uint32 = 0x00000002 // TextSearch present
	SFStorageFlagH uint32 = 0x00000001 // NumericalSearch used
	SFStorageFlagJ uint32 = 0x00004000 // Daily refresh
	SFStorageFlagK uint32 = 0x00002000 // Weekly refresh
	SFStorageFlagL uint32 = 0x00001000 // Monthly refresh
)

// Extended folder flag subproperty IDs ([MS-OXOCFG] 2.2.7.1).
const (
	ExtFlagIDExtendedFlags     uint8 = 0x01
	ExtFlagIDSearchFolderID    uint8 = 0x02
	ExtFlagIDSearchFolderTag   uint8 = 0x03
	ExtFlagIDToDoFolderVersion uint8 = 0x05
)

// ExtendedFolderFlags values for count display ([MS-OXOCFG] 2.2.7.1.2).
const (
	ExtFolderDisplayDefault uint32 = 0x00
	ExtFolderDisplayUnread  uint32 = 0x01
	ExtFolderDisplayTotal   uint32 = 0x02
)

// PersistData IDs for PidTagAdditionalRenEntryIdsEx ([MS-OXOSFLD] 2.2.5.1).
const (
	RenPersistSentinel        uint16 = 0x0000
	RenPersistConvActions     uint16 = 0x8006
	RenPersistCombinedActions uint16 = 0x8007
	RenPersistIMContacts      uint16 = 0x800A
	RenPersistQuickContacts   uint16 = 0x800B
)

// PersistElement IDs inside PersistData ([MS-OXOSFLD] 2.2.5.2).
const (
	RenElemSentinel uint16 = 0x0000
	RenElemEntryID  uint16 = 0x0001
	RenElemHeader   uint16 = 0x0002
)

var (
	errTruncated = errors.New("oxcfg: truncated binary structure")
	errBadData   = errors.New("oxcfg: invalid binary structure")
)

var filetimeEpoch = time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)

// MinutesSince1601 converts t to whole minutes since 1601-01-01T00:00:00Z,
// the unit used by PidTagSearchFolderLastUsed and PidTagSearchFolderExpiration.
func MinutesSince1601(t time.Time) int32 {
	if t.IsZero() {
		return 0
	}
	mins := int64(t.UTC().Sub(filetimeEpoch) / time.Minute)
	if mins < 0 {
		return 0
	}
	if mins > 0x7FFFFFFF {
		return 0x7FFFFFFF
	}
	return int32(mins) // #nosec G115 -- clamped into [0, MaxInt32]
}

// ExtendedFolderFlagUnknown preserves an unrecognized TLV subproperty in
// PidTagExtendedFolderFlags verbatim.
type ExtendedFolderFlagUnknown struct {
	ID   uint8
	Data []byte
}

// ExtendedFolderFlags models the TLV stream stored in PidTagExtendedFolderFlags
// ([MS-OXOCFG] 2.2.7.1, [MS-OXOSRCH] 2.2.2.1.2).
type ExtendedFolderFlags struct {
	HasExtendedFlags   bool
	ExtendedFlags      uint32
	HasSearchFolderID  bool
	SearchFolderID     mapi.GUID
	HasSearchFolderTag bool
	SearchFolderTag    uint32
	HasToDoVersion     bool
	ToDoFolderVersion  uint32
	Unknown            []ExtendedFolderFlagUnknown
}

// DecodeExtendedFolderFlags parses PidTagExtendedFolderFlags while keeping
// unknown subproperties for lossless re-encoding.
func DecodeExtendedFolderFlags(raw []byte) (ExtendedFolderFlags, error) {
	var out ExtendedFolderFlags
	pos := 0
	for pos < len(raw) {
		if pos+2 > len(raw) {
			return out, errTruncated
		}
		id := raw[pos]
		cb := int(raw[pos+1])
		pos += 2
		if pos+cb > len(raw) {
			return out, errTruncated
		}
		data := raw[pos : pos+cb]
		pos += cb
		applyExtendedFlagSubprop(&out, id, data)
	}
	return out, nil
}

func applyExtendedFlagSubprop(out *ExtendedFolderFlags, id uint8, data []byte) {
	switch id {
	case ExtFlagIDExtendedFlags:
		if len(data) == 4 {
			out.HasExtendedFlags = true
			out.ExtendedFlags = binary.LittleEndian.Uint32(data)
		} else {
			out.Unknown = append(out.Unknown, ExtendedFolderFlagUnknown{ID: id, Data: bytes.Clone(data)})
		}
	case ExtFlagIDSearchFolderID:
		if len(data) == 16 {
			out.HasSearchFolderID = true
			out.SearchFolderID = decodeGUIDLE(data)
		} else {
			out.Unknown = append(out.Unknown, ExtendedFolderFlagUnknown{ID: id, Data: bytes.Clone(data)})
		}
	case ExtFlagIDSearchFolderTag:
		if len(data) == 4 {
			out.HasSearchFolderTag = true
			out.SearchFolderTag = binary.LittleEndian.Uint32(data)
		} else {
			out.Unknown = append(out.Unknown, ExtendedFolderFlagUnknown{ID: id, Data: bytes.Clone(data)})
		}
	case ExtFlagIDToDoFolderVersion:
		if len(data) == 4 {
			out.HasToDoVersion = true
			out.ToDoFolderVersion = binary.LittleEndian.Uint32(data)
		} else {
			out.Unknown = append(out.Unknown, ExtendedFolderFlagUnknown{ID: id, Data: bytes.Clone(data)})
		}
	default:
		out.Unknown = append(out.Unknown, ExtendedFolderFlagUnknown{ID: id, Data: bytes.Clone(data)})
	}
}

// EncodeExtendedFolderFlags serializes ExtendedFolderFlags into a TLV stream.
func EncodeExtendedFolderFlags(f ExtendedFolderFlags) ([]byte, error) {
	var buf bytes.Buffer
	if f.HasExtendedFlags {
		writeTLV32(&buf, ExtFlagIDExtendedFlags, f.ExtendedFlags)
	}
	if f.HasSearchFolderID {
		mustWriteByte(&buf, ExtFlagIDSearchFolderID)
		mustWriteByte(&buf, 16)
		mustWriteBytes(&buf, encodeGUIDLE(f.SearchFolderID))
	}
	if f.HasSearchFolderTag {
		writeTLV32(&buf, ExtFlagIDSearchFolderTag, f.SearchFolderTag)
	}
	if f.HasToDoVersion {
		writeTLV32(&buf, ExtFlagIDToDoFolderVersion, f.ToDoFolderVersion)
	}
	for i := range f.Unknown {
		u := f.Unknown[i]
		if len(u.Data) > 255 {
			return nil, fmt.Errorf("oxcfg: extended folder flag %#x exceeds 255 bytes", u.ID)
		}
		mustWriteByte(&buf, u.ID)
		mustWriteByte(&buf, uint8(len(u.Data))) // #nosec G115 -- checked <= 255
		mustWriteBytes(&buf, u.Data)
	}
	return buf.Bytes(), nil
}

func mustWriteBytes(buf *bytes.Buffer, data []byte) {
	if _, err := buf.Write(data); err != nil {
		panic(fmt.Sprintf("oxcfg: buffer write: %v", err))
	}
}

func mustWriteByte(buf *bytes.Buffer, b byte) {
	if err := buf.WriteByte(b); err != nil {
		panic(fmt.Sprintf("oxcfg: buffer write byte: %v", err))
	}
}

func mustWriteString(buf *bytes.Buffer, s string) {
	if _, err := buf.WriteString(s); err != nil {
		panic(fmt.Sprintf("oxcfg: buffer write string: %v", err))
	}
}

func writeTLV32(buf *bytes.Buffer, id uint8, val uint32) {
	var tmp [6]byte
	tmp[0] = id
	tmp[1] = 4
	binary.LittleEndian.PutUint32(tmp[2:], val)
	mustWriteBytes(buf, tmp[:])
}

func encodeGUIDLE(g mapi.GUID) []byte {
	var b [16]byte
	binary.LittleEndian.PutUint32(b[0:4], g.Data1)
	binary.LittleEndian.PutUint16(b[4:6], g.Data2)
	binary.LittleEndian.PutUint16(b[6:8], g.Data3)
	copy(b[8:16], g.Data4[:])
	return b[:]
}

func decodeGUIDLE(b []byte) mapi.GUID {
	var g mapi.GUID
	g.Data1 = binary.LittleEndian.Uint32(b[0:4])
	g.Data2 = binary.LittleEndian.Uint16(b[4:6])
	g.Data3 = binary.LittleEndian.Uint16(b[6:8])
	copy(g.Data4[:], b[8:16])
	return g
}

// RenPersistElement is one element inside a PersistData block ([MS-OXOSFLD] 2.2.5.2).
type RenPersistElement struct {
	ID   uint16
	Data []byte
}

// RenPersistBlock is one PersistData structure in PidTagAdditionalRenEntryIdsEx.
type RenPersistBlock struct {
	ID       uint16
	Elements []RenPersistElement
}

// DecodeAdditionalRenEntryIdsEx parses PidTagAdditionalRenEntryIdsEx while
// preserving unknown PersistData and PersistElement entries.
func DecodeAdditionalRenEntryIdsEx(raw []byte) ([]RenPersistBlock, error) {
	var blocks []RenPersistBlock
	pos := 0
	for pos < len(raw) {
		if pos+4 > len(raw) {
			return nil, errTruncated
		}
		pid := binary.LittleEndian.Uint16(raw[pos : pos+2])
		sz := int(binary.LittleEndian.Uint16(raw[pos+2 : pos+4]))
		pos += 4
		if pid == RenPersistSentinel {
			break
		}
		if pos+sz > len(raw) {
			return nil, errTruncated
		}
		elems, err := decodeRenElements(raw[pos : pos+sz])
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, RenPersistBlock{ID: pid, Elements: elems})
		pos += sz
	}
	return blocks, nil
}

func decodeRenElements(raw []byte) ([]RenPersistElement, error) {
	var elems []RenPersistElement
	pos := 0
	for pos < len(raw) {
		if pos+4 > len(raw) {
			return nil, errTruncated
		}
		eid := binary.LittleEndian.Uint16(raw[pos : pos+2])
		sz := int(binary.LittleEndian.Uint16(raw[pos+2 : pos+4]))
		pos += 4
		if eid == RenElemSentinel {
			break
		}
		if pos+sz > len(raw) {
			return nil, errTruncated
		}
		elems = append(elems, RenPersistElement{ID: eid, Data: bytes.Clone(raw[pos : pos+sz])})
		pos += sz
	}
	return elems, nil
}

// EncodeAdditionalRenEntryIdsEx serializes PersistData blocks and appends the
// terminating PERSIST_SENTINEL block.
func EncodeAdditionalRenEntryIdsEx(blocks []RenPersistBlock) ([]byte, error) {
	var buf bytes.Buffer
	for i := range blocks {
		b := blocks[i]
		elemBytes, err := encodeRenElements(b.Elements)
		if err != nil {
			return nil, err
		}
		if len(elemBytes) > 0xFFFF {
			return nil, fmt.Errorf("oxcfg: persist block %#x too large", b.ID)
		}
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], b.ID)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(elemBytes))) // #nosec G115 -- checked <= 0xFFFF
		mustWriteBytes(&buf, hdr[:])
		mustWriteBytes(&buf, elemBytes)
	}
	mustWriteBytes(&buf, []byte{0, 0, 0, 0})
	return buf.Bytes(), nil
}

func encodeRenElements(elems []RenPersistElement) ([]byte, error) {
	var buf bytes.Buffer
	for i := range elems {
		e := elems[i]
		if len(e.Data) > 0xFFFF {
			return nil, fmt.Errorf("oxcfg: persist element %#x too large", e.ID)
		}
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], e.ID)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(e.Data))) // #nosec G115 -- checked <= 0xFFFF
		mustWriteBytes(&buf, hdr[:])
		mustWriteBytes(&buf, e.Data)
	}
	mustWriteBytes(&buf, []byte{0, 0, 0, 0})
	return buf.Bytes(), nil
}

// FindAdditionalRenEntryID returns the EntryID stored under persistID, if any.
func FindAdditionalRenEntryID(blocks []RenPersistBlock, persistID uint16) ([]byte, bool) {
	for i := range blocks {
		if blocks[i].ID != persistID {
			continue
		}
		for j := range blocks[i].Elements {
			if blocks[i].Elements[j].ID == RenElemEntryID && len(blocks[i].Elements[j].Data) > 0 {
				return bytes.Clone(blocks[i].Elements[j].Data), true
			}
		}
	}
	return nil, false
}

// UpsertAdditionalRenEntryID replaces or appends the EntryID for persistID while
// preserving all other PersistData blocks and unknown elements.
func UpsertAdditionalRenEntryID(blocks []RenPersistBlock, persistID uint16, entryID []byte) []RenPersistBlock {
	out := make([]RenPersistBlock, 0, len(blocks)+1)
	updated := false
	for i := range blocks {
		b := blocks[i]
		if b.ID != persistID {
			out = append(out, b)
			continue
		}
		updated = true
		out = append(out, replaceRenEntryID(b, entryID))
	}
	if !updated {
		out = append(out, RenPersistBlock{
			ID: persistID,
			Elements: []RenPersistElement{
				{ID: RenElemHeader, Data: []byte{0, 0, 0, 0}},
				{ID: RenElemEntryID, Data: bytes.Clone(entryID)},
			},
		})
	}
	return out
}

func replaceRenEntryID(b RenPersistBlock, entryID []byte) RenPersistBlock {
	elems := make([]RenPersistElement, 0, len(b.Elements)+1)
	replaced := false
	for i := range b.Elements {
		if b.Elements[i].ID == RenElemEntryID {
			elems = append(elems, RenPersistElement{ID: RenElemEntryID, Data: bytes.Clone(entryID)})
			replaced = true
		} else {
			elems = append(elems, b.Elements[i])
		}
	}
	if !replaced {
		elems = append(elems, RenPersistElement{ID: RenElemEntryID, Data: bytes.Clone(entryID)})
	}
	b.Elements = elems
	return b
}

// SearchFolderDefinition models PidTagSearchFolderDefinition ([MS-OXOSRCH] 2.2.1.2.8).
type SearchFolderDefinition struct {
	Version         uint32
	StorageType     uint32
	NumericalSearch uint32
	TextSearch      string
	SkipBlock1      []byte
	DeepSearch      bool
	FolderList1     string
	FolderList2     [][]byte
	Addresses       []byte
	SkipBlock2      []byte
	Restriction     *mapi.Restriction
	AdvancedSearch  []byte
	SkipBlock3      []byte
}

// EncodeSearchFolderDef serializes def into PidTagSearchFolderDefinition bytes.
func EncodeSearchFolderDef(def SearchFolderDefinition) ([]byte, error) {
	ver := def.Version
	if ver == 0 {
		ver = SearchFolderDefVersion
	}
	st := normalizeSFStorageFlags(def)
	var buf bytes.Buffer
	writeBE32(&buf, ver)
	writeBE32(&buf, st)
	writeBE32(&buf, def.NumericalSearch)
	if err := writeSFOptionalStr(&buf, st&SFStorageFlagG != 0, def.TextSearch); err != nil {
		return nil, err
	}
	writeSkipBlock(&buf, def.SkipBlock1)
	writeSFDeepAndFolders(&buf, st, def)
	if err := writeSFBody(&buf, st, def); err != nil {
		return nil, err
	}
	writeSkipBlock(&buf, def.SkipBlock3)
	return buf.Bytes(), nil
}

func normalizeSFStorageFlags(def SearchFolderDefinition) uint32 {
	st := def.StorageType
	if len(def.FolderList2) > 0 {
		st |= SFStorageFlagB
	}
	if def.FolderList1 != "" {
		st |= SFStorageFlagC
	}
	if len(def.AdvancedSearch) > 0 {
		st |= SFStorageFlagD
	}
	if def.Restriction != nil {
		st |= SFStorageFlagE
	}
	if len(def.Addresses) > 0 {
		st |= SFStorageFlagF
	}
	if def.TextSearch != "" {
		st |= SFStorageFlagG
	}
	if def.NumericalSearch != 0 {
		st |= SFStorageFlagH
	}
	return st
}

func writeSFDeepAndFolders(buf *bytes.Buffer, st uint32, def SearchFolderDefinition) {
	deep := uint32(0)
	if def.DeepSearch {
		deep = 1
	}
	writeLE32(buf, deep)
	if err := writeSFOptionalStr(buf, st&SFStorageFlagC != 0, def.FolderList1); err != nil {
		writeLE32(buf, 0)
	}
	if st&SFStorageFlagB != 0 {
		el := encodeEntryList(def.FolderList2)
		writeLE32(buf, uint32(len(el))) // #nosec G115 -- bounded EntryList length
		mustWriteBytes(buf, el)
	} else {
		writeLE32(buf, 0)
	}
}

func writeSFBody(buf *bytes.Buffer, st uint32, def SearchFolderDefinition) error {
	if st&SFStorageFlagF != 0 {
		mustWriteBytes(buf, def.Addresses)
	}
	writeSkipBlock(buf, def.SkipBlock2)
	if st&SFStorageFlagE != 0 && def.Restriction != nil {
		if err := encodeSFRestriction(buf, *def.Restriction); err != nil {
			return err
		}
	}
	if st&SFStorageFlagD != 0 {
		var lenBuf [8]byte
		binary.LittleEndian.PutUint32(lenBuf[0:4], uint32(len(def.AdvancedSearch))) // #nosec G115 -- bounded byte slice
		mustWriteBytes(buf, lenBuf[:])
		mustWriteBytes(buf, def.AdvancedSearch)
	}
	return nil
}

func writeBE32(buf *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	mustWriteBytes(buf, b[:])
}

func writeLE32(buf *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	mustWriteBytes(buf, b[:])
}

func writeSkipBlock(buf *bytes.Buffer, data []byte) {
	writeLE32(buf, uint32(len(data))) // #nosec G115 -- bounded skip block length
	mustWriteBytes(buf, data)
}

func writeSFOptionalStr(buf *bytes.Buffer, present bool, s string) error {
	if !present {
		mustWriteByte(buf, 0)
		return nil
	}
	u16 := utf16.Encode([]rune(s))
	if len(u16) > 0xFFFF {
		return errors.New("oxcfg: search folder string exceeds 65535 characters")
	}
	if len(u16) >= 255 {
		mustWriteByte(buf, 255)
		var ext [2]byte
		binary.LittleEndian.PutUint16(ext[:], uint16(len(u16))) // #nosec G115 -- checked <= 0xFFFF
		mustWriteBytes(buf, ext[:])
	} else {
		mustWriteByte(buf, uint8(len(u16))) // #nosec G115 -- checked < 255
	}
	for _, cu := range u16 {
		var c [2]byte
		binary.LittleEndian.PutUint16(c[:], cu)
		mustWriteBytes(buf, c[:])
	}
	return nil
}

func encodeEntryList(entries [][]byte) []byte {
	var buf bytes.Buffer
	writeLE32(&buf, uint32(len(entries))) // #nosec G115 -- entry count
	writeLE32(&buf, 0)                    // reserved
	for i := range entries {
		writeLE32(&buf, uint32(len(entries[i]))) // #nosec G115 -- entry length
		writeLE32(&buf, 0)                       // pad
	}
	for i := range entries {
		mustWriteBytes(&buf, entries[i])
	}
	return buf.Bytes()
}

type sfReader struct {
	b   []byte
	pos int
}

func (r *sfReader) take(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, errTruncated
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *sfReader) u8() (uint8, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *sfReader) u16LE() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

func (r *sfReader) u32LE() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *sfReader) u32BE() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *sfReader) sfString(present bool) (string, error) {
	n8, err := r.u8()
	if err != nil {
		return "", err
	}
	if !present {
		return "", nil
	}
	chars := int(n8)
	if n8 == 255 {
		n16, err16 := r.u16LE()
		if err16 != nil {
			return "", err16
		}
		chars = int(n16)
	}
	raw, err := r.take(chars * 2)
	if err != nil {
		return "", err
	}
	return decodeUTF16LE(raw), nil
}

func (r *sfReader) skipBlock() ([]byte, error) {
	n, err := r.u32LE()
	if err != nil {
		return nil, err
	}
	data, err := r.take(int(n))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}
	return bytes.Clone(data), nil
}

// DecodeSearchFolderDef parses PidTagSearchFolderDefinition ([MS-OXOSRCH] 2.2.1.2.8).
func DecodeSearchFolderDef(raw []byte) (SearchFolderDefinition, error) {
	var def SearchFolderDefinition
	r := &sfReader{b: raw}
	if err := readSFHeader(r, &def); err != nil {
		return def, err
	}
	if err := readSFFolders(r, &def); err != nil {
		return def, err
	}
	if err := readSFTail(r, &def); err != nil {
		return def, err
	}
	return def, nil
}

func readSFHeader(r *sfReader, def *SearchFolderDefinition) error {
	var err error
	if def.Version, err = r.u32BE(); err != nil {
		return err
	}
	if def.StorageType, err = r.u32BE(); err != nil {
		return err
	}
	if def.NumericalSearch, err = r.u32BE(); err != nil {
		return err
	}
	if def.TextSearch, err = r.sfString(def.StorageType&SFStorageFlagG != 0); err != nil {
		return err
	}
	def.SkipBlock1, err = r.skipBlock()
	return err
}

func readSFFolders(r *sfReader, def *SearchFolderDefinition) error {
	deep, err := r.u32LE()
	if err != nil {
		return err
	}
	def.DeepSearch = deep != 0
	if def.FolderList1, err = r.sfString(def.StorageType&SFStorageFlagC != 0); err != nil {
		return err
	}
	fl2Len, err := r.u32LE()
	if err != nil {
		return err
	}
	if def.StorageType&SFStorageFlagB == 0 || fl2Len == 0 {
		return nil
	}
	fl2Bytes, err := r.take(int(fl2Len))
	if err != nil {
		return err
	}
	def.FolderList2, err = decodeEntryList(fl2Bytes)
	return err
}

func readSFTail(r *sfReader, def *SearchFolderDefinition) error {
	var err error
	if def.StorageType&SFStorageFlagF != 0 {
		if def.Addresses, err = r.readAddressListRaw(); err != nil {
			return err
		}
	}
	if def.SkipBlock2, err = r.skipBlock(); err != nil {
		return err
	}
	if err = readSFRestrictionAndAdv(r, def); err != nil {
		return err
	}
	if r.pos < len(r.b) {
		def.SkipBlock3, err = r.skipBlock()
	}
	return err
}

func readSFRestrictionAndAdv(r *sfReader, def *SearchFolderDefinition) error {
	if def.StorageType&SFStorageFlagE != 0 {
		res, err := decodeSFRestriction(r)
		if err != nil {
			return err
		}
		def.Restriction = &res
	}
	if def.StorageType&SFStorageFlagD != 0 {
		adv, err := r.readAdvancedSearch()
		if err != nil {
			return err
		}
		def.AdvancedSearch = adv
	}
	return nil
}

func (r *sfReader) readAdvancedSearch() ([]byte, error) {
	lo, lErr := r.u32LE()
	hi, hErr := r.u32LE()
	if lErr != nil || hErr != nil {
		return nil, errTruncated
	}
	n := uint64(hi)<<32 | uint64(lo)
	adv, aErr := r.take(int(n)) // #nosec G115 -- take rejects out-of-range
	if aErr != nil {
		return nil, aErr
	}
	return bytes.Clone(adv), nil
}

func (r *sfReader) readAddressListRaw() ([]byte, error) {
	start := r.pos
	count, err := r.u32LE()
	if err != nil {
		return nil, err
	}
	for range count {
		if err := r.skipAddressEntry(); err != nil {
			return nil, err
		}
	}
	return bytes.Clone(r.b[start:r.pos]), nil
}

func (r *sfReader) skipAddressEntry() error {
	propCount, err := r.u32LE()
	if err != nil {
		return err
	}
	if _, err := r.u32LE(); err != nil {
		return err
	}
	for range propCount {
		if _, err := decodeSFPropVal(r); err != nil {
			return err
		}
	}
	return nil
}

func decodeEntryList(raw []byte) ([][]byte, error) {
	r := &sfReader{b: raw}
	count, err := r.u32LE()
	if err != nil {
		return nil, err
	}
	if _, err := r.u32LE(); err != nil {
		return nil, err
	}
	sizes := make([]int, count)
	for i := range sizes {
		sz, sErr := r.u32LE()
		if sErr != nil {
			return nil, sErr
		}
		if _, pErr := r.u32LE(); pErr != nil {
			return nil, pErr
		}
		sizes[i] = int(sz)
	}
	out := make([][]byte, 0, count)
	for i := range sizes {
		entry, eErr := r.take(sizes[i])
		if eErr != nil {
			return nil, eErr
		}
		out = append(out, bytes.Clone(entry))
	}
	return out, nil
}

func encodeSFRestriction(buf *bytes.Buffer, res mapi.Restriction) error {
	writeLE32(buf, uint32(res.Type))
	if handled, err := encodeSFCompositeRestriction(buf, res); handled {
		return err
	}
	return encodeSFLeafRestriction(buf, res)
}

func encodeSFCompositeRestriction(buf *bytes.Buffer, res mapi.Restriction) (bool, error) {
	switch res.Type {
	case mapi.ResAnd, mapi.ResOr:
		return true, encodeSFMulti(buf, res.Value)
	case mapi.ResNot:
		sub, ok := res.Value.(mapi.Restriction)
		if !ok {
			return true, errBadData
		}
		return true, encodeSFRestriction(buf, sub)
	case mapi.ResComment:
		return true, encodeSFComment(buf, res.Value)
	case mapi.ResCount:
		c, ok := res.Value.(mapi.CountRestriction)
		if !ok {
			return true, errBadData
		}
		return true, encodeSFRestriction(buf, c.SubRes)
	default:
		return false, nil
	}
}

func encodeSFLeafRestriction(buf *bytes.Buffer, res mapi.Restriction) error {
	switch res.Type {
	case mapi.ResContent:
		return encodeSFContent(buf, res.Value)
	case mapi.ResProperty:
		return encodeSFProperty(buf, res.Value)
	case mapi.ResPropCompare:
		return encodeSFCompare(buf, res.Value)
	case mapi.ResBitmask:
		return encodeSFBitmask(buf, res.Value)
	case mapi.ResExist:
		return encodeSFExist(buf, res.Value)
	default:
		return fmt.Errorf("oxcfg: unsupported search folder restriction %#x", res.Type)
	}
}

func encodeSFMulti(buf *bytes.Buffer, v any) error {
	kids, ok := v.([]mapi.Restriction)
	if !ok {
		return errBadData
	}
	writeLE32(buf, uint32(len(kids))) // #nosec G115 -- restriction child count
	for i := range kids {
		if err := encodeSFRestriction(buf, kids[i]); err != nil {
			return err
		}
	}
	return nil
}

func encodeSFContent(buf *bytes.Buffer, v any) error {
	c, ok := v.(mapi.ContentRestriction)
	if !ok {
		return errBadData
	}
	writeLE32(buf, c.FuzzyLevel)
	writeLE32(buf, uint32(c.PropTag))
	return encodeSFPropVal(buf, c.PropVal)
}

func encodeSFProperty(buf *bytes.Buffer, v any) error {
	p, ok := v.(mapi.PropertyRestriction)
	if !ok {
		return errBadData
	}
	writeLE32(buf, uint32(p.Relop))
	writeLE32(buf, uint32(p.PropTag))
	return encodeSFPropVal(buf, p.PropVal)
}

func encodeSFCompare(buf *bytes.Buffer, v any) error {
	c, ok := v.(mapi.ComparePropsRestriction)
	if !ok {
		return errBadData
	}
	writeLE32(buf, uint32(c.Relop))
	writeLE32(buf, uint32(c.PropTag1))
	writeLE32(buf, uint32(c.PropTag2))
	return nil
}

func encodeSFBitmask(buf *bytes.Buffer, v any) error {
	b, ok := v.(mapi.BitmaskRestriction)
	if !ok {
		return errBadData
	}
	writeLE32(buf, uint32(b.Relop))
	writeLE32(buf, uint32(b.PropTag))
	writeLE32(buf, b.Mask)
	return nil
}

func encodeSFExist(buf *bytes.Buffer, v any) error {
	e, ok := v.(mapi.ExistRestriction)
	if !ok {
		return errBadData
	}
	writeLE32(buf, uint32(e.PropTag))
	return nil
}

func encodeSFComment(buf *bytes.Buffer, v any) error {
	c, ok := v.(mapi.CommentRestriction)
	if !ok || c.Res == nil {
		return errBadData
	}
	writeLE32(buf, uint32(len(c.PropVals))) // #nosec G115 -- annotation count
	if err := encodeSFRestriction(buf, *c.Res); err != nil {
		return err
	}
	for i := range c.PropVals {
		if err := encodeSFPropVal(buf, c.PropVals[i]); err != nil {
			return err
		}
	}
	return nil
}

func encodeSFPropVal(buf *bytes.Buffer, pv mapi.TaggedPropVal) error {
	typ := pv.Tag.Type()
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:2], uint16(typ))
	binary.LittleEndian.PutUint16(hdr[2:4], pv.Tag.ID())
	mustWriteBytes(buf, hdr[:])
	return encodeSFValue(buf, typ, pv.Value)
}

func encodeSFValue(buf *bytes.Buffer, typ mapi.PropType, val any) error {
	if handled, err := encodeSFScalarValue(buf, typ, val); handled {
		return err
	}
	return encodeSFVarValue(buf, typ, val)
}

func encodeSFScalarValue(buf *bytes.Buffer, typ mapi.PropType, val any) (bool, error) {
	switch typ {
	case mapi.PtLong, mapi.PtError:
		n, ok := val.(int32)
		if !ok {
			return true, errBadData
		}
		writeLE32(buf, uint32(n)) // #nosec G115 -- wire representation
		return true, nil
	case mapi.PtBoolean:
		b, ok := val.(bool)
		if !ok {
			return true, errBadData
		}
		if b {
			mustWriteBytes(buf, []byte{1, 0})
		} else {
			mustWriteBytes(buf, []byte{0, 0})
		}
		return true, nil
	case mapi.PtSysTime:
		return true, encodeSFSysTime(buf, val)
	default:
		return false, nil
	}
}

func encodeSFVarValue(buf *bytes.Buffer, typ mapi.PropType, val any) error {
	switch typ {
	case mapi.PtUnicode:
		s, ok := val.(string)
		if !ok {
			return errBadData
		}
		writeUTF16LEZ(buf, s)
	case mapi.PtString8:
		s, ok := val.(string)
		if !ok {
			return errBadData
		}
		mustWriteString(buf, s)
		mustWriteByte(buf, 0)
	case mapi.PtBinary:
		b, ok := val.([]byte)
		if !ok {
			return errBadData
		}
		writeLE32(buf, uint32(len(b))) // #nosec G115 -- bounded binary value
		mustWriteBytes(buf, b)
	default:
		return fmt.Errorf("oxcfg: unsupported search folder property type %#x", typ)
	}
	return nil
}

func encodeSFSysTime(buf *bytes.Buffer, val any) error {
	u, ok := val.(uint64)
	if !ok {
		return errBadData
	}
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], u)
	mustWriteBytes(buf, b[:])
	return nil
}

func writeUTF16LEZ(buf *bytes.Buffer, s string) {
	for _, cu := range utf16.Encode([]rune(s)) {
		var c [2]byte
		binary.LittleEndian.PutUint16(c[:], cu)
		mustWriteBytes(buf, c[:])
	}
	mustWriteBytes(buf, []byte{0, 0})
}

func decodeSFRestriction(r *sfReader) (mapi.Restriction, error) {
	rt, err := r.u32LE()
	if err != nil {
		return mapi.Restriction{}, err
	}
	// #nosec G115 -- [MS-OXOCFG] restriction type is a 1-byte wire field
	resType := mapi.RestrictionType(rt)
	if res, handled, cErr := decodeSFCompositeRestriction(r, resType); handled {
		return res, cErr
	}
	return decodeSFLeafRestriction(r, resType)
}

func decodeSFCompositeRestriction(r *sfReader, resType mapi.RestrictionType) (mapi.Restriction, bool, error) {
	switch resType {
	case mapi.ResAnd, mapi.ResOr:
		res, err := decodeSFMulti(r, resType)
		return res, true, err
	case mapi.ResNot:
		sub, err := decodeSFRestriction(r)
		return mapi.Restriction{Type: resType, Value: sub}, true, err
	case mapi.ResComment:
		res, err := decodeSFComment(r)
		return res, true, err
	case mapi.ResCount:
		sub, err := decodeSFRestriction(r)
		return mapi.Restriction{Type: resType, Value: mapi.CountRestriction{SubRes: sub}}, true, err
	default:
		return mapi.Restriction{}, false, nil
	}
}

func decodeSFLeafRestriction(r *sfReader, resType mapi.RestrictionType) (mapi.Restriction, error) {
	switch resType {
	case mapi.ResContent:
		return decodeSFContent(r)
	case mapi.ResProperty:
		return decodeSFProperty(r)
	case mapi.ResPropCompare:
		return decodeSFCompare(r)
	case mapi.ResBitmask:
		return decodeSFBitmask(r)
	case mapi.ResExist:
		return decodeSFExist(r)
	default:
		return mapi.Restriction{}, fmt.Errorf("oxcfg: unsupported search folder restriction %#x", uint32(resType))
	}
}

func decodeSFMulti(r *sfReader, resType mapi.RestrictionType) (mapi.Restriction, error) {
	count, err := r.u32LE()
	if err != nil {
		return mapi.Restriction{}, err
	}
	kids := make([]mapi.Restriction, 0, min(count, 64))
	for range count {
		k, kErr := decodeSFRestriction(r)
		if kErr != nil {
			return mapi.Restriction{}, kErr
		}
		kids = append(kids, k)
	}
	return mapi.Restriction{Type: resType, Value: kids}, nil
}

func decodeSFContent(r *sfReader) (mapi.Restriction, error) {
	fuzzy, e1 := r.u32LE()
	tag, e2 := r.u32LE()
	if e1 != nil || e2 != nil {
		return mapi.Restriction{}, errTruncated
	}
	pv, err := decodeSFPropVal(r)
	if err != nil {
		return mapi.Restriction{}, err
	}
	return mapi.Restriction{
		Type:  mapi.ResContent,
		Value: mapi.ContentRestriction{FuzzyLevel: fuzzy, PropTag: mapi.PropTag(tag), PropVal: pv},
	}, nil
}

func decodeSFProperty(r *sfReader) (mapi.Restriction, error) {
	relop, e1 := r.u32LE()
	tag, e2 := r.u32LE()
	if e1 != nil || e2 != nil {
		return mapi.Restriction{}, errTruncated
	}
	pv, err := decodeSFPropVal(r)
	if err != nil {
		return mapi.Restriction{}, err
	}
	return mapi.Restriction{
		Type: mapi.ResProperty,
		// #nosec G115 -- [MS-OXOCFG] relop is a 1-byte wire field
		Value: mapi.PropertyRestriction{Relop: mapi.Relop(relop), PropTag: mapi.PropTag(tag), PropVal: pv},
	}, nil
}

func decodeSFCompare(r *sfReader) (mapi.Restriction, error) {
	relop, e1 := r.u32LE()
	t1, e2 := r.u32LE()
	t2, e3 := r.u32LE()
	if e1 != nil || e2 != nil || e3 != nil {
		return mapi.Restriction{}, errTruncated
	}
	return mapi.Restriction{
		Type: mapi.ResPropCompare,
		// #nosec G115 -- [MS-OXOCFG] relop is a 1-byte wire field
		Value: mapi.ComparePropsRestriction{Relop: mapi.Relop(relop), PropTag1: mapi.PropTag(t1), PropTag2: mapi.PropTag(t2)},
	}, nil
}

func decodeSFBitmask(r *sfReader) (mapi.Restriction, error) {
	relop, e1 := r.u32LE()
	tag, e2 := r.u32LE()
	mask, e3 := r.u32LE()
	if e1 != nil || e2 != nil || e3 != nil {
		return mapi.Restriction{}, errTruncated
	}
	return mapi.Restriction{
		Type: mapi.ResBitmask,
		// #nosec G115 -- [MS-OXOCFG] bitmask relop is a 1-byte wire field
		Value: mapi.BitmaskRestriction{Relop: mapi.BitmaskRelop(relop), PropTag: mapi.PropTag(tag), Mask: mask},
	}, nil
}

func decodeSFExist(r *sfReader) (mapi.Restriction, error) {
	tag, err := r.u32LE()
	if err != nil {
		return mapi.Restriction{}, err
	}
	return mapi.Restriction{Type: mapi.ResExist, Value: mapi.ExistRestriction{PropTag: mapi.PropTag(tag)}}, nil
}

func decodeSFComment(r *sfReader) (mapi.Restriction, error) {
	count, err := r.u32LE()
	if err != nil {
		return mapi.Restriction{}, err
	}
	inner, err := decodeSFRestriction(r)
	if err != nil {
		return mapi.Restriction{}, err
	}
	vals := make([]mapi.TaggedPropVal, 0, min(count, 32))
	for range count {
		pv, pErr := decodeSFPropVal(r)
		if pErr != nil {
			return mapi.Restriction{}, pErr
		}
		vals = append(vals, pv)
	}
	return mapi.Restriction{
		Type:  mapi.ResComment,
		Value: mapi.CommentRestriction{PropVals: vals, Res: &inner},
	}, nil
}

func decodeSFPropVal(r *sfReader) (mapi.TaggedPropVal, error) {
	typ, e1 := r.u16LE()
	id, e2 := r.u16LE()
	if e1 != nil || e2 != nil {
		return mapi.TaggedPropVal{}, errTruncated
	}
	pt := mapi.PropType(typ)
	tag := mapi.MakeTag(id, pt)
	val, err := decodeSFValue(r, pt)
	if err != nil {
		return mapi.TaggedPropVal{}, err
	}
	return mapi.TaggedPropVal{Tag: tag, Value: val}, nil
}

func decodeSFValue(r *sfReader, typ mapi.PropType) (any, error) {
	switch typ {
	case mapi.PtLong, mapi.PtError:
		v, err := r.u32LE()
		return int32(v), err // #nosec G115 -- signed 32-bit wire field
	case mapi.PtBoolean:
		b, err := r.u16LE()
		return b != 0, err
	case mapi.PtSysTime:
		raw, err := r.take(8)
		if err != nil {
			return nil, err
		}
		return binary.LittleEndian.Uint64(raw), nil
	case mapi.PtUnicode:
		return readUTF16LEZ(r)
	case mapi.PtString8:
		return readString8Z(r)
	case mapi.PtBinary:
		n, err := r.u32LE()
		if err != nil {
			return nil, err
		}
		b, bErr := r.take(int(n))
		return bytes.Clone(b), bErr
	default:
		return nil, fmt.Errorf("oxcfg: unsupported search folder property type %#x", typ)
	}
}

func readUTF16LEZ(r *sfReader) (string, error) {
	start := r.pos
	for r.pos+2 <= len(r.b) {
		cu := binary.LittleEndian.Uint16(r.b[r.pos : r.pos+2])
		r.pos += 2
		if cu == 0 {
			return decodeUTF16LE(r.b[start : r.pos-2]), nil
		}
	}
	return "", errTruncated
}

func readString8Z(r *sfReader) (string, error) {
	start := r.pos
	for r.pos < len(r.b) {
		b := r.b[r.pos]
		r.pos++
		if b == 0 {
			return string(r.b[start : r.pos-1]), nil
		}
	}
	return "", errTruncated
}

func decodeUTF16LE(raw []byte) string {
	u16 := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		u16 = append(u16, binary.LittleEndian.Uint16(raw[i:i+2]))
	}
	return string(utf16.Decode(u16))
}
