package oxvcard

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf16"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

const (
	// DistListClass is the MAPI message class for a personal contact group.
	DistListClass = "IPM.DistList"
	// DistListMaxInlineBytes is the MS-OXOCNTC 2.2.2.2 inline size cap for
	// PidLidDistributionListMembers and PidLidDistributionListOneOffMembers.
	DistListMaxInlineBytes = 15000
	distListStreamVersion  = uint16(0x0001)
	distListAlwaysStream   = uint32(0x00000001)
	distListCRCPoly        = uint32(0xEDB88320)
	oneOffMinLen           = 24
	oneOffFlagMIME         = byte(0x01)
	oneOffFlagUnicode      = byte(0x80)
)

// oneOffProviderUID is %x81.2B.1F.A4.BE.A3.10.19.9D.6E.00.DD.01.0F.54.02 ([MS-OXCDATA] 2.2.5.1).
var oneOffProviderUID = [16]byte{
	0x81, 0x2B, 0x1F, 0xA4, 0xBE, 0xA3, 0x10, 0x19,
	0x9D, 0x6E, 0x00, 0xDD, 0x01, 0x0F, 0x54, 0x02,
}

// DistListMember represents one member of a personal distribution list.
// EntryID holds the raw PidLidDistributionListMembers entry when present
// (for example, an opaque WrappedEntryId pointing to a Contact, GAL, or nested DL).
type DistListMember struct {
	Name    string `json:"name,omitempty"`
	Email   string `json:"email"`
	EntryID []byte `json:"-"`
}

// IsDistListClass reports whether class is IPM.DistList (case-insensitive).
func IsDistListClass(class string) bool {
	return strings.EqualFold(strings.TrimSpace(class), DistListClass)
}

// IsLegacyDistListJSON reports whether raw matches the legacy JSON body format
// {"members":[...]} so callers avoid exposing raw JSON as human-readable notes.
func IsLegacyDistListJSON(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") {
		return false
	}
	var payload struct {
		Members []string `json:"members"`
	}
	return json.Unmarshal([]byte(trimmed), &payload) == nil && payload.Members != nil
}

// EncodeOneOffEntryID encodes a Unicode SMTP One-Off EntryID ([MS-OXCDATA] 2.2.5.1)
// using the [MS-OXOCNTC] section 4 wire flag bytes [0x01, 0x80] (MIME + Unicode).
func EncodeOneOffEntryID(name, email string) []byte {
	addr := strings.TrimSpace(email)
	disp := strings.TrimSpace(name)
	if disp == "" {
		disp = addr
	}
	var out []byte
	out = append(out, 0, 0, 0, 0)
	out = append(out, oneOffProviderUID[:]...)
	out = append(out, 0, 0, oneOffFlagMIME, oneOffFlagUnicode)
	out = appendUTF16Z(out, disp)
	out = appendUTF16Z(out, "SMTP")
	out = appendUTF16Z(out, addr)
	return out
}

func appendUTF16Z(dst []byte, s string) []byte {
	for _, u := range utf16.Encode([]rune(s)) {
		dst = binary.LittleEndian.AppendUint16(dst, u)
	}
	return append(dst, 0, 0)
}

// DecodeOneOffEntryID parses a Unicode or MBCS One-Off EntryID ([MS-OXCDATA] 2.2.5.1).
func DecodeOneOffEntryID(raw []byte) (name, email string, ok bool) {
	if len(raw) < oneOffMinLen || !bytes.Equal(raw[4:20], oneOffProviderUID[:]) {
		return "", "", false
	}
	isUnicode := (raw[23] & oneOffFlagUnicode) != 0
	var addrType string
	var pos int
	if isUnicode {
		name, pos = readUTF16Z(raw, oneOffMinLen)
		addrType, pos = readUTF16Z(raw, pos)
		email, pos = readUTF16Z(raw, pos)
	} else {
		name, pos = readASCIIZ(raw, oneOffMinLen)
		addrType, pos = readASCIIZ(raw, pos)
		email, pos = readASCIIZ(raw, pos)
	}
	if pos < 0 || strings.TrimSpace(addrType) == "" || strings.TrimSpace(email) == "" {
		return "", "", false
	}
	return strings.TrimSpace(name), strings.TrimSpace(email), true
}

func readUTF16Z(b []byte, start int) (string, int) {
	if start < 0 || start+2 > len(b) {
		return "", -1
	}
	var units []uint16
	for i := start; i+1 < len(b); i += 2 {
		u := binary.LittleEndian.Uint16(b[i : i+2])
		if u == 0 {
			return string(utf16.Decode(units)), i + 2
		}
		units = append(units, u)
	}
	return "", -1
}

func readASCIIZ(b []byte, start int) (string, int) {
	if start < 0 || start >= len(b) {
		return "", -1
	}
	idx := bytes.IndexByte(b[start:], 0)
	if idx < 0 {
		return "", -1
	}
	return string(b[start : start+idx]), start + idx + 1
}

// DistListChecksum computes the IEEE 802.3 CRC-32 checksum with initial seed 0
// over every byte of PidLidDistributionListMembers ([MS-OXOCNTC] 3.1.5.11).
func DistListChecksum(entries [][]byte) int32 {
	crc := uint32(0)
	for _, entry := range entries {
		for _, b := range entry {
			crc ^= uint32(b)
			for range 8 {
				if (crc & 1) != 0 {
					crc = (crc >> 1) ^ distListCRCPoly
				} else {
					crc >>= 1
				}
			}
		}
	}
	// #nosec G115 -- MS-OXOCNTC stores the 32-bit CRC bit pattern as PtypInteger32.
	return int32(crc)
}

// EncodeDistListStream encodes members into PidLidDistributionListStream ([MS-OXOCNTC] 2.2.2.2.4).
func EncodeDistListStream(members []DistListMember, alwaysUseStream bool) []byte {
	var body []byte
	var totalEntryID, totalOneOff uint32
	for _, m := range members {
		oneOff := EncodeOneOffEntryID(m.Name, m.Email)
		eid := m.EntryID
		if len(eid) == 0 {
			eid = oneOff
		}
		// #nosec G115 -- EntryID length fits in uint32 per [MS-OXOCNTC]
		body = binary.LittleEndian.AppendUint32(body, uint32(len(eid)))
		body = append(body, eid...)
		// #nosec G115 -- OneOff EntryID length fits in uint32 per [MS-OXOCNTC]
		body = binary.LittleEndian.AppendUint32(body, uint32(len(oneOff)))
		body = append(body, oneOff...)
		body = binary.LittleEndian.AppendUint32(body, 0) // ExtraMemberInfoSize
		// #nosec G115 -- cumulative EntryID length fits in uint32 per [MS-OXOCNTC]
		totalEntryID += uint32(len(eid))
		// #nosec G115 -- cumulative OneOff length fits in uint32 per [MS-OXOCNTC]
		totalOneOff += uint32(len(oneOff))
	}
	flags := uint32(0)
	if alwaysUseStream {
		flags = distListAlwaysStream
	}
	hdr := make([]byte, 0, 24+len(body)+8)
	hdr = binary.LittleEndian.AppendUint16(hdr, distListStreamVersion)
	hdr = binary.LittleEndian.AppendUint16(hdr, 0) // Reserved
	hdr = binary.LittleEndian.AppendUint32(hdr, 0) // BuildVersion
	hdr = binary.LittleEndian.AppendUint32(hdr, flags)
	// #nosec G115 -- member count fits in uint32 per [MS-OXOCNTC]
	hdr = binary.LittleEndian.AppendUint32(hdr, uint32(len(members)))
	hdr = binary.LittleEndian.AppendUint32(hdr, totalEntryID)
	hdr = binary.LittleEndian.AppendUint32(hdr, totalOneOff)
	hdr = binary.LittleEndian.AppendUint32(hdr, 0) // TotalExtraSize
	hdr = append(hdr, body...)
	hdr = binary.LittleEndian.AppendUint32(hdr, 0) // Terminator1
	hdr = binary.LittleEndian.AppendUint32(hdr, 0) // Terminator2
	return hdr
}

// DecodeDistListStream parses PidLidDistributionListStream ([MS-OXOCNTC] 2.2.2.2.4).
func DecodeDistListStream(raw []byte) ([]DistListMember, bool) {
	if len(raw) < 28 {
		return nil, false
	}
	ver := binary.LittleEndian.Uint16(raw[0:2])
	if ver != distListStreamVersion {
		return nil, false
	}
	count := int(binary.LittleEndian.Uint32(raw[12:16]))
	pos := 28
	out := make([]DistListMember, 0, count)
	for range count {
		m, next, ok := readStreamMember(raw, pos)
		if !ok {
			return nil, false
		}
		pos = next
		out = append(out, m)
	}
	return out, true
}

func readStreamMember(raw []byte, pos int) (DistListMember, int, bool) {
	eid, pos, ok := readLenBlob(raw, pos)
	if !ok {
		return DistListMember{}, 0, false
	}
	oneOff, pos, ok := readLenBlob(raw, pos)
	if !ok {
		return DistListMember{}, 0, false
	}
	if !readSkipLenBlob(raw, pos, &pos) {
		return DistListMember{}, 0, false
	}
	name, email, decOK := DecodeOneOffEntryID(oneOff)
	if !decOK {
		name, email, decOK = DecodeOneOffEntryID(eid)
	}
	if !decOK {
		return DistListMember{}, 0, false
	}
	return DistListMember{Name: name, Email: email, EntryID: slices.Clone(eid)}, pos, true
}

func readSkipLenBlob(raw []byte, pos int, nextPos *int) bool {
	if pos < 0 || pos+4 > len(raw) {
		return false
	}
	n := int(binary.LittleEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if n < 0 || pos+n > len(raw) {
		return false
	}
	*nextPos = pos + n
	return true
}

func readLenBlob(raw []byte, pos int) ([]byte, int, bool) {
	if pos < 0 || pos+4 > len(raw) {
		return nil, 0, false
	}
	n := int(binary.LittleEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if n < 0 || pos+n > len(raw) {
		return nil, 0, false
	}
	return raw[pos : pos+n], pos + n, true
}

type distListTags struct {
	name     mapi.PropTag
	members  mapi.PropTag
	oneOff   mapi.PropTag
	checksum mapi.PropTag
	stream   mapi.PropTag
	fileAs   mapi.PropTag
	fileAsID mapi.PropTag
}

func resolveDistListTags(opt Options, create bool) (distListTags, error) {
	names := []mapi.PropertyName{
		mapi.NameDistListName,
		mapi.NameDistListMembers,
		mapi.NameDistListOneOffMembers,
		mapi.NameDistListChecksum,
		mapi.NameDistListStream,
		mapi.NameFileAs,
		mapi.NameFileAsID,
	}
	ids, err := opt.Resolver(create, names)
	if err != nil {
		return distListTags{}, err
	}
	mk := func(id uint16, typ mapi.PropType) mapi.PropTag {
		if id == 0 {
			return 0
		}
		return mapi.MakeTag(id, typ)
	}
	return distListTags{
		name:     mk(ids[0], mapi.PtUnicode),
		members:  mk(ids[1], mapi.PtMvBinary),
		oneOff:   mk(ids[2], mapi.PtMvBinary),
		checksum: mk(ids[3], mapi.PtLong),
		stream:   mk(ids[4], mapi.PtBinary),
		fileAs:   mk(ids[5], mapi.PtUnicode),
		fileAsID: mk(ids[6], mapi.PtLong),
	}, nil
}

// ReadDistListName returns the display name of an IPM.DistList message.
func ReadDistListName(msg *oxcmail.Message, opt Options) string {
	if msg == nil {
		return ""
	}
	if opt.Resolver != nil {
		if tags, err := resolveDistListTags(opt, false); err == nil && tags.name != 0 {
			if n := strings.TrimSpace(getStr(&msg.Props, tags.name)); n != "" {
				return n
			}
		}
	}
	for _, tag := range []mapi.PropTag{mapi.PrDisplayName, mapi.PrSubject, mapi.PrNormalizedSubject} {
		if n := strings.TrimSpace(getStr(&msg.Props, tag)); n != "" {
			return n
		}
	}
	return ""
}

// ReadDistListMembers decodes personal distribution list members in spec order:
// PidLidDistributionListStream, then PidLidDistributionListOneOffMembers/Members,
// and finally read-only fallback to legacy JSON PrBody ({"members":[...]}).
func ReadDistListMembers(msg *oxcmail.Message, opt Options) []DistListMember {
	if msg == nil {
		return nil
	}
	if opt.Resolver != nil {
		if tags, err := resolveDistListTags(opt, false); err == nil {
			if ms, ok := readDistListFromMAPI(&msg.Props, tags); ok {
				return ms
			}
		}
	}
	return readLegacyDistListBody(&msg.Props)
}

func readDistListFromMAPI(p *mapi.PropertyValues, tags distListTags) ([]DistListMember, bool) {
	if tags.stream != 0 {
		if raw := getBinary(p, tags.stream); len(raw) > 0 {
			if ms, ok := DecodeDistListStream(raw); ok {
				return ms, true
			}
		}
	}
	oneOffs := getMultiBinary(p, tags.oneOff)
	memberEIDs := getMultiBinary(p, tags.members)
	if len(oneOffs) == 0 && len(memberEIDs) == 0 {
		return nil, false
	}
	n := max(len(oneOffs), len(memberEIDs))
	out := make([]DistListMember, 0, n)
	for i := range n {
		if m, ok := decodeMemberPair(sliceAt(oneOffs, i), sliceAt(memberEIDs, i)); ok {
			out = append(out, m)
		}
	}
	return out, true
}

func sliceAt(items [][]byte, idx int) []byte {
	if idx < len(items) {
		return items[idx]
	}
	return nil
}

func decodeMemberPair(oo, eid []byte) (DistListMember, bool) {
	name, email, ok := DecodeOneOffEntryID(oo)
	if !ok {
		name, email, ok = DecodeOneOffEntryID(eid)
	}
	if !ok {
		return DistListMember{}, false
	}
	return DistListMember{Name: name, Email: email, EntryID: slices.Clone(eid)}, true
}

func readLegacyDistListBody(p *mapi.PropertyValues) []DistListMember {
	raw := strings.TrimSpace(getStr(p, mapi.PrBody))
	if !strings.HasPrefix(raw, "{") {
		return nil
	}
	var payload struct {
		Members []string `json:"members"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil
	}
	out := make([]DistListMember, 0, len(payload.Members))
	for _, m := range payload.Members {
		addr := strings.TrimSpace(m)
		if addr != "" {
			out = append(out, DistListMember{Name: addr, Email: addr})
		}
	}
	return out
}

// ReadDistListMemberEmails returns just the email address list of an IPM.DistList.
func ReadDistListMemberEmails(msg *oxcmail.Message, opt Options) []string {
	ms := ReadDistListMembers(msg, opt)
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		if m.Email != "" {
			out = append(out, m.Email)
		}
	}
	return out
}

// WriteDistListProps writes canonical MS-OXOCNTC 2.2.2 properties for an IPM.DistList,
// preserving existing WrappedEntryId bytes and display names when matching by email.
// It never writes JSON into PrBody, leaving PrBody strictly for human-readable notes.
func WriteDistListProps(msg *oxcmail.Message, opt Options, name string, members, existing []DistListMember) error {
	tags, err := resolveDistListTags(opt, true)
	if err != nil {
		return err
	}
	if tags.name == 0 || tags.members == 0 || tags.oneOff == 0 || tags.checksum == 0 || tags.stream == 0 {
		return errors.New("oxvcard: store failed to allocate distribution list property ids")
	}
	merged := mergeDistListMembers(members, existing)
	cleanName := strings.TrimSpace(name)
	setDistListHeaderProps(&msg.Props, tags, cleanName)
	return setDistListMemberProps(&msg.Props, tags, merged)
}

func setDistListHeaderProps(p *mapi.PropertyValues, tags distListTags, name string) {
	p.Set(mapi.PrMessageClass, DistListClass)
	p.Set(mapi.PrDisplayName, name)
	p.Set(mapi.PrSubject, name)
	p.Set(mapi.PrNormalizedSubject, name)
	p.Set(tags.name, name)
	if tags.fileAs != 0 {
		p.Set(tags.fileAs, name)
	}
	if tags.fileAsID != 0 {
		p.Set(tags.fileAsID, int32(-1))
	}
}

func setDistListMemberProps(p *mapi.PropertyValues, tags distListTags, members []DistListMember) error {
	oneOffs := make([][]byte, 0, len(members))
	eids := make([][]byte, 0, len(members))
	totalOO, totalEID := 0, 0
	for _, m := range members {
		oo := EncodeOneOffEntryID(m.Name, m.Email)
		eid := m.EntryID
		if len(eid) == 0 {
			eid = oo
		}
		oneOffs = append(oneOffs, oo)
		eids = append(eids, eid)
		totalOO += len(oo)
		totalEID += len(eid)
	}
	if totalOO >= DistListMaxInlineBytes || totalEID >= DistListMaxInlineBytes {
		p.Set(tags.stream, EncodeDistListStream(members, true))
		removePropTag(p, tags.members)
		removePropTag(p, tags.oneOff)
		removePropTag(p, tags.checksum)
		return nil
	}
	p.Set(tags.members, eids)
	p.Set(tags.oneOff, oneOffs)
	p.Set(tags.checksum, DistListChecksum(eids))
	removePropTag(p, tags.stream)
	return nil
}

func mergeDistListMembers(incoming, existing []DistListMember) []DistListMember {
	byEmail := indexExistingMembers(existing)
	seen := map[string]bool{}
	out := make([]DistListMember, 0, len(incoming))
	for _, m := range incoming {
		merged, key, ok := mergeOneMember(m, byEmail, seen)
		if !ok {
			continue
		}
		seen[key] = true
		out = append(out, merged)
	}
	return out
}

func indexExistingMembers(existing []DistListMember) map[string]DistListMember {
	byEmail := make(map[string]DistListMember, len(existing))
	for _, ex := range existing {
		if key := strings.ToLower(strings.TrimSpace(ex.Email)); key != "" {
			byEmail[key] = ex
		}
	}
	return byEmail
}

func mergeOneMember(m DistListMember, byEmail map[string]DistListMember, seen map[string]bool) (DistListMember, string, bool) {
	email := strings.TrimSpace(m.Email)
	key := strings.ToLower(email)
	if email == "" || seen[key] {
		return DistListMember{}, "", false
	}
	name := strings.TrimSpace(m.Name)
	eid := slices.Clone(m.EntryID)
	if prev, ok := byEmail[key]; ok {
		name = keepMemberName(name, email, prev.Name)
		eid = keepWrappedEntryID(eid, prev.EntryID)
	}
	if name == "" {
		name = email
	}
	return DistListMember{Name: name, Email: email, EntryID: eid}, key, true
}

func keepMemberName(name, email, prevName string) string {
	if (name == "" || strings.EqualFold(name, email)) && prevName != "" {
		return prevName
	}
	return name
}

func keepWrappedEntryID(eid, prevEID []byte) []byte {
	if (len(eid) == 0 || isOneOffEntryID(eid)) && len(prevEID) > 0 && !isOneOffEntryID(prevEID) {
		return slices.Clone(prevEID)
	}
	return eid
}

func isOneOffEntryID(b []byte) bool {
	return len(b) >= oneOffMinLen && bytes.Equal(b[4:20], oneOffProviderUID[:])
}

func removePropTag(p *mapi.PropertyValues, target mapi.PropTag) {
	*p = slices.DeleteFunc(*p, func(pv mapi.TaggedPropVal) bool { return pv.Tag == target })
}

func getBinary(p *mapi.PropertyValues, tag mapi.PropTag) []byte {
	v, ok := p.Get(tag)
	if !ok {
		return nil
	}
	b, isBytes := v.([]byte)
	if !isBytes {
		return nil
	}
	return b
}

func getMultiBinary(p *mapi.PropertyValues, tag mapi.PropTag) [][]byte {
	if tag == 0 {
		return nil
	}
	v, ok := p.Get(tag)
	if !ok {
		return nil
	}
	bs, isMB := v.([][]byte)
	if !isMB {
		return nil
	}
	return bs
}

// DistListManagedTags returns every property tag managed when replacing an
// IPM.DistList from a CardDAV KIND:group vCard or EWS MimeContent update.
func DistListManagedTags(opt Options) ([]mapi.PropTag, error) {
	out := []mapi.PropTag{
		mapi.PrMessageClass,
		mapi.PrDisplayName,
		mapi.PrSubject,
		mapi.PrNormalizedSubject,
		mapi.PrBody,
	}
	tags, err := resolveDistListTags(opt, false)
	if err != nil {
		return nil, err
	}
	for _, tag := range []mapi.PropTag{tags.name, tags.members, tags.oneOff, tags.checksum, tags.stream, tags.fileAs, tags.fileAsID} {
		if tag != 0 {
			out = append(out, tag)
		}
	}
	for _, n := range []namedField{{nameVCardUID, mapi.PtUnicode}, {mapi.NameKeywords, mapi.PtMvUnicode}} {
		tag, rErr := resolveOne(opt, n.name, n.typ, false)
		if rErr != nil {
			return nil, rErr
		}
		if tag != 0 {
			out = append(out, tag)
		}
	}
	return out, nil
}

func exportDistList(msg *oxcmail.Message, opt Options) ([]byte, error) {
	uidTag, err := resolveOne(opt, nameVCardUID, mapi.PtUnicode, false)
	if err != nil {
		return nil, err
	}
	catTag, err := resolveOne(opt, mapi.NameKeywords, mapi.PtMvUnicode, false)
	if err != nil {
		return nil, err
	}
	name := ReadDistListName(msg, opt)
	members := ReadDistListMembers(msg, opt)
	uid := ""
	if uidTag != 0 {
		uid = getStr(&msg.Props, uidTag)
	}
	b := &builder{v3: opt.Version3}
	b.add("BEGIN:VCARD")
	b.add("VERSION:" + b.version())
	if opt.Version3 {
		b.add("N:;;;;")
		b.line("FN", name)
		b.add("X-ADDRESSBOOKSERVER-KIND:group")
	} else {
		b.add("KIND:group")
		b.line("FN", name)
	}
	emitDistListMemberLines(b, members, opt.Version3)
	if note := getStr(&msg.Props, mapi.PrBody); strings.TrimSpace(note) != "" && !IsLegacyDistListJSON(note) {
		b.line("NOTE", note)
	}
	exportCategories(b, &msg.Props, catTag)
	addLine(b, "UID", uid)
	b.add("END:VCARD")
	return b.buf, nil
}

func emitDistListMemberLines(b *builder, members []DistListMember, v3 bool) {
	prop := "MEMBER"
	if v3 {
		prop = "X-ADDRESSBOOKSERVER-MEMBER"
	}
	for _, m := range members {
		addr := strings.TrimSpace(m.Email)
		if addr == "" {
			continue
		}
		uri := addr
		if !strings.Contains(uri, ":") {
			uri = "mailto:" + uri
		}
		disp := strings.TrimSpace(m.Name)
		if disp != "" && !strings.EqualFold(disp, addr) {
			b.add(prop + ";CN=" + escapeParam(disp) + ":" + uri)
		} else {
			b.add(prop + ":" + uri)
		}
	}
}

func escapeParam(s string) string {
	cleaned := strings.NewReplacer("\r", " ", "\n", " ", `"`, `'`).Replace(s)
	if strings.ContainsAny(cleaned, ";:, ") {
		return `"` + cleaned + `"`
	}
	return cleaned
}

func buildDistListFromCard(card *vcard, opt Options, uidTag mapi.PropTag) (*oxcmail.Message, error) {
	name := groupCardName(card)
	if name == "" {
		return nil, errors.New("oxvcard: distribution list missing FN")
	}
	members := groupCardMemberEntries(card)
	msg := &oxcmail.Message{}
	if err := WriteDistListProps(msg, opt, name, members, nil); err != nil {
		return nil, err
	}
	if note := card.get("NOTE"); note != nil && strings.TrimSpace(note.text()) != "" {
		msg.Props.Set(mapi.PrBody, note.text())
	}
	importKeywords(&msg.Props, card, opt)
	if uidTag != 0 {
		msg.Props.Set(uidTag, importedUID(card))
	}
	return msg, nil
}

func groupCardMemberEntries(card *vcard) []DistListMember {
	seen := map[string]bool{}
	var out []DistListMember
	for _, prop := range []string{"MEMBER", "X-ADDRESSBOOKSERVER-MEMBER"} {
		for _, l := range card.all(prop) {
			addr := cleanMemberURI(l.text())
			key := strings.ToLower(addr)
			if addr == "" || seen[key] {
				continue
			}
			seen[key] = true
			name := firstParam(l.params, "CN")
			if name == "" {
				name = addr
			}
			out = append(out, DistListMember{Name: name, Email: addr})
		}
	}
	return out
}

func firstParam(params map[string][]string, key string) string {
	vals := params[strings.ToUpper(key)]
	if len(vals) == 0 {
		return ""
	}
	return strings.Trim(strings.TrimSpace(vals[0]), `"`)
}
