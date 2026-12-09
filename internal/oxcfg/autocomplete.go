package oxcfg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
)

// AutocompleteClass is the Inbox FAI message class for Outlook's nickname cache
// (NK2 / PidTagRoamingBinary).
const AutocompleteClass = "IPM.Configuration.Autocomplete"

const (
	nk2Magic        uint32 = 0xBAADF00D
	nk2MajorV12     uint32 = 12
	nk2MinorV0      uint32 = 0
	maxNK2Entries          = 1000
	maxNK2Props            = 64
	maxNK2PropBytes        = 65536
	nk2HeaderBytes         = 16
	nk2TrailerBytes        = 12

	nk2PtLong    uint16 = 0x0003
	nk2PtString8 uint16 = 0x001E
	nk2PtUnicode uint16 = 0x001F
	nk2PtBinary  uint16 = 0x0102

	nk2PropDisplayName uint16 = 0x3001
	nk2PropAddrType    uint16 = 0x3002
	nk2PropEmailAddr   uint16 = 0x3003
	nk2PropSmtpAddr    uint16 = 0x39FE
	nk2PropWeight      uint16 = 0x6801
)

// AutocompleteEntry represents one cached recipient in IPM.Configuration.Autocomplete.
type AutocompleteEntry struct {
	DisplayName string
	Email       string
	AddressType string
	Weight      int32
}

// MarshalAutocomplete encodes recipient suggestions as an NK2 binary stream.
func MarshalAutocomplete(entries []AutocompleteEntry) ([]byte, error) {
	if len(entries) > maxNK2Entries {
		entries = entries[:maxNK2Entries]
	}
	buf := make([]byte, nk2HeaderBytes, nk2HeaderBytes+len(entries)*128+nk2TrailerBytes)
	binary.LittleEndian.PutUint32(buf[0:4], nk2Magic)
	binary.LittleEndian.PutUint32(buf[4:8], nk2MajorV12)
	binary.LittleEndian.PutUint32(buf[8:12], nk2MinorV0)
	// #nosec G115 -- capped at maxNK2Entries (1000)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(entries)))

	for i := range entries {
		buf = appendNK2Row(buf, entries[i])
	}
	return append(buf, make([]byte, nk2TrailerBytes)...), nil
}

func appendNK2Row(dst []byte, e AutocompleteEntry) []byte {
	addrType := e.AddressType
	if addrType == "" {
		addrType = "SMTP"
	}
	name := e.DisplayName
	if name == "" {
		name = e.Email
	}
	dst = binary.LittleEndian.AppendUint32(dst, 5)
	dst = appendNK2UnicodeProp(dst, nk2PropDisplayName, name)
	dst = appendNK2UnicodeProp(dst, nk2PropAddrType, addrType)
	dst = appendNK2UnicodeProp(dst, nk2PropEmailAddr, e.Email)
	dst = appendNK2UnicodeProp(dst, nk2PropSmtpAddr, e.Email)
	return appendNK2LongProp(dst, nk2PropWeight, e.Weight)
}

func appendNK2UnicodeProp(dst []byte, propID uint16, s string) []byte {
	dst = binary.LittleEndian.AppendUint16(dst, nk2PtUnicode)
	dst = binary.LittleEndian.AppendUint16(dst, propID)
	dst = binary.LittleEndian.AppendUint32(dst, 0)
	dst = binary.LittleEndian.AppendUint64(dst, 0)
	units := utf16.Encode([]rune(s))
	// #nosec G115 -- short display name or SMTP string well within 64 KiB
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(units)*2+2))
	for i := range units {
		dst = binary.LittleEndian.AppendUint16(dst, units[i])
	}
	return append(dst, 0, 0)
}

func appendNK2LongProp(dst []byte, propID uint16, v int32) []byte {
	dst = binary.LittleEndian.AppendUint16(dst, nk2PtLong)
	dst = binary.LittleEndian.AppendUint16(dst, propID)
	dst = binary.LittleEndian.AppendUint32(dst, 0)
	// #nosec G115 -- signed/unsigned bit conversion per MAPI PtLong wire slot
	return binary.LittleEndian.AppendUint64(dst, uint64(uint32(v)))
}

// ParseAutocomplete decodes an NK2 binary stream with strict header/count bounds.
func ParseAutocomplete(raw []byte) ([]AutocompleteEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) < nk2HeaderBytes {
		return nil, errors.New("oxcfg: truncated autocomplete header")
	}
	if binary.LittleEndian.Uint32(raw[0:4]) != nk2Magic {
		return nil, errors.New("oxcfg: invalid autocomplete magic signature")
	}
	rowCount := binary.LittleEndian.Uint32(raw[12:16])
	if rowCount > maxNK2Entries {
		return nil, fmt.Errorf("oxcfg: autocomplete row count %d exceeds limit", rowCount)
	}
	cur := raw[nk2HeaderBytes:]
	out := make([]AutocompleteEntry, 0, rowCount)
	for range rowCount {
		entry, rest, err := parseNK2Row(cur)
		if err != nil {
			return nil, err
		}
		cur = rest
		if entry.Email != "" {
			out = append(out, entry)
		}
	}
	return out, nil
}

func parseNK2Row(buf []byte) (AutocompleteEntry, []byte, error) {
	if len(buf) < 4 {
		return AutocompleteEntry{}, nil, errors.New("oxcfg: truncated autocomplete row")
	}
	cProps := binary.LittleEndian.Uint32(buf[0:4])
	if cProps > maxNK2Props {
		return AutocompleteEntry{}, nil, fmt.Errorf("oxcfg: autocomplete prop count %d exceeds limit", cProps)
	}
	cur := buf[4:]
	var entry AutocompleteEntry
	for range cProps {
		var rest []byte
		var err error
		rest, err = parseNK2Prop(&entry, cur)
		if err != nil {
			return AutocompleteEntry{}, nil, err
		}
		cur = rest
	}
	return entry, cur, nil
}

func parseNK2Prop(entry *AutocompleteEntry, buf []byte) ([]byte, error) {
	if len(buf) < 16 {
		return nil, errors.New("oxcfg: truncated autocomplete property header")
	}
	pt := binary.LittleEndian.Uint16(buf[0:2])
	pid := binary.LittleEndian.Uint16(buf[2:4])
	slot := binary.LittleEndian.Uint64(buf[8:16])
	cur := buf[16:]
	if !isNK2VarProp(pt) {
		// #nosec G115 -- signed/unsigned bit conversion per MAPI PtLong wire slot
		if pid == nk2PropWeight && pt == nk2PtLong {
			entry.Weight = int32(uint32(slot))
		}
		return cur, nil
	}
	return parseNK2VarProp(entry, pt, pid, cur)
}

func isNK2VarProp(pt uint16) bool {
	return pt == nk2PtUnicode || pt == nk2PtString8 || pt == nk2PtBinary
}

func parseNK2VarProp(entry *AutocompleteEntry, pt, pid uint16, cur []byte) ([]byte, error) {
	if len(cur) < 4 {
		return nil, errors.New("oxcfg: missing autocomplete variable length")
	}
	ln := binary.LittleEndian.Uint32(cur[0:4])
	if ln > maxNK2PropBytes || int(ln) > len(cur)-4 {
		return nil, errors.New("oxcfg: invalid autocomplete variable payload")
	}
	payload := cur[4 : 4+int(ln)]
	next := cur[4+int(ln):]
	assignNK2String(entry, pt, pid, payload)
	return next, nil
}

func assignNK2String(entry *AutocompleteEntry, pt, pid uint16, payload []byte) {
	var val string
	switch pt {
	case nk2PtUnicode:
		val = decodeNK2UTF16(payload)
	case nk2PtString8:
		val = strings.TrimRight(string(payload), "\x00")
	default:
		return
	}
	switch pid {
	case nk2PropDisplayName:
		entry.DisplayName = val
	case nk2PropAddrType:
		entry.AddressType = val
	case nk2PropSmtpAddr:
		entry.Email = val
	case nk2PropEmailAddr:
		if entry.Email == "" {
			entry.Email = val
		}
	}
}

func decodeNK2UTF16(raw []byte) string {
	n := len(raw) / 2
	units := make([]uint16, 0, n)
	for i := range n {
		u := binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}

// UpsertAutocomplete merges incoming recipients into existing entries, incrementing
// weight on repeated addresses and sorting descending by weight then email.
func UpsertAutocomplete(existing, incoming []AutocompleteEntry) []AutocompleteEntry {
	byEmail := make(map[string]AutocompleteEntry, len(existing)+len(incoming))
	for i := range existing {
		addAutocompleteToMap(byEmail, existing[i], false)
	}
	for i := range incoming {
		addAutocompleteToMap(byEmail, incoming[i], true)
	}
	out := make([]AutocompleteEntry, 0, len(byEmail))
	for addrKey := range byEmail {
		out = append(out, byEmail[addrKey])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Weight != out[j].Weight {
			return out[i].Weight > out[j].Weight
		}
		return strings.ToLower(out[i].Email) < strings.ToLower(out[j].Email)
	})
	if len(out) > maxNK2Entries {
		out = out[:maxNK2Entries]
	}
	return out
}

func addAutocompleteToMap(m map[string]AutocompleteEntry, e AutocompleteEntry, bump bool) {
	addr := strings.TrimSpace(e.Email)
	if addr == "" {
		return
	}
	key := strings.ToLower(addr)
	cur, ok := m[key]
	if !ok {
		w := e.Weight
		if bump && w <= 0 {
			w = 1
		}
		at := e.AddressType
		if at == "" {
			at = "SMTP"
		}
		m[key] = AutocompleteEntry{DisplayName: strings.TrimSpace(e.DisplayName), Email: addr, AddressType: at, Weight: w}
		return
	}
	if bump {
		cur.Weight++
	}
	if dn := strings.TrimSpace(e.DisplayName); dn != "" {
		cur.DisplayName = dn
	}
	m[key] = cur
}

// SearchAutocomplete filters entries case-insensitively by query and returns up to limit matches.
func SearchAutocomplete(entries []AutocompleteEntry, query string, limit int) []AutocompleteEntry {
	q := strings.ToLower(strings.TrimSpace(query))
	var out []AutocompleteEntry
	for i := range entries {
		e := entries[i]
		if q == "" || strings.Contains(strings.ToLower(e.Email), q) || strings.Contains(strings.ToLower(e.DisplayName), q) {
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}
