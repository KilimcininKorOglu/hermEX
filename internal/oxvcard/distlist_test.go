package oxvcard

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

type memDLAllocator struct {
	ids  map[mapi.PropertyName]uint16
	next uint16
}

func newMemDLAllocator() *memDLAllocator {
	return &memDLAllocator{ids: map[mapi.PropertyName]uint16{}, next: 0x8000}
}

func (m *memDLAllocator) resolve(create bool, names []mapi.PropertyName) ([]uint16, error) {
	out := make([]uint16, len(names))
	for i, n := range names {
		id, ok := m.ids[n]
		if !ok && create {
			id = m.next
			m.next++
			m.ids[n] = id
		}
		out[i] = id
	}
	return out, nil
}

func TestDistListMSOXOCNTCRoundTripAndHostile(t *testing.T) {
	// Source: MS-OXOCNTC 2.2.2 & 3.1.5.11 + MS-OXCDATA 2.2.5.1 + RFC 6350 KIND:group.
	// Verifies One-Off EntryID header bytes [0x01, 0x80], CRC-32 seed 0 checksum,
	// WrappedEntryId preservation, >15000B stream overflow and shrink, legacy JSON fallback
	// (hidden from NOTE), vCard 3.0/4.0 round-trip, and rejection of corrupt inputs.
	opt := Options{Resolver: newMemDLAllocator().resolve}
	assertOneOffWireFormat(t)
	assertDistListInlineAndPreserve(t, opt)
	assertDistListStreamOverflow(t, opt)
	assertDistListLegacyAndVCard(t, opt)
	assertDistListHostileRejected(t, opt)
}

func assertOneOffWireFormat(t *testing.T) {
	t.Helper()
	raw := EncodeOneOffEntryID("Alice Şeker", "alice@hermesdns.com")
	if len(raw) < 24 || raw[22] != 0x01 || raw[23] != 0x80 {
		t.Fatalf("One-Off flags mismatch: got %x", raw[:min(24, len(raw))])
	}
	if !bytes.Equal(raw[4:20], oneOffProviderUID[:]) {
		t.Fatalf("One-Off ProviderUID mismatch: %x", raw[4:20])
	}
	name, email, ok := DecodeOneOffEntryID(raw)
	if !ok || name != "Alice Şeker" || email != "alice@hermesdns.com" {
		t.Fatalf("DecodeOneOffEntryID = (%q, %q, %t)", name, email, ok)
	}
	if got := DistListChecksum([][]byte{raw}); got == 0 {
		t.Fatal("expected non-zero IEEE CRC-32 seed-0 checksum")
	}
}

func assertDistListInlineAndPreserve(t *testing.T, opt Options) {
	t.Helper()
	wrapped := append([]byte{0, 0, 0, 0, 0xC0, 0x91, 0xAD, 0xD3}, []byte("opaque-wrapped-eid")...)
	existing := []DistListMember{{Name: "Alice Kaya", Email: "alice@hermesdns.com", EntryID: wrapped}}
	msg := &oxcmail.Message{}
	msg.Props.Set(mapi.PrBody, "Outlook group notes")
	incoming := []DistListMember{
		{Email: "alice@hermesdns.com"},
		{Name: "Bob Demir", Email: "bob@hermesdns.com"},
	}
	if err := WriteDistListProps(msg, opt, "Engineering Team", incoming, existing); err != nil {
		t.Fatalf("WriteDistListProps: %v", err)
	}
	if got := getStr(&msg.Props, mapi.PrBody); got != "Outlook group notes" {
		t.Fatalf("PrBody overwritten: %q", got)
	}
	if ReadDistListName(msg, opt) != "Engineering Team" {
		t.Fatalf("ReadDistListName = %q", ReadDistListName(msg, opt))
	}
	got := ReadDistListMembers(msg, opt)
	if len(got) != 2 || got[0].Name != "Alice Kaya" || !bytes.Equal(got[0].EntryID, wrapped) {
		t.Fatalf("preserved member mismatch: %+v", got)
	}
	tags, err := resolveDistListTags(opt, false)
	if err != nil || !msg.Props.Has(tags.checksum) || msg.Props.Has(tags.stream) {
		t.Fatalf("expected inline checksum without stream: err=%v", err)
	}
}

func assertDistListStreamOverflow(t *testing.T, opt Options) {
	t.Helper()
	big := make([]DistListMember, 0, 220)
	for i := range 220 {
		big = append(big, DistListMember{
			Name:  fmt.Sprintf("Very Long Member Display Name %03d", i),
			Email: fmt.Sprintf("member-%03d@example-domain.test", i),
		})
	}
	msg := &oxcmail.Message{}
	if err := WriteDistListProps(msg, opt, "Large Group", big, nil); err != nil {
		t.Fatalf("WriteDistListProps overflow: %v", err)
	}
	tags, err := resolveDistListTags(opt, false)
	if err != nil || !msg.Props.Has(tags.stream) || msg.Props.Has(tags.members) {
		t.Fatalf("expected stream storage above 15000B: err=%v", err)
	}
	assertStreamReadbackAndShrink(t, opt, msg, tags, big)
}

func assertStreamReadbackAndShrink(t *testing.T, opt Options, msg *oxcmail.Message, tags distListTags, big []DistListMember) {
	t.Helper()
	readBack := ReadDistListMembers(msg, opt)
	if len(readBack) != 220 || readBack[219].Email != "member-219@example-domain.test" {
		t.Fatalf("stream readback mismatch: len=%d", len(readBack))
	}
	if err := WriteDistListProps(msg, opt, "Large Group", big[:1], nil); err != nil {
		t.Fatalf("WriteDistListProps shrink: %v", err)
	}
	if msg.Props.Has(tags.stream) || !msg.Props.Has(tags.members) {
		t.Fatal("expected stream cleared and inline restored after shrink")
	}
}

func assertDistListLegacyAndVCard(t *testing.T, opt Options) {
	t.Helper()
	legacy := &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: DistListClass},
			{Tag: mapi.PrSubject, Value: "Legacy Team"},
			{Tag: mapi.PrBody, Value: `{"members":["legacy@hermesdns.com"]}`},
		},
	}
	ms := ReadDistListMembers(legacy, opt)
	if len(ms) != 1 || ms[0].Email != "legacy@hermesdns.com" {
		t.Fatalf("legacy fallback mismatch: %+v", ms)
	}
	v4, err := Export(legacy, opt)
	if err != nil {
		t.Fatalf("Export legacy v4: %v", err)
	}
	if !strings.Contains(string(v4), "KIND:group") || strings.Contains(string(v4), "NOTE:") {
		t.Fatalf("unexpected legacy v4 export:\n%s", v4)
	}
	assertGroupVCard4And3RoundTrip(t, opt)
}

func assertGroupVCard4And3RoundTrip(t *testing.T, opt Options) {
	t.Helper()
	v4Card := "BEGIN:VCARD\r\nVERSION:4.0\r\nKIND:group\r\nFN:Core Ops\r\n" +
		"MEMBER;CN=\"Alice Kaya\":mailto:alice@hermesdns.com\r\n" +
		"NOTE:Primary ops group\r\nCATEGORIES:Work,Ops\r\nUID:grp-1\r\nEND:VCARD\r\n"
	imported, err := Import([]byte(v4Card), opt)
	if err != nil {
		t.Fatalf("Import KIND:group: %v", err)
	}
	got := ReadDistListMembers(imported, opt)
	if len(got) != 1 || got[0].Name != "Alice Kaya" || got[0].Email != "alice@hermesdns.com" {
		t.Fatalf("imported group members = %+v", got)
	}
	v3Opt := opt
	v3Opt.Version3 = true
	v3, err := Export(imported, v3Opt)
	if err != nil || !strings.Contains(string(v3), "X-ADDRESSBOOKSERVER-KIND:group") || !strings.Contains(string(v3), "X-ADDRESSBOOKSERVER-MEMBER;CN=\"Alice Kaya\":mailto:alice@hermesdns.com") {
		t.Fatalf("v3 export mismatch: err=%v\n%s", err, v3)
	}
}

func assertDistListHostileRejected(t *testing.T, opt Options) {
	t.Helper()
	if _, _, ok := DecodeOneOffEntryID([]byte("short")); ok {
		t.Fatal("expected short One-Off EntryID rejected")
	}
	var badStream [30]byte
	binary.LittleEndian.PutUint16(badStream[0:2], 99)
	if _, ok := DecodeDistListStream(badStream[:]); ok {
		t.Fatal("expected bad stream version rejected")
	}
	if _, err := Import([]byte("BEGIN:VCARD\r\nVERSION:4.0\r\nKIND:group\r\nEND:VCARD\r\n"), opt); err == nil {
		t.Fatal("expected group vCard without FN rejected")
	}
}
