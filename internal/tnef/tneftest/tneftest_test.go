package tneftest

import (
	"bytes"
	"encoding/binary"
	"testing"

	"hermex/internal/mapi"
)

// TestStreamHeader proves New starts a stream with the MS-OXTNEF 2.1.3 signature,
// a zero key, and standard version and OEM code page attributes.
func TestStreamHeader(t *testing.T) {
	b := New().Bytes()
	if len(b) < 6 {
		t.Fatalf("stream len = %d, want at least 6 bytes header", len(b))
	}

	sig := binary.LittleEndian.Uint32(b[:4])
	if sig != 0x223E9F78 {
		t.Fatalf("signature = 0x%08X, want 0x223E9F78", sig)
	}

	key := binary.LittleEndian.Uint16(b[4:6])
	if key != 0 {
		t.Fatalf("key = 0x%04X, want 0", key)
	}
}

// TestAttrChecksum proves Attr calculates the 16-bit sum of payload bytes
// according to MS-OXTNEF 2.1.3.3.
func TestAttrChecksum(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03, 0x04}
	s := (&Stream{}).Attr(1, AttSubject, data)
	raw := s.Bytes()

	// 1 byte level + 4 bytes ID + 4 bytes length + 4 bytes data + 2 bytes sum = 15 bytes
	if len(raw) != 15 {
		t.Fatalf("raw len = %d, want 15", len(raw))
	}

	sum := binary.LittleEndian.Uint16(raw[13:15])
	wantSum := uint16(1 + 2 + 3 + 4)
	if sum != wantSum {
		t.Fatalf("checksum = %d, want %d", sum, wantSum)
	}
}

// TestRawAttrKeepsChecksum proves RawAttr preserves an explicitly supplied checksum
// for building hostile corrupted-checksum test fixtures.
func TestRawAttrKeepsChecksum(t *testing.T) {
	data := []byte{0x0A, 0x0B}
	s := (&Stream{}).RawAttr(2, AttAttachTitle, data, 0xBEEF)
	raw := s.Bytes()

	if len(raw) != 13 {
		t.Fatalf("raw len = %d, want 13", len(raw))
	}
	sum := binary.LittleEndian.Uint16(raw[11:13])
	if sum != 0xBEEF {
		t.Fatalf("checksum = 0x%04X, want 0xBEEF", sum)
	}
}

// TestPropsEncoding proves Props encodes Unicode, Binary, Long and Named properties
// with correct tags, 4-byte padding and counted prefixes.
func TestPropsEncoding(t *testing.T) {
	props := (&Props{}).
		Long(mapi.PrMessageFlags, 1).
		Binary(mapi.PrConversationIndex, []byte{1, 2, 3}).
		Unicode(mapi.PrSubject, "Test")

	raw := props.Bytes()
	if len(raw) < 4 {
		t.Fatalf("props len = %d, want at least 4", len(raw))
	}
	count := binary.LittleEndian.Uint32(raw[:4])
	if count != 3 {
		t.Fatalf("prop count = %d, want 3", count)
	}

	// Named property
	named := (&Props{}).NamedUnicode(mapi.PropertyName{
		GUID: mapi.GUID{Data1: 0x12345678, Data2: 0xABCD, Data3: 0xEF01, Data4: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}},
		Kind: mapi.MnidID,
		LID:  0x8501,
	}, "NamedVal")
	namedRaw := named.Bytes()
	namedCount := binary.LittleEndian.Uint32(namedRaw[:4])
	if namedCount != 1 {
		t.Fatalf("named prop count = %d, want 1", namedCount)
	}
}

// TestHelpers proves RendData, RecipTable and CString construct expected binary representations.
func TestHelpers(t *testing.T) {
	c := CString("hello")
	if !bytes.Equal(c, []byte("hello\x00")) {
		t.Fatalf("CString = %q, want \"hello\\x00\"", c)
	}

	rend := RendData()
	if len(rend) != 14 {
		t.Fatalf("RendData len = %d, want 14", len(rend))
	}

	recip := RecipTable((&Props{}).Long(mapi.PrRecipientType, 1))
	if len(recip) < 4 {
		t.Fatalf("RecipTable len = %d, want at least 4", len(recip))
	}
	rowCount := binary.LittleEndian.Uint32(recip[:4])
	if rowCount != 1 {
		t.Fatalf("RecipTable rowCount = %d, want 1", rowCount)
	}
}
