package oxcfg

import (
	"encoding/binary"
	"testing"
)

func TestAutocompleteRoundTripAndRanking(t *testing.T) {
	entries := UpsertAutocomplete(nil, []AutocompleteEntry{
		{DisplayName: "Bob", Email: "bob@hermex.test"},
		{DisplayName: "Alice", Email: "alice@hermex.test"},
	})
	entries = UpsertAutocomplete(entries, []AutocompleteEntry{
		{DisplayName: "Alice Updated", Email: "ALICE@hermex.test"},
	})
	if len(entries) != 2 || entries[0].Email != "alice@hermex.test" {
		t.Fatalf("unexpected merged entries: %+v", entries)
	}
	raw, err := MarshalAutocomplete(entries)
	if err != nil {
		t.Fatalf("MarshalAutocomplete: %v", err)
	}
	assertParsedAutocomplete(t, raw, "alice@hermex.test", 2)
}

func assertParsedAutocomplete(t *testing.T, raw []byte, topEmail string, topWeight int32) {
	t.Helper()
	parsed, err := ParseAutocomplete(raw)
	if err != nil || len(parsed) != 2 {
		t.Fatalf("ParseAutocomplete = (%+v, %v)", parsed, err)
	}
	if parsed[0].Email != topEmail || parsed[0].Weight != topWeight {
		t.Fatalf("parsed top mismatch: %+v", parsed[0])
	}
	matches := SearchAutocomplete(parsed, "ali", 5)
	if len(matches) != 1 || matches[0].Email != topEmail {
		t.Fatalf("SearchAutocomplete = %+v", matches)
	}
}

func TestAutocompleteHostileInputs(t *testing.T) {
	cases := [][]byte{
		{0x0D, 0xF0},
		{0x01, 0x02, 0x03, 0x04, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	}
	huge := make([]byte, 16)
	binary.LittleEndian.PutUint32(huge[0:4], nk2Magic)
	binary.LittleEndian.PutUint32(huge[12:16], 50000)
	cases = append(cases, huge)

	for i := range cases {
		if got, err := ParseAutocomplete(cases[i]); err == nil || len(got) != 0 {
			t.Fatalf("hostile case %d succeeded unexpectedly: %+v", i, got)
		}
	}
}
