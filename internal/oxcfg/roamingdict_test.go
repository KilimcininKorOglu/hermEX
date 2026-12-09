package oxcfg

import (
	"slices"
	"strings"
	"testing"
)

func TestRoamingDictionaryRoundTripAndRejection(t *testing.T) {
	in := []RoamingDictEntry{
		{KeyType: "String", KeyValues: []string{"Phone"}, ValType: "String", ValValues: []string{"555-1111"}},
		{KeyType: "String", KeyValues: []string{"Age"}, ValType: "Integer32", ValValues: []string{"42"}},
		{KeyType: "String", KeyValues: []string{"Active"}, ValType: "Boolean", ValValues: []string{"true"}},
		{KeyType: "String", KeyValues: []string{"Tags"}, ValType: "StringArray", ValValues: []string{"alpha", "beta"}},
	}
	raw, err := EncodeRoamingDictionary(in)
	if err != nil {
		t.Fatalf("EncodeRoamingDictionary: %v", err)
	}
	if !strings.Contains(string(raw), `version="Exchange.12"`) {
		t.Fatalf("missing Exchange.12 header in %s", raw)
	}
	got, err := DecodeRoamingDictionary(raw)
	if err != nil || len(got) != len(in) {
		t.Fatalf("DecodeRoamingDictionary = (len=%d, %v), want %d", len(got), err, len(in))
	}
	assertDictEntriesEqual(t, got, in)

	if parsed, err := DecodeRoamingDictionary([]byte("<WrongRoot/>")); err == nil || len(parsed) != 0 {
		t.Fatalf("expected error on wrong root element, got (%+v, %v)", parsed, err)
	}
	if parsed, err := DecodeRoamingDictionary([]byte("<UserConfiguration><broken")); err == nil || len(parsed) != 0 {
		t.Fatalf("expected error on malformed XML, got (%+v, %v)", parsed, err)
	}
}

func assertDictEntriesEqual(t *testing.T, got, want []RoamingDictEntry) {
	t.Helper()
	for i := range want {
		if got[i].ValType != want[i].ValType || !slices.Equal(got[i].ValValues, want[i].ValValues) || !slices.Equal(got[i].KeyValues, want[i].KeyValues) {
			t.Fatalf("entry %d mismatch: got %+v want %+v", i, got[i], want[i])
		}
	}
}
