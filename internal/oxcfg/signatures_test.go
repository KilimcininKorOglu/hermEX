package oxcfg

import "testing"

func TestOWASignaturePreservesUnrelatedKeys(t *testing.T) {
	existing := []RoamingDictEntry{
		{KeyType: "String", KeyValues: []string{"timezone"}, ValType: "String", ValValues: []string{"Europe/Istanbul"}},
		{KeyType: "String", KeyValues: []string{"signaturehtml"}, ValType: "String", ValValues: []string{"<p>Old</p>"}},
	}
	next := ApplyOWASignature(existing, OWASignature{
		HTML:         "<p>New</p>",
		Text:         "New",
		AutoAddOnNew: true,
	})
	raw, err := EncodeRoamingDictionary(next)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRoamingDictionary(raw)
	if err != nil {
		t.Fatal(err)
	}
	sig := ParseOWASignature(decoded)
	if sig.HTML != "<p>New</p>" || sig.Text != "New" || !sig.AutoAddOnNew {
		t.Fatalf("parsed signature mismatch: %+v", sig)
	}
	assertDictHasKeyValue(t, decoded, "timezone", "Europe/Istanbul")
}

func assertDictHasKeyValue(t *testing.T, entries []RoamingDictEntry, key, want string) {
	t.Helper()
	for i := range entries {
		if len(entries[i].KeyValues) > 0 && entries[i].KeyValues[0] == key && entries[i].ValValues[0] == want {
			return
		}
	}
	t.Fatalf("missing key %q=%q in %+v", key, want, entries)
}
