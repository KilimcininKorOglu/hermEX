package objectstore

import (
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
)

func openTestFAISyncStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	})
	return st
}

func assertFAIPresentAndEqual(t *testing.T, st *Store, fid int64, class string) {
	t.Helper()
	cfg, found, err := st.GetFAIConfig(fid, class)
	if err != nil || !found || !cfg.HasDict {
		t.Fatalf("GetFAIConfig = (%+v, %v, %v)", cfg, found, err)
	}
	if !cfg.HasXML || !cfg.HasBinary {
		t.Fatalf("missing XML/Binary flags: %+v", cfg)
	}
}

func TestFAIConfigCRUDAndDelete(t *testing.T) {
	st := openTestFAISyncStore(t)
	err := st.PutFAIConfig(int64(mapi.PrivateFIDRoot), "IPM.Configuration.Custom", FAIConfig{
		HasDict:   true,
		DictRaw:   []byte(`<UserConfiguration><Info version="Exchange.12"/><Data></Data></UserConfiguration>`),
		HasXML:    true,
		XMLRaw:    []byte("<custom/>"),
		HasBinary: true,
		BinaryRaw: []byte{1, 2, 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertFAIPresentAndEqual(t, st, int64(mapi.PrivateFIDRoot), "IPM.Configuration.Custom")
	if delOK, dErr := st.DeleteFAIConfig(int64(mapi.PrivateFIDRoot), "IPM.Configuration.Custom"); dErr != nil || !delOK {
		t.Fatalf("DeleteFAIConfig = (%v, %v)", delOK, dErr)
	}
	if cfg2, found2, err2 := st.GetFAIConfig(int64(mapi.PrivateFIDRoot), "IPM.Configuration.Custom"); err2 != nil || found2 || len(cfg2.XMLRaw) != 0 {
		t.Fatalf("expected deleted config, got (%+v, %v, %v)", cfg2, found2, err2)
	}
}

func TestAutocompleteFAI(t *testing.T) {
	st := openTestFAISyncStore(t)
	if err := st.RecordAutocompleteRecipients([]oxcfg.AutocompleteEntry{
		{DisplayName: "Bob", Email: "bob@hermex.test"},
		{DisplayName: "Alice", Email: "alice@hermex.test"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAutocompleteRecipients([]oxcfg.AutocompleteEntry{
		{DisplayName: "Alice", Email: "alice@hermex.test"},
	}); err != nil {
		t.Fatal(err)
	}
	ac, err := st.GetAutocomplete()
	if err != nil || len(ac) != 2 {
		t.Fatalf("GetAutocomplete = (%+v, %v)", ac, err)
	}
	if ac[0].Email != "alice@hermex.test" || ac[0].Weight != 2 {
		t.Fatalf("expected alice weight=2 first, got %+v", ac[0])
	}
}

func seedOWAUserOptionsTheme(t *testing.T, st *Store) {
	t.Helper()
	raw, err := oxcfg.EncodeRoamingDictionary([]oxcfg.RoamingDictEntry{
		{KeyType: "String", KeyValues: []string{"theme"}, ValType: "String", ValValues: []string{"dark"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutFAIConfig(int64(mapi.PrivateFIDRoot), oxcfg.OWAUserOptionsClass, FAIConfig{HasDict: true, DictRaw: raw}); err != nil {
		t.Fatal(err)
	}
}

func TestOWASignatureFAI(t *testing.T) {
	st := openTestFAISyncStore(t)
	seedOWAUserOptionsTheme(t, st)
	if err := st.SetOWASignature(oxcfg.OWASignature{HTML: "<b>Sig</b>", Text: "Sig", AutoAddOnNew: true}); err != nil {
		t.Fatal(err)
	}
	sig, ok, err := st.GetOWASignature()
	if err != nil || !ok || sig.HTML != "<b>Sig</b>" || !sig.AutoAddOnNew {
		t.Fatalf("GetOWASignature = (%+v, %v, %v)", sig, ok, err)
	}
	cfg, ok, err := st.GetFAIConfig(int64(mapi.PrivateFIDRoot), oxcfg.OWAUserOptionsClass)
	if err != nil || !ok {
		t.Fatalf("GetFAIConfig(OWA) = (%v, %v)", ok, err)
	}
	if entries, err := oxcfg.DecodeRoamingDictionary(cfg.DictRaw); err != nil || len(entries) < 5 {
		t.Fatalf("expected preserved theme + signature entries, got (%d, %v)", len(entries), err)
	}
}
