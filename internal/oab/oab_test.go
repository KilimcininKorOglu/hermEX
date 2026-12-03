package oab

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G401 -- test checks SHA-1 against [MS-OXWOAB] section 3.1.5.1
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"hermex/internal/directory"
)

func TestOABCRC32MatchesSpecVector(t *testing.T) {
	// Exact body bytes from [MS-OXOAB] section 3.3 whose header ulSerial is 0x7FC0DAF7.
	hexBody := "5c000000" +
		"04000000" +
		"1f00006800000000" +
		"1e00046800000000" +
		"0300016800000000" +
		"1e00026800000000" +
		"06000000" +
		"1e00033002000000" +
		"1f00fe3902000000" +
		"1f00013001000000" +
		"0300fe0f00000000" +
		"0300003900000000" +
		"0310056800000000" +
		"42000000f0" +
		"5c476c6f62616c2041646472657373204c69737400" +
		"2f00" +
		"06" +
		"64346632343461382d613865632d343432612d383761332d35323336663832636162646300" +
		"80000000f8" +
		"2f6f3d6578616d706c652f6f753d45786368616e67652041646d696e6973747261746976652047726f7570202846594449424f484632335350444c54292f636e3d526563697069656e74732f636e3d4c697361204d696c6c657200" +
		"4c6973614d406578616d706c652e636f6d00" +
		"4c697361204d696c6c657200" +
		"0600" +
		"8c000000f8" +
		"2f6f3d6578616d706c652f6f753d45786368616e67652041646d696e6973747261746976652047726f7570202846594449424f484632335350444c54292f636e3d526563697069656e74732f636e3d41646d696e6973747261746f7200" +
		"41646d696e6973747261746f72406578616d706c652e636f6d00" +
		"41646d696e6973747261746f7200" +
		"0600"
	body, err := hex.DecodeString(hexBody)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	if got := oabCRC32(body); got != 0x7FC0DAF7 {
		t.Fatalf("oabCRC32(spec body) = %#08x, want 0x7fc0daf7", got)
	}
}

func TestOABLZXRoundTripAndCorruptionDetection(t *testing.T) {
	payload := bytes.Repeat([]byte("Offline Address Book Block Check 0123456789ABCDEF\n"), 8000)
	wrapped := WrapLZX(payload)
	got, err := UnwrapLZX(wrapped)
	if err != nil {
		t.Fatalf("UnwrapLZX: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("UnwrapLZX mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}

	emptyWrapped := WrapLZX(nil)
	emptyGot, err := UnwrapLZX(emptyWrapped)
	if err != nil {
		t.Fatalf("UnwrapLZX empty: %v", err)
	}
	if len(emptyGot) != 0 {
		t.Fatalf("emptyGot = %d bytes, want 0", len(emptyGot))
	}

	tampered := append([]byte(nil), wrapped...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := UnwrapLZX(tampered); err == nil {
		t.Fatal("UnwrapLZX accepted corrupted block CRC")
	}
}

func TestOABLZXDAndDiffPatchSpecVector(t *testing.T) {
	verifyDiffPatchSpecVector(t)
	verifyMultiBlockDiffPatch(t)
}

func verifyDiffPatchSpecVector(t *testing.T) {
	t.Helper()
	gotVec := EncodeLZXDUncompressed([]byte("abc"))
	wantVec, err := hex.DecodeString("14000030300001000000010000000100000061626300")
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	if !bytes.Equal(gotVec, wantVec) {
		t.Fatalf("EncodeLZXDUncompressed(abc) = %x, want %x", gotVec, wantVec)
	}
	decodedVec, err := DecodeLZXDUncompressed(gotVec, 3)
	if err != nil {
		t.Fatalf("DecodeLZXDUncompressed: %v", err)
	}
	if string(decodedVec) != "abc" {
		t.Fatalf("decodedVec = %q, want abc", decodedVec)
	}
}

func verifyMultiBlockDiffPatch(t *testing.T) {
	t.Helper()

	hdr := HeaderMeta{
		Name:          `\Global Address List`,
		DN:            "/",
		Seq:           1,
		ContainerGUID: "d4f244a8-a8ec-442a-87a3-5236f82cabdc",
	}
	oldFull, err := BuildFullDetails(hdr, []Record{{
		EmailAddress: "/o=hermex/ou=hermex/cn=Recipients/cn=alice@hermex.test",
		SMTPAddress:  "alice@hermex.test",
		DisplayName:  "Alice Kaya",
		DisplayType:  0,
		ObjectType:   6,
	}})
	if err != nil {
		t.Fatalf("BuildFullDetails old: %v", err)
	}
	hdr.Seq = 2
	bigName := strings.Repeat("Large Directory User ", 2500)
	newFull, err := BuildFullDetails(hdr, []Record{
		{
			EmailAddress: "/o=hermex/ou=hermex/cn=Recipients/cn=alice@hermex.test",
			SMTPAddress:  "alice@hermex.test",
			DisplayName:  "Alice Kaya",
			DisplayType:  0,
			ObjectType:   6,
		},
		{
			EmailAddress: "/o=hermex/ou=hermex/cn=Recipients/cn=bob@hermex.test",
			SMTPAddress:  "bob@hermex.test",
			DisplayName:  bigName,
			DisplayType:  0,
			ObjectType:   6,
		},
	})
	if err != nil {
		t.Fatalf("BuildFullDetails new: %v", err)
	}
	patchBytes, err := BuildDiffPatch(oldFull, newFull)
	if err != nil {
		t.Fatalf("BuildDiffPatch: %v", err)
	}
	patched, err := ApplyDiffPatch(oldFull, patchBytes)
	if err != nil {
		t.Fatalf("ApplyDiffPatch: %v", err)
	}
	if !bytes.Equal(patched, newFull) {
		t.Fatalf("ApplyDiffPatch output mismatch (%d vs %d bytes)", len(patched), len(newFull))
	}

	badPatch := append([]byte(nil), patchBytes...)
	badPatch[len(badPatch)-3] ^= 0x55
	if _, err := ApplyDiffPatch(oldFull, badPatch); err == nil {
		t.Fatal("ApplyDiffPatch accepted corrupted patch CRC")
	}
}

func TestOABv4FullDetailsRoundTripAndTemplate(t *testing.T) {
	rich := true
	dtRoom := uint32(7)
	capVal := uint32(16)
	raw, err := BuildFullDetails(HeaderMeta{
		Name:          `\Global Address List`,
		DN:            "/",
		Seq:           6,
		ContainerGUID: "d4f244a8-a8ec-442a-87a3-5236f82cabdc",
	}, []Record{
		{
			EmailAddress:         "/o=hermex/ou=hermex/cn=Recipients/cn=alice@hermex.test",
			SMTPAddress:          "alice@hermex.test",
			DisplayName:          "Alice Kaya (Türkçe)",
			Account:              "alice",
			GivenName:            "Alice",
			Surname:              "Kaya",
			Title:                "Engineering Lead",
			DepartmentName:       "Engineering",
			CompanyName:          "HermesDNS",
			ProxyAddresses:       []string{"SMTP:alice@hermex.test", "smtp:support@hermex.test"},
			DisplayType:          0,
			ObjectType:           6,
			SendRichInfo:         &rich,
			DisplayNamePrintable: "Alice Kaya (Turkce)",
			TruncatedProperties:  []uint32{0x8C9E0102},
		},
		{
			EmailAddress:  "/o=hermex/ou=hermex/cn=Recipients/cn=boardroom@hermex.test",
			SMTPAddress:   "boardroom@hermex.test",
			DisplayName:   "Boardroom",
			DisplayType:   0,
			ObjectType:    6,
			DisplayTypeEx: &dtRoom,
			RoomCapacity:  &capVal,
		},
	})
	if err != nil {
		t.Fatalf("BuildFullDetails: %v", err)
	}
	assertParsedFullDetails(t, raw)
	tmpl := BuildDisplayTemplate("HermesDNS")
	if len(tmpl) < 12 || tmpl[0] != 0x07 {
		t.Fatalf("invalid display template len=%d", len(tmpl))
	}
}

func assertParsedFullDetails(t *testing.T, raw []byte) {
	t.Helper()
	parsed, err := ParseFullDetails(raw)
	if err != nil {
		t.Fatalf("ParseFullDetails: %v", err)
	}
	if parsed.Version != 32 || parsed.TotalRecs != 2 {
		t.Fatalf("header version=%d recs=%d, want 32 / 2", parsed.Version, parsed.TotalRecs)
	}
	if parsed.Serial != oabCRC32(raw[12:]) {
		t.Fatalf("serial mismatch: got %#x, want %#x", parsed.Serial, oabCRC32(raw[12:]))
	}
	if parsed.Header[0x68010003] != uint32(6) {
		t.Fatalf("header seq = %v, want 6", parsed.Header[0x68010003])
	}
	if parsed.Records[0][0x39FE001F] != "alice@hermex.test" || parsed.Records[0][0x3A17001F] != "Engineering Lead" {
		t.Fatalf("record 0 props = %+v", parsed.Records[0])
	}
	if parsed.Records[1][0x39050003] != uint32(7) || parsed.Records[1][0x08070003] != uint32(16) {
		t.Fatalf("record 1 room props = %+v", parsed.Records[1])
	}
}

func TestOABManifestRoundTrip(t *testing.T) {
	in := []ManifestOAL{
		{
			ID:   "2e3eaccd-85a0-4abe-84f8-603a49801bb6",
			DN:   "/",
			Name: `\Global Address List`,
			Full: ManifestFileRef{
				Seq: 2, Ver: 32, Size: 554, UncompressedSize: 1165,
				SHA:  strings.Repeat("a", 40),
				File: "2e3eaccd-85a0-4abe-84f8-603a49801bb6-data-2.lzx",
			},
			Templates: []ManifestFileRef{
				{Seq: 2, Ver: 7, Size: 100, UncompressedSize: 200, SHA: strings.Repeat("b", 40), LangID: "0409", Type: "windows", File: "2e3eaccd-85a0-4abe-84f8-603a49801bb6-lng0409-2.lzx"},
				{Seq: 2, Ver: 7, Size: 100, UncompressedSize: 200, SHA: strings.Repeat("b", 40), LangID: "0409", Type: "mac", File: "2e3eaccd-85a0-4abe-84f8-603a49801bb6-mac0409-2.lzx"},
			},
			Diffs: []ManifestFileRef{
				{Seq: 2, Ver: 32, Size: 132, UncompressedSize: 1165, SHA: strings.Repeat("c", 40), File: "2e3eaccd-85a0-4abe-84f8-603a49801bb6-binpatch-2.lzx"},
			},
		},
	}
	xmlBytes, err := BuildManifest(in)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	parsed, err := ParseManifest(xmlBytes)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if len(parsed) != 1 || parsed[0].Full.Seq != 2 || len(parsed[0].Templates) != 2 || len(parsed[0].Diffs) != 1 {
		t.Fatalf("ParseManifest = %+v", parsed)
	}
}

type fakeOABStore struct {
	mu       sync.Mutex
	settings directory.OABSettings
	hasSet   bool
	scopes   []directory.OABTenantScope
	tenants  map[string]directory.OABTenantState
	oals     map[string]map[string]directory.OABOALState
	records  map[string][]directory.OABRecord
}

func newFakeOABStore() *fakeOABStore {
	return &fakeOABStore{
		settings: directory.OABSettings{Enabled: true, RefreshMinutes: 60, DiffRetention: 2},
		hasSet:   true,
		tenants:  map[string]directory.OABTenantState{},
		oals:     map[string]map[string]directory.OABOALState{},
		records:  map[string][]directory.OABRecord{},
	}
}

func (f *fakeOABStore) GetOABSettings() (directory.OABSettings, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings, f.hasSet, nil
}

func (f *fakeOABStore) ListOABTenantScopes() ([]directory.OABTenantScope, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]directory.OABTenantScope(nil), f.scopes...), nil
}

func (f *fakeOABStore) EnsureOABTenant(scopeType string, scopeID int64) (directory.OABTenantState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := scopeType + ":" + string(rune('0'+scopeID))
	if st, ok := f.tenants[key]; ok {
		return st, nil
	}
	guid := "11111111-2222-4333-8444-55555555555" + string(rune('0'+len(f.tenants)+1))
	st := directory.OABTenantState{ScopeType: scopeType, ScopeID: scopeID, OABGUID: guid}
	f.tenants[key] = st
	return st, nil
}

func (f *fakeOABStore) GetOABTenantByScope(scopeType string, scopeID int64) (directory.OABTenantState, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := scopeType + ":" + string(rune('0'+scopeID))
	st, ok := f.tenants[key]
	return st, ok, nil
}

func (f *fakeOABStore) ListOABTenants() ([]directory.OABTenantState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]directory.OABTenantState, 0, len(f.tenants))
	for _, st := range f.tenants {
		out = append(out, st)
	}
	return out, nil
}

func (f *fakeOABStore) UpdateOABTenantBuild(oabGUID string, builtAt int64, lastErr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, st := range f.tenants {
		if st.OABGUID == oabGUID {
			st.LastBuiltAt = builtAt
			st.LastError = lastErr
			f.tenants[k] = st
		}
	}
	return nil
}

func (f *fakeOABStore) EnsureOABOAL(oabGUID, listKey string) (directory.OABOALState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.oals[oabGUID] == nil {
		f.oals[oabGUID] = map[string]directory.OABOALState{}
	}
	if st, ok := f.oals[oabGUID][listKey]; ok {
		return st, nil
	}
	idx := len(f.oals[oabGUID]) + 1
	guid := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee" + string(rune('0'+idx))
	st := directory.OABOALState{OABGUID: oabGUID, ListKey: listKey, OALGUID: guid}
	f.oals[oabGUID][listKey] = st
	return st, nil
}

func (f *fakeOABStore) SaveOABOAL(st directory.OABOALState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.oals[st.OABGUID] == nil {
		f.oals[st.OABGUID] = map[string]directory.OABOALState{}
	}
	f.oals[st.OABGUID][st.ListKey] = st
	return nil
}

func (f *fakeOABStore) ListOABRecordsForScope(scopeType string, scopeID int64) ([]directory.OABRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := scopeType + ":" + string(rune('0'+scopeID))
	return append([]directory.OABRecord(nil), f.records[key]...), nil
}

func TestOABServiceRebuildSeqDiffPatchAndSecurity(t *testing.T) {
	root := t.TempDir()
	st := newFakeOABStore()
	st.scopes = []directory.OABTenantScope{{ScopeType: "domain", ScopeID: 1, Name: "hermex.test"}}
	st.records["domain:1"] = []directory.OABRecord{
		{Address: "alice@hermex.test", DisplayName: "Alice Kaya", DisplayType: 0, Props: map[uint32]string{}},
		{Address: "hidden-gal@hermex.test", DisplayName: "Hidden GAL", DisplayType: 0, HiddenFrom: directory.HideFromGAL, Props: map[uint32]string{}},
		{Address: "boardroom@hermex.test", DisplayName: "Boardroom", DisplayType: 7, Capacity: 12, Props: map[uint32]string{}},
	}
	svc := New(root, st, nil)

	tState, err := svc.RebuildTenant(context.Background(), "domain", 1, false)
	if err != nil {
		t.Fatalf("RebuildTenant seq1: %v", err)
	}
	verifyOALSequence1AndNoop(t, svc, root, tState.OABGUID)
	st.records["domain:1"] = append(st.records["domain:1"], directory.OABRecord{
		Address: "bob@hermex.test", DisplayName: "Bob Demir", DisplayType: 0, Props: map[uint32]string{},
	})
	verifyOALSequence2Diff(t, svc, root, tState.OABGUID)
	verifyRejectBadPaths(t, svc, tState.OABGUID)
}

func verifyOALSequence1AndNoop(t *testing.T, svc *Service, root, oabGUID string) {
	t.Helper()
	manifestPath := filepath.Join(root, oabGUID, "oab.xml")
	rawXML, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read oab.xml: %v", err)
	}
	oals, err := ParseManifest(rawXML)
	if err != nil {
		t.Fatalf("ParseManifest seq1: %v", err)
	}
	if len(oals) != 6 {
		t.Fatalf("len(oals) = %d, want 6", len(oals))
	}
	if _, err := svc.RebuildTenant(context.Background(), "domain", 1, false); err != nil {
		t.Fatalf("RebuildTenant noop: %v", err)
	}
	rawXMLNoop, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read oab.xml noop: %v", err)
	}
	oalsNoop, err := ParseManifest(rawXMLNoop)
	if err != nil {
		t.Fatalf("ParseManifest noop: %v", err)
	}
	if oalsNoop[0].Full.Seq != 1 {
		t.Fatalf("seq changed on no-op rebuild: got %d, want 1", oalsNoop[0].Full.Seq)
	}
}

func verifyOALSequence2Diff(t *testing.T, svc *Service, root, oabGUID string) {
	t.Helper()
	if _, err := svc.RebuildTenant(context.Background(), "domain", 1, false); err != nil {
		t.Fatalf("RebuildTenant seq2: %v", err)
	}
	rawXML2, err := os.ReadFile(filepath.Join(root, oabGUID, "oab.xml"))
	if err != nil {
		t.Fatalf("read oab.xml seq2: %v", err)
	}
	oals2, err := ParseManifest(rawXML2)
	if err != nil {
		t.Fatalf("ParseManifest seq2: %v", err)
	}
	gal2 := findOALByName(t, oals2, `\Global Address List`)
	if gal2.Full.Seq != 2 || len(gal2.Diffs) != 1 || gal2.Diffs[0].Seq != 2 {
		t.Fatalf("gal seq2 = %+v", gal2)
	}
	verifyFullLZXAndVisibleCount(t, filepath.Join(root, oabGUID, gal2.Full.File), gal2.Full.SHA, 3)
}

func verifyFullLZXAndVisibleCount(t *testing.T, path, wantSHA string, wantRecs uint32) {
	t.Helper()
	fullLZX, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read full lzx: %v", err)
	}
	sum := sha1.Sum(fullLZX) // #nosec G401 -- verifying [MS-OXWOAB] SHA-1
	if hex.EncodeToString(sum[:]) != wantSHA {
		t.Fatalf("Full SHA mismatch")
	}
	fullRaw, err := UnwrapLZX(fullLZX)
	if err != nil {
		t.Fatalf("UnwrapLZX: %v", err)
	}
	parsed, err := ParseFullDetails(fullRaw)
	if err != nil {
		t.Fatalf("ParseFullDetails: %v", err)
	}
	if parsed.TotalRecs != wantRecs {
		t.Fatalf("GAL visible TotalRecs = %d, want %d", parsed.TotalRecs, wantRecs)
	}
}

func verifyRejectBadPaths(t *testing.T, svc *Service, oabGUID string) {
	t.Helper()
	badNames := []string{"../oab.xml", ".snap/foo.raw", "evil.txt", "bad/file.lzx", "11111111-2222-4333-8444-555555555551-data-1.lzx\x00"}
	for i := range badNames {
		if ValidateFileName(badNames[i]) {
			t.Fatalf("ValidateFileName(%q) = true, want false", badNames[i])
		}
		if _, _, err := svc.ResolveFile(oabGUID, badNames[i]); err == nil {
			t.Fatalf("ResolveFile(%q) succeeded, want error", badNames[i])
		}
	}
}

func findOALByName(t *testing.T, oals []ManifestOAL, name string) ManifestOAL {
	t.Helper()
	for i := range oals {
		if oals[i].Name == name {
			return oals[i]
		}
	}
	t.Fatalf("missing OAL %q", name)
	return ManifestOAL{}
}
