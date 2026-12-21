package oxcfg

import (
	"bytes"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestExtendedFolderFlagsRoundTripAndUnknown(t *testing.T) {
	guid := mapi.GUID{Data1: 0x11223344, Data2: 0x5566, Data3: 0x7788, Data4: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	in := ExtendedFolderFlags{
		HasExtendedFlags:   true,
		ExtendedFlags:      ExtFolderDisplayTotal,
		HasSearchFolderID:  true,
		SearchFolderID:     guid,
		HasSearchFolderTag: true,
		SearchFolderTag:    42,
		HasToDoVersion:     true,
		ToDoFolderVersion:  7,
		Unknown:            []ExtendedFolderFlagUnknown{{ID: 0x7F, Data: []byte{0xDE, 0xAD, 0xBE, 0xEF}}},
	}
	raw, err := EncodeExtendedFolderFlags(in)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := DecodeExtendedFolderFlags(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	assertExtendedFolderFlagsEqual(t, got, in)
	if _, err := DecodeExtendedFolderFlags([]byte{0x02, 0x10, 0x01}); err == nil {
		t.Fatal("expected error for truncated ExtendedFolderFlags")
	}
}

func assertExtendedFolderFlagsEqual(t *testing.T, got, want ExtendedFolderFlags) {
	t.Helper()
	if !got.HasSearchFolderID || got.SearchFolderID != want.SearchFolderID {
		t.Fatalf("guid = %+v, want %+v", got.SearchFolderID, want.SearchFolderID)
	}
	if !got.HasSearchFolderTag || got.SearchFolderTag != want.SearchFolderTag {
		t.Fatalf("tag = %d, want %d", got.SearchFolderTag, want.SearchFolderTag)
	}
	if !got.HasExtendedFlags || got.ExtendedFlags != want.ExtendedFlags {
		t.Fatalf("extended flags = %d, want %d", got.ExtendedFlags, want.ExtendedFlags)
	}
	if len(got.Unknown) != 1 || got.Unknown[0].ID != 0x7F || !bytes.Equal(got.Unknown[0].Data, want.Unknown[0].Data) {
		t.Fatalf("unknown subproperty lost: %+v", got.Unknown)
	}
}

func TestAdditionalRenEntryIdsExRoundTrip(t *testing.T) {
	unknown := RenPersistBlock{
		ID:       0x8001,
		Elements: []RenPersistElement{{ID: RenElemHeader, Data: []byte{0, 0, 0, 0}}, {ID: 0x0099, Data: []byte{9, 8, 7}}},
	}
	qsID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	blocks := UpsertAdditionalRenEntryID([]RenPersistBlock{unknown}, RenPersistCombinedActions, qsID)
	raw, err := EncodeAdditionalRenEntryIdsEx(blocks)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := DecodeAdditionalRenEntryIdsEx(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if eid, ok := FindAdditionalRenEntryID(got, RenPersistCombinedActions); !ok || !bytes.Equal(eid, qsID) {
		t.Fatalf("combined actions eid = (%x, %v), want %x", eid, ok, qsID)
	}
	if len(got) != 2 || got[0].ID != 0x8001 || len(got[0].Elements) != 2 || got[0].Elements[1].ID != 0x0099 {
		t.Fatalf("unknown persist block lost: %+v", got)
	}
}

func TestSearchFolderDefinitionRoundTrip(t *testing.T) {
	res := mapi.Restriction{
		Type: mapi.ResAnd,
		Value: []mapi.Restriction{
			{Type: mapi.ResContent, Value: mapi.ContentRestriction{
				FuzzyLevel: 0x00010001,
				PropTag:    mapi.PrSubject,
				PropVal:    mapi.TaggedPropVal{Tag: mapi.PrSubject, Value: "Invoice"},
			}},
			{Type: mapi.ResBitmask, Value: mapi.BitmaskRestriction{
				Relop: mapi.BmrEqz, PropTag: mapi.PrMessageFlags, Mask: mapi.MsgFlagRead,
			}},
		},
	}
	in := SearchFolderDefinition{
		Version:     SearchFolderDefVersion,
		DeepSearch:  true,
		TextSearch:  "Invoice",
		FolderList1: "Inbox",
		FolderList2: [][]byte{{0, 1, 2, 3}, {4, 5, 6, 7, 8}},
		Restriction: &res,
		SkipBlock1:  []byte{0xAA},
	}
	raw, err := EncodeSearchFolderDef(in)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := DecodeSearchFolderDef(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	assertSearchFolderDefEqual(t, got, in)
	if mins := MinutesSince1601(time.Date(1601, 1, 2, 0, 0, 0, 0, time.UTC)); mins != 1440 {
		t.Fatalf("MinutesSince1601 = %d, want 1440", mins)
	}
	if _, err := DecodeSearchFolderDef([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for truncated SearchFolderDefinition")
	}
}

func assertSearchFolderDefEqual(t *testing.T, got, want SearchFolderDefinition) {
	t.Helper()
	if got.Version != SearchFolderDefVersion || !got.DeepSearch || got.TextSearch != want.TextSearch {
		t.Fatalf("header mismatch: %+v", got)
	}
	if len(got.FolderList2) != 2 || !bytes.Equal(got.FolderList2[1], want.FolderList2[1]) {
		t.Fatalf("FolderList2 mismatch: %+v", got.FolderList2)
	}
	if got.Restriction == nil || got.Restriction.Type != mapi.ResAnd {
		t.Fatalf("restriction mismatch: %+v", got.Restriction)
	}
}
