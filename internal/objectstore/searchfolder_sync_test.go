package objectstore

import (
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
)

func TestSearchFolderDefinitionSyncAndMaterialize(t *testing.T) {
	s, fid := searchStore(t)
	inbox := int64(mapi.PrivateFIDInbox)
	hit := deliver(t, s, inbox, "Quarterly Invoice")
	deliver(t, s, inbox, "Team Lunch")
	res := RuleSubjectContains("invoice")
	mustNoErr(t, "set criteria", s.SetSearchCriteria(fid, SearchCriteria{
		Restriction: &res, Scope: []int64{inbox}, Flags: mapi.SearchRestart,
	}))
	mustNoErr(t, "sync definition", s.SyncSearchFolderDefinition(fid))

	first := assertSingleSFDef(t, s, "Invoices", 0)
	mustNoErr(t, "rename", s.SetFolderName(fid, "Bills"))
	mustNoErr(t, "resync", s.SyncSearchFolderDefinition(fid))
	second := assertSingleSFDef(t, s, "Bills", first.Tag)
	if second.ID != first.ID {
		t.Fatalf("expected same GUID, got %+v vs %+v", second, first)
	}
	matFID := assertMaterializedSF(t, s, fid, "Bills", hit)
	mustNoErr(t, "delete def", s.DeleteSearchFolderDefinition(matFID))
	if after, err := s.ListSearchFolderDefinitions(); err != nil || len(after) != 0 {
		t.Fatalf("defs after delete = (%+v, %v), want empty", after, err)
	}
}

func assertSingleSFDef(t *testing.T, s *Store, wantName string, minTag uint32) SearchFolderDefInfo {
	t.Helper()
	defs, err := s.ListSearchFolderDefinitions()
	if err != nil || len(defs) != 1 || defs[0].Name != wantName || defs[0].Tag <= minTag {
		t.Fatalf("defs = (%+v, %v), want name=%q tag>%d", defs, err, wantName, minTag)
	}
	return defs[0]
}

func assertMaterializedSF(t *testing.T, s *Store, oldFID int64, wantName string, wantHit int64) int64 {
	t.Helper()
	mustNoErr(t, "delete container only", s.DeleteFolder(oldFID))
	mustNoErr(t, "materialize", s.MaterializeSearchFolderDefinitions())
	kids, err := s.SearchFolderChildren(int64(mapi.PrivateFIDFinder))
	if err != nil || len(kids) != 1 || kids[0].DisplayName != wantName {
		t.Fatalf("materialized kids = (%+v, %v), want %q", kids, err, wantName)
	}
	ids, err := s.SearchFolderMessageIDs(kids[0].ID)
	if err != nil || len(ids) != 1 || ids[0] != wantHit {
		t.Fatalf("materialized search results = (%v, %v), want [%d]", ids, err, wantHit)
	}
	return kids[0].ID
}

func TestCategoryListStoreRoundTrip(t *testing.T) {
	s, err := Open(t.TempDir())
	mustNoErr(t, "open", err)
	t.Cleanup(func() { mustClose(t, s) })

	if _, found, gErr := s.GetCategoryList(); gErr != nil || found {
		t.Fatalf("initial GetCategoryList = (%v, %v), want absent", found, gErr)
	}
	l := oxcfg.List{Categories: []oxcfg.Category{{Name: "Finance", Color: 4, KeyboardShortcut: "2"}}}
	oxcfg.EnsureCategoryDefaults(&l, time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC))
	mustNoErr(t, "set category list", s.SetCategoryList(l))

	got, found, gErr := s.GetCategoryList()
	if gErr != nil || !found || len(got.Categories) != 1 {
		t.Fatalf("GetCategoryList = (%+v, %v, %v)", got, found, gErr)
	}
	if got.Categories[0].Name != "Finance" || got.Categories[0].Color != 4 || got.Categories[0].KeyboardShortcut != "2" {
		t.Fatalf("unexpected category: %+v", got.Categories[0])
	}
}
