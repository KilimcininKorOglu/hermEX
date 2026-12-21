package objectstore

import (
	"errors"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
)

func TestSearchFolderSimpleCRUDAndValidation(t *testing.T) {
	s, err := Open(t.TempDir())
	mustNoErr(t, "open", err)
	t.Cleanup(func() { mustClose(t, s) })

	assertSearchFolderSimpleRejections(t, s)
	created := assertCreateSearchFolderSimple(t, s)
	assertUpdateAndDeleteSearchFolderSimple(t, s, created.ID)
}

func assertSearchFolderSimpleRejections(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.CreateSearchFolderSimple(SearchFolderInput{Name: "   "}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("blank name err = %v, want ErrInvalidInput", err)
	}
	if _, err := s.CreateSearchFolderSimple(SearchFolderInput{Name: "Bad", BaseFolders: []string{"nope"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad base folder err = %v, want ErrInvalidInput", err)
	}
}

func assertCreateSearchFolderSimple(t *testing.T, s *Store) SearchFolderSummary {
	t.Helper()
	created, err := s.CreateSearchFolderSimple(SearchFolderInput{
		Name: "VIP Invoices", From: "ceo@example.com", Subject: "invoice", HasAttachment: true, BaseFolders: []string{"inbox"},
	})
	mustNoErr(t, "create", err)
	if created.Name != "VIP Invoices" || created.GUID == "" || created.Custom || len(created.BaseFolders) != 1 || created.BaseFolders[0] != "inbox" {
		t.Fatalf("unexpected created summary: %+v", created)
	}
	list, err := s.ListSearchFoldersReadOnly()
	mustNoErr(t, "list read only", err)
	if len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("list = (%+v, %v), want 1 item", list, err)
	}
	return created
}

func assertUpdateAndDeleteSearchFolderSimple(t *testing.T, s *Store, id int64) {
	t.Helper()
	updated, err := s.UpdateSearchFolderSimple(id, SearchFolderInput{Name: "Renamed Invoices", Subject: "receipt"})
	mustNoErr(t, "update", err)
	if updated.Name != "Renamed Invoices" || updated.Subject != "receipt" {
		t.Fatalf("unexpected updated summary: %+v", updated)
	}
	mustNoErr(t, "delete", s.DeleteSearchFolderByID(id))
	if after, lErr := s.ListSearchFoldersSummary(); lErr != nil || len(after) != 0 {
		t.Fatalf("after delete = (%+v, %v), want empty", after, lErr)
	}
	if err := s.DeleteSearchFolderByID(int64(mapi.PrivateFIDInbox)); !errors.Is(err, ErrNotSearchFolder) {
		t.Fatalf("delete inbox err = %v, want ErrNotSearchFolder", err)
	}
}

func TestListQuickStepsReadOnlyDoesNotCreateFolder(t *testing.T) {
	s, err := Open(t.TempDir())
	mustNoErr(t, "open", err)
	t.Cleanup(func() { mustClose(t, s) })

	list, err := s.ListQuickStepsReadOnly()
	mustNoErr(t, "list read only", err)
	if len(list) != 0 {
		t.Fatalf("got %d quick steps, want 0", len(list))
	}
	parent := s.ipmSubtree()
	if _, found, fErr := s.FolderByName(&parent, oxcfg.QuickStepFolderName); fErr != nil || found {
		t.Fatalf("read-only list created Quick Step Settings folder: found=%v err=%v", found, fErr)
	}
}

func TestValidateAndNormalizeCategoryList(t *testing.T) {
	for _, bad := range []oxcfg.List{
		{Categories: []oxcfg.Category{{Name: "a,b", Color: 0}}},
		{Categories: []oxcfg.Category{{Name: "Range", Color: 25}}},
		{Categories: []oxcfg.Category{{Name: "Shortcut", Color: 1, KeyboardShortcut: "12"}}},
	} {
		if _, err := ValidateAndNormalizeCategoryList(bad); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for %+v, got %v", bad, err)
		}
	}
	norm, err := ValidateAndNormalizeCategoryList(oxcfg.List{
		Categories: []oxcfg.Category{
			{Name: " Alpha ", Color: -1, KeyboardShortcut: "3"},
			{Name: "alpha", Color: 2},
		},
	})
	mustNoErr(t, "normalize", err)
	if len(norm.Categories) != 1 || norm.Categories[0].Name != "Alpha" || norm.Categories[0].Color != -1 || norm.Categories[0].GUID == "" {
		t.Fatalf("unexpected normalized list: %+v", norm)
	}
}
