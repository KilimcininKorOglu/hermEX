package main

import (
	"testing"

	"hermex/internal/admin"
	"hermex/internal/objectstore"
)

func TestOutlookSyncCommandsRegistered(t *testing.T) {
	want := []string{
		"list-user-search-folders",
		"create-user-search-folder",
		"update-user-search-folder",
		"delete-user-search-folder",
		"list-user-quick-steps",
		"create-user-quick-step",
		"update-user-quick-step",
		"delete-user-quick-step",
		"list-user-categories",
		"set-user-categories",
	}
	for _, name := range want {
		if _, ok := lookup(name); !ok {
			t.Errorf("command %q not registered", name)
		}
	}
}

func TestOutlookSyncFlagParsingAndRejection(t *testing.T) {
	if _, err := parseCLISearchFolderFlags([]string{"--subject=inv"}); err == nil {
		t.Fatal("expected error when --name is missing")
	}
	if _, err := parseCLISearchFolderFlags([]string{"--name=VIP", "--bogus=1"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if _, err := parsePositiveCLIID("0"); err == nil {
		t.Fatal("expected error for zero id")
	}
	if _, err := parseCLIQuickStepFlags([]string{"--name=Bad", "--actions-json=not-json"}); err == nil {
		t.Fatal("expected error for invalid actions-json")
	}
	if _, err := parseCLIQuickStepFlags([]string{"--name=Bad", `--actions-json=[]`}); err == nil {
		t.Fatal("expected error for empty actions")
	}
	if _, err := parseCLICategoriesFlag([]string{`--categories-json=[{"name":"a,b","color_index":0}]`}); err == nil {
		t.Fatal("expected error for comma in category name")
	}
	if _, err := parseCLICategoriesFlag([]string{`--categories-json=[{"name":"X","color_index":0,"keyboard_shortcut":15}]`}); err == nil {
		t.Fatal("expected error for shortcut out of range")
	}
}

func TestOutlookSyncStoreCLIRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	mb := admin.NewMailboxStore()
	assertCLISearchFolderRoundTrip(t, mb, dir)
	assertCLIQuickStepRoundTrip(t, mb, dir)
	assertCLICategoriesRoundTrip(t, mb, dir)
}

func assertCLISearchFolderRoundTrip(t *testing.T, mb admin.MailboxStore, dir string) {
	t.Helper()
	sfIn, err := parseCLISearchFolderFlags([]string{"--name=Alerts", "--subject=alert", "--has-attachment", "--folders=inbox,archive"})
	if err != nil {
		t.Fatal(err)
	}
	sf, err := mb.CreateSearchFolder(dir, sfIn)
	if err != nil {
		t.Fatalf("create search folder: %v", err)
	}
	if err := mb.DeleteSearchFolder(dir, sf.ID); err != nil {
		t.Fatalf("delete search folder: %v", err)
	}
}

func assertCLIQuickStepRoundTrip(t *testing.T, mb admin.MailboxStore, dir string) {
	t.Helper()
	qsIn, err := parseCLIQuickStepFlags([]string{"--name=Archive", `--actions-json=[{"type":"mark_read"},{"type":"archive"}]`, "--ordinal=2", "--shortcut=1"})
	if err != nil {
		t.Fatal(err)
	}
	qs, err := mb.CreateQuickStep(dir, qsIn)
	if err != nil {
		t.Fatalf("create quick step: %v", err)
	}
	if err := mb.DeleteQuickStep(dir, qs.ID); err != nil {
		t.Fatalf("delete quick step: %v", err)
	}
}

func assertCLICategoriesRoundTrip(t *testing.T, mb admin.MailboxStore, dir string) {
	t.Helper()
	cats, err := parseCLICategoriesFlag([]string{`--categories-json=[{"name":"Ops","color_index":2,"keyboard_shortcut":3}]`})
	if err != nil {
		t.Fatal(err)
	}
	if err := mb.SetCategoryList(dir, cats); err != nil {
		t.Fatalf("set categories: %v", err)
	}
	got, found, err := mb.GetCategoryList(dir)
	if err != nil || !found || len(got.Categories) != 1 || got.Categories[0].Name != "Ops" || got.Categories[0].Color != 2 {
		t.Fatalf("got categories = (%+v, %v, %v), want Ops/2", got, found, err)
	}
}
