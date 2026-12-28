package directory

import "testing"

func TestKanbanSettingsValidation(t *testing.T) {
	def := DefaultKanbanSettings()
	if err := ValidateKanbanSettings(def); err != nil {
		t.Fatalf("DefaultKanbanSettings invalid: %v", err)
	}
	dup := def
	dup.WaitingLabel = "board: todo"
	if err := ValidateKanbanSettings(dup); err == nil {
		t.Fatal("expected error for duplicate labels")
	}
	empty := def
	empty.DoneLabel = "   "
	if err := ValidateKanbanSettings(empty); err == nil {
		t.Fatal("expected error for empty label")
	}
	badMax := def
	badMax.MaxItems = 2
	if err := ValidateKanbanSettings(badMax); err == nil {
		t.Fatal("expected error for max_items=2")
	}
}

func TestKanbanSettingsRoundTrip(t *testing.T) {
	dir := NewSQL(openTestDB(t))
	mustNoErr(t, "ensure schema", dir.EnsureSchema())
	cleanKanbanSettings(t, dir)
	t.Cleanup(func() { cleanKanbanSettings(t, dir) })
	assertKanbanDefaults(t, dir)

	want := KanbanSettings{
		Enabled:          false,
		SyncFollowupFlag: false,
		IncludeFlagged:   false,
		TodoLabel:        "Action",
		WaitingLabel:     "Pending",
		DoneLabel:        "Resolved",
		MaxItems:         120,
	}
	if err := dir.SetKanbanSettings(want); err != nil {
		t.Fatalf("SetKanbanSettings: %v", err)
	}
	got, found, err := dir.GetKanbanSettings()
	if err != nil || !found || got.Enabled || got.TodoLabel != "Action" || got.MaxItems != 120 {
		t.Fatalf("GetKanbanSettings after save = (%+v, %v, %v)", got, found, err)
	}
}

func assertKanbanDefaults(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	def, found, err := dir.GetKanbanSettings()
	if err != nil || found || !def.Enabled || def.TodoLabel != DefaultKanbanTodoLabel {
		t.Fatalf("default GetKanbanSettings = (%+v, %v, %v)", def, found, err)
	}
}

func cleanKanbanSettings(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	if _, err := dir.db.Exec(`DELETE FROM kanban_settings`); err != nil {
		t.Fatalf("clean kanban_settings: %v", err)
	}
}
