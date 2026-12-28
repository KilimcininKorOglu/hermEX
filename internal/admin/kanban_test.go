package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestKanbanSettingsAPIAndRBAC(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	getResp := doUnsubAuthed(t, ts, session, csrf, http.MethodGet, "/admin/kanban-settings", "")
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET kanban-settings = %d", getResp.StatusCode)
	}
	putResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/kanban-settings",
		`{"todo_label":"Next","waiting_label":"Hold","done_label":"Closed","max_items":120,"include_flagged":false}`)
	assertKanbanSaved(t, putResp)
	badResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/kanban-settings", `{"max_items":3}`)
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid max_items PUT status = %d, want 400", badResp.StatusCode)
	}
	dupResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/kanban-settings",
		`{"todo_label":"Same","waiting_label":"same","done_label":"Done"}`)
	if dupResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate label PUT status = %d, want 400", dupResp.StatusCode)
	}
	unkResp := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/kanban-settings", `{"updated_at":123}`)
	if unkResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field PUT status = %d, want 400", unkResp.StatusCode)
	}
	assertDomainAdminKanbanForbidden(t)
}

func assertKanbanSaved(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d", resp.StatusCode)
	}
	var got directory.KanbanSettings
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.TodoLabel != "Next" || got.WaitingLabel != "Hold" || got.DoneLabel != "Closed" || got.MaxItems != 120 || got.IncludeFlagged {
		t.Fatalf("unexpected settings: %+v", got)
	}
}

func assertDomainAdminKanbanForbidden(t *testing.T) {
	t.Helper()
	d := &fakeDir{
		authOK: true,
		uid:    2,
		roles:  []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if r := doUnsubAuthed(t, ts, session, csrf, http.MethodPut, "/admin/kanban-settings", `{"enabled":false}`); r.StatusCode != http.StatusForbidden {
		t.Fatalf("domain admin PUT kanban-settings = %d, want 403", r.StatusCode)
	}
}

func TestKanbanSettingsUIForm(t *testing.T) {
	d := &fakeDir{
		authOK: true,
		uid:    1,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
	}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	form := url.Values{
		"enabled":            {"1"},
		"sync_followup_flag": {"1"},
		"include_flagged":    {"1"},
		"todo_label":         {"Queue"},
		"waiting_label":      {"Pending"},
		"done_label":         {"Finished"},
		"max_items":          {"150"},
	}
	body := wantBody(t, htmxPOST(t, ts, "/admin/ui/limits/kanban", session, csrf, form), http.StatusOK, "save kanban")
	if !strings.Contains(body, "Follow-up board settings saved.") {
		t.Fatalf("expected save notice, got:\n%s", body)
	}
	if d.kanbanSettings.TodoLabel != "Queue" || d.kanbanSettings.MaxItems != 150 {
		t.Fatalf("unexpected saved form settings: %+v", d.kanbanSettings)
	}
	badForm := url.Values{
		"todo_label":    {"Same"},
		"waiting_label": {"same"},
		"done_label":    {"Done"},
		"max_items":     {"100"},
	}
	badBody := wantBody(t, htmxPOST(t, ts, "/admin/ui/limits/kanban", session, csrf, badForm), http.StatusOK, "invalid kanban")
	if !strings.Contains(badBody, "Invalid follow-up board settings.") {
		t.Fatalf("expected invalid notice, got:\n%s", badBody)
	}
	if d.kanbanSettings.TodoLabel != "Queue" {
		t.Fatalf("invalid form overwrote saved settings: %+v", d.kanbanSettings)
	}
}
