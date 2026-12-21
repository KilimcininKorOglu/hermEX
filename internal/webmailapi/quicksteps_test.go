package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

func TestQuickStepsAPICRUDRunAndValidation(t *testing.T) {
	do, dir := apiHarness(t)
	assertQuickStepRejections(t, do)
	created := createTestQuickStep(t, do)
	assertQuickStepListed(t, do)
	wireID := seedQuickStepInboxMsg(t, dir)
	assertQuickStepRunResult(t, do, created.ID, wireID)

	wantStatus(t, "bad id", do(http.MethodPost, "/api/v1/quick-steps/bad/run", `{"message_ids":["`+wireID+`"]}`), http.StatusBadRequest)
	wantStatus(t, "unknown message id", do(http.MethodPost, "/api/v1/quick-steps/"+strconv.FormatInt(created.ID, 10)+"/run", `{"message_ids":["inbox:999999"]}`), http.StatusBadRequest)
	wireID2 := seedQuickStepInboxMsg(t, dir)
	wantStatus(t, "missing quick step", do(http.MethodPost, "/api/v1/quick-steps/999999/run", `{"message_ids":["`+wireID2+`"]}`), http.StatusNotFound)
	wantStatus(t, "delete quick step", do(http.MethodDelete, "/api/v1/quick-steps/"+strconv.FormatInt(created.ID, 10), ""), http.StatusOK)
	wantStatus(t, "delete missing", do(http.MethodDelete, "/api/v1/quick-steps/"+strconv.FormatInt(created.ID, 10), ""), http.StatusNotFound)
}

func assertQuickStepRejections(t *testing.T, do func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	for _, body := range []string{
		`{"name":"","actions":[{"type":"mark_read"}]}`,
		`{"name":"Bad","actions":[]}`,
		`{"name":"Bad","actions":[{"type":"exec"}]}`,
		`{"name":"Bad","actions":[{"type":"move"}]}`,
		`{"name":"Bad","actions":[{"type":"move","folder_slug":"nonexistent"}]}`,
	} {
		wantStatus(t, "invalid "+body, do(http.MethodPost, "/api/v1/quick-steps", body), http.StatusBadRequest)
	}
}

func createTestQuickStep(t *testing.T, do func(string, string, string) *httptest.ResponseRecorder) oxcfg.QuickStep {
	t.Helper()
	rec := do(http.MethodPost, "/api/v1/quick-steps", `{
		"name":"Archive & Reply",
		"tooltip":"Archive and open reply draft",
		"ordinal":1,
		"actions":[
			{"type":"mark_read"},
			{"type":"reply","body":"Got it."},
			{"type":"archive"}
		]
	}`)
	wantStatus(t, "create quick step", rec, http.StatusCreated)
	var created oxcfg.QuickStep
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	return created
}

func assertQuickStepListed(t *testing.T, do func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	listRec := do(http.MethodGet, "/api/v1/quick-steps", "")
	wantStatus(t, "list quick steps", listRec, http.StatusOK)
	var listed struct {
		QuickSteps []oxcfg.QuickStep `json:"quick_steps"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil || len(listed.QuickSteps) != 1 {
		t.Fatalf("listed = (%+v, %v), want 1", listed, err)
	}
}

func seedQuickStepInboxMsg(t *testing.T, dir string) string {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: bob@example.com\r\nSubject: Ping\r\n\r\nHello\r\n"), time.Now(), 0)
	if err != nil {
		mustClose(t, st)
		t.Fatal(err)
	}
	mustClose(t, st)
	return messageID("inbox", info.UID)
}

func assertQuickStepRunResult(t *testing.T, do func(string, string, string) *httptest.ResponseRecorder, stepID int64, wireID string) {
	t.Helper()
	runRec := do(http.MethodPost, "/api/v1/quick-steps/"+strconv.FormatInt(stepID, 10)+"/run", `{"message_ids":["`+wireID+`"]}`)
	wantStatus(t, "run quick step", runRec, http.StatusOK)
	var runOut struct {
		Processed int    `json:"processed"`
		MovedTo   string `json:"moved_to"`
		DraftID   string `json:"draft_id"`
	}
	if err := json.Unmarshal(runRec.Body.Bytes(), &runOut); err != nil {
		t.Fatal(err)
	}
	if runOut.Processed != 1 || runOut.MovedTo != "archive" || runOut.DraftID == "" {
		t.Fatalf("unexpected run output: %+v", runOut)
	}
}

func TestCategoriesAPIValidationAndShortcut(t *testing.T) {
	do, dir := categoryHarness(t)
	if dir == "" {
		t.Fatal("categoryHarness returned empty maildir")
	}
	wantStatus(t, "comma name", do(http.MethodPut, "/api/v1/categories", `{"categories":[{"name":"a,b","color":"#e7a1a2"}]}`), http.StatusBadRequest)
	rec := do(http.MethodPut, "/api/v1/categories", `{"categories":[{"name":"NoColor","color":"","color_index":-1,"keyboard_shortcut":5}]}`)
	wantStatus(t, "put no-color category", rec, http.StatusOK)
	cats := readCategories(t, do)
	if len(cats) != 1 || cats[0].ColorIndex == nil || *cats[0].ColorIndex != -1 || cats[0].KeyboardShortcut == nil || *cats[0].KeyboardShortcut != 5 || cats[0].GUID == "" {
		t.Fatalf("unexpected categories: %+v", cats)
	}
}
