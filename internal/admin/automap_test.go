package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"hermex/internal/objectstore"
)

func TestAdminDelegateAndStoreOwnerAutoMapRESTAndUI(t *testing.T) {
	d := oofUserDir()
	store := &fakeStore{
		delegates:   map[string][]string{"/mb/alice": {"boss@hermex.test"}},
		storeOwners: map[string][]string{"/mb/alice": {"team-admin@hermex.test"}},
	}
	ts := adminServerStore(t, d, store)
	session, csrf := loginCookies(t, ts)

	assertAdminAutoMapUI(t, ts, store, session, csrf)
	assertAdminAutoMapREST(t, ts, session, csrf)
}

func assertAdminAutoMapUI(t *testing.T, ts *httptest.Server, store *fakeStore, session, csrf string) {
	t.Helper()
	resp := htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/delegate-settings", session, csrf, url.Values{
		"grantee":      {"team-admin@hermex.test"},
		"automap_only": {"1"},
	})
	body := wantBody(t, resp, http.StatusOK, "store owner automap UI")
	if strings.Contains(body, "alert-error") {
		t.Fatalf("unexpected error in store owner automap UI:\n%s", body)
	}
	ds, err := store.GetDelegateSettings("/mb/alice")
	if err != nil {
		t.Fatal(err)
	}
	if ds.Flags["team-admin@hermex.test"].AutoMapEnabled() {
		t.Fatalf("expected team-admin auto_map=false, got %+v", ds.Flags)
	}
	detail := wantBody(t, authedGET(t, ts, "/admin/ui/users/alice@hermex.test", session), http.StatusOK, "detail page")
	if !strings.Contains(detail, "Outlook auto-mapping") || !strings.Contains(detail, `name="auto_map"`) {
		t.Fatalf("detail page missing auto-mapping controls")
	}
}

func assertAdminAutoMapREST(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	putAutoMapREST(t, ts.URL, session, csrf, `{"grantee":"boss@hermex.test","auto_map":false}`, http.StatusOK)
	putAutoMapREST(t, ts.URL, session, csrf, `{"grantee":"stranger@hermex.test","auto_map":false}`, http.StatusBadRequest)
	getBody := wantBody(t, authedGET(t, ts, "/admin/users/alice@hermex.test/delegate-settings", session), http.StatusOK, "GET delegate-settings")
	var parsed struct {
		Delegates   []string                             `json:"delegates"`
		StoreOwners []string                             `json:"store_owners"`
		Flags       map[string]objectstore.DelegateFlags `json:"flags"`
	}
	if err := json.Unmarshal([]byte(getBody), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.StoreOwners) != 1 || parsed.Flags["boss@hermex.test"].AutoMapEnabled() {
		t.Fatalf("GET delegate-settings mismatch: %+v", parsed)
	}
}

func putAutoMapREST(t *testing.T, baseURL, session, csrf, body string, wantStatus int) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, baseURL+"/admin/users/alice@hermex.test/delegate-settings", bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: "hermex_admin", Value: session})
	req.AddCookie(&http.Cookie{Name: "hermex_admin_csrf", Value: csrf})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("PUT delegate-settings status = %d, want %d", resp.StatusCode, wantStatus)
	}
}
