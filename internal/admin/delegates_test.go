package admin

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

// TestUIUserDelegates proves the detail-form save writes the delegate list through
// to the mailbox store, trimming each line and dropping blanks, and reports
// success. The list is the same one NSPI serves, so an admin and Outlook manage
// one source, a dropped or mangled entry would desync them.
func TestUIUserDelegates(t *testing.T) {
	d := oofUserDir()
	store := &fakeStore{}
	ts := adminServerStore(t, d, store)
	session, csrf := loginCookies(t, ts)

	body := wantBody(t, htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/delegates", session, csrf, url.Values{
		"delegates": {"boss@hermex.test\n  assistant@hermex.test  \n\n"},
	}), http.StatusOK, "ui delegates save")
	if store.setDelegatesDir != "/mb/alice" {
		t.Errorf("SetDelegates maildir = %q, want /mb/alice", store.setDelegatesDir)
	}
	if got := store.setDelegatesVal; !slices.Equal(got, []string{"boss@hermex.test", "assistant@hermex.test"}) {
		t.Errorf("stored delegates = %v, want [boss assistant] (trimmed, blanks dropped)", got)
	}
	if !strings.Contains(body, "Saved") {
		t.Errorf("ui delegates save did not report success:\n%s", body)
	}
}

// TestUIUserDelegateAccess proves the panel sets a listed delegate's folder access
// through the store, and refuses an access level outside none/read/write and an
// address that is not on the delegate list, so the form can neither invent a
// level nor hand folder rights to someone the list does not name.
func TestUIUserDelegateAccess(t *testing.T) {
	d := oofUserDir()
	store := &fakeStore{delegates: map[string][]string{"/mb/alice": {"boss@hermex.test"}}}
	ts := adminServerStore(t, d, store)
	session, csrf := loginCookies(t, ts)
	put := func(grantee, access string) string {
		return wantBody(t, htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/delegate-access", session, csrf,
			url.Values{"grantee": {grantee}, "access": {access}}), http.StatusOK, "delegate access "+grantee+"="+access)
	}

	if body := put("Boss@hermex.test", "write"); !strings.Contains(body, "Saved") {
		t.Errorf("listed delegate, write: no success notice:\n%s", body)
	}
	if got := store.delegateAccess["/mb/alice|Boss@hermex.test"]; got != objectstore.DelegateWrite {
		t.Errorf("stored access = %q, want write", got)
	}
	put("stranger@hermex.test", "write")
	if _, set := store.delegateAccess["/mb/alice|stranger@hermex.test"]; set {
		t.Error("an address off the delegate list was given folder access")
	}
	put("Boss@hermex.test", "owner")
	if got := store.delegateAccess["/mb/alice|Boss@hermex.test"]; got != objectstore.DelegateWrite {
		t.Errorf("an unknown level changed the stored access to %q", got)
	}
}

// TestUIUserDelegateAccessNeedsASystemAdmin proves a domain administrator cannot
// set folder access: it opens another person's calendar and contacts.
func TestUIUserDelegateAccessNeedsASystemAdmin(t *testing.T) {
	d := oofUserDir()
	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "*"}}
	store := &fakeStore{delegates: map[string][]string{"/mb/alice": {"boss@hermex.test"}}}
	ts := adminServerStore(t, d, store)
	session, csrf := loginCookies(t, ts)
	wantStatus(t, htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/delegate-access", session, csrf,
		url.Values{"grantee": {"boss@hermex.test"}, "access": {"write"}}), http.StatusForbidden, "delegate access save")
	if len(store.delegateAccess) != 0 {
		t.Errorf("a domain admin set folder access: %v", store.delegateAccess)
	}
}

// TestUIUserDelegatesNeedASystemAdmin proves a domain administrator cannot name
// a mailbox's delegates: a delegate reads and sends as the owner, so the list
// grants mailbox access.
func TestUIUserDelegatesNeedASystemAdmin(t *testing.T) {
	d := oofUserDir()
	d.roles = nil
	d.perms = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "*"}}
	store := &fakeStore{}
	ts := adminServerStore(t, d, store)
	session, csrf := loginCookies(t, ts)

	wantStatus(t, htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/delegates", session, csrf,
		url.Values{"delegates": {"intruder@hermex.test"}}), http.StatusForbidden, "delegates save")
	if store.setDelegatesDir != "" || store.setDelegatesVal != nil {
		t.Errorf("a domain admin stored delegates %v on %q", store.setDelegatesVal, store.setDelegatesDir)
	}
}

// TestUIUserDetailShowsDelegates proves the detail page renders the delegates
// section populated from the mailbox store, so an admin sees the current list.
func TestUIUserDetailShowsDelegates(t *testing.T) {
	d := oofUserDir()
	store := &fakeStore{delegates: map[string][]string{"/mb/alice": {"boss@hermex.test"}}}
	ts := adminServerStore(t, d, store)
	session, _ := loginCookies(t, ts)

	body := wantBody(t, authedGET(t, ts, "/admin/ui/users/alice@hermex.test", session), http.StatusOK, "user detail page")
	for _, want := range []string{"<h2>Delegates</h2>", `name="delegates"`, "boss@hermex.test"} {
		if !strings.Contains(body, want) {
			t.Errorf("detail page delegates section missing %q", want)
		}
	}
}

func TestUIUserDelegateSettingsAndAdversarial(t *testing.T) {
	d := oofUserDir()
	store := &fakeStore{delegates: map[string][]string{"/mb/alice": {"boss@hermex.test"}}}
	ts := adminServerStore(t, d, store)
	session, csrf := loginCookies(t, ts)

	resp := htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/delegate-settings", session, csrf, url.Values{
		"deliver_meeting_requests": {"DelegatesOnly"},
		"grantee":                  {"boss@hermex.test"},
		"receive_copies":           {"true"},
		"view_private":             {"true"},
	})
	body := wantBody(t, resp, http.StatusOK, "delegate settings update")
	if strings.Contains(body, "alert-error") {
		t.Fatalf("unexpected error in delegate-settings response:\n%s", body)
	}
	ds, err := store.GetDelegateSettings("/mb/alice")
	if err != nil {
		t.Fatal(err)
	}
	fl := ds.Flags["boss@hermex.test"]
	if ds.DeliverMeetingRequests != objectstore.DeliverDelegatesOnly || !fl.ReceiveCopiesOfMeetingMessages || !fl.ViewPrivateItems {
		t.Fatalf("persisted delegate settings mismatch: %+v", ds)
	}

	badResp := htmxPUT(t, ts, "/admin/ui/users/alice@hermex.test/delegate-settings", session, csrf, url.Values{
		"deliver_meeting_requests": {"BogusMode"},
	})
	badBody := wantBody(t, badResp, http.StatusOK, "invalid delegate mode")
	if !strings.Contains(badBody, "Invalid DeliverMeetingRequests mode.") {
		t.Errorf("invalid DeliverMeetingRequests accepted silently:\n%s", badBody)
	}
}

func TestUIUserPhotoUploadGetDeleteAndAdversarial(t *testing.T) {
	d := oofUserDir()
	store := &fakeStore{}
	ts := adminServerStore(t, d, store)
	session, csrf := loginCookies(t, ts)

	pngBytes, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
	if err != nil {
		t.Fatal(err)
	}
	uploadAndVerifyAdminPhoto(t, ts, session, csrf, pngBytes)
	assertAdversarialAdminPhotoRejected(t, ts, session, csrf)
	deleteAndVerifyAdminPhotoGone(t, ts, session, csrf)
}

func uploadAndVerifyAdminPhoto(t *testing.T, ts *httptest.Server, session, csrf string, pngBytes []byte) {
	t.Helper()
	upBody := postAdminPhotoMultipart(t, ts.URL+"/admin/ui/users/alice@hermex.test/photo", session, csrf, "portrait.png", pngBytes)
	if strings.Contains(upBody, "alert-error") {
		t.Fatalf("valid photo upload rejected:\n%s", upBody)
	}
	getResp := authedGET(t, ts, "/admin/ui/users/alice@hermex.test/photo", session)
	if getResp.StatusCode != http.StatusOK || getResp.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("GET photo status=%d ct=%q", getResp.StatusCode, getResp.Header.Get("Content-Type"))
	}
	gotRaw, readErr := io.ReadAll(getResp.Body)
	if closeErr := getResp.Body.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if readErr != nil || !bytes.Equal(gotRaw, pngBytes) {
		t.Fatalf("downloaded photo mismatch: err=%v len=%d", readErr, len(gotRaw))
	}
}

func assertAdversarialAdminPhotoRejected(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	svgBody := postAdminPhotoMultipart(t, ts.URL+"/admin/ui/users/alice@hermex.test/photo", session, csrf, "bad.svg", []byte("<svg><script>alert(1)</script></svg>"))
	if !strings.Contains(svgBody, "Choose a valid JPEG, PNG, GIF, or WebP image.") {
		t.Errorf("SVG upload not refused:\n%s", svgBody)
	}
	big := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{'X'}, 5<<20+32)...)
	bigBody := postAdminPhotoMultipart(t, ts.URL+"/admin/ui/users/alice@hermex.test/photo", session, csrf, "huge.png", big)
	if !strings.Contains(bigBody, "The photo must be 5 MiB or smaller.") {
		t.Errorf("oversized upload not refused:\n%s", bigBody)
	}
}

func deleteAndVerifyAdminPhotoGone(t *testing.T, ts *httptest.Server, session, csrf string) {
	t.Helper()
	delReq, err := http.NewRequest(http.MethodDelete, ts.URL+"/admin/ui/users/alice@hermex.test/photo", nil)
	if err != nil {
		t.Fatal(err)
	}
	delReq.AddCookie(&http.Cookie{Name: "hermex_admin", Value: session})
	delReq.AddCookie(&http.Cookie{Name: "hermex_admin_csrf", Value: csrf})
	delReq.Header.Set("HX-Request", "true")
	delReq.Header.Set("X-CSRF-Token", csrf)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := delResp.Body.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	afterDel := authedGET(t, ts, "/admin/ui/users/alice@hermex.test/photo", session)
	if closeErr := afterDel.Body.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if afterDel.StatusCode != http.StatusNotFound {
		t.Errorf("GET deleted photo status=%d, want 404", afterDel.StatusCode)
	}
}

func postAdminPhotoMultipart(t *testing.T, targetURL, session, csrf, filename string, raw []byte) string {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("photo", filename)
	if err != nil {
		t.Fatal(err)
	}
	n, err := fw.Write(raw)
	if err != nil || n != len(raw) {
		t.Fatalf("write multipart: err=%v n=%d", err, n)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, targetURL, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("HX-Request", "true")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: "hermex_admin", Value: session})
	req.AddCookie(&http.Cookie{Name: "hermex_admin_csrf", Value: csrf})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return wantBody(t, resp, http.StatusOK, "photo upload")
}
