package dav

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func propfindBody(t *testing.T, ts *httptest.Server, path, user string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("PROPFIND", ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, testPass)
	req.Header.Set("Depth", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, resp.Body)
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}

func grantFolderRights(t *testing.T, dir string, fid int64, user string, rights uint32) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	if err := st.ModifyPermissions(fid, false, []objectstore.PermissionChange{
		{Op: objectstore.PermAdd, Username: user, Rights: rights},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSharedTasksDiscoveryAndPrivileges(t *testing.T) {
	wsDir := provisioned(t, "acme")
	bobDir := provisioned(t, "bob")
	carolDir := provisioned(t, "carol")
	danDir := provisioned(t, "dan")
	grantFolderRights(t, wsDir, int64(mapi.PrivateFIDTasks), "bob@hermex.test", mapi.RightsEditor|mapi.FrightsCreateSubfolder)
	grantFolderRights(t, wsDir, int64(mapi.PrivateFIDTasks), "carol@hermex.test", mapi.RightsReviewer)

	accs := directory.StaticAccounts{
		"acme@hermex.test":  {Password: testPass, MailboxPath: wsDir, Shared: true},
		"bob@hermex.test":   {Password: testPass, MailboxPath: bobDir},
		"carol@hermex.test": {Password: testPass, MailboxPath: carolDir},
		"dan@hermex.test":   {Password: testPass, MailboxPath: danDir},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	wantHref := "/dav/calendars/acme@hermex.test/tasks/"
	assertSharedTaskAccess(t, ts, "bob@hermex.test", wantHref, true, true)
	assertSharedTaskAccess(t, ts, "carol@hermex.test", wantHref, true, false)
	assertSharedTaskAccess(t, ts, "dan@hermex.test", wantHref, false, false)
}

func assertSharedTaskAccess(t *testing.T, ts *httptest.Server, user, wantHref string, wantFound, wantWrite bool) {
	t.Helper()
	code, body := propfindBody(t, ts, "/dav/calendars/"+user+"/", user)
	if code != http.StatusMultiStatus {
		t.Fatalf("%s PROPFIND status = %d, want 207", user, code)
	}
	found := strings.Contains(body, wantHref)
	if found != wantFound {
		t.Fatalf("%s PROPFIND found=%t want=%t for %s", user, found, wantFound, wantHref)
	}
	if !wantFound {
		return
	}
	priv := currentPrivSet(sharedTasksSection(body, wantHref))
	hasWrite := strings.Contains(priv, "<write-content ") && strings.Contains(priv, "<bind ")
	if hasWrite != wantWrite {
		t.Errorf("%s write privilege=%t want=%t:\n%s", user, hasWrite, wantWrite, priv)
	}
}

func currentPrivSet(section string) string {
	start := strings.Index(section, "<current-user-privilege-set")
	if start < 0 {
		return ""
	}
	rest := section[start:]
	if end := strings.Index(rest, "</current-user-privilege-set>"); end >= 0 {
		return rest[:end]
	}
	return rest
}

func sharedTasksSection(xmlBody, href string) string {
	idx := strings.Index(xmlBody, href)
	if idx < 0 {
		return ""
	}
	rest := xmlBody[idx:]
	if end := strings.Index(rest, "</response>"); end >= 0 {
		return rest[:end]
	}
	return rest
}
