package dav

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestCardDAVPutRecordsRevisionWithActorAndSource(t *testing.T) {
	t.Cleanup(func() { objectstore.RegisterItemVersionResolver(nil) })
	objectstore.RegisterItemVersionResolver(func(string) objectstore.ItemVersionPolicy {
		return objectstore.ItemVersionPolicy{
			Enabled:             true,
			IncludePersonal:     true,
			MaxRevisionsPerItem: 10,
			RetentionDays:       30,
		}
	})

	accs := seedMailbox(t)
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	defer ts.Close()

	url := contactURL("versioned.vcf")
	etag := putInitialCardDAVContact(t, ts, url)
	assertStaleCardDAVPutRejected(t, ts, url)
	putUpdatedCardDAVContact(t, ts, url, etag)
	assertCardDAVRevisionRecorded(t, accs[testUser].MailboxPath)
}

func putInitialCardDAVContact(t *testing.T, ts *httptest.Server, url string) string {
	t.Helper()
	resp, body := doFull(t, ts, "PUT", url, adaVCard, map[string]string{"Content-Type": "text/vcard"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("initial PUT status=%d body=%s", resp.StatusCode, body)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("initial PUT missing ETag")
	}
	return etag
}

func assertStaleCardDAVPutRejected(t *testing.T, ts *httptest.Server, url string) {
	t.Helper()
	staleResp, staleBody := doFull(t, ts, "PUT", url, strings.Replace(adaVCard, "Ada Lovelace", "Ada Stale", 1), map[string]string{
		"Content-Type": "text/vcard",
		"If-Match":     `"999999"`,
	})
	if staleResp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale If-Match PUT status=%d want 412 body=%s", staleResp.StatusCode, staleBody)
	}
}

func putUpdatedCardDAVContact(t *testing.T, ts *httptest.Server, url, etag string) {
	t.Helper()
	updated := strings.Replace(adaVCard, "Ada Lovelace", "Ada Revised", 1)
	resp, body := doFull(t, ts, "PUT", url, updated, map[string]string{
		"Content-Type": "text/vcard",
		"If-Match":     etag,
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("replace PUT status=%d body=%s", resp.StatusCode, body)
	}
}

func assertCardDAVRevisionRecorded(t *testing.T, dir string) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("open mailbox: %v", err)
	}
	defer mustClose(t, st)
	objs, err := st.ListFolderObjects(int64(mapi.PrivateFIDContacts))
	if err != nil || len(objs) != 1 {
		t.Fatalf("expected 1 contact object, got %d err=%v", len(objs), err)
	}
	revs, err := st.ListItemRevisions(objs[0].ID, 10)
	if err != nil || len(revs) < 2 {
		t.Fatalf("expected >= 2 revisions (baseline + carddav edit), got %d err=%v", len(revs), err)
	}
	if revs[0].Source != "carddav" || revs[0].Actor != testUser {
		t.Fatalf("unexpected revision metadata: %+v", revs[0])
	}
}
