package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type habFakeDir struct {
	directory.StaticAccounts
	props map[string]map[uint32]string
	tree  directory.HABDirectory
	seen  string
}

func (f *habFakeDir) GetUserProperties(username string) (map[uint32]string, error) {
	return f.props[username], nil
}

func (f *habFakeDir) BuildHABTree(caller string) (directory.HABDirectory, error) {
	f.seen = caller
	return f.tree, nil
}

func TestDirectoryHABAuthAndProfileEnrichment(t *testing.T) {
	mbox := t.TempDir()
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)

	accs := &habFakeDir{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {MailboxPath: mbox},
		},
		props: map[string]map[uint32]string{
			"alice@hermex.test": {0x3A18001F: "Engineering", 0x3A17001F: "Lead", 0x3A16001F: "Hermex"},
		},
		tree: directory.HABDirectory{
			Departments: []*directory.HABTreeNode{{ID: 1, Name: "Engineering", Members: []directory.HABMember{}, Children: []*directory.HABTreeNode{}}},
			OrgChart:    []*directory.OrgChartNode{},
		},
	}
	secret := []byte("hab-webmailapi-test-secret")
	srv := NewServer(accs, accs, nil, "mail.hermex.test", secret, "", false)

	unauth := httptest.NewRequest(http.MethodGet, "/api/v1/directory/hab", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, unauth)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /directory/hab = %d, want 401", rec.Code)
	}

	token := mustMintToken(t, secret, sessionClaims{Email: "alice@hermex.test", Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix()})
	assertHABTreeOK(t, srv.Handler(), token, accs)
	assertDirProfileFields(t, srv.Handler(), token)
}

func assertHABTreeOK(t *testing.T, h http.Handler, token string, accs *habFakeDir) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/directory/hab", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/directory/hab = %d: %s", rec.Code, rec.Body.String())
	}
	if accs.seen != "alice@hermex.test" || !strings.Contains(rec.Body.String(), "Engineering") {
		t.Fatalf("unexpected HAB response (caller=%q): %s", accs.seen, rec.Body.String())
	}
}

func assertDirProfileFields(t *testing.T, h http.Handler, token string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/directory?q=alice", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/directory = %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || len(payload.Entries) == 0 {
		t.Fatalf("invalid directory payload: %v %s", err, rec.Body.String())
	}
	row := payload.Entries[0]
	if row["department"] != "Engineering" || row["title"] != "Lead" || row["company"] != "Hermex" {
		t.Fatalf("missing profile enrichment: %+v", row)
	}
}
