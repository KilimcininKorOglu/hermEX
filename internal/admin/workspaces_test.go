package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type memWorkspaceStore struct {
	fakeStore
	owners       []string
	sendAs       []string
	sendOnBehalf []string
	delegates    []string
	sentCopy     objectstore.SentCopyConfig
	perms        map[int64][]objectstore.PermissionEntry
}

func (m *memWorkspaceStore) SetStoreOwners(_ string, list []string) error {
	m.owners = append([]string{}, list...)
	return nil
}

func (m *memWorkspaceStore) SetSendAs(_ string, list []string) error {
	m.sendAs = append([]string{}, list...)
	return nil
}

func (m *memWorkspaceStore) SetSendOnBehalf(_ string, list []string) error {
	m.sendOnBehalf = append([]string{}, list...)
	return nil
}

func (m *memWorkspaceStore) SetDelegates(_ string, list []string) error {
	m.delegates = append([]string{}, list...)
	return nil
}

func (m *memWorkspaceStore) SetSentCopyConfig(_ string, cfg objectstore.SentCopyConfig) error {
	m.sentCopy = cfg
	return nil
}

func (m *memWorkspaceStore) ListFolderPermissions(_ string, fid int64) ([]objectstore.PermissionEntry, error) {
	return append([]objectstore.PermissionEntry{}, m.perms[fid]...), nil
}

func (m *memWorkspaceStore) SetFolderPermission(_ string, fid int64, user string, rights uint32) error {
	if m.perms == nil {
		m.perms = map[int64][]objectstore.PermissionEntry{}
	}
	m.perms[fid] = append(m.perms[fid], objectstore.PermissionEntry{MemberID: 50, Name: user, Rights: rights})
	return nil
}

func (m *memWorkspaceStore) RemoveFolderPermission(_ string, fid, mid int64) error {
	list := m.perms[fid]
	out := make([]objectstore.PermissionEntry, 0, len(list))
	for i := range list {
		if list[i].MemberID != mid {
			out = append(out, list[i])
		}
	}
	m.perms[fid] = out
	return nil
}

type wsTestDir struct {
	*fakeDir
	byEmail map[string]directory.UserDetail
}

func (d *wsTestDir) GetUser(email string) (directory.UserDetail, bool, error) {
	u, ok := d.byEmail[email]
	return u, ok, nil
}

func (d *wsTestDir) CreateUser(email, _pass, maildir string) (int64, error) {
	id := int64(len(d.byEmail) + 1)
	d.byEmail[email] = directory.UserDetail{ID: id, Username: email, DomainID: 1, Maildir: maildir, Status: directory.UserStatusActive}
	return id, nil
}

func (d *wsTestDir) UpdateUser(email string, u directory.UserUpdate) (bool, error) {
	cur, ok := d.byEmail[email]
	if !ok {
		return false, nil
	}
	cur.Status = u.Status
	d.byEmail[email] = cur
	return true, nil
}

func (d *wsTestDir) DeleteUser(email string, _ bool) (bool, error) {
	delete(d.byEmail, email)
	return true, nil
}

func (d *wsTestDir) CanonicalLogin(addr string) (string, bool) {
	_, ok := d.byEmail[addr]
	return addr, ok
}

func (d *wsTestDir) SameScope(_, _ string) (bool, error) {
	return true, nil
}

func TestWorkspacesRESTLifecycleAndScope(t *testing.T) {
	dir := &wsTestDir{
		fakeDir: &fakeDir{
			uid:     1,
			domains: []directory.DomainInfo{{ID: 1, Name: "ws.test"}},
			perms:   []directory.Permission{{Name: directory.PermSystemAdmin, Params: ""}},
		},
		byEmail: map[string]directory.UserDetail{
			"admin@ws.test": {ID: 1, Username: "admin@ws.test", DomainID: 1, Status: directory.UserStatusActive},
			"alice@ws.test": {ID: 2, Username: "alice@ws.test", DomainID: 1, Status: directory.UserStatusActive},
			"bob@ws.test":   {ID: 3, Username: "bob@ws.test", DomainID: 1, Status: directory.UserStatusActive},
		},
	}
	st := &memWorkspaceStore{}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	srv.store = st
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	tok := signToken([]byte("test-secret"), claims{
		Login: "admin@ws.test", UserID: 1, Expiry: time.Now().Add(time.Hour).Unix(),
	})

	body := `{"name":"Acme","slug":"acme","domain":"ws.test","category":"client","members":[{"email":"alice@ws.test","role":"owner","copy_inbox":true},{"email":"bob@ws.test","role":"viewer","copy_inbox":false}]}`
	resp := adminJSONReq(t, ts.URL+"/admin/workspaces", http.MethodPost, tok, body)
	if resp.Code != http.StatusCreated {
		t.Fatalf("POST /admin/workspaces = %d body=%s", resp.Code, resp.Body.String())
	}
	var created struct {
		Data directory.TeamWorkspace `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if created.Data.Address != "acme@ws.test" || len(st.owners) != 1 || st.owners[0] != "alice@ws.test" {
		t.Fatalf("unexpected workspace/store: ws=%+v owners=%v", created.Data, st.owners)
	}
	if len(st.perms[mapi.PrivateFIDTasks]) != 2 {
		t.Fatalf("expected 2 task perms, got %+v", st.perms[mapi.PrivateFIDTasks])
	}
	archResp := adminJSONReq(t, ts.URL+"/admin/workspaces/"+created.Data.ID+"/archive", http.MethodPost, tok, "")
	if archResp.Code != http.StatusOK || len(st.owners) != 0 {
		t.Fatalf("archive = %d owners=%v body=%s", archResp.Code, st.owners, archResp.Body.String())
	}
	delResp := adminJSONReq(t, ts.URL+"/admin/workspaces/"+created.Data.ID, http.MethodDelete, tok, "")
	if delResp.Code != http.StatusNoContent {
		t.Fatalf("delete = %d body=%s", delResp.Code, delResp.Body.String())
	}
}

func adminJSONReq(t *testing.T, url, method, tok, body string) *httptest.ResponseRecorder {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(csrfHeader, "csrf-tok")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: "csrf-tok"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			t.Errorf("close body: %v", cerr)
		}
	}()
	rec := httptest.NewRecorder()
	rec.Code = resp.StatusCode
	if _, err := rec.Body.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}
	return rec
}
