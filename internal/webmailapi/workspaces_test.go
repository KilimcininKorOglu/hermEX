package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/workspace"
)

type fakeWorkspaceAuth struct {
	directory.StaticAccounts
	workspaces map[string]directory.TeamWorkspace
}

func (f *fakeWorkspaceAuth) ListTeamWorkspacesForMember(email string) ([]directory.TeamWorkspace, error) {
	var out []directory.TeamWorkspace
	for _, ws := range f.workspaces {
		for _, m := range ws.Members {
			if strings.EqualFold(m.Email, email) {
				cp := ws
				cp.CallerRole = m.Role
				out = append(out, cp)
				break
			}
		}
	}
	return out, nil
}

func (f *fakeWorkspaceAuth) GetTeamWorkspace(idOrAddr string) (directory.TeamWorkspace, bool, error) {
	for _, ws := range f.workspaces {
		if strings.EqualFold(ws.ID, idOrAddr) || strings.EqualFold(ws.Address, idOrAddr) {
			return ws, true, nil
		}
	}
	return directory.TeamWorkspace{}, false, nil
}

func (f *fakeWorkspaceAuth) UpdateTeamWorkspace(idOrAddr string, u directory.TeamWorkspaceUpdate) (directory.TeamWorkspace, bool, error) {
	ws, ok, err := f.GetTeamWorkspace(idOrAddr)
	if err != nil || !ok {
		return directory.TeamWorkspace{}, ok, err
	}
	if u.Name != nil {
		ws.Name = *u.Name
	}
	if u.CopyToMembers != nil {
		ws.CopyToMembers = *u.CopyToMembers
	}
	f.workspaces[ws.ID] = ws
	return ws, true, nil
}

func (f *fakeWorkspaceAuth) SetTeamWorkspaceMembers(idOrAddr string, members []directory.TeamWorkspaceMember, actor string) (directory.TeamWorkspace, []string, bool, error) {
	ws, ok, err := f.GetTeamWorkspace(idOrAddr)
	if err != nil || !ok {
		return directory.TeamWorkspace{}, nil, ok, err
	}
	ws.Members = append([]directory.TeamWorkspaceMember{}, members...)
	f.workspaces[ws.ID] = ws
	return ws, nil, true, nil
}

func newTestWorkspaceEnv(t *testing.T) (*Server, *fakeWorkspaceAuth, map[string]string) {
	t.Helper()
	root := t.TempDir()
	paths := map[string]string{
		"ws@ws.test":      filepath.Join(root, "ws"),
		"alice@ws.test":   filepath.Join(root, "alice"),
		"bob@ws.test":     filepath.Join(root, "bob"),
		"charlie@ws.test": filepath.Join(root, "charlie"),
		"dan@ws.test":     filepath.Join(root, "dan"),
	}
	for _, p := range paths {
		st, err := objectstore.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
	accs := directory.StaticAccounts{
		"ws@ws.test":      {Password: "pw", MailboxPath: paths["ws@ws.test"], Shared: true},
		"alice@ws.test":   {Password: "pw", MailboxPath: paths["alice@ws.test"]},
		"bob@ws.test":     {Password: "pw", MailboxPath: paths["bob@ws.test"]},
		"charlie@ws.test": {Password: "pw", MailboxPath: paths["charlie@ws.test"]},
		"dan@ws.test":     {Password: "pw", MailboxPath: paths["dan@ws.test"]},
	}
	ws := directory.TeamWorkspace{
		ID: "ws_1", Address: "ws@ws.test", Name: "Acme", Status: directory.WorkspaceStatusActive,
		MemberSendAs: true, AutoSentCopy: true,
		Members: []directory.TeamWorkspaceMember{
			{Email: "alice@ws.test", Role: directory.WorkspaceRoleOwner, CopyInbox: true},
			{Email: "bob@ws.test", Role: directory.WorkspaceRoleMember, CopyInbox: true},
			{Email: "charlie@ws.test", Role: directory.WorkspaceRoleViewer, CopyInbox: false},
		},
	}
	auth := &fakeWorkspaceAuth{StaticAccounts: accs, workspaces: map[string]directory.TeamWorkspace{"ws_1": ws}}
	if err := workspace.SyncGrants(&webmailWorkspaceSyncer{}, paths["ws@ws.test"], ws); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(auth, accs, nil, "ws.test", []byte("ws-secret"), "", false)
	return srv, auth, paths
}

func wsCookieReq(t *testing.T, srv *Server, method, target, email, mailbox, body string) *httptest.ResponseRecorder {
	t.Helper()
	tok, err := mintToken(srv.secret, sessionClaims{
		Email: email, Mailbox: mailbox, Jti: "jti-" + email, Exp: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, target, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestWorkspacesAPIAndPIMPermissions(t *testing.T) {
	srv, auth, paths := newTestWorkspaceEnv(t)
	assertWorkspaceListAndAuthz(t, srv, paths)
	assertWorkspaceOwnerMutationsAndPIM(t, srv, auth, paths)
}

func assertWorkspaceListAndAuthz(t *testing.T, srv *Server, paths map[string]string) {
	t.Helper()
	aliceList := wsCookieReq(t, srv, http.MethodGet, "/api/v1/workspaces", "alice@ws.test", paths["alice@ws.test"], "")
	if aliceList.Code != http.StatusOK || !strings.Contains(aliceList.Body.String(), `"ws_1"`) {
		t.Fatalf("alice list = %d body=%s", aliceList.Code, aliceList.Body.String())
	}
	danGet := wsCookieReq(t, srv, http.MethodGet, "/api/v1/workspaces/ws_1", "dan@ws.test", paths["dan@ws.test"], "")
	if danGet.Code != http.StatusForbidden {
		t.Fatalf("dan (non-member) get = %d, want 403", danGet.Code)
	}
	bobEdit := wsCookieReq(t, srv, http.MethodPut, "/api/v1/workspaces/ws_1/members", "bob@ws.test", paths["bob@ws.test"], `{"members":[{"email":"bob@ws.test","role":"owner"}]}`)
	if bobEdit.Code != http.StatusForbidden {
		t.Fatalf("bob (member) edit members = %d, want 403", bobEdit.Code)
	}
	noOwner := wsCookieReq(t, srv, http.MethodPut, "/api/v1/workspaces/ws_1/members", "alice@ws.test", paths["alice@ws.test"], `{"members":[{"email":"bob@ws.test","role":"member"}]}`)
	if noOwner.Code != http.StatusBadRequest {
		t.Fatalf("removing last owner = %d, want 400 body=%s", noOwner.Code, noOwner.Body.String())
	}
}

func assertWorkspaceOwnerMutationsAndPIM(t *testing.T, srv *Server, auth *fakeWorkspaceAuth, paths map[string]string) {
	t.Helper()
	taskBody := `{"summary":"Deliver kickoff","completed":false}`
	assertSharedTaskRoles(t, srv, paths, taskBody)
	assertWorkspaceSettingsUpdate(t, srv, paths)
	assertWorkspaceArchivedBlocked(t, srv, auth, paths, taskBody)
}

func assertSharedTaskRoles(t *testing.T, srv *Server, paths map[string]string, taskBody string) {
	t.Helper()
	bobTask := wsCookieReq(t, srv, http.MethodPost, "/api/v1/tasks?owner=ws@ws.test", "bob@ws.test", paths["bob@ws.test"], taskBody)
	if bobTask.Code != http.StatusCreated && bobTask.Code != http.StatusOK {
		t.Fatalf("bob create shared task = %d body=%s", bobTask.Code, bobTask.Body.String())
	}
	charlieRead := wsCookieReq(t, srv, http.MethodGet, "/api/v1/tasks?owner=ws@ws.test", "charlie@ws.test", paths["charlie@ws.test"], "")
	if charlieRead.Code != http.StatusOK || !strings.Contains(charlieRead.Body.String(), "Deliver kickoff") {
		t.Fatalf("charlie read shared task = %d body=%s", charlieRead.Code, charlieRead.Body.String())
	}
	charlieWrite := wsCookieReq(t, srv, http.MethodPost, "/api/v1/tasks?owner=ws@ws.test", "charlie@ws.test", paths["charlie@ws.test"], taskBody)
	if charlieWrite.Code != http.StatusForbidden {
		t.Fatalf("charlie (viewer) create shared task = %d, want 403", charlieWrite.Code)
	}
	danTask := wsCookieReq(t, srv, http.MethodGet, "/api/v1/tasks?owner=ws@ws.test", "dan@ws.test", paths["dan@ws.test"], "")
	if danTask.Code != http.StatusNotFound && danTask.Code != http.StatusForbidden {
		t.Fatalf("dan (non-member) read shared task = %d, want 403/404", danTask.Code)
	}
}

func assertWorkspaceSettingsUpdate(t *testing.T, srv *Server, paths map[string]string) {
	t.Helper()
	upd := wsCookieReq(t, srv, http.MethodPut, "/api/v1/workspaces/ws_1/settings", "alice@ws.test", paths["alice@ws.test"], `{"name":"Acme Q2","copy_to_members":true}`)
	if upd.Code != http.StatusOK {
		t.Fatalf("alice update settings = %d body=%s", upd.Code, upd.Body.String())
	}
	var got struct {
		Workspace directory.TeamWorkspace `json:"workspace"`
	}
	if err := json.Unmarshal(upd.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Workspace.Name != "Acme Q2" || !got.Workspace.CopyToMembers {
		t.Fatalf("unexpected settings result: %+v", got.Workspace)
	}
}

func assertWorkspaceArchivedBlocked(t *testing.T, srv *Server, auth *fakeWorkspaceAuth, paths map[string]string, taskBody string) {
	t.Helper()
	ws := auth.workspaces["ws_1"]
	ws.Status = directory.WorkspaceStatusArchived
	auth.workspaces["ws_1"] = ws
	if err := workspace.SyncGrants(&webmailWorkspaceSyncer{}, paths["ws@ws.test"], ws); err != nil {
		t.Fatal(err)
	}
	archWrite := wsCookieReq(t, srv, http.MethodPut, "/api/v1/workspaces/ws_1/settings", "alice@ws.test", paths["alice@ws.test"], `{"name":"Blocked"}`)
	if archWrite.Code != http.StatusForbidden {
		t.Fatalf("archived owner settings update = %d, want 403", archWrite.Code)
	}
	archTask := wsCookieReq(t, srv, http.MethodPost, "/api/v1/tasks?owner=ws@ws.test", "bob@ws.test", paths["bob@ws.test"], taskBody)
	if archTask.Code != http.StatusForbidden {
		t.Fatalf("archived member create task = %d, want 403", archTask.Code)
	}
}
