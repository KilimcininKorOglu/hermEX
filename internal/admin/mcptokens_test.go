package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type mcpFakeDir struct {
	*fakeDir
	tokens   map[string]directory.MCPTokenAuth
	byID     map[int64]directory.MCPTokenInfo
	nextID   int64
	userByID map[int64][]directory.Permission
	idByUser map[string]int64
	usersMap map[string]directory.UserDetail
}

func newMCPFakeDir() *mcpFakeDir {
	return &mcpFakeDir{
		fakeDir: &fakeDir{
			domains: []directory.DomainInfo{
				{ID: 1, Name: "acme.test"},
				{ID: 2, Name: "other.test"},
			},
			users: []directory.UserInfo{
				{ID: 10, DomainID: 1, Username: "sys@acme.test", Status: 0},
				{ID: 20, DomainID: 1, Username: "dom@acme.test", Status: 0},
				{ID: 30, DomainID: 2, Username: "bob@other.test", Status: 0},
			},
		},
		tokens:   make(map[string]directory.MCPTokenAuth),
		byID:     make(map[int64]directory.MCPTokenInfo),
		userByID: make(map[int64][]directory.Permission),
		idByUser: map[string]int64{
			"sys@acme.test":  10,
			"dom@acme.test":  20,
			"bob@other.test": 30,
		},
		usersMap: map[string]directory.UserDetail{
			"sys@acme.test":  {ID: 10, DomainID: 1, Username: "sys@acme.test", Status: 0},
			"dom@acme.test":  {ID: 20, DomainID: 1, Username: "dom@acme.test", Status: 0},
			"bob@other.test": {ID: 30, DomainID: 2, Username: "bob@other.test", Status: 0},
		},
	}
}

func (m *mcpFakeDir) UserID(login string) (int64, bool, error) {
	id, ok := m.idByUser[strings.ToLower(login)]
	return id, ok, nil
}

func (m *mcpFakeDir) EffectivePermissions(userID int64) ([]directory.Permission, error) {
	return m.userByID[userID], nil
}

func (m *mcpFakeDir) GetUser(username string) (directory.UserDetail, bool, error) {
	u, ok := m.usersMap[strings.ToLower(username)]
	return u, ok, nil
}

func (m *mcpFakeDir) CreateMCPToken(userID int64, name, scope string, expiresAt int64) (string, directory.MCPTokenInfo, error) {
	if !directory.ValidMCPScope(scope) {
		return "", directory.MCPTokenInfo{}, directory.ErrInvalidMCPScope
	}
	m.nextID++
	raw := fmt.Sprintf("hxmcp_test_%d_%s", m.nextID, scope)
	username := ""
	for k, id := range m.idByUser {
		if id == userID {
			username = k
		}
	}
	info := directory.MCPTokenInfo{
		ID:        m.nextID,
		UserID:    userID,
		Username:  username,
		Name:      name,
		Prefix:    raw[:12],
		Scope:     scope,
		CreatedAt: time.Now().Unix(),
		ExpiresAt: expiresAt,
	}
	m.byID[m.nextID] = info
	m.tokens[raw] = directory.MCPTokenAuth{
		TokenID:  m.nextID,
		UserID:   userID,
		Username: username,
		Scope:    scope,
	}
	return raw, info, nil
}

func (m *mcpFakeDir) ListMCPTokens(userID int64, all bool) ([]directory.MCPTokenInfo, error) {
	var out []directory.MCPTokenInfo
	for _, info := range m.byID {
		if all || info.UserID == userID {
			out = append(out, info)
		}
	}
	return out, nil
}

func (m *mcpFakeDir) DeleteMCPToken(id, ownerUserID int64, allowAny bool) (bool, error) {
	info, ok := m.byID[id]
	if !ok {
		return false, nil
	}
	if !allowAny && info.UserID != ownerUserID {
		return false, nil
	}
	delete(m.byID, id)
	for raw, auth := range m.tokens {
		if auth.TokenID == id {
			delete(m.tokens, raw)
		}
	}
	return true, nil
}

func (m *mcpFakeDir) AuthenticateMCPToken(rawToken string) (directory.MCPTokenAuth, bool, error) {
	auth, ok := m.tokens[rawToken]
	return auth, ok, nil
}

func doAdminReq(t *testing.T, srv *Server, method, path, login string, uid int64, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	tok := signToken([]byte("test-secret"), claims{
		Login:  login,
		UserID: uid,
		Expiry: time.Now().Add(time.Hour).Unix(),
	})
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: "csrf123"})
	req.Header.Set(csrfHeader, "csrf123")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestMCPTokensRESTAndRBAC(t *testing.T) {
	dir := newMCPFakeDir()
	dir.userByID[10] = []directory.Permission{{Name: directory.PermSystemAdmin}}
	dir.userByID[20] = []directory.Permission{{Name: directory.PermDomainAdmin, Params: "1"}}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("test-secret"))

	// Domain admin creating own read token succeeds.
	rec := doAdminReq(t, srv, http.MethodPost, "/admin/mcp-tokens", "dom@acme.test", 20, map[string]any{
		"name":  "Codex",
		"scope": "read",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for domain admin own token, got %d: %s", rec.Code, rec.Body.String())
	}

	// Domain admin creating token for another user must be forbidden.
	rec = doAdminReq(t, srv, http.MethodPost, "/admin/mcp-tokens", "dom@acme.test", 20, map[string]any{
		"name":  "Escalate",
		"scope": "read_write",
		"user":  "sys@acme.test",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when domain admin targets another user, got %d", rec.Code)
	}

	// Invalid scope must return 400.
	rec = doAdminReq(t, srv, http.MethodPost, "/admin/mcp-tokens", "sys@acme.test", 10, map[string]any{
		"name":  "Bad",
		"scope": "write_only",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid scope, got %d", rec.Code)
	}

	// System admin creating token for domain admin succeeds.
	rec = doAdminReq(t, srv, http.MethodPost, "/admin/mcp-tokens", "sys@acme.test", 10, map[string]any{
		"name":  "Delegated",
		"scope": "read_write",
		"user":  "dom@acme.test",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for system admin targeting dom, got %d: %s", rec.Code, rec.Body.String())
	}

	// UI page renders for admin.
	rec = doAdminReq(t, srv, http.MethodGet, "/admin/ui/mcp-tokens", "sys@acme.test", 10, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Delegated") {
		t.Fatalf("expected UI page 200 with token row, got %d", rec.Code)
	}
}
