package scim

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type memSCIMBackend struct {
	token  string
	users  map[string]User
	uVer   map[string]uint64
	groups map[string]Group
	gVer   map[string]uint64
	holdID string
	seq    int
}

func newMemSCIMBackend() *memSCIMBackend {
	return &memSCIMBackend{
		token:  "hxscim_valid",
		users:  map[string]User{},
		uVer:   map[string]uint64{},
		groups: map[string]Group{},
		gVer:   map[string]uint64{},
	}
}

func (m *memSCIMBackend) Authenticate(_ context.Context, raw string) (AuthContext, bool, error) {
	if raw != m.token {
		return AuthContext{}, false, nil
	}
	return AuthContext{TokenID: 1, TokenName: "test", AllDomains: true, DefaultDomainName: "acme.test"}, true, nil
}

func (m *memSCIMBackend) ListUsers(_ context.Context, _ AuthContext, _ string) ([]User, error) {
	out := make([]User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	return out, nil
}

func (m *memSCIMBackend) GetUser(_ context.Context, _ AuthContext, id, _ string) (User, uint64, error) {
	u, ok := m.users[id]
	if !ok {
		return User{}, 0, NewError(http.StatusNotFound, "", "user not found")
	}
	return u, m.uVer[id], nil
}

func (m *memSCIMBackend) CreateUser(_ context.Context, _ AuthContext, u User, base string) (User, uint64, error) {
	m.seq++
	id := fmt.Sprintf("u-%d", m.seq)
	u.ID = id
	u.Schemas = []string{SchemaUser}
	u.Meta = &Meta{ResourceType: "User", Location: base + "/Users/" + id, Version: WeakETag(1)}
	m.users[id] = u
	m.uVer[id] = 1
	return u, 1, nil
}

func (m *memSCIMBackend) UpdateUser(_ context.Context, _ AuthContext, id string, u User, _ string) (User, uint64, error) {
	if _, ok := m.users[id]; !ok {
		return User{}, 0, NewError(http.StatusNotFound, "", "user not found")
	}
	v := m.uVer[id] + 1
	u.ID = id
	m.users[id] = u
	m.uVer[id] = v
	return u, v, nil
}

func (m *memSCIMBackend) DeleteUser(_ context.Context, _ AuthContext, id string) error {
	if id == m.holdID {
		return NewError(http.StatusConflict, "", "litigation hold is active")
	}
	delete(m.users, id)
	return nil
}

func (m *memSCIMBackend) ListGroups(_ context.Context, _ AuthContext, _ string) ([]Group, error) {
	out := make([]Group, 0, len(m.groups))
	for _, g := range m.groups {
		out = append(out, g)
	}
	return out, nil
}

func (m *memSCIMBackend) GetGroup(_ context.Context, _ AuthContext, id, _ string) (Group, uint64, error) {
	g, ok := m.groups[id]
	if !ok {
		return Group{}, 0, NewError(http.StatusNotFound, "", "group not found")
	}
	return g, m.gVer[id], nil
}

func (m *memSCIMBackend) CreateGroup(_ context.Context, _ AuthContext, g Group, base string) (Group, uint64, error) {
	m.seq++
	id := fmt.Sprintf("g-%d", m.seq)
	g.ID = id
	g.Schemas = []string{SchemaGroup}
	g.Meta = &Meta{ResourceType: "Group", Location: base + "/Groups/" + id, Version: WeakETag(1)}
	m.groups[id] = g
	m.gVer[id] = 1
	return g, 1, nil
}

func (m *memSCIMBackend) UpdateGroup(_ context.Context, _ AuthContext, id string, g Group, _ string) (Group, uint64, error) {
	v := m.gVer[id] + 1
	g.ID = id
	m.groups[id] = g
	m.gVer[id] = v
	return g, v, nil
}

func (m *memSCIMBackend) DeleteGroup(_ context.Context, _ AuthContext, id string) error {
	delete(m.groups, id)
	return nil
}

func doSCIMReq(t *testing.T, h http.Handler, method, path, tok, body string, hdrs map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Buffer
	if body != "" {
		buf = bytes.NewBufferString(body)
	} else {
		buf = bytes.NewBuffer(nil)
	}
	req := httptest.NewRequest(method, path, buf)
	req.Host = "mail.acme.test"
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSCIMAuthDiscoveryAndMe(t *testing.T) {
	h := NewHandler(newMemSCIMBackend(), "/scim/v2", nil)
	if rec := doSCIMReq(t, h, http.MethodGet, "/scim/v2/Users", "", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token = %d, want 401", rec.Code)
	}
	if rec := doSCIMReq(t, h, http.MethodGet, "/scim/v2/ServiceProviderConfig", "hxscim_valid", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "application/scim+json") {
		t.Fatalf("SPC failed: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec := doSCIMReq(t, h, http.MethodGet, "/scim/v2/ResourceTypes?filter=id+eq+%22User%22", "hxscim_valid", "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("ResourceTypes filter must return 403, got %d", rec.Code)
	}
	if rec := doSCIMReq(t, h, http.MethodGet, "/scim/v2/Me", "hxscim_valid", "", nil); rec.Code != http.StatusNotImplemented {
		t.Fatalf("/Me = %d, want 501", rec.Code)
	}
}

func TestSCIMUserLifecycleETagAndHoldConflict(t *testing.T) {
	b := newMemSCIMBackend()
	h := NewHandler(b, "/scim/v2", nil)
	created := doSCIMReq(t, h, http.MethodPost, "/scim/v2/Users", "hxscim_valid", `{"userName":"alice@acme.test","displayName":"Alice"}`, nil)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"active":true`) {
		t.Fatalf("create user omitted active must default true: %d %s", created.Code, created.Body.String())
	}
	if rec := doSCIMReq(t, h, http.MethodGet, "/scim/v2/Users/u-1", "hxscim_valid", "", map[string]string{"If-None-Match": `W/"1"`}); rec.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match = %d, want 304", rec.Code)
	}
	if rec := doSCIMReq(t, h, http.MethodPatch, "/scim/v2/Users/u-1", "hxscim_valid", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`, map[string]string{"If-Match": `W/"99"`}); rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale If-Match = %d, want 412", rec.Code)
	}
	patched := doSCIMReq(t, h, http.MethodPatch, "/scim/v2/Users/u-1", "hxscim_valid", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`, map[string]string{"If-Match": `W/"1"`})
	if patched.Code != http.StatusOK || !strings.Contains(patched.Body.String(), `"active":false`) {
		t.Fatalf("patch failed: %d %s", patched.Code, patched.Body.String())
	}
	b.holdID = "u-1"
	if rec := doSCIMReq(t, h, http.MethodDelete, "/scim/v2/Users/u-1", "hxscim_valid", "", nil); rec.Code != http.StatusConflict {
		t.Fatalf("litigation hold delete = %d, want 409", rec.Code)
	}
}
