package jmap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"hermex/internal/directory"
)

type fakeMaskedJMAPDir struct {
	*jmapFakeDir
	cfg   directory.MaskedEmailSettings
	items map[string]directory.MaskedEmail
	seq   int
}

func (f *fakeMaskedJMAPDir) GetMaskedEmailSettings() (directory.MaskedEmailSettings, bool, error) {
	return f.cfg, true, nil
}

func (f *fakeMaskedJMAPDir) ListMaskedEmailsForUser(username string, includeDeleted bool) ([]directory.MaskedEmail, error) {
	out := []directory.MaskedEmail{}
	for _, m := range f.items {
		if m.Username != username {
			continue
		}
		if !includeDeleted && m.State == directory.MaskedEmailStateDeleted {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

func (f *fakeMaskedJMAPDir) CreateMaskedEmail(username string, req directory.MaskedEmailCreateRequest) (directory.MaskedEmail, error) {
	if !f.cfg.Enabled {
		return directory.MaskedEmail{}, directory.ErrMaskedEmailDisabled
	}
	f.seq++
	id := fmt.Sprintf("me-%04d", f.seq)
	st := req.State
	if st == "" {
		st = directory.MaskedEmailStatePending
	}
	me := directory.MaskedEmail{
		ID:          id,
		Username:    username,
		Email:       fmt.Sprintf("word.%d@test.example", f.seq),
		State:       st,
		ForDomain:   req.ForDomain,
		Description: req.Description,
		URL:         req.URL,
		CreatedBy:   req.CreatedBy,
		CreatedAt:   1700000000,
	}
	f.items[id] = me
	return me, nil
}

func (f *fakeMaskedJMAPDir) UpdateMaskedEmail(username, publicID string, patch directory.MaskedEmailPatch) (directory.MaskedEmail, error) {
	cur, ok := f.items[publicID]
	if !ok || cur.Username != username {
		return directory.MaskedEmail{}, directory.ErrMaskedEmailNotFound
	}
	if cur.State == directory.MaskedEmailStateDeleted {
		return directory.MaskedEmail{}, directory.ErrMaskedEmailDeleted
	}
	if patch.State != nil {
		cur.State = *patch.State
	}
	if patch.Description != nil {
		cur.Description = *patch.Description
	}
	f.items[publicID] = cur
	return cur, nil
}

func (f *fakeMaskedJMAPDir) DeleteMaskedEmail(username, publicID string) (directory.MaskedEmail, error) {
	cur, ok := f.items[publicID]
	if !ok || cur.Username != username {
		return directory.MaskedEmail{}, directory.ErrMaskedEmailNotFound
	}
	cur.State = directory.MaskedEmailStateDeleted
	f.items[publicID] = cur
	return cur, nil
}

func TestJMAPMaskedEmailSessionAndCRUD(t *testing.T) {
	base, _, _ := newFakeJMAPDir(t)
	dir := &fakeMaskedJMAPDir{
		jmapFakeDir: base,
		cfg:         directory.DefaultMaskedEmailSettings(),
		items:       map[string]directory.MaskedEmail{},
	}
	srv := NewServer(dir, dir, dir, "mail.test.example")
	acctID := AccountIDFor("alice@test.example")

	sessRec := httptest.NewRecorder()
	sessReq := httptest.NewRequest(http.MethodGet, "/jmap/session", nil)
	sessReq.SetBasicAuth("alice@test.example", "pw-alice")
	srv.Handler().ServeHTTP(sessRec, sessReq)
	if sessRec.Code != http.StatusOK || !bytes.Contains(sessRec.Body.Bytes(), []byte(CapMaskedEmail)) {
		t.Fatalf("session missing MaskedEmail capability: code=%d body=%s", sessRec.Code, sessRec.Body.String())
	}
	rec := callJMAPMasked(t, srv, map[string]any{
		"using": []string{CapCore, CapMaskedEmail},
		"methodCalls": []any{
			[]any{"MaskedEmail/set", map[string]any{
				"accountId": acctID,
				"create": map[string]any{
					"c1": map[string]any{"forDomain": "shop.example", "description": "Shop", "state": "enabled"},
				},
			}, "s1"},
			[]any{"MaskedEmail/get", map[string]any{"accountId": acctID}, "g1"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("MaskedEmail/set+get status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertMaskedJMAPDestroyAndTombstone(t, srv, acctID, dir)
}

func assertMaskedJMAPDestroyAndTombstone(t *testing.T, srv *Server, acctID string, dir *fakeMaskedJMAPDir) {
	t.Helper()
	rec := callJMAPMasked(t, srv, map[string]any{
		"using": []string{CapCore, CapMaskedEmail},
		"methodCalls": []any{
			[]any{"MaskedEmail/set", map[string]any{
				"accountId": acctID,
				"destroy":   []string{"me-0001"},
				"update":    map[string]any{"me-0001": map[string]any{"state": "enabled"}},
			}, "d1"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("MaskedEmail destroy status=%d body=%s", rec.Code, rec.Body.String())
	}
	if dir.items["me-0001"].State != directory.MaskedEmailStateDeleted {
		t.Fatalf("expected deleted tombstone, got %+v", dir.items["me-0001"])
	}
	dir.cfg.Enabled = false
	disRec := callJMAPMasked(t, srv, map[string]any{
		"using":       []string{CapCore, CapMaskedEmail},
		"methodCalls": []any{[]any{"MaskedEmail/get", map[string]any{"accountId": acctID}, "g2"}},
	})
	if disRec.Code != http.StatusBadRequest {
		t.Fatalf("disabled MaskedEmail capability status=%d, want 400 (body=%s)", disRec.Code, disRec.Body.String())
	}
}

func callJMAPMasked(t *testing.T, srv *Server, payload map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal JMAP payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/jmap/api", bytes.NewReader(raw))
	req.SetBasicAuth("alice@test.example", "pw-alice")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}
