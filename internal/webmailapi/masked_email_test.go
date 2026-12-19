package webmailapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/directory"
)

type maskedFakeAuth struct {
	directory.StaticAccounts
	cfg   directory.MaskedEmailSettings
	items map[string]directory.MaskedEmail
	seq   int
}

func (f *maskedFakeAuth) Authenticate(user, _ string) (string, bool) {
	return f.Resolve(user)
}

func (f *maskedFakeAuth) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{Web: true}, true
}

func (f *maskedFakeAuth) GetMaskedEmailSettings() (directory.MaskedEmailSettings, bool, error) {
	return f.cfg, true, nil
}

func (f *maskedFakeAuth) ListAllowedMaskedEmailDomains(string) ([]string, error) {
	return []string{"hermex.test"}, nil
}

func (f *maskedFakeAuth) ListMaskedEmailsForUser(username string, includeDeleted bool) ([]directory.MaskedEmail, error) {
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

func (f *maskedFakeAuth) CreateMaskedEmail(username string, req directory.MaskedEmailCreateRequest) (directory.MaskedEmail, error) {
	if !f.cfg.Enabled {
		return directory.MaskedEmail{}, directory.ErrMaskedEmailDisabled
	}
	f.seq++
	id := fmt.Sprintf("me-%04d", f.seq)
	me := directory.MaskedEmail{
		ID:          id,
		Username:    username,
		Email:       fmt.Sprintf("cloud.%d@hermex.test", f.seq),
		State:       req.State,
		ForDomain:   req.ForDomain,
		Description: req.Description,
		CreatedBy:   req.CreatedBy,
	}
	f.items[id] = me
	return me, nil
}

func (f *maskedFakeAuth) UpdateMaskedEmail(username, publicID string, patch directory.MaskedEmailPatch) (directory.MaskedEmail, error) {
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
	f.items[publicID] = cur
	return cur, nil
}

func (f *maskedFakeAuth) DeleteMaskedEmail(username, publicID string) (directory.MaskedEmail, error) {
	cur, ok := f.items[publicID]
	if !ok || cur.Username != username {
		return directory.MaskedEmail{}, directory.ErrMaskedEmailNotFound
	}
	cur.State = directory.MaskedEmailStateDeleted
	f.items[publicID] = cur
	return cur, nil
}

func TestMaskedEmailAPICRUDSecurityAndIsolation(t *testing.T) {
	auth := &maskedFakeAuth{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {MailboxPath: t.TempDir()},
			"bob@hermex.test":   {MailboxPath: t.TempDir()},
		},
		cfg:   directory.DefaultMaskedEmailSettings(),
		items: map[string]directory.MaskedEmail{},
	}
	secret := []byte("masked-api-secret")
	srv := NewServer(auth, auth, nil, "mail.hermex.test", secret, "", false)

	anon := httptest.NewRecorder()
	srv.Handler().ServeHTTP(anon, httptest.NewRequest(http.MethodGet, "/api/v1/masked-emails", nil))
	if anon.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET status = %d, want 401", anon.Code)
	}
	rec := maskedJSONReq(t, srv, secret, "alice@hermex.test", http.MethodPost, "/api/v1/masked-emails", map[string]any{
		"for_domain":  "shop.example",
		"description": "Shop",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST status = %d body=%s", rec.Code, rec.Body.String())
	}
	var created directory.MaskedEmail
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	assertCrossUserAndTombstone(t, srv, secret, created.ID)
	auth.cfg.Enabled = false
	dis := maskedJSONReq(t, srv, secret, "alice@hermex.test", http.MethodPost, "/api/v1/masked-emails", map[string]any{})
	if dis.Code != http.StatusForbidden {
		t.Fatalf("disabled POST status = %d, want 403", dis.Code)
	}
}

func assertCrossUserAndTombstone(t *testing.T, srv *Server, secret []byte, id string) {
	t.Helper()
	hijack := maskedJSONReq(t, srv, secret, "bob@hermex.test", http.MethodPut, "/api/v1/masked-emails/"+id, map[string]any{
		"state": directory.MaskedEmailStateDisabled,
	})
	if hijack.Code != http.StatusNotFound {
		t.Fatalf("cross-user PUT status = %d, want 404", hijack.Code)
	}
	delRec := maskedJSONReq(t, srv, secret, "alice@hermex.test", http.MethodDelete, "/api/v1/masked-emails/"+id, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE status = %d body=%s", delRec.Code, delRec.Body.String())
	}
	revive := maskedJSONReq(t, srv, secret, "alice@hermex.test", http.MethodPut, "/api/v1/masked-emails/"+id, map[string]any{
		"state": directory.MaskedEmailStateEnabled,
	})
	if revive.Code != http.StatusConflict {
		t.Fatalf("revive deleted status = %d, want 409", revive.Code)
	}
}

func maskedJSONReq(t *testing.T, srv *Server, secret []byte, user, method, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if payload != nil {
		if err := json.NewEncoder(&buf).Encode(payload); err != nil {
			t.Fatalf("encode payload: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	tok, err := mintToken(secret, sessionClaims{Email: user, Mailbox: "/unused", Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatalf("mintToken: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}
