package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type aliasReqFakeAuth struct {
	directory.StaticAccounts
	cfg     directory.AliasRequestSettings
	reqs    map[int64]directory.ApprovalRequest
	aliases []directory.AliasInfo
	seq     int64
}

func (f *aliasReqFakeAuth) Authenticate(user, _ string) (string, bool) {
	return f.Resolve(user)
}

func (f *aliasReqFakeAuth) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{Web: true}, true
}

func (f *aliasReqFakeAuth) GetAliasRequestSettings() (directory.AliasRequestSettings, bool, error) {
	return f.cfg, true, nil
}

func (f *aliasReqFakeAuth) ListAllowedAliasRequestDomains(string) ([]string, error) {
	return []string{"hermex.test"}, nil
}

func (f *aliasReqFakeAuth) ListAliasDetailsFor(username string) ([]directory.AliasInfo, error) {
	out := []directory.AliasInfo{}
	for _, a := range f.aliases {
		if a.Main == username {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *aliasReqFakeAuth) ListAliasRequestsForUser(username string) ([]directory.ApprovalRequest, error) {
	out := []directory.ApprovalRequest{}
	for _, r := range f.reqs {
		if r.RequestedByLogin == username {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *aliasReqFakeAuth) SubmitAliasRequest(username, alias, reason string, durationDays int) (directory.ApprovalRequest, error) {
	if !f.cfg.Enabled {
		return directory.ApprovalRequest{}, directory.ErrAliasRequestsDisabled
	}
	f.seq++
	raw, err := json.Marshal(directory.ApprovalAliasCreatePayload{Alias: alias, Main: username, DomainID: 1, DurationDays: durationDays})
	if err != nil {
		return directory.ApprovalRequest{}, err
	}
	req := directory.ApprovalRequest{
		ID: f.seq, Action: directory.ApprovalActionAliasCreate, TargetLabel: alias,
		PayloadJSON: string(raw), Reason: reason, Status: directory.ApprovalStatusPending,
		RequestedByLogin: username,
	}
	f.reqs[f.seq] = req
	return req, nil
}

func (f *aliasReqFakeAuth) CancelUserAliasRequest(id int64, username, _ string) (directory.ApprovalRequest, error) {
	cur, ok := f.reqs[id]
	if !ok || cur.RequestedByLogin != username {
		return directory.ApprovalRequest{}, directory.ErrAliasRequestNotFound
	}
	cur.Status = directory.ApprovalStatusCancelled
	f.reqs[id] = cur
	return cur, nil
}

func TestAliasRequestsAPISecurityAndIsolation(t *testing.T) {
	auth := &aliasReqFakeAuth{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {MailboxPath: t.TempDir()},
			"bob@hermex.test":   {MailboxPath: t.TempDir()},
		},
		cfg:  directory.DefaultAliasRequestSettings(),
		reqs: map[int64]directory.ApprovalRequest{},
	}
	secret := []byte("alias-req-webmail-secret")
	srv := NewServer(auth, auth, nil, "mail.hermex.test", secret, "", false)

	anon := httptest.NewRecorder()
	srv.Handler().ServeHTTP(anon, httptest.NewRequest(http.MethodGet, "/api/v1/alias-requests", nil))
	if anon.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET status = %d, want 401", anon.Code)
	}
	dis := maskedJSONReq(t, srv, secret, "alice@hermex.test", http.MethodPost, "/api/v1/alias-requests", map[string]any{
		"alias": "sales@hermex.test", "reason": "test", "durationDays": 0,
	})
	if dis.Code != http.StatusForbidden {
		t.Fatalf("disabled POST status = %d, want 403", dis.Code)
	}
	auth.cfg.Enabled = true

	empty := maskedJSONReq(t, srv, secret, "alice@hermex.test", http.MethodGet, "/api/v1/alias-requests", nil)
	if empty.Code != http.StatusOK || !strings.Contains(empty.Body.String(), `"requests":[]`) {
		t.Fatalf("empty GET = (%d, %s)", empty.Code, empty.Body.String())
	}
	created := maskedJSONReq(t, srv, secret, "alice@hermex.test", http.MethodPost, "/api/v1/alias-requests", map[string]any{
		"alias": "sales@hermex.test", "reason": "Sales", "durationDays": 14,
	})
	if created.Code != http.StatusCreated {
		t.Fatalf("POST status = %d body=%s", created.Code, created.Body.String())
	}
	var item aliasRequestItemJSON
	if err := json.Unmarshal(created.Body.Bytes(), &item); err != nil {
		t.Fatalf("decode item: %v", err)
	}
	hijack := maskedJSONReq(t, srv, secret, "bob@hermex.test", http.MethodDelete, "/api/v1/alias-requests/"+strconv.FormatInt(item.ID, 10), nil)
	if hijack.Code != http.StatusNotFound {
		t.Fatalf("cross-user DELETE status = %d, want 404", hijack.Code)
	}
	cancelled := maskedJSONReq(t, srv, secret, "alice@hermex.test", http.MethodDelete, "/api/v1/alias-requests/"+strconv.FormatInt(item.ID, 10), nil)
	if cancelled.Code != http.StatusOK || !strings.Contains(cancelled.Body.String(), `"status":"cancelled"`) {
		t.Fatalf("owner DELETE = (%d, %s)", cancelled.Code, cancelled.Body.String())
	}
}
