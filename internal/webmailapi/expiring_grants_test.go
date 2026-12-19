package webmailapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type fakeWebmailExpiringDir struct {
	settings directory.ExpiringGrantSettings
	forward  directory.ForwardInfo
	hasFwd   bool
	grants   []directory.ExpiringGrant
	nextID   int64
}

func (f *fakeWebmailExpiringDir) GetExpiringGrantSettings() (directory.ExpiringGrantSettings, error) {
	return f.settings, nil
}
func (f *fakeWebmailExpiringDir) GetForward(string) (directory.ForwardInfo, bool, error) {
	if !f.hasFwd {
		return directory.ForwardInfo{}, false, nil
	}
	if f.forward.ExpiresAt > 0 && time.Now().UTC().Unix() >= f.forward.ExpiresAt {
		return directory.ForwardInfo{}, false, nil
	}
	return f.forward, true, nil
}
func (f *fakeWebmailExpiringDir) SetForwardWithOptions(_ string, ft int, dest string, opts directory.ForwardOptions) (bool, error) {
	if dest == "" {
		f.hasFwd = false
		f.forward = directory.ForwardInfo{}
		return true, nil
	}
	f.hasFwd = true
	f.forward = directory.ForwardInfo{Type: ft, Destination: dest, ExpiresAt: opts.ExpiresAt, Note: opts.Note, CreatedBy: opts.CreatedBy}
	return true, nil
}
func (f *fakeWebmailExpiringDir) UpsertExpiringGrant(in directory.ExpiringGrant) (directory.ExpiringGrant, error) {
	f.nextID++
	in.ID = f.nextID
	in.Status = directory.GrantStatusActive
	f.grants = append(f.grants, in)
	return in, nil
}
func (f *fakeWebmailExpiringDir) ListExpiringGrants(filter directory.ExpiringGrantFilter) ([]directory.ExpiringGrant, error) {
	var out []directory.ExpiringGrant
	for i := range f.grants {
		g := f.grants[i]
		if filter.Status != "" && g.Status != filter.Status {
			continue
		}
		if filter.OwnerUsername != "" && !strings.EqualFold(g.OwnerUsername, filter.OwnerUsername) {
			continue
		}
		out = append(out, g)
	}
	return out, nil
}
func (f *fakeWebmailExpiringDir) RevokeExpiringGrantsByMatch(owner, grantType, target, _ string, _ int64) (int64, error) {
	var n int64
	for i := range f.grants {
		g := &f.grants[i]
		if g.Status == directory.GrantStatusActive && strings.EqualFold(g.OwnerUsername, owner) && g.GrantType == grantType && (target == "" || strings.EqualFold(g.Target, target)) {
			g.Status = directory.GrantStatusRevoked
			n++
		}
	}
	return n, nil
}
func (f *fakeWebmailExpiringDir) IsLocalDomain(dom string) (bool, error) {
	return strings.EqualFold(dom, "hermex.test"), nil
}

func newWebmailExpiringHarness(t *testing.T) (requestFunc, *fakeWebmailExpiringDir) {
	t.Helper()
	aliceDir := t.TempDir()
	st, err := objectstore.Open(aliceDir)
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
	accounts := directory.StaticAccounts{
		"alice@hermex.test": {Password: "pw", MailboxPath: aliceDir},
		"bob@hermex.test":   {Password: "pw", MailboxPath: t.TempDir()},
	}
	expDir := &fakeWebmailExpiringDir{
		settings: directory.ExpiringGrantSettings{
			NotificationsEnabled: true, PreExpiryWarningHours: 24,
			MaxForwardDays: 7, MaxDelegateDays: 7,
			AllowUserSelfForward: true, AllowUserExternalForward: false,
		},
	}
	srv := NewServer(accounts, accounts, nil, "hermex.test", []byte("0123456789abcdef0123456789abcdef"), "", false)
	srv.SetExpiringGrants(expDir)
	return loginWithServer(t, srv, accounts, "alice@hermex.test"), expDir
}

func mustJSONString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWebmailForwardSettingsPolicyAndExpiry(t *testing.T) {
	req, expDir := newWebmailExpiringHarness(t)
	exp := time.Now().UTC().Unix() + 3600
	w := req(http.MethodPut, "/api/v1/settings/forward", mustJSONString(t, map[string]any{
		"forwardType": 0, "destination": "ext@outside.org", "expiresAt": exp,
	}))
	if w.Code != http.StatusForbidden {
		t.Fatalf("external self-forward must be rejected with 403, got %d (%s)", w.Code, w.Body.String())
	}
	w = req(http.MethodPut, "/api/v1/settings/forward", mustJSONString(t, map[string]any{
		"forwardType": 0, "destination": "bob@hermex.test", "expiresAt": time.Now().UTC().Unix() + 30*86400,
	}))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("forward exceeding max_forward_days must return 400, got %d (%s)", w.Code, w.Body.String())
	}
	w = req(http.MethodPut, "/api/v1/settings/forward", mustJSONString(t, map[string]any{
		"forwardType": 1, "destination": "bob@hermex.test", "expiresAt": exp, "note": "ooo",
	}))
	if w.Code != http.StatusOK {
		t.Fatalf("valid internal expiring forward status=%d body=%s", w.Code, w.Body.String())
	}
	assertWebmailForwardReadback(t, req, expDir, exp)
}

func assertWebmailForwardReadback(t *testing.T, req requestFunc, expDir *fakeWebmailExpiringDir, exp int64) {
	t.Helper()
	w := req(http.MethodGet, "/api/v1/settings/forward", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET forward status=%d", w.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["destination"] != "bob@hermex.test" || got["note"] != "ooo" || int64(got["expiresAt"].(float64)) != exp {
		t.Fatalf("unexpected forward response: %+v", got)
	}
	if !expDir.hasFwd {
		t.Fatalf("expected forward persisted in store")
	}
}

func TestWebmailDelegationExpiryLifecycle(t *testing.T) {
	req, expDir := newWebmailExpiringHarness(t)
	exp := time.Now().UTC().Unix() + 3600
	w := req(http.MethodPost, "/api/v1/delegations", mustJSONString(t, map[string]any{
		"grantee": "bob@hermex.test", "rights": []string{"read"},
		"canSendAs": true, "expiresAt": time.Now().UTC().Unix() + 30*86400,
	}))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("delegation exceeding max_delegate_days must return 400, got %d", w.Code)
	}
	w = req(http.MethodPost, "/api/v1/delegations", mustJSONString(t, map[string]any{
		"grantee": "bob@hermex.test", "rights": []string{"read"},
		"canSendAs": true, "expiresAt": exp, "reason": "vacation cover",
	}))
	if w.Code != http.StatusCreated && w.Code != http.StatusOK {
		t.Fatalf("create expiring delegation status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("decode created delegation: %+v err=%v", created, err)
	}
	if len(expDir.grants) != 2 {
		t.Fatalf("expected delegate + send_as expiring grants synced, got %d", len(expDir.grants))
	}
	assertWebmailDelegationGetAndDelete(t, req, expDir, created.ID, exp)
}

func assertWebmailDelegationGetAndDelete(t *testing.T, req requestFunc, expDir *fakeWebmailExpiringDir, id string, exp int64) {
	t.Helper()
	w := req(http.MethodGet, "/api/v1/delegations", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET delegations status=%d", w.Code)
	}
	var out struct {
		Delegations []struct {
			Grantee   string `json:"grantee"`
			ExpiresAt int64  `json:"expiresAt"`
			Reason    string `json:"reason"`
		} `json:"delegations"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Delegations) != 1 || out.Delegations[0].ExpiresAt != exp || out.Delegations[0].Reason != "vacation cover" {
		t.Fatalf("expected merged expiry metadata, got %+v", out.Delegations)
	}
	w = req(http.MethodDelete, "/api/v1/delegations/"+id, "")
	if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
		t.Fatalf("DELETE delegation status=%d body=%s", w.Code, w.Body.String())
	}
	for i := range expDir.grants {
		if expDir.grants[i].Status != directory.GrantStatusRevoked {
			t.Fatalf("expected grant %d revoked after delete, got %s", expDir.grants[i].ID, expDir.grants[i].Status)
		}
	}
}
