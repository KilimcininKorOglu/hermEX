package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func newCloudMigrationTestServer(t *testing.T, perms []directory.Permission) (*Server, *fakeDir, string) {
	t.Helper()
	dom1 := directory.DomainInfo{ID: 1, Name: "acme.test"}
	dom2 := directory.DomainInfo{ID: 2, Name: "other.test"}
	alice := directory.UserDetail{ID: 10, Username: "alice@acme.test", DomainID: 1, Maildir: t.TempDir()}
	bob := directory.UserDetail{ID: 11, Username: "bob@other.test", DomainID: 2, Maildir: t.TempDir()}
	dir := &fakeDir{
		authOK:  true,
		uid:     99,
		perms:   perms,
		domains: []directory.DomainInfo{dom1, dom2},
		knownUsers: map[string]directory.UserDetail{
			alice.Username: alice,
			bob.Username:   bob,
		},
		users: []directory.UserInfo{
			{ID: 10, Username: alice.Username, DomainID: 1},
			{ID: 11, Username: bob.Username, DomainID: 2},
		},
	}
	srv := NewServer(dir, fakePaths{root: t.TempDir()}, []byte("cloud-mig-test-secret"))
	return srv, dir, loginAdminSession(t, srv)
}

func TestCloudMigrationEndpointCRUDRedactionAndRBAC(t *testing.T) {
	srv, dir, tok := newCloudMigrationTestServer(t, []directory.Permission{{Name: directory.PermSystemAdmin}})
	createBody := map[string]any{
		"name": "M365 Acme", "provider": "m365_graph", "domain_id": 1,
		"tenant_id": "t1", "client_id": "cid", "client_secret": "top-secret-val", "auth_mode": "client_credentials",
	}
	rec := adminAPICall(srv, tok, http.MethodPost, "/admin/migration-endpoints", createBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create endpoint status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "top-secret-val") {
		t.Fatalf("endpoint response leaked secret: %s", rec.Body.String())
	}
	var ep directory.MigrationEndpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &ep); err != nil || ep.ID <= 0 || !ep.ClientSecretSet {
		t.Fatalf("decode endpoint err=%v ep=%+v", err, ep)
	}

	roSrv, roDir, roTok := newCloudMigrationTestServer(t, []directory.Permission{{Name: directory.PermSystemAdminRO}})
	roDir.migrationEndpoints = dir.migrationEndpoints
	for _, tc := range []struct {
		method, path string
		payload      any
	}{
		{http.MethodPost, "/admin/migration-endpoints", createBody},
		{http.MethodPost, "/admin/migration-endpoints/1/test", nil},
		{http.MethodDelete, "/admin/migration-endpoints/1", nil},
	} {
		w2 := adminAPICall(roSrv, roTok, tc.method, tc.path, tc.payload)
		if w2.Code != http.StatusForbidden {
			t.Fatalf("%s %s expected 403 for SystemAdminRO, got %d", tc.method, tc.path, w2.Code)
		}
	}

	domSrv, domDir, domTok := newCloudMigrationTestServer(t, []directory.Permission{{Name: directory.PermDomainAdmin, Params: "2"}})
	domDir.migrationEndpoints = dir.migrationEndpoints
	w3 := adminAPICall(domSrv, domTok, http.MethodDelete, "/admin/migration-endpoints/1", nil)
	if w3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-domain delete, got %d", w3.Code)
	}
}

func TestCloudMigrationBatchLifecycleAndIMAPXOAUTH2(t *testing.T) {
	srv, dir, tok := newCloudMigrationTestServer(t, []directory.Permission{{Name: directory.PermSystemAdmin}})
	epID, err := dir.CreateMigrationEndpoint(directory.MigrationEndpoint{
		Name: "Google GW", Provider: directory.MigrationProviderGoogleWorkspace,
		DomainID: 1, EndpointURL: "https://gmail.googleapis.com", AuthMode: directory.MigrationAuthServiceAccount,
		ServiceAccountJSON: `{"type":"service_account","client_email":"a@b.iam","private_key":"k"}`, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertIMAPXOAUTH2APIValidation(t, srv, tok)
	assertCloudBatchAPIAndUI(t, srv, tok, epID)
}

func assertIMAPXOAUTH2APIValidation(t *testing.T, srv *Server, tok string) {
	t.Helper()
	badIMAP := map[string]any{
		"email": "alice@acme.test", "host": "imap.src.test", "tls": "none",
		"username": "alice", "auth_mode": "xoauth2", "access_token": "tok",
	}
	if recBad := adminAPICall(srv, tok, http.MethodPost, "/admin/migrations/imap", badIMAP); recBad.Code != http.StatusBadRequest {
		t.Fatalf("plaintext XOAUTH2 expected 400, got %d (%s)", recBad.Code, recBad.Body.String())
	}
	okIMAP := map[string]any{
		"email": "alice@acme.test", "host": "imap.src.test", "tls": "ssl",
		"username": "alice", "auth_mode": "oauthbearer", "access_token": "tok-secret", "sync_interval_minutes": 15,
	}
	recOK := adminAPICall(srv, tok, http.MethodPost, "/admin/migrations/imap", okIMAP)
	if recOK.Code != http.StatusCreated || strings.Contains(recOK.Body.String(), "tok-secret") {
		t.Fatalf("TLS OAUTHBEARER status=%d body=%s", recOK.Code, recOK.Body.String())
	}
}

func assertCloudBatchAPIAndUI(t *testing.T, srv *Server, tok string, epID int64) {
	t.Helper()
	batchPayload := map[string]any{
		"name": "Wave-1", "endpoint_id": epID, "sync_interval_minutes": 30, "dry_run": true,
		"mappings": []map[string]string{{"source_user": "alice@old.test", "target_email": "alice@acme.test"}},
	}
	recB := adminAPICall(srv, tok, http.MethodPost, "/admin/migration-batches", batchPayload)
	if recB.Code != http.StatusCreated {
		t.Fatalf("create batch status=%d body=%s", recB.Code, recB.Body.String())
	}
	var detail directory.MigrationBatchDetail
	if uErr := json.Unmarshal(recB.Body.Bytes(), &detail); uErr != nil || detail.Batch.ID <= 0 || len(detail.Jobs) != 1 {
		t.Fatalf("batch detail err=%v detail=%+v", uErr, detail)
	}
	for _, action := range []string{"pause", "resume", "cutover", "cancel"} {
		if actRec := adminAPICall(srv, tok, http.MethodPost, "/admin/migration-batches/1/"+action, nil); actRec.Code != http.StatusOK {
			t.Fatalf("batch action %s status=%d body=%s", action, actRec.Code, actRec.Body.String())
		}
	}
	uiRec := adminUIGet(srv, tok, "/admin/ui/migration")
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), "Wave-1") || !strings.Contains(uiRec.Body.String(), "Google GW") {
		t.Fatalf("migration UI status=%d missing expected endpoint/batch names", uiRec.Code)
	}
}
