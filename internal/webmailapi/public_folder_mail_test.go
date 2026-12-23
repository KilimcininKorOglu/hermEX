package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

type pfMailWebmailAccounts struct {
	directory.Accounts
	cfg directory.PublicFolderMailConfig
}

func (a pfMailWebmailAccounts) ListPublicFolderMailConfigs(string) ([]directory.PublicFolderMailConfig, error) {
	return []directory.PublicFolderMailConfig{a.cfg}, nil
}
func (a pfMailWebmailAccounts) GetPublicFolderMailConfig(string, int64) (directory.PublicFolderMailConfig, bool, error) {
	return a.cfg, true, nil
}
func (a pfMailWebmailAccounts) SetPublicFolderMailConfig(in directory.PublicFolderMailConfig) (directory.PublicFolderMailConfig, error) {
	return in, nil
}
func (a pfMailWebmailAccounts) DeletePublicFolderMailConfig(string, int64) (bool, error) {
	return true, nil
}
func (a pfMailWebmailAccounts) ResolvePublicFolderMail(addr string) (directory.PublicFolderMailConfig, bool, error) {
	if strings.EqualFold(addr, a.cfg.PrimaryEmail) {
		return a.cfg, true, nil
	}
	return directory.PublicFolderMailConfig{}, false, nil
}
func (a pfMailWebmailAccounts) CheckPublicFolderSendAs(caller, addr string, _ []string) (directory.PublicFolderMailConfig, bool, error) {
	if strings.EqualFold(addr, a.cfg.PrimaryEmail) && strings.EqualFold(caller, "alice@corp.test") {
		return a.cfg, true, nil
	}
	return directory.PublicFolderMailConfig{}, false, nil
}
func (a pfMailWebmailAccounts) ListSendAsPublicFolders(caller string, _ []string) ([]directory.PublicFolderMailConfig, error) {
	if strings.EqualFold(caller, "alice@corp.test") {
		return []directory.PublicFolderMailConfig{a.cfg}, nil
	}
	return nil, nil
}

func TestWebmailPublicFolderIdentitiesAndFolderEmail(t *testing.T) {
	// Source: Webmail parity spec requiring Send As mail-enabled public folders in GET /api/v1/identities and email field on GET /api/v1/public-folders.
	svc := publicfolder.New(fakePaths{t.TempDir()})
	fid, err := svc.CreateFolder("corp.test", "Sales")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Grant("corp.test", fid, objectstore.PermissionChange{Op: objectstore.PermAdd, Username: "alice@corp.test", Rights: mapi.RightsReviewer}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Grant("corp.test", fid, objectstore.PermissionChange{Op: objectstore.PermAdd, Username: "bob@corp.test", Rights: mapi.RightsReviewer}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		accounts: pfMailWebmailAccounts{cfg: directory.PublicFolderMailConfig{
			DomainName: "corp.test", FolderID: fid, PrimaryEmail: "sales@corp.test", Enabled: true, SendAsUsers: []string{"alice@corp.test"},
		}},
		Pub:    svc,
		secret: []byte("test-secret-01234567890123456789"),
	}
	assertWebmailPFIdentity(t, srv, "alice@corp.test", true)
	assertWebmailPFIdentity(t, srv, "bob@corp.test", false)
	folders := srv.visiblePublicFolders("alice@corp.test", map[int64]bool{})
	if len(folders) != 1 || folders[0].Email != "sales@corp.test" {
		t.Fatalf("expected folder email sales@corp.test, got %+v", folders)
	}
}

func assertWebmailPFIdentity(t *testing.T, srv *Server, user string, wantPF bool) {
	t.Helper()
	tok, err := mintToken(srv.secret, sessionClaims{Email: user, Mailbox: t.TempDir(), Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/identities", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.handleGetIdentities(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/identities = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Identities []string `json:"identities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	has := strings.Contains(strings.Join(body.Identities, ","), "sales@corp.test")
	if has != wantPF {
		t.Fatalf("%s identities = %v, want sales@corp.test=%v", user, body.Identities, wantPF)
	}
}
