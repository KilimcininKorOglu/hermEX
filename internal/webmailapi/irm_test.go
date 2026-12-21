package webmailapi

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type webmailFakeAccounts struct {
	directory.Accounts
	cfg directory.IRMSettings
	tpl directory.IRMTemplate
}

func (f webmailFakeAccounts) GetIRMSettings() (directory.IRMSettings, bool, error) {
	return f.cfg, true, nil
}
func (f webmailFakeAccounts) ListEnabledIRMTemplates() ([]directory.IRMTemplate, error) {
	return []directory.IRMTemplate{f.tpl}, nil
}
func (f webmailFakeAccounts) GetIRMTemplateByUUID(string) (directory.IRMTemplate, bool, error) {
	return f.tpl, true, nil
}

func TestWebmailIRMEnforcementAndWatermark(t *testing.T) {
	dir, st, info, raw := setupWebmailIRMFixture(t)
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close: %v", cErr)
		}
	}()
	cfg := directory.DefaultIRMSettings()
	cfg.Enabled = true
	tpl := directory.IRMTemplate{TemplateUUID: directory.BuiltinDoNotForwardUUID, Name: "Do Not Forward", ReplyAllowed: true, WatermarkEnabled: true, Enabled: true}
	if err := irm.SetMessageIRM(st, info.ID, irm.Metadata{TemplateUUID: tpl.TemplateUUID, Owner: "alice@acme.test"}); err != nil {
		t.Fatalf("set irm: %v", err)
	}
	srv := &Server{accounts: webmailFakeAccounts{cfg: cfg, tpl: tpl}, secret: []byte("test-secret-01234567890123456789")}
	assertWebmailIRMDetail(t, srv, st, info.UID, raw)
	assertWebmailExportBlocked(t, srv, st, dir, info.UID, raw)
}

func setupWebmailIRMFixture(t *testing.T) (string, *objectstore.Store, objectstore.MessageInfo, []byte) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "mb")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Secret\r\n\r\nConfidentialBody\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	if err != nil {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close: %v", cErr)
		}
		t.Fatalf("append: %v", err)
	}
	return dir, st, info, raw
}

func assertWebmailIRMDetail(t *testing.T, srv *Server, st *objectstore.Store, uid uint32, raw []byte) {
	t.Helper()
	var detail mailDetailJSON
	detail.Body = "ConfidentialBody"
	srv.applyMailIRM(&detail, st, int64(mapi.PrivateFIDInbox), uid, raw, "bob@acme.test")
	if detail.IRM == nil || !detail.IRM.Protected || !detail.IRM.WatermarkEnabled || detail.IRM.ForwardAllowed {
		t.Fatalf("unexpected webmail IRM metadata: %+v", detail.IRM)
	}
}

func assertWebmailExportBlocked(t *testing.T, srv *Server, st *objectstore.Store, dir string, uid uint32, raw []byte) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/mail/export?id=inbox:1", nil)
	tok, terr := mintToken(srv.secret, sessionClaims{
		Email:   "bob@acme.test",
		Mailbox: dir,
		Exp:     time.Now().Add(time.Hour).Unix(),
	})
	if terr != nil {
		t.Fatalf("mintToken: %v", terr)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	if srv.checkMessageIRMForHTTP(rec, req, st, int64(mapi.PrivateFIDInbox), uid, raw, irm.ActionExport) {
		t.Fatal("expected export blocked for non-owner Do Not Forward")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}
