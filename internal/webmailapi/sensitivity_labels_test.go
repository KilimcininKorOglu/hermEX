package webmailapi

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/sensitivity"
)

type webmailSensAccounts struct {
	directory.Accounts
	cfg    directory.SensitivityLabelSettings
	labels map[string]directory.SensitivityLabel
}

func (f webmailSensAccounts) GetSensitivityLabelSettings() (directory.SensitivityLabelSettings, bool, error) {
	return f.cfg, true, nil
}
func (f webmailSensAccounts) ListEnabledSensitivityLabels() ([]directory.SensitivityLabel, error) {
	out := make([]directory.SensitivityLabel, 0, len(f.labels))
	for _, l := range f.labels {
		if l.Enabled {
			out = append(out, l)
		}
	}
	return out, nil
}
func (f webmailSensAccounts) GetSensitivityLabelByUUID(uuid string) (directory.SensitivityLabel, bool, error) {
	l, ok := f.labels[strings.ToLower(strings.TrimSpace(uuid))]
	return l, ok, nil
}

func TestWebmailSensitivityLabelsSendMergeAndAttachmentHeaders(t *testing.T) {
	// Source: Webmail sensitivity spec requiring GET /api/v1/sensitivity-labels, attachment X-Hermex-Sensitivity-* headers, highest-level merge across email + attachments, and require_label refusal.
	dir := filepath.Join(t.TempDir(), "mb")
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close: %v", cErr)
		}
	})
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Report\r\n\r\nBody\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	pub := directory.SensitivityLabel{LabelUUID: directory.BuiltinLabelPublicUUID, Name: "Public", Level: 0, Enabled: true}
	strict := directory.SensitivityLabel{LabelUUID: directory.BuiltinLabelStrictlyConfidentialUUID, Name: "Strictly Confidential", Level: 3, MAPISensitivity: 3, WatermarkEnabled: true, Enabled: true}
	if err := sensitivity.SetItemLabel(st, info.ID, strict); err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		accounts: webmailSensAccounts{
			cfg:    directory.SensitivityLabelSettings{Enabled: true, RequireLabel: true, AutoEncryptEnabled: true},
			labels: map[string]directory.SensitivityLabel{pub.LabelUUID: pub, strict.LabelUUID: strict},
		},
		secret: []byte("test-secret-01234567890123456789"),
	}
	tok, err := mintToken(srv.secret, sessionClaims{Email: "bob@acme.test", Mailbox: dir, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	assertSensitivityListEndpoint(t, srv, tok)
	assertSensitivityAttachmentHeaders(t, srv, st, info.UID, raw)
	assertSensitivitySendMergeAndRequire(t, srv, raw, pub.LabelUUID, strict.LabelUUID)
}

func assertSensitivityListEndpoint(t *testing.T, srv *Server, tok string) {
	t.Helper()
	recAnon := httptest.NewRecorder()
	srv.handleSensitivityLabels(recAnon, httptest.NewRequest(http.MethodGet, "/api/v1/sensitivity-labels", nil))
	if recAnon.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/v1/sensitivity-labels = %d, want 401", recAnon.Code)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sensitivity-labels", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	srv.handleSensitivityLabels(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), directory.BuiltinLabelStrictlyConfidentialUUID) {
		t.Fatalf("GET /api/v1/sensitivity-labels = %d: %s", rec.Code, rec.Body.String())
	}
}

func assertSensitivityAttachmentHeaders(t *testing.T, srv *Server, st *objectstore.Store, uid uint32, raw []byte) {
	t.Helper()
	rec := httptest.NewRecorder()
	eff, ok := srv.applyAttachmentSensitivityHeaders(rec, st, int64(mapi.PrivateFIDInbox), uid, raw, "bob@acme.test")
	if !ok || !eff.WatermarkEnabled {
		t.Fatalf("expected effective watermark label, got ok=%v eff=%+v", ok, eff)
	}
	if rec.Header().Get(sensitivity.HeaderLabelID) != directory.BuiltinLabelStrictlyConfidentialUUID || rec.Header().Get(sensitivity.HeaderLabelLvl) != "3" {
		t.Fatalf("unexpected attachment sensitivity headers: %v", rec.Header())
	}
}

func assertSensitivitySendMergeAndRequire(t *testing.T, srv *Server, raw []byte, pubID, strictID string) {
	t.Helper()
	recMissing := httptest.NewRecorder()
	if _, ok := srv.enforceWebmailSendSensitivity(recMissing, sessionClaims{Email: "alice@acme.test"}, raw, &sendRequest{}); ok || recMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected require_label refusal 400, got ok=%v code=%d", ok, recMissing.Code)
	}
	recMerge := httptest.NewRecorder()
	req := &sendRequest{SensitivityLabelID: pubID, AttachmentLabels: []string{strictID}}
	out, ok := srv.enforceWebmailSendSensitivity(recMerge, sessionClaims{Email: "alice@acme.test"}, raw, req)
	if !ok || !strings.Contains(string(out), "X-Hermex-Sensitivity-Label: "+strictID) {
		t.Fatalf("expected highest attachment label (%s) stamped, got ok=%v\n%s", strictID, ok, out)
	}
}
