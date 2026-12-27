package webmailapi

import (
	"bytes"
	"encoding/json"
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

type webmailAutoSensAccounts struct {
	webmailSensAccounts
	rules []directory.SensitivityAutoLabelRule
}

func (f webmailAutoSensAccounts) ListActiveSensitivityAutoLabelRules() ([]directory.SensitivityAutoLabelRule, error) {
	return f.rules, nil
}

func TestWebmailClassifyAndDraftAutoLabel(t *testing.T) {
	// Source: Webmail auto-label spec requiring authenticated POST /api/v1/sensitivity-labels/classify,
	// draft auto-label persistence into named properties, and send require_label satisfied by apply rules.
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
	conf := directory.SensitivityLabel{LabelUUID: directory.BuiltinLabelConfidentialUUID, Name: "Confidential", Level: 2, Enabled: true}
	srv := &Server{
		accounts: webmailAutoSensAccounts{
			webmailSensAccounts: webmailSensAccounts{
				cfg:    directory.SensitivityLabelSettings{Enabled: true, RequireLabel: true},
				labels: map[string]directory.SensitivityLabel{conf.LabelUUID: conf},
			},
			rules: []directory.SensitivityAutoLabelRule{
				{ID: 1, Name: "Draft IBAN", ScopeType: "global", Enabled: true, Direction: "draft", Mode: "apply",
					LabelUUID: conf.LabelUUID, Detectors: directory.AutoLabelDetectors{Builtin: []string{"iban"}}},
			},
		},
		secret: []byte("test-secret-01234567890123456789"),
	}
	tok, err := mintToken(srv.secret, sessionClaims{Email: "alice@acme.test", Mailbox: dir, Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"to":[],"subject":"Wire","body":"TR330006100519786457841326"}`
	recAnon := httptest.NewRecorder()
	srv.handleClassifySensitivity(recAnon, httptest.NewRequest(http.MethodPost, "/api/v1/sensitivity-labels/classify", strings.NewReader(body)))
	if recAnon.Code != http.StatusUnauthorized {
		t.Fatalf("unauth classify = %d, want 401", recAnon.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sensitivity-labels/classify", strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.handleClassifySensitivity(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"action":"apply"`) {
		t.Fatalf("classify = %d: %s", rec.Code, rec.Body.String())
	}
	dreq := httptest.NewRequest(http.MethodPost, "/api/v1/mail/draft", bytes.NewBufferString(body))
	dreq.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	drec := httptest.NewRecorder()
	srv.handleMailDraft(drec, dreq)
	assertDraftAutoLabelSaved(t, st, drec, conf.LabelUUID)
}

func assertDraftAutoLabelSaved(t *testing.T, st *objectstore.Store, drec *httptest.ResponseRecorder, wantUUID string) {
	t.Helper()
	if drec.Code != http.StatusOK || !strings.Contains(drec.Body.String(), `"autoLabel"`) {
		t.Fatalf("draft save = %d: %s", drec.Code, drec.Body.String())
	}
	var saved struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(drec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	_, uid, ok := parseMessageID(saved.ID)
	if !ok {
		t.Fatalf("bad draft id %q", saved.ID)
	}
	info, err := st.MessageByUID(int64(mapi.PrivateFIDDraft), uid)
	if err != nil {
		t.Fatal(err)
	}
	if meta := sensitivity.ReadItemLabel(st, info.ID); meta.LabelUUID != wantUUID {
		t.Fatalf("expected draft named property label %s, got %+v", wantUUID, meta)
	}
}
