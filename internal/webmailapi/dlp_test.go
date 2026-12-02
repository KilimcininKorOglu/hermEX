package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/relay"
)

type stubWebmailDLPDir struct {
	mu        sync.Mutex
	rules     []directory.DLPRule
	incidents []directory.DLPIncident
	domains   map[string]struct{ domID, orgID int64 }
}

func (s *stubWebmailDLPDir) ListActiveDLPRules() ([]directory.DLPRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]directory.DLPRule(nil), s.rules...), nil
}

func (s *stubWebmailDLPDir) DomainScope(domain string) (int64, int64, bool, error) {
	d, ok := s.domains[strings.ToLower(domain)]
	return d.domID, d.orgID, ok, nil
}

func (s *stubWebmailDLPDir) DomainOrgAdminEmails(int64) ([]string, error) {
	return nil, nil
}

func (s *stubWebmailDLPDir) RecordDLPIncident(inc directory.DLPIncident) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc.ID = int64(len(s.incidents) + 1)
	s.incidents = append(s.incidents, inc)
	return inc.ID, nil
}

func (s *stubWebmailDLPDir) EnqueueModeration(directory.ModerationEntry) (int64, error) {
	return 1, nil
}

func (s *stubWebmailDLPDir) GetModerationSettings() (directory.ModerationSettings, bool, error) {
	return directory.ModerationSettings{DefaultExpireHours: 48}, true, nil
}

func (s *stubWebmailDLPDir) DecideModeration(int64, string, string, string, string, int64) (bool, error) {
	return true, nil
}

func TestWebmailDLPCheckSendBlockAndOverride(t *testing.T) {
	secret := []byte("webmail-dlp-test-secret")
	mbox := provisionedDir(t)
	spool, err := relay.Open(filepath.Join(t.TempDir(), "spool"))
	mustNoErr(t, "open spool", err)
	defer mustClose(t, spool)

	accounts := directory.StaticAccounts{
		"alice@hermex.test": {Password: "pw", MailboxPath: mbox},
	}
	dlpDir := &stubWebmailDLPDir{
		domains: map[string]struct{ domID, orgID int64 }{
			"hermex.test": {domID: 1, orgID: 1},
		},
		rules: []directory.DLPRule{
			{
				ID:            1,
				Name:          "Warn IBAN",
				ScopeType:     directory.RuleScopeGlobal,
				Priority:      10,
				Enabled:       true,
				Direction:     directory.RuleDirOutbound,
				Detectors:     directory.DLPDetectors{Builtin: []string{directory.DLPDetectorIBAN}},
				Action:        directory.DLPActionWarn,
				PolicyTip:     "Verify recipient before sharing IBAN",
				AllowOverride: true,
			},
			{
				ID:           2,
				Name:         "Block Card",
				ScopeType:    directory.RuleScopeGlobal,
				Priority:     20,
				Enabled:      true,
				Direction:    directory.RuleDirOutbound,
				Detectors:    directory.DLPDetectors{Builtin: []string{directory.DLPDetectorCreditCard}},
				Action:       directory.DLPActionBlock,
				RejectReason: "PCI card data prohibited",
				PolicyTip:    "Do not send credit card numbers",
			},
		},
	}
	mta.EnableDLP(dlpDir, nil, "mail.hermex.test", nil)
	t.Cleanup(func() { mta.EnableDLP(nil, nil, "", nil) })

	srv := NewServer(accounts, accounts, spool, "mail.hermex.test", secret, "", false)
	handler := srv.Handler()
	token, err := mintToken(secret, sessionClaims{
		Email: "alice@hermex.test", Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix(),
	})
	mustNoErr(t, "mint token", err)

	// Unauthenticated check fails with 401.
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/v1/mail/dlp-check", strings.NewReader(`{}`))
	recUnauth := httptest.NewRecorder()
	handler.ServeHTTP(recUnauth, reqUnauth)
	wantEq(t, "unauth dlp-check", recUnauth.Code, http.StatusUnauthorized)

	// Warn pre-check returns masked matches and allow_override=true without recording incident.
	ibanPayload := `{"to":["partner@external.test"],"subject":"Bank","body":"IBAN TR330006100519786457841326"}`
	recWarn := postWebmailJSON(t, handler, token, "/api/v1/mail/dlp-check", ibanPayload)
	wantEq(t, "warn dlp-check status", recWarn.Code, http.StatusOK)
	var warnRes dlpCheckResponse
	mustNoErr(t, "decode warn res", json.Unmarshal(recWarn.Body.Bytes(), &warnRes))
	wantEq(t, "warn decision", warnRes.Decision, directory.DLPActionWarn)
	wantEq(t, "warn allow_override", warnRes.AllowOverride, true)
	wantEq(t, "no incident recorded during pre-check", len(dlpDir.incidents), 0)

	// Sending a blocked message fails with 403 and leaves Sent Items empty.
	cardPayload := `{"to":["partner@external.test"],"subject":"Pay","body":"Card 4111111111111111","dlpOverride":true,"dlpOverrideReason":"Attempt"}`
	recBlk := postWebmailJSON(t, handler, token, "/api/v1/mail/send", cardPayload)
	wantEq(t, "block send status", recBlk.Code, http.StatusForbidden)
	if !strings.Contains(recBlk.Body.String(), `"dlp_blocked"`) {
		t.Fatalf("expected dlp_blocked error code in %s", recBlk.Body.String())
	}
	st := openMailbox(t, mbox)
	sentBefore, err := st.ListMessages(int64(mapi.PrivateFIDSentItems))
	mustNoErr(t, "list sent before", err)
	wantEq(t, "sent empty after dlp block", len(sentBefore), 0)

	// Override warn sends message and records override incident + Sent copy.
	overridePayload := `{"to":["partner@external.test"],"subject":"Bank","body":"IBAN TR330006100519786457841326","dlpOverride":true,"dlpOverrideReason":"CFO approved transfer"}`
	recOv := postWebmailJSON(t, handler, token, "/api/v1/mail/send", overridePayload)
	wantEq(t, "override send status", recOv.Code, http.StatusOK)
	sentAfter, err := st.ListMessages(int64(mapi.PrivateFIDSentItems))
	mustNoErr(t, "list sent after", err)
	wantEq(t, "sent count after override", len(sentAfter), 1)
	lastInc := dlpDir.incidents[len(dlpDir.incidents)-1]
	wantEq(t, "override incident action", lastInc.Action, directory.DLPActionOverride)
	wantEq(t, "override incident reason", lastInc.OverrideReason, "CFO approved transfer")
}

func postWebmailJSON(t *testing.T, handler http.Handler, token, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}
