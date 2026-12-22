package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type fakeSecCenterDir struct {
	mbox        string
	emailAlerts bool
	events      []directory.LoginEvent
	counts      directory.SecurityAccessCounts
	lastKeepJTI string
	lastDismiss int64
}

func (f *fakeSecCenterDir) Authenticate(string, string) (string, bool) { return f.mbox, true }

func (f *fakeSecCenterDir) RecordLoginEvent(in directory.LoginEventInput) (directory.LoginEvent, bool, error) {
	ev := directory.LoginEvent{
		ID:            int64(len(f.events) + 1),
		Email:         strings.ToLower(in.Email),
		Protocol:      in.Protocol,
		AuthMethod:    in.AuthMethod,
		Outcome:       in.Outcome,
		ClientIP:      in.ClientIP,
		LocationLabel: "public",
		UserAgent:     in.UserAgent,
		CreatedAt:     time.Now().Unix(),
	}
	f.events = append(f.events, ev)
	return ev, true, nil
}

func (f *fakeSecCenterDir) GetSecurityCenterSettings() (directory.SecurityCenterSettings, bool, error) {
	return directory.DefaultSecurityCenterSettings(), true, nil
}

func (f *fakeSecCenterDir) GetUserSecurityEmailAlerts(string) (bool, error) {
	return f.emailAlerts, nil
}

func (f *fakeSecCenterDir) SetUserSecurityEmailAlerts(_ string, enabled bool) error {
	f.emailAlerts = enabled
	return nil
}

func (f *fakeSecCenterDir) GetUserSecurityCounts(string, int64) (directory.SecurityAccessCounts, error) {
	return f.counts, nil
}

func (f *fakeSecCenterDir) ListLoginHistory(fl directory.LoginHistoryFilter) ([]directory.LoginEvent, error) {
	out := []directory.LoginEvent{}
	for _, ev := range f.events {
		if fl.Email != "" && !strings.EqualFold(ev.Email, fl.Email) {
			continue
		}
		if fl.AlertsOnly && !ev.IsNewDevice && !ev.IsSuspicious {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

func (f *fakeSecCenterDir) DismissLoginAlerts(_ string, id int64) (int64, error) {
	f.lastDismiss = id
	return 1, nil
}

func (f *fakeSecCenterDir) RevokeAllUserAccess(_ string, keepJTI string) (directory.RevokeAllSummary, error) {
	f.lastKeepJTI = keepJTI
	return directory.RevokeAllSummary{WebmailSessions: 2, AdminSessions: 1, OAuthGrants: 1, AppPasswords: 1, UserMCPTokens: 1}, nil
}

func secCenterReq(method, path, body string, cookie *http.Cookie) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return req
}

func TestSecurityCenterEndpointsAndIsolation(t *testing.T) {
	mbox := t.TempDir()
	fd := &fakeSecCenterDir{
		mbox:        mbox,
		emailAlerts: true,
		counts:      directory.SecurityAccessCounts{WebmailSessions: 3, AdminSessions: 1, OAuthGrants: 1, AppPasswords: 1, UserMCPTokens: 1},
		events: []directory.LoginEvent{
			{ID: 1, Email: "alice@hermex.test", Protocol: "webmail", Outcome: "success", ClientIP: "198.51.100.1", IsNewDevice: true},
			{ID: 2, Email: "bob@hermex.test", Protocol: "imap", Outcome: "success", ClientIP: "203.0.113.9", IsNewDevice: true},
		},
	}
	secret := []byte("test-secret-0123456789abcdef")
	srv := NewServer(fd, directory.StaticAccounts{}, nil, "mail.hermex.test", secret, "", false)
	h := srv.Handler()

	unauth := httptest.NewRecorder()
	h.ServeHTTP(unauth, secCenterReq(http.MethodGet, "/api/v1/account/security", "", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", unauth.Code)
	}

	tok, err := mintToken(secret, sessionClaims{Email: "alice@hermex.test", Mailbox: mbox, Jti: "wm-cur", Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: sessionCookie, Value: tok}
	assertSecurityCenterFlows(t, h, fd, cookie)
}

func assertSecurityCenterFlows(t *testing.T, h http.Handler, fd *fakeSecCenterDir, cookie *http.Cookie) {
	t.Helper()
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, secCenterReq(http.MethodGet, "/api/v1/account/security", "", cookie))
	if getRec.Code != http.StatusOK || strings.Contains(getRec.Body.String(), "bob@hermex.test") {
		t.Fatalf("GET security = %d body=%s", getRec.Code, getRec.Body.String())
	}

	prefRec := httptest.NewRecorder()
	h.ServeHTTP(prefRec, secCenterReq(http.MethodPut, "/api/v1/account/security/prefs", `{"email_alerts":false}`, cookie))
	if prefRec.Code != http.StatusOK || fd.emailAlerts {
		t.Fatalf("PUT prefs = %d emailAlerts=%v", prefRec.Code, fd.emailAlerts)
	}

	badDisRec := httptest.NewRecorder()
	h.ServeHTTP(badDisRec, secCenterReq(http.MethodPost, "/api/v1/account/security/alerts/dismiss", `{"id":-1}`, cookie))
	if badDisRec.Code != http.StatusBadRequest {
		t.Fatalf("negative dismiss id = %d, want 400", badDisRec.Code)
	}
	assertSecurityCenterRevoke(t, h, fd, cookie)
}

func assertSecurityCenterRevoke(t *testing.T, h http.Handler, fd *fakeSecCenterDir, cookie *http.Cookie) {
	t.Helper()
	revKeepRec := httptest.NewRecorder()
	h.ServeHTTP(revKeepRec, secCenterReq(http.MethodPost, "/api/v1/account/security/revoke-all", `{"keep_current":true}`, cookie))
	if revKeepRec.Code != http.StatusOK || fd.lastKeepJTI != "wm-cur" {
		t.Fatalf("revoke keep_current = %d keepJTI=%q", revKeepRec.Code, fd.lastKeepJTI)
	}

	revAllRec := httptest.NewRecorder()
	h.ServeHTTP(revAllRec, secCenterReq(http.MethodPost, "/api/v1/account/security/revoke-all", `{"keep_current":false}`, cookie))
	var body struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(revAllRec.Body.Bytes(), &body); err != nil || !body.OK || fd.lastKeepJTI != "" {
		t.Fatalf("revoke all failed: code=%d keepJTI=%q err=%v", revAllRec.Code, fd.lastKeepJTI, err)
	}
}
