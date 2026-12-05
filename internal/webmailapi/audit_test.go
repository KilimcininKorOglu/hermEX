package webmailapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type auditCapturingAccounts struct {
	directory.StaticAccounts
	events []directory.AuditEvent
}

func (a *auditCapturingAccounts) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
	a.events = append(a.events, ev)
	return int64(len(a.events)), nil
}

func (a *auditCapturingAccounts) DomainScope(domain string) (int64, int64, bool, error) {
	if strings.EqualFold(domain, "hermex.test") {
		return 7, 3, true, nil
	}
	return 0, 0, false, nil
}

func (a *auditCapturingAccounts) SharedMailboxes(user string) ([]directory.SharedMailbox, error) {
	if strings.EqualFold(user, "bob@hermex.test") {
		return []directory.SharedMailbox{{Address: "alice@hermex.test", StorePath: a.StaticAccounts["alice@hermex.test"].MailboxPath}}, nil
	}
	return nil, nil
}

func seedAuditMailboxes(t *testing.T) (aliceDir, bobDir string) {
	t.Helper()
	aliceDir = t.TempDir()
	bobDir = t.TempDir()
	st, err := objectstore.Open(aliceDir)
	if err != nil {
		t.Fatal(err)
	}
	setters := []func([]string) error{st.SetDelegates, st.SetSendAs}
	for idx := range setters {
		if err := setters[idx]([]string{"bob@hermex.test"}); err != nil {
			mustClose(t, st)
			t.Fatal(err)
		}
	}
	if err := st.SetDelegateFolderRights("bob@hermex.test", 0x0403); err != nil {
		mustClose(t, st)
		t.Fatal(err)
	}
	mustClose(t, st)
	return aliceDir, bobDir
}

func TestWebmailSharedAndSendAsAudit(t *testing.T) {
	aliceDir, bobDir := seedAuditMailboxes(t)
	accs := &auditCapturingAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {Password: "pw", MailboxPath: aliceDir},
			"bob@hermex.test":   {Password: "pw", MailboxPath: bobDir},
			"carol@hermex.test": {Password: "pw", MailboxPath: t.TempDir()},
		},
	}
	srv := NewServer(accs, accs, nil, "mail.hermex.test", []byte("01234567890123456789012345678901"), "", false)
	bobLogin := loginWithServer(t, srv, accs, "bob@hermex.test")

	r := bobLogin(http.MethodGet, "/api/v1/mail/Inbox?owner=alice@hermex.test", "")
	if r.Code != http.StatusOK {
		t.Fatalf("shared folders status = %d: %s", r.Code, r.Body.String())
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/mail/send", nil)
	req.RemoteAddr = "198.51.100.55:1234"
	claims := sessionClaims{Email: "bob@hermex.test", Jti: "wm-jti-9"}
	repr, snd, ok := srv.resolveSenderAudit(req, claims, "alice@hermex.test")
	if !ok || repr != "alice@hermex.test" || snd != "alice@hermex.test" {
		t.Fatalf("resolveSenderAudit allowed failed: ok=%v repr=%s snd=%s", ok, repr, snd)
	}
	if rRepr, rSnd, deniedOK := srv.resolveSenderAudit(req, claims, "carol@hermex.test"); deniedOK || rRepr != "" || rSnd != "" {
		t.Fatalf("expected carol send-as denial")
	}

	assertWebmailAuditAction(t, accs.events, "mailbox.delegate_read", directory.AuditOutcomeSuccess, "alice@hermex.test")
	assertWebmailAuditAction(t, accs.events, "mailbox.send_as", directory.AuditOutcomeSuccess, "alice@hermex.test")
	assertWebmailAuditAction(t, accs.events, "mailbox.send_as", directory.AuditOutcomeDenied, "carol@hermex.test")
}

func loginWithServer(t *testing.T, srv *Server, accounts directory.Accounts, email string) requestFunc {
	t.Helper()
	if srv == nil || accounts == nil {
		t.Fatal("nil server or accounts")
	}
	h := srv.Handler()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"`+email+`","password":"pw"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	return func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		for idx := range cookies {
			r.AddCookie(cookies[idx])
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		return out
	}
}

func assertWebmailAuditAction(t *testing.T, events []directory.AuditEvent, action, outcome, target string) {
	t.Helper()
	for idx := range events {
		ev := events[idx]
		if ev.Source == directory.AuditSourceWebmail && ev.Action == action && ev.Outcome == outcome && ev.Target == target && ev.DomainID == 7 {
			return
		}
	}
	t.Fatalf("missing webmail audit (%s, %s, %s) in %+v", action, outcome, target, events)
}
