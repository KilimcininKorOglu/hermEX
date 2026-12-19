package webmailapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/unsubscribe"
)

type subFakeAuth struct {
	policy directory.UnsubscribeSettings
	hasPol bool
	rules  [][3]string
}

func (f *subFakeAuth) Authenticate(string, string) (string, bool) { return "/tmp", true }

func (f *subFakeAuth) GetUnsubscribeSettings() (directory.UnsubscribeSettings, bool, error) {
	return f.policy, f.hasPol, nil
}

func (f *subFakeAuth) ListRecipientRules(string) ([]directory.RecipientRule, error) {
	var out []directory.RecipientRule
	for i := range f.rules {
		out = append(out, directory.RecipientRule{Pattern: f.rules[i][1], Action: f.rules[i][2]})
	}
	return out, nil
}

func (f *subFakeAuth) SetRecipientRule(user, pattern, action string) error {
	f.rules = append(f.rules, [3]string{user, pattern, action})
	return nil
}

func (f *subFakeAuth) DeleteRecipientRule(string, string) (bool, error) { return true, nil }

func setupSubscriptionTestServer(t *testing.T, policy directory.UnsubscribeSettings) (*Server, *subFakeAuth, string, func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	aliceDir := freshMailbox(t)
	auth := &subFakeAuth{policy: policy, hasPol: true}
	srv := NewServer(auth, nil, nil, "mail.hermex.test", []byte("sub-test-secret-0123456789"), "", false)
	srv.unsubAllowInternal = true
	tok := mustMintSessionToken(t, srv, "alice@hermex.test", aliceDir)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	return srv, auth, aliceDir, do
}

func mustMintSessionToken(t *testing.T, srv *Server, email, mbox string) string {
	t.Helper()
	tok, err := mintToken(srv.secret, sessionClaims{
		Email:   email,
		Mailbox: mbox,
		Jti:     "jti-sub-test",
		Exp:     time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("mintToken: %v", err)
	}
	return tok
}

func seedNewsletterMail(t *testing.T, dir string, raw string, when time.Time) uint32 {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer closeStore(st)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), when, 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	return info.UID
}

func TestSubscriptionsListAndOneClickFlow(t *testing.T) {
	var hitBody string
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read POST body: %v", err)
		}
		hitBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer remote.Close()

	// Note: HTTPS required by parser, so rewrite via custom RoundTripper redirecting only transport.
	pol := directory.DefaultUnsubscribeSettings()
	pol.AllowInternalHTTP = true
	srv, auth, aliceDir, do := setupSubscriptionTestServer(t, pol)
	srv.unsubHTTP = rewriteToTestServerClient(remote.URL)

	base := time.Now().Add(-14 * 24 * time.Hour)
	for i := 0; i < 2; i++ {
		raw := strings.Join([]string{
			"From: Weekly News <news@brand.example>",
			"Subject: Digest #" + string(rune('1'+i)),
			"List-Id: Weekly News <weekly.brand.example>",
			"List-Unsubscribe: <https://brand.example/unsub?tok=opaque>",
			"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
			"Authentication-Results: mail.hermex.test; spf=pass; dkim=pass header.d=brand.example; dmarc=pass",
			"DKIM-Signature: v=1; d=brand.example; h=from:list-unsubscribe:list-unsubscribe-post; b=sig",
			"",
			"newsletter body",
		}, "\r\n")
		seedNewsletterMail(t, aliceDir, raw, base.Add(time.Duration(i*7*24)*time.Hour))
	}

	rec := do(http.MethodGet, "/api/v1/subscriptions", "")
	assertSingleOneClickSubscription(t, rec)

	unsubRec := do(http.MethodPost, "/api/v1/subscriptions/unsubscribe",
		`{"key":"list:weekly.brand.example","archiveExisting":true,"blockSender":true}`)
	if unsubRec.Code != http.StatusOK {
		t.Fatalf("POST unsubscribe = %d %s", unsubRec.Code, unsubRec.Body.String())
	}
	if hitBody != "List-Unsubscribe=One-Click" {
		t.Fatalf("remote POST body = %q", hitBody)
	}
	if len(auth.rules) != 1 || auth.rules[0][2] != directory.SenderBlock {
		t.Fatalf("expected sender block rule, got %+v", auth.rules)
	}
	assertArchiveCount(t, aliceDir, 2)
}

func assertSingleOneClickSubscription(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /subscriptions status = %d body = %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Items []subscriptionItemJSON `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Items) != 1 || list.Items[0].MessageCount != 2 || !list.Items[0].OneClickAvailable {
		t.Fatalf("unexpected items: %+v", list.Items)
	}
}

type rewriteTransport struct {
	target string
}

func (rt rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = "http"
	clone.URL.Host = strings.TrimPrefix(rt.target, "http://")
	return http.DefaultTransport.RoundTrip(clone)
}

func rewriteToTestServerClient(target string) *http.Client {
	return &http.Client{Transport: rewriteTransport{target: target}, Timeout: 5 * time.Second}
}

func assertArchiveCount(t *testing.T, dir string, want int) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer closeStore(st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDArchive))
	if err != nil {
		t.Fatalf("ListMessages archive: %v", err)
	}
	if len(msgs) != want {
		t.Fatalf("archive count = %d, want %d", len(msgs), want)
	}
}

func TestSubscriptionsRejectDisabledForgedAndUnauthorized(t *testing.T) {
	pol := directory.DefaultUnsubscribeSettings()
	pol.Enabled = false
	srv, auth, aliceDir, do := setupSubscriptionTestServer(t, pol)
	if auth == nil {
		t.Fatal("missing fake auth")
	}

	unauthReq := httptest.NewRequest(http.MethodGet, "/api/v1/subscriptions", nil)
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", unauthRec.Code)
	}

	idorRec := do(http.MethodGet, "/api/v1/subscriptions?owner=bob@hermex.test", "")
	if idorRec.Code != http.StatusForbidden {
		t.Fatalf("IDOR status = %d, want 403", idorRec.Code)
	}

	disRec := do(http.MethodPost, "/api/v1/subscriptions/unsubscribe", `{"key":"sender:x@y.test"}`)
	if disRec.Code != http.StatusForbidden {
		t.Fatalf("disabled policy status = %d, want 403", disRec.Code)
	}

	pol.Enabled = true
	srv.auth = &subFakeAuth{policy: pol, hasPol: true}
	raw := "From: promo@shop.example\r\nSubject: Sale\r\nList-Unsubscribe: <https://shop.example/u>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\nhi"
	uid := seedNewsletterMail(t, aliceDir, raw, time.Now())

	assertStrictDKIMDetailFallback(t, do, uid)
	assertBulkDeleteValidation(t, do)
}

func assertStrictDKIMDetailFallback(t *testing.T, do func(string, string, string) *httptest.ResponseRecorder, uid uint32) {
	t.Helper()
	detailRec := do(http.MethodGet, "/api/v1/mail/message?id="+messageID("inbox", uid), "")
	if detailRec.Code != http.StatusOK {
		t.Fatalf("GET detail = %d %s", detailRec.Code, detailRec.Body.String())
	}
	var detail struct {
		Unsubscribe *mailUnsubscribeJSON `json:"unsubscribe"`
	}
	if err := json.Unmarshal(detailRec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.Unsubscribe == nil || detail.Unsubscribe.Method != unsubscribe.MethodHTTPLink || detail.Unsubscribe.OneClickAvailable {
		t.Fatalf("expected strict DKIM fallback to http_link, got %+v", detail.Unsubscribe)
	}
}

func assertBulkDeleteValidation(t *testing.T, do func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	badBulk := do(http.MethodPost, "/api/v1/subscriptions/bulk-action", `{"keys":["sender:promo@shop.example"],"action":"nuke"}`)
	if badBulk.Code != http.StatusBadRequest {
		t.Fatalf("bad bulk action = %d, want 400", badBulk.Code)
	}
	okBulk := do(http.MethodPost, "/api/v1/subscriptions/bulk-action", `{"keys":["sender:promo@shop.example"],"action":"delete"}`)
	if okBulk.Code != http.StatusOK {
		t.Fatalf("bulk delete = %d %s", okBulk.Code, okBulk.Body.String())
	}
}
