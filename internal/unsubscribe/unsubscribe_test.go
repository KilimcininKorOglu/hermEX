package unsubscribe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseHeadersRFC8058StrictDKIM(t *testing.T) {
	raw := strings.Join([]string{
		"From: news@brand.example",
		"List-Id: Weekly Digest <weekly.brand.example>",
		"List-Unsubscribe: (leave list) <mailto:leave@brand.example?subject=unsub&body=please>, <https://brand.example/unsub?t=abc123>",
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
		"Authentication-Results: mail.hermex.test; spf=pass; dkim=pass header.d=brand.example; dmarc=pass",
		"DKIM-Signature: v=1; a=rsa-sha256; d=brand.example; s=s1; h=from:subject:list-unsubscribe:list-unsubscribe-post; b=sig",
	}, "\r\n")

	got := ParseHeaders(raw, "mail.hermex.test")
	assertParsedBasics(t, got)
	if !got.DKIMVerified || got.DKIMDomain != "brand.example" {
		t.Fatalf("expected verified DKIM for brand.example, got verified=%v domain=%q", got.DKIMVerified, got.DKIMDomain)
	}
	if method := got.EffectiveMethod(true, true, true); method != MethodOneClick {
		t.Fatalf("EffectiveMethod = %q, want %q", method, MethodOneClick)
	}
}

func assertParsedBasics(t *testing.T, got ParsedHeaders) {
	t.Helper()
	if !got.HasListUnsubscribe || !got.OneClickCapable() {
		t.Fatalf("expected one-click capable headers, got %+v", got)
	}
	if got.ListID != "weekly.brand.example" || got.ListName != "Weekly Digest" {
		t.Fatalf("unexpected list id/name: %q / %q", got.ListID, got.ListName)
	}
	if got.HTTPSURL != "https://brand.example/unsub?t=abc123" {
		t.Fatalf("HTTPSURL = %q", got.HTTPSURL)
	}
	if got.Mailto == nil || got.Mailto.To != "leave@brand.example" || got.Mailto.Subject != "unsub" || got.Mailto.Body != "please" {
		t.Fatalf("unexpected mailto target: %+v", got.Mailto)
	}
}

func TestParseHeadersForgedAuthResultsAndMissingHTag(t *testing.T) {
	forged := strings.Join([]string{
		"List-Unsubscribe: <https://brand.example/u>, <mailto:off@brand.example>",
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
		"Authentication-Results: evil.attacker; dkim=pass header.d=brand.example",
		"DKIM-Signature: v=1; d=brand.example; h=from:list-unsubscribe:list-unsubscribe-post; b=sig",
	}, "\r\n")
	pForged := ParseHeaders(forged, "mail.hermex.test")
	if pForged.DKIMVerified {
		t.Fatal("forged Authentication-Results must not verify DKIM")
	}
	if got := pForged.EffectiveMethod(true, true, true); got != MethodMailto {
		t.Fatalf("forged method = %q, want %q fallback", got, MethodMailto)
	}
	if got := pForged.EffectiveMethod(true, true, false); got != MethodOneClick {
		t.Fatalf("requireDKIM=false method = %q, want %q", got, MethodOneClick)
	}

	missingPost := strings.Join([]string{
		"List-Unsubscribe: <https://brand.example/u>",
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click",
		"Authentication-Results: mail.hermex.test; dkim=pass header.d=brand.example",
		"DKIM-Signature: v=1; d=brand.example; h=from:list-unsubscribe; b=sig",
	}, "\r\n")
	pMissing := ParseHeaders(missingPost, "mail.hermex.test")
	if pMissing.DKIMVerified {
		t.Fatal("DKIM-Signature omitting list-unsubscribe-post must not verify one-click")
	}
	if got := pMissing.EffectiveMethod(true, true, true); got != MethodHTTPLink {
		t.Fatalf("missing h= tag method = %q, want %q fallback", got, MethodHTTPLink)
	}
}

func TestParseHeadersHostileInputsAndRFC2369Rules(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "missing angle brackets ignored",
			raw:  "List-Unsubscribe: https://evil.example/unsub",
			want: false,
		},
		{
			name: "malformed subitem stops parsing remainder",
			raw:  "List-Unsubscribe: bad, <https://brand.example/unsub>",
			want: false,
		},
		{
			name: "javascript and data schemes rejected",
			raw:  "List-Unsubscribe: <javascript:alert(1)>, <data:text/html,x>",
			want: false,
		},
		{
			name: "mailto CRLF injection rejected",
			raw:  "List-Unsubscribe: <mailto:leave@brand.example?subject=hi%0d%0aBcc:victim@x.test>",
			want: false,
		},
		{
			name: "mailto multiple recipients rejected",
			raw:  "List-Unsubscribe: <mailto:a@brand.example,b@brand.example>",
			want: false,
		},
		{
			name: "nested comment and bracket whitespace handled",
			raw:  "List-Unsubscribe: (outer (inner \\) note)) <https://brand.example/\r\n unsub>",
			want: true,
		},
	}
	for i := range cases {
		tc := cases[i]
		t.Run(tc.name, func(t *testing.T) {
			got := ParseHeaders(tc.raw, "mail.hermex.test")
			if got.HasListUnsubscribe != tc.want {
				t.Fatalf("HasListUnsubscribe = %v, want %v (%+v)", got.HasListUnsubscribe, tc.want, got)
			}
		})
	}
}

func TestSubscriptionKeyAndHTTPOnlyFallback(t *testing.T) {
	if got := SubscriptionKey("News.Example", "a@b.test"); got != "list:news.example" {
		t.Fatalf("SubscriptionKey(list) = %q", got)
	}
	if got := SubscriptionKey("", "News@Example.COM"); got != "sender:news@example.com" {
		t.Fatalf("SubscriptionKey(sender) = %q", got)
	}
	raw := "List-Unsubscribe: <http://legacy.example/unsub>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click"
	p := ParseHeaders(raw, "mail.hermex.test")
	if p.OneClickCapable() {
		t.Fatal("plaintext http URI must never qualify for RFC 8058 one-click POST")
	}
	if got := p.EffectiveMethod(true, true, true); got != MethodHTTPLink {
		t.Fatalf("EffectiveMethod = %q, want %q", got, MethodHTTPLink)
	}
}

func TestOneClickPostContractAndSSRFGuard(t *testing.T) {
	var gotMethod, gotCT, gotBody, gotCookie, gotAuth, gotRef string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotCT = r.Header.Get("Content-Type")
		gotCookie = r.Header.Get("Cookie")
		gotAuth = r.Header.Get("Authorization")
		gotRef = r.Header.Get("Referer")
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	// Strict mode blocks plaintext loopback URLs.
	if status, err := OneClickPost(context.Background(), nil, ts.URL, false); err == nil {
		t.Fatalf("expected SSRF rejection for loopback URL, got status %d", status)
	}

	// Internal test mode verifies exact RFC 8058 POST wire format.
	status, err := OneClickPost(context.Background(), NewClient(5, true), ts.URL+"/unsub?k=1", true)
	if err != nil || status != http.StatusOK {
		t.Fatalf("OneClickPost = (%d, %v), want (200, nil)", status, err)
	}
	assertOneClickWire(t, gotMethod, gotCT, gotBody, gotCookie, gotAuth, gotRef)
}

func assertOneClickWire(t *testing.T, method, ct, body, cookie, auth, ref string) {
	t.Helper()
	if method != http.MethodPost {
		t.Fatalf("method = %q, want POST", method)
	}
	if ct != "application/x-www-form-urlencoded" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if body != "List-Unsubscribe=One-Click" {
		t.Fatalf("body = %q", body)
	}
	if cookie != "" || auth != "" || ref != "" {
		t.Fatalf("unexpected context headers cookie=%q auth=%q referer=%q", cookie, auth, ref)
	}
}

func TestOneClickPostRejectsRedirectAndNon2xx(t *testing.T) {
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.org/final", http.StatusFound)
	}))
	defer redir.Close()
	if status, err := OneClickPost(context.Background(), NewClient(5, true), redir.URL, true); err == nil {
		t.Fatalf("expected redirect refusal, got status %d", status)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	if status, err := OneClickPost(context.Background(), NewClient(5, true), failSrv.URL, true); err == nil || status != http.StatusInternalServerError {
		t.Fatalf("expected (500, err), got (%d, %v)", status, err)
	}
}
