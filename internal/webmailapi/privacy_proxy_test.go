package webmailapi

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mailprivacy"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type privacyFakeAuth struct {
	policy directory.PrivacyProxySettings
	hasPol bool
}

func (f *privacyFakeAuth) Authenticate(string, string) (string, bool) { return "/tmp", true }

func (f *privacyFakeAuth) GetPrivacyProxySettings() (directory.PrivacyProxySettings, bool, error) {
	return f.policy, f.hasPol, nil
}

func makeAPITestPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 25, G: 100, B: 200, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func setupPrivacyProxyTest(t *testing.T, pol directory.PrivacyProxySettings) (*Server, string, func(method, path, user string) *httptest.ResponseRecorder) {
	t.Helper()
	aliceDir := freshMailbox(t)
	auth := &privacyFakeAuth{policy: pol, hasPol: true}
	srv := NewServer(auth, nil, nil, "mail.hermex.test", []byte("privacy-proxy-secret-0123456789"), "", false)
	do := func(method, path, user string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		if user != "" {
			tok := mustMintSessionToken(t, srv, user, aliceDir)
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	return srv, aliceDir, do
}

func TestPrivacyProxyDetailRewriteAndEndpointSecurity(t *testing.T) {
	png1 := makeAPITestPNG(t, 1, 1)
	png4 := makeAPITestPNG(t, 4, 4)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dot.png":
			writePrivacyTestBytes(t, w, png1)
		case "/banner.png":
			writePrivacyTestBytes(t, w, png4)
		case "/page.html":
			writePrivacyTestBytes(t, w, []byte("<html><script>alert(1)</script></html>"))
		}
	}))
	defer remote.Close()

	pol := directory.DefaultPrivacyProxySettings()
	pol.AllowInternalHTTP = true
	srv, aliceDir, do := setupPrivacyProxyTest(t, pol)

	uid := seedPrivacyHTMLMail(t, aliceDir,
		`<img src="`+remote.URL+`/banner.png?utm_source=n">`+
			`<img src="https://open.sendgrid.net/wf/open?id=1">`+
			`<a href="https://brand.example/p?id=9&fbclid=abc">Link</a>`)

	detail := do(http.MethodGet, "/api/v1/mail/message?id="+messageID("inbox", uid), "alice@hermex.test")
	assertPrivacyDetail(t, detail)
	assertPrivacyEndpointChecks(t, srv, remote.URL, do)
}

func seedPrivacyHTMLMail(t *testing.T, dir, htmlBody string) uint32 {
	t.Helper()
	raw := "From: news@brand.example\r\nSubject: Privacy Test\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + htmlBody
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer closeStore(st)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Now(), 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	return info.UID
}

func assertPrivacyDetail(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET detail = %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Body    string           `json:"body"`
		Privacy *mailPrivacyJSON `json:"privacy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	assertPrivacySummary(t, out.Privacy)
	if strings.Contains(out.Body, "open.sendgrid.net") || strings.Contains(out.Body, "fbclid") || !strings.Contains(out.Body, "/api/v1/privacy/image-proxy?t=") {
		t.Fatalf("unexpected rewritten body: %s", out.Body)
	}
}

func assertPrivacySummary(t *testing.T, p *mailPrivacyJSON) {
	t.Helper()
	if p == nil || p.BlockedTrackers != 1 || p.ProxiedImages != 1 || p.StrippedParams != 2 || !p.AutoLoadProxied {
		t.Fatalf("unexpected privacy summary: %+v", p)
	}
}

func assertPrivacyEndpointChecks(t *testing.T, srv *Server, baseURL string, do func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	tokOK, err := mailprivacy.SignProxyToken(srv.secret, "alice@hermex.test", baseURL+"/banner.png", time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(http.MethodGet, "/api/v1/privacy/image-proxy?t="+tokOK, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/v1/privacy/image-proxy?t="+tokOK, "bob@hermex.test"); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-user token status = %d, want 403", rec.Code)
	}
	okRec := do(http.MethodGet, "/api/v1/privacy/image-proxy?t="+tokOK, "alice@hermex.test")
	if okRec.Code != http.StatusOK || okRec.Header().Get("Content-Type") != "image/png" || okRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("valid proxy fetch = (%d, %q)", okRec.Code, okRec.Header().Get("Content-Type"))
	}
	assertProxyBlockedAndUnsupported(t, srv, baseURL, do)
}

func assertProxyBlockedAndUnsupported(t *testing.T, srv *Server, baseURL string, do func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	tok1x1, err := mailprivacy.SignProxyToken(srv.secret, "alice@hermex.test", baseURL+"/dot.png", time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pxRec := do(http.MethodGet, "/api/v1/privacy/image-proxy?t="+tok1x1, "alice@hermex.test")
	if pxRec.Code != http.StatusNoContent || pxRec.Header().Get("X-Hermex-Tracker-Blocked") != "1" {
		t.Fatalf("1x1 pixel status = %d hdr=%q", pxRec.Code, pxRec.Header().Get("X-Hermex-Tracker-Blocked"))
	}
	tokHTML, err := mailprivacy.SignProxyToken(srv.secret, "alice@hermex.test", baseURL+"/page.html", time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	htmlRec := do(http.MethodGet, "/api/v1/privacy/image-proxy?t="+tokHTML, "alice@hermex.test")
	if htmlRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("HTML content status = %d, want 415", htmlRec.Code)
	}
}

func writePrivacyTestBytes(t *testing.T, w http.ResponseWriter, data []byte) {
	t.Helper()
	if _, err := w.Write(data); err != nil {
		t.Errorf("write bytes: %v", err)
	}
}
