package mailprivacy

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func makeTestPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func TestRewriteHTMLBlocksTrackersStripsParamsAndProxies(t *testing.T) {
	raw := `<div background="https://track.mailgun.net/bg.png" style="background-image:url('https://cdn.brand.example/hero.png?utm_source=news&id=7')">` +
		`<img src="https://cdn.brand.example/logo.png?utm_medium=email&size=lg">` +
		`<img src="https://open.sendgrid.net/wf/open?upn=abc">` +
		`<img src="https://brand.example/img.png" width="1" height="1">` +
		`<img src="https://brand.example/hide.png" style="display:none">` +
		`<img src="https://allowed.sendgrid.net/ok.png">` +
		`<img src="cid:inline1">` +
		`<a href="https://shop.example/item?sku=42&utm_campaign=fall&fbclid=xyz#top">Buy</a></div>`

	out, rep := RewriteHTML(raw, Options{
		ProxyEnabled:        true,
		BlockTrackers:       true,
		StripTrackingParams: true,
		Matcher:             NewDomainMatcher([]string{"allowed.sendgrid.net"}, []string{"blocked.example"}),
		ProxyURL: func(target string) string {
			return "/api/v1/privacy/image-proxy?t=" + strings.ReplaceAll(target, "&", "%26")
		},
	})
	assertRewriteCounts(t, rep)
	assertRewriteHTMLContent(t, out)
}

func assertRewriteCounts(t *testing.T, rep Report) {
	t.Helper()
	if rep.BlockedTrackers != 4 {
		t.Fatalf("BlockedTrackers = %d, want 4 (%+v)", rep.BlockedTrackers, rep.Trackers)
	}
	if rep.ProxiedImages != 3 {
		t.Fatalf("ProxiedImages = %d, want 3", rep.ProxiedImages)
	}
	if rep.StrippedParams != 4 || rep.CleanedLinks != 1 {
		t.Fatalf("StrippedParams=%d CleanedLinks=%d, want 4/1", rep.StrippedParams, rep.CleanedLinks)
	}
}

func assertRewriteHTMLContent(t *testing.T, out string) {
	t.Helper()
	for _, forbidden := range []string{"open.sendgrid.net", "brand.example/img.png", "brand.example/hide.png", "track.mailgun.net", "utm_source", "utm_medium", "utm_campaign", "fbclid"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("rewritten HTML still contains %q:\n%s", forbidden, out)
		}
	}
	for _, required := range []string{"cid:inline1", "/api/v1/privacy/image-proxy?t=", "sku=42", "#top", "size=lg", "id=7"} {
		if !strings.Contains(out, required) {
			t.Fatalf("rewritten HTML missing %q:\n%s", required, out)
		}
	}
}

func TestProxyTokenRoundTripAndRejections(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Unix(1700000000, 0)
	tok, err := SignProxyToken(secret, "Alice@Example.com", "https://cdn.example/a.png", time.Minute, now)
	if err != nil {
		t.Fatalf("SignProxyToken: %v", err)
	}
	got, err := VerifyProxyToken(secret, tok, "alice@example.com", now.Add(30*time.Second))
	if err != nil || got != "https://cdn.example/a.png" {
		t.Fatalf("VerifyProxyToken = (%q, %v)", got, err)
	}
	if _, err := VerifyProxyToken(secret, tok, "bob@example.com", now.Add(10*time.Second)); err == nil {
		t.Fatal("expected user mismatch rejection")
	}
	if _, err := VerifyProxyToken(secret, tok, "alice@example.com", now.Add(2*time.Minute)); err == nil {
		t.Fatal("expected expired token rejection")
	}
	if _, err := VerifyProxyToken(secret, tok+"x", "alice@example.com", now); err == nil {
		t.Fatal("expected tampered signature rejection")
	}
}

func TestFetchImageSecurity1x1AndCache(t *testing.T) {
	png1 := makeTestPNG(t, 1, 1)
	png2 := makeTestPNG(t, 2, 2)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/dot.png":
			w.Header().Set("Content-Type", "image/png")
			writeTestBytes(t, w, png1)
		case "/ok.png":
			w.Header().Set("Content-Type", "image/png")
			writeTestBytes(t, w, png2)
		case "/evil.svg":
			w.Header().Set("Content-Type", "image/svg+xml")
			writeTestBytes(t, w, []byte("<svg><script>alert(1)</script></svg>"))
		case "/big.png":
			w.Header().Set("Content-Type", "image/png")
			writeTestBytes(t, w, bytes.Repeat([]byte("A"), 200))
		}
	}))
	defer srv.Close()

	// Strict mode blocks loopback SSRF target.
	if _, err := FetchImage(context.Background(), nil, nil, srv.URL+"/ok.png", ProxyConfig{}); err == nil {
		t.Fatal("expected SSRF loopback rejection")
	}
	assertFetchCases(t, srv.URL, &hits)
}

func assertFetchCases(t *testing.T, baseURL string, hits *int) {
	t.Helper()
	cache := NewProxyCache(16, 1<<20)
	cfg := ProxyConfig{MaxImageBytes: 1024, TimeoutSec: 5, CacheTTLSec: 60, AllowInternal: true, Block1x1Pixel: true}
	if _, err := FetchImage(context.Background(), nil, cache, baseURL+"/dot.png", cfg); !errors.Is(err, ErrTrackingPixel) {
		t.Fatalf("1x1 PNG err = %v, want ErrTrackingPixel", err)
	}
	if _, err := FetchImage(context.Background(), nil, cache, baseURL+"/evil.svg", cfg); !errors.Is(err, ErrUnsupportedMediaType) {
		t.Fatalf("SVG err = %v, want ErrUnsupportedMediaType", err)
	}
	smallCfg := cfg
	smallCfg.MaxImageBytes = 50
	if _, err := FetchImage(context.Background(), nil, cache, baseURL+"/big.png", smallCfg); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized err = %v, want ErrTooLarge", err)
	}
	before := *hits
	res1, err := FetchImage(context.Background(), nil, cache, baseURL+"/ok.png", cfg)
	if err != nil || res1.ContentType != "image/png" {
		t.Fatalf("ok.png fetch = (%+v, %v)", res1.ContentType, err)
	}
	if _, err := FetchImage(context.Background(), nil, cache, baseURL+"/ok.png", cfg); err != nil {
		t.Fatalf("cached ok.png fetch: %v", err)
	}
	if *hits != before+1 {
		t.Fatalf("expected 1 upstream hit due to cache, got %d", *hits-before)
	}
}

func writeTestBytes(t *testing.T, w http.ResponseWriter, data []byte) {
	t.Helper()
	if _, err := w.Write(data); err != nil {
		t.Errorf("write test response: %v", err)
	}
}
