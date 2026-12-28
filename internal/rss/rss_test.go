package rss

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseRSS2RDFAndAtom(t *testing.T) {
	assertParseRSS2(t)
	assertParseRDF(t)
	assertParseAtom(t)
}

func assertParseRSS2(t *testing.T) {
	t.Helper()
	rss2 := `<?xml version="1.0"?><rss version="2.0"><channel><title>Tech News</title><link>https://news.example</link><item><guid>g1</guid><title>Release 1.0</title><link>https://news.example/r1</link><description><![CDATA[<p>Hello</p>]]></description><pubDate>Mon, 28 Dec 2026 10:00:00 +0000</pubDate></item></channel></rss>`
	f2, err := Parse([]byte(rss2))
	if err != nil || f2.Title != "Tech News" || len(f2.Items) != 1 || f2.Items[0].Link != "https://news.example/r1" {
		t.Fatalf("RSS2 parse failed: (%+v, %v)", f2, err)
	}
}

func assertParseRDF(t *testing.T) {
	t.Helper()
	rdf := `<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/"><channel><title>RDF Feed</title><link>https://rdf.example</link></channel><item rdf:about="https://rdf.example/1"><title>Advisory</title><link>javascript:alert(1)</link><description>Patch now</description></item></rdf:RDF>`
	fr, err := Parse([]byte(rdf))
	if err != nil || fr.Title != "RDF Feed" || len(fr.Items) != 1 || fr.Items[0].Link != "" {
		t.Fatalf("RDF parse failed or kept unsafe link: (%+v, %v)", fr, err)
	}
}

func assertParseAtom(t *testing.T) {
	t.Helper()
	atom := `<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Atom Feed</title><link href="https://atom.example/"/><entry><id>tag:1</id><title>Note</title><link rel="alternate" href="https://atom.example/p1"/><author><name>Alice</name></author><updated>2026-12-28T12:00:00Z</updated><content>Body text</content></entry></feed>`
	fa, err := Parse([]byte(atom))
	if err != nil || fa.Title != "Atom Feed" || len(fa.Items) != 1 || fa.Items[0].Author != "Alice" {
		t.Fatalf("Atom parse failed: (%+v, %v)", fa, err)
	}
}

func TestParseRejectsEntityAndStripsHeaderCRLF(t *testing.T) {
	bomb := `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><rss><channel></channel></rss>`
	if _, err := Parse([]byte(bomb)); err == nil {
		t.Fatal("expected error for DTD ENTITY declaration")
	}
	raw := string(BuildMIME("Feed\r\nBcc: evil@test", "https://example.org/rss", Entry{
		Key:       strings.Repeat("a", 64),
		Title:     "Hello\r\nX-Injected: 1",
		Link:      "https://example.org/item",
		Content:   "<p>Safe</p>",
		Published: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
	}))
	if strings.Contains(raw, "\r\nBcc:") || strings.Contains(raw, "\r\nX-Injected:") {
		t.Fatalf("CRLF header injection survived: %s", raw)
	}
}

func TestFetchSSRFAndConditionalGet(t *testing.T) {
	assertFetchRejectsSSRF(t)
	srv := newConditionalRSSServer(t)
	defer srv.Close()

	res, err := Fetch(context.Background(), srv.URL, FetchOptions{AllowInternal: true, Client: srv.Client(), MaxBytes: 4096})
	if err != nil || len(res.Feed.Items) != 1 || res.ETag != `"v1"` {
		t.Fatalf("initial fetch = (%+v, %v)", res, err)
	}
	notMod, err := Fetch(context.Background(), srv.URL, FetchOptions{AllowInternal: true, Client: srv.Client(), ETag: `"v1"`})
	if err != nil || !notMod.NotModified {
		t.Fatalf("expected 304 NotModified, got (%+v, %v)", notMod, err)
	}
	if _, err := Fetch(context.Background(), srv.URL, FetchOptions{AllowInternal: true, Client: srv.Client(), MaxBytes: 10}); err == nil {
		t.Fatal("expected max-size rejection")
	}
}

func assertFetchRejectsSSRF(t *testing.T) {
	t.Helper()
	for _, bad := range []string{"http://127.0.0.1/rss", "https://169.254.169.254/latest", "file:///etc/passwd", "https://localhost/feed"} {
		if _, err := Fetch(context.Background(), bad, FetchOptions{AllowInternal: false}); err == nil {
			t.Fatalf("expected SSRF refusal for %s", bad)
		}
	}
}

func newConditionalRSSServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, err := w.Write([]byte(`<?xml version="1.0"?><rss version="2.0"><channel><title>Live</title><item><guid>1</guid><title>One</title></item></channel></rss>`))
		if err != nil {
			t.Errorf("write feed: %v", err)
		}
	}))
}
