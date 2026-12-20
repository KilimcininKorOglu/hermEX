package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestBackendSecurityHeadersAreNotDuplicated proves the front door leaves exactly
// one copy of each stamped header. The backend stamps its own (every daemon does,
// they share one listener base) and the proxy copies backend headers on top of
// whatever the front door already set, so both would reach the client. A header
// delivered twice is invalid, and a browser may ignore it outright, which turns
// two layers of the same defense into none.
func TestBackendSecurityHeadersAreNotDuplicated(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("Content-Type", "text/plain")
		if _, err := w.Write([]byte("ok")); err != nil {
			t.Errorf("write backend response: %v", err)
		}
	}))
	defer backend.Close()

	proxy, err := Handler([]Route{{Prefix: "/", Target: backend.URL}})
	if err != nil {
		t.Fatal(err)
	}
	// The front door's own stamp, the same one serve.New applies in production.
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		proxy.ServeHTTP(w, r)
	}))
	defer front.Close()

	resp, err := http.Get(front.URL + "/anything")
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)

	for _, name := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"} {
		if v := resp.Header.Values(name); len(v) != 1 {
			t.Errorf("%s arrived %d times (%v), want exactly one", name, len(v), v)
		}
	}
	// The backend's own headers are untouched, so stripping is surgical.
	if got := resp.Header.Get("Content-Type"); got != "text/plain" {
		t.Errorf("Content-Type = %q, want the backend's own", got)
	}
}

// TestForgedBackendSecurityHeadersAreStripped proves a backend returning
// weakened or duplicate security headers cannot alter the front door's stamped
// security policy.
func TestForgedBackendSecurityHeadersAreStripped(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("X-Content-Type-Options", "sniff")
		h.Add("X-Content-Type-Options", "bogus")
		h.Set("X-Frame-Options", "ALLOWALL")
		h.Set("Content-Security-Policy", "frame-ancestors *")
		h.Set("Content-Type", "text/plain")
		if _, err := w.Write([]byte("ok")); err != nil {
			t.Errorf("write backend response: %v", err)
		}
	}))
	defer backend.Close()

	proxy, err := Handler([]Route{{Prefix: "/", Target: backend.URL}})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		proxy.ServeHTTP(w, r)
	}))
	defer front.Close()

	resp, err := http.Get(front.URL + "/anything")
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)

	want := map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": "frame-ancestors 'none'",
	}
	for name, wantVal := range want {
		vals := resp.Header.Values(name)
		if len(vals) != 1 || vals[0] != wantVal {
			t.Errorf("%s = %v, want [%q]", name, vals, wantVal)
		}
	}
	if got := resp.Header.Get("Content-Type"); got != "text/plain" {
		t.Errorf("Content-Type = %q, want text/plain", got)
	}
}

func TestBackendStrictSandboxCSPIsPreservedOnce(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'")
		h.Set("X-Hermex-Internal-Strict-CSP", "frame-ancestors *")
		h.Set("Content-Type", "image/svg+xml")
		if _, err := w.Write([]byte("<svg/>")); err != nil {
			t.Errorf("write svg: %v", err)
		}
	}))
	defer backend.Close()

	proxy, err := Handler([]Route{{Prefix: "/", Target: backend.URL}})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		proxy.ServeHTTP(w, r)
	}))
	defer front.Close()

	resp, err := http.Get(front.URL + "/api/v1/branding/assets/domain/1/favicon")
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)

	vals := resp.Header.Values("Content-Security-Policy")
	want := "frame-ancestors 'none'; sandbox; default-src 'none'; style-src 'unsafe-inline'"
	if len(vals) != 1 || vals[0] != want {
		t.Fatalf("Content-Security-Policy = %v, want [%q]", vals, want)
	}
	if got := resp.Header.Get("X-Hermex-Internal-Strict-CSP"); got != "" {
		t.Fatalf("internal header leaked: %q", got)
	}
}
