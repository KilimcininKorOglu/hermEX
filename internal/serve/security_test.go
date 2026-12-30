package serve

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestNosniffReachesTheWire is the wiring proof, and the one that matters: it goes
// through serve.New, which is what every HTTP daemon builds its listener with. The
// middleware being correct in isolation says nothing about whether any daemon
// actually carries it.
func TestNosniffReachesTheWire(t *testing.T) {
	base := startLimited(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
		writeBody(t, w, "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n")
	}), nil)

	resp, err := http.DefaultClient.Do(mustGet(t, base+"dav/calendars/u/default/x.ics"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)

	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("a served response carries X-Content-Type-Options %q, want nosniff", got)
	}
}

// TestNosniffOnEveryResponse is the defect. Only webmailapi stamped the header,
// in its own middleware, so every other daemon on this base served without it. The
// one that matters is DAV: a client PUTs a vCard or an iCalendar object and gets
// its own bytes back, and the gateway publishes /dav/ on the same origin as the
// webmail SPA. Without the header a browser is free to disregard text/vcard and
// render the stored bytes as HTML.
func TestNosniffOnEveryResponse(t *testing.T) {
	h := securityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/vcard; charset=utf-8")
		writeBody(t, w, "BEGIN:VCARD\r\nFN:<script>alert(1)</script>\r\nEND:VCARD\r\n")
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dav/addressbooks/u/default/x.vcf", nil))

	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/vcard; charset=utf-8" {
		t.Errorf("the declared Content-Type was altered: %q", ct)
	}
}

// TestNosniffSetBeforeTheBody proves the header is stamped on the way in, not after
// the handler writes. Headers set after the first Write never reach the client, so
// stamping it afterwards would look correct in the source and do nothing on the
// wire.
func TestNosniffSetBeforeTheBody(t *testing.T) {
	h := securityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		writeBody(t, w, "body")
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("a handler that commits its status first loses the header: %q", got)
	}
}

// TestNosniffDoesNotOverrideAHandlersOwnValue guards the composition with
// webmailapi, which stamps the same header in its own security middleware. Both
// set the identical value, so the result must still be a single well-formed header
// rather than a duplicated or concatenated one.
func TestNosniffDoesNotOverrideAHandlersOwnValue(t *testing.T) {
	h := securityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if v := rec.Header().Values("X-Content-Type-Options"); len(v) != 1 || v[0] != "nosniff" {
		t.Errorf("X-Content-Type-Options = %v, want exactly one nosniff", v)
	}
}

// TestFramingIsRefusedOnEveryResponse is the defect this middleware grew for.
// Only webmailapi refused framing, in its own handler-local middleware, so the
// admin panel, the one surface whose cookie-authenticated forms create users and
// grant system-admin roles, served with nothing stopping a page from framing it.
func TestFramingIsRefusedOnEveryResponse(t *testing.T) {
	base := startLimited(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeBody(t, w, "<html><form method=post></form></html>")
	}), nil)

	resp, err := http.DefaultClient.Do(mustGet(t, base+"admin/ui/users"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)

	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := resp.Header.Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
		t.Errorf("Content-Security-Policy = %q, want frame-ancestors 'none'", got)
	}
}

// TestStripSecurityHeadersClearsExactlyTheStampedSet proves the helper the front
// door uses drops what it stamps and nothing else, so a backend's own headers
// (a Content-Type, a cache policy) still reach the client.
func TestStripSecurityHeadersClearsExactlyTheStampedSet(t *testing.T) {
	h := http.Header{}
	for _, hd := range securityHeaders {
		h.Set(hd.name, hd.value)
	}
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")

	StripSecurityHeaders(h)

	for _, hd := range securityHeaders {
		if got := h.Get(hd.name); got != "" {
			t.Errorf("%s survived the strip as %q", hd.name, got)
		}
	}
	if h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("the strip took an unrelated header too: %v", h)
	}
}

func TestStrictSandboxCSPValidation(t *testing.T) {
	okH := http.Header{"Content-Security-Policy": {"sandbox; default-src 'none'; style-src 'unsafe-inline'"}}
	got, ok := StrictSandboxCSP(okH)
	if !ok || got != "frame-ancestors 'none'; sandbox; default-src 'none'; style-src 'unsafe-inline'" {
		t.Fatalf("StrictSandboxCSP(valid) = (%q, %t)", got, ok)
	}
	okReportH := http.Header{"Content-Security-Policy": {"sandbox; default-src 'none'; style-src 'unsafe-inline'; report-to hermex-csp"}}
	if gotR, okR := StrictSandboxCSP(okReportH); !okR || gotR != "frame-ancestors 'none'; sandbox; default-src 'none'; style-src 'unsafe-inline'; report-to hermex-csp" {
		t.Fatalf("StrictSandboxCSP(report-to) = (%q, %t)", gotR, okR)
	}
	badCases := []http.Header{
		{"Content-Security-Policy": {"sandbox; default-src 'none'; report-to evil"}},
		{"Content-Security-Policy": {"sandbox; default-src 'none'; frame-ancestors *"}},
		{"Content-Security-Policy": {"sandbox; default-src 'none'; script-src 'unsafe-inline'"}},
		{"Content-Security-Policy": {"frame-ancestors 'none'"}},
		{"Content-Security-Policy": {"sandbox; default-src 'none'", "frame-ancestors 'none'"}},
		{"Content-Security-Policy": {"sandbox; default-src 'none'\r\nX-Evil: 1"}},
	}
	for i := range badCases {
		if val, allowed := StrictSandboxCSP(badCases[i]); allowed {
			t.Errorf("case %d unexpectedly allowed: %q", i, val)
		}
	}
}
