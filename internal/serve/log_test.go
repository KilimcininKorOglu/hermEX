package serve

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"hermex/internal/config"
	"hermex/internal/logging"
)

// recordSink keeps every event the middleware emits.
type recordSink struct {
	mu     sync.Mutex
	events []logging.Event
}

func (c *recordSink) Write(e logging.Event) {
	c.mu.Lock()
	c.events = append(c.events, e)
	c.mu.Unlock()
}

func (c *recordSink) last() (logging.Event, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.events) == 0 {
		return logging.Event{}, false
	}
	return c.events[len(c.events)-1], true
}

// serveThrough runs one request through the logging middleware and returns the
// recorded event.
func serveThrough(t *testing.T, h http.HandlerFunc, req *http.Request) logging.Event {
	t.Helper()
	sink := &recordSink{}
	logMiddleware(h, logging.New(sink), logging.Webmail).ServeHTTP(httptest.NewRecorder(), req)
	e, ok := sink.last()
	if !ok {
		t.Fatal("the middleware recorded no event")
	}
	return e
}

// TestLogUsesHandlerReportedUser proves a cookie-authenticated handler can name
// the acting account. Webmail and the admin panel authenticate from a cookie, so
// there is no Basic header to read, and without this the access log records their
// most sensitive mutations against no account at all.
func TestLogUsesHandlerReportedUser(t *testing.T) {
	e := serveThrough(t, func(w http.ResponseWriter, r *http.Request) {
		SetUser(r, "alice@hermex.test")
	}, httptest.NewRequest(http.MethodPost, "/api/v1/settings/password", nil))

	if e.User != "alice@hermex.test" {
		t.Errorf("user = %q, want the account the handler reported", e.User)
	}
}

// TestLogFallsBackToBasicUser proves the Basic-Auth daemons are unaffected: a
// handler that reports nothing still logs the presented Basic user.
func TestLogFallsBackToBasicUser(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/ews/Exchange.asmx", nil)
	req.SetBasicAuth("bob@hermex.test", "secret")

	e := serveThrough(t, func(http.ResponseWriter, *http.Request) {}, req)

	if e.User != "bob@hermex.test" {
		t.Errorf("user = %q, want the presented Basic user", e.User)
	}
}

// TestLogPrefersReportedUserOverBasic proves a handler that authenticated the
// caller itself wins over the header: a presented Basic user is only a claim,
// while the reported one has been verified.
func TestLogPrefersReportedUserOverBasic(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/mail", nil)
	req.SetBasicAuth("claimed@hermex.test", "secret")

	e := serveThrough(t, func(w http.ResponseWriter, r *http.Request) {
		SetUser(r, "verified@hermex.test")
	}, req)

	if e.User != "verified@hermex.test" {
		t.Errorf("user = %q, want the handler-reported account", e.User)
	}
}

// TestSetUserWithoutMiddlewareIsSafe proves SetUser is inert off the middleware
// path, so a handler may call it unconditionally: an unconfigured daemon runs
// unwrapped, and a test can drive a handler directly.
func TestSetUserWithoutMiddlewareIsSafe(t *testing.T) {
	SetUser(httptest.NewRequest(http.MethodGet, "/", nil), "alice@hermex.test")
}

// TestRequestIDIsReturnedToTheClient proves the correlation id reaches the
// client. The id was already minted and logged, but never left the server, so a
// user reporting an error had nothing to quote and support had no way to find
// their request among all the others.
func TestRequestIDIsReturnedToTheClient(t *testing.T) {
	sink := &recordSink{}
	rec := httptest.NewRecorder()
	logMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "something failed", http.StatusInternalServerError)
	}), logging.New(sink), logging.Webmail).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/folders", nil))

	got := rec.Header().Get("X-Request-Id")
	if got == "" {
		t.Fatal("the response carries no request id")
	}
	e, ok := sink.last()
	if !ok {
		t.Fatal("no access-log event")
	}
	// The point is correlation: the id the client was given must be the id the
	// log line carries, or quoting it finds nothing.
	if e.RequestID != got {
		t.Errorf("logged id %q does not match the returned id %q", e.RequestID, got)
	}
}

// TestHostileRequestIDAndUserAreBounded sends values a client controls: an
// X-Request-Id that is oversized or carries a line break is replaced by a minted
// id in both the response and the log, and a Basic user of megabyte size with
// control characters is logged cut to an address's 320 octets (RFC 5321
// 4.5.3.1) with the control characters removed.
func TestHostileRequestIDAndUserAreBounded(t *testing.T) {
	for _, id := range []string{strings.Repeat("a", 100000), "ok\r\nX-Injected: 1", "id with spaces"} {
		sink := &recordSink{}
		req := httptest.NewRequest(http.MethodGet, "/ews/Exchange.asmx", nil)
		req.Header["X-Request-Id"] = []string{id}
		req.SetBasicAuth(strings.Repeat("u", 1<<20)+"\r\nforged", "x")
		rec := httptest.NewRecorder()
		logMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
			logging.New(sink), logging.EWS).ServeHTTP(rec, req)

		got := rec.Header().Get("X-Request-Id")
		if got == id || len(got) > 64 || got == "" {
			t.Errorf("returned id %.40q for a hostile one, want a minted id", got)
		}
		e, ok := sink.last()
		if !ok {
			t.Fatal("the request left no log event")
		}
		if e.RequestID != got {
			t.Errorf("logged id %.40q differs from the returned %q", e.RequestID, got)
		}
		if len(e.User) > 320 || strings.ContainsAny(e.User, "\r\n") {
			t.Errorf("logged user is %d bytes or carries a line break", len(e.User))
		}
	}
}

// TestRequestIDEchoesTheClientsOwn proves an id a client already assigned is kept
// rather than replaced, so a trace that starts at the caller stays one trace.
func TestRequestIDEchoesTheClientsOwn(t *testing.T) {
	sink := &recordSink{}
	req := httptest.NewRequest(http.MethodGet, "/mapi/emsmdb", nil)
	req.Header.Set("X-Request-Id", "caller-supplied-id")
	rec := httptest.NewRecorder()
	logMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		logging.New(sink), logging.MAPI).ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Request-Id"); got != "caller-supplied-id" {
		t.Errorf("returned id = %q, want the caller's own", got)
	}
	if e, ok := sink.last(); !ok || e.RequestID != "caller-supplied-id" {
		t.Errorf("logged id = %q, want the caller's own", e.RequestID)
	}
}

func TestLogMiddlewarePreservesHijacker(t *testing.T) {
	hs, err := New("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, hErr := http.NewResponseController(w).Hijack()
		if hErr != nil {
			http.Error(w, hErr.Error(), http.StatusInternalServerError)
			return
		}
		defer func() {
			if cErr := conn.Close(); cErr != nil {
				t.Logf("close conn: %v", cErr)
			}
		}()
		if _, wErr := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n\r\n"); wErr == nil {
			if fErr := rw.Flush(); fErr != nil {
				t.Logf("flush: %v", fErr)
			}
		}
	}), &config.Config{}, logging.New(&recordSink{}), logging.JMAP, nil)
	if err != nil {
		t.Fatal(err)
	}
	runServer(t, hs)

	req, err := http.NewRequest(http.MethodGet, "http://"+hs.Addr().String()+"/jmap/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := resp.Body.Close(); cErr != nil {
			t.Logf("close resp: %v", cErr)
		}
	}()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
}
