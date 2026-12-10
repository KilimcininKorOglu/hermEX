package serve

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"hermex/internal/logging"
	"hermex/internal/observability"
)

// userKey addresses the per-request identity slot in the request context.
type userKey struct{}

// requestUser is the mutable identity slot logMiddleware installs in every
// request context. A handler that authenticates from a cookie or a request body
// has no Basic header for the middleware to read, so it writes the account here
// instead. The mutex guards the handler's write against the middleware's read,
// which happens once the handler returns.
type requestUser struct {
	mu   sync.Mutex
	name string
}

func (u *requestUser) set(name string) {
	u.mu.Lock()
	u.name = name
	u.mu.Unlock()
}

func (u *requestUser) get() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.name
}

// SetUser records the account a request acts as, so the access log can attribute
// it. Daemons that authenticate with HTTP Basic need not call it (the middleware
// reads the header itself); the cookie-authenticated ones do, since nothing in
// the request otherwise names the caller. It is a no-op when the request never
// passed through the logging middleware, which is the case for an unconfigured
// daemon and for a test driving a handler directly.
func SetUser(r *http.Request, user string) {
	if u, ok := r.Context().Value(userKey{}).(*requestUser); ok {
		u.set(user)
	}
}

// logMiddleware wraps h to emit one structured Event per HTTP request through
// logger, tagged with subsystem. Each event records the method, path, response
// status, and duration, plus the client address (the first X-Forwarded-For hop
// when a proxy set it, so a request through the gateway logs the real client
// rather than the proxy), the acting account (never the password), and a request
// id (an inbound X-Request-Id when set, otherwise a freshly minted one, returned
// to the client in the response's own X-Request-Id header).
// A nil logger leaves h unwrapped, so an unconfigured daemon pays nothing.
//
// The account comes from the presented HTTP Basic user, or, when the handler
// reported one through SetUser, from that: a handler that authenticated the
// caller itself knows the identity the Basic header cannot carry.
func logMiddleware(h http.Handler, logger *logging.Logger, subsystem logging.Subsystem) http.Handler {
	if logger == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rid := r.Header.Get("X-Request-Id")
		if !validRequestID(rid) {
			rid = newRequestID()
		}
		// Return the id to the client. It is what a user quoting an error gives
		// support, and the only thing that ties their report to one line in the log:
		// without it the id exists but nobody outside the server can name it. Set
		// before the handler runs, since a handler that writes its status first would
		// otherwise flush the headers without it.
		if rid != "" {
			w.Header().Set("X-Request-Id", rid)
			r.Header.Set("X-Request-Id", rid)
		}
		acting := &requestUser{}
		r = r.WithContext(context.WithValue(r.Context(), userKey{}, acting))
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		h.ServeHTTP(rec, r)
		user, _, _ := r.BasicAuth()
		if reported := acting.get(); reported != "" {
			user = reported
		}
		fields := logging.Fields{
			"method": r.Method,
			"path":   r.URL.Path,
			"status": rec.status,
		}
		if tid := observability.TraceIDFromContext(r.Context()); tid != "" {
			fields["trace_id"] = tid
		}
		logger.Emit(logging.Event{
			Level:      levelForStatus(rec.status),
			Subsystem:  subsystem,
			Name:       "http.request",
			User:       logUser(user),
			RemoteAddr: ClientAddr(r),
			RequestID:  rid,
			DurationMs: time.Since(start).Milliseconds(),
			Fields:     fields,
		})
	})
}

// statusRecorder wraps a ResponseWriter to capture the response status, defaulting
// to 200 for handlers that write a body without an explicit WriteHeader. It
// forwards Flush so streaming handlers (e.g. MAPI/HTTP chunked responses) keep
// working through the wrapper.
type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

// WriteHeader records the first status written and forwards it; http honors only
// the first WriteHeader, so the first is the response's real status.
func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status = code
		r.wrote = true
	}
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap returns the wrapped ResponseWriter so net/http.ResponseController
// exposes optional interfaces such as Flusher and Hijacker.
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// Hijack forwards connection hijacking for WebSocket upgrades and records 101
// Switching Protocols when no explicit status header was written first.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(r.ResponseWriter).Hijack()
	if err == nil && !r.wrote {
		r.status = http.StatusSwitchingProtocols
		r.wrote = true
	}
	return conn, rw, err
}

// Flush forwards to the underlying writer when it supports flushing, so a wrapped
// handler can still stream.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// levelForStatus maps an HTTP status to a log level: 5xx is an error, 4xx a
// warning, everything else informational.
func levelForStatus(status int) logging.Level {
	switch {
	case status >= 500:
		return logging.LevelError
	case status >= 400:
		return logging.LevelWarn
	default:
		return logging.LevelInfo
	}
}

// ClientAddr returns the originating client address: the first X-Forwarded-For hop
// when a proxy (the gateway) set it, otherwise the connection's RemoteAddr. It is
// exported so the protocol packages behind the gateway log the real client too.
func ClientAddr(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		return strings.TrimSpace(first)
	}
	return r.RemoteAddr
}

// newRequestID mints a short random hex id for correlating an access-log line with
// the rest of a request's events. Identifiers are best effort: a (vanishingly
// unlikely) RNG failure yields an empty id rather than failing the request.
// maxRequestIDLen bounds an inbound X-Request-Id, and maxLogUserLen the logged
// account (an address is at most 320 octets, RFC 5321 4.5.3.1).
const (
	maxRequestIDLen = 64
	maxLogUserLen   = 320
)

// validRequestID reports whether a client's X-Request-Id may be kept: 1 to 64
// letters, digits, '-', '_' or '.'. The header is echoed in the response and
// stored in every log line, so anything else is replaced by a minted id.
func validRequestID(id string) bool {
	if id == "" || len(id) > maxRequestIDLen {
		return false
	}
	return strings.Trim(id, requestIDChars) == ""
}

// requestIDChars is the alphabet an inbound X-Request-Id may use.
const requestIDChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."

// logUser bounds the account name a log line carries. A Basic user or a failed
// login is the client's claim, so it is cut to an address's length and stripped
// of control characters before it is stored.
func logUser(u string) string {
	u = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, u)
	if len(u) > maxLogUserLen {
		u = strings.ToValidUTF8(u[:maxLogUserLen], "")
	}
	return u
}

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}
