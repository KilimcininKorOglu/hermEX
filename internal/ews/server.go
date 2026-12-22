// Package ews serves a mailbox over Exchange Web Services (EWS, MS-OXWS*): the
// SOAP endpoint on /EWS/Exchange.asmx and the Outlook-schema Autodiscover
// endpoint. It is a thin protocol adapter, the MAPI<->EWS-XML conversion lives
// in internal/oxews; this package handles SOAP routing, operation dispatch, and
// faults, authenticating each request with HTTP Basic against the directory and
// operating on the MAPI object store, reusing the same infrastructure as the
// IMAP, DAV, and ActiveSync daemons. v1 targets the mail (IPM.Note) item class.
package ews

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"hermex/internal/authlimit"
	"hermex/internal/directory"
	"hermex/internal/ediscovery"
	"hermex/internal/federation"
	"hermex/internal/irm"
	"hermex/internal/logging"
	"hermex/internal/notify"
	"hermex/internal/oab"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/relay"
	"hermex/internal/serve"
)

// Server answers EWS and Autodiscover requests for authenticated users.
type Server struct {
	auth       directory.Authenticator
	accounts   directory.Accounts
	hostname   string
	Logger     *logging.Logger       // central activity log; nil disables logging
	Limiter    *authlimit.Limiter    // failed-login throttle keyed by account; nil disables it
	Spool      *relay.Spool          // outbound relay queue; nil sends local-only
	Pub        *publicfolder.Service // per-domain public folders; nil disables them
	OAB        *oab.Service          // Offline Address Book generator and cache; nil disables /oab/
	Bridge     *podbridge.Client     // cross-pod RPC client for remote mailbox/public operations
	Paths      ediscovery.Paths      // optional paths provider for eDiscovery public folders/artifacts
	Federation *federation.Service   // cross-organization Free/Busy federation engine
	IRM        irm.Provider          // global IRM settings and template provider

	// Notification subscriptions (MS-OXWSNTIF). The registry is in-memory and
	// process-local: Subscribe and GetEvents are separate HTTP requests that must
	// reach the same process, which the gateway guarantees by routing /ews to a
	// single backend target (a horizontally-scaled EWS service would break this,
	// the same per-process constraint the reference's subscription cache has).
	subMu  sync.Mutex
	subs   map[string]*ewsSubscription
	subSeq uint32 // monotonic SubscriptionId key counter (0 reserved)

	// Streaming-notification cadence and lifetime. Both zero in production: the
	// interval falls back to the default continuation cadence and the lifetime to
	// the request's ConnectionTimeout. Tests set them small to drive the loop fast.
	streamInterval time.Duration
	streamWindow   time.Duration

	waker notify.Registrar // push wake source; nil keeps streaming on its interval only

	// Push-subscription (MS-OXWSNTIF) outbound callback delivery. pushHTTP is the
	// SSRF-guarded client built once on first use; pushAllowInternal disables the
	// IP-range block for an internal/dev deployment whose callbacks are not public.
	pushOnce          sync.Once
	pushHTTP          *http.Client
	pushAllowInternal bool
	// pushPoll reads a push subscription's pending events; nil is pollSubscription.
	// Tests replace it to drive the worker's failure handling.
	pushPoll func(*objectstore.Store, *ewsSubscription) ([]notifEvent, error)
}

// ensurePushClient builds the SSRF-guarded push callback client once, reading
// pushAllowInternal at that point.
func (s *Server) ensurePushClient() {
	s.pushOnce.Do(func() { s.pushHTTP = pushClient(s.pushAllowInternal) })
}

// SetNotify wires the push wake source so a held GetStreamingEvents emits a
// continuation the instant a watched mailbox changes rather than on its interval. A
// nil consumer (push disabled) leaves streaming on its interval, the degradation
// floor. The daemon calls this once at startup, before serving.
func (s *Server) SetNotify(c *notify.Consumer) {
	if c == nil {
		return
	}
	s.waker = c
}

// SetBridge configures the cross-pod RPC client for remote mailbox/public lookups.
func (s *Server) SetBridge(b *podbridge.Client) {
	s.Bridge = b
}

// SetFederation wires the cross-organization Free/Busy federation engine.
func (s *Server) SetFederation(f *federation.Service) {
	s.Federation = f
}

func (s *Server) remoteUserNode(email string) (int, bool) {
	if s == nil || s.Bridge == nil {
		return 0, false
	}
	return s.Bridge.ResolveUserRemote(email)
}

func (s *Server) remoteDomainNode(domain string) (int, bool) {
	if s == nil || s.Bridge == nil {
		return 0, false
	}
	return s.Bridge.ResolveDomainRemote(domain)
}

// NewServer builds an EWS server backed by the directory for authentication and
// recipient resolution (the latter used by CreateItem/ResolveNames).
func NewServer(auth directory.Authenticator, accounts directory.Accounts, hostname string) *Server {
	return &Server{
		auth:     auth,
		accounts: accounts,
		hostname: hostname,
		subs:     make(map[string]*ewsSubscription),
	}
}

// icsSync logs an ICS synchronization under the ics subsystem; EWS folder and item
// sync are ICS-backed. The client address rides on the correlated operation event.
func (s *Server) icsSync(user, scope string) {
	s.Logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.ICS, Name: "sync", User: user, Fields: logging.Fields{"scope": scope}})
}

// Handler returns the HTTP handler. One handler routes the two EWS paths by a
// case-insensitive match, since clients vary the casing of both.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.route)
	return mux
}

// route dispatches the EWS SOAP endpoint and the Outlook Autodiscover endpoint.
func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	path := strings.ToLower(r.URL.Path)
	if path == autodiscoverJSONPrefix || strings.HasPrefix(path, autodiscoverJSONPrefix+"/") {
		s.serveAutodiscoverJSON(w, r)
		return
	}
	if strings.HasPrefix(path, "/oab/") {
		s.serveOAB(w, r)
		return
	}
	switch path {
	case "/ews/exchange.asmx":
		s.serveEWS(w, r)
	case "/ews/federation/freebusy":
		s.Federation.HandleInboundHTTP(w, r)
	case "/.well-known/hermex-federation":
		s.Federation.HandleDiscoveryHTTP(w, r)
	case "/autodiscover/autodiscover.xml":
		s.serveAutodiscover(w, r)
	case "/autodiscover/autodiscover.svc":
		s.serveAutodiscoverSOAP(w, r)
	default:
		http.NotFound(w, r)
	}
}

// serveEWS authenticates, answers OPTIONS, and dispatches a POST SOAP request.
// Every method on this endpoint is authenticated, matching Exchange behaviour.
func (s *Server) serveEWS(w http.ResponseWriter, r *http.Request) {
	user, mailbox, ok := s.basicAuth(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodOptions {
		w.Header().Set("Allow", "OPTIONS, POST")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "OPTIONS, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.dispatch(w, r, &session{user: user, mailbox: mailbox, realUser: user})
}

// session carries the per-request context handed to an operation handler.
type session struct {
	// user and mailbox are the EFFECTIVE identity an operation runs as. Without
	// impersonation they are the authenticated principal; an accepted
	// ExchangeImpersonation header swaps them to the impersonated target so every
	// handler operates on the target's store.
	user    string
	mailbox string
	// realUser is the authenticated principal, never changed by impersonation, so
	// the audit log records who actually made the request even when user/mailbox
	// have been swapped to a target. impersonating names that target (empty when
	// the request is not impersonated).
	realUser      string
	impersonating string
	mgmtRole      *managementRoleHeader
}

// basicAuth validates HTTP Basic credentials against the directory and returns
// the user and mailbox path. On failure it writes a 401 challenge.
func (s *Server) basicAuth(w http.ResponseWriter, r *http.Request) (user, mailbox string, ok bool) {
	if tok, hasBearer := directory.ExtractBearerToken(r); hasBearer {
		return s.bearerAuth(w, r, tok)
	}
	u, p, hasAuth := r.BasicAuth()
	if hasAuth {
		addr := serve.ClientAddr(r)
		if s.Limiter != nil && !s.Limiter.Allowed(addr, u) {
			s.logThrottled(r, u)
			http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
			return "", "", false
		}
		if path, good := directory.AuthenticateClientContext(s.auth, u, p, "ews", addr); good {
			directory.RecordProtocolLogin(s.auth, directory.LoginEventInput{Email: u, Protocol: "ews", AuthMethod: "password", Outcome: directory.LoginOutcomeSuccess, ClientIP: addr, UserAgent: r.Header.Get("User-Agent")})
			if s.Limiter != nil {
				s.Limiter.Succeed(addr, u)
			}
			return u, path, true
		}
		directory.RecordProtocolLogin(s.auth, directory.LoginEventInput{Email: u, Protocol: "ews", AuthMethod: "password", Outcome: directory.LoginOutcomeFailure, ClientIP: addr, UserAgent: r.Header.Get("User-Agent")})
		if s.Limiter != nil {
			s.Limiter.Fail(addr, u)
		}
		s.logAuth(r, u, "auth.fail")
	}
	directory.SetHTTPUnauthorizedChallenges(w, "hermEX", directory.OAuthAvailable(s.auth))
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return "", "", false
}

func (s *Server) bearerAuth(w http.ResponseWriter, r *http.Request, tok string) (string, string, bool) {
	addr := serve.ClientAddr(r)
	if s.Limiter != nil && !s.Limiter.Allowed(addr, "bearer") {
		s.logThrottled(r, "")
		http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
		return "", "", false
	}
	if path, canon, good := directory.AuthenticateClientBearerContext(r.Context(), s.auth, "", "ews", tok, "ews", addr); good {
		directory.RecordProtocolLogin(s.auth, directory.LoginEventInput{Email: canon, Protocol: "ews", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeSuccess, ClientIP: addr, UserAgent: r.Header.Get("User-Agent")})
		if s.Limiter != nil {
			s.Limiter.Succeed(addr, canon)
		}
		return canon, path, true
	}
	if s.Limiter != nil {
		s.Limiter.Fail(addr, "bearer")
	}
	s.logAuth(r, "", "auth.oauth.fail")
	directory.SetHTTPUnauthorizedChallenges(w, "hermEX", directory.OAuthAvailable(s.auth))
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return "", "", false
}

// logThrottled records a refused-before-checked login so the operator sees a
// guessing wave rather than silence.
func (s *Server) logThrottled(r *http.Request, user string) {
	s.logAuth(r, user, "auth.throttled")
}

// logAuth records a refused login under name with the user it tried, never the
// password.
func (s *Server) logAuth(r *http.Request, user, name string) {
	if s.Logger == nil {
		return
	}
	s.Logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.EWS, Name: name,
		User: user, RemoteAddr: serve.ClientAddr(r),
	})
}
