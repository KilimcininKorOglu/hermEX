// Package dav serves a mailbox's contacts (and, later, calendars) over CardDAV
// and CalDAV (RFC 6352 / RFC 4791) on top of the MAPI object store. It is a thin
// protocol adapter: vCard/iCalendar conversion lives in the store-layer
// converters (internal/oxvcard, internal/oxcical); this package handles WebDAV
// routing, PROPFIND/REPORT, ETags, and sync tokens, authenticating each request
// with HTTP Basic against the directory.
package dav

import (
	"errors"
	"net/http"
	"path"
	"strings"
	"sync/atomic"

	"hermex/internal/authlimit"
	"hermex/internal/directory"
	"hermex/internal/federation"
	"hermex/internal/logging"
	"hermex/internal/notify"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/relay"
	"hermex/internal/serve"
)

// Server answers DAV requests for the authenticated user's mailbox.
type Server struct {
	auth     directory.Authenticator
	accounts directory.Accounts
	hostname string
	// Logger is the central activity log; nil disables logging. It is set by the
	// daemon after construction. Implicit-scheduling delivery failures (RFC 6638) are
	// best-effort and surface here rather than failing the calendar write.
	Logger *logging.Logger
	// Limiter is the failed-login throttle keyed by account; nil disables it.
	Limiter *authlimit.Limiter
	// Bridge forwards cross-pod free/busy and shared-collection metadata RPCs.
	Bridge *podbridge.Client
	// Federation handles cross-organization Free/Busy availability queries.
	Federation *federation.Service
	// spool is the outbound relay queue scheduling-Outbox iTIP messages are handed to
	// for external recipients (RFC 6638 §5). It is nil by default, then delivery is
	// local-only and a remote recipient is reported as undeliverable, and set by the
	// daemon via SetSpool when a relay queue is available.
	spool *relay.Spool
	// notifier is the wake-bus consumer a push long-poll registers on so a change in any
	// daemon wakes a subscribed DAV client without polling (calendarserver-push, #118).
	// nil disables push: the long-poll then just waits out its cadence (the poll floor).
	// Set by the daemon via SetNotify.
	notifier *notify.Consumer
	// maxICal and maxVCard cap the iCalendar and vCard PUT bodies in bytes (0 = the
	// built-in defaults), held atomically so the DAV daemon's poll can apply an
	// operator's edit while requests run, with no restart. Set them via SetMaxICal /
	// SetMaxVCard; the PUT handlers read them live.
	maxICal              atomic.Int64
	maxVCard             atomic.Int64
	maxAttachBytes       atomic.Int64
	maxAttachPerResource atomic.Int64
}

// Default managed attachment limits (RFC 8607).
const (
	DefaultMaxAttachmentBytes        = 25 << 20
	DefaultMaxAttachmentsPerResource = 20
)

// NewServer builds a DAV server backed by the directory for authentication and
// account resolution.
func NewServer(auth directory.Authenticator, accounts directory.Accounts, hostname string) *Server {
	return &Server{auth: auth, accounts: accounts, hostname: hostname}
}

// SetSpool wires the outbound relay queue used to deliver scheduling-Outbox iTIP
// messages to external recipients. With no spool (the default) delivery is
// local-only. It is set once at startup before requests are served.
func (s *Server) SetSpool(spool *relay.Spool) { s.spool = spool }

// SetBridge configures the cross-pod RPC client for remote attendee free/busy and shared homes.
func (s *Server) SetBridge(b *podbridge.Client) { s.Bridge = b }

// SetFederation wires the cross-organization Free/Busy federation engine.
func (s *Server) SetFederation(f *federation.Service) { s.Federation = f }

func (s *Server) remoteUserNode(email string) (int, bool) {
	if s == nil || s.Bridge == nil {
		return 0, false
	}
	return s.Bridge.ResolveUserRemote(email)
}

// davError logs the full internal error server-side and returns only the generic
// status text to the client, so raw Go error strings (file paths, store and
// library internals) never reach a DAV client. serve.New's logMiddleware already
// emits a per-request http.request event carrying method, path, status and
// RemoteAddr, so this records the failing error text alone. A 5xx logs at error
// level, a 4xx (client fault) at warn. A body over its cap answers 413 (RFC 9110
// 15.5.14) whatever status the caller passed, so a client is told to send less
// rather than that its content is malformed. A write into a full mailbox answers
// 507 with the RFC 4331 DAV:quota-not-exceeded precondition.
func (s *Server) davError(w http.ResponseWriter, err error, status int) {
	if errors.Is(err, errQuotaExceeded) {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.DAV, Name: "request.fail",
			Fields: logging.Fields{"status": http.StatusInsufficientStorage}, Err: err.Error()})
		s.writeQuotaExceeded(w)
		return
	}
	if errors.Is(err, serve.ErrBodyTooLarge) {
		status = http.StatusRequestEntityTooLarge
	}
	level := logging.LevelError
	if status < http.StatusInternalServerError {
		level = logging.LevelWarn
	}
	s.Logger.Emit(logging.Event{
		Level:     level,
		Subsystem: logging.DAV,
		Name:      "request.fail",
		Fields:    logging.Fields{"status": status},
		Err:       err.Error(),
	})
	http.Error(w, http.StatusText(status), status)
}

// SetMaxICal and SetMaxVCard set the iCalendar / vCard PUT body caps in bytes (0
// restores the built-in default). They are safe to call concurrently with request
// handling, so an operator's edit applies without a restart.
func (s *Server) SetMaxICal(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxICal.Store(n)
}

// SetMaxVCard sets the vCard PUT body cap in bytes (0 restores the built-in default).
func (s *Server) SetMaxVCard(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxVCard.Store(n)
}

// icalLimit and vcardLimit resolve the live PUT body caps: the operator-set value, or
// the built-in default when none is set.
func (s *Server) icalLimit() int64 {
	if v := s.maxICal.Load(); v > 0 {
		return v
	}
	return DefaultMaxICal
}

func (s *Server) vcardLimit() int64 {
	if v := s.maxVCard.Load(); v > 0 {
		return v
	}
	return DefaultMaxVCard
}

// SetMaxAttachmentBytes sets the per-attachment upload cap in bytes (0 restores default).
func (s *Server) SetMaxAttachmentBytes(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxAttachBytes.Store(n)
}

// SetMaxAttachmentsPerResource sets the max managed attachments per event (0 restores default).
func (s *Server) SetMaxAttachmentsPerResource(n int64) {
	if n < 0 {
		n = 0
	}
	s.maxAttachPerResource.Store(n)
}

func (s *Server) attachmentByteLimit() int64 {
	if v := s.maxAttachBytes.Load(); v > 0 {
		return v
	}
	return DefaultMaxAttachmentBytes
}

func (s *Server) attachmentCountLimit() int64 {
	if v := s.maxAttachPerResource.Load(); v > 0 {
		return v
	}
	return DefaultMaxAttachmentsPerResource
}

// Handler returns the HTTP handler for the DAV server. Every path is routed
// through one handler that authenticates first, then dispatches by method,
// a single DAV URL serves many methods (PROPFIND/REPORT/GET/PUT/DELETE), so
// method-pattern muxing is the wrong model.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.route)
	return mux
}

// route handles well-known autodiscovery, then authenticates and dispatches on
// the HTTP method.
func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	if isWellKnownDAVPath(r.URL.Path) {
		http.Redirect(w, r, "/dav/", http.StatusMovedPermanently)
		return
	}
	user, mailbox, ok := s.basicAuth(w, r)
	if !ok {
		return
	}
	if r.URL.Path == "/dav/push" || strings.HasPrefix(r.URL.Path, "/dav/push/") {
		s.handlePushPoll(w, r, mailbox)
		return
	}
	dp := classify(r.URL.Path)
	if dp.kind == kindCalAttachment {
		s.handleAttachmentDownload(w, r, user, dp.user, dp.object)
		return
	}
	if code, isHol := isHolidayPath(dp); isHol {
		s.handleHolidayRequest(w, r, user, dp, code)
		return
	}
	target, authorized, err := s.resolveTarget(r, user, mailbox, dp.user, dp.kind, dp.collection)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	if !authorized {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.dispatchAuthorizedRoute(w, r, user, target, dp.kind)
}

func isWellKnownDAVPath(p string) bool {
	return p == "/.well-known/carddav" || p == "/.well-known/caldav"
}

func (s *Server) dispatchAuthorizedRoute(w http.ResponseWriter, r *http.Request, user, mailbox string, kind resourceKind) {
	switch kind {
	case kindScheduleOutbox:
		s.routeOutbox(w, r, user, mailbox)
	case kindScheduleInbox, kindScheduleInboxObject:
		s.routeScheduleInbox(w, r, user, mailbox, kind)
	default:
		s.routeCollection(w, r, user, mailbox, kind == kindCalObject)
	}
}

// routeOutbox serves the scheduling Outbox, which answers POST (free-busy and
// iTIP, RFC 6638 5) plus discovery.
func (s *Server) routeOutbox(w http.ResponseWriter, r *http.Request, user, mailbox string) {
	switch r.Method {
	case "OPTIONS":
		s.handleOptions(w, r)
	case "PROPFIND":
		s.handlePropfind(w, r, user, mailbox)
	case http.MethodPost:
		s.handleOutboxPost(w, r, user)
	default:
		w.Header().Set("Allow", "OPTIONS, PROPFIND, POST")
		http.Error(w, "method not allowed on the scheduling Outbox", http.StatusMethodNotAllowed)
	}
}

// routeScheduleInbox serves the scheduling Inbox: discovery on the collection,
// and read or delete on one of its objects.
func (s *Server) routeScheduleInbox(w http.ResponseWriter, r *http.Request, user, mailbox string, kind resourceKind) {
	object := kind == kindScheduleInboxObject
	switch {
	case r.Method == "OPTIONS":
		s.handleOptions(w, r)
	case r.Method == "PROPFIND":
		s.handlePropfind(w, r, user, mailbox)
	case !object && r.Method == "PROPPATCH":
		s.handleProppatch(w, r, mailbox)
	case object && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.handleScheduleInboxGet(w, r, mailbox)
	case object && r.Method == http.MethodDelete:
		s.handleScheduleInboxDelete(w, r, mailbox)
	default:
		w.Header().Set("Allow", "OPTIONS, PROPFIND, PROPPATCH, GET, DELETE")
		http.Error(w, "method not allowed on the scheduling Inbox", http.StatusMethodNotAllowed)
	}
}

// routeCollection serves the ordinary collections. A calendar .ics object goes to
// the CalDAV handlers, everything else to the CardDAV ones.
func (s *Server) routeCollection(w http.ResponseWriter, r *http.Request, user, mailbox string, calObject bool) {
	handle, ok := collectionMethods[r.Method]
	if !ok {
		w.Header().Set("Allow", allowMethods)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	handle(s, w, r, user, mailbox, calObject)
}

// collectionMethod serves one DAV method on an ordinary collection or object.
// calObject reports whether the path names a calendar .ics object, which decides
// between the CalDAV and CardDAV handler for the object methods.
type collectionMethod func(s *Server, w http.ResponseWriter, r *http.Request, user, mailbox string, calObject bool)

// collectionMethods is the method vocabulary routeCollection serves; a method
// absent from it is answered 405 with the Allow header.
var collectionMethods = map[string]collectionMethod{
	"OPTIONS": func(s *Server, w http.ResponseWriter, r *http.Request, _, _ string, _ bool) {
		s.handleOptions(w, r)
	},
	"PROPFIND": func(s *Server, w http.ResponseWriter, r *http.Request, user, mailbox string, _ bool) {
		s.handlePropfind(w, r, user, mailbox)
	},
	"REPORT": func(s *Server, w http.ResponseWriter, r *http.Request, user, mailbox string, _ bool) {
		s.handleReport(w, r, user, mailbox)
	},
	http.MethodGet:  routeObjectRead,
	http.MethodHead: routeObjectRead,
	http.MethodPut: func(s *Server, w http.ResponseWriter, r *http.Request, user, mailbox string, calObject bool) {
		if calObject {
			s.handleCalPut(w, r, user, mailbox)
			return
		}
		s.handlePut(w, r, user, mailbox)
	},
	http.MethodDelete: func(s *Server, w http.ResponseWriter, r *http.Request, user, mailbox string, calObject bool) {
		if calObject {
			s.handleCalDelete(w, r, user, mailbox)
			return
		}
		s.handleDelete(w, r, mailbox)
	},
	"MKCALENDAR": func(s *Server, w http.ResponseWriter, r *http.Request, _, mailbox string, _ bool) {
		s.handleMkCalendar(w, r, mailbox)
	},
	"MKCOL": func(s *Server, w http.ResponseWriter, r *http.Request, _, mailbox string, _ bool) {
		s.handleMkCol(w, r, mailbox)
	},
	"PROPPATCH": func(s *Server, w http.ResponseWriter, r *http.Request, user, mailbox string, _ bool) {
		dp := classify(r.URL.Path)
		if dp.kind == kindProxyRead || dp.kind == kindProxyWrite {
			s.handleProxyProppatch(w, r, user, mailbox, dp.kind == kindProxyWrite)
			return
		}
		s.handleProppatch(w, r, mailbox)
	},
	"ACL": func(s *Server, w http.ResponseWriter, r *http.Request, user, mailbox string, _ bool) {
		s.handleACL(w, r, user, mailbox)
	},
	http.MethodPost: func(s *Server, w http.ResponseWriter, r *http.Request, user, mailbox string, calObject bool) {
		if !calObject {
			w.Header().Set("Allow", allowMethods)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleAttachmentPost(w, r, user, mailbox)
	},
	"COPY": func(s *Server, w http.ResponseWriter, r *http.Request, _, mailbox string, _ bool) {
		s.handleCopyMove(w, r, mailbox, false)
	},
	"MOVE": func(s *Server, w http.ResponseWriter, r *http.Request, _, mailbox string, _ bool) {
		s.handleCopyMove(w, r, mailbox, true)
	},
}

// routeObjectRead serves GET and HEAD, which share one handler per collection kind.
func routeObjectRead(s *Server, w http.ResponseWriter, r *http.Request, user, mailbox string, calObject bool) {
	if calObject {
		s.handleCalGet(w, r, user, mailbox)
		return
	}
	s.handleGet(w, r, user, mailbox)
}

// allowMethods lists the DAV methods the server implements.
const allowMethods = "OPTIONS, PROPFIND, PROPPATCH, REPORT, GET, HEAD, PUT, POST, DELETE, MKCALENDAR, MKCOL, COPY, MOVE, ACL"

// basicAuth validates HTTP Basic credentials against the directory and returns
// the user and mailbox path. On failure it writes a 401 challenge and returns
// ok=false.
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
		if path, good := directory.AuthenticateClientContext(s.auth, u, p, "dav", addr); good {
			directory.RecordProtocolLogin(s.auth, directory.LoginEventInput{Email: u, Protocol: "dav", AuthMethod: "password", Outcome: directory.LoginOutcomeSuccess, ClientIP: addr, UserAgent: r.Header.Get("User-Agent")})
			if s.Limiter != nil {
				s.limiterSucceed(addr, u)
			}
			return s.checkDAVPrivileges(w, u, path)
		}
		directory.RecordProtocolLogin(s.auth, directory.LoginEventInput{Email: u, Protocol: "dav", AuthMethod: "password", Outcome: directory.LoginOutcomeFailure, ClientIP: addr, UserAgent: r.Header.Get("User-Agent")})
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
	if path, canon, good := directory.AuthenticateClientBearerContext(r.Context(), s.auth, "", "dav", tok, "dav", addr); good {
		directory.RecordProtocolLogin(s.auth, directory.LoginEventInput{Email: canon, Protocol: "dav", AuthMethod: "oauth2", Outcome: directory.LoginOutcomeSuccess, ClientIP: addr, UserAgent: r.Header.Get("User-Agent")})
		if s.Limiter != nil {
			s.Limiter.Succeed(addr, canon)
		}
		return s.checkDAVPrivileges(w, canon, path)
	}
	if s.Limiter != nil {
		s.Limiter.Fail(addr, "bearer")
	}
	s.logAuth(r, "", "auth.oauth.fail")
	directory.SetHTTPUnauthorizedChallenges(w, "hermEX", directory.OAuthAvailable(s.auth))
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return "", "", false
}

func (s *Server) limiterSucceed(addr, u string) {
	if s.Limiter != nil {
		s.Limiter.Succeed(addr, u)
	}
}

func (s *Server) checkDAVPrivileges(w http.ResponseWriter, u, path string) (string, string, bool) {
	if privs, known := s.auth.Privileges(u); !known || !privs.DAV {
		http.Error(w, "DAV access is disabled for this account", http.StatusForbidden)
		return "", "", false
	}
	return u, path, true
}

// closeStore closes a mailbox store a request opened. The reply is already
// decided by then, so a failed close is recorded for the operator rather than
// answered: it can mean the request saw or left an inconsistent store.
func (s *Server) closeStore(st *objectstore.Store) {
	if err := st.Close(); err != nil {
		s.Logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.DAV, Name: "store.close.fail", Err: err.Error(),
		})
	}
}

// storedObject reads back the object a PUT just wrote, for its ETag and
// scheduling tags. The write already succeeded, so a failed lookup is recorded
// for the operator and the PUT is still answered as done, without the tags.
func (s *Server) storedObject(st *objectstore.Store, fid int64, ext, name string) (objectstore.FolderObject, bool) {
	obj, found, err := findObjectByName(st, fid, ext, name)
	if err != nil {
		s.Logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.DAV, Name: "put.reread.fail", Err: err.Error(),
		})
		return objectstore.FolderObject{}, false
	}
	return obj, found
}

// putDone answers a successful PUT: 204 when it replaced an object, 201 when it
// created one (RFC 4918 section 9.7.1).
func putDone(w http.ResponseWriter, replaced bool) {
	if replaced {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// writeBody sends a response body after the status line. The status is already
// on the wire, so a failed write (the client went away) is recorded, not answered.
func (s *Server) writeBody(w http.ResponseWriter, body []byte) {
	// #nosec G705 -- body is an internally generated WebDAV XML/iCal/vCard response
	if _, err := w.Write(body); err != nil {
		s.Logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.DAV, Name: "response.write.fail", Err: err.Error(),
		})
	}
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
		Level: logging.LevelWarn, Subsystem: logging.DAV, Name: name,
		User: user, RemoteAddr: serve.ClientAddr(r),
	})
}

// resolveTarget maps the URL's principal segment to the mailbox a request operates on.
// For the caller's own principal (or the bare DAV root) it is the caller's own mailbox.
// For another local principal it is that owner's mailbox, and the request must pass
// the owner's folder rights for the caller (access.go): the caller must hold a grant
// in that mailbox at all, and the right this method needs on the collection it names.
// authorized is false when the caller may not act there; err is a store failure.
func (s *Server) resolveTarget(r *http.Request, authUser, authMailbox, pathUser string, kind resourceKind, coll string) (mailbox string, authorized bool, err error) {
	if pathUser == "" || strings.EqualFold(pathUser, authUser) {
		return authMailbox, true, nil
	}
	if kind == kindProxyRead || kind == kindProxyWrite {
		s.auditSharedDAV(r, authUser, pathUser, false, kind)
		return "", false, nil
	}
	return s.resolveSharedTarget(r, authUser, pathUser, kind, coll)
}

func (s *Server) resolveSharedTarget(r *http.Request, authUser, pathUser string, kind resourceKind, coll string) (mailbox string, authorized bool, err error) {
	ownerMaildir, found := s.accounts.Resolve(pathUser)
	if !found {
		return "", false, nil
	}
	if reach, err := directory.MayReach(s.accounts, authUser, pathUser); err != nil || !reach {
		s.auditSharedDAV(r, authUser, pathUser, false, kind)
		return "", false, err
	}
	allowed, err := s.ownerAllows(r, ownerMaildir, authUser, kind, coll)
	s.auditSharedDAV(r, authUser, pathUser, err == nil && allowed, kind)
	if err != nil || !allowed {
		return "", false, err
	}
	return ownerMaildir, true, nil
}

func davAuditAction(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, "PROPFIND", "REPORT":
		return "mailbox.delegate_read"
	default:
		return "mailbox.delegate_write"
	}
}

func auditOutcome(allowed bool) string {
	if allowed {
		return directory.AuditOutcomeSuccess
	}
	return directory.AuditOutcomeDenied
}

func (s *Server) auditSharedDAV(r *http.Request, actor, target string, allowed bool, kind resourceKind) {
	if r == nil || r.Method == "OPTIONS" {
		return
	}
	ev := directory.AuditEvent{
		Source: directory.AuditSourceDAV, Category: "mailbox", Action: davAuditAction(r.Method), Outcome: auditOutcome(allowed),
		Actor: actor, ActorType: directory.AuditActorDelegate, AuthMethod: "basic",
		RemoteIP: serve.ClientAddr(r), TargetType: "mailbox", Target: target,
		// #nosec G115 -- kind is an internal small enum digit (0-9)
		DetailsJSON: `{"method":"` + r.Method + `","kind":` + string(rune('0'+int(kind))) + `,"path":"` + strings.ReplaceAll(r.URL.Path, `"`, "") + `"}`,
	}
	recOK, err := directory.RecordScopedAudit(s.accounts, ev, target)
	if err != nil {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.DAV, Name: "audit.fail", User: actor, Err: err.Error(), Fields: logging.Fields{"recorded": recOK}})
	}
}

// ownerAllows reports whether the owner's folder rights admit this request for
// the caller: a grant in the mailbox at all, and the right the method needs on
// the collection it names.
func (s *Server) ownerAllows(r *http.Request, ownerMaildir, authUser string, kind resourceKind, coll string) (bool, error) {
	st, err := objectstore.OpenExisting(ownerMaildir)
	if err != nil {
		// An owner whose mailbox was never provisioned shares nothing.
		return false, nil
	}
	defer s.closeStore(st)
	if open, err := canOpenMailbox(st, authUser); err != nil || !open {
		return false, err
	}
	return sharedRequestAllowed(st, r, authUser, kind, coll)
}

// handleOptions advertises DAV capabilities. addressbook signals CardDAV (RFC
// 6352 §6.1), calendar-access signals CalDAV (RFC 4791 §5.1), and
// calendar-auto-schedule signals server-side implicit scheduling (RFC 6638 §2.1.1)
// so a client PUTs an event and lets the server deliver the iTIP rather than POSTing
// it to the Outbox itself; levels 1 and 3 cover core WebDAV and PROPFIND/REPORT.
func (s *Server) handleOptions(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("DAV", "1, 3, addressbook, calendar-access, calendar-auto-schedule, extended-mkcol, access-control, calendar-availability, calendar-managed-attachments, calendar-proxy")
	w.Header().Set("Allow", allowMethods)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
}

// resourceKind classifies a DAV URL path.
type resourceKind int

const (
	kindUnknown             resourceKind = iota
	kindRoot                             // /dav/ or /
	kindPrincipal                        // /dav/principals/{user}/
	kindProxyRead                        // /dav/principals/{user}/calendar-proxy-read/
	kindProxyWrite                       // /dav/principals/{user}/calendar-proxy-write/
	kindHomeSet                          // /dav/addressbooks/{user}/
	kindAddressbook                      // /dav/addressbooks/{user}/contacts/
	kindObject                           // /dav/addressbooks/{user}/contacts/{name}
	kindCalHomeSet                       // /dav/calendars/{user}/
	kindCalendar                         // /dav/calendars/{user}/calendar/
	kindCalObject                        // /dav/calendars/{user}/calendar/{name}
	kindScheduleInbox                    // /dav/calendars/{user}/inbox/
	kindScheduleInboxObject              // /dav/calendars/{user}/inbox/{name}
	kindScheduleOutbox                   // /dav/calendars/{user}/outbox/
	kindCalAttachment                    // /dav/attachments/{user}/{managedID}
)

// addressbookName is the single address book each mailbox exposes (its Contacts
// folder); calendarName is the single calendar (its Calendar folder). The URL
// spaces are /dav/addressbooks/{user}/contacts/ and /dav/calendars/{user}/calendar/.
const (
	addressbookName = "contacts"
	calendarName    = "calendar"
	// tasksName is the reserved URL segment of the Tasks calendar collection, served
	// as VTODO components (RFC 4791) so a CalDAV tasks client shares the one task store.
	tasksName = "tasks"
	// journalName is the reserved URL segment of the Journal calendar collection, served
	// as VJOURNAL components (RFC 5545 §3.6.3) backed by the IPM.Activity Journal folder.
	journalName = "journal"
)

// scheduleInboxName and scheduleOutboxName are the reserved URL segments of the
// CalDAV scheduling Inbox and Outbox (RFC 6638 §2.1/§2.2). They live in the
// calendar URL space but are not user calendars: a request never resolves them as
// a calendar, and MKCALENDAR/MKCOL may not create a calendar of either name.
const (
	scheduleInboxName  = "inbox"
	scheduleOutboxName = "outbox"
)

// isReservedScheduleName reports whether a calendar collection segment is reserved
// for a scheduling collection rather than addressable as a user calendar.
func isReservedScheduleName(name string) bool {
	return name == scheduleInboxName || name == scheduleOutboxName
}

// dangerousObjectExts are extensions a DAV object name must never carry: the name
// is stored as DavResourceName and reflected in PROPFIND/REPORT, so a client that
// mishandles Content-Type could render or execute it. A calendar/contact object is
// only ever .ics/.vcf, so blocking these costs nothing legitimate.
var dangerousObjectExts = map[string]bool{
	".php": true, ".phtml": true, ".exe": true, ".html": true, ".htm": true,
	".svg": true, ".js": true, ".sh": true, ".bat": true, ".cmd": true,
}

// validObjectName reports whether name is a safe DAV object (resource) name: a
// single path component with no separators or traversal, and not carrying a
// dangerous executable/markup extension. A PUT stores this name as the object's
// DavResourceName, echoed back in PROPFIND/REPORT, so a name with "/", "\", a NUL,
// a "." / ".." traversal segment, or a dangerous extension is rejected rather than
// stored. An empty name is not a valid object either.
func validObjectName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	return !dangerousObjectExts[strings.ToLower(path.Ext(name))]
}

// classify parses a request path into a resource kind plus, for a collection, its
// name segment and, for an object, its resource name. Any collection name is
// accepted (the well-known "calendar"/"contacts" plus user-created subfolders); the
// handler resolves the name to a folder. It does not consult the store.
func classify(p string) davPath {
	switch p {
	case "", "/", "/dav", "/dav/":
		return davPath{kind: kindRoot}
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) < 2 || parts[0] != "dav" {
		return davPath{kind: kindUnknown}
	}
	switch parts[1] {
	case "principals":
		return classifyPrincipal(parts)
	case "addressbooks":
		return classifyAddressbook(parts)
	case "calendars":
		return classifyCalendar(parts)
	case "attachments":
		return classifyAttachment(parts)
	}
	return davPath{kind: kindUnknown}
}

func classifyAttachment(parts []string) davPath {
	if len(parts) == 4 && parts[2] != "" && parts[3] != "" {
		return davPath{kind: kindCalAttachment, user: parts[2], object: parts[3]}
	}
	return davPath{kind: kindUnknown}
}

// davPath is a request path classified by classify: the resource kind, the
// principal it belongs to, the collection name segment and the object name. A
// segment the kind does not carry is empty.
type davPath struct {
	kind       resourceKind
	user       string
	collection string
	object     string
}

// classifyAddressbook resolves a path under the CardDAV root, whose depth alone
// names the resource: home set, collection, or object.
func classifyAddressbook(parts []string) davPath {
	switch len(parts) {
	case 3:
		return davPath{kind: kindHomeSet, user: parts[2]}
	case 4:
		return davPath{kind: kindAddressbook, user: parts[2], collection: parts[3]}
	case 5:
		return davPath{kind: kindObject, user: parts[2], collection: parts[3], object: parts[4]}
	}
	return davPath{kind: kindUnknown}
}

// classifyCalendar resolves a path under the CalDAV root. Depth names the resource
// as it does for address books, except that the two reserved scheduling collection
// names are their own kinds (RFC 6638 2.2).
func classifyCalendar(parts []string) davPath {
	switch len(parts) {
	case 3:
		return davPath{kind: kindCalHomeSet, user: parts[2]}
	case 4:
		return davPath{kind: calendarCollectionKind(parts[3]), user: parts[2], collection: parts[3]}
	case 5:
		switch parts[3] {
		case scheduleInboxName:
			return davPath{kind: kindScheduleInboxObject, user: parts[2], collection: parts[3], object: parts[4]}
		case scheduleOutboxName:
			// The Outbox holds no addressable members (POST-only).
			return davPath{kind: kindUnknown}
		}
		return davPath{kind: kindCalObject, user: parts[2], collection: parts[3], object: parts[4]}
	}
	return davPath{kind: kindUnknown}
}

// calendarCollectionKind names a collection under a calendar home: the two
// reserved scheduling collections are their own kinds, any other name a calendar.
func calendarCollectionKind(name string) resourceKind {
	switch name {
	case scheduleInboxName:
		return kindScheduleInbox
	case scheduleOutboxName:
		return kindScheduleOutbox
	}
	return kindCalendar
}

// URL builders for the fixed DAV layout.
func principalPath(user string) string { return "/dav/principals/" + user + "/" }
func homeSetPath(user string) string   { return "/dav/addressbooks/" + user + "/" }

// addressbookPathColl builds the href of a named address-book collection (the
// reserved "contacts" or a user-created one); an empty name means the reserved one.
func addressbookPathColl(user, coll string) string {
	if coll == "" {
		coll = addressbookName
	}
	return "/dav/addressbooks/" + user + "/" + coll + "/"
}

// objectPathColl builds an object href inside a named address-book collection, so
// REPORT/PROPFIND responses echo the same collection segment the client requested.
func objectPathColl(user, coll, name string) string {
	return addressbookPathColl(user, coll) + name
}

func calHomeSetPath(user string) string { return "/dav/calendars/" + user + "/" }

// calendarPathColl builds the href of a named calendar collection; an empty name
// means the reserved "calendar".
func calendarPathColl(user, coll string) string {
	if coll == "" {
		coll = calendarName
	}
	return "/dav/calendars/" + user + "/" + coll + "/"
}

// calObjectPathColl builds an object href inside a named calendar collection.
func calObjectPathColl(user, coll, name string) string {
	return calendarPathColl(user, coll) + name
}

// scheduleInboxPath and scheduleOutboxPath build the hrefs of the user's CalDAV
// scheduling Inbox and Outbox collections (RFC 6638 §2.1/§2.2).
func scheduleInboxPath(user string) string {
	return "/dav/calendars/" + user + "/" + scheduleInboxName + "/"
}

func scheduleOutboxPath(user string) string {
	return "/dav/calendars/" + user + "/" + scheduleOutboxName + "/"
}
