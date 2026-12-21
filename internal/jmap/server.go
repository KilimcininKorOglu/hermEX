package jmap

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"

	"hermex/internal/authlimit"
	"hermex/internal/directory"
	"hermex/internal/irm"
	"hermex/internal/logging"
	"hermex/internal/notify"
	"hermex/internal/objectstore"
	"hermex/internal/relay"
)

// JMAPDirectory provides live-polled JMAP/Sieve caps and push subscriptions.
type JMAPDirectory interface {
	GetJMAPSettings() (directory.JMAPSettings, bool, error)
	GetSieveSettings() (directory.SieveSettings, bool, error)
	CreateJMAPPushSubscription(sub directory.JMAPPushSubscription) error
	GetJMAPPushSubscription(username, id string) (directory.JMAPPushSubscription, bool, error)
	ListJMAPPushSubscriptions(username string) ([]directory.JMAPPushSubscription, error)
	ListActiveJMAPPushSubscriptions(nowUnix int64) ([]directory.JMAPPushSubscription, error)
	VerifyJMAPPushSubscription(username, id, code string) (bool, error)
	UpdateJMAPPushSubscription(username, id string, expiresAt int64, types []string) (bool, error)
	DeleteJMAPPushSubscription(username, id string) (bool, error)
	DeleteExpiredJMAPPushSubscriptions(nowUnix int64) (int64, error)
}

// Server serves JMAP Core, Mail, Submission, Vacation, Sieve, and Quota over HTTP.
type Server struct {
	auth              directory.Authenticator
	accounts          directory.Accounts
	dir               JMAPDirectory
	hostname          string
	spool             *relay.Spool
	notifier          *notify.Consumer
	Logger            *logging.Logger
	Limiter           *authlimit.Limiter
	IRM               irm.Provider
	allowInternalPush bool
	testPushClient    *http.Client
	vapidKey          *ecdsa.PrivateKey
	vapidPubB64       string

	mu        sync.Mutex
	active    int
	watchers  map[uint64]chan struct{}
	nextWatch uint64
}

// NewServer constructs a JMAP protocol handler backed by auth, accounts, and dir.
func NewServer(auth directory.Authenticator, accounts directory.Accounts, dir JMAPDirectory, hostname string) *Server {
	s := &Server{
		auth:     auth,
		accounts: accounts,
		dir:      dir,
		hostname: hostname,
		watchers: map[uint64]chan struct{}{},
	}
	s.SetPushSecret("")
	return s
}

// SetSpool wires the outbound relay spool for EmailSubmission/set.
func (s *Server) SetSpool(sp *relay.Spool) { s.spool = sp }

// SetNotify wires the shared wake bus for real-time EventSource push updates.
func (s *Server) SetNotify(c *notify.Consumer) { s.notifier = c }

// SetPushSecret configures the server's deterministic VAPID P-256 signing key.
func (s *Server) SetPushSecret(secret string) {
	key, pub := initVAPIDKey(secret)
	s.mu.Lock()
	s.vapidKey = key
	s.vapidPubB64 = pub
	s.mu.Unlock()
}

func (s *Server) addWatcher() (uint64, <-chan struct{}) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	if s.watchers == nil {
		s.watchers = map[uint64]chan struct{}{}
	}
	s.nextWatch++
	id := s.nextWatch
	s.watchers[id] = ch
	s.mu.Unlock()
	return id, ch
}

func (s *Server) removeWatcher(id uint64) {
	s.mu.Lock()
	delete(s.watchers, id)
	s.mu.Unlock()
}

func (s *Server) notifyWatchers() {
	s.mu.Lock()
	for _, ch := range s.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.mu.Unlock()
}

// AccountIDFor derives an opaque, URL-safe, deterministic JMAP accountId from email.
func AccountIDFor(email string) string {
	sum := sha256.Sum256([]byte("hermex-jmap:" + strings.ToLower(strings.TrimSpace(email))))
	return "u" + hex.EncodeToString(sum[:8])
}

// MailboxID formats a numeric folder ID as a stable JMAP Mailbox ID.
func MailboxID(fid int64) string {
	return "mb" + strings.TrimSpace(formatInt(fid))
}

// Handler returns the HTTP mux serving /.well-known/jmap and /jmap/... endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jmap", s.handleWellKnown)
	mux.HandleFunc("/jmap/session", s.handleSession)
	mux.HandleFunc("/jmap/api", s.handleAPI)
	mux.HandleFunc("/jmap/upload/", s.handleUpload)
	mux.HandleFunc("/jmap/download/", s.handleDownload)
	mux.HandleFunc("/jmap/eventsource", s.handleEventSource)
	mux.HandleFunc("/jmap/ws", s.handleWebSocket)
	return mux
}

func defaultJMAPSettings() directory.JMAPSettings {
	return directory.JMAPSettings{
		MaxRequestBytes:       directory.DefaultJMAPMaxRequestBytes,
		MaxUploadBytes:        directory.DefaultJMAPMaxUploadBytes,
		MaxConcurrentRequests: directory.DefaultJMAPMaxConcurrentReq,
		MaxCallsInRequest:     directory.DefaultJMAPMaxCallsInRequest,
		MaxObjectsInGet:       directory.DefaultJMAPMaxObjectsInGet,
		MaxObjectsInSet:       directory.DefaultJMAPMaxObjectsInSet,
		PushEnabled:           directory.DefaultJMAPPushEnabled,
		WebSocketEnabled:      directory.DefaultJMAPWebSocketEnabled,
		MaxSizeBlobSet:        directory.DefaultJMAPMaxSizeBlobSet,
		MaxPushSubscriptions:  directory.DefaultJMAPMaxPushSubscriptions,
	}
}

func (s *Server) liveJMAPSettings() directory.JMAPSettings {
	def := defaultJMAPSettings()
	if s.dir == nil {
		return def
	}
	cur, ok, err := s.dir.GetJMAPSettings()
	if err != nil || !ok {
		return def
	}
	return fillJMAPDefaults(cur, def)
}

func fillJMAPDefaults(cur, def directory.JMAPSettings) directory.JMAPSettings {
	if cur.MaxRequestBytes <= 0 {
		cur.MaxRequestBytes = def.MaxRequestBytes
	}
	if cur.MaxUploadBytes <= 0 {
		cur.MaxUploadBytes = def.MaxUploadBytes
	}
	if cur.MaxConcurrentRequests <= 0 {
		cur.MaxConcurrentRequests = def.MaxConcurrentRequests
	}
	if cur.MaxCallsInRequest <= 0 {
		cur.MaxCallsInRequest = def.MaxCallsInRequest
	}
	if cur.MaxObjectsInGet <= 0 {
		cur.MaxObjectsInGet = def.MaxObjectsInGet
	}
	if cur.MaxObjectsInSet <= 0 {
		cur.MaxObjectsInSet = def.MaxObjectsInSet
	}
	if cur.MaxSizeBlobSet <= 0 {
		cur.MaxSizeBlobSet = def.MaxSizeBlobSet
	}
	if cur.MaxPushSubscriptions <= 0 {
		cur.MaxPushSubscriptions = def.MaxPushSubscriptions
	}
	return cur
}

func (s *Server) liveSieveSettings() directory.SieveSettings {
	def := directory.SieveSettings{
		RuleMode:       directory.DefaultSieveRuleMode,
		MaxScriptBytes: directory.DefaultSieveMaxScriptBytes,
		MaxScripts:     directory.DefaultSieveMaxScripts,
		MaxActions:     directory.DefaultSieveMaxActions,
		MaxRedirects:   directory.DefaultSieveMaxRedirects,
	}
	if s.dir == nil {
		return def
	}
	cur, ok, err := s.dir.GetSieveSettings()
	if err != nil || !ok {
		return def
	}
	if cur.MaxScriptBytes <= 0 {
		cur.MaxScriptBytes = def.MaxScriptBytes
	}
	if cur.MaxScripts <= 0 {
		cur.MaxScripts = def.MaxScripts
	}
	if cur.MaxActions <= 0 {
		cur.MaxActions = def.MaxActions
	}
	if cur.MaxRedirects <= 0 {
		cur.MaxRedirects = def.MaxRedirects
	}
	return cur
}

func (s *Server) acquireSlot(limit int) bool {
	if limit <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= limit {
		return false
	}
	s.active++
	return true
}

func (s *Server) releaseSlot(counted bool) {
	if !counted {
		return
	}
	s.mu.Lock()
	if s.active > 0 {
		s.active--
	}
	s.mu.Unlock()
}

func (s *Server) writeJSONStatus(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		s.logErr("json.marshal", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if _, err := w.Write(raw); err != nil {
		s.logErr("http.write", err)
	}
}

func (s *Server) logErr(name string, err error) {
	if s.Logger == nil || err == nil {
		return
	}
	s.Logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.JMAP,
		Name:      name,
		Err:       err.Error(),
	})
}

func closeStoreLogged(s *Server, st *objectstore.Store) {
	if st == nil {
		return
	}
	if err := st.Close(); err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		s.logErr("store.close", err)
	}
}
