package gateway

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

const webmailSessionCookie = "hermex_session"

// ClusterProxyConfig configures transparent user-affinity routing between pods.
type ClusterProxyConfig struct {
	Router         *cluster.Router
	InternalSecret []byte
	WebmailSecret  []byte
	Logger         *logging.Logger
}

type proxyPool struct {
	transport *http.Transport
	cache     sync.Map
}

func newProxyPool() *proxyPool {
	return &proxyPool{
		transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- gateway internal hop to peer gateway presents self-signed/internal certs
		},
	}
}

func (p *proxyPool) get(router *cluster.Router, nodeID int, target string) (*httputil.ReverseProxy, error) {
	if cached, ok := p.cache.Load(target); ok {
		if rp, valid := cached.(*httputil.ReverseProxy); valid {
			return rp, nil
		}
	}
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, err
	}
	rp := buildReverseProxy(u, p.transport, router, nodeID)
	actual, loaded := p.cache.LoadOrStore(target, rp)
	if loaded {
		if out, valid := actual.(*httputil.ReverseProxy); valid {
			return out, nil
		}
	}
	return rp, nil
}

func buildReverseProxy(u *url.URL, transport http.RoundTripper, router *cluster.Router, nodeID int) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host
			if xff := pr.In.Header.Get("X-Forwarded-For"); xff != "" {
				pr.Out.Header.Set("X-Forwarded-For", xff)
			}
		},
		Transport:     transport,
		FlushInterval: -1,
		ModifyResponse: func(res *http.Response) error {
			sanitizeProxiedSecurityHeaders(res.Header)
			dropProxiedRequestIDIfOwned(res)
			recordGatewayUpstreamHealth(router, nodeID, res.StatusCode, res.Status)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, pErr error) {
			if router != nil && nodeID >= 0 && pErr != nil {
				router.RecordNodeFailure(nodeID, pErr.Error())
			}
			w.Header().Set("Retry-After", "10")
			writeGatewayError(w, r, http.StatusServiceUnavailable,
				"Service unavailable",
				"The target mailbox node is temporarily unreachable. Please try again in a moment.")
		},
	}
}

func recordGatewayUpstreamHealth(router *cluster.Router, nodeID, statusCode int, statusText string) {
	if router == nil || nodeID < 0 {
		return
	}
	if statusCode >= http.StatusInternalServerError {
		router.RecordNodeFailure(nodeID, "gateway upstream "+statusText)
		return
	}
	router.RecordNodeSuccess(nodeID, 0, false)
}

// WithClusterProxy routes authenticated HTTP requests to the user's assigned
// homeserver pod when it differs from the local node, enforcing HMAC hop guards.
func WithClusterProxy(cfg ClusterProxyConfig, next http.Handler) http.Handler {
	if cfg.Router == nil {
		return next
	}
	pool := newProxyPool()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveClusterRequest(w, r, cfg, pool, next)
	})
}

func serveClusterRequest(w http.ResponseWriter, r *http.Request, cfg ClusterProxyConfig, pool *proxyPool, next http.Handler) {
	inHop, trustedAddr, trusted := cluster.InboundHop(r, cfg.InternalSecret, time.Now())
	lowerPath := strings.ToLower(r.URL.Path)
	if isReadyzRequest(r, lowerPath) {
		writeGatewayReadyz(w, r, cfg.Router)
		return
	}
	if strings.HasPrefix(lowerPath, "/_internal/cluster/") {
		if !trusted {
			writeGatewayError(w, r, http.StatusForbidden, "Forbidden", "Inter-pod authentication required.")
			return
		}
		next.ServeHTTP(w, r)
		return
	}
	if !trusted {
		r.Header.Del(cluster.HeaderHop)
		r.Header.Del(cluster.HeaderInternalAuth)
	}
	clientAddr := resolveOriginAddr(r, trustedAddr)
	if user := extractRequestUser(r, lowerPath, cfg.WebmailSecret); user != "" && cfg.Router.IsMailboxLocked(user) {
		w.Header().Set("Retry-After", "5")
		writeGatewayError(w, r, http.StatusServiceUnavailable, http.StatusText(http.StatusServiceUnavailable), "Mailbox move in progress. Please retry shortly.")
		return
	}
	targetURL, targetNodeID, directLocal, failStatus := decideClusterTarget(r, lowerPath, cfg)
	if failStatus != 0 {
		writeClusterFailure(w, r, failStatus)
		return
	}
	if directLocal {
		next.ServeHTTP(w, r)
		return
	}
	forwardToPod(w, r, targetNodeID, targetURL, inHop, clientAddr, cfg, pool)
}

func isReadyzRequest(r *http.Request, lowerPath string) bool {
	return lowerPath == "/readyz" && (r.Method == http.MethodGet || r.Method == http.MethodHead)
}

func resolveOriginAddr(r *http.Request, trustedAddr string) string {
	if strings.TrimSpace(trustedAddr) != "" {
		return trustedAddr
	}
	return serve.ClientAddr(r)
}

func writeGatewayReadyz(w http.ResponseWriter, r *http.Request, router *cluster.Router) {
	ds := router.LocalDrainState()
	ready := ds == "active"
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if !ready {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	if r.Method == http.MethodHead {
		return
	}
	if err := json.NewEncoder(w).Encode(map[string]any{"ready": ready, "drain_state": ds}); err != nil && r.Context().Err() == nil {
		return
	}
}

func writeClusterFailure(w http.ResponseWriter, r *http.Request, status int) {
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "30")
	}
	writeGatewayError(w, r, status, http.StatusText(status), "Mailbox backend node unavailable or in planned maintenance mode.")
}

func decideClusterTarget(r *http.Request, lowerPath string, cfg ClusterProxyConfig) (targetURL string, targetNodeID int, local bool, status int) {
	if !cfg.Router.EdgeOnly() && !cfg.Router.IsLocalDrainingOrMaintenance() && isSymmetricGlobalPath(lowerPath) {
		return "", -1, true, 0
	}
	if strings.HasPrefix(lowerPath, "/api/v1/public-folders") {
		if targetURL, nid, handled, local, st := resolvePublicFolderTarget(r, cfg); handled {
			return targetURL, nid, local, st
		}
	}
	if user := extractRequestUser(r, lowerPath, cfg.WebmailSecret); user != "" {
		if targetURL, nid, handled, local, status := resolveNamedUserTarget(cfg.Router, user); handled {
			return targetURL, nid, local, status
		}
	}
	if !cfg.Router.EdgeOnly() && !cfg.Router.IsLocalDrainingOrMaintenance() {
		return "", -1, true, 0
	}
	return decideDefaultTarget(cfg.Router)
}

func decideDefaultTarget(router *cluster.Router) (targetURL string, targetNodeID int, local bool, status int) {
	srv, ok := router.DefaultServer()
	if !ok {
		if router.IsLocalMaintenance() {
			return "", -1, false, http.StatusServiceUnavailable
		}
		if !router.EdgeOnly() {
			return "", -1, true, 0
		}
		return "", -1, false, http.StatusServiceUnavailable
	}
	if router.IsLocal(srv.ID) {
		return "", srv.ID, true, 0
	}
	if strings.TrimSpace(srv.InternalHTTPURL) == "" {
		return "", srv.ID, false, http.StatusServiceUnavailable
	}
	return srv.InternalHTTPURL, srv.ID, false, 0
}

func resolvePublicFolderTarget(r *http.Request, cfg ClusterProxyConfig) (targetURL string, nodeID int, handled, local bool, status int) {
	user := extractAuthUser(r, cfg.WebmailSecret)
	at := strings.LastIndexByte(user, '@')
	if at <= 0 {
		return "", -1, false, false, 0
	}
	dec, ok := cfg.Router.ResolveDomain(user[at+1:])
	if !ok {
		return "", -1, false, false, 0
	}
	return routeDecisionHTTP(dec)
}

func resolveNamedUserTarget(router *cluster.Router, user string) (targetURL string, nodeID int, handled, local bool, status int) {
	dec, ok := router.ResolveUser(user)
	if !ok {
		return "", -1, false, false, 0
	}
	return routeDecisionHTTP(dec)
}

func routeDecisionHTTP(dec cluster.RouteDecision) (targetURL string, nodeID int, handled, local bool, status int) {
	if dec.NodeMaintenance {
		return "", dec.NodeID, true, false, http.StatusServiceUnavailable
	}
	if dec.Local {
		return "", dec.NodeID, true, true, 0
	}
	if dec.NodeUnhealthy || !dec.HasServer || strings.TrimSpace(dec.Server.InternalHTTPURL) == "" {
		return "", dec.NodeID, true, false, http.StatusServiceUnavailable
	}
	return dec.Server.InternalHTTPURL, dec.NodeID, true, false, 0
}

func forwardToPod(w http.ResponseWriter, r *http.Request, targetNodeID int, targetURL string, inHop int, clientAddr string, cfg ClusterProxyConfig, pool *proxyPool) {
	if len(cfg.InternalSecret) == 0 {
		writeGatewayError(w, r, http.StatusServiceUnavailable, "Service unavailable", "Inter-pod cluster secret is not configured.")
		return
	}
	if inHop >= cluster.MaxHops {
		writeGatewayError(w, r, http.StatusLoopDetected, "Loop detected", "Inter-pod proxy hop limit exceeded.")
		return
	}
	rp, err := pool.get(cfg.Router, targetNodeID, targetURL)
	if err != nil || rp == nil {
		writeGatewayError(w, r, http.StatusServiceUnavailable, "Service unavailable", "Invalid target cluster node endpoint.")
		return
	}
	outReq := r.Clone(r.Context())
	if err := cluster.StampOutboundHTTP(outReq, cfg.InternalSecret, inHop, clientAddr, time.Now()); err != nil {
		writeGatewayError(w, r, http.StatusLoopDetected, "Loop detected", err.Error())
		return
	}
	if outReq.Header.Get("X-Forwarded-Proto") == "" && r.TLS != nil {
		outReq.Header.Set("X-Forwarded-Proto", "https")
	}
	rp.ServeHTTP(&strictCSPResponseWriter{ResponseWriter: w}, markGatewayRequestID(w, outReq))
}

func isSymmetricGlobalPath(lowerPath string) bool {
	if isSymmetricPublicPath(lowerPath) {
		return true
	}
	return strings.HasPrefix(lowerPath, "/oauth2/") ||
		strings.HasPrefix(lowerPath, "/api/v1/auth/sso/") ||
		strings.HasPrefix(lowerPath, "/api/v1/public/rooms/") ||
		strings.HasPrefix(lowerPath, "/rooms/") ||
		strings.HasPrefix(lowerPath, "/scim/")
}

func isSymmetricPublicPath(lowerPath string) bool {
	return strings.HasPrefix(lowerPath, "/tlsrpt") ||
		strings.HasPrefix(lowerPath, "/oab/") ||
		lowerPath == "/api/v1/branding" ||
		strings.HasPrefix(lowerPath, "/api/v1/branding/assets/") ||
		lowerPath == "/.well-known/oauth-authorization-server" ||
		strings.HasPrefix(lowerPath, "/.well-known/oauth-protected-resource") ||
		lowerPath == "/.well-known/openid-configuration" ||
		lowerPath == "/.well-known/jwks.json"
}

func extractRequestUser(r *http.Request, lowerPath string, webmailSecret []byte) string {
	if owner := extractNamedQueryEmail(r, "owner"); owner != "" {
		return owner
	}
	if davUser := extractDAVPathEmail(r.URL.Path); davUser != "" {
		return davUser
	}
	if anchor := strings.TrimSpace(r.Header.Get("X-AnchorMailbox")); strings.Contains(anchor, "@") {
		return strings.ToLower(anchor)
	}
	if strings.HasPrefix(lowerPath, "/ews/") {
		if imp := peekEWSImpersonationEmail(r); imp != "" {
			return imp
		}
	}
	if q := extractQueryEmail(r); q != "" {
		return q
	}
	return extractAuthUser(r, webmailSecret)
}

func extractAuthUser(r *http.Request, webmailSecret []byte) string {
	if u, _, ok := r.BasicAuth(); ok {
		if _, rest, cut := strings.Cut(u, `\`); cut {
			u = rest
		}
		if strings.Contains(u, "@") {
			return strings.ToLower(strings.TrimSpace(u))
		}
	}
	if email := extractBearerRoutingHint(r); email != "" {
		return email
	}
	return extractWebmailCookieEmail(r, webmailSecret, time.Now())
}

// extractBearerRoutingHint inspects an unverified JWT Bearer payload purely as a
// cluster routing hint; backends still perform full cryptographic verification.
func extractBearerRoutingHint(r *http.Request) string {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	scheme, tok, ok := strings.Cut(hdr, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return ""
	}
	for _, k := range []string{"email", "upn", "preferred_username", "sub"} {
		if v, ok := claims[k].(string); ok && strings.Contains(v, "@") {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return ""
}

func extractNamedQueryEmail(r *http.Request, name string) string {
	for k, vals := range r.URL.Query() {
		if strings.EqualFold(k, name) && len(vals) > 0 && strings.Contains(vals[0], "@") {
			return strings.ToLower(strings.TrimSpace(vals[0]))
		}
	}
	return ""
}

type peekedBody struct {
	io.Reader
	io.Closer
}

func peekEWSImpersonationEmail(r *http.Request) string {
	if r.Body == nil || r.Method != http.MethodPost {
		return ""
	}
	orig := r.Body
	head, err := io.ReadAll(io.LimitReader(orig, 4096))
	if err != nil {
		return ""
	}
	r.Body = peekedBody{Reader: io.MultiReader(bytes.NewReader(head), orig), Closer: orig}
	return parseEWSImpersonationXML(head)
}

func parseEWSImpersonationXML(head []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(head))
	inImp, inSID := false, false
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if end, done := elEndExchangeImp(tok); done {
			if end {
				return ""
			}
			continue
		}
		if addr, nextImp, nextSID, ok := matchImpersonationStart(dec, tok, inImp, inSID); ok {
			return addr
		} else {
			inImp, inSID = nextImp, nextSID
		}
	}
}

func elEndExchangeImp(tok xml.Token) (bool, bool) {
	el, ok := tok.(xml.EndElement)
	if !ok {
		return false, false
	}
	return el.Name.Local == "ExchangeImpersonation", true
}

func matchImpersonationStart(dec *xml.Decoder, tok xml.Token, inImp, inSID bool) (addr string, nextImp, nextSID, found bool) {
	el, ok := tok.(xml.StartElement)
	if !ok {
		return "", inImp, inSID, false
	}
	switch el.Name.Local {
	case "ExchangeImpersonation":
		return "", true, inSID, false
	case "ConnectingSID":
		return "", inImp, inImp, false
	case "PrimarySmtpAddress", "SmtpAddress":
		if inImp && inSID {
			if err := dec.DecodeElement(&addr, &el); err == nil && strings.Contains(addr, "@") {
				return strings.ToLower(strings.TrimSpace(addr)), true, true, true
			}
		}
	}
	return "", inImp, inSID, false
}

func extractWebmailCookieEmail(r *http.Request, secret []byte, now time.Time) string {
	if len(secret) == 0 {
		return ""
	}
	ck, err := r.Cookie(webmailSessionCookie)
	if err != nil || ck == nil {
		return ""
	}
	payloadB64, sig, ok := strings.Cut(ck.Value, ".")
	if !ok || !validWebmailSig(secret, payloadB64, sig) {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return ""
	}
	var claims struct {
		Email string `json:"email"`
		Exp   int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || now.Unix() >= claims.Exp {
		return ""
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if !strings.Contains(email, "@") {
		return ""
	}
	return email
}

func validWebmailSig(secret []byte, payload, sig string) bool {
	m := hmac.New(sha256.New, secret)
	if _, err := m.Write([]byte(payload)); err != nil {
		panic(err)
	}
	want := base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	return hmac.Equal([]byte(want), []byte(sig))
}

func extractQueryEmail(r *http.Request) string {
	for k, vals := range r.URL.Query() {
		switch strings.ToLower(k) {
		case "user", "email", "mailboxid":
			if len(vals) > 0 && strings.Contains(vals[0], "@") {
				return strings.ToLower(strings.TrimSpace(vals[0]))
			}
		}
	}
	return ""
}

func extractDAVPathEmail(p string) string {
	if !strings.HasPrefix(strings.ToLower(p), "/dav/") {
		return ""
	}
	for seg := range strings.SplitSeq(p, "/") {
		if strings.Contains(seg, "@") {
			return strings.ToLower(strings.TrimSpace(seg))
		}
	}
	return ""
}
