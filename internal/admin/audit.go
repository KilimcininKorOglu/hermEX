package admin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

type auditKey struct{}

type auditCapture struct {
	recorded      atomic.Bool
	correlationID string
	mu            sync.Mutex
	actorHint     string
	actorIDHint   int64
}

func (c *auditCapture) setActorHint(login string, uid int64) {
	c.mu.Lock()
	if login != "" {
		c.actorHint = login
	}
	if uid > 0 {
		c.actorIDHint = uid
	}
	c.mu.Unlock()
}

func (c *auditCapture) hint() (string, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.actorHint, c.actorIDHint
}

type auditStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *auditStatusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *auditStatusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *auditStatusWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *auditStatusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func newAuditCorrelationID() string {
	b := make([]byte, 12)
	n, err := rand.Read(b)
	if err != nil || n != len(b) {
		return "corr-fallback"
	}
	return hex.EncodeToString(b)
}

func requestCorrelationID(r *http.Request) string {
	if r == nil {
		return newAuditCorrelationID()
	}
	if capVal, ok := r.Context().Value(auditKey{}).(*auditCapture); ok && capVal.correlationID != "" {
		return capVal.correlationID
	}
	if ic, ok := r.Context().Value(mcpInternalKey{}).(mcpInternalCall); ok && ic.correlationID != "" {
		return ic.correlationID
	}
	if rid := strings.TrimSpace(r.Header.Get("X-Request-Id")); rid != "" && len(rid) <= 64 {
		return rid
	}
	return newAuditCorrelationID()
}

func setAuditActorHint(r *http.Request, login string, uid int64) {
	if r == nil {
		return
	}
	if capVal, ok := r.Context().Value(auditKey{}).(*auditCapture); ok {
		capVal.setActorHint(login, uid)
	}
}

func (s *Server) withAuditMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !shouldAuditHTTP(r) {
			next.ServeHTTP(w, r)
			return
		}
		capVal := &auditCapture{correlationID: requestCorrelationID(r)}
		sw := &auditStatusWriter{ResponseWriter: w}
		req := r.WithContext(context.WithValue(r.Context(), auditKey{}, capVal))
		next.ServeHTTP(sw, req)
		if capVal.recorded.Load() {
			return
		}
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		ev := s.inferHTTPAuditEvent(req, status, capVal)
		s.persistAuditEvent(req, ev)
	})
}

func shouldAuditHTTP(r *http.Request) bool {
	p := r.URL.Path
	if p == "/admin/mcp" || strings.HasPrefix(p, "/scim/v2/") || strings.HasPrefix(p, "/admin/static/") || p == "/admin/ui/prefs" {
		return false
	}
	if isUnsafeMethod(r.Method) {
		return true
	}
	return isSensitiveExportPath(p)
}

func isSensitiveExportPath(p string) bool {
	if isEDiscoveryAuditGetPath(p) {
		return true
	}
	if isQuarantineInspectGetPath(p) {
		return true
	}
	return strings.HasSuffix(p, "/export-mbox") ||
		strings.HasSuffix(p, "/export-pst") ||
		strings.HasSuffix(p, "/export-msg") ||
		strings.HasSuffix(p, "/export-contacts") ||
		p == "/admin/ui/migration/export" ||
		p == "/admin/ui/migration/export-contacts" ||
		p == "/admin/audit/export"
}

func isQuarantineInspectGetPath(p string) bool {
	if strings.HasPrefix(p, "/admin/av-quarantine/") && p != "/admin/av-quarantine/settings" {
		return true
	}
	if strings.HasPrefix(p, "/admin/phishing-reports/") {
		return true
	}
	if strings.HasPrefix(p, "/admin/ui/avquarantine/") {
		return strings.HasSuffix(p, "/inspect") || strings.HasSuffix(p, "/download")
	}
	if strings.HasPrefix(p, "/admin/ui/phishing-reports/") {
		return true
	}
	return false
}

func isEDiscoveryAuditGetPath(p string) bool {
	if strings.HasSuffix(p, "/ediscovery/export") {
		return true
	}
	if strings.HasPrefix(p, "/admin/ediscovery/") {
		return strings.HasSuffix(p, "/export") || strings.HasSuffix(p, "/download") ||
			strings.HasSuffix(p, "/manifest") || strings.Contains(p, "/preview/")
	}
	if strings.HasPrefix(p, "/admin/ui/ediscovery/") {
		return strings.HasSuffix(p, "/download") || strings.Contains(p, "/preview")
	}
	return false
}

// auditSettingChangeReq records a security-relevant setting change with full HTTP,
// session, MCP token, IP, and correlation metadata while marking the HTTP middleware
// capture recorded so no duplicate entry is emitted.
func (s *Server) auditSettingChangeReq(r *http.Request, actor, setting string, fields logging.Fields) {
	cloned := cloneFields(fields)
	cloned["setting"] = setting
	s.logger.Emit(logging.Event{
		Level:     logging.LevelInfo,
		Subsystem: logging.Admin,
		Name:      "setting.change",
		User:      actor,
		Fields:    cloned,
	})
	ev := directory.AuditEvent{
		Category:    categoryForAction(setting),
		Action:      setting,
		Outcome:     directory.AuditOutcomeSuccess,
		Actor:       actor,
		ActorType:   directory.AuditActorAdmin,
		DetailsJSON: encodeSanitizedDetails(fields),
	}
	s.enrichScopeFromFields(&ev, fields)
	s.recordAudit(r, ev)
}

func cloneFields(in logging.Fields) logging.Fields {
	out := logging.Fields{}
	maps.Copy(out, in)
	return out
}

func (s *Server) enrichScopeFromFields(ev *directory.AuditEvent, fields logging.Fields) {
	if fields == nil {
		return
	}
	if v, ok := fields["domain_id"]; ok {
		ev.DomainID = anyInt64(v)
	}
	if v, ok := fields["org_id"]; ok {
		ev.OrgID = anyInt64(v)
	}
	keys := []string{"target", "email", "domain"}
	for idx := range keys {
		if str, ok := fields[keys[idx]].(string); ok && str != "" && ev.Target == "" {
			ev.Target = str
		}
	}
}

func anyInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case string:
		id, err := strconv.ParseInt(n, 10, 64)
		if err == nil {
			return id
		}
	}
	return 0
}

// recordAudit stores a correlated audit event from an HTTP/MCP request and marks the
// middleware capture recorded so each action produces exactly one entry.
func (s *Server) recordAudit(r *http.Request, ev directory.AuditEvent) {
	if r != nil {
		if capVal, ok := r.Context().Value(auditKey{}).(*auditCapture); ok {
			capVal.recorded.Store(true)
		}
	}
	s.persistAuditEvent(r, ev)
}

func (s *Server) attachActiveJITAuditTags(ev *directory.AuditEvent) {
	if ev.ActorUserID <= 0 {
		return
	}
	st, ok := s.jitStore()
	if !ok {
		return
	}
	ids, err := st.ActiveJITGrantIDsForUser(ev.ActorUserID, time.Now().Unix())
	if err != nil || len(ids) == 0 {
		return
	}
	obj := map[string]any{}
	if uErr := json.Unmarshal([]byte(ev.DetailsJSON), &obj); uErr != nil {
		obj = map[string]any{}
	}
	obj["jit_grant_ids"] = ids
	if raw, mErr := json.Marshal(obj); mErr == nil {
		ev.DetailsJSON = string(raw)
	}
}

func (s *Server) persistAuditEvent(r *http.Request, ev directory.AuditEvent) {
	if s.dir == nil {
		return
	}
	s.populateRequestAuditMeta(r, &ev)
	s.resolveAuditScope(&ev)
	if ev.DetailsJSON == "" {
		ev.DetailsJSON = "{}"
	}
	s.attachActiveJITAuditTags(&ev)
	recID, err := s.dir.RecordAuditEvent(ev)
	if err != nil || recID < 0 {
		errMsg := "negative audit record id"
		if err != nil {
			errMsg = err.Error()
		}
		s.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.Admin,
			Name: "audit.record.fail", User: ev.Actor, Err: errMsg,
		})
	}
	s.logger.Emit(logging.Event{
		Level:      logging.LevelInfo,
		Subsystem:  logging.Admin,
		Name:       "audit." + ev.Action,
		User:       ev.Actor,
		RemoteAddr: ev.RemoteIP,
		Fields: logging.Fields{
			"source":         ev.Source,
			"category":       ev.Category,
			"outcome":        ev.Outcome,
			"target_type":    ev.TargetType,
			"target":         ev.Target,
			"auth_token_id":  ev.AuthTokenID,
			"correlation_id": ev.CorrelationID,
		},
	})
}

func (s *Server) populateRequestAuditMeta(r *http.Request, ev *directory.AuditEvent) {
	if ev.ActorType == "" {
		ev.ActorType = directory.AuditActorAdmin
	}
	if ev.Outcome == "" {
		ev.Outcome = directory.AuditOutcomeSuccess
	}
	if r == nil {
		if ev.Source == "" {
			ev.Source = directory.AuditSourceAdminAPI
		}
		return
	}
	if ev.CorrelationID == "" {
		ev.CorrelationID = requestCorrelationID(r)
	}
	if ic, ok := r.Context().Value(mcpInternalKey{}).(mcpInternalCall); ok {
		s.applyMCPAuditMeta(r, ic, ev)
		return
	}
	s.applyHTTPAuditMeta(r, ev)
}

func (s *Server) applyMCPAuditMeta(r *http.Request, ic mcpInternalCall, ev *directory.AuditEvent) {
	if ev.Source == "" {
		ev.Source = directory.AuditSourceMCP
	}
	if ev.Actor == "" {
		ev.Actor = ic.claims.Login
	}
	if ev.ActorUserID == 0 {
		ev.ActorUserID = ic.claims.UserID
	}
	ev.AuthMethod = "mcp_token"
	ev.AuthTokenID = ic.tokenID
	ev.AuthTokenName = ic.tokenName
	if ev.SessionID == "" && ic.tokenID > 0 {
		ev.SessionID = fmt.Sprintf("mcp:%d", ic.tokenID)
	}
	if ev.RemoteIP == "" {
		ev.RemoteIP = firstNonEmptyStr(ic.remoteIP, serve.ClientAddr(r))
	}
}

func (s *Server) applyHTTPAuditMeta(r *http.Request, ev *directory.AuditEvent) {
	ev.Source = firstNonEmptyStr(ev.Source, httpSourceForPath(r.URL.Path))
	ev.RemoteIP = firstNonEmptyStr(ev.RemoteIP, serve.ClientAddr(r))
	if cl, ok := s.sessionClaimsFromRequest(r); ok {
		ev.Actor = firstNonEmptyStr(ev.Actor, cl.Login)
		if ev.ActorUserID == 0 {
			ev.ActorUserID = cl.UserID
		}
		ev.SessionID = firstNonEmptyStr(ev.SessionID, cl.Jti)
		ev.AuthMethod = firstNonEmptyStr(ev.AuthMethod, "session_cookie")
		return
	}
	s.applyHintActor(r, ev)
}

func (s *Server) applyHintActor(r *http.Request, ev *directory.AuditEvent) {
	capVal, ok := r.Context().Value(auditKey{}).(*auditCapture)
	if !ok || ev.Actor != "" {
		return
	}
	hintActor, hintUID := capVal.hint()
	ev.Actor = hintActor
	if ev.ActorUserID == 0 {
		ev.ActorUserID = hintUID
	}
}

func httpSourceForPath(path string) string {
	if strings.HasPrefix(path, "/admin/ui/") {
		return directory.AuditSourceAdminUI
	}
	return directory.AuditSourceAdminAPI
}

func (s *Server) sessionClaimsFromRequest(r *http.Request) (claims, bool) {
	if cl := claimsOf(r); cl.Login != "" || cl.UserID > 0 {
		return cl, true
	}
	if len(s.secret) == 0 {
		return claims{}, false
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return claims{}, false
	}
	cl, err := verifyToken(s.secret, c.Value)
	if err != nil {
		return claims{}, false
	}
	return cl, true
}

func firstNonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (s *Server) resolveAuditScope(ev *directory.AuditEvent) {
	if s.dir == nil || (ev.DomainID > 0 && ev.OrgID > 0) || ev.Target == "" {
		return
	}
	if strings.Contains(ev.Target, "@") {
		s.resolveEmailAuditScope(ev)
		return
	}
	s.resolveDomainAuditScope(ev)
	if ev.DomainID > 0 && ev.OrgID == 0 {
		s.fillOrgFromDomainID(ev, ev.DomainID)
	}
}

func (s *Server) resolveEmailAuditScope(ev *directory.AuditEvent) {
	if u, ok, err := s.dir.GetUser(ev.Target); err == nil && ok && u.DomainID > 0 {
		ev.DomainID = u.DomainID
		s.fillOrgFromDomainID(ev, u.DomainID)
		return
	}
	if at := strings.LastIndexByte(ev.Target, '@'); at >= 0 {
		s.fillScopeFromDomainName(ev, ev.Target[at+1:])
	}
}

func (s *Server) resolveDomainAuditScope(ev *directory.AuditEvent) {
	if ev.DomainID > 0 {
		return
	}
	if id, err := strconv.ParseInt(ev.Target, 10, 64); err == nil && id > 0 && ev.TargetType == "domain" {
		ev.DomainID = id
		return
	}
	s.fillScopeFromDomainName(ev, ev.Target)
}

func (s *Server) fillScopeFromDomainName(ev *directory.AuditEvent, domain string) {
	domID, orgID, ok, err := s.dir.DomainScope(domain)
	if err == nil && ok {
		if ev.DomainID == 0 {
			ev.DomainID = domID
		}
		if ev.OrgID == 0 {
			ev.OrgID = orgID
		}
	}
}

func (s *Server) fillOrgFromDomainID(ev *directory.AuditEvent, domainID int64) {
	if ev.OrgID > 0 || domainID <= 0 {
		return
	}
	dd, ok, err := s.dir.GetDomain(domainID)
	if err == nil && ok && dd.Name != "" {
		domID, orgID, sOk, sErr := s.dir.DomainScope(dd.Name)
		if sErr == nil && sOk && domID > 0 {
			ev.OrgID = orgID
		}
	}
}

func outcomeFromHTTPStatus(status int) string {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return directory.AuditOutcomeDenied
	case status >= 400:
		return directory.AuditOutcomeFailure
	default:
		return directory.AuditOutcomeSuccess
	}
}

func (s *Server) inferHTTPAuditEvent(r *http.Request, status int, capVal *auditCapture) directory.AuditEvent {
	cat, act, tType, target := inferAuditRoute(r)
	actor := ""
	var actorUID int64
	if capVal != nil {
		actor, actorUID = capVal.hint()
	}
	details := map[string]any{
		"method":      r.Method,
		"path":        r.URL.Path,
		"http_status": status,
	}
	return directory.AuditEvent{
		Source:        httpSourceForPath(r.URL.Path),
		Category:      cat,
		Action:        act,
		Outcome:       outcomeFromHTTPStatus(status),
		Actor:         actor,
		ActorUserID:   actorUID,
		ActorType:     directory.AuditActorAdmin,
		CorrelationID: requestCorrelationID(r),
		RemoteIP:      serve.ClientAddr(r),
		TargetType:    tType,
		Target:        target,
		DetailsJSON:   encodeSanitizedDetails(details),
	}
}

var routeAuditPrefixRules = []struct {
	prefix     string
	category   string
	actionBase string
	targetType string
}{
	{"/users", "user", "user", "user"},
	{"/domains", "domain", "domain", "domain"},
	{"/orgs", "org", "org", "org"},
	{"/roles", "role", "role", "role"},
	{"/mcp-tokens", "token", "mcp_token", "mcp_token"},
	{"/scim/tokens", "token", "scim_token", "scim_token"},
	{"/public-folders", "public_folder", "public_folder", "public_folder"},
}

func isAuthRoutePath(p string) bool {
	return strings.Contains(p, "/login") || strings.Contains(p, "/logout") ||
		strings.Contains(p, "/2fa") || strings.Contains(p, "/second-factor") ||
		(!strings.Contains(p, "/users/") && strings.Contains(p, "/webauthn"))
}

func inferAuditRoute(r *http.Request) (category, action, targetType, target string) {
	p := r.URL.Path
	target = inferPathTarget(r)
	if isAuthRoutePath(p) {
		return "auth", inferAuthAction(p), "session", target
	}
	for idx := range routeAuditPrefixRules {
		rule := routeAuditPrefixRules[idx]
		if strings.Contains(p, rule.prefix) {
			return rule.category, inferResourceAction(rule.actionBase, r.Method, p), rule.targetType, target
		}
	}
	cat := categoryForPath(p)
	return cat, inferResourceAction(cat, r.Method, p), inferTargetType(p), target
}

func inferAuthAction(p string) string {
	switch {
	case strings.Contains(p, "/logout"):
		return "auth.logout"
	case strings.Contains(p, "/2fa") || strings.Contains(p, "/second-factor"):
		return "auth.2fa"
	case strings.Contains(p, "/webauthn/register"):
		return "auth.passkey_register"
	case strings.Contains(p, "/webauthn/credentials"):
		return "auth.passkey_manage"
	case strings.Contains(p, "/webauthn/recovery-codes"):
		return "auth.recovery_codes"
	case strings.Contains(p, "/webauthn"):
		return "auth.passkey"
	default:
		return "auth.login"
	}
}

func isDirectoryPath(p string) bool {
	prefixes := []string{"/aliases", "/mlists", "/contacts", "/rooms", "/ldap", "/oauth", "/sso"}
	for i := range prefixes {
		if strings.Contains(p, prefixes[i]) {
			return true
		}
	}
	return false
}

func categoryForPath(p string) string {
	switch {
	case isDirectoryPath(p):
		return "directory"
	case strings.Contains(p, "/migration") || strings.Contains(p, "/export"):
		return "mailbox"
	case strings.Contains(p, "/audit"):
		return "audit"
	default:
		return "system"
	}
}

func inferTargetType(p string) string {
	switch {
	case strings.Contains(p, "/aliases"):
		return "alias"
	case strings.Contains(p, "/mlists"):
		return "mlist"
	case strings.Contains(p, "/contacts"):
		return "contact"
	case strings.Contains(p, "/rooms"):
		return "room"
	case strings.Contains(p, "/migration"):
		return "migration"
	case strings.Contains(p, "/oauth"):
		return oauthTargetType(p)
	case strings.Contains(p, "/sso"):
		return ssoTargetType(p)
	default:
		return "setting"
	}
}

func ssoTargetType(p string) string {
	switch {
	case strings.Contains(p, "/sso/providers"):
		return "sso_provider"
	case strings.Contains(p, "/sso/bindings"):
		return "sso_binding"
	default:
		return "sso"
	}
}

func oauthTargetType(p string) string {
	switch {
	case strings.Contains(p, "/oauth/providers"):
		return "oauth_provider"
	case strings.Contains(p, "/oauth/bindings"):
		return "oauth_binding"
	case strings.Contains(p, "/oauth/clients"):
		return "oauth_client"
	case strings.Contains(p, "/oauth/grants"):
		return "oauth_grant"
	default:
		return "oauth"
	}
}

func inferResourceAction(prefix, method, p string) string {
	if sub := pathActionSuffix(p); sub != "" {
		return prefix + "." + sub
	}
	switch method {
	case http.MethodPost:
		return prefix + ".create"
	case http.MethodPut, http.MethodPatch:
		return prefix + ".update"
	case http.MethodDelete:
		return prefix + ".delete"
	default:
		return prefix + ".access"
	}
}

func pathActionSuffix(p string) string {
	trimmed := strings.TrimSuffix(p, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) == 0 {
		return ""
	}
	last := parts[len(parts)-1]
	switch last {
	case "delete", "purge", "clear", "grant", "revoke", "cancel", "resume", "retry", "enable", "activate", "generate", "release", "export", "verify", "reset", "sync", "passwd", "password", "change-password", "folder-perms", "sendas", "sendonbehalf", "sentcopy", "storeowners", "delegates", "altnames", "aliases", "forward", "oof", "quota", "contact", "hide", "syncpolicy", "defaults":
		return strings.ReplaceAll(last, "-", "_")
	}
	return ""
}

func inferPathTarget(r *http.Request) string {
	pathKeys := []string{"email", "domainID", "orgID", "roleID", "id", "addr"}
	for idx := range pathKeys {
		if v := strings.TrimSpace(r.PathValue(pathKeys[idx])); v != "" {
			return v
		}
	}
	queryKeys := []string{"email", "owner", "domain", "user", "target"}
	for idx := range queryKeys {
		if v := strings.TrimSpace(r.URL.Query().Get(queryKeys[idx])); v != "" {
			return v
		}
	}
	return ""
}

func categoryForAction(setting string) string {
	switch {
	case strings.HasPrefix(setting, "user."):
		return "user"
	case strings.HasPrefix(setting, "domain."), setting == "catchall", setting == "split_domain", strings.HasPrefix(setting, "dkim"), strings.HasPrefix(setting, "av_"):
		return "domain"
	case strings.HasPrefix(setting, "role."):
		return "role"
	case strings.HasPrefix(setting, "ediscovery"):
		return "ediscovery"
	case strings.HasPrefix(setting, "dlp"), strings.HasPrefix(setting, "journal"), strings.HasPrefix(setting, "litigation"), strings.HasPrefix(setting, "moderation"), strings.HasPrefix(setting, "transport"):
		return "compliance"
	case strings.HasPrefix(setting, "audit"):
		return "audit"
	default:
		return "system"
	}
}

// sanitizeDetailsMap masks secret-like fields recursively so credentials and tokens
// are never persisted in audit_events.
func sanitizeDetailsMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveAuditKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			out[k] = sanitizeDetailsMap(sub)
			continue
		}
		out[k] = v
	}
	return out
}

func isSensitiveAuditKey(key string) bool {
	lk := strings.ToLower(key)
	toks := []string{"password", "passwd", "secret", "token", "private_key", "key_pem", "totp", "recovery", "passphrase", "source_pass"}
	for idx := range toks {
		if strings.Contains(lk, toks[idx]) && lk != "auth_token_id" && lk != "auth_token_name" && lk != "token_prefix" && lk != "token_id" {
			return true
		}
	}
	return false
}

func encodeSanitizedDetails(fields any) string {
	if fields == nil {
		return "{}"
	}
	var rawMap map[string]any
	switch f := fields.(type) {
	case logging.Fields:
		rawMap = map[string]any(f)
	case map[string]any:
		rawMap = f
	default:
		b, err := json.Marshal(fields)
		if err != nil {
			return "{}"
		}
		return string(b)
	}
	b, err := json.Marshal(sanitizeDetailsMap(rawMap))
	if err != nil {
		return "{}"
	}
	return string(b)
}

// auditOld is the value an audit entry records as a setting's previous state: the
// stored value, or "unreadable" when reading it failed, so the entry never claims
// an empty previous value that was not stored.
func auditOld(v any, err error) any {
	if err != nil {
		return "unreadable"
	}
	return v
}

func (s *Server) recordLoginAudit(r *http.Request, login string, uid int64, authMethod, sessionTok, action, outcome string, details map[string]any) {
	sessID := ""
	if sessionTok != "" && len(s.secret) > 0 {
		if cl, err := verifyToken(s.secret, sessionTok); err == nil {
			sessID = cl.Jti
		}
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "auth",
		Action:      action,
		Outcome:     outcome,
		Actor:       login,
		ActorUserID: uid,
		ActorType:   directory.AuditActorAdmin,
		AuthMethod:  authMethod,
		SessionID:   sessID,
		TargetType:  "session",
		Target:      login,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}
