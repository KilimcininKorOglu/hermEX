package webmailapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

const userMCPSettingsCacheTTL = 5 * time.Second

// UserMCPStore is the directory capability backing /mcp/user and /api/v1/account/mcp/*.
type UserMCPStore interface {
	GetUserMCPSettings() (directory.UserMCPSettings, bool, error)
	CreateUserMCPToken(userID int64, name string, scopes []string, expiresAt int64) (string, directory.UserMCPTokenInfo, error)
	ListUserMCPTokens(userID int64, all bool) ([]directory.UserMCPTokenInfo, error)
	DeleteUserMCPToken(id, ownerUserID int64, allowAny bool) (bool, error)
	AuthenticateUserMCPToken(rawToken string) (directory.UserMCPTokenAuth, bool, error)
	LookupActiveUserMailboxForMCP(email string) (userID int64, mailbox string, ok bool, err error)
	ListUserMCPAuditEvents(email string, limit int) ([]directory.AuditEvent, error)
	UserID(username string) (int64, bool, error)
}

type userMCPInternalKey struct{}
type userMCPSessionKey struct{}

type userMCPSession struct {
	userID        int64
	email         string
	mailbox       string
	scopes        []string
	authMethod    string
	tokenID       int64
	tokenName     string
	remoteIP      string
	correlationID string
	cfg           directory.UserMCPSettings
}

type userMCPRateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
}

func newUserMCPRateLimiter() *userMCPRateLimiter {
	return &userMCPRateLimiter{buckets: make(map[string][]time.Time)}
}

func (l *userMCPRateLimiter) allow(user string, limit int, now time.Time) bool {
	if limit <= 0 {
		return false
	}
	cutoff := now.Add(-time.Minute)
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.buckets[user]
	kept := make([]time.Time, 0, len(prev)+1)
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		l.buckets[user] = kept
		return false
	}
	l.buckets[user] = append(kept, now)
	return true
}

func (s *Server) userMCPStore() (UserMCPStore, bool) {
	if st, ok := s.auth.(UserMCPStore); ok {
		return st, true
	}
	if st, ok := s.accounts.(UserMCPStore); ok {
		return st, true
	}
	return nil, false
}

func (s *Server) userMCPSettings(store UserMCPStore) (directory.UserMCPSettings, error) {
	now := time.Now()
	s.userMCPMu.Lock()
	if s.userMCPCachedSet && now.Before(s.userMCPCachedUntil) {
		cfg := s.userMCPCachedCfg
		s.userMCPMu.Unlock()
		return cfg, nil
	}
	s.userMCPMu.Unlock()

	cfg, found, err := store.GetUserMCPSettings()
	if err != nil {
		return directory.UserMCPSettings{}, err
	}
	if !found {
		cfg = directory.DefaultUserMCPSettings()
	}
	s.userMCPMu.Lock()
	s.userMCPCachedCfg = cfg
	s.userMCPCachedSet = true
	s.userMCPCachedUntil = now.Add(userMCPSettingsCacheTTL)
	s.userMCPMu.Unlock()
	return cfg, nil
}

func (s *Server) userMCPBaseURL() string {
	h := strings.TrimSpace(s.hostname)
	if h == "" {
		h = "localhost"
	}
	if strings.HasPrefix(h, "http://") || strings.HasPrefix(h, "https://") {
		return strings.TrimRight(h, "/")
	}
	return "https://" + h
}

func (s *Server) userMCPEndpointURL() string {
	return s.userMCPBaseURL() + "/mcp/user"
}

func (s *Server) userMCPMetadataURL() string {
	return s.userMCPBaseURL() + "/.well-known/oauth-protected-resource/mcp/user"
}

// handleOAuthProtectedResource serves RFC 9728 OAuth 2.0 Protected Resource Metadata.
func (s *Server) handleOAuthProtectedResource(w http.ResponseWriter, _ *http.Request) {
	base := s.userMCPBaseURL()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 base + "/mcp/user",
		"authorization_servers":    []string{base},
		"scopes_supported":         directory.AllUserMCPScopes,
		"bearer_methods_supported": []string{"header"},
	})
}

func (s *Server) writeUserMCPUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s"`, s.userMCPMetadataURL()))
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": msg})
}

func (s *Server) authenticateUserMCP(r *http.Request, store UserMCPStore, cfg directory.UserMCPSettings) (userMCPSession, int, string) {
	rawTok, ok := directory.ExtractBearerToken(r)
	if !ok {
		return userMCPSession{}, http.StatusUnauthorized, "missing bearer token"
	}
	sess, status, errMsg := s.resolveUserMCPCredential(r.Context(), store, rawTok)
	if status != http.StatusOK {
		return userMCPSession{}, status, errMsg
	}
	if s.userMCPLimiter == nil {
		s.userMCPLimiter = newUserMCPRateLimiter()
	}
	if !s.userMCPLimiter.allow(sess.email, cfg.RateLimitPerMin, time.Now()) {
		return userMCPSession{}, http.StatusTooManyRequests, "rate limit exceeded"
	}
	sess.cfg = cfg
	sess.remoteIP = serve.ClientAddr(r)
	sess.correlationID = newUserMCPCorrelationID()
	return sess, http.StatusOK, ""
}

func (s *Server) resolveUserMCPCredential(ctx context.Context, store UserMCPStore, rawTok string) (userMCPSession, int, string) {
	if strings.HasPrefix(rawTok, directory.UserMCPTokenPrefix) {
		auth, valid, err := store.AuthenticateUserMCPToken(rawTok)
		if err != nil {
			logError("user-mcp-token-auth", err, logging.Fields{})
			return userMCPSession{}, http.StatusInternalServerError, "authentication unavailable"
		}
		if !valid {
			return userMCPSession{}, http.StatusUnauthorized, "invalid or expired token"
		}
		return userMCPSession{
			userID:     auth.UserID,
			email:      strings.ToLower(auth.Username),
			mailbox:    auth.Mailbox,
			scopes:     auth.Scopes,
			authMethod: "user_mcp_token",
			tokenID:    auth.TokenID,
			tokenName:  auth.TokenName,
		}, http.StatusOK, ""
	}
	return s.resolveUserMCPOAuth(ctx, store, rawTok)
}

func (s *Server) resolveUserMCPOAuth(ctx context.Context, store UserMCPStore, rawTok string) (userMCPSession, int, string) {
	if s.oauthVerifier == nil {
		return userMCPSession{}, http.StatusUnauthorized, "invalid bearer token"
	}
	princ, err := s.oauthVerifier.VerifyBearerForMCP(ctx, rawTok)
	if err != nil {
		return userMCPSession{}, http.StatusUnauthorized, "invalid or insufficient oauth2 token"
	}
	uid, mailbox, ok, err := store.LookupActiveUserMailboxForMCP(princ.Email)
	if err != nil {
		logError("user-mcp-oauth-lookup", err, logging.Fields{"user": princ.Email})
		return userMCPSession{}, http.StatusInternalServerError, "account lookup failed"
	}
	if !ok {
		return userMCPSession{}, http.StatusForbidden, "account inactive or password change required"
	}
	return userMCPSession{
		userID:     uid,
		email:      strings.ToLower(princ.Email),
		mailbox:    mailbox,
		scopes:     princ.Scopes,
		authMethod: "oauth2_bearer",
		tokenID:    princ.GrantID,
		tokenName:  princ.Issuer,
	}, http.StatusOK, ""
}

func newUserMCPCorrelationID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return "umcp_" + hex.EncodeToString(buf)
}

func (s *Server) hasUserMCPScope(scopes []string, want string) bool {
	wl := strings.ToLower(strings.TrimSpace(want))
	for _, sc := range scopes {
		if strings.ToLower(strings.TrimSpace(sc)) == wl {
			return true
		}
	}
	return false
}

func (s *Server) recordUserMCPAudit(sess userMCPSession, action, outcome, targetType, target string, details map[string]any) {
	rawDetails := "{}"
	if len(details) > 0 {
		if b, err := json.Marshal(details); err == nil {
			rawDetails = string(b)
		}
	}
	ev := directory.AuditEvent{
		Source:        directory.AuditSourceUserMCP,
		Category:      "user_mcp",
		Action:        action,
		Outcome:       outcome,
		Actor:         sess.email,
		ActorUserID:   sess.userID,
		ActorType:     directory.AuditActorOwner,
		AuthMethod:    sess.authMethod,
		AuthTokenID:   sess.tokenID,
		AuthTokenName: sess.tokenName,
		CorrelationID: sess.correlationID,
		RemoteIP:      sess.remoteIP,
		TargetType:    targetType,
		Target:        target,
		DetailsJSON:   rawDetails,
	}
	if _, err := directory.RecordScopedAudit(s.accounts, ev, sess.email); err != nil {
		logError("user-mcp-audit", err, logging.Fields{"action": action, "user": sess.email})
	}
}

func (s *Server) handleUserMCPSettings(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.userMCPStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "user mcp unavailable"})
		return
	}
	cfg, err := s.userMCPSettings(store)
	if err != nil {
		logError("user-mcp-settings-read", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"endpoint":             s.userMCPEndpointURL(),
		"enabled":              cfg.Enabled,
		"allow_send":           cfg.AllowSend,
		"allow_shared":         cfg.AllowShared,
		"allow_public_folders": cfg.AllowPublicFolders,
		"rate_limit_per_min":   cfg.RateLimitPerMin,
		"max_token_ttl_days":   cfg.MaxTokenTTLDays,
		"max_body_bytes":       cfg.MaxBodyBytes,
		"available_scopes":     directory.AllUserMCPScopes,
	})
}

func (s *Server) handleUserMCPTokenList(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.userMCPStore()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"tokens": []directory.UserMCPTokenInfo{}})
		return
	}
	uid, found, err := store.UserID(c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account lookup failed"})
		return
	}
	list, err := store.ListUserMCPTokens(uid, false)
	if err != nil {
		logError("user-mcp-token-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": list})
}

func validateTokenScopesAgainstPolicy(scopes []string, cfg directory.UserMCPSettings) string {
	if slices.Contains(scopes, directory.UserMCPScopeMailSend) && !cfg.AllowSend {
		return "mcp:mail.send is disabled by administrator policy"
	}
	if slices.Contains(scopes, directory.UserMCPScopeShared) && !cfg.AllowShared {
		return "mcp:shared is disabled by administrator policy"
	}
	if slices.Contains(scopes, directory.UserMCPScopePublicFolders) && !cfg.AllowPublicFolders {
		return "mcp:public_folders is disabled by administrator policy"
	}
	return ""
}

func (s *Server) handleUserMCPTokenCreate(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.userMCPStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "user mcp unavailable"})
		return
	}
	cfg, err := s.userMCPSettings(store)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !cfg.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "personal MCP is disabled by administrator"})
		return
	}
	var req struct {
		Name    string   `json:"name"`
		Scopes  []string `json:"scopes"`
		TTLDays int      `json:"ttl_days"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	normScopes, err := directory.ParseUserMCPScopes(req.Scopes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scopes"})
		return
	}
	if denied := validateTokenScopesAgainstPolicy(normScopes, cfg); denied != "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": denied})
		return
	}
	s.finishCreateUserMCPToken(w, r, store, c.Email, req.Name, normScopes, req.TTLDays, cfg)
}

func (s *Server) finishCreateUserMCPToken(w http.ResponseWriter, r *http.Request, store UserMCPStore, email, name string, scopes []string, ttlDays int, cfg directory.UserMCPSettings) {
	uid, found, err := store.UserID(email)
	if err != nil || !found {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account lookup failed"})
		return
	}
	if ttlDays <= 0 || ttlDays > cfg.MaxTokenTTLDays {
		ttlDays = cfg.MaxTokenTTLDays
	}
	expiresAt := time.Now().Add(time.Duration(ttlDays) * 24 * time.Hour).Unix()
	raw, info, err := store.CreateUserMCPToken(uid, name, scopes, expiresAt)
	if errors.Is(err, directory.ErrTooManyUserMCPTokens) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "maximum token limit reached"})
		return
	}
	if err != nil {
		logError("user-mcp-token-create", err, logging.Fields{"user": email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not create token"})
		return
	}
	s.recordUserMCPAudit(userMCPSession{
		userID: uid, email: email, authMethod: "webmail_cookie",
		tokenID: info.ID, tokenName: info.Name, remoteIP: serve.ClientAddr(r),
	}, "user_mcp.token.create", directory.AuditOutcomeSuccess, "user_mcp_token", strconv.FormatInt(info.ID, 10), map[string]any{
		"scopes": info.Scopes, "expires_at": info.ExpiresAt,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"token": raw, "info": info})
}

func (s *Server) handleUserMCPTokenDelete(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.userMCPStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "user mcp unavailable"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	uid, found, err := store.UserID(c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account lookup failed"})
		return
	}
	revoked, err := store.DeleteUserMCPToken(id, uid, false)
	if err != nil {
		logError("user-mcp-token-revoke", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !revoked {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	s.recordUserMCPAudit(userMCPSession{
		userID: uid, email: c.Email, authMethod: "webmail_cookie",
		tokenID: id, remoteIP: serve.ClientAddr(r),
	}, "user_mcp.token.revoke", directory.AuditOutcomeSuccess, "user_mcp_token", strconv.FormatInt(id, 10), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleUserMCPAuditList(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.userMCPStore()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"events": []directory.AuditEvent{}})
		return
	}
	limit := atoiOr(r.URL.Query().Get("limit"), 25)
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	events, err := store.ListUserMCPAuditEvents(c.Email, limit)
	if err != nil {
		logError("user-mcp-audit-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if events == nil {
		events = []directory.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}
