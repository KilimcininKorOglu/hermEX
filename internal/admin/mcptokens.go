package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

// MCPTokenStore is the optional directory capability for MCP Bearer tokens.
type MCPTokenStore interface {
	CreateMCPToken(userID int64, name, scope string, expiresAt int64) (string, directory.MCPTokenInfo, error)
	ListMCPTokens(userID int64, all bool) ([]directory.MCPTokenInfo, error)
	DeleteMCPToken(id, ownerUserID int64, allowAny bool) (bool, error)
	AuthenticateMCPToken(rawToken string) (directory.MCPTokenAuth, bool, error)
}

func (s *Server) mcpTokenStore() (MCPTokenStore, bool) {
	store, ok := s.dir.(MCPTokenStore)
	return store, ok
}

func (s *Server) hasPanelAccess(userID int64) bool {
	return slices.ContainsFunc(s.adminPerms(userID), isPanelPermission)
}

func (s *Server) resolveMCPTokenTarget(caller claims, targetEmail string) (int64, int, string) {
	target := strings.TrimSpace(targetEmail)
	if target == "" || strings.EqualFold(target, caller.Login) {
		if !s.hasPanelAccess(caller.UserID) {
			return 0, http.StatusForbidden, "forbidden: requires admin access"
		}
		return caller.UserID, 0, ""
	}
	if !s.isSystemAdmin(caller.UserID) {
		return 0, http.StatusForbidden, "forbidden: only a system administrator may create tokens for another user"
	}
	uid, ok, err := s.dir.UserID(target)
	if err != nil {
		return 0, http.StatusInternalServerError, "server error"
	}
	if !ok {
		return 0, http.StatusNotFound, "no such user"
	}
	if !s.hasPanelAccess(uid) {
		return 0, http.StatusBadRequest, "target user has no admin permissions"
	}
	return uid, 0, ""
}

func expiresAtFromDays(days int) (int64, bool) {
	if days < 0 {
		return 0, false
	}
	if days == 0 {
		return 0, true
	}
	return time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix(), true
}

func (s *Server) handleListMCPTokens(w http.ResponseWriter, r *http.Request) {
	store, ok := s.mcpTokenStore()
	if !ok {
		http.Error(w, "mcp tokens unsupported", http.StatusNotImplemented)
		return
	}
	cl := claimsOf(r)
	all := r.URL.Query().Get("all") == "1" && s.isSystemReadAdmin(cl.UserID)
	items, err := store.ListMCPTokens(cl.UserID, all)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.MCPTokenInfo{}
	}
	writeJSON(w, items)
}

type createMCPTokenRequest struct {
	Name        string `json:"name"`
	Scope       string `json:"scope"`
	User        string `json:"user"`
	ExpiresDays int    `json:"expires_days"`
}

func (s *Server) handleCreateMCPToken(w http.ResponseWriter, r *http.Request) {
	store, ok := s.mcpTokenStore()
	if !ok {
		http.Error(w, "mcp tokens unsupported", http.StatusNotImplemented)
		return
	}
	var req createMCPTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !directory.ValidMCPScope(req.Scope) {
		http.Error(w, "scope must be 'read' or 'read_write'", http.StatusBadRequest)
		return
	}
	exp, validDays := expiresAtFromDays(req.ExpiresDays)
	if !validDays {
		http.Error(w, "expires_days must be >= 0", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	targetID, status, msgText := s.resolveMCPTokenTarget(cl, req.User)
	if status != 0 {
		http.Error(w, msgText, status)
		return
	}
	raw, info, err := store.CreateMCPToken(targetID, req.Name, req.Scope, exp)
	if errors.Is(err, directory.ErrTooManyMCPTokens) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "mcp_token.create", TargetType: "mcp_token", Target: info.Username,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"created_token_id": info.ID, "name": info.Name, "scope": info.Scope}),
	})
	writeJSONStatus(w, http.StatusCreated, map[string]any{
		"token": raw,
		"info":  info,
	})
}

func (s *Server) handleDeleteMCPToken(w http.ResponseWriter, r *http.Request) {
	store, ok := s.mcpTokenStore()
	if !ok {
		http.Error(w, "mcp tokens unsupported", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid token id", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	deleted, err := store.DeleteMCPToken(id, cl.UserID, s.isSystemAdmin(cl.UserID))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "token not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "mcp_token.revoke", TargetType: "mcp_token", Target: strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"revoked_token_id": id}),
	})
	writeJSON(w, map[string]bool{"deleted": true})
}
