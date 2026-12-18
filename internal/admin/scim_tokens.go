package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

func (s *Server) scimTokenDomainAllowed(perms []directory.Permission, tok directory.SCIMTokenInfo, write bool) bool {
	if tok.ScopeType != directory.SCIMScopeDomain {
		return hasPerm(perms, directory.PermSystemAdmin, "") || (!write && hasPerm(perms, directory.PermSystemAdminRO, ""))
	}
	if write {
		return domainWriteAllowed(perms, tok.ScopeID)
	}
	return domainReadAllowed(perms, tok.ScopeID)
}

func (s *Server) validateSCIMTokenCreateScope(cl claims, req *createSCIMTokenRequest) (int, string) {
	perms := s.adminPerms(cl.UserID)
	req.ScopeType = strings.ToLower(strings.TrimSpace(req.ScopeType))
	if req.ScopeType == "" {
		req.ScopeType = directory.SCIMScopeDomain
	}
	if !directory.ValidSCIMScope(req.ScopeType) {
		return http.StatusBadRequest, "scope_type must be system, org, or domain"
	}
	if req.ScopeType == directory.SCIMScopeDomain {
		if req.ScopeID <= 0 || !domainWriteAllowed(perms, req.ScopeID) {
			return http.StatusForbidden, "forbidden: requires write access to target domain"
		}
		if req.DefaultDomainID == 0 {
			req.DefaultDomainID = req.ScopeID
		}
		return 0, ""
	}
	if !s.isSystemAdmin(cl.UserID) {
		return http.StatusForbidden, "forbidden: system administrator required for org or system SCIM tokens"
	}
	return 0, ""
}

type createSCIMTokenRequest struct {
	Name            string `json:"name"`
	ScopeType       string `json:"scope_type"`
	ScopeID         int64  `json:"scope_id"`
	DefaultDomainID int64  `json:"default_domain_id"`
	DeleteMode      string `json:"delete_mode"`
	ExpiresDays     int    `json:"expires_days"`
}

func (s *Server) handleListSCIMTokens(w http.ResponseWriter, r *http.Request) {
	store, ok := s.scimStore()
	if !ok {
		http.Error(w, "scim unsupported", http.StatusNotImplemented)
		return
	}
	items, err := store.ListSCIMTokens()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	out := make([]directory.SCIMTokenInfo, 0, len(items))
	for idx := range items {
		if s.scimTokenDomainAllowed(perms, items[idx], false) {
			out = append(out, items[idx])
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleCreateSCIMToken(w http.ResponseWriter, r *http.Request) {
	store, ok := s.scimStore()
	if !ok {
		http.Error(w, "scim unsupported", http.StatusNotImplemented)
		return
	}
	var req createSCIMTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	if status, msg := s.validateSCIMTokenCreateScope(cl, &req); status != 0 {
		http.Error(w, msg, status)
		return
	}
	exp, validDays := expiresAtFromDays(req.ExpiresDays)
	if !validDays {
		http.Error(w, "expires_days must be >= 0", http.StatusBadRequest)
		return
	}
	raw, info, err := store.CreateSCIMToken(directory.SCIMTokenCreateInput{
		Name:            req.Name,
		ScopeType:       req.ScopeType,
		ScopeID:         req.ScopeID,
		DefaultDomainID: req.DefaultDomainID,
		DeleteMode:      req.DeleteMode,
		CreatedBy:       cl.Login,
		ExpiresAt:       exp,
	})
	if status, msg, handled := mapSCIMTokenErr(err); handled {
		http.Error(w, msg, status)
		return
	}
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "scim_token.create", TargetType: "scim_token", Target: strconv.FormatInt(info.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": info.Name, "scope_type": info.ScopeType, "scope_id": info.ScopeID, "delete_mode": info.DeleteMode}),
	})
	writeJSONStatus(w, http.StatusCreated, map[string]any{"token": raw, "info": info})
}

func mapSCIMTokenErr(err error) (int, string, bool) {
	if errors.Is(err, directory.ErrInvalidSCIMToken) {
		return http.StatusBadRequest, err.Error(), true
	}
	if errors.Is(err, directory.ErrTooManySCIMTokens) {
		return http.StatusConflict, err.Error(), true
	}
	return 0, "", false
}

func (s *Server) handleUpdateSCIMToken(w http.ResponseWriter, r *http.Request) {
	store, ok := s.scimStore()
	if !ok {
		http.Error(w, "scim unsupported", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid token id", http.StatusBadRequest)
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if dErr := json.NewDecoder(r.Body).Decode(&req); dErr != nil || req.Enabled == nil {
		http.Error(w, "enabled boolean is required", http.StatusBadRequest)
		return
	}
	tok, found, gErr := store.GetSCIMToken(id)
	if gErr != nil {
		s.fail(w, "server error", gErr, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "token not found", http.StatusNotFound)
		return
	}
	if !s.scimTokenDomainAllowed(s.adminPerms(claimsOf(r).UserID), tok, true) {
		http.Error(w, "forbidden: insufficient permissions for this SCIM token", http.StatusForbidden)
		return
	}
	if _, uErr := store.SetSCIMTokenEnabled(id, *req.Enabled); uErr != nil {
		s.fail(w, "server error", uErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "scim_token.toggle", TargetType: "scim_token", Target: strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": *req.Enabled}),
	})
	tok.Enabled = *req.Enabled
	writeJSON(w, tok)
}

func (s *Server) handleDeleteSCIMToken(w http.ResponseWriter, r *http.Request) {
	store, ok := s.scimStore()
	if !ok {
		http.Error(w, "scim unsupported", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid token id", http.StatusBadRequest)
		return
	}
	tok, found, gErr := store.GetSCIMToken(id)
	if gErr != nil {
		s.fail(w, "server error", gErr, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "token not found", http.StatusNotFound)
		return
	}
	if !s.scimTokenDomainAllowed(s.adminPerms(claimsOf(r).UserID), tok, true) {
		http.Error(w, "forbidden: insufficient permissions for this SCIM token", http.StatusForbidden)
		return
	}
	if _, dErr := store.DeleteSCIMToken(id); dErr != nil {
		s.fail(w, "server error", dErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "scim_token.revoke", TargetType: "scim_token", Target: strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": tok.Name, "scope_type": tok.ScopeType, "scope_id": tok.ScopeID}),
	})
	w.WriteHeader(http.StatusNoContent)
}
