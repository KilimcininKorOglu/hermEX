package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

// ConditionalAccessStore is the optional directory capability backing conditional access policies.
type ConditionalAccessStore interface {
	directory.ConditionalAccessEvaluator
	GroupDomainID(listID int64) (int64, bool, error)
	CreateConditionalAccessPolicy(p directory.ConditionalAccessPolicy) (directory.ConditionalAccessPolicy, error)
	ListConditionalAccessPolicies() ([]directory.ConditionalAccessPolicy, error)
	GetConditionalAccessPolicy(id int64) (directory.ConditionalAccessPolicy, bool, error)
	UpdateConditionalAccessPolicy(p directory.ConditionalAccessPolicy) (directory.ConditionalAccessPolicy, bool, error)
	SetConditionalAccessPolicyEnabled(id int64, enabled bool) (bool, error)
	DeleteConditionalAccessPolicy(id int64) (bool, error)
}

func (s *Server) caStore() (ConditionalAccessStore, bool) {
	st, ok := s.dir.(ConditionalAccessStore)
	return st, ok
}

func (s *Server) registerConditionalAccessRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/conditional-access", s.protect(http.HandlerFunc(s.handleListCAPolicies)))
	mux.Handle("POST /admin/conditional-access", s.protect(http.HandlerFunc(s.handleCreateCAPolicy)))
	mux.Handle("GET /admin/conditional-access/{id}", s.protect(http.HandlerFunc(s.handleGetCAPolicy)))
	mux.Handle("PUT /admin/conditional-access/{id}", s.protect(http.HandlerFunc(s.handleUpdateCAPolicy)))
	mux.Handle("POST /admin/conditional-access/{id}/toggle", s.protect(http.HandlerFunc(s.handleToggleCAPolicy)))
	mux.Handle("DELETE /admin/conditional-access/{id}", s.protect(http.HandlerFunc(s.handleDeleteCAPolicy)))
	mux.Handle("POST /admin/conditional-access/evaluate", s.protect(http.HandlerFunc(s.handleEvaluateCAPolicy)))

	mux.HandleFunc("GET /admin/ui/conditional-access", s.handleUICAPage)
	mux.HandleFunc("POST /admin/ui/conditional-access/policies", s.handleUICreateCAPolicy)
	mux.HandleFunc("POST /admin/ui/conditional-access/policies/{id}/toggle", s.handleUIToggleCAPolicy)
	mux.HandleFunc("POST /admin/ui/conditional-access/policies/{id}/delete", s.handleUIDeleteCAPolicy)
	mux.HandleFunc("POST /admin/ui/conditional-access/evaluate", s.handleUIEvaluateCAPolicy)
}

func (s *Server) caPolicyAllowed(perms []directory.Permission, p directory.ConditionalAccessPolicy, write bool) bool {
	if p.ScopeType == directory.ConditionalAccessScopeOrg {
		return hasPerm(perms, directory.PermSystemAdmin, "") || (!write && hasPerm(perms, directory.PermSystemAdminRO, ""))
	}
	domID := p.ScopeDomainID
	if p.ScopeType == directory.ConditionalAccessScopeDomain {
		domID = p.ScopeID
	}
	if domID <= 0 {
		return hasPerm(perms, directory.PermSystemAdmin, "")
	}
	if write {
		return domainWriteAllowed(perms, domID)
	}
	return domainReadAllowed(perms, domID)
}

func (s *Server) validateCAScopeWrite(cl claims, store ConditionalAccessStore, scopeType string, scopeID int64) (int, string) {
	perms := s.adminPerms(cl.UserID)
	st := strings.ToLower(strings.TrimSpace(scopeType))
	if !directory.ValidConditionalAccessScope(st) || scopeID <= 0 {
		return http.StatusBadRequest, "valid scope_type (org/domain/group) and positive scope_id are required"
	}
	if st == directory.ConditionalAccessScopeOrg {
		if !s.isSystemAdmin(cl.UserID) {
			return http.StatusForbidden, "forbidden: system administrator required for org policies"
		}
		return 0, ""
	}
	if st == directory.ConditionalAccessScopeDomain {
		if !domainWriteAllowed(perms, scopeID) {
			return http.StatusForbidden, "forbidden: requires write access to target domain"
		}
		return 0, ""
	}
	domID, found, err := store.GroupDomainID(scopeID)
	if err != nil {
		return http.StatusInternalServerError, "server error"
	}
	if !found {
		return http.StatusBadRequest, "group not found"
	}
	if !domainWriteAllowed(perms, domID) {
		return http.StatusForbidden, "forbidden: requires write access to target group domain"
	}
	return 0, ""
}

func mapCAErr(err error) (int, string, bool) {
	if errors.Is(err, directory.ErrInvalidConditionalAccessPolicy) {
		return http.StatusBadRequest, err.Error(), true
	}
	if errors.Is(err, directory.ErrTooManyConditionalAccessPolicies) {
		return http.StatusConflict, err.Error(), true
	}
	return 0, "", false
}

func (s *Server) handleListCAPolicies(w http.ResponseWriter, r *http.Request) {
	store, ok := s.caStore()
	if !ok {
		http.Error(w, "conditional access unsupported", http.StatusNotImplemented)
		return
	}
	items, err := store.ListConditionalAccessPolicies()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	out := make([]directory.ConditionalAccessPolicy, 0, len(items))
	for i := range items {
		if s.caPolicyAllowed(perms, items[i], false) {
			out = append(out, items[i])
		}
	}
	writeJSON(w, map[string]any{"policies": out})
}

func (s *Server) handleCreateCAPolicy(w http.ResponseWriter, r *http.Request) {
	store, ok := s.caStore()
	if !ok {
		http.Error(w, "conditional access unsupported", http.StatusNotImplemented)
		return
	}
	var p directory.ConditionalAccessPolicy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	if status, msg := s.validateCAScopeWrite(cl, store, p.ScopeType, p.ScopeID); status != 0 {
		http.Error(w, msg, status)
		return
	}
	p.CreatedBy = cl.Login
	created, err := store.CreateConditionalAccessPolicy(p)
	if status, msg, handled := mapCAErr(err); handled {
		http.Error(w, msg, status)
		return
	}
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "conditional_access.create", TargetType: "conditional_access", Target: strconv.FormatInt(created.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": created.Name, "scope_type": created.ScopeType, "scope_id": created.ScopeID, "enabled": created.Enabled}),
	})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) loadScopedCAPolicy(w http.ResponseWriter, r *http.Request, store ConditionalAccessStore, write bool) (directory.ConditionalAccessPolicy, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid policy id", http.StatusBadRequest)
		return directory.ConditionalAccessPolicy{}, false
	}
	p, found, gErr := store.GetConditionalAccessPolicy(id)
	if gErr != nil {
		s.fail(w, "server error", gErr, http.StatusInternalServerError)
		return directory.ConditionalAccessPolicy{}, false
	}
	if !found {
		http.Error(w, "policy not found", http.StatusNotFound)
		return directory.ConditionalAccessPolicy{}, false
	}
	if !s.caPolicyAllowed(s.adminPerms(claimsOf(r).UserID), p, write) {
		http.Error(w, "forbidden: insufficient permissions for this policy", http.StatusForbidden)
		return directory.ConditionalAccessPolicy{}, false
	}
	return p, true
}

func (s *Server) handleGetCAPolicy(w http.ResponseWriter, r *http.Request) {
	store, ok := s.caStore()
	if !ok {
		http.Error(w, "conditional access unsupported", http.StatusNotImplemented)
		return
	}
	p, ok := s.loadScopedCAPolicy(w, r, store, false)
	if !ok {
		return
	}
	writeJSON(w, p)
}

func (s *Server) handleUpdateCAPolicy(w http.ResponseWriter, r *http.Request) {
	store, ok := s.caStore()
	if !ok {
		http.Error(w, "conditional access unsupported", http.StatusNotImplemented)
		return
	}
	cur, ok := s.loadScopedCAPolicy(w, r, store, true)
	if !ok {
		return
	}
	var p directory.ConditionalAccessPolicy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	if status, msg := s.validateCAScopeWrite(cl, store, p.ScopeType, p.ScopeID); status != 0 {
		http.Error(w, msg, status)
		return
	}
	p.ID = cur.ID
	updated, found, err := store.UpdateConditionalAccessPolicy(p)
	if status, msg, handled := mapCAErr(err); handled {
		http.Error(w, msg, status)
		return
	}
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "conditional_access.update", TargetType: "conditional_access", Target: strconv.FormatInt(updated.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": updated.Name, "enabled": updated.Enabled}),
	})
	writeJSON(w, updated)
}

func (s *Server) handleToggleCAPolicy(w http.ResponseWriter, r *http.Request) {
	store, ok := s.caStore()
	if !ok {
		http.Error(w, "conditional access unsupported", http.StatusNotImplemented)
		return
	}
	cur, ok := s.loadScopedCAPolicy(w, r, store, true)
	if !ok {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Enabled == nil {
		http.Error(w, "enabled boolean is required", http.StatusBadRequest)
		return
	}
	if _, err := store.SetConditionalAccessPolicyEnabled(cur.ID, *req.Enabled); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "conditional_access.toggle", TargetType: "conditional_access", Target: strconv.FormatInt(cur.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": *req.Enabled}),
	})
	cur.Enabled = *req.Enabled
	writeJSON(w, cur)
}

func (s *Server) handleDeleteCAPolicy(w http.ResponseWriter, r *http.Request) {
	store, ok := s.caStore()
	if !ok {
		http.Error(w, "conditional access unsupported", http.StatusNotImplemented)
		return
	}
	cur, ok := s.loadScopedCAPolicy(w, r, store, true)
	if !ok {
		return
	}
	if _, err := store.DeleteConditionalAccessPolicy(cur.ID); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "conditional_access.delete", TargetType: "conditional_access", Target: strconv.FormatInt(cur.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": cur.Name, "scope_type": cur.ScopeType, "scope_id": cur.ScopeID}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleEvaluateCAPolicy(w http.ResponseWriter, r *http.Request) {
	store, ok := s.caStore()
	if !ok {
		http.Error(w, "conditional access unsupported", http.StatusNotImplemented)
		return
	}
	cl := claimsOf(r)
	if !s.isSystemReadAdmin(cl.UserID) {
		perms := s.adminPerms(cl.UserID)
		if !hasAnyDomainRead(perms) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	var in directory.ConditionalAccessInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(in.User) == "" || !directory.IsValidCAProtocol(in.Protocol) {
		http.Error(w, "user and valid protocol are required", http.StatusBadRequest)
		return
	}
	if !s.isSystemReadAdmin(cl.UserID) {
		if !s.userReadAllowed(cl.UserID, in.User) {
			http.Error(w, "forbidden: user outside caller scope", http.StatusForbidden)
			return
		}
	}
	dec, err := store.EvaluateConditionalAccess(in)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, dec)
}

func (s *Server) userReadAllowed(callerID int64, email string) bool {
	u, found, err := s.dir.GetUser(strings.ToLower(strings.TrimSpace(email)))
	if err != nil || !found {
		return false
	}
	return domainReadAllowed(s.adminPerms(callerID), u.DomainID)
}
