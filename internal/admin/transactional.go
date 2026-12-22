package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

// TransactionalKeyStore is the optional directory capability backing scoped
// transactional mail API keys.
type TransactionalKeyStore interface {
	CreateTransactionalKey(in directory.TransactionalKeyCreateInput) (string, directory.TransactionalKeyInfo, error)
	ListTransactionalKeys() ([]directory.TransactionalKeyInfo, error)
	GetTransactionalKey(id int64) (directory.TransactionalKeyInfo, bool, error)
	UpdateTransactionalKey(id int64, in directory.TransactionalKeyUpdateInput) (directory.TransactionalKeyInfo, bool, error)
	SetTransactionalKeyEnabled(id int64, enabled bool) (bool, error)
	DeleteTransactionalKey(id int64) (bool, error)
	GetTransactionalKeyUsage(keyID int64, hours int) (directory.TransactionalKeyUsage, bool, error)
	PruneTransactionalState(now time.Time) (usageDeleted, idemDeleted int64, err error)
}

func (s *Server) txKeyStore() (TransactionalKeyStore, bool) {
	st, ok := s.dir.(TransactionalKeyStore)
	return st, ok
}

func (s *Server) registerTransactionalRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/transactional-keys", s.protect(http.HandlerFunc(s.handleListTransactionalKeys)))
	mux.Handle("POST /admin/transactional-keys", s.protect(http.HandlerFunc(s.handleCreateTransactionalKey)))
	mux.Handle("GET /admin/transactional-keys/{id}", s.protect(http.HandlerFunc(s.handleGetTransactionalKey)))
	mux.Handle("PATCH /admin/transactional-keys/{id}", s.protect(http.HandlerFunc(s.handleUpdateTransactionalKey)))
	mux.Handle("DELETE /admin/transactional-keys/{id}", s.protect(http.HandlerFunc(s.handleDeleteTransactionalKey)))
	mux.Handle("GET /admin/transactional-keys/{id}/usage", s.protect(http.HandlerFunc(s.handleGetTransactionalKeyUsage)))
	mux.Handle("POST /admin/transactional-keys/prune", s.protect(s.requireSystem(s.handlePruneTransactionalState)))

	mux.HandleFunc("GET /admin/ui/transactional", s.handleUITransactionalPage)
	mux.HandleFunc("POST /admin/ui/transactional/keys", s.handleUICreateTransactionalKey)
	mux.HandleFunc("POST /admin/ui/transactional/keys/{id}/toggle", s.handleUIToggleTransactionalKey)
	mux.HandleFunc("POST /admin/ui/transactional/keys/{id}/delete", s.handleUIDeleteTransactionalKey)
	mux.HandleFunc("POST /admin/ui/transactional/prune", s.handleUIPruneTransactionalState)
}

func (s *Server) txKeyAllowed(perms []directory.Permission, info directory.TransactionalKeyInfo, write bool) bool {
	if info.ScopeType == directory.TransactionalScopeOrg {
		return hasPerm(perms, directory.PermSystemAdmin, "") || (!write && hasPerm(perms, directory.PermSystemAdminRO, ""))
	}
	if write {
		return domainWriteAllowed(perms, info.ScopeID)
	}
	return domainReadAllowed(perms, info.ScopeID)
}

type createTxKeyRequest struct {
	Name            string   `json:"name"`
	ScopeType       string   `json:"scope_type"`
	ScopeID         int64    `json:"scope_id"`
	AllowedSenders  []string `json:"allowed_senders"`
	HourlyQuota     int      `json:"hourly_quota"`
	DefaultPriority int      `json:"default_priority"`
	ExpiresDays     int      `json:"expires_days"`
}

type updateTxKeyRequest struct {
	Name            *string   `json:"name"`
	AllowedSenders  *[]string `json:"allowed_senders"`
	HourlyQuota     *int      `json:"hourly_quota"`
	DefaultPriority *int      `json:"default_priority"`
	Enabled         *bool     `json:"enabled"`
	ExpiresAt       *int64    `json:"expires_at"`
}

func (s *Server) validateTxKeyCreateScope(cl claims, req *createTxKeyRequest) (int, string) {
	perms := s.adminPerms(cl.UserID)
	req.ScopeType = strings.ToLower(strings.TrimSpace(req.ScopeType))
	if req.ScopeType == "" {
		req.ScopeType = directory.TransactionalScopeDomain
	}
	if !directory.ValidTransactionalScope(req.ScopeType) {
		return http.StatusBadRequest, "scope_type must be domain or org"
	}
	if req.ScopeID <= 0 {
		return http.StatusBadRequest, "scope_id must be positive"
	}
	if req.ScopeType == directory.TransactionalScopeDomain {
		if !domainWriteAllowed(perms, req.ScopeID) {
			return http.StatusForbidden, "forbidden: requires write access to target domain"
		}
		return 0, ""
	}
	if !s.isSystemAdmin(cl.UserID) {
		return http.StatusForbidden, "forbidden: system administrator required for org transactional keys"
	}
	return 0, ""
}

func mapTxKeyErr(err error) (int, string, bool) {
	if errors.Is(err, directory.ErrInvalidTransactionalKey) {
		return http.StatusBadRequest, err.Error(), true
	}
	if errors.Is(err, directory.ErrTooManyTransactionalKeys) {
		return http.StatusConflict, err.Error(), true
	}
	return 0, "", false
}

func (s *Server) handleListTransactionalKeys(w http.ResponseWriter, r *http.Request) {
	store, ok := s.txKeyStore()
	if !ok {
		http.Error(w, "transactional keys unsupported", http.StatusNotImplemented)
		return
	}
	items, err := store.ListTransactionalKeys()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	out := make([]directory.TransactionalKeyInfo, 0, len(items))
	for i := range items {
		if s.txKeyAllowed(perms, items[i], false) {
			out = append(out, items[i])
		}
	}
	writeJSON(w, map[string]any{"keys": out})
}

func (s *Server) handleCreateTransactionalKey(w http.ResponseWriter, r *http.Request) {
	store, ok := s.txKeyStore()
	if !ok {
		http.Error(w, "transactional keys unsupported", http.StatusNotImplemented)
		return
	}
	var req createTxKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	if status, msg := s.validateTxKeyCreateScope(cl, &req); status != 0 {
		http.Error(w, msg, status)
		return
	}
	exp, validDays := expiresAtFromDays(req.ExpiresDays)
	if !validDays {
		http.Error(w, "expires_days must be >= 0", http.StatusBadRequest)
		return
	}
	raw, info, err := store.CreateTransactionalKey(directory.TransactionalKeyCreateInput{
		Name:            req.Name,
		ScopeType:       req.ScopeType,
		ScopeID:         req.ScopeID,
		AllowedSenders:  req.AllowedSenders,
		HourlyQuota:     req.HourlyQuota,
		DefaultPriority: req.DefaultPriority,
		CreatedBy:       cl.Login,
		ExpiresAt:       exp,
	})
	if status, msg, handled := mapTxKeyErr(err); handled {
		http.Error(w, msg, status)
		return
	}
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "transactional_key.create", TargetType: "transactional_key", Target: strconv.FormatInt(info.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{
			"name": info.Name, "prefix": info.Prefix, "scope_type": info.ScopeType, "scope_id": info.ScopeID, "hourly_quota": info.HourlyQuota,
		}),
	})
	writeJSONStatus(w, http.StatusCreated, map[string]any{"key": raw, "info": info})
}

func (s *Server) loadScopedTxKey(w http.ResponseWriter, r *http.Request, store TransactionalKeyStore, write bool) (directory.TransactionalKeyInfo, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid key id", http.StatusBadRequest)
		return directory.TransactionalKeyInfo{}, false
	}
	info, found, gErr := store.GetTransactionalKey(id)
	if gErr != nil {
		s.fail(w, "server error", gErr, http.StatusInternalServerError)
		return directory.TransactionalKeyInfo{}, false
	}
	if !found {
		http.Error(w, "key not found", http.StatusNotFound)
		return directory.TransactionalKeyInfo{}, false
	}
	if !s.txKeyAllowed(s.adminPerms(claimsOf(r).UserID), info, write) {
		http.Error(w, "forbidden: insufficient permissions for this key", http.StatusForbidden)
		return directory.TransactionalKeyInfo{}, false
	}
	return info, true
}

func (s *Server) handleGetTransactionalKey(w http.ResponseWriter, r *http.Request) {
	store, ok := s.txKeyStore()
	if !ok {
		http.Error(w, "transactional keys unsupported", http.StatusNotImplemented)
		return
	}
	info, ok := s.loadScopedTxKey(w, r, store, false)
	if !ok {
		return
	}
	writeJSON(w, info)
}

func (s *Server) handleUpdateTransactionalKey(w http.ResponseWriter, r *http.Request) {
	store, ok := s.txKeyStore()
	if !ok {
		http.Error(w, "transactional keys unsupported", http.StatusNotImplemented)
		return
	}
	cur, ok := s.loadScopedTxKey(w, r, store, true)
	if !ok {
		return
	}
	var req updateTxKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	updated, found, err := store.UpdateTransactionalKey(cur.ID, directory.TransactionalKeyUpdateInput{
		Name:            req.Name,
		AllowedSenders:  req.AllowedSenders,
		HourlyQuota:     req.HourlyQuota,
		DefaultPriority: req.DefaultPriority,
		Enabled:         req.Enabled,
		ExpiresAt:       req.ExpiresAt,
	})
	if status, msg, handled := mapTxKeyErr(err); handled {
		http.Error(w, msg, status)
		return
	}
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "key not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "transactional_key.update", TargetType: "transactional_key", Target: strconv.FormatInt(updated.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": updated.Enabled, "hourly_quota": updated.HourlyQuota, "default_priority": updated.DefaultPriority}),
	})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteTransactionalKey(w http.ResponseWriter, r *http.Request) {
	store, ok := s.txKeyStore()
	if !ok {
		http.Error(w, "transactional keys unsupported", http.StatusNotImplemented)
		return
	}
	cur, ok := s.loadScopedTxKey(w, r, store, true)
	if !ok {
		return
	}
	if _, err := store.DeleteTransactionalKey(cur.ID); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "transactional_key.revoke", TargetType: "transactional_key", Target: strconv.FormatInt(cur.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": cur.Name, "prefix": cur.Prefix, "scope_type": cur.ScopeType, "scope_id": cur.ScopeID}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetTransactionalKeyUsage(w http.ResponseWriter, r *http.Request) {
	store, ok := s.txKeyStore()
	if !ok {
		http.Error(w, "transactional keys unsupported", http.StatusNotImplemented)
		return
	}
	cur, ok := s.loadScopedTxKey(w, r, store, false)
	if !ok {
		return
	}
	hours := 24
	if raw := strings.TrimSpace(r.URL.Query().Get("hours")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 168 {
			http.Error(w, "hours must be 1..168", http.StatusBadRequest)
			return
		}
		hours = n
	}
	usage, found, err := store.GetTransactionalKeyUsage(cur.ID, hours)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "key not found", http.StatusNotFound)
		return
	}
	writeJSON(w, usage)
}

func (s *Server) handlePruneTransactionalState(w http.ResponseWriter, r *http.Request) {
	store, ok := s.txKeyStore()
	if !ok {
		http.Error(w, "transactional keys unsupported", http.StatusNotImplemented)
		return
	}
	uDel, iDel, err := store.PruneTransactionalState(time.Now().UTC())
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "transactional_key.prune", TargetType: "transactional_key", Target: "all",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"usage_deleted": uDel, "idempotency_deleted": iDel}),
	})
	writeJSON(w, map[string]int64{"usage_deleted": uDel, "idempotency_deleted": iDel})
}
