package webmailapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type maskedEmailProvider interface {
	GetMaskedEmailSettings() (directory.MaskedEmailSettings, bool, error)
	ListAllowedMaskedEmailDomains(username string) ([]string, error)
	ListMaskedEmailsForUser(username string, includeDeleted bool) ([]directory.MaskedEmail, error)
	CreateMaskedEmail(username string, req directory.MaskedEmailCreateRequest) (directory.MaskedEmail, error)
	UpdateMaskedEmail(username, publicID string, patch directory.MaskedEmailPatch) (directory.MaskedEmail, error)
	DeleteMaskedEmail(username, publicID string) (directory.MaskedEmail, error)
}

type maskedEmailsListJSON struct {
	Enabled           bool                    `json:"enabled"`
	MaxPerUser        int                     `json:"maxPerUser"`
	Used              int                     `json:"used"`
	DefaultFormat     string                  `json:"defaultFormat"`
	AllowCustomPrefix bool                    `json:"allowCustomPrefix"`
	Domains           []string                `json:"domains"`
	Items             []directory.MaskedEmail `json:"items"`
}

func (s *Server) maskedEmailStore() (maskedEmailProvider, bool) {
	providers := []any{s.accounts, s.auth}
	for i := range providers {
		if p, ok := providers[i].(maskedEmailProvider); ok && p != nil {
			return p, true
		}
	}
	return nil, false
}

func effectiveMaskedSettings(store maskedEmailProvider) (directory.MaskedEmailSettings, error) {
	cfg, found, err := store.GetMaskedEmailSettings()
	if err != nil {
		return directory.MaskedEmailSettings{}, err
	}
	if !found {
		return directory.DefaultMaskedEmailSettings(), nil
	}
	return cfg, nil
}

func filterMaskedItems(items []directory.MaskedEmail, state, needle string) ([]directory.MaskedEmail, int) {
	used := 0
	out := make([]directory.MaskedEmail, 0, len(items))
	for i := range items {
		m := items[i]
		if m.State != directory.MaskedEmailStateDeleted {
			used++
		}
		if matchesMaskedFilter(m, state, needle) {
			out = append(out, m)
		}
	}
	return out, used
}

func matchesMaskedFilter(m directory.MaskedEmail, state, needle string) bool {
	if state != "" && state != "all" && m.State != state {
		return false
	}
	if needle == "" {
		return true
	}
	hay := strings.ToLower(m.Email + " " + m.ForDomain + " " + m.Description + " " + m.URL)
	return strings.Contains(hay, needle)
}

func (s *Server) handleListMaskedEmails(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.maskedEmailStore()
	if !hasStore {
		writeJSON(w, http.StatusOK, maskedEmailsListJSON{Domains: []string{}, Items: []directory.MaskedEmail{}})
		return
	}
	cfg, err := effectiveMaskedSettings(store)
	if err != nil {
		logError("masked-emails-settings", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load masked email settings"})
		return
	}
	includeDeleted := r.URL.Query().Get("includeDeleted") == "1" || r.URL.Query().Get("includeDeleted") == "true"
	state := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	if state == directory.MaskedEmailStateDeleted {
		includeDeleted = true
	}
	items, err := store.ListMaskedEmailsForUser(c.Email, includeDeleted)
	if err != nil {
		logError("masked-emails-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list masked emails"})
		return
	}
	domains, err := store.ListAllowedMaskedEmailDomains(c.Email)
	if err != nil {
		logError("masked-emails-domains", err, logging.Fields{"user": c.Email})
		domains = []string{}
	}
	filtered, used := filterMaskedItems(items, state, strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q"))))
	writeJSON(w, http.StatusOK, maskedEmailsListJSON{
		Enabled:           cfg.Enabled,
		MaxPerUser:        cfg.MaxPerUser,
		Used:              used,
		DefaultFormat:     cfg.DefaultFormat,
		AllowCustomPrefix: cfg.AllowCustomPrefix,
		Domains:           domains,
		Items:             filtered,
	})
}

func (s *Server) handleCreateMaskedEmail(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.maskedEmailStore()
	if !hasStore {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "masked emails unavailable"})
		return
	}
	var req directory.MaskedEmailCreateRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if strings.TrimSpace(req.State) == "" {
		req.State = directory.MaskedEmailStateEnabled
	}
	req.CreatedBy = "webmail"
	me, err := store.CreateMaskedEmail(c.Email, req)
	if err != nil {
		writeMaskedEmailError(w, "masked-emails-create", c.Email, err)
		return
	}
	writeJSON(w, http.StatusCreated, me)
}

func (s *Server) handleUpdateMaskedEmail(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.maskedEmailStore()
	if !hasStore {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "masked emails unavailable"})
		return
	}
	var patch directory.MaskedEmailPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	me, err := store.UpdateMaskedEmail(c.Email, id, patch)
	if err != nil {
		writeMaskedEmailError(w, "masked-emails-update", c.Email, err)
		return
	}
	writeJSON(w, http.StatusOK, me)
}

func (s *Server) handleDeleteMaskedEmail(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.maskedEmailStore()
	if !hasStore {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "masked emails unavailable"})
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	me, err := store.DeleteMaskedEmail(c.Email, id)
	if err != nil {
		writeMaskedEmailError(w, "masked-emails-delete", c.Email, err)
		return
	}
	writeJSON(w, http.StatusOK, me)
}

func writeMaskedEmailError(w http.ResponseWriter, op, user string, err error) {
	switch {
	case errors.Is(err, directory.ErrMaskedEmailDisabled):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "masked emails are disabled"})
	case errors.Is(err, directory.ErrMaskedEmailQuotaExceeded):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "masked email quota exceeded"})
	case errors.Is(err, directory.ErrMaskedEmailNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "masked email not found"})
	case errors.Is(err, directory.ErrMaskedEmailDeleted):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "deleted masked email cannot be modified"})
	case errors.Is(err, directory.ErrMaskedEmailDomainDenied),
		errors.Is(err, directory.ErrMaskedEmailPrefixDenied),
		errors.Is(err, directory.ErrMaskedEmailInvalidInput),
		errors.Is(err, directory.ErrMaskedEmailInvalidState):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		logError(op, err, logging.Fields{"user": user})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "masked email operation failed"})
	}
}
