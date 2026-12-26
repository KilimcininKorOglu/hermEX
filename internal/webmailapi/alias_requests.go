package webmailapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type aliasRequestProvider interface {
	GetAliasRequestSettings() (directory.AliasRequestSettings, bool, error)
	ListAllowedAliasRequestDomains(username string) ([]string, error)
	ListAliasDetailsFor(username string) ([]directory.AliasInfo, error)
	ListAliasRequestsForUser(username string) ([]directory.ApprovalRequest, error)
	SubmitAliasRequest(username, alias, reason string, durationDays int) (directory.ApprovalRequest, error)
	CancelUserAliasRequest(id int64, username, note string) (directory.ApprovalRequest, error)
}

type aliasItemJSON struct {
	ID        int64  `json:"id"`
	Alias     string `json:"alias"`
	ExpiresAt int64  `json:"expiresAt"`
}

type aliasRequestItemJSON struct {
	ID           int64  `json:"id"`
	Alias        string `json:"alias"`
	Reason       string `json:"reason"`
	Status       string `json:"status"`
	DurationDays int    `json:"durationDays"`
	DecisionNote string `json:"decisionNote"`
	ErrorText    string `json:"errorText"`
	CreatedAt    int64  `json:"createdAt"`
	ExpiresAt    int64  `json:"expiresAt"`
	DecidedAt    int64  `json:"decidedAt"`
}

type aliasRequestsListJSON struct {
	Enabled           bool                   `json:"enabled"`
	AllowTemporary    bool                   `json:"allowTemporary"`
	MaxPendingPerUser int                    `json:"maxPendingPerUser"`
	MaxTemporaryDays  int                    `json:"maxTemporaryDays"`
	Domains           []string               `json:"domains"`
	Aliases           []aliasItemJSON        `json:"aliases"`
	Requests          []aliasRequestItemJSON `json:"requests"`
}

func (s *Server) aliasRequestStore() (aliasRequestProvider, bool) {
	providers := []any{s.accounts, s.auth}
	for i := range providers {
		if p, ok := providers[i].(aliasRequestProvider); ok && p != nil {
			return p, true
		}
	}
	return nil, false
}

func effectiveAliasReqSettings(store aliasRequestProvider) (directory.AliasRequestSettings, error) {
	cfg, found, err := store.GetAliasRequestSettings()
	if err != nil {
		return directory.AliasRequestSettings{}, err
	}
	if !found {
		return directory.DefaultAliasRequestSettings(), nil
	}
	return cfg, nil
}

func toAliasRequestItemJSON(r directory.ApprovalRequest) aliasRequestItemJSON {
	var p directory.ApprovalAliasCreatePayload
	if err := json.Unmarshal([]byte(r.PayloadJSON), &p); err != nil {
		p = directory.ApprovalAliasCreatePayload{Alias: r.TargetLabel}
	}
	alias := p.Alias
	if alias == "" {
		alias = r.TargetLabel
	}
	return aliasRequestItemJSON{
		ID:           r.ID,
		Alias:        alias,
		Reason:       r.Reason,
		Status:       r.Status,
		DurationDays: p.DurationDays,
		DecisionNote: r.DecisionNote,
		ErrorText:    r.ErrorText,
		CreatedAt:    r.CreatedAt,
		ExpiresAt:    r.ExpiresAt,
		DecidedAt:    r.DecidedAt,
	}
}

func (s *Server) handleListAliasRequests(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.aliasRequestStore()
	if !hasStore {
		writeJSON(w, http.StatusOK, aliasRequestsListJSON{
			Domains: []string{}, Aliases: []aliasItemJSON{}, Requests: []aliasRequestItemJSON{},
		})
		return
	}
	cfg, err := effectiveAliasReqSettings(store)
	if err != nil {
		logError("alias-requests-settings", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load alias request settings"})
		return
	}
	domains, err := store.ListAllowedAliasRequestDomains(c.Email)
	if err != nil {
		logError("alias-requests-domains", err, logging.Fields{"user": c.Email})
		domains = []string{}
	}
	rawAliases, err := store.ListAliasDetailsFor(c.Email)
	if err != nil {
		logError("alias-requests-aliases", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load active aliases"})
		return
	}
	aliases := make([]aliasItemJSON, 0, len(rawAliases))
	for i := range rawAliases {
		aliases = append(aliases, aliasItemJSON{ID: rawAliases[i].ID, Alias: rawAliases[i].Alias, ExpiresAt: rawAliases[i].ExpiresAt})
	}
	rawReqs, err := store.ListAliasRequestsForUser(c.Email)
	if err != nil {
		logError("alias-requests-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load alias requests"})
		return
	}
	reqs := make([]aliasRequestItemJSON, 0, len(rawReqs))
	for i := range rawReqs {
		reqs = append(reqs, toAliasRequestItemJSON(rawReqs[i]))
	}
	writeJSON(w, http.StatusOK, aliasRequestsListJSON{
		Enabled:           cfg.Enabled,
		AllowTemporary:    cfg.AllowTemporary,
		MaxPendingPerUser: cfg.MaxPendingPerUser,
		MaxTemporaryDays:  cfg.MaxTemporaryDays,
		Domains:           domains,
		Aliases:           aliases,
		Requests:          reqs,
	})
}

func (s *Server) handleCreateAliasRequest(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.aliasRequestStore()
	if !hasStore {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "alias requests unavailable"})
		return
	}
	var body struct {
		Alias        string `json:"alias"`
		Reason       string `json:"reason"`
		DurationDays int    `json:"durationDays"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	created, err := store.SubmitAliasRequest(c.Email, body.Alias, body.Reason, body.DurationDays)
	if err != nil {
		writeAliasRequestError(w, "alias-requests-create", c.Email, err)
		return
	}
	writeJSON(w, http.StatusCreated, toAliasRequestItemJSON(created))
}

func (s *Server) handleCancelAliasRequest(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.aliasRequestStore()
	if !hasStore {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "alias requests unavailable"})
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request id"})
		return
	}
	cancelled, err := store.CancelUserAliasRequest(id, c.Email, "")
	if err != nil {
		writeAliasRequestError(w, "alias-requests-cancel", c.Email, err)
		return
	}
	writeJSON(w, http.StatusOK, toAliasRequestItemJSON(cancelled))
}

func writeAliasRequestError(w http.ResponseWriter, op, user string, err error) {
	switch {
	case errors.Is(err, directory.ErrAliasRequestsDisabled),
		errors.Is(err, directory.ErrAliasRequestTemporaryDisabled):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
	case errors.Is(err, directory.ErrAliasRequestDuplicate),
		errors.Is(err, directory.ErrApprovalInvalidTransition),
		errors.Is(err, directory.ErrApprovalExpired):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, directory.ErrAliasRequestQuotaExceeded):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
	case errors.Is(err, directory.ErrAliasRequestNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "alias request not found"})
	case errors.Is(err, directory.ErrInvalidAliasRequest),
		errors.Is(err, directory.ErrAliasNotLocal),
		errors.Is(err, directory.ErrAliasTargetUnknown),
		strings.Contains(err.Error(), "is already "):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		logError(op, err, logging.Fields{"user": user})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "alias request operation failed"})
	}
}
