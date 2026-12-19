package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type maskedEmailSettingsPatch struct {
	Enabled            *bool   `json:"enabled"`
	MaxPerUser         *int    `json:"max_per_user"`
	DefaultFormat      *string `json:"default_format"`
	AllowCustomPrefix  *bool   `json:"allow_custom_prefix"`
	AllowDomainAliases *bool   `json:"allow_domain_aliases"`
}

func (s *Server) effectiveMaskedEmailSettings() (directory.MaskedEmailSettings, error) {
	st, found, err := s.dir.GetMaskedEmailSettings()
	if err != nil {
		return directory.MaskedEmailSettings{}, err
	}
	if !found {
		return directory.DefaultMaskedEmailSettings(), nil
	}
	return st, nil
}

func mergeMaskedEmailPatch(cur directory.MaskedEmailSettings, p maskedEmailSettingsPatch) directory.MaskedEmailSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.MaxPerUser = orKeep(p.MaxPerUser, cur.MaxPerUser)
	next.AllowCustomPrefix = orKeep(p.AllowCustomPrefix, cur.AllowCustomPrefix)
	next.AllowDomainAliases = orKeep(p.AllowDomainAliases, cur.AllowDomainAliases)
	if p.DefaultFormat != nil {
		next.DefaultFormat = strings.ToLower(strings.TrimSpace(*p.DefaultFormat))
	}
	return next
}

func (s *Server) handleGetMaskedEmailSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveMaskedEmailSettings()
	if err != nil {
		s.fail(w, "could not read masked email settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetMaskedEmailSettings(w http.ResponseWriter, r *http.Request) {
	var in maskedEmailSettingsPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveMaskedEmailSettings()
	if err != nil {
		s.fail(w, "could not read masked email settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeMaskedEmailPatch(cur, in)
	if err := directory.ValidateMaskedEmailSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetMaskedEmailSettings(next); err != nil {
		s.fail(w, "could not save masked email settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveMaskedEmailSettings()
	if err != nil {
		s.fail(w, "could not read masked email settings", err, http.StatusInternalServerError)
		return
	}
	s.auditMaskedEmailSettings(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) auditMaskedEmailSettings(r *http.Request, actor string, st directory.MaskedEmailSettings) {
	s.auditSettingChangeReq(r, actor, "masked_email_settings", logging.Fields{
		"enabled":              st.Enabled,
		"max_per_user":         st.MaxPerUser,
		"default_format":       st.DefaultFormat,
		"allow_custom_prefix":  st.AllowCustomPrefix,
		"allow_domain_aliases": st.AllowDomainAliases,
	})
}

func parseMaskedListLimit(raw string) int {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		if n, err := strconv.Atoi(trimmed); err == nil && n > 0 && n <= 500 {
			return n
		}
	}
	return 200
}

func (s *Server) resolveMaskedListDomain(raw string, perms []directory.Permission) (int64, int, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, 0, ""
	}
	parsed, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || parsed <= 0 {
		return 0, http.StatusBadRequest, "invalid domain_id"
	}
	if !domainReadAllowed(perms, parsed) {
		return 0, http.StatusForbidden, "forbidden"
	}
	return parsed, 0, ""
}

func (s *Server) handleListMaskedEmails(w http.ResponseWriter, r *http.Request) {
	perms := s.adminPerms(claimsOf(r).UserID)
	domainID, errCode, errMsg := s.resolveMaskedListDomain(r.URL.Query().Get("domain_id"), perms)
	if errCode != 0 {
		http.Error(w, errMsg, errCode)
		return
	}
	limit := parseMaskedListLimit(r.URL.Query().Get("limit"))
	items, err := s.dir.ListMaskedEmails(domainID, strings.TrimSpace(r.URL.Query().Get("state")), strings.TrimSpace(r.URL.Query().Get("q")), limit)
	if err != nil {
		s.fail(w, "could not list masked emails", err, http.StatusInternalServerError)
		return
	}
	filtered := make([]directory.MaskedEmail, 0, len(items))
	for i := range items {
		if domainReadAllowed(perms, items[i].DomainID) {
			filtered = append(filtered, items[i])
		}
	}
	writeJSON(w, map[string]any{"masked_emails": filtered})
}

func (s *Server) handleSetMaskedEmailState(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	var in struct {
		State string `json:"state"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, found, err := s.dir.GetMaskedEmailByID(id)
	if err != nil {
		s.fail(w, "could not load masked email", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "masked email not found", http.StatusNotFound)
		return
	}
	if !domainWriteAllowed(s.adminPerms(cl.UserID), cur.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	updated, err := s.dir.AdminSetMaskedEmailState(id, in.State)
	if err != nil {
		writeAdminMaskedStateErr(w, s, err)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "masked_email_state", logging.Fields{
		"id": updated.ID, "email": updated.Email, "state": updated.State, "domain_id": updated.DomainID,
	})
	writeJSON(w, updated)
}

func writeAdminMaskedStateErr(w http.ResponseWriter, s *Server, err error) {
	switch {
	case errors.Is(err, directory.ErrMaskedEmailNotFound):
		http.Error(w, "masked email not found", http.StatusNotFound)
	case errors.Is(err, directory.ErrMaskedEmailDeleted):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, directory.ErrMaskedEmailInvalidState):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		s.fail(w, "could not update masked email state", err, http.StatusInternalServerError)
	}
}

func (s *Server) fillMaskedEmailSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetMaskedEmailSettings()
	if !s.noteRead(failed, "maskedEmailSettings", "what.maskedEmailSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultMaskedEmailSettings()
	}
	data["MaskedEmailSettings"] = st
}

func maskedEmailFromForm(r *http.Request) (directory.MaskedEmailSettings, bool) {
	st := directory.MaskedEmailSettings{
		Enabled:            r.PostFormValue("enabled") != "",
		MaxPerUser:         formInt(r, "max_per_user"),
		DefaultFormat:      strings.ToLower(strings.TrimSpace(r.PostFormValue("default_format"))),
		AllowCustomPrefix:  r.PostFormValue("allow_custom_prefix") != "",
		AllowDomainAliases: r.PostFormValue("allow_domain_aliases") != "",
	}
	if err := directory.ValidateMaskedEmailSettings(st); err != nil {
		return directory.MaskedEmailSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveMaskedEmailSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := maskedEmailFromForm(r)
	if !valid {
		s.render(w, r, "masked-email-panel", s.limitsPageData(r, errorNotice("limits.maskedEmailInvalid")))
		return
	}
	if err := s.dir.SetMaskedEmailSettings(st); err != nil {
		s.render(w, r, "masked-email-panel", s.limitsPageData(r, s.failNotice("limits.maskedEmailFailed", err)))
		return
	}
	s.auditMaskedEmailSettings(r, cl.Login, st)
	s.render(w, r, "masked-email-panel", s.limitsPageData(r, okNotice("limits.maskedEmailSaved")))
}
