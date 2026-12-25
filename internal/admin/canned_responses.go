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

type cannedReq struct {
	Name         string   `json:"name"`
	Category     string   `json:"category"`
	Shortcut     string   `json:"shortcut"`
	Subject      string   `json:"subject"`
	Body         string   `json:"body"`
	IsHTML       bool     `json:"is_html"`
	Scope        string   `json:"scope"`
	OwnerEmail   string   `json:"owner_email"`
	DefaultTo    []string `json:"default_to"`
	DefaultCc    []string `json:"default_cc"`
	DefaultBcc   []string `json:"default_bcc"`
	WorkspaceIDs []string `json:"workspace_ids"`
}

func cannedFromReq(id, domainID int64, req cannedReq) directory.CannedResponse {
	return directory.CannedResponse{
		ID: id, DomainID: domainID, Name: req.Name, Category: req.Category,
		Shortcut: req.Shortcut, Subject: req.Subject, Body: req.Body, IsHTML: req.IsHTML,
		Scope: req.Scope, OwnerEmail: req.OwnerEmail,
		DefaultTo: req.DefaultTo, DefaultCc: req.DefaultCc, DefaultBcc: req.DefaultBcc,
		WorkspaceIDs: req.WorkspaceIDs,
	}
}

func (s *Server) parseDomainAccess(w http.ResponseWriter, r *http.Request, write bool) (int64, bool) {
	domainID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil || domainID <= 0 {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return 0, false
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	allowed := domainReadAllowed(perms, domainID)
	if write {
		allowed = domainWriteAllowed(perms, domainID)
	}
	if !allowed {
		http.Error(w, "forbidden: requires domain administrator access", http.StatusForbidden)
		return 0, false
	}
	if dd, found, err := s.dir.GetDomain(domainID); err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return 0, false
	} else if !found || dd.ID == 0 {
		http.Error(w, "no such domain", http.StatusNotFound)
		return 0, false
	}
	return domainID, true
}

func (s *Server) handleListDomainCannedResponses(w http.ResponseWriter, r *http.Request) {
	domainID, ok := s.parseDomainAccess(w, r, false)
	if !ok {
		return
	}
	list, err := s.dir.ListDomainCannedResponses(domainID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []directory.CannedResponse{}
	}
	writeJSON(w, map[string]any{"canned_responses": list})
}

func (s *Server) handleCreateDomainCannedResponse(w http.ResponseWriter, r *http.Request) {
	domainID, ok := s.parseDomainAccess(w, r, true)
	if !ok {
		return
	}
	var req cannedReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	cr := cannedFromReq(0, domainID, req)
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateDomainCannedResponse(cr)
	if err != nil {
		writeCannedMutationError(w, s, err)
		return
	}
	cr.ID = id
	s.auditSettingChangeReq(r, claimsOf(r).Login, "canned.create", logging.Fields{"domain_id": domainID, "name": cr.Name, "scope": cr.Scope})
	writeJSONStatus(w, http.StatusCreated, cr)
}

func (s *Server) handleUpdateDomainCannedResponse(w http.ResponseWriter, r *http.Request) {
	domainID, ok := s.parseDomainAccess(w, r, true)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid canned response id", http.StatusBadRequest)
		return
	}
	var req cannedReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	cr := cannedFromReq(id, domainID, req)
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, err := s.dir.UpdateDomainCannedResponse(cr)
	if err != nil {
		writeCannedMutationError(w, s, err)
		return
	}
	if !updated {
		http.Error(w, "no such canned response", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "canned.update", logging.Fields{"domain_id": domainID, "id": cr.ID, "name": cr.Name, "scope": cr.Scope})
	writeJSON(w, cr)
}

func (s *Server) handleDeleteDomainCannedResponse(w http.ResponseWriter, r *http.Request) {
	domainID, ok := s.parseDomainAccess(w, r, true)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid canned response id", http.StatusBadRequest)
		return
	}
	deleted, err := s.dir.DeleteDomainCannedResponse(domainID, id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such canned response", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "canned.delete", logging.Fields{"domain_id": domainID, "id": id})
	writeJSON(w, map[string]bool{"ok": true})
}

func writeCannedMutationError(w http.ResponseWriter, s *Server, err error) {
	switch {
	case errors.Is(err, directory.ErrDuplicateCannedResponse), strings.Contains(strings.ToLower(err.Error()), "duplicate"):
		http.Error(w, "duplicate canned response name or shortcut", http.StatusConflict)
	case errors.Is(err, directory.ErrInvalidCannedWorkspace):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, directory.ErrCannedResponseNotFound):
		http.Error(w, "no such canned response", http.StatusNotFound)
	case errors.Is(err, directory.ErrCannedAttachmentLimit):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		s.fail(w, "server error", err, http.StatusInternalServerError)
	}
}

func (s *Server) parseUIDomainWrite(w http.ResponseWriter, r *http.Request) (string, int64, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return "", 0, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return "", 0, false
	}
	domainID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil || domainID <= 0 {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return "", 0, false
	}
	if !domainWriteAllowed(s.adminPerms(cl.UserID), domainID) {
		http.Error(w, "forbidden: requires write access to this domain", http.StatusForbidden)
		return "", 0, false
	}
	return cl.Login, domainID, true
}

func (s *Server) domainWorkspaces(domainID int64) []directory.TeamWorkspace {
	list, err := s.dir.ListTeamWorkspaces(directory.TeamWorkspaceFilter{
		DomainIDs: []int64{domainID},
		Status:    directory.WorkspaceStatusActive,
	})
	if err != nil {
		return nil
	}
	return list
}

func (s *Server) renderCannedPanel(w http.ResponseWriter, r *http.Request, domainID int64, errMsg string) {
	list, err := s.dir.ListDomainCannedResponses(domainID)
	data := map[string]any{
		"Domain":           directory.DomainDetail{ID: domainID},
		"CSRF":             csrfCookieValue(r),
		"CannedResponses":  list,
		"CannedWorkspaces": s.domainWorkspaces(domainID),
		"CannedError":      errMsg,
	}
	if err != nil {
		data["CannedReadError"] = s.notice("domainDetail.cannedUnread", err)
	}
	s.render(w, r, "canned-responses-panel", data)
}

func splitCannedCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' })
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) handleUICreateDomainCannedResponse(w http.ResponseWriter, r *http.Request) {
	actor, domainID, ok := s.parseUIDomainWrite(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderCannedPanel(w, r, domainID, "domainDetail.cannedInvalid")
		return
	}
	cr := directory.CannedResponse{
		DomainID:     domainID,
		Name:         r.PostFormValue("name"),
		Category:     r.PostFormValue("category"),
		Shortcut:     r.PostFormValue("shortcut"),
		Subject:      r.PostFormValue("subject"),
		Body:         r.PostFormValue("body"),
		IsHTML:       r.PostFormValue("is_html") == "1" || r.PostFormValue("is_html") == "on",
		Scope:        r.PostFormValue("scope"),
		DefaultTo:    splitCannedCSV(r.PostFormValue("default_to")),
		DefaultCc:    splitCannedCSV(r.PostFormValue("default_cc")),
		DefaultBcc:   splitCannedCSV(r.PostFormValue("default_bcc")),
		WorkspaceIDs: r.Form["workspace_ids"],
	}
	var errMsg string
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		errMsg = "domainDetail.cannedInvalid"
	} else if id, err := s.dir.CreateDomainCannedResponse(cr); err != nil {
		errMsg = s.notice("domainDetail.cannedSaveFailed", err)
	} else {
		s.auditSettingChangeReq(r, actor, "canned.create", logging.Fields{"domain_id": domainID, "canned_id": id, "name": cr.Name, "scope": cr.Scope})
	}
	s.renderCannedPanel(w, r, domainID, errMsg)
}

func (s *Server) handleUIDeleteDomainCannedResponse(w http.ResponseWriter, r *http.Request) {
	actor, domainID, ok := s.parseUIDomainWrite(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var errMsg string
	if err != nil || id <= 0 {
		errMsg = "domainDetail.cannedInvalid"
	} else if deleted, derr := s.dir.DeleteDomainCannedResponse(domainID, id); derr != nil {
		errMsg = s.notice("domainDetail.cannedDeleteFailed", derr)
	} else if deleted {
		s.auditSettingChangeReq(r, actor, "canned.delete", logging.Fields{"domain_id": domainID, "id": id})
	}
	s.renderCannedPanel(w, r, domainID, errMsg)
}
