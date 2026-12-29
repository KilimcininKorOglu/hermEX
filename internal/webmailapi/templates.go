package webmailapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
)

const (
	maxPersonalTemplates         = 200
	maxTemplateBodyLen           = 64 * 1024
	maxTemplateUploadRequestSize = directory.MaxCannedAttachmentBytes + (1 << 20)
)

type domainCannedReader interface {
	ListDomainCannedResponsesByDomain(domain string) ([]directory.CannedResponse, error)
}

type cannedExtendedStore interface {
	DomainID(domain string) (int64, bool, error)
	ListCannedResponsesForUser(domain, userEmail string) ([]directory.CannedResponse, error)
	GetCannedResponse(domainID, id int64) (directory.CannedResponse, bool, error)
	CreateDomainCannedResponse(cr directory.CannedResponse) (int64, error)
	UpdateDomainCannedResponse(cr directory.CannedResponse) (bool, error)
	DeleteDomainCannedResponse(domainID, id int64) (bool, error)
	AddCannedResponseAttachment(domainID, cannedID int64, filename string, data []byte) (directory.CannedResponseAttachment, error)
	GetCannedResponseAttachment(domainID, cannedID, attID int64) (directory.CannedResponseAttachment, bool, error)
	DeleteCannedResponseAttachment(domainID, cannedID, attID int64) (bool, error)
	ListTeamWorkspacesForMember(memberEmail string) ([]directory.TeamWorkspace, error)
}

type templateAttachmentJSON struct {
	ID          int64  `json:"id"`
	CannedID    int64  `json:"canned_id"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	SizeBytes   int    `json:"size_bytes"`
	SHA256      string `json:"sha256,omitempty"`
}

type templateJSON struct {
	ID           int64                    `json:"id,omitempty"`
	Name         string                   `json:"name"`
	Category     string                   `json:"category,omitempty"`
	Shortcut     string                   `json:"shortcut,omitempty"`
	Subject      string                   `json:"subject"`
	Body         string                   `json:"body"`
	IsHTML       bool                     `json:"is_html"`
	Scope        string                   `json:"scope,omitempty"`
	OwnerEmail   string                   `json:"owner_email,omitempty"`
	Editable     bool                     `json:"editable,omitempty"`
	DefaultTo    []string                 `json:"default_to,omitempty"`
	DefaultCc    []string                 `json:"default_cc,omitempty"`
	DefaultBcc   []string                 `json:"default_bcc,omitempty"`
	WorkspaceIDs []string                 `json:"workspace_ids,omitempty"`
	Attachments  []templateAttachmentJSON `json:"attachments,omitempty"`
	OriginalName string                   `json:"originalName,omitempty"`
}

func toTemplateJSON(cr directory.CannedResponse, callerEmail string) templateJSON {
	atts := make([]templateAttachmentJSON, 0, len(cr.Attachments))
	for i := range cr.Attachments {
		a := cr.Attachments[i]
		atts = append(atts, templateAttachmentJSON{
			ID: a.ID, CannedID: a.CannedID, Filename: a.Filename,
			ContentType: a.ContentType, SizeBytes: a.SizeBytes, SHA256: a.SHA256,
		})
	}
	owner := strings.ToLower(strings.TrimSpace(cr.OwnerEmail))
	editable := owner != "" && strings.EqualFold(owner, callerEmail)
	return templateJSON{
		ID: cr.ID, Name: cr.Name, Category: cr.Category, Shortcut: cr.Shortcut,
		Subject: cr.Subject, Body: cr.Body, IsHTML: cr.IsHTML,
		Scope: cr.Scope, OwnerEmail: owner, Editable: editable,
		DefaultTo: cr.DefaultTo, DefaultCc: cr.DefaultCc, DefaultBcc: cr.DefaultBcc,
		WorkspaceIDs: cr.WorkspaceIDs, Attachments: atts,
	}
}

func readTemplates(m map[string]json.RawMessage) ([]templateJSON, error) {
	var t []templateJSON
	err := decodeSetting(m, "webmailTemplates", &t)
	return t, err
}

func normalizeTemplateInput(in templateJSON, ownerEmail, defaultScope string) (directory.CannedResponse, error) {
	scope := strings.ToLower(strings.TrimSpace(in.Scope))
	if scope == "" {
		scope = defaultScope
	}
	cr := directory.CannedResponse{
		ID: in.ID, Name: in.Name, Category: in.Category, Shortcut: in.Shortcut,
		Subject: in.Subject, Body: in.Body, IsHTML: in.IsHTML,
		Scope: scope, OwnerEmail: ownerEmail,
		DefaultTo: in.DefaultTo, DefaultCc: in.DefaultCc, DefaultBcc: in.DefaultBcc,
		WorkspaceIDs: in.WorkspaceIDs,
	}
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		return directory.CannedResponse{}, err
	}
	return cr, nil
}

func emailDomain(email string) (string, bool) {
	_, dom, hasAt := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !hasAt || dom == "" {
		return "", false
	}
	return dom, true
}

func (s *Server) resolveCallerDomain(email string) (string, int64, bool) {
	store, ok := s.auth.(cannedExtendedStore)
	if !ok {
		return "", 0, false
	}
	dom, ok := emailDomain(email)
	if !ok {
		return "", 0, false
	}
	domID, found, err := store.DomainID(dom)
	if err != nil || !found || domID <= 0 {
		return "", 0, false
	}
	return dom, domID, true
}

func (s *Server) callerWorkspaceSet(email string) (map[string]bool, error) {
	store, ok := s.auth.(cannedExtendedStore)
	if !ok {
		return map[string]bool{}, nil
	}
	list, err := store.ListTeamWorkspacesForMember(email)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(list))
	for i := range list {
		out[list[i].ID] = true
	}
	return out, nil
}

func (s *Server) sharedDomainTemplates(email string) []templateJSON {
	rd, ok := s.auth.(domainCannedReader)
	if !ok {
		return []templateJSON{}
	}
	domain, ok := emailDomain(email)
	if !ok {
		return []templateJSON{}
	}
	list, err := rd.ListDomainCannedResponsesByDomain(domain)
	if err != nil {
		logError("templates-shared-read", err, logging.Fields{"domain": domain})
		return []templateJSON{}
	}
	out := make([]templateJSON, 0, len(list))
	for i := range list {
		out = append(out, toTemplateJSON(list[i], email))
	}
	return out
}

func (s *Server) migrateLegacyPersonalTemplates(c sessionClaims, store cannedExtendedStore, domID int64) {
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		return
	}
	defer closeStore(st)
	unlock := s.lockSettings(c.Mailbox)
	defer unlock()
	m, loaded := sharedSettings(st)
	if !loaded {
		return
	}
	legacy, err := readTemplates(m)
	if err != nil || len(legacy) == 0 {
		return
	}
	for i := range legacy {
		cr, verr := normalizeTemplateInput(legacy[i], c.Email, directory.CannedScopePersonal)
		if verr != nil {
			continue
		}
		cr.DomainID = domID
		if _, cerr := store.CreateDomainCannedResponse(cr); cerr != nil && !errors.Is(cerr, directory.ErrDuplicateCannedResponse) {
			logError("templates-legacy-migrate", cerr, logging.Fields{"user": c.Email, "name": cr.Name})
		}
	}
	delete(m, "webmailTemplates")
	if serr := saveSharedSettings(st, m); serr != nil {
		logError("templates-legacy-clear", serr, logging.Fields{"user": c.Email})
	}
}

func splitUserTemplates(list []directory.CannedResponse, caller string) (personal, team, shared []templateJSON) {
	personal = []templateJSON{}
	team = []templateJSON{}
	shared = []templateJSON{}
	for i := range list {
		item := toTemplateJSON(list[i], caller)
		switch item.Scope {
		case directory.CannedScopePersonal:
			personal = append(personal, item)
		case directory.CannedScopeTeam:
			team = append(team, item)
		default:
			shared = append(shared, item)
		}
	}
	return personal, team, shared
}

func (s *Server) handleGetTemplates(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if store, hasDB := s.auth.(cannedExtendedStore); hasDB {
		if dom, domID, found := s.resolveCallerDomain(c.Email); found {
			s.migrateLegacyPersonalTemplates(c, store, domID)
			list, err := store.ListCannedResponsesForUser(dom, c.Email)
			if err != nil {
				logError("templates-list", err, logging.Fields{"user": c.Email})
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load templates"})
				return
			}
			personal, team, shared := splitUserTemplates(list, c.Email)
			writeJSON(w, http.StatusOK, map[string]any{
				"templates":       personal,
				"teamTemplates":   team,
				"sharedTemplates": shared,
			})
			return
		}
	}
	shared := s.sharedDomainTemplates(c.Email)
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		ts, err := readTemplates(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		for i := range ts {
			if ts[i].Scope == "" {
				ts[i].Scope = directory.CannedScopePersonal
			}
		}
		return map[string]any{"templates": ts, "teamTemplates": []templateJSON{}, "sharedTemplates": shared}, false
	})
}

func upsertTemplateList(ts []templateJSON, matchName string, next templateJSON) ([]templateJSON, settingsFailure, bool) {
	updatedIdx := -1
	for i := range ts {
		if ts[i].Name == matchName {
			updatedIdx = i
		} else if ts[i].Name == next.Name || (next.Shortcut != "" && ts[i].Shortcut == next.Shortcut) {
			return nil, settingsFailure{status: http.StatusBadRequest, msg: "duplicate template name or shortcut"}, false
		}
	}
	if updatedIdx >= 0 {
		ts[updatedIdx] = next
		return ts, settingsFailure{}, true
	}
	if len(ts) >= maxPersonalTemplates {
		return nil, settingsFailure{status: http.StatusBadRequest, msg: "template limit reached"}, false
	}
	return append(ts, next), settingsFailure{}, true
}

func (s *Server) authorizeTemplateWorkspaces(caller string, cr directory.CannedResponse) (int, string) {
	if cr.Scope == directory.CannedScopeDomain {
		return http.StatusForbidden, "domain-wide templates require admin panel"
	}
	if cr.Scope != directory.CannedScopeTeam {
		return 0, ""
	}
	memberSet, err := s.callerWorkspaceSet(caller)
	if err != nil {
		logError("templates-ws-check", err, logging.Fields{"user": caller})
		return http.StatusInternalServerError, "could not verify team membership"
	}
	for _, wsID := range cr.WorkspaceIDs {
		if !memberSet[wsID] {
			return http.StatusForbidden, "not a member of selected team workspace"
		}
	}
	return 0, ""
}

func (s *Server) findExistingUserTemplate(store cannedExtendedStore, dom string, domID int64, caller string, in templateJSON) (directory.CannedResponse, bool, error) {
	if in.ID > 0 {
		return store.GetCannedResponse(domID, in.ID)
	}
	matchName := strings.TrimSpace(in.OriginalName)
	if matchName == "" {
		return directory.CannedResponse{}, false, nil
	}
	list, err := store.ListCannedResponsesForUser(dom, caller)
	if err != nil {
		return directory.CannedResponse{}, false, err
	}
	for i := range list {
		if strings.EqualFold(list[i].OwnerEmail, caller) && list[i].Name == matchName {
			return list[i], true, nil
		}
	}
	return directory.CannedResponse{}, false, nil
}

func writeTemplateDBErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, directory.ErrDuplicateCannedResponse):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "duplicate template name or shortcut"})
	case errors.Is(err, directory.ErrInvalidCannedWorkspace):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team workspace"})
	case errors.Is(err, directory.ErrCannedResponseNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "template not found"})
	case errors.Is(err, directory.ErrCannedAttachmentLimit):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		logError("templates-db", err, nil)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save template"})
	}
}

func (s *Server) resolveTemplateSaveTarget(w http.ResponseWriter, store cannedExtendedStore, dom string, domID int64, email string, in templateJSON) (directory.CannedResponse, bool, bool) {
	existing, found, err := s.findExistingUserTemplate(store, dom, domID, email, in)
	if err != nil {
		writeTemplateDBErr(w, err)
		return directory.CannedResponse{}, false, false
	}
	if in.ID > 0 && !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "template not found"})
		return directory.CannedResponse{}, false, false
	}
	if in.ID > 0 && !strings.EqualFold(existing.OwnerEmail, email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cannot modify another user's or domain template"})
		return directory.CannedResponse{}, false, false
	}
	return existing, found, true
}

func (s *Server) saveTemplateDB(w http.ResponseWriter, c sessionClaims, store cannedExtendedStore, dom string, domID int64, in templateJSON) {
	cr, verr := normalizeTemplateInput(in, c.Email, directory.CannedScopePersonal)
	if verr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": verr.Error()})
		return
	}
	if status, msg := s.authorizeTemplateWorkspaces(c.Email, cr); status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	cr.DomainID = domID
	existing, found, ok := s.resolveTemplateSaveTarget(w, store, dom, domID, c.Email, in)
	if !ok {
		return
	}
	if found {
		s.updateTemplateDB(w, c.Email, store, domID, existing.ID, cr)
		return
	}
	id, cerr := store.CreateDomainCannedResponse(cr)
	if cerr != nil {
		writeTemplateDBErr(w, cerr)
		return
	}
	cr.ID = id
	writeJSON(w, http.StatusOK, map[string]any{"template": toTemplateJSON(cr, c.Email)})
}

func (s *Server) updateTemplateDB(w http.ResponseWriter, email string, store cannedExtendedStore, domID, id int64, cr directory.CannedResponse) {
	cr.ID = id
	if _, uerr := store.UpdateDomainCannedResponse(cr); uerr != nil {
		writeTemplateDBErr(w, uerr)
		return
	}
	saved := cr
	if fetched, gFound, gErr := store.GetCannedResponse(domID, cr.ID); gErr == nil && gFound {
		saved = fetched
	}
	writeJSON(w, http.StatusOK, map[string]any{"template": toTemplateJSON(saved, email)})
}

func (s *Server) handlePostTemplate(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var in templateJSON
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if store, hasDB := s.auth.(cannedExtendedStore); hasDB {
		if dom, domID, found := s.resolveCallerDomain(c.Email); found {
			s.saveTemplateDB(w, c, store, dom, domID, in)
			return
		}
	}
	matchName := strings.TrimSpace(in.OriginalName)
	cr, verr := normalizeTemplateInput(in, c.Email, directory.CannedScopePersonal)
	if verr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": verr.Error()})
		return
	}
	next := toTemplateJSON(cr, c.Email)
	if matchName == "" {
		matchName = next.Name
	}
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		ts, err := readTemplates(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		nextList, fail, ok := upsertTemplateList(ts, matchName, next)
		if !ok {
			return fail, false
		}
		if err := putSetting(m, "webmailTemplates", nextList); err != nil {
			return settingsUnsaved(err), false
		}
		return map[string]any{"template": next}, true
	})
}

func (s *Server) lookupTemplateForDelete(store cannedExtendedStore, dom string, domID int64, caller, rawID, name string) (directory.CannedResponse, bool, int, string) {
	if rawID != "" {
		id, perr := strconv.ParseInt(rawID, 10, 64)
		if perr != nil || id <= 0 {
			return directory.CannedResponse{}, false, http.StatusBadRequest, "invalid template id"
		}
		cr, found, err := store.GetCannedResponse(domID, id)
		if err != nil {
			return directory.CannedResponse{}, false, http.StatusInternalServerError, err.Error()
		}
		return cr, found, 0, ""
	}
	list, err := store.ListCannedResponsesForUser(dom, caller)
	if err != nil {
		return directory.CannedResponse{}, false, http.StatusInternalServerError, err.Error()
	}
	for i := range list {
		if strings.EqualFold(list[i].OwnerEmail, caller) && list[i].Name == name {
			return list[i], true, 0, ""
		}
	}
	return directory.CannedResponse{}, false, 0, ""
}

func (s *Server) deleteTemplateDB(w http.ResponseWriter, c sessionClaims, store cannedExtendedStore, dom string, domID int64, rawID, name string) {
	target, found, status, msg := s.lookupTemplateForDelete(store, dom, domID, c.Email, rawID, name)
	if status == http.StatusBadRequest {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	if status != 0 {
		logError("templates-delete-lookup", errors.New(msg), nil)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete template"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "template not found"})
		return
	}
	if !strings.EqualFold(target.OwnerEmail, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cannot delete another user's or domain template"})
		return
	}
	if _, derr := store.DeleteDomainCannedResponse(domID, target.ID); derr != nil {
		writeTemplateDBErr(w, derr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	rawID := strings.TrimSpace(r.URL.Query().Get("id"))
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if rawID == "" && name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "template id or name required"})
		return
	}
	if store, hasDB := s.auth.(cannedExtendedStore); hasDB {
		if dom, domID, found := s.resolveCallerDomain(c.Email); found {
			s.deleteTemplateDB(w, c, store, dom, domID, rawID, name)
			return
		}
	}
	s.withSettings(w, r, func(_ *objectstore.Store, m map[string]json.RawMessage) (any, bool) {
		ts, err := readTemplates(m)
		if err != nil {
			return settingsUnreadable(err), false
		}
		kept := ts[:0]
		for _, t := range ts {
			if t.Name != name {
				kept = append(kept, t)
			}
		}
		if err := putSetting(m, "webmailTemplates", kept); err != nil {
			return settingsUnsaved(err), false
		}
		return map[string]bool{"ok": true}, true
	})
}

func (s *Server) requireTemplateAttachmentStore(w http.ResponseWriter, r *http.Request) (sessionClaims, cannedExtendedStore, int64, int64, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, nil, 0, 0, false
	}
	store, ok := s.auth.(cannedExtendedStore)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "template attachments unavailable"})
		return sessionClaims{}, nil, 0, 0, false
	}
	_, domID, found := s.resolveCallerDomain(c.Email)
	if !found {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "domain not found"})
		return sessionClaims{}, nil, 0, 0, false
	}
	tplID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || tplID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid template id"})
		return sessionClaims{}, nil, 0, 0, false
	}
	return c, store, domID, tplID, true
}

func (s *Server) readTemplateAttachmentFile(w http.ResponseWriter, r *http.Request) (string, []byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxTemplateUploadRequestSize)
	// #nosec G120 -- request body is bounded by MaxBytesReader immediately above and by boundBody middleware
	if err := r.ParseMultipartForm(maxTemplateUploadRequestSize); err != nil {
		return "", nil, fmt.Errorf("expected multipart file upload")
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		return "", nil, fmt.Errorf("missing file field")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, directory.MaxCannedAttachmentBytes+1))
	closeErr := file.Close()
	if readErr != nil {
		return "", nil, fmt.Errorf("could not read uploaded file")
	}
	if closeErr != nil {
		logError("template-attachment-close", closeErr, nil)
	}
	if len(data) == 0 || len(data) > directory.MaxCannedAttachmentBytes {
		return "", nil, fmt.Errorf("attachment size must be between 1 and %d bytes", directory.MaxCannedAttachmentBytes)
	}
	return hdr.Filename, data, nil
}

func (s *Server) canReadTemplate(caller string, cr directory.CannedResponse) (bool, error) {
	if cr.Scope == directory.CannedScopeDomain || strings.EqualFold(cr.OwnerEmail, caller) {
		return true, nil
	}
	if cr.Scope != directory.CannedScopeTeam {
		return false, nil
	}
	memberSet, err := s.callerWorkspaceSet(caller)
	if err != nil {
		return false, err
	}
	for _, wsID := range cr.WorkspaceIDs {
		if memberSet[wsID] {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) handleUploadTemplateAttachment(w http.ResponseWriter, r *http.Request) {
	c, store, domID, tplID, ok := s.requireTemplateAttachmentStore(w, r)
	if !ok {
		return
	}
	cr, found, err := store.GetCannedResponse(domID, tplID)
	if err != nil {
		writeTemplateDBErr(w, err)
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "template not found"})
		return
	}
	if !strings.EqualFold(cr.OwnerEmail, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only template owner may upload attachments"})
		return
	}
	filename, data, rerr := s.readTemplateAttachmentFile(w, r)
	if rerr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": rerr.Error()})
		return
	}
	if mta.ScanStored(s.accounts, c.Email, filename, data, time.Now()) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "attachment blocked by antivirus scan"})
		return
	}
	att, aerr := store.AddCannedResponseAttachment(domID, tplID, filename, data)
	if aerr != nil {
		writeTemplateDBErr(w, aerr)
		return
	}
	writeJSON(w, http.StatusCreated, templateAttachmentJSON{
		ID: att.ID, CannedID: att.CannedID, Filename: att.Filename,
		ContentType: att.ContentType, SizeBytes: att.SizeBytes, SHA256: att.SHA256,
	})
}

func (s *Server) resolveReadableTemplateAtt(w http.ResponseWriter, r *http.Request) (directory.CannedResponseAttachment, bool) {
	c, store, domID, tplID, ok := s.requireTemplateAttachmentStore(w, r)
	if !ok {
		return directory.CannedResponseAttachment{}, false
	}
	attID, err := strconv.ParseInt(r.PathValue("attID"), 10, 64)
	if err != nil || attID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid attachment id"})
		return directory.CannedResponseAttachment{}, false
	}
	cr, found, err := store.GetCannedResponse(domID, tplID)
	if err != nil {
		writeTemplateDBErr(w, err)
		return directory.CannedResponseAttachment{}, false
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "template not found"})
		return directory.CannedResponseAttachment{}, false
	}
	allowed, err := s.canReadTemplate(c.Email, cr)
	if err != nil {
		writeTemplateDBErr(w, err)
		return directory.CannedResponseAttachment{}, false
	}
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return directory.CannedResponseAttachment{}, false
	}
	att, found, err := store.GetCannedResponseAttachment(domID, tplID, attID)
	if err != nil {
		writeTemplateDBErr(w, err)
		return directory.CannedResponseAttachment{}, false
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "attachment not found"})
		return directory.CannedResponseAttachment{}, false
	}
	return att, true
}

func (s *Server) handleDownloadTemplateAttachment(w http.ResponseWriter, r *http.Request) {
	att, ok := s.resolveReadableTemplateAtt(w, r)
	if !ok {
		return
	}
	safeCT := directory.SniffCannedAttachmentType(att.Data)
	disp := mime.FormatMediaType("attachment", map[string]string{"filename": att.Filename})
	if disp == "" {
		disp = "attachment"
	}
	w.Header().Set("Content-Type", safeCT)
	w.Header().Set("Content-Disposition", disp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	writeBody(w, att.Data)
}

func (s *Server) handleDeleteTemplateAttachment(w http.ResponseWriter, r *http.Request) {
	c, store, domID, tplID, ok := s.requireTemplateAttachmentStore(w, r)
	if !ok {
		return
	}
	attID, err := strconv.ParseInt(r.PathValue("attID"), 10, 64)
	if err != nil || attID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid attachment id"})
		return
	}
	cr, found, err := store.GetCannedResponse(domID, tplID)
	if err != nil {
		writeTemplateDBErr(w, err)
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "template not found"})
		return
	}
	if !strings.EqualFold(cr.OwnerEmail, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only template owner may delete attachments"})
		return
	}
	deleted, err := store.DeleteCannedResponseAttachment(domID, tplID, attID)
	if err != nil {
		writeTemplateDBErr(w, err)
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "attachment not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
