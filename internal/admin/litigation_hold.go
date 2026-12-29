package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

type litigationHoldView struct {
	ID         int64
	TargetType string
	TargetText string
	Enabled    bool
	Reason     string
	CreatedBy  string
	ExpiresAt  int64
	Editable   bool
}

type heldItemView struct {
	Store        string
	MessageID    int64
	FolderID     int64
	StateLabel   string
	Subject      string
	Sender       string
	DeliveryTime string
	DeletedAt    string
	Size         int64
}

type heldItemResult struct {
	Store string `json:"store"`
	objectstore.HeldItem
}

func (s *Server) handleListLitigationHolds(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, true)
	if err != nil {
		s.fail(w, "could not resolve hold scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	holds, err := s.dir.ListLitigationHoldsForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		s.fail(w, "could not list litigation holds", err, http.StatusInternalServerError)
		return
	}
	if holds == nil {
		holds = []directory.LitigationHold{}
	}
	writeJSON(w, holds)
}

func (s *Server) handleGetLitigationHold(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "litigation hold id")
	if !ok {
		return
	}
	hold, loaded := s.loadScopedHold(w, claimsOf(r).UserID, id, false)
	if !loaded {
		return
	}
	writeJSON(w, hold)
}

func (s *Server) handleCreateLitigationHold(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, true)
	if err != nil {
		s.fail(w, "could not resolve hold scopes", err, http.StatusInternalServerError)
		return
	}
	var body struct {
		directory.LitigationHold
		Enabled *bool `json:"enabled,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in := body.LitigationHold
	in.Enabled = true
	if body.Enabled != nil {
		in.Enabled = *body.Enabled
	}
	in.CreatedBy = cl.Login
	if err := directory.ValidateLitigationHold(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	in = directory.NormalizeLitigationHold(in)
	allowed, scopeErr := s.holdTargetAllowed(sc, true, in)
	if scopeErr != nil {
		http.Error(w, scopeErr.Error(), http.StatusBadRequest)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: hold target outside your write authority", http.StatusForbidden)
		return
	}
	id, err := s.dir.CreateLitigationHold(in)
	if err != nil {
		s.fail(w, "could not create litigation hold", err, http.StatusBadRequest)
		return
	}
	created, found, gErr := s.dir.GetLitigationHold(id)
	if gErr == nil && found {
		in = created
	} else {
		in.ID = id
	}
	s.auditSettingChangeReq(r, cl.Login, "litigation_hold.create", logging.Fields{
		"hold_id": id, "target_type": in.TargetType, "target_label": in.TargetLabel,
	})
	writeJSONStatus(w, http.StatusCreated, in)
}

func (s *Server) handleUpdateLitigationHold(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "litigation hold id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	hold, loaded := s.loadScopedHold(w, cl.UserID, id, true)
	if !loaded {
		return
	}
	existing := hold
	if !decodeAndPatchHold(w, r, &existing) {
		return
	}
	if err := directory.ValidateLitigationHold(existing); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.maybeQueueLitigationHoldUpdate(w, r, cl, hold, existing) {
		return
	}
	updated, err := s.dir.UpdateLitigationHold(existing)
	if err != nil {
		s.fail(w, "could not update litigation hold", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "litigation hold not found", http.StatusNotFound)
		return
	}
	if refreshed, found, gErr := s.dir.GetLitigationHold(id); gErr == nil && found {
		existing = refreshed
	}
	s.auditSettingChangeReq(r, cl.Login, "litigation_hold.update", logging.Fields{
		"hold_id": id, "enabled": existing.Enabled,
	})
	writeJSON(w, existing)
}

func decodeAndPatchHold(w http.ResponseWriter, r *http.Request, dst *directory.LitigationHold) bool {
	var patch struct {
		Enabled   *bool   `json:"enabled,omitempty"`
		Reason    *string `json:"reason,omitempty"`
		ExpiresAt *int64  `json:"expires_at,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return false
	}
	if patch.Enabled != nil {
		dst.Enabled = *patch.Enabled
	}
	if patch.Reason != nil {
		dst.Reason = *patch.Reason
	}
	if patch.ExpiresAt != nil {
		dst.ExpiresAt = *patch.ExpiresAt
	}
	return true
}

func (s *Server) handleDeleteLitigationHold(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "litigation hold id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	hold, loaded := s.loadScopedHold(w, cl.UserID, id, true)
	if !loaded {
		return
	}
	existing := hold
	domID, orgID := s.litigationHoldApprovalScope(existing)
	if s.maybeQueueApprovalREST(w, r, cl, approvalSpec{
		Action:        directory.ApprovalActionLitigationHoldRemove,
		TargetType:    "litigation_hold",
		TargetLabel:   existing.TargetLabel,
		ScopeDomainID: domID,
		ScopeOrgID:    orgID,
		Payload:       directory.ApprovalHoldRemovePayload{Kind: "litigation_delete", HoldID: id},
	}) {
		return
	}
	deleted, err := s.dir.DeleteLitigationHold(id)
	if err != nil {
		s.fail(w, "could not delete litigation hold", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "litigation hold not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "litigation_hold.delete", logging.Fields{
		"hold_id": id, "target_type": existing.TargetType, "target_label": existing.TargetLabel,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCheckLitigationHold(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))
	if email == "" {
		http.Error(w, "email query parameter is required", http.StatusBadRequest)
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, true)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	if !sc.allRead {
		u, found, uErr := s.dir.GetUser(email)
		if uErr != nil {
			s.fail(w, "could not resolve mailbox", uErr, http.StatusInternalServerError)
			return
		}
		if !found {
			http.Error(w, "mailbox not found", http.StatusNotFound)
			return
		}
		if !slices.Contains(sc.domReadIDs, u.DomainID) {
			http.Error(w, "forbidden: mailbox outside your read authority", http.StatusForbidden)
			return
		}
	}
	held, err := s.dir.IsMailboxUnderLitigationHold(email, time.Now())
	if err != nil {
		s.fail(w, "could not check litigation hold", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"email":      email,
		"under_hold": held,
	})
}

func (s *Server) handleListHeldItems(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	u, ok := s.authorizeEDiscoveryMailbox(w, r, email)
	if !ok {
		return
	}
	limit := 100
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		parsed, err := strconv.Atoi(rawLim)
		if err != nil || parsed <= 0 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = parsed
	}
	items, err := s.collectHeldItems(u, limit)
	if err != nil {
		s.fail(w, "could not list held items", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, items)
}

func (s *Server) handleExportHeldItem(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	u, ok := s.authorizeEDiscoveryMailbox(w, r, email)
	if !ok {
		return
	}
	mid, idOK := parsePathInt64(w, r, "mid", "message id")
	if !idOK {
		return
	}
	storeName := r.URL.Query().Get("store")
	if !s.hasValidItemExportApproval(r, email, mid, storeName) && s.maybeQueueApprovalREST(w, r, claimsOf(r), approvalSpec{
		Action:        directory.ApprovalActionEDiscoveryItemExport,
		TargetType:    "mailbox",
		TargetLabel:   fmt.Sprintf("%s#%d", email, mid),
		ScopeDomainID: u.DomainID,
		Payload:       directory.ApprovalItemExportPayload{Email: email, MessageID: mid, Store: strings.TrimSpace(storeName)},
	}) {
		return
	}
	maildir := heldItemMaildir(u, storeName)
	if maildir == "" {
		http.Error(w, "held item not found", http.StatusNotFound)
		return
	}
	raw, err := s.store.ExportHeldItem(maildir, mid)
	if errors.Is(err, objectstore.ErrNotFound) || errors.Is(err, objectstore.ErrNotProvisioned) {
		http.Error(w, "held item not found", http.StatusNotFound)
		return
	}
	if err != nil {
		s.fail(w, "could not export held item", err, http.StatusInternalServerError)
		return
	}
	s.recordMailboxExportAudit(r, claimsOf(r).Login, email, storeName, mid)
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="held-item-%d.eml"`, mid))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeRawBytes(w, raw)
}

func (s *Server) recordMailboxExportAudit(r *http.Request, actor, targetEmail, storeName string, mid int64) {
	ev := directory.AuditEvent{
		Source:     directory.AuditSourceAdminAPI,
		Category:   "mailbox",
		Action:     directory.MailboxAuditActionExport,
		Outcome:    directory.AuditOutcomeSuccess,
		Actor:      actor,
		ActorType:  directory.AuditActorAdmin,
		AuthMethod: "admin_session",
		TargetType: "mailbox",
		Target:     targetEmail,
	}
	if r != nil {
		ev.RemoteIP = r.RemoteAddr
	}
	if _, err := directory.RecordMailboxAudit(s.dir, ev, map[string]any{
		"message_id": strconv.FormatInt(mid, 10),
		"folder":     storeName,
		"format":     "eml",
	}, targetEmail); err != nil {
		s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: loggingAdminSubsys(), Name: "mailbox_audit.fail", User: actor, Err: err.Error()})
	}
}

func (s *Server) maybeQueueLitigationHoldUpdate(w http.ResponseWriter, r *http.Request, cl claims, oldHold, nextHold directory.LitigationHold) bool {
	if !holdUpdateWeakens(oldHold.Enabled, oldHold.ExpiresAt, nextHold.Enabled, nextHold.ExpiresAt) {
		return false
	}
	domID, orgID := s.litigationHoldApprovalScope(oldHold)
	return s.maybeQueueApprovalREST(w, r, cl, approvalSpec{
		Action:        directory.ApprovalActionLitigationHoldRemove,
		TargetType:    "litigation_hold",
		TargetLabel:   oldHold.TargetLabel,
		ScopeDomainID: domID,
		ScopeOrgID:    orgID,
		Payload:       directory.ApprovalHoldRemovePayload{Kind: "litigation_update", HoldID: oldHold.ID, LitigationHold: &nextHold},
	})
}

func (s *Server) maybeQueueUIToggleHold(w http.ResponseWriter, r *http.Request, cl claims, sc ruleAccessScopes, hold directory.LitigationHold) bool {
	if hold.Enabled {
		return false
	}
	domID, orgID := s.litigationHoldApprovalScope(hold)
	queued, notice := s.maybeQueueApprovalUI(r, cl, approvalSpec{
		Action:        directory.ApprovalActionLitigationHoldRemove,
		TargetType:    "litigation_hold",
		TargetLabel:   hold.TargetLabel,
		ScopeDomainID: domID,
		ScopeOrgID:    orgID,
		Payload:       directory.ApprovalHoldRemovePayload{Kind: "litigation_update", HoldID: hold.ID, LitigationHold: &hold},
	})
	if !queued {
		return false
	}
	s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, notice, "", nil))
	return true
}

func (s *Server) maybeQueueUIItemExport(w http.ResponseWriter, r *http.Request, cl claims, sc ruleAccessScopes, u directory.UserDetail, email string, mid int64, storeName string) bool {
	if s.hasValidItemExportApproval(r, email, mid, storeName) {
		return false
	}
	queued, notice := s.maybeQueueApprovalUI(r, cl, approvalSpec{
		Action:        directory.ApprovalActionEDiscoveryItemExport,
		TargetType:    "mailbox",
		TargetLabel:   fmt.Sprintf("%s#%d", email, mid),
		ScopeDomainID: u.DomainID,
		Payload:       directory.ApprovalItemExportPayload{Email: email, MessageID: mid, Store: strings.TrimSpace(storeName)},
	})
	if !queued {
		return false
	}
	s.render(w, r, "ediscovery-panel", s.litigationHoldsPageData(r, cl.UserID, sc, notice, email, nil))
	return true
}

func (s *Server) litigationHoldApprovalScope(h directory.LitigationHold) (int64, int64) {
	switch h.TargetType {
	case directory.HoldTargetDomain:
		return h.TargetID, 0
	case directory.HoldTargetOrg:
		return 0, h.TargetID
	case directory.HoldTargetUser:
		u, found, err := s.dir.GetUser(h.TargetLabel)
		if err == nil && found {
			return u.DomainID, 0
		}
		return 0, 0
	default:
		return 0, 0
	}
}

func heldItemMaildir(u directory.UserDetail, storeName string) string {
	if strings.EqualFold(strings.TrimSpace(storeName), "archive") {
		return u.ArchiveMaildir
	}
	return u.Maildir
}

func (s *Server) collectHeldItems(u directory.UserDetail, limit int) ([]heldItemResult, error) {
	primary, err := s.store.ListHeldItems(u.Maildir, limit)
	if err != nil {
		return nil, err
	}
	out := make([]heldItemResult, 0, len(primary))
	for i := range primary {
		out = append(out, heldItemResult{Store: "primary", HeldItem: primary[i]})
	}
	if u.ArchiveMaildir == "" {
		return out, nil
	}
	archived, aErr := s.store.ListHeldItems(u.ArchiveMaildir, limit)
	if errors.Is(aErr, objectstore.ErrNotProvisioned) {
		return out, nil
	}
	if aErr != nil {
		return nil, aErr
	}
	for i := range archived {
		out = append(out, heldItemResult{Store: "archive", HeldItem: archived[i]})
	}
	return out, nil
}

func (s *Server) authorizeEDiscoveryMailbox(w http.ResponseWriter, r *http.Request, email string) (directory.UserDetail, bool) {
	if !s.hasDiscoveryAccess(claimsOf(r).UserID) {
		http.Error(w, "forbidden: requires discovery management authority", http.StatusForbidden)
		return directory.UserDetail{}, false
	}
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.fail(w, "could not load mailbox", err, http.StatusInternalServerError)
		return directory.UserDetail{}, false
	}
	if !found {
		http.Error(w, "mailbox not found", http.StatusNotFound)
		return directory.UserDetail{}, false
	}
	return u, true
}

func (s *Server) loadScopedHold(w http.ResponseWriter, userID, id int64, write bool) (directory.LitigationHold, bool) {
	sc, err := s.callerComplianceScopes(userID, true)
	if err != nil {
		s.fail(w, "could not resolve hold scopes", err, http.StatusInternalServerError)
		return directory.LitigationHold{}, false
	}
	hold, found, err := s.dir.GetLitigationHold(id)
	if err != nil {
		s.fail(w, "could not load litigation hold", err, http.StatusInternalServerError)
		return directory.LitigationHold{}, false
	}
	if !found {
		http.Error(w, "litigation hold not found", http.StatusNotFound)
		return directory.LitigationHold{}, false
	}
	allowed, scopeErr := s.holdTargetAllowed(sc, write, hold)
	if scopeErr != nil {
		s.fail(w, "could not verify hold scope", scopeErr, http.StatusInternalServerError)
		return directory.LitigationHold{}, false
	}
	if !allowed {
		http.Error(w, "forbidden: hold outside your authority", http.StatusForbidden)
		return directory.LitigationHold{}, false
	}
	return hold, true
}

func (s *Server) holdTargetAllowed(sc ruleAccessScopes, write bool, h directory.LitigationHold) (bool, error) {
	if (write && sc.allWrite) || (!write && sc.allRead) {
		return true, nil
	}
	orgIDs, domIDs := sc.orgReadIDs, sc.domReadIDs
	if write {
		orgIDs, domIDs = sc.orgWriteIDs, sc.domWriteIDs
	}
	switch h.TargetType {
	case directory.HoldTargetOrg:
		return s.holdOrgAllowed(orgIDs, h)
	case directory.HoldTargetDomain:
		return s.holdDomainAllowed(domIDs, h)
	case directory.HoldTargetUser:
		return s.holdUserAllowed(domIDs, h)
	default:
		return false, nil
	}
}

func (s *Server) holdOrgAllowed(orgIDs []int64, h directory.LitigationHold) (bool, error) {
	if h.TargetID > 0 {
		return slices.Contains(orgIDs, h.TargetID), nil
	}
	orgs, err := s.dir.ListOrgs()
	if err != nil {
		return false, err
	}
	for i := range orgs {
		if orgs[i].Name == h.TargetLabel {
			return slices.Contains(orgIDs, orgs[i].ID), nil
		}
	}
	return false, nil
}

func (s *Server) holdDomainAllowed(domIDs []int64, h directory.LitigationHold) (bool, error) {
	if h.TargetID > 0 {
		return slices.Contains(domIDs, h.TargetID), nil
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false, err
	}
	for i := range domains {
		if strings.EqualFold(domains[i].Name, h.TargetLabel) {
			return slices.Contains(domIDs, domains[i].ID), nil
		}
	}
	return false, nil
}

func (s *Server) holdUserAllowed(domIDs []int64, h directory.LitigationHold) (bool, error) {
	u, found, err := s.dir.GetUser(h.TargetLabel)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	return slices.Contains(domIDs, u.DomainID), nil
}

func (s *Server) handleUILitigationHolds(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, true)
	if !ok {
		return
	}
	s.render(w, r, "litigation_holds.html", s.litigationHoldsPageData(r, cl.UserID, sc, panelNotice{}, "", nil))
}

func (s *Server) handleUICreateLitigationHold(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, true)
	if !ok {
		return
	}
	expAt, expOK := parseHoldExpiresInput(r.FormValue("expires_at"))
	if !expOK {
		s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, errorNotice("litigationHolds.saveFailed"), "", nil))
		return
	}
	hold := directory.NormalizeLitigationHold(directory.LitigationHold{
		TargetType:  r.FormValue("target_type"),
		TargetLabel: r.FormValue("target_label"),
		Enabled:     true,
		Reason:      r.FormValue("reason"),
		ExpiresAt:   expAt,
		CreatedBy:   cl.Login,
	})
	allowed, scopeErr := s.holdTargetAllowed(sc, true, hold)
	if scopeErr != nil {
		s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, s.failNotice("litigationHolds.saveFailed", scopeErr), "", nil))
		return
	}
	if !allowed {
		http.Error(w, "forbidden: hold outside your authority", http.StatusForbidden)
		return
	}
	id, err := s.dir.CreateLitigationHold(hold)
	if err != nil {
		s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, s.failNotice("litigationHolds.saveFailed", err), "", nil))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "litigation_hold.create", logging.Fields{"hold_id": id, "target": hold.TargetLabel})
	s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, okNotice("litigationHolds.saved"), "", nil))
}

func (s *Server) handleUIToggleLitigationHold(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, true)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "hold id")
	if !idOK {
		return
	}
	hold, found, err := s.dir.GetLitigationHold(id)
	if err != nil || !found {
		s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, errorNotice("litigationHolds.notFound"), "", nil))
		return
	}
	allowed, scopeErr := s.holdTargetAllowed(sc, true, hold)
	if scopeErr != nil || !allowed {
		http.Error(w, "forbidden: hold outside your authority", http.StatusForbidden)
		return
	}
	hold.Enabled = !hold.Enabled
	if s.maybeQueueUIToggleHold(w, r, cl, sc, hold) {
		return
	}
	if updated, uErr := s.dir.UpdateLitigationHold(hold); uErr != nil || !updated {
		s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, s.failNotice("litigationHolds.saveFailed", uErr), "", nil))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "litigation_hold.toggle", logging.Fields{"hold_id": id, "enabled": hold.Enabled})
	s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, okNotice("litigationHolds.saved"), "", nil))
}

func (s *Server) handleUIDeleteLitigationHold(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, true)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "hold id")
	if !idOK {
		return
	}
	hold, found, err := s.dir.GetLitigationHold(id)
	if err != nil || !found {
		s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, errorNotice("litigationHolds.notFound"), "", nil))
		return
	}
	allowed, scopeErr := s.holdTargetAllowed(sc, true, hold)
	if scopeErr != nil || !allowed {
		http.Error(w, "forbidden: hold outside your authority", http.StatusForbidden)
		return
	}
	domID, orgID := s.litigationHoldApprovalScope(hold)
	if queued, notice := s.maybeQueueApprovalUI(r, cl, approvalSpec{
		Action:        directory.ApprovalActionLitigationHoldRemove,
		TargetType:    "litigation_hold",
		TargetLabel:   hold.TargetLabel,
		ScopeDomainID: domID,
		ScopeOrgID:    orgID,
		Payload:       directory.ApprovalHoldRemovePayload{Kind: "litigation_delete", HoldID: id},
	}); queued {
		s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, notice, "", nil))
		return
	}
	if deleted, dErr := s.dir.DeleteLitigationHold(id); dErr != nil || !deleted {
		s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, s.failNotice("litigationHolds.deleteFailed", dErr), "", nil))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "litigation_hold.delete", logging.Fields{"hold_id": id, "target": hold.TargetLabel})
	s.render(w, r, "litigation-holds-panel", s.litigationHoldsPageData(r, cl.UserID, sc, okNotice("litigationHolds.removed"), "", nil))
}

func (s *Server) handleUIEDiscoveryItems(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, true)
	if !ok {
		return
	}
	if !s.hasDiscoveryAccess(cl.UserID) {
		http.Error(w, "forbidden: requires discovery management authority", http.StatusForbidden)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))
	if email == "" {
		s.render(w, r, "ediscovery-panel", s.litigationHoldsPageData(r, cl.UserID, sc, panelNotice{}, "", nil))
		return
	}
	u, found, err := s.dir.GetUser(email)
	if err != nil || !found {
		s.render(w, r, "ediscovery-panel", s.litigationHoldsPageData(r, cl.UserID, sc, errorNotice("litigationHolds.mailboxNotFound"), email, nil))
		return
	}
	items, err := s.collectHeldItems(u, 200)
	if err != nil {
		s.render(w, r, "ediscovery-panel", s.litigationHoldsPageData(r, cl.UserID, sc, s.failNotice("litigationHolds.ediscoveryFailed", err), email, nil))
		return
	}
	s.render(w, r, "ediscovery-panel", s.litigationHoldsPageData(r, cl.UserID, sc, panelNotice{}, email, items))
}

func (s *Server) handleUIEDiscoveryExport(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, true)
	if !ok {
		return
	}
	if !s.hasDiscoveryAccess(cl.UserID) {
		http.Error(w, "forbidden: requires discovery management authority", http.StatusForbidden)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))
	mid, err := strconv.ParseInt(r.URL.Query().Get("mid"), 10, 64)
	if email == "" || err != nil || mid <= 0 {
		http.Error(w, "invalid export parameters", http.StatusBadRequest)
		return
	}
	u, found, gErr := s.dir.GetUser(email)
	if gErr != nil || !found {
		http.Error(w, "mailbox not found or forbidden", http.StatusNotFound)
		return
	}
	storeName := r.URL.Query().Get("store")
	if s.maybeQueueUIItemExport(w, r, cl, sc, u, email, mid, storeName) {
		return
	}
	s.writeUIHeldItemEML(w, r, cl, u, email, mid, storeName)
}

func (s *Server) writeUIHeldItemEML(w http.ResponseWriter, r *http.Request, cl claims, u directory.UserDetail, email string, mid int64, storeName string) {
	maildir := heldItemMaildir(u, storeName)
	if maildir == "" {
		http.Error(w, "held item not found", http.StatusNotFound)
		return
	}
	raw, exErr := s.store.ExportHeldItem(maildir, mid)
	if exErr != nil {
		http.Error(w, "held item not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "ediscovery_item.export", logging.Fields{"email": email, "message_id": mid, "store": storeName})
	s.recordMailboxExportAudit(r, cl.Login, email, storeName, mid)
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="held-item-%d.eml"`, mid))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeRawBytes(w, raw)
}

func (s *Server) litigationHoldsPageData(r *http.Request, userID int64, sc ruleAccessScopes, notice panelNotice, searchEmail string, heldItems []heldItemResult) map[string]any {
	data := map[string]any{
		"Nav": "litigationHolds", "CSRF": csrfCookieValue(r), "Notice": notice, "SearchEmail": searchEmail,
	}
	holds, err := s.dir.ListLitigationHoldsForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		data["Error"] = s.notice("litigationHolds.unread", err)
	}
	views := make([]litigationHoldView, 0, len(holds))
	for i := range holds {
		h := holds[i]
		editable, scopeErr := s.holdTargetAllowed(sc, true, h)
		if scopeErr != nil {
			editable = false
		}
		views = append(views, litigationHoldView{
			ID:         h.ID,
			TargetType: h.TargetType,
			TargetText: h.TargetLabel,
			Enabled:    h.Enabled,
			Reason:     h.Reason,
			CreatedBy:  h.CreatedBy,
			ExpiresAt:  h.ExpiresAt,
			Editable:   editable,
		})
	}
	itemViews := make([]heldItemView, 0, len(heldItems))
	for i := range heldItems {
		it := heldItems[i]
		state := "recoverable"
		if it.State == objectstore.DeletedStatePurgedHeld {
			state = "purges"
		}
		itemViews = append(itemViews, heldItemView{
			Store:        it.Store,
			MessageID:    it.MessageID,
			FolderID:     it.FolderID,
			StateLabel:   state,
			Subject:      it.Subject,
			Sender:       it.Sender,
			DeliveryTime: formatHoldTime(it.DeliveryTime),
			DeletedAt:    formatHoldTime(it.DeletedAt),
			Size:         it.Size,
		})
	}
	data["Holds"] = views
	data["HeldItems"] = itemViews
	data["CanCreate"] = userID != 0 && (sc.allWrite || len(sc.orgWriteIDs) > 0 || len(sc.domWriteIDs) > 0)
	data["CanEDiscovery"] = userID != 0 && s.hasDiscoveryAccess(userID)
	return data
}

func formatHoldTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04")
}

func writeRawBytes(w http.ResponseWriter, raw []byte) {
	// #nosec G705 -- callers write RFC 822 attachment downloads with nosniff
	if written, err := w.Write(raw); err != nil && written >= 0 {
		return
	}
}

func parseHoldExpiresInput(raw string) (int64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, true
	}
	if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil && n >= 0 {
		return n, true
	}
	if t, err := time.Parse("2006-01-02", trimmed); err == nil {
		return t.Add(24*time.Hour - time.Second).UTC().Unix(), true
	}
	return 0, false
}
