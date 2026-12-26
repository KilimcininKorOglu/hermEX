package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"hermex/internal/directory"
)

// claimsOf returns the session claims a protected handler runs under.
func claimsOf(r *http.Request) claims {
	cl, _ := r.Context().Value(ctxKey{}).(claims)
	return cl
}

// isSystemAdmin reports whether a user holds full (write) system authority,
// resolved through the single permission path: a SystemAdmin permission, whether
// granted by a named role or bridged from a direct system tier grant. A
// read-only system administrator is NOT a full administrator.
func (s *Server) isSystemAdmin(userID int64) bool {
	return hasPerm(s.adminPerms(userID), directory.PermSystemAdmin, "")
}

// requireSystem gates a handler on system authority, method-aware: a read
// (GET/HEAD) admits a read-only system administrator, while a state-changing
// method requires a full system administrator. This is the chokepoint that makes
// SystemAdminRO read-everything-write-nothing, it cannot be forgotten per
// handler.
func (s *Server) requireSystem(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid := claimsOf(r).UserID
		if isReadMethod(r.Method) {
			if !s.isSystemReadAdmin(uid) {
				http.Error(w, "forbidden: requires a system administrator", http.StatusForbidden)
				return
			}
		} else if !s.isSystemAdmin(uid) {
			http.Error(w, "forbidden: requires a full system administrator", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// handleListDomains lists the domains the caller may read: a system read admin
// (or a domain admin over all) sees every domain, a scoped domain admin only its
// own.
func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	domains, err := s.dir.ListDomains()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if all, ids := s.scopedReadDomains(claimsOf(r).UserID); !all {
		var scoped []directory.DomainInfo
		for _, d := range domains {
			if ids[d.ID] {
				scoped = append(scoped, d)
			}
		}
		domains = scoped
	}
	writeJSON(w, domains)
}

// handleGetDomain returns one domain's full record, including its user counts. It
// is readable by any administrator of that domain (a system read admin, or a
// domain admin, read-only or full, over it), so the gate matches the list
// page's per-domain read scope rather than requiring full system authority.
func (s *Server) handleGetDomain(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	if !domainReadAllowed(s.adminPerms(claimsOf(r).UserID), id) {
		http.Error(w, "forbidden: requires an administrator of this domain", http.StatusForbidden)
		return
	}
	dd, ok, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	writeJSON(w, dd)
}

// handleUpdateDomain edits a domain's status, mailbox cap, and contact fields
// (full system administrators only, its requireSystem wrapper enforces this;
// the reference grants OrgAdmin, but hermEX's OrgAdmin is intentionally narrow,
// so domain edit stays system-only). Unspecified fields keep their current value
// (a read-merge), so a partial update never zeroes the rest. An unknown id is 404.
func (s *Server) lookupDomainForUpdate(w http.ResponseWriter, r *http.Request) (int64, directory.DomainDetail, bool) {
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return 0, directory.DomainDetail{}, false
	}
	cur, ok, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return 0, directory.DomainDetail{}, false
	}
	if !ok {
		http.Error(w, "no such domain", http.StatusNotFound)
		return 0, directory.DomainDetail{}, false
	}
	return id, cur, true
}

func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	id, cur, ok := s.lookupDomainForUpdate(w, r)
	if !ok {
		return
	}
	var req struct {
		Status                    *int    `json:"status"`
		Homeserver                *int    `json:"homeserver"`
		MaxUser                   *int64  `json:"maxUser"`
		Title                     *string `json:"title"`
		Address                   *string `json:"address"`
		AdminName                 *string `json:"adminName"`
		Tel                       *string `json:"tel"`
		PlusAddressing            *bool   `json:"plusAddressing"`
		MTASTSEnabled             *bool   `json:"mtaSTSEnabled"`
		WKDEnabled                *bool   `json:"wkdEnabled"`
		AutocryptEnabled          *bool   `json:"autocryptEnabled"`
		HKPEnabled                *bool   `json:"hkpEnabled"`
		DANEEnabled               *bool   `json:"daneEnabled"`
		LDAPSRVEnabled            *bool   `json:"ldapSrvEnabled"`
		MobileConfigEnabled       *bool   `json:"mobileconfigEnabled"`
		SieveRuleMode             *string `json:"sieveRuleMode"`
		DefaultRetentionPolicyID  *int64  `json:"defaultRetentionPolicyId"`
		DefaultRelayPriority      *int    `json:"defaultRelayPriority"`
		ClearDefaultRelayPriority *bool   `json:"clearDefaultRelayPriority"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	sieveMode := orKeep(req.SieveRuleMode, cur.SieveRuleMode)
	if !directory.ValidDomainSieveRuleMode(sieveMode) {
		http.Error(w, "invalid sieveRuleMode", http.StatusBadRequest)
		return
	}
	hs := orKeep(req.Homeserver, cur.Homeserver)
	if hs < 0 || hs > 255 {
		http.Error(w, "homeserver outside 0..255", http.StatusBadRequest)
		return
	}
	defaultPrio, pErr := resolveDomainRelayPriorityUpdate(cur.DefaultRelayPriority, req.DefaultRelayPriority, req.ClearDefaultRelayPriority)
	if pErr != nil {
		http.Error(w, pErr.Error(), http.StatusBadRequest)
		return
	}
	upd := directory.DomainUpdate{
		Status:               orKeep(req.Status, cur.Status),
		Homeserver:           hs,
		MaxUser:              orKeep(req.MaxUser, cur.MaxUser),
		Title:                orKeep(req.Title, cur.Title),
		Address:              orKeep(req.Address, cur.Address),
		AdminName:            orKeep(req.AdminName, cur.AdminName),
		Tel:                  orKeep(req.Tel, cur.Tel),
		PlusAddressing:       orKeep(req.PlusAddressing, cur.PlusAddressing),
		MTASTSEnabled:        orKeep(req.MTASTSEnabled, cur.MTASTSEnabled),
		WKDEnabled:           orKeep(req.WKDEnabled, cur.WKDEnabled),
		AutocryptEnabled:     orKeep(req.AutocryptEnabled, cur.AutocryptEnabled),
		HKPEnabled:           orKeep(req.HKPEnabled, cur.HKPEnabled),
		DANEEnabled:          orKeep(req.DANEEnabled, cur.DANEEnabled),
		LDAPSRVEnabled:       req.LDAPSRVEnabled,
		MobileConfigEnabled:  req.MobileConfigEnabled,
		SieveRuleMode:        sieveMode,
		DefaultRelayPriority: defaultPrio,
	}
	if res, err := s.dir.UpdateDomain(id, upd); err != nil || !res {
		s.fail(w, "could not update domain", err, http.StatusBadRequest)
		return
	}
	if err := s.applyDomainRetentionPolicyUpdate(id, req.DefaultRetentionPolicyID); err != nil {
		s.fail(w, "could not assign domain retention policy", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "domain", Action: "domain.update", TargetType: "domain", Target: cur.Name, DomainID: id,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"status": upd.Status, "max_user": upd.MaxUser, "mtasts": upd.MTASTSEnabled, "dane": upd.DANEEnabled}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) applyDomainRetentionPolicyUpdate(domainID int64, rawPolicyID *int64) error {
	if rawPolicyID == nil {
		return nil
	}
	var pid *int64
	if *rawPolicyID > 0 {
		v := *rawPolicyID
		pid = &v
	}
	_, err := s.dir.SetDomainDefaultRetentionPolicy(domainID, pid)
	return err
}

// orKeep resolves one field of a read-merge update: the requested value when the
// request carried the field, and the current one when it did not, so a partial
// update never zeroes the rest.
func orKeep[T any](requested *T, current T) T {
	if requested == nil {
		return current
	}
	return *requested
}

func resolveDomainRelayPriorityUpdate(current, requested *int, clearReq *bool) (*int, error) {
	if clearReq != nil && *clearReq {
		return nil, nil
	}
	if requested == nil {
		return current, nil
	}
	if *requested < -9 || *requested > 9 {
		return nil, errors.New("default_relay_priority must be between -9 and 9")
	}
	v := *requested
	return &v, nil
}

// handleCreateDomain provisions a domain (system administrators only); its
// homedir is derived from the configured data root.
func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		MaxUser int64  `json:"maxUser"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		http.Error(w, "a domain name is required", http.StatusBadRequest)
		return
	}
	if req.MaxUser < 0 {
		http.Error(w, "the user limit cannot be negative", http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateDomain(req.Name, s.paths.HomedirFor(req.Name))
	if err != nil {
		s.fail(w, "could not create domain", err, http.StatusBadRequest)
		return
	}
	if req.MaxUser > 0 {
		upd := directory.DomainUpdate{MaxUser: req.MaxUser}
		if dd, ok, gErr := s.dir.GetDomain(id); gErr == nil && ok {
			upd.Homeserver = dd.Homeserver
		}
		if _, err := s.dir.UpdateDomain(id, upd); err != nil {
			s.fail(w, "created the domain, but could not set the user limit", err, http.StatusInternalServerError)
			return
		}
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "domain", Action: "domain.create", TargetType: "domain", Target: req.Name, DomainID: id,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"max_user": req.MaxUser}),
	})
	writeJSONStatus(w, http.StatusCreated, map[string]any{"id": id, "name": req.Name})
}

// handleDeleteDomain purges a domain and everything scoped to it (its
// requirePurge wrapper gates on the DomainPurge capability). The on-disk
// mailboxes and domain directory are removed only when ?deleteFiles=true. An
// unknown domain id is 404.
func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	dom, found, gErr := s.dir.GetDomain(id)
	if gErr != nil {
		s.fail(w, "could not load domain", gErr, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	delFiles := r.URL.Query().Get("deleteFiles") == "true"
	if s.maybeQueueApprovalREST(w, r, claimsOf(r), approvalSpec{
		Action:        directory.ApprovalActionDomainDelete,
		TargetType:    "domain",
		TargetLabel:   dom.Name,
		ScopeDomainID: dom.ID,
		ScopeOrgID:    dom.OrgID,
		Payload:       directory.ApprovalDomainDeletePayload{DomainID: id, DeleteFiles: delFiles},
	}) {
		return
	}
	ok, err := s.dir.PurgeDomain(id, delFiles)
	if errors.Is(err, directory.ErrLitigationHoldActive) {
		http.Error(w, "litigation hold is active", http.StatusConflict)
		return
	}
	if errors.Is(err, directory.ErrPurgeFilesRemain) {
		s.fail(w, "domain purged, but some of its files could not be removed", err, http.StatusInternalServerError)
		return
	}
	if err != nil {
		s.fail(w, "could not purge domain", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "domain", Action: "domain.purge", TargetType: "domain", Target: strconv.FormatInt(id, 10), DomainID: id,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"delete_files": delFiles}),
	})
	w.WriteHeader(http.StatusNoContent)
}
