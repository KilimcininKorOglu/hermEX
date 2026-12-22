package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

func (s *Server) registerEDiscoveryUIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/ui/ediscovery", s.handleUIEDiscovery)
	mux.HandleFunc("POST /admin/ui/ediscovery/cases", s.handleUICreateEDiscoveryCase)
	mux.HandleFunc("POST /admin/ui/ediscovery/cases/{id}/status", s.handleUIToggleEDiscoveryCaseStatus)
	mux.HandleFunc("POST /admin/ui/ediscovery/cases/{id}/delete", s.handleUIDeleteEDiscoveryCase)
	mux.HandleFunc("GET /admin/ui/ediscovery/cases/{id}", s.handleUIEDiscoveryCaseDetail)
	mux.HandleFunc("POST /admin/ui/ediscovery/cases/{id}/custodians", s.handleUIAddEDiscoveryCustodian)
	mux.HandleFunc("POST /admin/ui/ediscovery/cases/{id}/custodians/{cid}/delete", s.handleUIRemoveEDiscoveryCustodian)
	mux.HandleFunc("POST /admin/ui/ediscovery/cases/{id}/holds", s.handleUICreateEDiscoveryHold)
	mux.HandleFunc("POST /admin/ui/ediscovery/holds/{id}/delete", s.handleUIDeleteEDiscoveryHold)
	mux.HandleFunc("POST /admin/ui/ediscovery/cases/{id}/searches", s.handleUICreateEDiscoverySearch)
	mux.HandleFunc("POST /admin/ui/ediscovery/cases/{id}/exports", s.handleUICreateEDiscoveryExport)
	mux.HandleFunc("GET /admin/ui/ediscovery/exports/{id}/download", s.handleUIDownloadEDiscoveryExport)
	mux.HandleFunc("POST /admin/ui/ediscovery/settings", s.handleUISaveEDiscoverySettings)
}

func (s *Server) uiDiscoveryPage(w http.ResponseWriter, r *http.Request, pageLevel bool) (claims, bool) {
	if pageLevel {
		return s.uiRequireCapPage(s.hasDiscoveryAccess, w, r)
	}
	return s.uiRequireCapAction(s.hasDiscoveryAccess, w, r)
}

func (s *Server) ediscoveryPageData(r *http.Request, selectedCaseID int64, notice panelNotice) map[string]any {
	cases, cErr := s.dir.ListEDiscoveryCases()
	settings, sErr := s.dir.GetEDiscoverySettings()
	data := map[string]any{
		"Nav":      "ediscovery",
		"CSRF":     csrfCookieValue(r),
		"Notice":   notice,
		"Cases":    cases,
		"Settings": settings,
	}
	if cErr != nil || sErr != nil {
		data["Error"] = "ediscovery.loadFailed"
	}
	if selectedCaseID <= 0 && len(cases) > 0 {
		selectedCaseID = cases[0].ID
	}
	if selectedCaseID > 0 {
		s.populateSelectedCaseData(data, selectedCaseID)
	}
	return data
}

func (s *Server) populateSelectedCaseData(data map[string]any, caseID int64) {
	c, found, err := s.dir.GetEDiscoveryCase(caseID)
	if err != nil || !found {
		return
	}
	custs, cuErr := s.dir.ListEDiscoveryCustodians(caseID)
	holds, hErr := s.dir.ListEDiscoveryHolds(caseID)
	searches, srErr := s.dir.ListEDiscoverySearches(caseID)
	exports, exErr := s.dir.ListEDiscoveryExports(caseID)
	if cuErr != nil || hErr != nil || srErr != nil || exErr != nil {
		data["Error"] = "ediscovery.loadFailed"
	}
	data["SelectedCase"] = &c
	data["Custodians"] = custs
	data["Holds"] = holds
	data["Searches"] = searches
	data["Exports"] = exports
}

func (s *Server) handleUIEDiscovery(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiDiscoveryPage(w, r, true); !ok {
		return
	}
	var caseID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("case_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil {
			caseID = parsed
		}
	}
	s.render(w, r, "ediscovery.html", s.ediscoveryPageData(r, caseID, panelNotice{}))
}

func (s *Server) handleUIEDiscoveryCaseDetail(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiDiscoveryPage(w, r, true); !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	s.render(w, r, "ediscovery.html", s.ediscoveryPageData(r, id, panelNotice{}))
}

func (s *Server) handleUICreateEDiscoveryCase(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	id, err := s.dir.CreateEDiscoveryCase(directory.EDiscoveryCase{
		Name:        r.FormValue("name"),
		CaseNumber:  r.FormValue("case_number"),
		Description: r.FormValue("description"),
		CreatedBy:   cl.Login,
	})
	if err != nil {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, 0, s.failNotice("ediscovery.saveFailed", err)))
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_case.create", r.FormValue("name"), logging.Fields{"case_id": id})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, id, okNotice("ediscovery.saved")))
}

func (s *Server) handleUIToggleEDiscoveryCaseStatus(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	c, found, err := s.dir.GetEDiscoveryCase(id)
	if err != nil || !found {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, 0, errorNotice("ediscovery.notFound")))
		return
	}
	nextStatus := directory.EDiscoveryCaseClosed
	if c.Status == directory.EDiscoveryCaseClosed {
		nextStatus = directory.EDiscoveryCaseActive
	}
	if updated, uErr := s.dir.SetEDiscoveryCaseStatus(id, nextStatus, cl.Login); uErr != nil || !updated {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, id, s.failNotice("ediscovery.saveFailed", uErr)))
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_case.status", nextStatus, logging.Fields{"case_id": id, "status": nextStatus})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, id, okNotice("ediscovery.saved")))
}

func (s *Server) handleUIDeleteEDiscoveryCase(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	if deleted, dErr := s.dir.DeleteEDiscoveryCase(id); dErr != nil || !deleted {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, id, s.failNotice("ediscovery.deleteFailed", dErr)))
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_case.delete", fmt.Sprintf("case:%d", id), logging.Fields{"case_id": id})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, 0, okNotice("ediscovery.removed")))
}

func (s *Server) handleUIAddEDiscoveryCustodian(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	id, err := s.dir.AddEDiscoveryCustodian(directory.EDiscoveryCustodian{
		CaseID:      caseID,
		TargetType:  r.FormValue("target_type"),
		TargetLabel: r.FormValue("target_label"),
		Notes:       r.FormValue("notes"),
		AddedBy:     cl.Login,
	})
	if err != nil {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, s.failNotice("ediscovery.saveFailed", err)))
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_custodian.add", r.FormValue("target_label"), logging.Fields{"case_id": caseID, "custodian_id": id})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, okNotice("ediscovery.saved")))
}

func (s *Server) handleUIRemoveEDiscoveryCustodian(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	caseID, ok1 := parsePathInt64(w, r, "id", "case id")
	cid, ok2 := parsePathInt64(w, r, "cid", "custodian id")
	if !ok1 || !ok2 {
		return
	}
	if deleted, err := s.dir.RemoveEDiscoveryCustodian(caseID, cid); err != nil || !deleted {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, s.failNotice("ediscovery.deleteFailed", err)))
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_custodian.remove", fmt.Sprintf("custodian:%d", cid), logging.Fields{"case_id": caseID})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, okNotice("ediscovery.removed")))
}

func (s *Server) handleUICreateEDiscoveryHold(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	id, err := s.dir.CreateEDiscoveryHold(directory.EDiscoveryHold{
		CaseID:               &caseID,
		Name:                 r.FormValue("name"),
		Query:                r.FormValue("query"),
		Enabled:              true,
		IncludePublicFolders: r.FormValue("include_public_folders") == "1",
		CreatedBy:            cl.Login,
		Targets: []directory.EDiscoveryHoldTarget{{
			TargetType:  r.FormValue("target_type"),
			TargetLabel: r.FormValue("target_label"),
		}},
	})
	if err != nil {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, s.failNotice("ediscovery.saveFailed", err)))
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_hold.create", r.FormValue("name"), logging.Fields{"case_id": caseID, "hold_id": id})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, okNotice("ediscovery.saved")))
}

func (s *Server) handleUIDeleteEDiscoveryHold(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "hold id")
	if !idOK {
		return
	}
	cur, found, gErr := s.dir.GetEDiscoveryHold(id)
	if gErr == nil && found {
		if queued, notice := s.maybeQueueApprovalUI(r, cl, approvalSpec{
			Action:      directory.ApprovalActionLitigationHoldRemove,
			TargetType:  "ediscovery_hold",
			TargetLabel: cur.Name,
			Payload:     directory.ApprovalHoldRemovePayload{Kind: "ediscovery_delete", HoldID: id},
		}); queued {
			s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, 0, notice))
			return
		}
	}
	if deleted, err := s.dir.DeleteEDiscoveryHold(id); err != nil || !deleted {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, 0, s.failNotice("ediscovery.deleteFailed", err)))
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_hold.delete", fmt.Sprintf("hold:%d", id), logging.Fields{"hold_id": id})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, 0, okNotice("ediscovery.removed")))
}

func (s *Server) handleUICreateEDiscoverySearch(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	var targets []string
	if rawTargets := strings.TrimSpace(r.FormValue("scope_targets")); rawTargets != "" {
		for part := range strings.SplitSeq(rawTargets, ",") {
			if p := strings.TrimSpace(part); p != "" {
				targets = append(targets, p)
			}
		}
	}
	id, err := s.dir.CreateEDiscoverySearch(directory.EDiscoverySearch{
		CaseID:               &caseID,
		Name:                 r.FormValue("name"),
		Query:                r.FormValue("query"),
		ScopeType:            r.FormValue("scope_type"),
		ScopeTargets:         targets,
		IncludePrimary:       r.FormValue("include_primary") == "1",
		IncludeArchive:       r.FormValue("include_archive") == "1",
		IncludePublicFolders: r.FormValue("include_public_folders") == "1",
		IncludeRecoverable:   r.FormValue("include_recoverable") == "1",
		IncludeVersions:      r.FormValue("include_versions") == "1",
		Deduplicate:          r.FormValue("deduplicate") == "1",
		CreatedBy:            cl.Login,
	})
	if err != nil {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, s.failNotice("ediscovery.saveFailed", err)))
		return
	}
	if s.ediscMgr != nil {
		s.ediscMgr.Wake()
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_search.create", r.FormValue("name"), logging.Fields{"case_id": caseID, "search_id": id})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, okNotice("ediscovery.saved")))
}

func (s *Server) handleUICreateEDiscoveryExport(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	caseID, idOK := parsePathInt64(w, r, "id", "case id")
	if !idOK {
		return
	}
	searchID, sErr := strconv.ParseInt(strings.TrimSpace(r.FormValue("search_id")), 10, 64)
	if sErr != nil || searchID <= 0 {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, errorNotice("ediscovery.saveFailed")))
		return
	}
	exp := directory.EDiscoveryExport{
		CaseID:      &caseID,
		SearchID:    searchID,
		Name:        r.FormValue("name"),
		Format:      r.FormValue("format"),
		Deduplicate: r.FormValue("deduplicate") == "1",
		CreatedBy:   cl.Login,
	}
	if queued, notice := s.maybeQueueApprovalUI(r, cl, approvalSpec{
		Action:      directory.ApprovalActionEDiscoveryExport,
		TargetType:  "case",
		TargetLabel: fmt.Sprintf("case:%d/%s", caseID, strings.TrimSpace(exp.Name)),
		Payload:     exp,
	}); queued {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, notice))
		return
	}
	id, err := s.dir.CreateEDiscoveryExport(exp)
	if err != nil {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, s.failNotice("ediscovery.saveFailed", err)))
		return
	}
	if s.ediscMgr != nil {
		s.ediscMgr.Wake()
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_export.create", r.FormValue("name"), logging.Fields{"case_id": caseID, "export_id": id})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, caseID, okNotice("ediscovery.saved")))
}

func (s *Server) handleUIDownloadEDiscoveryExport(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiDiscoveryPage(w, r, true); !ok {
		return
	}
	s.handleDownloadEDiscoveryExport(w, r)
}

func (s *Server) handleUISaveEDiscoverySettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiDiscoveryPage(w, r, false)
	if !ok {
		return
	}
	ttl, err1 := strconv.Atoi(strings.TrimSpace(r.FormValue("export_ttl_hours")))
	jobs, err2 := strconv.Atoi(strings.TrimSpace(r.FormValue("max_concurrent_jobs")))
	maxMB, err3 := strconv.ParseInt(strings.TrimSpace(r.FormValue("max_export_size_mb")), 10, 64)
	splitMB, err4 := strconv.Atoi(strings.TrimSpace(r.FormValue("default_pst_split_mb")))
	maxBoxes, err5 := strconv.Atoi(strings.TrimSpace(r.FormValue("max_search_mailboxes")))
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, 0, errorNotice("ediscovery.saveFailed")))
		return
	}
	cfg := directory.EDiscoverySettings{
		ExportTTLHours: ttl, MaxConcurrentJobs: jobs, MaxExportSizeMB: maxMB,
		DefaultPSTSplitMB: splitMB, MaxSearchMailboxes: maxBoxes,
	}
	if err := s.dir.SetEDiscoverySettings(cfg); err != nil {
		s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, 0, s.failNotice("ediscovery.saveFailed", err)))
		return
	}
	s.auditEDiscovery(r, cl.Login, "ediscovery_settings.update", "ediscovery_settings", logging.Fields{"ttl_hours": ttl})
	s.render(w, r, "ediscovery-cases-panel", s.ediscoveryPageData(r, 0, okNotice("ediscovery.saved")))
}
