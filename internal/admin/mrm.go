package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mrm"
)

func (s *Server) registerMRMRoutes(mux *http.ServeMux) {
	read := s.canReadComplianceSystem
	write := s.canWriteComplianceSystem
	mux.Handle("GET /admin/mrm/tags", s.protect(s.requireMethodCap(read, write, s.handleListRetentionTags)))
	mux.Handle("POST /admin/mrm/tags", s.protect(s.requireMethodCap(read, write, s.handleCreateRetentionTag)))
	mux.Handle("GET /admin/mrm/tags/{id}", s.protect(s.requireMethodCap(read, write, s.handleGetRetentionTag)))
	mux.Handle("PUT /admin/mrm/tags/{id}", s.protect(s.requireMethodCap(read, write, s.handleUpdateRetentionTag)))
	mux.Handle("DELETE /admin/mrm/tags/{id}", s.protect(s.requireMethodCap(read, write, s.handleDeleteRetentionTag)))
	mux.Handle("GET /admin/mrm/policies", s.protect(s.requireMethodCap(read, write, s.handleListRetentionPolicies)))
	mux.Handle("POST /admin/mrm/policies", s.protect(s.requireMethodCap(read, write, s.handleCreateRetentionPolicy)))
	mux.Handle("GET /admin/mrm/policies/{id}", s.protect(s.requireMethodCap(read, write, s.handleGetRetentionPolicy)))
	mux.Handle("PUT /admin/mrm/policies/{id}", s.protect(s.requireMethodCap(read, write, s.handleUpdateRetentionPolicy)))
	mux.Handle("DELETE /admin/mrm/policies/{id}", s.protect(s.requireMethodCap(read, write, s.handleDeleteRetentionPolicy)))
	mux.Handle("GET /admin/mrm/settings", s.protect(s.requireMethodCap(read, write, s.handleGetMRMSettings)))
	mux.Handle("PUT /admin/mrm/settings", s.protect(s.requireMethodCap(read, write, s.handleSetMRMSettings)))
	mux.Handle("POST /admin/mrm/run", s.protect(s.requireMethodCap(read, write, s.handleRunMRM)))
	mux.Handle("GET /admin/mrm/runs", s.protect(s.requireMethodCap(read, write, s.handleListMRMRuns)))
	mux.Handle("PUT /admin/domains/{domainID}/retention-policy", s.protect(s.requireMethodCap(read, write, s.handleSetDomainRetentionPolicy)))
	mux.Handle("GET /admin/users/{email}/retention", s.protect(s.requireUserOrComplianceScope(s.handleGetUserRetention)))
	mux.Handle("PUT /admin/users/{email}/retention", s.protect(s.requireUserOrComplianceScope(s.handleSetUserRetention)))
	mux.Handle("GET /admin/users/{email}/archive", s.protect(s.requireUserOrComplianceScope(s.handleGetUserArchive)))
	mux.Handle("POST /admin/users/{email}/archive/enable", s.protect(s.requireUserOrComplianceScope(s.handleEnableUserArchive)))
	mux.Handle("POST /admin/users/{email}/archive/disable", s.protect(s.requireUserOrComplianceScope(s.handleDisableUserArchive)))
	mux.Handle("PUT /admin/users/{email}/archive", s.protect(s.requireUserOrComplianceScope(s.handleUpdateUserArchive)))
	mux.Handle("DELETE /admin/users/{email}/archive/purge", s.protect(s.requireUserOrComplianceScope(s.handlePurgeUserArchive)))

	mux.HandleFunc("GET /admin/ui/mrm", s.handleUIMRM)
	mux.HandleFunc("POST /admin/ui/mrm/tags", s.handleUICreateRetentionTag)
	mux.HandleFunc("POST /admin/ui/mrm/tags/{id}/delete", s.handleUIDeleteRetentionTag)
	mux.HandleFunc("POST /admin/ui/mrm/policies", s.handleUICreateRetentionPolicy)
	mux.HandleFunc("POST /admin/ui/mrm/policies/{id}/delete", s.handleUIDeleteRetentionPolicy)
	mux.HandleFunc("POST /admin/ui/mrm/settings", s.handleUISaveMRMSettings)
	mux.HandleFunc("POST /admin/ui/mrm/run", s.handleUIRunMRM)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/retention-policy", s.handleUISetDomainRetentionPolicy)
	mux.HandleFunc("PUT /admin/ui/users/{email}/retention", s.handleUISetUserRetention)
	mux.HandleFunc("POST /admin/ui/users/{email}/archive/enable", s.handleUIEnableUserArchive)
	mux.HandleFunc("POST /admin/ui/users/{email}/archive/disable", s.handleUIDisableUserArchive)
	mux.HandleFunc("PUT /admin/ui/users/{email}/archive", s.handleUIUpdateUserArchive)
	mux.HandleFunc("POST /admin/ui/users/{email}/archive/purge", s.handleUIPurgeUserArchive)
}

func (s *Server) handleListRetentionTags(w http.ResponseWriter, _ *http.Request) {
	tags, err := s.dir.ListRetentionTags()
	if err != nil {
		s.fail(w, "could not list retention tags", err, http.StatusInternalServerError)
		return
	}
	if tags == nil {
		tags = []directory.RetentionTag{}
	}
	writeJSON(w, tags)
}

func (s *Server) handleGetRetentionTag(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "retention tag id")
	if !ok {
		return
	}
	tag, found, err := s.dir.GetRetentionTag(id)
	if err != nil {
		s.fail(w, "could not load retention tag", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "retention tag not found", http.StatusNotFound)
		return
	}
	writeJSON(w, tag)
}

func (s *Server) handleCreateRetentionTag(w http.ResponseWriter, r *http.Request) {
	var in directory.RetentionTag
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid retention tag JSON", http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateRetentionTag(in)
	if err != nil {
		s.fail(w, "could not create retention tag", err, http.StatusBadRequest)
		return
	}
	created, found, err := s.dir.GetRetentionTag(id)
	if err != nil {
		s.fail(w, "could not load retention tag", err, http.StatusInternalServerError)
		return
	}
	if !found {
		created = in
		created.ID = id
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "mrm_tag.create", logging.Fields{"tag_id": id, "name": created.Name, "tag_type": created.TagType})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateRetentionTag(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "retention tag id")
	if !ok {
		return
	}
	var in directory.RetentionTag
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid retention tag JSON", http.StatusBadRequest)
		return
	}
	in.ID = id
	found, err := s.dir.UpdateRetentionTag(in)
	if err != nil {
		s.fail(w, "could not update retention tag", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "retention tag not found", http.StatusNotFound)
		return
	}
	updated, reloaded, rErr := s.dir.GetRetentionTag(id)
	if rErr != nil {
		s.fail(w, "could not load retention tag", rErr, http.StatusInternalServerError)
		return
	}
	if !reloaded {
		updated = in
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "mrm_tag.update", logging.Fields{"tag_id": id, "name": updated.Name})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteRetentionTag(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "retention tag id")
	if !ok {
		return
	}
	removed, err := s.dir.DeleteRetentionTag(id)
	if err != nil {
		s.fail(w, "could not delete retention tag", err, http.StatusConflict)
		return
	}
	if !removed {
		http.Error(w, "retention tag not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "mrm_tag.delete", logging.Fields{"tag_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListRetentionPolicies(w http.ResponseWriter, _ *http.Request) {
	policies, err := s.dir.ListRetentionPolicies()
	if err != nil {
		s.fail(w, "could not list retention policies", err, http.StatusInternalServerError)
		return
	}
	if policies == nil {
		policies = []directory.RetentionPolicy{}
	}
	writeJSON(w, policies)
}

func (s *Server) handleGetRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "retention policy id")
	if !ok {
		return
	}
	pol, found, err := s.dir.GetRetentionPolicy(id)
	if err != nil {
		s.fail(w, "could not load retention policy", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "retention policy not found", http.StatusNotFound)
		return
	}
	writeJSON(w, pol)
}

func (s *Server) handleCreateRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	var in directory.RetentionPolicy
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid retention policy JSON", http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateRetentionPolicy(in)
	if err != nil {
		s.fail(w, "could not create retention policy", err, http.StatusBadRequest)
		return
	}
	created, found, err := s.dir.GetRetentionPolicy(id)
	if err != nil {
		s.fail(w, "could not load retention policy", err, http.StatusInternalServerError)
		return
	}
	if !found {
		created = in
		created.ID = id
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "mrm_policy.create", logging.Fields{"policy_id": id, "name": created.Name})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "retention policy id")
	if !ok {
		return
	}
	var in directory.RetentionPolicy
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid retention policy JSON", http.StatusBadRequest)
		return
	}
	in.ID = id
	found, err := s.dir.UpdateRetentionPolicy(in)
	if err != nil {
		s.fail(w, "could not update retention policy", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "retention policy not found", http.StatusNotFound)
		return
	}
	updated, reloaded, rErr := s.dir.GetRetentionPolicy(id)
	if rErr != nil {
		s.fail(w, "could not load retention policy", rErr, http.StatusInternalServerError)
		return
	}
	if !reloaded {
		updated = in
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "mrm_policy.update", logging.Fields{"policy_id": id, "name": updated.Name})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "retention policy id")
	if !ok {
		return
	}
	removed, err := s.dir.DeleteRetentionPolicy(id)
	if err != nil {
		s.fail(w, "could not delete retention policy", err, http.StatusInternalServerError)
		return
	}
	if !removed {
		http.Error(w, "retention policy not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "mrm_policy.delete", logging.Fields{"policy_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetMRMSettings(w http.ResponseWriter, _ *http.Request) {
	st, found, err := s.dir.GetMRMSettings()
	if err != nil {
		s.fail(w, "could not load MRM settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		st = directory.MRMSettings{
			Enabled:         true,
			IntervalMinutes: directory.DefaultMRMIntervalMinutes,
			BatchSize:       directory.DefaultMRMBatchSize,
		}
	}
	writeJSON(w, st)
}

func (s *Server) handleSetMRMSettings(w http.ResponseWriter, r *http.Request) {
	var in directory.MRMSettings
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid MRM settings JSON", http.StatusBadRequest)
		return
	}
	if err := s.dir.SetMRMSettings(in); err != nil {
		s.fail(w, "could not save MRM settings", err, http.StatusBadRequest)
		return
	}
	updated, found, err := s.dir.GetMRMSettings()
	if err != nil {
		s.fail(w, "could not load MRM settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		updated = in
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "mrm_settings.update", logging.Fields{
		"enabled": updated.Enabled, "interval_minutes": updated.IntervalMinutes, "batch_size": updated.BatchSize, "dry_run": updated.DryRun,
	})
	writeJSON(w, updated)
}

func (s *Server) executeMRMRun(ctx context.Context, actor string, dryRun *bool) (directory.MRMRun, error) {
	if s.ops.RunMRM != nil {
		return s.ops.RunMRM(actor, dryRun)
	}
	if sqlDir, ok := s.dir.(*directory.SQLDirectory); ok {
		return mrm.NewRunner(sqlDir, 0, s.logger).RunOnce(ctx, "manual", actor, dryRun)
	}
	isDry := false
	if dryRun != nil {
		isDry = *dryRun
	}
	id, err := s.dir.CreateMRMRun(directory.MRMRun{
		TriggerType: "manual",
		TriggeredBy: actor,
		DryRun:      isDry,
		Status:      "running",
	})
	if err != nil {
		return directory.MRMRun{}, err
	}
	fin := directory.MRMRun{
		ID:          id,
		TriggerType: "manual",
		TriggeredBy: actor,
		DryRun:      isDry,
		Status:      "succeeded",
	}
	if err := s.dir.FinishMRMRun(fin); err != nil {
		return directory.MRMRun{}, err
	}
	return fin, nil
}

func (s *Server) handleRunMRM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DryRun *bool `json:"dry_run"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid MRM run JSON", http.StatusBadRequest)
			return
		}
	}
	run, err := s.executeMRMRun(r.Context(), claimsOf(r).Login, req.DryRun)
	if err != nil {
		s.fail(w, "could not execute MRM pass", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "mrm_run.execute", logging.Fields{
		"run_id": run.ID, "dry_run": run.DryRun, "items_evaluated": run.ItemsEvaluated,
	})
	writeJSON(w, run)
}

func (s *Server) handleListMRMRuns(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = parsed
	}
	runs, err := s.dir.ListMRMRuns(limit)
	if err != nil {
		s.fail(w, "could not list MRM runs", err, http.StatusInternalServerError)
		return
	}
	if runs == nil {
		runs = []directory.MRMRun{}
	}
	writeJSON(w, runs)
}

func (s *Server) handleSetDomainRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	domainID, ok := parsePathInt64(w, r, "domainID", "domain id")
	if !ok {
		return
	}
	var req struct {
		RetentionPolicyID *int64 `json:"retention_policy_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	found, err := s.dir.SetDomainDefaultRetentionPolicy(domainID, req.RetentionPolicyID)
	if err != nil {
		s.fail(w, "could not assign domain retention policy", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_retention.update", logging.Fields{
		"domain_id": domainID, "retention_policy_id": req.RetentionPolicyID,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUIMRM(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadComplianceSystem, w, r)
	if !ok {
		return
	}
	s.render(w, r, "mrm.html", s.mrmPageData(r, cl.UserID, panelNotice{}))
}

func (s *Server) mrmPageData(r *http.Request, userID int64, notice panelNotice) map[string]any {
	failed := readFailures{}
	data := map[string]any{
		"Nav": "mrm", "CSRF": csrfCookieValue(r), "Notice": notice,
		"ReadFailed": failed, "CanWrite": userID != 0 && s.canWriteComplianceSystem(userID),
	}
	tags, tErr := s.dir.ListRetentionTags()
	if s.noteRead(failed, "tags", "what.mrmTags", tErr) {
		data["Tags"] = tags
	}
	policies, pErr := s.dir.ListRetentionPolicies()
	if s.noteRead(failed, "policies", "what.mrmPolicies", pErr) {
		data["Policies"] = policies
	}
	settings, sFound, sErr := s.dir.GetMRMSettings()
	if s.noteRead(failed, "settings", "what.mrmSettings", sErr) {
		if !sFound {
			settings = directory.MRMSettings{Enabled: true, IntervalMinutes: directory.DefaultMRMIntervalMinutes, BatchSize: directory.DefaultMRMBatchSize}
		}
		data["Settings"] = settings
	}
	runs, rErr := s.dir.ListMRMRuns(20)
	if s.noteRead(failed, "runs", "what.mrmRuns", rErr) {
		data["Runs"] = runs
	}
	return data
}

func (s *Server) handleUICreateRetentionTag(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteComplianceSystem, w, r)
	if !ok {
		return
	}
	tag := directory.RetentionTag{
		Name:          r.PostFormValue("name"),
		Description:   r.PostFormValue("description"),
		TagType:       r.PostFormValue("tag_type"),
		CategoryName:  r.PostFormValue("category_name"),
		RetentionDays: formInt(r, "retention_days"),
		Action:        r.PostFormValue("action"),
		IsVisible:     formChecked(r, "is_visible"),
	}
	notice := okNotice("mrmRetention.tagCreated")
	if _, err := s.dir.CreateRetentionTag(tag); err != nil {
		notice = s.failNotice("mrmRetention.tagFailed", err)
	}
	s.render(w, r, "mrm-tags-panel", s.mrmPageData(r, cl.UserID, notice))
}

func (s *Server) handleUIDeleteRetentionTag(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteComplianceSystem, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	notice := okNotice("mrmRetention.tagDeleted")
	if err != nil {
		notice = errorNotice("mrmRetention.invalidID")
	} else if removed, derr := s.dir.DeleteRetentionTag(id); derr != nil {
		notice = s.failNotice("mrmRetention.tagDeleteFailed", derr)
	} else if !removed {
		notice = errorNotice("mrmRetention.notFound")
	}
	s.render(w, r, "mrm-tags-panel", s.mrmPageData(r, cl.UserID, notice))
}

func (s *Server) handleUICreateRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteComplianceSystem, w, r)
	if !ok {
		return
	}
	tagIDs := parseTagIDsFromForm(r)
	pol := directory.RetentionPolicy{
		Name:        r.PostFormValue("name"),
		Description: r.PostFormValue("description"),
		TagIDs:      tagIDs,
	}
	notice := okNotice("mrmRetention.policyCreated")
	if _, err := s.dir.CreateRetentionPolicy(pol); err != nil {
		notice = s.failNotice("mrmRetention.policyFailed", err)
	}
	s.render(w, r, "mrm-policies-panel", s.mrmPageData(r, cl.UserID, notice))
}

func parseTagIDsFromForm(r *http.Request) []int64 {
	if err := r.ParseForm(); err != nil {
		return nil
	}
	var ids []int64
	for _, raw := range r.PostForm["tag_ids"] {
		if id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Server) handleUIDeleteRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteComplianceSystem, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	notice := okNotice("mrmRetention.policyDeleted")
	if err != nil {
		notice = errorNotice("mrmRetention.invalidID")
	} else if removed, derr := s.dir.DeleteRetentionPolicy(id); derr != nil {
		notice = s.failNotice("mrmRetention.policyDeleteFailed", derr)
	} else if !removed {
		notice = errorNotice("mrmRetention.notFound")
	}
	s.render(w, r, "mrm-policies-panel", s.mrmPageData(r, cl.UserID, notice))
}

func (s *Server) handleUISaveMRMSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteComplianceSystem, w, r)
	if !ok {
		return
	}
	st := directory.MRMSettings{
		Enabled:         formChecked(r, "enabled"),
		IntervalMinutes: formInt(r, "interval_minutes"),
		BatchSize:       formInt(r, "batch_size"),
		DryRun:          formChecked(r, "dry_run"),
	}
	notice := okNotice("mrmRetention.settingsSaved")
	if err := s.dir.SetMRMSettings(st); err != nil {
		notice = s.failNotice("mrmRetention.settingsFailed", err)
	}
	s.render(w, r, "mrm-settings-panel", s.mrmPageData(r, cl.UserID, notice))
}

func (s *Server) handleUIRunMRM(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteComplianceSystem, w, r)
	if !ok {
		return
	}
	var dryPtr *bool
	if r.PostFormValue("dry_run") != "" {
		v := formChecked(r, "dry_run")
		dryPtr = &v
	}
	notice := okNotice("mrmRetention.runCompleted")
	if _, err := s.executeMRMRun(r.Context(), cl.Login, dryPtr); err != nil {
		notice = s.failNotice("mrmRetention.runFailed", err)
	}
	s.render(w, r, "mrm-runs-panel", s.mrmPageData(r, cl.UserID, notice))
}

func parseOptionalPositiveID(raw string) *int64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "0" {
		return nil
	}
	parsed, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || parsed <= 0 {
		return nil
	}
	return &parsed
}

func (s *Server) handleUISetDomainRetentionPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiRequireCapAction(s.canWriteComplianceSystem, w, r); !ok {
		return
	}
	domainID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": "domains.invalidID"})
		return
	}
	pidPtr := parseOptionalPositiveID(r.PostFormValue("retention_policy_id"))
	found, serr := s.dir.SetDomainDefaultRetentionPolicy(domainID, pidPtr)
	data := map[string]any{}
	switch {
	case serr != nil:
		data["Error"] = s.notice("userDetail.saveFailed", serr)
	case !found:
		data["Error"] = "domains.noSuchDomain"
	default:
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}
