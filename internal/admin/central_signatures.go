package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/signature"
)

func (s *Server) registerCentralSignatureRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/signature-templates", s.protect(http.HandlerFunc(s.handleListSignatureTemplates)))
	mux.Handle("POST /admin/signature-templates", s.protect(http.HandlerFunc(s.handleCreateSignatureTemplate)))
	mux.Handle("GET /admin/signature-templates/{id}", s.protect(http.HandlerFunc(s.handleGetSignatureTemplate)))
	mux.Handle("PUT /admin/signature-templates/{id}", s.protect(http.HandlerFunc(s.handleUpdateSignatureTemplate)))
	mux.Handle("DELETE /admin/signature-templates/{id}", s.protect(http.HandlerFunc(s.handleDeleteSignatureTemplate)))

	mux.Handle("GET /admin/campaign-banners", s.protect(http.HandlerFunc(s.handleListCampaignBanners)))
	mux.Handle("POST /admin/campaign-banners", s.protect(http.HandlerFunc(s.handleCreateCampaignBanner)))
	mux.Handle("GET /admin/campaign-banners/{id}", s.protect(http.HandlerFunc(s.handleGetCampaignBanner)))
	mux.Handle("PUT /admin/campaign-banners/{id}", s.protect(http.HandlerFunc(s.handleUpdateCampaignBanner)))
	mux.Handle("DELETE /admin/campaign-banners/{id}", s.protect(http.HandlerFunc(s.handleDeleteCampaignBanner)))

	mux.Handle("POST /admin/signatures/preview", s.protect(http.HandlerFunc(s.handlePreviewCentralSignature)))
	mux.Handle("GET /admin/mail-merge-settings", s.protect(s.requireSystem(s.handleGetMailMergeSettings)))
	mux.Handle("PUT /admin/mail-merge-settings", s.protect(s.requireSystem(s.handleSetMailMergeSettings)))
	mux.Handle("GET /admin/mail-merge/jobs", s.protect(http.HandlerFunc(s.handleAdminListMailMergeJobs)))

	mux.HandleFunc("GET /admin/ui/signatures", s.handleUISignaturesPage)
	mux.HandleFunc("POST /admin/ui/signatures/templates", s.handleUICreateSignatureTemplate)
	mux.HandleFunc("POST /admin/ui/signatures/templates/{id}/delete", s.handleUIDeleteSignatureTemplate)
	mux.HandleFunc("POST /admin/ui/signatures/banners", s.handleUICreateCampaignBanner)
	mux.HandleFunc("POST /admin/ui/signatures/banners/{id}/delete", s.handleUIDeleteCampaignBanner)
	mux.HandleFunc("POST /admin/ui/signatures/preview", s.handleUIPreviewCentralSignature)
	mux.HandleFunc("POST /admin/ui/limits/mail-merge", s.handleUISaveMailMergeSettings)
}

func (s *Server) handleListSignatureTemplates(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	items, err := s.dir.ListCentralSignatureTemplatesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		s.fail(w, "could not list signature templates", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.CentralSignatureTemplate{}
	}
	writeJSON(w, items)
}

func (s *Server) handleGetSignatureTemplate(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "template id")
	if !ok {
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	item, found, err := s.dir.GetCentralSignatureTemplate(id)
	if err != nil {
		s.fail(w, "could not load signature template", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "signature template not found", http.StatusNotFound)
		return
	}
	if !sc.canReadScope(item.ScopeType, item.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	writeJSON(w, item)
}

func (s *Server) handleCreateSignatureTemplate(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	var in directory.CentralSignatureTemplate
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in = directory.NormalizeCentralSignatureTemplate(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := directory.ValidateCentralSignatureTemplate(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateCentralSignatureTemplate(in)
	if err != nil {
		s.fail(w, "could not create signature template", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "signature_template.create", logging.Fields{"id": id, "name": in.Name, "scope_type": in.ScopeType, "scope_id": in.ScopeID})
	in.ID = id
	writeJSONStatus(w, http.StatusCreated, in)
}

func (s *Server) loadWritableSigTemplate(w http.ResponseWriter, r *http.Request) (id int64, cl claims, sc ruleAccessScopes, ok bool) {
	id, ok = parsePathInt64(w, r, "id", "template id")
	if !ok {
		return 0, claims{}, ruleAccessScopes{}, false
	}
	cl = claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return 0, claims{}, ruleAccessScopes{}, false
	}
	existing, found, err := s.dir.GetCentralSignatureTemplate(id)
	if err != nil {
		s.fail(w, "could not load signature template", err, http.StatusInternalServerError)
		return 0, claims{}, ruleAccessScopes{}, false
	}
	if !found {
		http.Error(w, "signature template not found", http.StatusNotFound)
		return 0, claims{}, ruleAccessScopes{}, false
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return 0, claims{}, ruleAccessScopes{}, false
	}
	return id, cl, sc, true
}

func (s *Server) handleUpdateSignatureTemplate(w http.ResponseWriter, r *http.Request) {
	id, cl, sc, ok := s.loadWritableSigTemplate(w, r)
	if !ok {
		return
	}
	var in directory.CentralSignatureTemplate
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in.ID = id
	in = directory.NormalizeCentralSignatureTemplate(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := directory.ValidateCentralSignatureTemplate(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, err := s.dir.UpdateCentralSignatureTemplate(in)
	if err != nil {
		s.fail(w, "could not update signature template", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "signature template not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "signature_template.update", logging.Fields{"id": id, "name": in.Name})
	writeJSON(w, in)
}

func (s *Server) handleDeleteSignatureTemplate(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "template id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	existing, found, err := s.dir.GetCentralSignatureTemplate(id)
	if err != nil {
		s.fail(w, "could not load signature template", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "signature template not found", http.StatusNotFound)
		return
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteCentralSignatureTemplate(id)
	if err != nil {
		s.fail(w, "could not delete signature template", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "signature template not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "signature_template.delete", logging.Fields{"id": id})
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handleListCampaignBanners(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	items, err := s.dir.ListCampaignBannersForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		s.fail(w, "could not list campaign banners", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.CampaignBanner{}
	}
	writeJSON(w, items)
}

func (s *Server) handleGetCampaignBanner(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "banner id")
	if !ok {
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	item, found, err := s.dir.GetCampaignBanner(id)
	if err != nil {
		s.fail(w, "could not load campaign banner", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "campaign banner not found", http.StatusNotFound)
		return
	}
	if !sc.canReadScope(item.ScopeType, item.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	writeJSON(w, item)
}

func (s *Server) handleCreateCampaignBanner(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	var in directory.CampaignBanner
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in = directory.NormalizeCampaignBanner(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := directory.ValidateCampaignBanner(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateCampaignBanner(in)
	if err != nil {
		s.fail(w, "could not create campaign banner", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "campaign_banner.create", logging.Fields{"id": id, "name": in.Name})
	in.ID = id
	writeJSONStatus(w, http.StatusCreated, in)
}

func (s *Server) loadWritableBanner(w http.ResponseWriter, r *http.Request) (id int64, cl claims, sc ruleAccessScopes, ok bool) {
	id, ok = parsePathInt64(w, r, "id", "banner id")
	if !ok {
		return 0, claims{}, ruleAccessScopes{}, false
	}
	cl = claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return 0, claims{}, ruleAccessScopes{}, false
	}
	existing, found, err := s.dir.GetCampaignBanner(id)
	if err != nil {
		s.fail(w, "could not load campaign banner", err, http.StatusInternalServerError)
		return 0, claims{}, ruleAccessScopes{}, false
	}
	if !found {
		http.Error(w, "campaign banner not found", http.StatusNotFound)
		return 0, claims{}, ruleAccessScopes{}, false
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return 0, claims{}, ruleAccessScopes{}, false
	}
	return id, cl, sc, true
}

func (s *Server) handleUpdateCampaignBanner(w http.ResponseWriter, r *http.Request) {
	id, cl, sc, ok := s.loadWritableBanner(w, r)
	if !ok {
		return
	}
	var in directory.CampaignBanner
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in.ID = id
	in = directory.NormalizeCampaignBanner(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := directory.ValidateCampaignBanner(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, err := s.dir.UpdateCampaignBanner(in)
	if err != nil {
		s.fail(w, "could not update campaign banner", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "campaign banner not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "campaign_banner.update", logging.Fields{"id": id, "name": in.Name})
	writeJSON(w, in)
}

func (s *Server) handleDeleteCampaignBanner(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "banner id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	existing, found, err := s.dir.GetCampaignBanner(id)
	if err != nil {
		s.fail(w, "could not load campaign banner", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "campaign banner not found", http.StatusNotFound)
		return
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteCampaignBanner(id)
	if err != nil {
		s.fail(w, "could not delete campaign banner", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "campaign banner not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "campaign_banner.delete", logging.Fields{"id": id})
	writeJSON(w, map[string]bool{"ok": true})
}

type signaturePreviewReq struct {
	Sender    string `json:"sender"`
	Direction string `json:"direction"`
	At        int64  `json:"at,omitempty"`
}

func (s *Server) previewSignatureForSender(sender, direction string, at int64) (signature.PreviewResult, error) {
	when := time.Now()
	if at > 0 {
		when = time.Unix(at, 0)
	}
	var photo []byte
	if u, found, err := s.dir.GetUser(strings.ToLower(strings.TrimSpace(sender))); err == nil && found && u.Maildir != "" {
		if raw, pErr := s.store.GetUserPhoto(u.Maildir); pErr == nil {
			photo = raw
		}
	}
	return signature.Preview(s.dir, sender, direction, when, photo)
}

func (s *Server) handlePreviewCentralSignature(w http.ResponseWriter, r *http.Request) {
	var in signaturePreviewReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	sender := strings.ToLower(strings.TrimSpace(in.Sender))
	if sender == "" {
		http.Error(w, "sender is required", http.StatusBadRequest)
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	res, err := s.previewSignatureForSender(sender, in.Direction, in.At)
	if err != nil {
		s.fail(w, "could not preview signature", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

func (s *Server) effectiveMailMergeSettings() (directory.MailMergeSettings, error) {
	st, found, err := s.dir.GetMailMergeSettings()
	if err != nil {
		return directory.MailMergeSettings{}, err
	}
	if !found {
		return directory.DefaultMailMergeSettings(), nil
	}
	return st, nil
}

type mailMergeSettingsPatch struct {
	Enabled             *bool `json:"enabled,omitempty"`
	MaxRecipientsPerJob *int  `json:"max_recipients_per_job,omitempty"`
	MaxJobsPerDay       *int  `json:"max_jobs_per_day,omitempty"`
	SendDelayMS         *int  `json:"send_delay_ms,omitempty"`
	AllowExternal       *bool `json:"allow_external,omitempty"`
}

func (s *Server) handleGetMailMergeSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveMailMergeSettings()
	if err != nil {
		s.fail(w, "could not read mail merge settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetMailMergeSettings(w http.ResponseWriter, r *http.Request) {
	var in mailMergeSettingsPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveMailMergeSettings()
	if err != nil {
		s.fail(w, "could not read mail merge settings", err, http.StatusInternalServerError)
		return
	}
	next := directory.MailMergeSettings{
		Enabled:             orKeep(in.Enabled, cur.Enabled),
		MaxRecipientsPerJob: orKeep(in.MaxRecipientsPerJob, cur.MaxRecipientsPerJob),
		MaxJobsPerDay:       orKeep(in.MaxJobsPerDay, cur.MaxJobsPerDay),
		SendDelayMS:         orKeep(in.SendDelayMS, cur.SendDelayMS),
		AllowExternal:       orKeep(in.AllowExternal, cur.AllowExternal),
	}
	if err := directory.ValidateMailMergeSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetMailMergeSettings(next); err != nil {
		s.fail(w, "could not save mail merge settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveMailMergeSettings()
	if err != nil {
		s.fail(w, "could not read mail merge settings", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "mail_merge_settings", logging.Fields{
		"enabled": saved.Enabled, "max_recipients_per_job": saved.MaxRecipientsPerJob,
		"max_jobs_per_day": saved.MaxJobsPerDay, "send_delay_ms": saved.SendDelayMS,
		"allow_external": saved.AllowExternal,
	})
	writeJSON(w, saved)
}

func (s *Server) handleAdminListMailMergeJobs(w http.ResponseWriter, r *http.Request) {
	if !s.isSystemReadAdmin(claimsOf(r).UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	limit := parseMaskedListLimit(r.URL.Query().Get("limit"))
	jobs, err := s.dir.AdminListMailMergeJobs(r.URL.Query().Get("user"), r.URL.Query().Get("status"), limit)
	if err != nil {
		s.fail(w, "could not list mail merge jobs", err, http.StatusInternalServerError)
		return
	}
	if jobs == nil {
		jobs = []directory.MailMergeJob{}
	}
	writeJSON(w, map[string]any{"jobs": jobs})
}

func (s *Server) fillMailMergeSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetMailMergeSettings()
	if !s.noteRead(failed, "mailMergeSettings", "what.mailMergeSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultMailMergeSettings()
	}
	data["MailMergeSettings"] = st
}

func (s *Server) handleUISaveMailMergeSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st := directory.MailMergeSettings{
		Enabled:             r.PostFormValue("enabled") != "",
		MaxRecipientsPerJob: formInt(r, "max_recipients_per_job"),
		MaxJobsPerDay:       formInt(r, "max_jobs_per_day"),
		SendDelayMS:         formInt(r, "send_delay_ms"),
		AllowExternal:       r.PostFormValue("allow_external") != "",
	}
	if err := directory.ValidateMailMergeSettings(st); err != nil {
		s.render(w, r, "mail-merge-panel", s.limitsPageData(r, errorNotice("limits.mailMergeInvalid")))
		return
	}
	if err := s.dir.SetMailMergeSettings(st); err != nil {
		s.render(w, r, "mail-merge-panel", s.limitsPageData(r, s.failNotice("limits.mailMergeFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "mail_merge_settings", logging.Fields{
		"enabled": st.Enabled, "max_recipients_per_job": st.MaxRecipientsPerJob,
	})
	s.render(w, r, "mail-merge-panel", s.limitsPageData(r, okNotice("limits.mailMergeSaved")))
}

func (s *Server) signaturesUIData(r *http.Request, sc ruleAccessScopes, notice panelNotice, preview *signature.PreviewResult) map[string]any {
	failed := readFailures{}
	tpls, err := s.dir.ListCentralSignatureTemplatesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	s.noteRead(failed, "sigTemplates", "what.sigTemplates", err)
	banners, bErr := s.dir.ListCampaignBannersForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	s.noteRead(failed, "campaignBanners", "what.campaignBanners", bErr)
	orgNames := map[int64]string{}
	if orgs, oErr := s.dir.ListOrgs(); oErr == nil {
		for i := range orgs {
			orgNames[orgs[i].ID] = orgs[i].Name
		}
	}
	domNames := map[int64]string{}
	if doms, dErr := s.dir.ListDomains(); dErr == nil {
		for i := range doms {
			domNames[doms[i].ID] = doms[i].Name
		}
	}
	return map[string]any{
		"Nav": "centralSignatures", "CSRF": csrfCookieValue(r), "Notice": notice,
		"ReadFailed": failed, "Templates": tpls, "Banners": banners,
		"Scopes": s.writableScopeOptions(sc, orgNames, domNames), "Preview": preview,
	}
}

func (s *Server) handleUISignaturesPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, panelNotice{}, nil))
}

func parseScopeFormField(raw string) (scopeType string, scopeID int64) {
	st, idStr, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok {
		return directory.RuleScopeGlobal, 0
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		return directory.RuleScopeGlobal, 0
	}
	return strings.ToLower(st), id
}

func splitCSVField(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		if trimmed := strings.TrimSpace(parts[i]); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseUnixFormTime(raw string) int64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	if ts, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return ts
	}
	if t, err := time.Parse("2006-01-02T15:04", trimmed); err == nil {
		return t.Unix()
	}
	if t, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return t.Unix()
	}
	return 0
}

func (s *Server) handleUICreateSignatureTemplate(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok || !validFormCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	st, sid := parseScopeFormField(r.PostFormValue("scope"))
	tpl := directory.NormalizeCentralSignatureTemplate(directory.CentralSignatureTemplate{
		Name: r.PostFormValue("name"), ScopeType: st, ScopeID: sid,
		Priority: formInt(r, "priority"), Enabled: r.PostFormValue("enabled") != "",
		Direction: r.PostFormValue("direction"), Departments: splitCSVField(r.PostFormValue("departments")),
		Groups: splitCSVField(r.PostFormValue("groups")), Senders: splitCSVField(r.PostFormValue("senders")),
		HTMLTemplate: r.PostFormValue("html_template"), TextTemplate: r.PostFormValue("text_template"),
		SuppressPersonal: r.PostFormValue("suppress_personal") != "",
		FallbackAction:   r.PostFormValue("fallback_action"),
	})
	if !sc.canWriteScope(tpl.ScopeType, tpl.ScopeID) {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, errorNotice("signatures.forbidden"), nil))
		return
	}
	if err := directory.ValidateCentralSignatureTemplate(tpl); err != nil {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, errorNotice("signatures.invalid"), nil))
		return
	}
	if _, err := s.dir.CreateCentralSignatureTemplate(tpl); err != nil {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, s.failNotice("signatures.saveFailed", err), nil))
		return
	}
	s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, okNotice("signatures.saved"), nil))
}

func (s *Server) handleUIDeleteSignatureTemplate(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok || !validFormCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	id, ok := parsePathInt64(w, r, "id", "template id")
	if !ok {
		return
	}
	existing, found, err := s.dir.GetCentralSignatureTemplate(id)
	if err != nil || !found || !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, errorNotice("signatures.forbidden"), nil))
		return
	}
	if _, err := s.dir.DeleteCentralSignatureTemplate(id); err != nil {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, s.failNotice("signatures.deleteFailed", err), nil))
		return
	}
	s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, okNotice("signatures.deleted"), nil))
}

func (s *Server) handleUICreateCampaignBanner(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok || !validFormCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	st, sid := parseScopeFormField(r.PostFormValue("scope"))
	b := directory.NormalizeCampaignBanner(directory.CampaignBanner{
		Name: r.PostFormValue("name"), ScopeType: st, ScopeID: sid,
		Priority: formInt(r, "priority"), Enabled: r.PostFormValue("enabled") != "",
		Direction: r.PostFormValue("direction"), Position: r.PostFormValue("position"),
		StartsAt: parseUnixFormTime(r.PostFormValue("starts_at")), EndsAt: parseUnixFormTime(r.PostFormValue("ends_at")),
		Departments: splitCSVField(r.PostFormValue("departments")),
		Groups:      splitCSVField(r.PostFormValue("groups")), Senders: splitCSVField(r.PostFormValue("senders")),
		HTMLTemplate: r.PostFormValue("html_template"), TextTemplate: r.PostFormValue("text_template"),
		LinkURL: r.PostFormValue("link_url"), ImageURL: r.PostFormValue("image_url"), AltText: r.PostFormValue("alt_text"),
		FallbackAction: r.PostFormValue("fallback_action"),
	})
	if !sc.canWriteScope(b.ScopeType, b.ScopeID) {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, errorNotice("signatures.forbidden"), nil))
		return
	}
	if err := directory.ValidateCampaignBanner(b); err != nil {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, errorNotice("signatures.invalid"), nil))
		return
	}
	if _, err := s.dir.CreateCampaignBanner(b); err != nil {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, s.failNotice("signatures.saveFailed", err), nil))
		return
	}
	s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, okNotice("signatures.bannerSaved"), nil))
}

func (s *Server) handleUIDeleteCampaignBanner(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok || !validFormCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	id, ok := parsePathInt64(w, r, "id", "banner id")
	if !ok {
		return
	}
	existing, found, err := s.dir.GetCampaignBanner(id)
	if err != nil || !found || !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, errorNotice("signatures.forbidden"), nil))
		return
	}
	if _, err := s.dir.DeleteCampaignBanner(id); err != nil {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, s.failNotice("signatures.deleteFailed", err), nil))
		return
	}
	s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, okNotice("signatures.bannerDeleted"), nil))
}

func (s *Server) handleUIPreviewCentralSignature(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok || !validFormCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	sender := strings.ToLower(strings.TrimSpace(r.PostFormValue("sender")))
	prev, err := s.previewSignatureForSender(sender, r.PostFormValue("direction"), parseUnixFormTime(r.PostFormValue("at")))
	if err != nil {
		s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, s.failNotice("signatures.previewFailed", err), nil))
		return
	}
	s.render(w, r, "signatures.html", s.signaturesUIData(r, sc, panelNotice{}, &prev))
}
