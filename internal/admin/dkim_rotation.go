package admin

import (
	"context"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dkimrotate"
	"hermex/internal/logging"
)

func (s *Server) registerDKIMRotationRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/dkim/rotation-defaults", s.protect(s.requireSystem(s.handleGetDKIMRotationDefaults)))
	mux.Handle("PUT /admin/dkim/rotation-defaults", s.protect(s.requireSystem(s.handleSetDKIMRotationDefaults)))
	mux.HandleFunc("POST /admin/ui/dkim/rotation-defaults", s.handleUISaveDKIMRotationDefaults)

	mux.Handle("GET /admin/domains/{domainID}/dkim/rotation", s.protect(http.HandlerFunc(s.handleGetDomainDKIMRotation)))
	mux.Handle("PUT /admin/domains/{domainID}/dkim/rotation", s.protect(http.HandlerFunc(s.handleSetDomainDKIMRotation)))
	mux.Handle("DELETE /admin/domains/{domainID}/dkim/rotation", s.protect(http.HandlerFunc(s.handleDeleteDomainDKIMRotation)))
	mux.Handle("POST /admin/domains/{domainID}/dkim/rotate", s.protect(http.HandlerFunc(s.handleRotateDomainDKIM)))
	mux.Handle("POST /admin/domains/{domainID}/dkim/{selector}/retire", s.protect(http.HandlerFunc(s.handleRetireDomainDKIMSelector)))

	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/rotation", s.handleUIDKIMRotationSave)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/rotation/reset", s.handleUIDKIMRotationReset)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/rotate", s.handleUIDKIMRotate)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/check-rotation", s.handleUIDKIMCheckRotation)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/{selector}/retire", s.handleUIDKIMRetireSelector)
}

type dkimRotationDefaultsInput struct {
	Enabled                 *bool  `json:"enabled,omitempty"`
	IntervalDays            *int   `json:"interval_days,omitempty"`
	GracePeriodDays         *int   `json:"grace_period_days,omitempty"`
	KeyType                 string `json:"key_type,omitempty"`
	SelectorPrefix          string `json:"selector_prefix,omitempty"`
	AutoPublishDNS          *bool  `json:"auto_publish_dns,omitempty"`
	RevokeMode              string `json:"revoke_mode,omitempty"`
	DNSCheckIntervalMinutes *int   `json:"dns_check_interval_minutes,omitempty"`
}

type dkimRotationPolicyInput struct {
	SigningMode     string `json:"signing_mode,omitempty"`
	Enabled         *bool  `json:"enabled,omitempty"`
	IntervalDays    *int   `json:"interval_days,omitempty"`
	GracePeriodDays *int   `json:"grace_period_days,omitempty"`
	KeyType         string `json:"key_type,omitempty"`
	SelectorPrefix  string `json:"selector_prefix,omitempty"`
	AutoPublishDNS  *bool  `json:"auto_publish_dns,omitempty"`
	RevokeMode      string `json:"revoke_mode,omitempty"`
	DNSProviderID   *int64 `json:"dns_provider_id,omitempty"`
}

type dkimRotateInput struct {
	CheckOnly bool `json:"check_only,omitempty"`
}

func (s *Server) dkimRotationEngine() *dkimrotate.Engine {
	return &dkimrotate.Engine{
		Dir: s.dir,
		LookupTXT: func(ctx context.Context, name string) ([]string, error) {
			return s.resolver.LookupTXT(ctx, name)
		},
		Logger: s.logger,
	}
}

func (s *Server) fillDKIMRotationDefaults(data map[string]any, failed readFailures) {
	defs, _, err := s.dir.GetDKIMRotationDefaults()
	if s.noteRead(failed, "dkim-rotation", "what.dkimRotationDefaults", err) {
		data["DKIMRotationDefaults"] = defs
	}
}

func (s *Server) handleGetDKIMRotationDefaults(w http.ResponseWriter, _ *http.Request) {
	defs, _, err := s.dir.GetDKIMRotationDefaults()
	if err != nil {
		s.fail(w, "could not read DKIM rotation defaults", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, defs)
}

func (s *Server) handleSetDKIMRotationDefaults(w http.ResponseWriter, r *http.Request) {
	var in dkimRotationDefaultsInput
	if !readJSON(w, r, &in) {
		return
	}
	cur, _, err := s.dir.GetDKIMRotationDefaults()
	if err != nil {
		s.fail(w, "could not read DKIM rotation defaults", err, http.StatusInternalServerError)
		return
	}
	next := mergeDKIMDefaultsInput(cur, in)
	if err := s.dir.SetDKIMRotationDefaults(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, _, err := s.dir.GetDKIMRotationDefaults()
	if err != nil {
		s.fail(w, "could not re-read DKIM rotation defaults", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "dkim_rotation.defaults.update", logging.Fields{
		"enabled":       updated.Enabled,
		"interval_days": updated.IntervalDays,
		"grace_days":    updated.GracePeriodDays,
		"revoke_mode":   updated.RevokeMode,
	})
	writeJSON(w, updated)
}

func mergeDKIMDefaultsInput(cur directory.DKIMRotationDefaults, in dkimRotationDefaultsInput) directory.DKIMRotationDefaults {
	if in.Enabled != nil {
		cur.Enabled = *in.Enabled
	}
	if in.IntervalDays != nil {
		cur.IntervalDays = *in.IntervalDays
	}
	if in.GracePeriodDays != nil {
		cur.GracePeriodDays = *in.GracePeriodDays
	}
	if strings.TrimSpace(in.KeyType) != "" {
		cur.KeyType = strings.TrimSpace(in.KeyType)
	}
	if strings.TrimSpace(in.SelectorPrefix) != "" {
		cur.SelectorPrefix = strings.TrimSpace(in.SelectorPrefix)
	}
	if in.AutoPublishDNS != nil {
		cur.AutoPublishDNS = *in.AutoPublishDNS
	}
	if strings.TrimSpace(in.RevokeMode) != "" {
		cur.RevokeMode = strings.TrimSpace(in.RevokeMode)
	}
	if in.DNSCheckIntervalMinutes != nil {
		cur.DNSCheckIntervalMinutes = *in.DNSCheckIntervalMinutes
	}
	return cur
}

func (s *Server) handleUISaveDKIMRotationDefaults(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	cur, _, err := s.dir.GetDKIMRotationDefaults()
	if err != nil {
		s.renderDKIMRotationDefaultsPanel(w, r, s.failNotice("dkimRotation.saveFailed", err))
		return
	}
	next, parseOK := parseDKIMDefaultsForm(cur, r)
	if !parseOK {
		s.renderDKIMRotationDefaultsPanel(w, r, errorNotice("dkimRotation.invalid"))
		return
	}
	if err := s.dir.SetDKIMRotationDefaults(next); err != nil {
		s.renderDKIMRotationDefaultsPanel(w, r, s.failNotice("dkimRotation.saveFailed", err))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dkim_rotation.defaults.update", logging.Fields{
		"enabled": next.Enabled, "interval_days": next.IntervalDays,
	})
	s.renderDKIMRotationDefaultsPanel(w, r, okNotice("dkimRotation.saved"))
}

func parseDKIMDefaultsForm(cur directory.DKIMRotationDefaults, r *http.Request) (directory.DKIMRotationDefaults, bool) {
	interval, err1 := strconv.Atoi(strings.TrimSpace(r.FormValue("interval_days")))
	grace, err2 := strconv.Atoi(strings.TrimSpace(r.FormValue("grace_period_days")))
	checkMin, err3 := strconv.Atoi(strings.TrimSpace(r.FormValue("dns_check_interval_minutes")))
	if err1 != nil || err2 != nil || err3 != nil {
		return cur, false
	}
	cur.Enabled = r.FormValue("enabled") == "on"
	cur.AutoPublishDNS = r.FormValue("auto_publish_dns") == "on"
	cur.IntervalDays = interval
	cur.GracePeriodDays = grace
	cur.DNSCheckIntervalMinutes = checkMin
	cur.KeyType = strings.TrimSpace(r.FormValue("key_type"))
	cur.SelectorPrefix = strings.TrimSpace(r.FormValue("selector_prefix"))
	cur.RevokeMode = strings.TrimSpace(r.FormValue("revoke_mode"))
	return cur, true
}

func (s *Server) renderDKIMRotationDefaultsPanel(w http.ResponseWriter, r *http.Request, notice panelNotice) {
	s.render(w, r, "dkim-rotation-defaults-panel", s.settingsPageData(r, notice))
}

func (s *Server) dkimDomainAPIRead(w http.ResponseWriter, r *http.Request) (directory.DomainDetail, bool) {
	cl := claimsOf(r)
	dd, ok := s.dkimDomain(w, r)
	if !ok {
		return directory.DomainDetail{}, false
	}
	if !domainReadAllowed(s.adminPerms(cl.UserID), dd.ID) {
		http.Error(w, "forbidden: requires read access to this domain", http.StatusForbidden)
		return directory.DomainDetail{}, false
	}
	return dd, true
}

func (s *Server) dkimDomainAPIWrite(w http.ResponseWriter, r *http.Request) (directory.DomainDetail, bool) {
	cl := claimsOf(r)
	dd, ok := s.dkimDomain(w, r)
	if !ok {
		return directory.DomainDetail{}, false
	}
	if !domainWriteAllowed(s.adminPerms(cl.UserID), dd.ID) {
		http.Error(w, "forbidden: requires write access to this domain", http.StatusForbidden)
		return directory.DomainDetail{}, false
	}
	return dd, true
}

func (s *Server) handleGetDomainDKIMRotation(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainAPIRead(w, r)
	if !ok {
		return
	}
	eff, err := s.dir.EffectiveDKIMRotationPolicy(dd.Name)
	if err != nil {
		s.fail(w, "could not read DKIM rotation policy", err, http.StatusInternalServerError)
		return
	}
	ovr, hasOvr, oErr := s.dir.GetDKIMRotationPolicy(dd.Name)
	if oErr != nil {
		s.fail(w, "could not read DKIM rotation override", oErr, http.StatusInternalServerError)
		return
	}
	keys, kErr := s.dir.ListDKIMKeys(dd.Name)
	if kErr != nil {
		s.fail(w, "could not list DKIM keys", kErr, http.StatusInternalServerError)
		return
	}
	res := map[string]any{"effective": eff, "keys": keys}
	if hasOvr {
		res["override"] = ovr
	}
	writeJSON(w, res)
}

func (s *Server) handleSetDomainDKIMRotation(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainAPIWrite(w, r)
	if !ok {
		return
	}
	var in dkimRotationPolicyInput
	if !readJSON(w, r, &in) {
		return
	}
	pol := directory.DKIMRotationPolicy{
		Domain:          dd.Name,
		SigningMode:     strings.TrimSpace(in.SigningMode),
		Enabled:         in.Enabled,
		IntervalDays:    in.IntervalDays,
		GracePeriodDays: in.GracePeriodDays,
		KeyType:         strings.TrimSpace(in.KeyType),
		SelectorPrefix:  strings.TrimSpace(in.SelectorPrefix),
		AutoPublishDNS:  in.AutoPublishDNS,
		RevokeMode:      strings.TrimSpace(in.RevokeMode),
		DNSProviderID:   in.DNSProviderID,
	}
	if err := s.dir.SetDKIMRotationPolicy(pol); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	eff, err := s.dir.EffectiveDKIMRotationPolicy(dd.Name)
	if err != nil {
		s.fail(w, "could not re-read DKIM rotation policy", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "domain_dkim_rotation.update", logging.Fields{"domain": dd.Name, "enabled": eff.Enabled})
	writeJSON(w, eff)
}

func (s *Server) handleDeleteDomainDKIMRotation(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainAPIWrite(w, r)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteDKIMRotationPolicy(dd.Name)
	if err != nil {
		s.fail(w, "could not reset DKIM rotation policy", err, http.StatusInternalServerError)
		return
	}
	eff, err := s.dir.EffectiveDKIMRotationPolicy(dd.Name)
	if err != nil {
		s.fail(w, "could not read DKIM rotation policy", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "domain_dkim_rotation.reset", logging.Fields{"domain": dd.Name, "deleted": deleted})
	writeJSON(w, eff)
}

func (s *Server) handleRotateDomainDKIM(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainAPIWrite(w, r)
	if !ok {
		return
	}
	checkOnly := strings.EqualFold(r.URL.Query().Get("check_only"), "true")
	if r.ContentLength > 0 {
		var in dkimRotateInput
		if !readJSON(w, r, &in) {
			return
		}
		checkOnly = checkOnly || in.CheckOnly
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	out, err := s.dkimRotationEngine().ReconcileDomain(ctx, dd.Name, !checkOnly)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditAction(r, "domain_dkim_rotation.trigger", logging.Fields{
		"domain": dd.Name, "check_only": checkOnly,
		"staged": out.StagedSelector, "promoted": out.PromotedSelect,
	})
	writeJSON(w, out)
}

func (s *Server) handleRetireDomainDKIMSelector(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainAPIWrite(w, r)
	if !ok {
		return
	}
	selector := strings.TrimSpace(r.PathValue("selector"))
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.dkimRotationEngine().RetireSelectorNow(ctx, dd.Name, selector); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditAction(r, "domain_dkim_rotation.retire", logging.Fields{"domain": dd.Name, "selector": selector})
	writeJSON(w, map[string]any{"domain": dd.Name, "selector": selector, "status": directory.DKIMStatusRetired})
}

func (s *Server) handleUIDKIMRotationSave(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	pol, parseErr := parseDomainDKIMRotationForm(dd.Name, r)
	if parseErr != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.rotationSaveFailed", parseErr))
		return
	}
	if err := s.dir.SetDKIMRotationPolicy(pol); err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.rotationSaveFailed", err))
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_dkim_rotation.update", logging.Fields{"domain": dd.Name})
	s.dkimPanel(w, r, dd, okNotice("dkim.rotationSaved"))
}

func parseDomainDKIMRotationForm(domain string, r *http.Request) (directory.DKIMRotationPolicy, error) {
	pol := directory.DKIMRotationPolicy{
		Domain:         domain,
		KeyType:        strings.TrimSpace(r.FormValue("key_type")),
		SelectorPrefix: strings.TrimSpace(r.FormValue("selector_prefix")),
		RevokeMode:     strings.TrimSpace(r.FormValue("revoke_mode")),
	}
	applyFormTriBool(r.FormValue("enabled"), &pol.Enabled)
	applyFormTriBool(r.FormValue("auto_publish_dns"), &pol.AutoPublishDNS)
	if err := applyFormOptionalInt(r.FormValue("interval_days"), &pol.IntervalDays); err != nil {
		return pol, err
	}
	if err := applyFormOptionalInt(r.FormValue("grace_period_days"), &pol.GracePeriodDays); err != nil {
		return pol, err
	}
	if err := applyFormOptionalInt64(r.FormValue("dns_provider_id"), &pol.DNSProviderID); err != nil {
		return pol, err
	}
	return pol, nil
}

func applyFormTriBool(raw string, dst **bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "on", "1":
		v := true
		*dst = &v
	case "false", "off", "0":
		v := false
		*dst = &v
	}
}

func applyFormOptionalInt(raw string, dst **int) error {
	t := strings.TrimSpace(raw)
	if t == "" {
		return nil
	}
	v, err := strconv.Atoi(t)
	if err != nil {
		return err
	}
	*dst = &v
	return nil
}

func applyFormOptionalInt64(raw string, dst **int64) error {
	t := strings.TrimSpace(raw)
	if t == "" || t == "0" {
		return nil
	}
	v, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		return err
	}
	*dst = &v
	return nil
}

func (s *Server) handleUIDKIMRotationReset(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	if _, err := s.dir.DeleteDKIMRotationPolicy(dd.Name); err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.rotationSaveFailed", err))
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_dkim_rotation.reset", logging.Fields{"domain": dd.Name})
	s.dkimPanel(w, r, dd, okNotice("dkim.rotationResetOK"))
}

func (s *Server) handleUIDKIMRotate(w http.ResponseWriter, r *http.Request) {
	s.handleUIDKIMReconcile(w, r, true)
}

func (s *Server) handleUIDKIMCheckRotation(w http.ResponseWriter, r *http.Request) {
	s.handleUIDKIMReconcile(w, r, false)
}

func (s *Server) handleUIDKIMReconcile(w http.ResponseWriter, r *http.Request, forceStage bool) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	out, err := s.dkimRotationEngine().ReconcileDomain(ctx, dd.Name, forceStage)
	if err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.rotationFailed", err))
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_dkim_rotation.trigger", logging.Fields{
		"domain": dd.Name, "force_stage": forceStage, "staged": out.StagedSelector, "promoted": out.PromotedSelect,
	})
	notice := noticeForDKIMOutcome(out)
	data := map[string]any{"Domain": dd, "CSRF": csrfCookieValue(r), "DKIMNotice": notice}
	maps.Copy(data, s.dkimData(dd.Name))
	s.render(w, r, "dkim-panel", data)
}

func noticeForDKIMOutcome(out dkimrotate.ReconcileOutcome) panelNotice {
	switch {
	case out.PromotedSelect != "":
		return okNotice("dkim.rotationPromoted")
	case out.StagedSelector != "":
		return okNotice("dkim.rotationStaged")
	case len(out.RetiredSelects) > 0:
		return okNotice("dkim.rotationRetiredMsg")
	default:
		return okNotice("dkim.rotationChecked")
	}
}

func (s *Server) handleUIDKIMRetireSelector(w http.ResponseWriter, r *http.Request) {
	dd, ok := s.dkimDomainWrite(w, r)
	if !ok {
		return
	}
	selector := strings.TrimSpace(r.PathValue("selector"))
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.dkimRotationEngine().RetireSelectorNow(ctx, dd.Name, selector); err != nil {
		s.dkimPanel(w, r, dd, s.failNotice("dkim.retireFailed", err))
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_dkim_rotation.retire", logging.Fields{"domain": dd.Name, "selector": selector})
	s.dkimPanel(w, r, dd, okNotice("dkim.retireOK"))
}
