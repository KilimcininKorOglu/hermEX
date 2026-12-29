package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

func (s *Server) handleGetArchivePolicyREST(w http.ResponseWriter, _ *http.Request) {
	cfg, err := s.dir.GetArchivePolicySettings()
	if err != nil {
		s.fail(w, "could not read archive policy settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetArchivePolicyREST(w http.ResponseWriter, r *http.Request) {
	var in directory.ArchivePolicySettings
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.dir.SetArchivePolicySettings(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cfg, err := s.dir.GetArchivePolicySettings()
	if err != nil {
		s.fail(w, "could not reload archive policy settings", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "archive_policy_settings", archivePolicyAuditFields(0, "", cfg))
	writeJSON(w, cfg)
}

func (s *Server) handleGetDomainArchivePolicyREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "domainID", "domain id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	all, ids := s.scopedReadDomains(cl.UserID)
	if !all && !ids[id] {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "could not read domain", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}
	override, hasOverride, err := s.dir.GetDomainArchivePolicy(dd.ID)
	if err != nil {
		s.fail(w, "could not read domain archive policy", err, http.StatusInternalServerError)
		return
	}
	effective := override
	if !hasOverride {
		effective, err = s.dir.GetArchivePolicySettings()
		if err != nil {
			s.fail(w, "could not read global archive policy", err, http.StatusInternalServerError)
			return
		}
	}
	writeJSON(w, map[string]any{
		"domain":       dd.Name,
		"domain_id":    dd.ID,
		"has_override": hasOverride,
		"override":     override,
		"effective":    effective,
	})
}

func (s *Server) handleSetDomainArchivePolicyREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "domainID", "domain id")
	if !ok {
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "could not read domain", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}
	var in directory.ArchivePolicySettings
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.dir.SetDomainArchivePolicy(dd.ID, in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, _, err := s.dir.GetDomainArchivePolicy(dd.ID)
	if err != nil {
		s.fail(w, "could not reload domain archive policy", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_archive_policy", archivePolicyAuditFields(dd.ID, dd.Name, saved))
	writeJSON(w, map[string]any{
		"domain":       dd.Name,
		"domain_id":    dd.ID,
		"has_override": true,
		"override":     saved,
		"effective":    saved,
	})
}

func (s *Server) handleDeleteDomainArchivePolicyREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "domainID", "domain id")
	if !ok {
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "could not read domain", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}
	deleted, err := s.dir.DeleteDomainArchivePolicy(dd.ID)
	if err != nil {
		s.fail(w, "could not clear domain archive policy", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_archive_policy_reset", logging.Fields{
		"domain_id": dd.ID, "domain": dd.Name, "removed": deleted,
	})
	writeJSON(w, map[string]any{"domain": dd.Name, "domain_id": dd.ID, "reset": true, "removed": deleted})
}

func (s *Server) handleUISaveArchivePolicySettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	cfg, err := parseArchivePolicyForm(r)
	notice := okNotice("archivePolicy.saved")
	if err != nil {
		notice = warnNotice("archivePolicy.failed")
	} else if sErr := s.dir.SetArchivePolicySettings(cfg); sErr != nil {
		notice = warnNotice("archivePolicy.failed")
	} else {
		s.auditSettingChangeReq(r, cl.Login, "archive_policy_settings", archivePolicyAuditFields(0, "", cfg))
	}
	s.renderAVQuarantinePage(w, r, cl, true, nil, notice)
}

func (s *Server) handleUISaveDomainArchivePolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	data := map[string]any{}
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		data["Error"] = "domains.invalidID"
		s.render(w, r, "user-status", data)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	switch {
	case err != nil:
		data["Error"] = s.notice(domainUnread, err)
	case !found:
		data["Error"] = "domains.noSuchDomain"
	default:
		s.saveDomainArchivePolicyForm(r, cl.Login, dd, data)
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) saveDomainArchivePolicyForm(r *http.Request, actor string, dd directory.DomainDetail, data map[string]any) {
	if r.PostFormValue("archive_mode") != "custom" {
		if _, err := s.dir.DeleteDomainArchivePolicy(dd.ID); err != nil {
			data["Error"] = s.notice("domainDetail.archiveFailed", err)
			return
		}
		data["Saved"] = true
		s.auditSettingChangeReq(r, actor, "domain_archive_policy_reset", logging.Fields{"domain_id": dd.ID, "domain": dd.Name})
		return
	}
	cfg, err := parseArchivePolicyForm(r)
	if err != nil {
		data["Error"] = "domainDetail.archiveFailed"
		return
	}
	if err := s.dir.SetDomainArchivePolicy(dd.ID, cfg); err != nil {
		data["Error"] = s.notice("domainDetail.archiveFailed", err)
		return
	}
	data["Saved"] = true
	s.auditSettingChangeReq(r, actor, "domain_archive_policy", archivePolicyAuditFields(dd.ID, dd.Name, cfg))
}

func parseArchivePolicyForm(r *http.Request) (directory.ArchivePolicySettings, error) {
	ratio, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_ratio")))
	if err != nil {
		return directory.ArchivePolicySettings{}, fmt.Errorf("invalid max_ratio")
	}
	maxMiB, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("max_uncompressed_mib")), 10, 64)
	if err != nil || maxMiB <= 0 {
		return directory.ArchivePolicySettings{}, fmt.Errorf("invalid max_uncompressed_mib")
	}
	entries, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_entries")))
	if err != nil {
		return directory.ArchivePolicySettings{}, fmt.Errorf("invalid max_entries")
	}
	depth, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_depth")))
	if err != nil {
		return directory.ArchivePolicySettings{}, fmt.Errorf("invalid max_depth")
	}
	return directory.ArchivePolicySettings{
		Enabled:               r.PostFormValue("enabled") == "on",
		EncryptedAction:       strings.TrimSpace(r.PostFormValue("encrypted_action")),
		BombAction:            strings.TrimSpace(r.PostFormValue("bomb_action")),
		MaxRatio:              ratio,
		MaxUncompressedBytes:  maxMiB * 1024 * 1024,
		MaxEntries:            entries,
		MaxDepth:              depth,
		ExemptOfficeEncrypted: r.PostFormValue("exempt_office_encrypted") == "on",
	}, nil
}

func archivePolicyAuditFields(domainID int64, domain string, cfg directory.ArchivePolicySettings) logging.Fields {
	f := logging.Fields{
		"enabled":                 cfg.Enabled,
		"encrypted_action":        cfg.EncryptedAction,
		"bomb_action":             cfg.BombAction,
		"max_ratio":               cfg.MaxRatio,
		"max_uncompressed_bytes":  cfg.MaxUncompressedBytes,
		"max_entries":             cfg.MaxEntries,
		"max_depth":               cfg.MaxDepth,
		"exempt_office_encrypted": cfg.ExemptOfficeEncrypted,
	}
	if domainID > 0 {
		f["domain_id"] = domainID
		f["domain"] = domain
	}
	return f
}
