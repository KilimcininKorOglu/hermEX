package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/geoip"
	"hermex/internal/logging"
)

// GeoIPUpdateStore is the optional directory capability backing automatic GeoIP
// MMDB download settings and per-pod status rows.
type GeoIPUpdateStore interface {
	GetGeoIPUpdateSettings() (directory.GeoIPUpdateSettings, bool, error)
	SetGeoIPUpdateSettings(s directory.GeoIPUpdateSettings) error
	UpsertGeoIPUpdateStatus(st directory.GeoIPUpdateStatus) error
	ListGeoIPUpdateStatuses() ([]directory.GeoIPUpdateStatus, error)
	GetSecurityCenterSettings() (directory.SecurityCenterSettings, bool, error)
	SetSecurityCenterSettings(s directory.SecurityCenterSettings) error
}

// SetGeoIPUpdateConfig installs the pod node ID and fallback data directory used
// by automatic GeoIP MMDB downloads.
func (s *Server) SetGeoIPUpdateConfig(nodeID int, dataDir string) {
	s.geoipNodeID = nodeID
	s.geoipDataDir = strings.TrimSpace(dataDir)
}

func (s *Server) geoipStore() (GeoIPUpdateStore, bool) {
	st, ok := s.dir.(GeoIPUpdateStore)
	return st, ok
}

type geoipUpdatePatch struct {
	Enabled          *bool   `json:"enabled"`
	SourceMode       *string `json:"source_mode"`
	EditionID        *string `json:"edition_id"`
	AccountID        *string `json:"account_id"`
	LicenseKey       *string `json:"license_key"`
	ClearLicenseKey  bool    `json:"clear_license_key"`
	CustomURL        *string `json:"custom_url"`
	ChecksumURL      *string `json:"checksum_url"`
	ExpectedSHA256   *string `json:"expected_sha256"`
	AllowInternalURL *bool   `json:"allow_internal_url"`
	IntervalHours    *int    `json:"interval_hours"`
}

func mergeGeoIPPatch(base directory.GeoIPUpdateSettings, req geoipUpdatePatch) directory.GeoIPUpdateSettings {
	base = mergeGeoIPStrings(base, req)
	if req.Enabled != nil {
		base.Enabled = *req.Enabled
	}
	if req.AllowInternalURL != nil {
		base.AllowInternalURL = *req.AllowInternalURL
	}
	if req.IntervalHours != nil {
		base.IntervalHours = *req.IntervalHours
	}
	if req.ClearLicenseKey {
		base.LicenseKey = ""
	} else if req.LicenseKey != nil && strings.TrimSpace(*req.LicenseKey) != "" {
		base.LicenseKey = strings.TrimSpace(*req.LicenseKey)
	}
	return base
}

func mergeGeoIPStrings(base directory.GeoIPUpdateSettings, req geoipUpdatePatch) directory.GeoIPUpdateSettings {
	if req.SourceMode != nil {
		base.SourceMode = *req.SourceMode
	}
	if req.EditionID != nil {
		base.EditionID = *req.EditionID
	}
	if req.AccountID != nil {
		base.AccountID = *req.AccountID
	}
	if req.CustomURL != nil {
		base.CustomURL = *req.CustomURL
	}
	if req.ChecksumURL != nil {
		base.ChecksumURL = *req.ChecksumURL
	}
	if req.ExpectedSHA256 != nil {
		base.ExpectedSHA256 = *req.ExpectedSHA256
	}
	return base
}

func (s *Server) handleGetGeoIPUpdate(w http.ResponseWriter, _ *http.Request) {
	st, ok := s.geoipStore()
	if !ok {
		http.Error(w, "geoip auto-update unsupported", http.StatusNotImplemented)
		return
	}
	cfg, found, err := st.GetGeoIPUpdateSettings()
	if err != nil {
		s.fail(w, "could not read geoip update settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultGeoIPUpdateSettings()
	}
	statuses, sErr := st.ListGeoIPUpdateStatuses()
	if sErr != nil {
		s.fail(w, "could not read geoip update statuses", sErr, http.StatusInternalServerError)
		return
	}
	if statuses == nil {
		statuses = []directory.GeoIPUpdateStatus{}
	}
	writeJSON(w, map[string]any{"settings": cfg, "pod_statuses": statuses})
}

func (s *Server) handleSetGeoIPUpdate(w http.ResponseWriter, r *http.Request) {
	st, ok := s.geoipStore()
	if !ok {
		http.Error(w, "geoip auto-update unsupported", http.StatusNotImplemented)
		return
	}
	var req geoipUpdatePatch
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cur, found, err := st.GetGeoIPUpdateSettings()
	if err != nil {
		s.fail(w, "could not read geoip update settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cur = directory.DefaultGeoIPUpdateSettings()
	}
	cfg := mergeGeoIPPatch(cur, req)
	if err := st.SetGeoIPUpdateSettings(cfg); err != nil {
		if errors.Is(err, directory.ErrInvalidGeoIPUpdateSettings) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "could not save geoip update settings", err, http.StatusInternalServerError)
		return
	}
	saved, _, gErr := st.GetGeoIPUpdateSettings()
	if gErr == nil {
		cfg = saved
	}
	s.auditSecurityCenterAction(r, "geoip_update_settings.update", "geoip_update", "global", geoipAuditFields(cfg))
	writeJSON(w, cfg)
}

func (s *Server) handleRunGeoIPUpdate(w http.ResponseWriter, r *http.Request) {
	res, err := s.RunGeoIPUpdate(r.Context(), time.Now().UTC(), true)
	if err != nil {
		if errors.Is(err, directory.ErrInvalidGeoIPUpdateSettings) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "geoip update failed", err, http.StatusBadGateway)
		return
	}
	s.auditSecurityCenterAction(r, "geoip_update.run", "geoip_update", "global", map[string]any{
		"node_id":     s.geoipNodeID,
		"target_path": res.TargetPath,
		"sha256":      res.SHA256,
		"size_bytes":  res.SizeBytes,
	})
	writeJSON(w, res)
}

func (s *Server) handleUISaveGeoIPUpdate(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, ok := s.geoipStore()
	if !ok {
		s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, errorNotice("secCenter.geoipSaveFailed")))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, errorNotice("secCenter.geoipSaveFailed")))
		return
	}
	cur, found, err := st.GetGeoIPUpdateSettings()
	if err != nil {
		s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, s.failNotice("secCenter.geoipSaveFailed", err)))
		return
	}
	if !found {
		cur = directory.DefaultGeoIPUpdateSettings()
	}
	cfg := applyGeoIPForm(cur, r)
	if err := st.SetGeoIPUpdateSettings(cfg); err != nil {
		s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, s.failNotice("secCenter.geoipSaveFailed", err)))
		return
	}
	s.auditSecurityCenterAction(r, "geoip_update_settings.update", "geoip_update", "global", geoipAuditFields(cfg))
	s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, okNotice("secCenter.geoipSaved")))
}

func applyGeoIPForm(cur directory.GeoIPUpdateSettings, r *http.Request) directory.GeoIPUpdateSettings {
	cur.Enabled = formCheck(r, "geoip_enabled")
	cur.SourceMode = strings.TrimSpace(r.PostFormValue("geoip_source_mode"))
	cur.EditionID = strings.TrimSpace(r.PostFormValue("geoip_edition_id"))
	cur.AccountID = strings.TrimSpace(r.PostFormValue("geoip_account_id"))
	if formCheck(r, "geoip_clear_license_key") {
		cur.LicenseKey = ""
	} else if lk := strings.TrimSpace(r.PostFormValue("geoip_license_key")); lk != "" {
		cur.LicenseKey = lk
	}
	cur.CustomURL = strings.TrimSpace(r.PostFormValue("geoip_custom_url"))
	cur.ChecksumURL = strings.TrimSpace(r.PostFormValue("geoip_checksum_url"))
	cur.ExpectedSHA256 = strings.TrimSpace(r.PostFormValue("geoip_expected_sha256"))
	cur.AllowInternalURL = formCheck(r, "geoip_allow_internal_url")
	cur.IntervalHours = formInt(r, "geoip_interval_hours")
	return cur
}

func (s *Server) handleUIRunGeoIPUpdate(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	res, err := s.RunGeoIPUpdate(r.Context(), time.Now().UTC(), true)
	if err != nil {
		s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, s.failNotice("secCenter.geoipUpdateFailed", err)))
		return
	}
	s.auditSecurityCenterAction(r, "geoip_update.run", "geoip_update", "global", map[string]any{
		"node_id": s.geoipNodeID, "target_path": res.TargetPath, "sha256": res.SHA256, "size_bytes": res.SizeBytes,
	})
	s.render(w, r, "security-center-panel", s.securityCenterPageData(r, cl, okNotice("secCenter.geoipUpdated")))
}

// RunGeoIPUpdate runs a per-pod MMDB download when force is true or when the
// configured interval has elapsed (or the local target file is missing).
func (s *Server) RunGeoIPUpdate(ctx context.Context, now time.Time, force bool) (geoip.UpdateResult, error) {
	st, ok := s.geoipStore()
	if !ok {
		return geoip.UpdateResult{}, nil
	}
	cfg, found, err := st.GetGeoIPUpdateSettings()
	if err != nil || !found {
		return geoip.UpdateResult{}, err
	}
	if !force && !cfg.Enabled {
		return geoip.UpdateResult{}, nil
	}
	targetPath, secCfg := s.resolveGeoIPTarget(st, cfg)
	prev := findPodGeoIPStatus(st, s.geoipNodeID)
	if !force && !shouldRunGeoIPUpdate(targetPath, cfg.IntervalHours, prev, now) {
		return geoip.UpdateResult{}, nil
	}
	res, uErr := geoip.Update(ctx, geoip.UpdateConfig{
		SourceMode:       cfg.SourceMode,
		EditionID:        cfg.EditionID,
		AccountID:        cfg.AccountID,
		LicenseKey:       cfg.LicenseKey,
		CustomURL:        cfg.CustomURL,
		ChecksumURL:      cfg.ChecksumURL,
		ExpectedSHA256:   cfg.ExpectedSHA256,
		AllowInternalURL: cfg.AllowInternalURL,
		TargetPath:       targetPath,
	})
	s.recordGeoIPUpdateOutcome(st, prev, targetPath, res, uErr, now)
	if uErr != nil {
		return geoip.UpdateResult{}, uErr
	}
	s.maybePersistGeoIPPath(st, secCfg, res.TargetPath)
	return res, nil
}

func (s *Server) resolveGeoIPTarget(st GeoIPUpdateStore, cfg directory.GeoIPUpdateSettings) (string, directory.SecurityCenterSettings) {
	secCfg, found, err := st.GetSecurityCenterSettings()
	if err != nil || !found {
		secCfg = directory.DefaultSecurityCenterSettings()
	}
	if p := strings.TrimSpace(secCfg.GeoIPMMDBPath); p != "" {
		return p, secCfg
	}
	return geoip.DefaultTargetPath(s.geoipDataDir, cfg.SourceMode, cfg.EditionID), secCfg
}

func findPodGeoIPStatus(st GeoIPUpdateStore, nodeID int) directory.GeoIPUpdateStatus {
	list, err := st.ListGeoIPUpdateStatuses()
	if err != nil {
		return directory.GeoIPUpdateStatus{NodeID: nodeID}
	}
	for i := range list {
		if list[i].NodeID == nodeID {
			return list[i]
		}
	}
	return directory.GeoIPUpdateStatus{NodeID: nodeID}
}

func shouldRunGeoIPUpdate(targetPath string, intervalHours int, prev directory.GeoIPUpdateStatus, now time.Time) bool {
	if _, err := os.Stat(targetPath); err != nil {
		return true
	}
	if prev.LastSuccessAt <= 0 {
		return true
	}
	due := time.Unix(prev.LastSuccessAt, 0).Add(time.Duration(max(intervalHours, 1)) * time.Hour)
	return !now.Before(due)
}

func (s *Server) recordGeoIPUpdateOutcome(st GeoIPUpdateStore, prev directory.GeoIPUpdateStatus, targetPath string, res geoip.UpdateResult, uErr error, now time.Time) {
	prev.NodeID = s.geoipNodeID
	prev.TargetPath = targetPath
	prev.LastAttemptAt = now.Unix()
	if uErr != nil {
		prev.LastError = uErr.Error()
		s.warnSecCenter("geoip.update_failed", logging.Fields{"node_id": s.geoipNodeID, "err": uErr.Error()})
	} else {
		prev.LastSuccessAt = res.UpdatedAt
		prev.LastSHA256 = res.SHA256
		prev.LastSizeBytes = res.SizeBytes
		prev.LastError = ""
	}
	if err := st.UpsertGeoIPUpdateStatus(prev); err != nil {
		s.warnSecCenter("geoip.status_save_failed", logging.Fields{"node_id": s.geoipNodeID, "err": err.Error()})
	}
}

func (s *Server) maybePersistGeoIPPath(st GeoIPUpdateStore, secCfg directory.SecurityCenterSettings, targetPath string) {
	if strings.TrimSpace(secCfg.GeoIPMMDBPath) != "" || strings.TrimSpace(targetPath) == "" {
		return
	}
	secCfg.GeoIPMMDBPath = targetPath
	if err := st.SetSecurityCenterSettings(secCfg); err != nil {
		s.warnSecCenter("geoip.path_persist_failed", logging.Fields{"path": targetPath, "err": err.Error()})
	}
}

func geoipAuditFields(cfg directory.GeoIPUpdateSettings) map[string]any {
	return map[string]any{
		"enabled":            cfg.Enabled,
		"source_mode":        cfg.SourceMode,
		"edition_id":         cfg.EditionID,
		"account_id":         cfg.AccountID,
		"has_license_key":    cfg.HasLicenseKey,
		"custom_url":         cfg.CustomURL,
		"checksum_url":       cfg.ChecksumURL,
		"expected_sha256":    cfg.ExpectedSHA256,
		"allow_internal_url": cfg.AllowInternalURL,
		"interval_hours":     cfg.IntervalHours,
	}
}
