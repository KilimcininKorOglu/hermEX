package admin

import (
	"encoding/json"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type privacyProxyPatch struct {
	Enabled             *bool     `json:"enabled"`
	ProxyRemoteImages   *bool     `json:"proxy_remote_images"`
	BlockTrackers       *bool     `json:"block_trackers"`
	Block1x1AtFetch     *bool     `json:"block_1x1_at_fetch"`
	StripTrackingParams *bool     `json:"strip_tracking_params"`
	MaxImageBytes       *int      `json:"max_image_bytes"`
	HTTPTimeoutSec      *int      `json:"http_timeout_sec"`
	CacheTTLSec         *int      `json:"cache_ttl_sec"`
	AllowInternalHTTP   *bool     `json:"allow_internal_http"`
	CustomBlockDomains  *[]string `json:"custom_block_domains"`
	CustomAllowDomains  *[]string `json:"custom_allow_domains"`
}

func (s *Server) effectivePrivacyProxySettings() (directory.PrivacyProxySettings, error) {
	st, found, err := s.dir.GetPrivacyProxySettings()
	if err != nil {
		return directory.PrivacyProxySettings{}, err
	}
	if !found {
		return directory.DefaultPrivacyProxySettings(), nil
	}
	return st, nil
}

func mergePrivacyProxyPatch(cur directory.PrivacyProxySettings, p privacyProxyPatch) directory.PrivacyProxySettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.ProxyRemoteImages = orKeep(p.ProxyRemoteImages, cur.ProxyRemoteImages)
	next.BlockTrackers = orKeep(p.BlockTrackers, cur.BlockTrackers)
	next.Block1x1AtFetch = orKeep(p.Block1x1AtFetch, cur.Block1x1AtFetch)
	next.StripTrackingParams = orKeep(p.StripTrackingParams, cur.StripTrackingParams)
	next.MaxImageBytes = orKeep(p.MaxImageBytes, cur.MaxImageBytes)
	next.HTTPTimeoutSec = orKeep(p.HTTPTimeoutSec, cur.HTTPTimeoutSec)
	next.CacheTTLSec = orKeep(p.CacheTTLSec, cur.CacheTTLSec)
	next.AllowInternalHTTP = orKeep(p.AllowInternalHTTP, cur.AllowInternalHTTP)
	if p.CustomBlockDomains != nil {
		next.CustomBlockDomains = *p.CustomBlockDomains
	}
	if p.CustomAllowDomains != nil {
		next.CustomAllowDomains = *p.CustomAllowDomains
	}
	return next
}

func (s *Server) handleGetPrivacyProxySettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectivePrivacyProxySettings()
	if err != nil {
		s.fail(w, "could not read privacy proxy settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetPrivacyProxySettings(w http.ResponseWriter, r *http.Request) {
	var in privacyProxyPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectivePrivacyProxySettings()
	if err != nil {
		s.fail(w, "could not read privacy proxy settings", err, http.StatusInternalServerError)
		return
	}
	next := mergePrivacyProxyPatch(cur, in)
	if err := directory.ValidatePrivacyProxySettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetPrivacyProxySettings(next); err != nil {
		s.fail(w, "could not save privacy proxy settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectivePrivacyProxySettings()
	if err != nil {
		s.fail(w, "could not read privacy proxy settings", err, http.StatusInternalServerError)
		return
	}
	s.auditPrivacyProxyChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) auditPrivacyProxyChange(r *http.Request, actor string, st directory.PrivacyProxySettings) {
	s.auditSettingChangeReq(r, actor, "privacy_proxy_settings", logging.Fields{
		"enabled":               st.Enabled,
		"proxy_remote_images":   st.ProxyRemoteImages,
		"block_trackers":        st.BlockTrackers,
		"block_1x1_at_fetch":    st.Block1x1AtFetch,
		"strip_tracking_params": st.StripTrackingParams,
		"max_image_bytes":       st.MaxImageBytes,
		"http_timeout_sec":      st.HTTPTimeoutSec,
		"cache_ttl_sec":         st.CacheTTLSec,
		"allow_internal_http":   st.AllowInternalHTTP,
		"custom_block_count":    len(st.CustomBlockDomains),
		"custom_allow_count":    len(st.CustomAllowDomains),
	})
}

func (s *Server) fillPrivacyProxySettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetPrivacyProxySettings()
	if !s.noteRead(failed, "privacyProxySettings", "what.privacyProxySettings", err) {
		return
	}
	if !found {
		st = directory.DefaultPrivacyProxySettings()
	}
	data["PrivacyProxySettings"] = st
	data["PrivacyProxyMaxMB"] = max(1, st.MaxImageBytes>>20)
	data["PrivacyProxyBlockText"] = strings.Join(st.CustomBlockDomains, "\n")
	data["PrivacyProxyAllowText"] = strings.Join(st.CustomAllowDomains, "\n")
}

func splitDomainLines(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ','
	})
	out := make([]string, 0, len(parts))
	for i := range parts {
		if d := strings.TrimSpace(parts[i]); d != "" {
			out = append(out, d)
		}
	}
	return out
}

func privacyProxyFromForm(r *http.Request) (directory.PrivacyProxySettings, bool) {
	maxMB := formInt(r, "max_image_mb")
	if maxMB < 1 || !fitsInBytes(int64(maxMB), 20) {
		return directory.PrivacyProxySettings{}, false
	}
	st := directory.PrivacyProxySettings{
		Enabled:             r.PostFormValue("enabled") != "",
		ProxyRemoteImages:   r.PostFormValue("proxy_remote_images") != "",
		BlockTrackers:       r.PostFormValue("block_trackers") != "",
		Block1x1AtFetch:     r.PostFormValue("block_1x1_at_fetch") != "",
		StripTrackingParams: r.PostFormValue("strip_tracking_params") != "",
		MaxImageBytes:       maxMB << 20,
		HTTPTimeoutSec:      formInt(r, "http_timeout_sec"),
		CacheTTLSec:         formInt(r, "cache_ttl_sec"),
		AllowInternalHTTP:   r.PostFormValue("allow_internal_http") != "",
		CustomBlockDomains:  splitDomainLines(r.PostFormValue("custom_block_domains")),
		CustomAllowDomains:  splitDomainLines(r.PostFormValue("custom_allow_domains")),
	}
	if err := directory.ValidatePrivacyProxySettings(st); err != nil {
		return directory.PrivacyProxySettings{}, false
	}
	return st, true
}

func (s *Server) handleUISavePrivacyProxySettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := privacyProxyFromForm(r)
	if !valid {
		s.render(w, r, "privacy-proxy-panel", s.limitsPageData(r, errorNotice("limits.privacyProxyInvalid")))
		return
	}
	if err := s.dir.SetPrivacyProxySettings(st); err != nil {
		s.render(w, r, "privacy-proxy-panel", s.limitsPageData(r, s.failNotice("limits.privacyProxyFailed", err)))
		return
	}
	s.auditPrivacyProxyChange(r, cl.Login, st)
	s.render(w, r, "privacy-proxy-panel", s.limitsPageData(r, okNotice("limits.privacyProxySaved")))
}
