package admin

import (
	"encoding/json"
	"net/http"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type unsubscribeSettingsPatch struct {
	Enabled           *bool `json:"enabled"`
	AllowOneClickHTTP *bool `json:"allow_one_click_http"`
	AllowMailto       *bool `json:"allow_mailto"`
	RequireDKIM       *bool `json:"require_dkim"`
	HTTPTimeoutSec    *int  `json:"http_timeout_sec"`
	MaxScanMessages   *int  `json:"max_scan_messages"`
	AllowInternalHTTP *bool `json:"allow_internal_http"`
}

func (s *Server) effectiveUnsubscribeSettings() (directory.UnsubscribeSettings, error) {
	st, found, err := s.dir.GetUnsubscribeSettings()
	if err != nil {
		return directory.UnsubscribeSettings{}, err
	}
	if !found {
		return directory.DefaultUnsubscribeSettings(), nil
	}
	return st, nil
}

func mergeUnsubscribePatch(cur directory.UnsubscribeSettings, p unsubscribeSettingsPatch) directory.UnsubscribeSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.AllowOneClickHTTP = orKeep(p.AllowOneClickHTTP, cur.AllowOneClickHTTP)
	next.AllowMailto = orKeep(p.AllowMailto, cur.AllowMailto)
	next.RequireDKIM = orKeep(p.RequireDKIM, cur.RequireDKIM)
	next.HTTPTimeoutSec = orKeep(p.HTTPTimeoutSec, cur.HTTPTimeoutSec)
	next.MaxScanMessages = orKeep(p.MaxScanMessages, cur.MaxScanMessages)
	next.AllowInternalHTTP = orKeep(p.AllowInternalHTTP, cur.AllowInternalHTTP)
	return next
}

func (s *Server) handleGetUnsubscribeSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveUnsubscribeSettings()
	if err != nil {
		s.fail(w, "could not read unsubscribe settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetUnsubscribeSettings(w http.ResponseWriter, r *http.Request) {
	var in unsubscribeSettingsPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveUnsubscribeSettings()
	if err != nil {
		s.fail(w, "could not read unsubscribe settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeUnsubscribePatch(cur, in)
	if err := directory.ValidateUnsubscribeSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetUnsubscribeSettings(next); err != nil {
		s.fail(w, "could not save unsubscribe settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveUnsubscribeSettings()
	if err != nil {
		s.fail(w, "could not read unsubscribe settings", err, http.StatusInternalServerError)
		return
	}
	s.auditUnsubscribeChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) auditUnsubscribeChange(r *http.Request, actor string, st directory.UnsubscribeSettings) {
	s.auditSettingChangeReq(r, actor, "unsubscribe_settings", logging.Fields{
		"enabled":              st.Enabled,
		"allow_one_click_http": st.AllowOneClickHTTP,
		"allow_mailto":         st.AllowMailto,
		"require_dkim":         st.RequireDKIM,
		"http_timeout_sec":     st.HTTPTimeoutSec,
		"max_scan_messages":    st.MaxScanMessages,
		"allow_internal_http":  st.AllowInternalHTTP,
	})
}

func (s *Server) fillUnsubscribeSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetUnsubscribeSettings()
	if !s.noteRead(failed, "unsubscribeSettings", "what.unsubscribeSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultUnsubscribeSettings()
	}
	data["UnsubscribeSettings"] = st
}

func unsubscribeSettingsFromForm(r *http.Request) (directory.UnsubscribeSettings, bool) {
	st := directory.UnsubscribeSettings{
		Enabled:           r.PostFormValue("enabled") != "",
		AllowOneClickHTTP: r.PostFormValue("allow_one_click_http") != "",
		AllowMailto:       r.PostFormValue("allow_mailto") != "",
		RequireDKIM:       r.PostFormValue("require_dkim") != "",
		HTTPTimeoutSec:    formInt(r, "http_timeout_sec"),
		MaxScanMessages:   formInt(r, "max_scan_messages"),
		AllowInternalHTTP: r.PostFormValue("allow_internal_http") != "",
	}
	if err := directory.ValidateUnsubscribeSettings(st); err != nil {
		return directory.UnsubscribeSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveUnsubscribeSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := unsubscribeSettingsFromForm(r)
	if !valid {
		s.render(w, r, "unsubscribe-panel", s.limitsPageData(r, errorNotice("limits.unsubscribeInvalid")))
		return
	}
	if err := s.dir.SetUnsubscribeSettings(st); err != nil {
		s.render(w, r, "unsubscribe-panel", s.limitsPageData(r, s.failNotice("limits.unsubscribeFailed", err)))
		return
	}
	s.auditUnsubscribeChange(r, cl.Login, st)
	s.render(w, r, "unsubscribe-panel", s.limitsPageData(r, okNotice("limits.unsubscribeSaved")))
}
