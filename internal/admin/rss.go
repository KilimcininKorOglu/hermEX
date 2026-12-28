package admin

import (
	"encoding/json"
	"net/http"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type rssSettingsPatch struct {
	Enabled           *bool `json:"enabled"`
	AllowInternalHTTP *bool `json:"allow_internal_http"`
	HTTPTimeoutSec    *int  `json:"http_timeout_sec"`
	MinRefreshSec     *int  `json:"min_refresh_sec"`
	DefaultRefreshSec *int  `json:"default_refresh_sec"`
	MaxFeedBytes      *int  `json:"max_feed_bytes"`
	MaxFeedsPerUser   *int  `json:"max_feeds_per_user"`
	MaxItemsPerFeed   *int  `json:"max_items_per_feed"`
}

func (s *Server) effectiveRSSSettings() (directory.RSSSettings, error) {
	st, found, err := s.dir.GetRSSSettings()
	if err != nil {
		return directory.RSSSettings{}, err
	}
	if !found {
		return directory.DefaultRSSSettings(), nil
	}
	return st, nil
}

func mergeRSSPatch(cur directory.RSSSettings, p rssSettingsPatch) directory.RSSSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.AllowInternalHTTP = orKeep(p.AllowInternalHTTP, cur.AllowInternalHTTP)
	next.HTTPTimeoutSec = orKeep(p.HTTPTimeoutSec, cur.HTTPTimeoutSec)
	next.MinRefreshSec = orKeep(p.MinRefreshSec, cur.MinRefreshSec)
	next.DefaultRefreshSec = orKeep(p.DefaultRefreshSec, cur.DefaultRefreshSec)
	next.MaxFeedBytes = orKeep(p.MaxFeedBytes, cur.MaxFeedBytes)
	next.MaxFeedsPerUser = orKeep(p.MaxFeedsPerUser, cur.MaxFeedsPerUser)
	next.MaxItemsPerFeed = orKeep(p.MaxItemsPerFeed, cur.MaxItemsPerFeed)
	return next
}

func (s *Server) handleGetRSSSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveRSSSettings()
	if err != nil {
		s.fail(w, "could not read RSS settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetRSSSettings(w http.ResponseWriter, r *http.Request) {
	var in rssSettingsPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveRSSSettings()
	if err != nil {
		s.fail(w, "could not read RSS settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeRSSPatch(cur, in)
	if err := directory.ValidateRSSSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetRSSSettings(next); err != nil {
		s.fail(w, "could not save RSS settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveRSSSettings()
	if err != nil {
		s.fail(w, "could not read RSS settings", err, http.StatusInternalServerError)
		return
	}
	s.auditRSSChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) auditRSSChange(r *http.Request, actor string, st directory.RSSSettings) {
	s.auditSettingChangeReq(r, actor, "rss_settings", logging.Fields{
		"enabled":             st.Enabled,
		"allow_internal_http": st.AllowInternalHTTP,
		"http_timeout_sec":    st.HTTPTimeoutSec,
		"min_refresh_sec":     st.MinRefreshSec,
		"default_refresh_sec": st.DefaultRefreshSec,
		"max_feed_bytes":      st.MaxFeedBytes,
		"max_feeds_per_user":  st.MaxFeedsPerUser,
		"max_items_per_feed":  st.MaxItemsPerFeed,
	})
}

func (s *Server) fillRSSSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetRSSSettings()
	if !s.noteRead(failed, "rssSettings", "what.rssSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultRSSSettings()
	}
	data["RSSSettings"] = st
}

func rssSettingsFromForm(r *http.Request) (directory.RSSSettings, bool) {
	st := directory.RSSSettings{
		Enabled:           r.PostFormValue("enabled") != "",
		AllowInternalHTTP: r.PostFormValue("allow_internal_http") != "",
		HTTPTimeoutSec:    formInt(r, "http_timeout_sec"),
		MinRefreshSec:     formInt(r, "min_refresh_sec"),
		DefaultRefreshSec: formInt(r, "default_refresh_sec"),
		MaxFeedBytes:      formInt(r, "max_feed_bytes"),
		MaxFeedsPerUser:   formInt(r, "max_feeds_per_user"),
		MaxItemsPerFeed:   formInt(r, "max_items_per_feed"),
	}
	if err := directory.ValidateRSSSettings(st); err != nil {
		return directory.RSSSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveRSSSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := rssSettingsFromForm(r)
	if !valid {
		s.render(w, r, "rss-panel", s.limitsPageData(r, errorNotice("limits.rssInvalid")))
		return
	}
	if err := s.dir.SetRSSSettings(st); err != nil {
		s.render(w, r, "rss-panel", s.limitsPageData(r, s.failNotice("limits.rssFailed", err)))
		return
	}
	s.auditRSSChange(r, cl.Login, st)
	s.render(w, r, "rss-panel", s.limitsPageData(r, okNotice("limits.rssSaved")))
}
