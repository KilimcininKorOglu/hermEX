package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type calendarSharingPatch struct {
	SubscriptionsEnabled       *bool   `json:"subscriptions_enabled"`
	SubscriptionMinRefreshSec  *int    `json:"subscription_min_refresh_sec"`
	SubscriptionDefaultRefresh *int    `json:"subscription_default_refresh_sec"`
	SubscriptionMaxBytes       *int    `json:"subscription_max_bytes"`
	SubscriptionMaxPerUser     *int    `json:"subscription_max_per_user"`
	SubscriptionAllowInternal  *bool   `json:"subscription_allow_internal"`
	PublicSharingEnabled       *bool   `json:"public_sharing_enabled"`
	PublicMaxDetailLevel       *string `json:"public_max_detail_level"`
	PublicMaxLinksPerUser      *int    `json:"public_max_links_per_user"`
}

func (s *Server) effectiveCalendarSharingSettings() (directory.CalendarSharingSettings, error) {
	st, found, err := s.dir.GetCalendarSharingSettings()
	if err != nil {
		return directory.CalendarSharingSettings{}, err
	}
	if !found {
		return directory.DefaultCalendarSharingSettings(), nil
	}
	return st, nil
}

func mergeCalendarSharingPatch(cur directory.CalendarSharingSettings, p calendarSharingPatch) directory.CalendarSharingSettings {
	next := cur
	next.SubscriptionsEnabled = orKeep(p.SubscriptionsEnabled, cur.SubscriptionsEnabled)
	next.SubscriptionMinRefreshSec = orKeep(p.SubscriptionMinRefreshSec, cur.SubscriptionMinRefreshSec)
	next.SubscriptionDefaultRefresh = orKeep(p.SubscriptionDefaultRefresh, cur.SubscriptionDefaultRefresh)
	next.SubscriptionMaxBytes = orKeep(p.SubscriptionMaxBytes, cur.SubscriptionMaxBytes)
	next.SubscriptionMaxPerUser = orKeep(p.SubscriptionMaxPerUser, cur.SubscriptionMaxPerUser)
	next.SubscriptionAllowInternal = orKeep(p.SubscriptionAllowInternal, cur.SubscriptionAllowInternal)
	next.PublicSharingEnabled = orKeep(p.PublicSharingEnabled, cur.PublicSharingEnabled)
	next.PublicMaxDetailLevel = strings.ToLower(strings.TrimSpace(orKeep(p.PublicMaxDetailLevel, cur.PublicMaxDetailLevel)))
	next.PublicMaxLinksPerUser = orKeep(p.PublicMaxLinksPerUser, cur.PublicMaxLinksPerUser)
	return next
}

func validateCalendarSharingPolicy(st directory.CalendarSharingSettings) error {
	if !directory.ValidCalendarDetailLevel(st.PublicMaxDetailLevel) {
		return fmt.Errorf("public_max_detail_level must be availability, limited, or full")
	}
	checks := []struct {
		name     string
		val      int
		min, max int
	}{
		{"subscription_min_refresh_sec", st.SubscriptionMinRefreshSec, 60, directory.MaxSubRefreshSec},
		{"subscription_default_refresh_sec", st.SubscriptionDefaultRefresh, st.SubscriptionMinRefreshSec, directory.MaxSubRefreshSec},
		{"subscription_max_bytes", st.SubscriptionMaxBytes, 4096, directory.MaxSubBytes},
		{"subscription_max_per_user", st.SubscriptionMaxPerUser, 0, 200},
		{"public_max_links_per_user", st.PublicMaxLinksPerUser, 0, 200},
	}
	for i := range checks {
		c := checks[i]
		if c.val < c.min || c.val > c.max {
			return fmt.Errorf("%s must be between %d and %d", c.name, c.min, c.max)
		}
	}
	return nil
}

func parsePositivePathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	return id, err == nil && id > 0
}

func parseAdminLimitQuery(r *http.Request) int {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return 200
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 200
	}
	if n > 1000 {
		return 1000
	}
	return n
}

func (s *Server) handleGetCalendarSharingSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveCalendarSharingSettings()
	if err != nil {
		s.fail(w, "could not read calendar sharing settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetCalendarSharingSettings(w http.ResponseWriter, r *http.Request) {
	var in calendarSharingPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveCalendarSharingSettings()
	if err != nil {
		s.fail(w, "could not read calendar sharing settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeCalendarSharingPatch(cur, in)
	if err := validateCalendarSharingPolicy(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetCalendarSharingSettings(next); err != nil {
		s.fail(w, "could not save calendar sharing settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveCalendarSharingSettings()
	if err != nil {
		s.fail(w, "could not read calendar sharing settings", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "calendar_sharing", logging.Fields{
		"subscriptions_enabled":   saved.SubscriptionsEnabled,
		"public_sharing_enabled":  saved.PublicSharingEnabled,
		"public_max_detail_level": saved.PublicMaxDetailLevel,
	})
	writeJSON(w, saved)
}

func (s *Server) handleAdminListCalendarSubscriptions(w http.ResponseWriter, r *http.Request) {
	subs, err := s.dir.AdminListCalendarSubscriptions(parseAdminLimitQuery(r))
	if err != nil {
		s.fail(w, "could not list calendar subscriptions", err, http.StatusInternalServerError)
		return
	}
	if subs == nil {
		subs = []directory.CalendarSubscription{}
	}
	writeJSON(w, map[string]any{"subscriptions": subs})
}

func (s *Server) handleAdminDeleteCalendarSubscription(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePositivePathID(r)
	if !ok {
		http.Error(w, "invalid subscription id", http.StatusBadRequest)
		return
	}
	deleted, err := s.dir.DeleteCalendarSubscription(id, "")
	if err != nil {
		s.fail(w, "could not delete calendar subscription", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "subscription not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "calendar_subscription_delete", logging.Fields{"id": id})
	writeJSON(w, map[string]any{"deleted": true, "id": id})
}

func (s *Server) handleAdminListCalendarPublicLinks(w http.ResponseWriter, r *http.Request) {
	links, err := s.dir.AdminListCalendarPublicLinks(parseAdminLimitQuery(r))
	if err != nil {
		s.fail(w, "could not list calendar public links", err, http.StatusInternalServerError)
		return
	}
	if links == nil {
		links = []directory.CalendarPublicLink{}
	}
	for i := range links {
		links[i].Token = ""
	}
	writeJSON(w, map[string]any{"links": links})
}

func (s *Server) handleAdminDeleteCalendarPublicLink(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePositivePathID(r)
	if !ok {
		http.Error(w, "invalid public link id", http.StatusBadRequest)
		return
	}
	deleted, err := s.dir.DeleteCalendarPublicLink(id, "")
	if err != nil {
		s.fail(w, "could not revoke calendar public link", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "public link not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "calendar_public_link_revoke", logging.Fields{"id": id})
	writeJSON(w, map[string]any{"deleted": true, "id": id})
}

func (s *Server) fillCalendarSharing(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetCalendarSharingSettings()
	if s.noteRead(failed, "calendarSharing", "what.calendarSharing", err) {
		if !found {
			st = directory.DefaultCalendarSharingSettings()
		}
		data["CalendarSharing"] = st
		data["CalendarSubMaxMB"] = st.SubscriptionMaxBytes >> 20
	}
	subs, subErr := s.dir.AdminListCalendarSubscriptions(100)
	if subErr == nil {
		data["CalendarSubscriptions"] = subs
	}
	links, linkErr := s.dir.AdminListCalendarPublicLinks(100)
	if linkErr == nil {
		for i := range links {
			links[i].Token = ""
		}
		data["CalendarPublicLinks"] = links
	}
}

func calendarSharingFromForm(r *http.Request) (directory.CalendarSharingSettings, bool) {
	maxMB := formInt(r, "subscription_max_mb")
	if maxMB < 1 || !fitsInBytes(int64(maxMB), 20) {
		return directory.CalendarSharingSettings{}, false
	}
	st := directory.CalendarSharingSettings{
		SubscriptionsEnabled:       r.PostFormValue("subscriptions_enabled") != "",
		SubscriptionMinRefreshSec:  formInt(r, "subscription_min_refresh_sec"),
		SubscriptionDefaultRefresh: formInt(r, "subscription_default_refresh_sec"),
		SubscriptionMaxBytes:       maxMB << 20,
		SubscriptionMaxPerUser:     formInt(r, "subscription_max_per_user"),
		SubscriptionAllowInternal:  r.PostFormValue("subscription_allow_internal") != "",
		PublicSharingEnabled:       r.PostFormValue("public_sharing_enabled") != "",
		PublicMaxDetailLevel:       strings.ToLower(strings.TrimSpace(r.PostFormValue("public_max_detail_level"))),
		PublicMaxLinksPerUser:      formInt(r, "public_max_links_per_user"),
	}
	if err := validateCalendarSharingPolicy(st); err != nil {
		return directory.CalendarSharingSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveCalendarSharing(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := calendarSharingFromForm(r)
	if !valid {
		s.render(w, r, "calendar-sharing-panel", s.limitsPageData(r, errorNotice("limits.calendarSharingInvalid")))
		return
	}
	if err := s.dir.SetCalendarSharingSettings(st); err != nil {
		s.render(w, r, "calendar-sharing-panel", s.limitsPageData(r, s.failNotice("limits.calendarSharingFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "calendar_sharing", logging.Fields{
		"subscriptions_enabled":   st.SubscriptionsEnabled,
		"public_sharing_enabled":  st.PublicSharingEnabled,
		"public_max_detail_level": st.PublicMaxDetailLevel,
	})
	s.render(w, r, "calendar-sharing-panel", s.limitsPageData(r, okNotice("limits.calendarSharingSaved")))
}

func (s *Server) handleUIDeleteCalendarSubscription(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, ok := parsePositivePathID(r)
	if !ok {
		s.render(w, r, "calendar-sharing-panel", s.limitsPageData(r, errorNotice("limits.calendarSubDeleteFailed")))
		return
	}
	deleted, err := s.dir.DeleteCalendarSubscription(id, "")
	if err != nil || !deleted {
		s.render(w, r, "calendar-sharing-panel", s.limitsPageData(r, errorNotice("limits.calendarSubDeleteFailed")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "calendar_subscription_delete", logging.Fields{"id": id})
	s.render(w, r, "calendar-sharing-panel", s.limitsPageData(r, okNotice("limits.calendarSubDeleted")))
}

func (s *Server) handleUIDeleteCalendarPublicLink(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, ok := parsePositivePathID(r)
	if !ok {
		s.render(w, r, "calendar-sharing-panel", s.limitsPageData(r, errorNotice("limits.calendarLinkRevokeFailed")))
		return
	}
	deleted, err := s.dir.DeleteCalendarPublicLink(id, "")
	if err != nil || !deleted {
		s.render(w, r, "calendar-sharing-panel", s.limitsPageData(r, errorNotice("limits.calendarLinkRevokeFailed")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "calendar_public_link_revoke", logging.Fields{"id": id})
	s.render(w, r, "calendar-sharing-panel", s.limitsPageData(r, okNotice("limits.calendarLinkRevoked")))
}
