package webmailapi

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/oxcical"
	"hermex/internal/ssrfguard"
)

const (
	subFetchTimeout = 20 * time.Second
	subMaxRedirects = 5
)

type calendarSubDir interface {
	GetCalendarSharingSettings() (directory.CalendarSharingSettings, bool, error)
	CreateCalendarSubscription(sub directory.CalendarSubscription) (int64, error)
	ListCalendarSubscriptions(userEmail string, includeCache bool) ([]directory.CalendarSubscription, error)
	GetCalendarSubscription(id int64, userEmail string) (directory.CalendarSubscription, bool, error)
	UpdateCalendarSubscriptionConfig(id int64, userEmail, name, color string, enabled bool, refreshSec int) (bool, error)
	UpdateCalendarSubscriptionSync(id int64, u directory.CalendarSubscriptionSyncUpdate) error
	DeleteCalendarSubscription(id int64, userEmail string) (bool, error)
	ListDueCalendarSubscriptions(nowUnix int64, limit int) ([]directory.CalendarSubscription, error)
}

type subCreateReq struct {
	Name               string `json:"name"`
	URL                string `json:"url"`
	Color              string `json:"color"`
	RefreshIntervalSec int    `json:"refreshIntervalSec"`
}

type subUpdateReq struct {
	Name               string `json:"name"`
	Color              string `json:"color"`
	Enabled            *bool  `json:"enabled"`
	RefreshIntervalSec int    `json:"refreshIntervalSec"`
}

type subJSON struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	Color              string `json:"color"`
	Enabled            bool   `json:"enabled"`
	RefreshIntervalSec int    `json:"refreshIntervalSec"`
	LastSyncAt         int64  `json:"lastSyncAt"`
	NextSyncAt         int64  `json:"nextSyncAt"`
	LastStatus         string `json:"lastStatus"`
	LastError          string `json:"lastError"`
	EventCount         int    `json:"eventCount"`
}

func (s *Server) calSubDir() (calendarSubDir, bool) {
	if s == nil || s.accounts == nil {
		return nil, false
	}
	sd, ok := s.accounts.(calendarSubDir)
	return sd, ok
}

func (s *Server) handleListSubscriptions(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	sd, hasDir := s.calSubDir()
	if !hasDir {
		writeJSON(w, http.StatusOK, map[string]any{"subscriptions": []subJSON{}, "enabled": false})
		return
	}
	policy, err := loadCalendarSharingPolicy(sd)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "settings unavailable"})
		return
	}
	subs, err := sd.ListCalendarSubscriptions(c.Email, false)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "list failed"})
		return
	}
	out := make([]subJSON, 0, len(subs))
	for i := range subs {
		out = append(out, toSubJSON(subs[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"subscriptions": out,
		"enabled":       policy.SubscriptionsEnabled,
		"maxPerUser":    policy.SubscriptionMaxPerUser,
		"minRefreshSec": policy.SubscriptionMinRefreshSec,
	})
}

func (s *Server) handleCreateSubscription(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	sd, hasDir := s.calSubDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "subscriptions require SQL directory"})
		return
	}
	var in subCreateReq
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	policy, existing, status, msg := s.validateSubCreatePolicy(sd, c.Email, in)
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	normURL, err := directory.NormalizeSubscriptionURL(in.URL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if gErr := ssrfguard.ValidateURL(normURL, policy.SubscriptionAllowInternal); gErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": gErr.Error()})
		return
	}
	sub := buildNewSubscription(c.Email, in, normURL, policy, existing)
	id, err := sd.CreateCalendarSubscription(sub)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.syncOneSubscriptionByID(r.Context(), sd, id, c.Email, policy)
	stored, found, err := sd.GetCalendarSubscription(id, c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusCreated, subJSON{ID: id, Name: sub.Name, URL: normURL, Enabled: true})
		return
	}
	writeJSON(w, http.StatusCreated, toSubJSON(stored))
}

func (s *Server) validateSubCreatePolicy(sd calendarSubDir, email string, in subCreateReq) (directory.CalendarSharingSettings, []directory.CalendarSubscription, int, string) {
	policy, err := loadCalendarSharingPolicy(sd)
	if err != nil {
		return directory.CalendarSharingSettings{}, nil, http.StatusInternalServerError, "settings unavailable"
	}
	if !policy.SubscriptionsEnabled {
		return directory.CalendarSharingSettings{}, nil, http.StatusForbidden, "calendar subscriptions are disabled"
	}
	existing, err := sd.ListCalendarSubscriptions(email, false)
	if err != nil {
		return directory.CalendarSharingSettings{}, nil, http.StatusInternalServerError, "could not read subscriptions"
	}
	if len(existing) >= policy.SubscriptionMaxPerUser {
		return directory.CalendarSharingSettings{}, nil, http.StatusConflict, "subscription limit reached"
	}
	if strings.TrimSpace(in.Name) == "" {
		return directory.CalendarSharingSettings{}, nil, http.StatusBadRequest, "name is required"
	}
	return policy, existing, 0, ""
}

func buildNewSubscription(email string, in subCreateReq, normURL string, policy directory.CalendarSharingSettings, _ []directory.CalendarSubscription) directory.CalendarSubscription {
	refresh := in.RefreshIntervalSec
	if refresh <= 0 {
		refresh = policy.SubscriptionDefaultRefresh
	}
	if refresh < policy.SubscriptionMinRefreshSec {
		refresh = policy.SubscriptionMinRefreshSec
	}
	return directory.CalendarSubscription{
		UserEmail:          email,
		Name:               strings.TrimSpace(in.Name),
		URL:                normURL,
		Color:              in.Color,
		Enabled:            true,
		RefreshIntervalSec: refresh,
		NextSyncAt:         time.Now().Unix(),
		LastStatus:         "pending",
	}
}

func (s *Server) handleUpdateSubscription(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	sd, hasDir := s.calSubDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "subscriptions require SQL directory"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid subscription id"})
		return
	}
	var in subUpdateReq
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	existing, found, err := sd.GetCalendarSubscription(id, c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscription not found"})
		return
	}
	updated, ok := s.applySubConfigUpdate(sd, c.Email, existing, in)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "update failed"})
		return
	}
	writeJSON(w, http.StatusOK, toSubJSON(updated))
}

func (s *Server) applySubConfigUpdate(sd calendarSubDir, email string, existing directory.CalendarSubscription, in subUpdateReq) (directory.CalendarSubscription, bool) {
	policy, err := loadCalendarSharingPolicy(sd)
	if err != nil {
		return directory.CalendarSubscription{}, false
	}
	name, color, enabled, refresh := mergeSubConfigFields(existing, in, policy.SubscriptionMinRefreshSec)
	ok, err := sd.UpdateCalendarSubscriptionConfig(existing.ID, email, name, color, enabled, refresh)
	if err != nil || !ok {
		return directory.CalendarSubscription{}, false
	}
	after, found, err := sd.GetCalendarSubscription(existing.ID, email)
	if err != nil || !found {
		return directory.CalendarSubscription{}, false
	}
	return after, true
}

func mergeSubConfigFields(existing directory.CalendarSubscription, in subUpdateReq, minRefresh int) (name, color string, enabled bool, refresh int) {
	name = nonEmptyVal(in.Name, existing.Name)
	color = nonEmptyVal(in.Color, existing.Color)
	enabled = existing.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	refresh = existing.RefreshIntervalSec
	if in.RefreshIntervalSec > 0 {
		refresh = in.RefreshIntervalSec
	}
	if refresh < minRefresh {
		refresh = minRefresh
	}
	return name, color, enabled, refresh
}

func (s *Server) handleDeleteSubscription(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	sd, hasDir := s.calSubDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "subscriptions require SQL directory"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid subscription id"})
		return
	}
	deleted, err := sd.DeleteCalendarSubscription(id, c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "delete failed"})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscription not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSyncSubscription(w http.ResponseWriter, r *http.Request) {
	c, sd, id, ok := s.requireSubSessionAndID(w, r)
	if !ok {
		return
	}
	policy, err := loadCalendarSharingPolicy(sd)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "settings unavailable"})
		return
	}
	if !policy.SubscriptionsEnabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "calendar subscriptions are disabled"})
		return
	}
	sub, found, err := sd.GetCalendarSubscription(id, c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscription not found"})
		return
	}
	s.syncSubscription(r.Context(), sd, sub, policy)
	updated, found, err := sd.GetCalendarSubscription(id, c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "reload failed"})
		return
	}
	writeJSON(w, http.StatusOK, toSubJSON(updated))
}

func (s *Server) requireSubSessionAndID(w http.ResponseWriter, r *http.Request) (sessionClaims, calendarSubDir, int64, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, nil, 0, false
	}
	sd, hasDir := s.calSubDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "subscriptions require SQL directory"})
		return sessionClaims{}, nil, 0, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid subscription id"})
		return sessionClaims{}, nil, 0, false
	}
	return c, sd, id, true
}

func (s *Server) syncOneSubscriptionByID(ctx context.Context, sd calendarSubDir, id int64, email string, policy directory.CalendarSharingSettings) {
	sub, found, err := sd.GetCalendarSubscription(id, email)
	if err != nil || !found {
		return
	}
	s.syncSubscription(ctx, sd, sub, policy)
}

// RunCalendarSubscriptionSync polls enabled due subscriptions and stops cleanly when ctx closes.
func (s *Server) RunCalendarSubscriptionSync(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	s.pollDueSubscriptions(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.pollDueSubscriptions(ctx)
		}
	}
}

func (s *Server) pollDueSubscriptions(ctx context.Context) {
	sd, hasDir := s.calSubDir()
	if !hasDir {
		return
	}
	policy, err := loadCalendarSharingPolicy(sd)
	if err != nil || !policy.SubscriptionsEnabled {
		return
	}
	due, err := sd.ListDueCalendarSubscriptions(time.Now().Unix(), 25)
	if err != nil {
		logError("calsub-due-list", err, nil)
		return
	}
	for i := range due {
		if ctx.Err() != nil {
			return
		}
		s.syncSubscription(ctx, sd, due[i], policy)
	}
}

func (s *Server) syncSubscription(ctx context.Context, sd calendarSubDir, sub directory.CalendarSubscription, policy directory.CalendarSharingSettings) {
	allowInternal := policy.SubscriptionAllowInternal || s.pushAllowInternal
	upd := fetchCalendarSubscription(ctx, sub, policy, allowInternal)
	if err := sd.UpdateCalendarSubscriptionSync(sub.ID, upd); err != nil {
		logError("calsub-save-sync", err, logging.Fields{"id": sub.ID})
	}
}

func fetchCalendarSubscription(ctx context.Context, sub directory.CalendarSubscription, policy directory.CalendarSharingSettings, allowInternal bool) directory.CalendarSubscriptionSyncUpdate {
	now := time.Now().Unix()
	client := newSubscriptionHTTPClient(allowInternal)
	req, err := buildSubscriptionRequest(ctx, sub, allowInternal)
	if err != nil {
		return syncErrorUpdate(sub, policy, now, err.Error())
	}
	// #nosec G704 -- client uses ssrfguard.GuardedDial and CheckRedirect ssrfguard.ValidateURL
	resp, err := client.Do(req)
	if err != nil {
		return syncErrorUpdate(sub, policy, now, err.Error())
	}
	defer func() {
		if cErr := resp.Body.Close(); cErr != nil {
			logError("calsub-close-resp", cErr, nil)
		}
	}()
	if resp.StatusCode == http.StatusNotModified {
		nextAt := computeNextSubSync(now, sub.RefreshIntervalSec, 0, policy)
		return directory.CalendarSubscriptionSyncUpdate{
			ETag:         nonEmptyVal(resp.Header.Get("ETag"), sub.ETag),
			LastModified: nonEmptyVal(resp.Header.Get("Last-Modified"), sub.LastModified),
			LastSyncAt:   now,
			NextSyncAt:   nextAt,
			LastStatus:   "not_modified",
			KeepCache:    true,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return syncErrorUpdate(sub, policy, now, fmt.Sprintf("HTTP %d", resp.StatusCode))
	}
	return parseAndStoreSubscriptionFeed(resp, sub, policy, now)
}

func buildSubscriptionRequest(ctx context.Context, sub directory.CalendarSubscription, allowInternal bool) (*http.Request, error) {
	if err := ssrfguard.ValidateURL(sub.URL, allowInternal); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sub.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/calendar, */*;q=0.1")
	if sub.ETag != "" {
		req.Header.Set("If-None-Match", sub.ETag)
	}
	if sub.LastModified != "" {
		req.Header.Set("If-Modified-Since", sub.LastModified)
	}
	return req, nil
}

func parseAndStoreSubscriptionFeed(resp *http.Response, sub directory.CalendarSubscription, policy directory.CalendarSharingSettings, now int64) directory.CalendarSubscriptionSyncUpdate {
	maxBytes := int64(policy.SubscriptionMaxBytes)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return syncErrorUpdate(sub, policy, now, "read error")
	}
	if int64(len(raw)) > maxBytes {
		return syncErrorUpdate(sub, policy, now, "feed exceeds configured max size")
	}
	stream, err := oxcical.ParseCalendarStream(raw)
	if err != nil {
		return syncErrorUpdate(sub, policy, now, "invalid iCalendar stream")
	}
	nextAt := computeNextSubSync(now, sub.RefreshIntervalSec, stream.Meta.RefreshIntervalSec, policy)
	return directory.CalendarSubscriptionSyncUpdate{
		ETag:         strings.TrimSpace(resp.Header.Get("ETag")),
		LastModified: strings.TrimSpace(resp.Header.Get("Last-Modified")),
		LastSyncAt:   now,
		NextSyncAt:   nextAt,
		LastStatus:   "ok",
		EventCount:   len(stream.Series),
		CachedICS:    raw,
	}
}

func newSubscriptionHTTPClient(allowInternal bool) *http.Client {
	return &http.Client{
		Timeout: subFetchTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= subMaxRedirects {
				return errors.New("too many redirects")
			}
			return ssrfguard.ValidateURL(req.URL.String(), allowInternal)
		},
		Transport: &http.Transport{
			DialContext:         ssrfguard.GuardedDial(allowInternal),
			TLSHandshakeTimeout: ssrfguard.DialTimeout,
			DisableKeepAlives:   true,
		},
	}
}

func syncErrorUpdate(sub directory.CalendarSubscription, policy directory.CalendarSharingSettings, now int64, msg string) directory.CalendarSubscriptionSyncUpdate {
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	return directory.CalendarSubscriptionSyncUpdate{
		ETag:         sub.ETag,
		LastModified: sub.LastModified,
		LastSyncAt:   now,
		NextSyncAt:   computeNextSubSync(now, sub.RefreshIntervalSec, 0, policy),
		LastStatus:   "error",
		LastError:    msg,
		KeepCache:    true,
	}
}

func computeNextSubSync(now int64, configuredSec, feedSec int, policy directory.CalendarSharingSettings) int64 {
	interval := min(max(max(configuredSec, feedSec), policy.SubscriptionMinRefreshSec), directory.MaxSubRefreshSec)
	jitter := subscriptionJitter(interval)
	return now + int64(interval) + jitter
}

func subscriptionJitter(intervalSec int) int64 {
	span := intervalSec / 10
	if span <= 0 {
		return 0
	}
	var buf [4]byte
	if n, err := rand.Read(buf[:]); err != nil || n != len(buf) {
		return 0
	}
	// #nosec G115 -- span is derived from bounded refresh interval (positive)
	val := int(binary.LittleEndian.Uint32(buf[:]) % uint32(span*2+1))
	return int64(val - span)
}

func loadCalendarSharingPolicy(sd calendarSubDir) (directory.CalendarSharingSettings, error) {
	s, _, err := sd.GetCalendarSharingSettings()
	if err != nil {
		return directory.DefaultCalendarSharingSettings(), err
	}
	return s, nil
}

func (s *Server) subscriptionEventsForUser(email string, start, end time.Time, windowed bool) []eventJSON {
	sd, hasDir := s.calSubDir()
	if !hasDir {
		return nil
	}
	policy, err := loadCalendarSharingPolicy(sd)
	if err != nil || !policy.SubscriptionsEnabled {
		return nil
	}
	subs, err := sd.ListCalendarSubscriptions(email, true)
	if err != nil {
		return nil
	}
	if !windowed {
		start = time.Now().AddDate(0, -3, 0)
		end = time.Now().AddDate(1, 0, 0)
	}
	var out []eventJSON
	for i := range subs {
		sub := subs[i]
		if !sub.Enabled || len(sub.CachedICS) == 0 {
			continue
		}
		out = append(out, expandSubscriptionToEvents(sub, start, end)...)
	}
	return out
}

func expandSubscriptionToEvents(sub directory.CalendarSubscription, start, end time.Time) []eventJSON {
	stream, err := oxcical.ParseCalendarStream(sub.CachedICS)
	if err != nil {
		return nil
	}
	occs := stream.ExpandInstances(start, end)
	out := make([]eventJSON, 0, len(occs))
	calID := "sub:" + strconv.FormatInt(sub.ID, 10)
	for i := range occs {
		occ := occs[i]
		out = append(out, eventJSON{
			UID:            "sub-" + strconv.FormatInt(sub.ID, 10) + "-" + occ.UID,
			CalendarID:     calID,
			Summary:        occ.Summary,
			Description:    occ.Description,
			Location:       occ.Location,
			Start:          occ.Start.UTC().Format(time.RFC3339),
			End:            occ.End.UTC().Format(time.RFC3339),
			AllDay:         occ.AllDay,
			BusyStatus:     subBusyIntPtr(occ.BusyStatus),
			ReadOnly:       true,
			SubscriptionID: sub.ID,
			Color:          sub.Color,
		})
	}
	return out
}

func subBusyIntPtr(label string) *int {
	v := 2
	switch label {
	case "free":
		v = 0
	case "tentative":
		v = 1
	case "oof":
		v = 3
	}
	return &v
}

func toSubJSON(sub directory.CalendarSubscription) subJSON {
	return subJSON{
		ID:                 sub.ID,
		Name:               sub.Name,
		URL:                sub.URL,
		Color:              sub.Color,
		Enabled:            sub.Enabled,
		RefreshIntervalSec: sub.RefreshIntervalSec,
		LastSyncAt:         sub.LastSyncAt,
		NextSyncAt:         sub.NextSyncAt,
		LastStatus:         sub.LastStatus,
		LastError:          sub.LastError,
		EventCount:         sub.EventCount,
	}
}

func nonEmptyVal(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}
