package webmailapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/podbridge"
)

type calendarPublicDir interface {
	GetCalendarSharingSettings() (directory.CalendarSharingSettings, bool, error)
	CreateCalendarPublicLink(link directory.CalendarPublicLink) (directory.CalendarPublicLink, error)
	GetCalendarPublicLinkByID(id int64, userEmail string) (directory.CalendarPublicLink, bool, error)
	GetCalendarPublicLinkByToken(token string) (directory.CalendarPublicLink, bool, error)
	ListCalendarPublicLinks(userEmail string) ([]directory.CalendarPublicLink, error)
	UpdateCalendarPublicLink(id int64, userEmail, label, detailLevel string, enabled bool, expiresAt int64) (bool, error)
	RotateCalendarPublicLinkToken(id int64, userEmail string) (directory.CalendarPublicLink, bool, error)
	TouchCalendarPublicLink(id int64, atUnix int64) error
	DeleteCalendarPublicLink(id int64, userEmail string) (bool, error)
}

type publicLinkReq struct {
	CalendarID  string `json:"calendarId"`
	Label       string `json:"label"`
	DetailLevel string `json:"detailLevel"`
	Enabled     *bool  `json:"enabled"`
	ExpiresAt   int64  `json:"expiresAt"`
}

type publicLinkJSON struct {
	ID             int64  `json:"id"`
	CalendarID     string `json:"calendarId"`
	Label          string `json:"label"`
	Token          string `json:"token"`
	WebURL         string `json:"webUrl"`
	ICSURL         string `json:"icsUrl"`
	DetailLevel    string `json:"detailLevel"`
	Enabled        bool   `json:"enabled"`
	ExpiresAt      int64  `json:"expiresAt"`
	LastAccessedAt int64  `json:"lastAccessedAt"`
	AccessCount    int64  `json:"accessCount"`
	CreatedAt      int64  `json:"createdAt"`
}

func (s *Server) calPubDir() (calendarPublicDir, bool) {
	if s == nil || s.accounts == nil {
		return nil, false
	}
	pd, ok := s.accounts.(calendarPublicDir)
	return pd, ok
}

func (s *Server) handleListPublicLinks(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	pd, hasDir := s.calPubDir()
	if !hasDir {
		writeJSON(w, http.StatusOK, map[string]any{"links": []publicLinkJSON{}, "enabled": false})
		return
	}
	policy, err := loadPublicSharingPolicy(pd)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "settings unavailable"})
		return
	}
	links, err := pd.ListCalendarPublicLinks(c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "list failed"})
		return
	}
	out := make([]publicLinkJSON, 0, len(links))
	for i := range links {
		out = append(out, toPublicLinkJSON(links[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"links":          out,
		"enabled":        policy.PublicSharingEnabled,
		"maxDetailLevel": policy.PublicMaxDetailLevel,
		"maxLinks":       policy.PublicMaxLinksPerUser,
	})
}

func (s *Server) handleCreatePublicLink(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	pd, hasDir := s.calPubDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "public sharing requires SQL directory"})
		return
	}
	var in publicLinkReq
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	level, status, msg := s.validatePublicLinkCreate(pd, c.Email, in)
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	created, err := pd.CreateCalendarPublicLink(directory.CalendarPublicLink{
		UserEmail:   c.Email,
		CalendarID:  nonEmptyVal(in.CalendarID, "calendar"),
		Label:       strings.TrimSpace(in.Label),
		DetailLevel: level,
		Enabled:     true,
		ExpiresAt:   in.ExpiresAt,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, toPublicLinkJSON(created))
}

func (s *Server) validatePublicLinkCreate(pd calendarPublicDir, email string, in publicLinkReq) (string, int, string) {
	policy, err := loadPublicSharingPolicy(pd)
	if err != nil {
		return "", http.StatusInternalServerError, "settings unavailable"
	}
	if !policy.PublicSharingEnabled {
		return "", http.StatusForbidden, "public calendar sharing is disabled"
	}
	existing, err := pd.ListCalendarPublicLinks(email)
	if err != nil {
		return "", http.StatusInternalServerError, "list failed"
	}
	if len(existing) >= policy.PublicMaxLinksPerUser {
		return "", http.StatusConflict, "public link limit reached"
	}
	level := strings.ToLower(strings.TrimSpace(in.DetailLevel))
	if level == "" {
		level = directory.CalendarDetailLimited
	}
	if !directory.ValidCalendarDetailLevel(level) {
		return "", http.StatusBadRequest, "invalid detail level"
	}
	if directory.DetailLevelRank(level) > directory.DetailLevelRank(policy.PublicMaxDetailLevel) {
		return "", http.StatusForbidden, "detail level exceeds operator limit"
	}
	return level, 0, ""
}

func (s *Server) handleUpdatePublicLink(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	pd, hasDir := s.calPubDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "public sharing requires SQL directory"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid link id"})
		return
	}
	var in publicLinkReq
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	existing, found, err := pd.GetCalendarPublicLinkByID(id, c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "link not found"})
		return
	}
	updated, status, msg := applyPublicLinkUpdate(pd, c.Email, existing, in)
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	writeJSON(w, http.StatusOK, toPublicLinkJSON(updated))
}

func applyPublicLinkUpdate(pd calendarPublicDir, email string, existing directory.CalendarPublicLink, in publicLinkReq) (directory.CalendarPublicLink, int, string) {
	policy, err := loadPublicSharingPolicy(pd)
	if err != nil {
		return directory.CalendarPublicLink{}, http.StatusInternalServerError, "settings unavailable"
	}
	level, status, msg := validatePublicUpdateLevel(existing.DetailLevel, in.DetailLevel, policy.PublicMaxDetailLevel)
	if status != 0 {
		return directory.CalendarPublicLink{}, status, msg
	}
	enabled, label, expiresAt := mergePublicUpdateFields(existing, in)
	ok, err := pd.UpdateCalendarPublicLink(existing.ID, email, label, level, enabled, expiresAt)
	if err != nil || !ok {
		return directory.CalendarPublicLink{}, http.StatusNotFound, "link not found"
	}
	after, found, err := pd.GetCalendarPublicLinkByID(existing.ID, email)
	if err != nil || !found {
		return directory.CalendarPublicLink{}, http.StatusNotFound, "link not found"
	}
	return after, 0, ""
}

func validatePublicUpdateLevel(current, requested, maxAllowed string) (string, int, string) {
	level := current
	if strings.TrimSpace(requested) != "" {
		level = strings.ToLower(strings.TrimSpace(requested))
	}
	if !directory.ValidCalendarDetailLevel(level) {
		return "", http.StatusBadRequest, "invalid detail level"
	}
	if directory.DetailLevelRank(level) > directory.DetailLevelRank(maxAllowed) {
		return "", http.StatusForbidden, "detail level exceeds operator limit"
	}
	return level, 0, ""
}

func mergePublicUpdateFields(existing directory.CalendarPublicLink, in publicLinkReq) (bool, string, int64) {
	enabled := existing.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	label := nonEmptyVal(in.Label, existing.Label)
	expiresAt := existing.ExpiresAt
	if in.ExpiresAt >= 0 {
		expiresAt = in.ExpiresAt
	}
	return enabled, label, expiresAt
}

func (s *Server) handleRotatePublicLink(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	pd, hasDir := s.calPubDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "public sharing requires SQL directory"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid link id"})
		return
	}
	rotated, found, err := pd.RotateCalendarPublicLinkToken(id, c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rotate failed"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "link not found"})
		return
	}
	writeJSON(w, http.StatusOK, toPublicLinkJSON(rotated))
}

func (s *Server) handleDeletePublicLink(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	pd, hasDir := s.calPubDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "public sharing requires SQL directory"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid link id"})
		return
	}
	deleted, err := pd.DeleteCalendarPublicLink(id, c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "delete failed"})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "link not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleGetPublicCalendarJSON(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	start, end := publicCalendarWindow(r)
	link, effLevel, err := s.authorizePublicToken(token)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "calendar link not found or expired"})
		return
	}
	resp, err := s.fetchPublicCalendarData(r.Context(), link, effLevel, start, end)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "calendar unavailable"})
		return
	}
	w.Header().Set("Cache-Control", "private, max-age=60")
	writeJSON(w, http.StatusOK, map[string]any{
		"label":        link.Label,
		"calendarName": resp.CalendarName,
		"timezone":     resp.Timezone,
		"detailLevel":  effLevel,
		"icsUrl":       "/cal/public/" + link.Token + ".ics",
		"events":       toPublicCalendarEventsJSON(resp.Events),
	})
}

type publicCalendarEventJSON struct {
	UID         string `json:"uid,omitempty"`
	Subject     string `json:"subject,omitempty"`
	Location    string `json:"location,omitempty"`
	Description string `json:"description,omitempty"`
	Start       string `json:"start"`
	End         string `json:"end"`
	AllDay      bool   `json:"allDay"`
	BusyStatus  string `json:"busyStatus"`
	IsPrivate   bool   `json:"isPrivate,omitempty"`
	IsRecurring bool   `json:"isRecurring,omitempty"`
}

func toPublicCalendarEventsJSON(events []podbridge.PublicCalendarEvent) []publicCalendarEventJSON {
	out := make([]publicCalendarEventJSON, 0, len(events))
	for i := range events {
		ev := events[i]
		out = append(out, publicCalendarEventJSON{
			UID:         ev.UID,
			Subject:     ev.Subject,
			Location:    ev.Location,
			Description: ev.Description,
			Start:       ev.Start,
			End:         ev.End,
			AllDay:      ev.AllDay,
			BusyStatus:  ev.BusyStatus,
			IsPrivate:   ev.IsPrivate,
			IsRecurring: ev.IsRecurring,
		})
	}
	return out
}

func (s *Server) handleGetPublicCalendarICS(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	token = strings.TrimSuffix(token, ".ics")
	start, end := publicCalendarWindow(r)
	link, effLevel, err := s.authorizePublicToken(token)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	resp, err := s.fetchPublicCalendarData(r.Context(), link, effLevel, start, end)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	sum := sha256.Sum256(resp.RawICS)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, max-age=60")
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="`+safeICSFilename(resp.CalendarName, "public")+`"`)
	w.WriteHeader(http.StatusOK)
	if n, err := w.Write(resp.RawICS); err != nil && n == 0 {
		logError("public-cal-ics-write", err, nil)
	}
}

func (s *Server) handlePublicCalendarWebOrICS(w http.ResponseWriter, r *http.Request) {
	file := strings.TrimSpace(r.PathValue("file"))
	if tok, ok := strings.CutSuffix(file, ".ics"); ok {
		r.SetPathValue("token", tok)
		s.handleGetPublicCalendarICS(w, r)
		return
	}
	if s.dist != nil {
		s.dist.ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) authorizePublicToken(token string) (directory.CalendarPublicLink, string, error) {
	pd, policy, err := s.requirePublicSharingActive(token)
	if err != nil {
		return directory.CalendarPublicLink{}, "", err
	}
	link, found, err := pd.GetCalendarPublicLinkByToken(token)
	if err != nil || !found || !link.Enabled {
		return directory.CalendarPublicLink{}, "", errors.New("not found")
	}
	now := time.Now().Unix()
	if link.ExpiresAt > 0 && now >= link.ExpiresAt {
		return directory.CalendarPublicLink{}, "", errors.New("expired")
	}
	if tErr := pd.TouchCalendarPublicLink(link.ID, now); tErr != nil {
		logError("public-cal-touch", tErr, nil)
	}
	return link, clampEffectiveDetailLevel(link.DetailLevel, policy.PublicMaxDetailLevel), nil
}

func (s *Server) requirePublicSharingActive(token string) (calendarPublicDir, directory.CalendarSharingSettings, error) {
	pd, hasDir := s.calPubDir()
	if !hasDir || token == "" {
		return nil, directory.CalendarSharingSettings{}, errors.New("unavailable")
	}
	policy, err := loadPublicSharingPolicy(pd)
	if err != nil || !policy.PublicSharingEnabled {
		return nil, directory.CalendarSharingSettings{}, errors.New("disabled")
	}
	return pd, policy, nil
}

func (s *Server) fetchPublicCalendarData(ctx context.Context, link directory.CalendarPublicLink, effLevel string, start, end time.Time) (podbridge.PublicCalendarResp, error) {
	req := podbridge.PublicCalendarReq{
		User:        link.UserEmail,
		CalendarID:  link.CalendarID,
		DetailLevel: effLevel,
		Start:       start,
		End:         end,
	}
	if nodeID, remote := s.remoteUserNode(link.UserEmail); remote {
		return s.Bridge.FetchRemotePublicCalendar(ctx, nodeID, req)
	}
	targetPath, ok := s.accounts.Resolve(link.UserEmail)
	if !ok {
		return podbridge.PublicCalendarResp{}, errors.New("user not found")
	}
	st, ok := openOtherMailbox(targetPath, "public-cal-open", link.UserEmail)
	if !ok {
		return podbridge.PublicCalendarResp{}, errors.New("store unavailable")
	}
	defer closeStore(st)

	tzName := ""
	if loc := directory.UserZone(s.accounts, link.UserEmail); loc != nil {
		tzName = loc.String()
	}
	return podbridge.BuildPublicCalendar(st, req, tzName)
}

func clampEffectiveDetailLevel(linkLevel, maxLevel string) string {
	if directory.DetailLevelRank(linkLevel) > directory.DetailLevelRank(maxLevel) {
		return maxLevel
	}
	if !directory.ValidCalendarDetailLevel(linkLevel) {
		return directory.CalendarDetailAvailability
	}
	return linkLevel
}

func publicCalendarWindow(r *http.Request) (time.Time, time.Time) {
	q := r.URL.Query()
	start, errS := time.Parse(time.RFC3339, q.Get("start"))
	end, errE := time.Parse(time.RFC3339, q.Get("end"))
	if errS == nil && errE == nil && start.Before(end) && end.Sub(start) <= 366*24*time.Hour {
		return start, end
	}
	now := time.Now().UTC()
	return now.AddDate(0, -1, 0), now.AddDate(0, 6, 0)
}

func loadPublicSharingPolicy(pd calendarPublicDir) (directory.CalendarSharingSettings, error) {
	s, _, err := pd.GetCalendarSharingSettings()
	if err != nil {
		return directory.DefaultCalendarSharingSettings(), err
	}
	return s, nil
}

func toPublicLinkJSON(l directory.CalendarPublicLink) publicLinkJSON {
	return publicLinkJSON{
		ID:             l.ID,
		CalendarID:     l.CalendarID,
		Label:          l.Label,
		Token:          l.Token,
		WebURL:         "/cal/public/" + l.Token,
		ICSURL:         "/cal/public/" + l.Token + ".ics",
		DetailLevel:    l.DetailLevel,
		Enabled:        l.Enabled,
		ExpiresAt:      l.ExpiresAt,
		LastAccessedAt: l.LastAccessedAt,
		AccessCount:    l.AccessCount,
		CreatedAt:      l.CreatedAt,
	}
}
