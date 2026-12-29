package webmailapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/holidays"
)

type holidayDir interface {
	EffectiveHolidayPacksForUser(userEmail string) ([]directory.UserHolidayPack, error)
	GetHolidayPack(code string) (holidays.Pack, bool, error)
	ListHolidayPackEvents(code, startDate, endDate string) ([]holidays.Event, error)
	SetUserHolidaySubscription(userEmail, code string, enabled bool, color string) error
}

type holidayPackJSON struct {
	Code         string `json:"code"`
	Name         string `json:"name"`
	NativeName   string `json:"nativeName"`
	Timezone     string `json:"timezone"`
	Color        string `json:"color"`
	DefaultColor string `json:"defaultColor"`
	Source       string `json:"source"`
	Subscribed   bool   `json:"subscribed"`
	IsDefault    bool   `json:"isDefault"`
	HasOverride  bool   `json:"hasOverride"`
	EventCount   int    `json:"eventCount"`
	CalDAVPath   string `json:"caldavPath"`
	ICSURL       string `json:"icsUrl"`
}

type holidaySubReq struct {
	Code    string `json:"code"`
	Enabled bool   `json:"enabled"`
	Color   string `json:"color"`
}

func (s *Server) calHolidayDir() (holidayDir, bool) {
	if s == nil || s.accounts == nil {
		return nil, false
	}
	hd, ok := s.accounts.(holidayDir)
	return hd, ok
}

func (s *Server) handleListHolidayPacks(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	hd, hasDir := s.calHolidayDir()
	if !hasDir {
		writeJSON(w, http.StatusOK, map[string]any{"packs": []holidayPackJSON{}})
		return
	}
	packs, err := hd.EffectiveHolidayPacksForUser(c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load holiday packs"})
		return
	}
	out := make([]holidayPackJSON, 0, len(packs))
	for i := range packs {
		out = append(out, toHolidayPackJSON(c.Email, packs[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"packs": out})
}

func (s *Server) handleSetHolidaySubscription(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	hd, hasDir := s.calHolidayDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "holiday packs require SQL directory"})
		return
	}
	var in holidaySubReq
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	norm, err := holidays.NormalizeCode(in.Code)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid country code"})
		return
	}
	if err := hd.SetUserHolidaySubscription(c.Email, norm, in.Enabled, in.Color); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "holiday pack unavailable"})
		return
	}
	packs, err := hd.EffectiveHolidayPacksForUser(c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "reload failed"})
		return
	}
	for i := range packs {
		if packs[i].Code == norm {
			writeJSON(w, http.StatusOK, toHolidayPackJSON(c.Email, packs[i]))
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "holiday pack not found"})
}

func (s *Server) handleDownloadHolidayPackICS(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	hd, hasDir := s.calHolidayDir()
	if !hasDir {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "holiday packs require SQL directory"})
		return
	}
	code := r.PathValue("code")
	pack, found, err := hd.GetHolidayPack(code)
	if errors.Is(err, holidays.ErrInvalidCode) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid country code"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load holiday pack"})
		return
	}
	if !found || !pack.Enabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "holiday pack not found"})
		return
	}
	evs, err := hd.ListHolidayPackEvents(pack.Code, "", "")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load holiday events"})
		return
	}
	body := holidays.FormatICS(pack, evs)
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.ics"`, holidays.CollectionName(pack.Code)))
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// #nosec G705 -- iCalendar attachment download with nosniff
	if _, wErr := w.Write(body); wErr != nil {
		logError("holiday-ics-write", wErr, nil)
	}
}

func (s *Server) holidayEventsForUser(email string, start, end time.Time, windowed bool) []eventJSON {
	hd, hasDir := s.calHolidayDir()
	if !hasDir {
		return nil
	}
	packs, err := hd.EffectiveHolidayPacksForUser(email)
	if err != nil {
		return nil
	}
	startDay, endDay := holidayQueryWindow(start, end, windowed)
	var out []eventJSON
	for i := range packs {
		p := packs[i]
		if !p.Enabled || !p.Subscribed {
			continue
		}
		evs, eErr := hd.ListHolidayPackEvents(p.Code, startDay, endDay)
		if eErr != nil {
			continue
		}
		out = append(out, expandHolidayEvents(p, evs)...)
	}
	return out
}

func holidayQueryWindow(start, end time.Time, windowed bool) (string, string) {
	if !windowed {
		now := time.Now().UTC()
		return now.AddDate(0, -3, 0).Format("2006-01-02"), now.AddDate(1, 0, 0).Format("2006-01-02")
	}
	return start.UTC().AddDate(0, 0, -1).Format("2006-01-02"), end.UTC().AddDate(0, 0, 2).Format("2006-01-02")
}

func expandHolidayEvents(p directory.UserHolidayPack, evs []holidays.Event) []eventJSON {
	calID := "holiday:" + strings.ToLower(p.Code)
	free := 0
	out := make([]eventJSON, 0, len(evs))
	for i := range evs {
		ev := evs[i]
		st, err := holidays.ParseDate(ev.StartDate)
		if err != nil {
			continue
		}
		en, err := holidays.ParseDate(ev.EndDate)
		if err != nil || !en.After(st) {
			en = st.AddDate(0, 0, 1)
		}
		out = append(out, eventJSON{
			UID:         "holiday-" + strings.ToLower(p.Code) + "-" + ev.UID,
			CalendarID:  calID,
			Summary:     ev.Summary,
			Description: ev.Description,
			Start:       st.UTC().Format(time.RFC3339),
			End:         en.UTC().Format(time.RFC3339),
			AllDay:      true,
			BusyStatus:  &free,
			ReadOnly:    true,
			HolidayCode: p.Code,
			Color:       p.Color,
		})
	}
	return out
}

func toHolidayPackJSON(email string, p directory.UserHolidayPack) holidayPackJSON {
	code := strings.ToUpper(p.Code)
	return holidayPackJSON{
		Code:         code,
		Name:         p.Name,
		NativeName:   p.NativeName,
		Timezone:     p.Timezone,
		Color:        p.Color,
		DefaultColor: p.DefaultColor,
		Source:       p.Source,
		Subscribed:   p.Subscribed,
		IsDefault:    p.IsDefault,
		HasOverride:  p.HasUserSet,
		EventCount:   p.EventCount,
		CalDAVPath:   "/dav/calendars/" + email + "/" + holidays.CollectionName(code) + "/",
		ICSURL:       "/api/v1/calendar/holidays/packs/" + code + "/ics",
	}
}
