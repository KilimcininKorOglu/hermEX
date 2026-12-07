package podbridge

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
)

func (h *Handler) handlePublicCalendar(w http.ResponseWriter, r *http.Request) {
	var req PublicCalendarReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, req.User)
	if !ok {
		http.Error(w, "mailbox not found", http.StatusNotFound)
		return
	}
	defer h.closeLogged(st, "podbridge.publiccalendar.close", req.User)
	var resp PublicCalendarResp
	var err error
	if h.cfg.PublicCalendar != nil {
		resp, err = h.cfg.PublicCalendar(st, req)
	} else {
		resp, err = BuildPublicCalendar(st, req, h.lookupUserTZ(req.User))
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONResp(w, resp)
}

// BuildPublicCalendar reads one user calendar folder and renders filtered guest
// events plus an RFC 5545 iCalendar feed honoring detailLevel and privacy masks.
func BuildPublicCalendar(st *objectstore.Store, req PublicCalendarReq, fallbackTZ string) (PublicCalendarResp, error) {
	fid, calName, err := resolvePublicCalendarFolder(st, req.CalendarID)
	if err != nil {
		return PublicCalendarResp{}, err
	}
	level := normalizePublicDetailLevel(req.DetailLevel)
	tzName := publicCalendarTimezone(st, fallbackTZ)
	objs, err := st.ListFolderObjects(fid)
	if err != nil {
		return PublicCalendarResp{}, err
	}
	events, icsBlobs := collectPublicEvents(st, objs, req.Start, req.End, level)
	rawICS, err := oxcical.ExportCalendar(calName, icsBlobs)
	if err != nil {
		return PublicCalendarResp{}, err
	}
	return PublicCalendarResp{
		CalendarName: calName,
		Timezone:     tzName,
		Events:       events,
		RawICS:       rawICS,
	}, nil
}

func resolvePublicCalendarFolder(st *objectstore.Store, rawID string) (int64, string, error) {
	trim := strings.TrimSpace(rawID)
	if trim == "" || strings.EqualFold(trim, "primary") || strings.EqualFold(trim, "calendar") {
		name := folderDisplayNameOrDefault(st, int64(mapi.PrivateFIDCalendar), "Calendar")
		return int64(mapi.PrivateFIDCalendar), name, nil
	}
	fid, err := strconv.ParseInt(trim, 10, 64)
	if err != nil || fid <= 0 {
		return 0, "", fmt.Errorf("invalid calendar id %q", rawID)
	}
	info, ok, err := st.FolderInfoByID(fid)
	if err != nil {
		return 0, "", err
	}
	if !ok {
		return 0, "", errors.New("calendar folder not found")
	}
	if fid != int64(mapi.PrivateFIDCalendar) && !isAppointmentFolder(st, fid) {
		return 0, "", errors.New("folder is not a calendar")
	}
	return fid, nonEmptyStr(info.DisplayName, "Calendar"), nil
}

func isAppointmentFolder(st *objectstore.Store, fid int64) bool {
	props, err := st.GetFolderProperties(fid, mapi.PrContainerClass)
	if err != nil {
		return false
	}
	val, ok := props.Get(mapi.PrContainerClass)
	if !ok {
		return false
	}
	cls, isStr := val.(string)
	return isStr && strings.EqualFold(strings.TrimSpace(cls), "IPF.Appointment")
}

func folderDisplayNameOrDefault(st *objectstore.Store, fid int64, fallback string) string {
	props, err := st.GetFolderProperties(fid, mapi.PrDisplayName)
	if err != nil {
		return fallback
	}
	if val, ok := props.Get(mapi.PrDisplayName); ok {
		if name, isStr := val.(string); isStr && strings.TrimSpace(name) != "" {
			return strings.TrimSpace(name)
		}
	}
	return fallback
}

func publicCalendarTimezone(st *objectstore.Store, fallbackTZ string) string {
	wh, found, err := st.GetWorkHours()
	if err == nil && found {
		if tz := resolveWorkHoursZone(wh.TimeZone.Name, ""); tz != "UTC" {
			return tz
		}
	}
	if strings.TrimSpace(fallbackTZ) != "" {
		return strings.TrimSpace(fallbackTZ)
	}
	return "UTC"
}

func normalizePublicDetailLevel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case directory.CalendarDetailAvailability:
		return directory.CalendarDetailAvailability
	case directory.CalendarDetailFull:
		return directory.CalendarDetailFull
	default:
		return directory.CalendarDetailLimited
	}
}

func collectPublicEvents(st *objectstore.Store, objs []objectstore.FolderObject, start, end time.Time, level string) ([]PublicCalendarEvent, [][]byte) {
	events := make([]PublicCalendarEvent, 0, len(objs))
	icsBlobs := make([][]byte, 0, len(objs))
	opt := oxcical.Options{Resolver: st.GetNamedPropIDs}
	for i := range objs {
		msg, err := st.OpenMessage(objs[i].ID)
		if err != nil {
			continue
		}
		raw, err := oxcical.Export(msg, opt)
		if err != nil {
			continue
		}
		isPriv := messageIsPrivate(msg)
		if sanitized, ok := oxcical.SanitizePublicICS(raw, level, isPriv); ok {
			icsBlobs = append(icsBlobs, sanitized)
		}
		stream, err := oxcical.ParseCalendarStream(raw)
		if err != nil {
			continue
		}
		for _, occ := range stream.ExpandInstances(start, end) {
			events = append(events, toPublicEvent(occ, level, isPriv || occ.IsPrivate))
		}
	}
	return events, icsBlobs
}

func messageIsPrivate(msg *oxcmail.Message) bool {
	if msg == nil {
		return false
	}
	val, ok := msg.Props.Get(mapi.PrSensitivity)
	if !ok {
		return false
	}
	sens, isInt := val.(int32)
	return isInt && sens >= 2
}

func toPublicEvent(occ oxcical.StreamOccurrence, level string, isPriv bool) PublicCalendarEvent {
	ev := PublicCalendarEvent{
		UID:         occ.UID,
		Start:       occ.Start.UTC().Format(time.RFC3339),
		End:         occ.End.UTC().Format(time.RFC3339),
		AllDay:      occ.AllDay,
		BusyStatus:  occ.BusyStatus,
		IsPrivate:   isPriv,
		IsRecurring: occ.IsRecurring,
	}
	if isPriv || level == directory.CalendarDetailAvailability {
		return ev
	}
	ev.Subject = occ.Summary
	ev.Location = occ.Location
	if level == directory.CalendarDetailFull {
		ev.Description = occ.Description
	}
	return ev
}

func nonEmptyStr(s, fallback string) string {
	if strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return fallback
}
