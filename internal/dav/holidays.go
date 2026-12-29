package dav

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/holidays"
	"hermex/internal/oxcical"
	"hermex/internal/serve"
)

const (
	holidayAllowMethods    = "OPTIONS, PROPFIND, REPORT, GET, HEAD"
	holidaySyncTokenPrefix = "hermex:holiday:"
	needPrivilegesXML      = `<?xml version="1.0" encoding="utf-8"?><D:error xmlns:D="DAV:"><D:need-privileges/></D:error>`
)

type holidayDirectory interface {
	EffectiveHolidayPacksForUser(userEmail string) ([]directory.UserHolidayPack, error)
	ListHolidayPackEvents(code, startDate, endDate string) ([]holidays.Event, error)
}

func (s *Server) holidayDir() (holidayDirectory, bool) {
	if s == nil || s.accounts == nil {
		return nil, false
	}
	hd, ok := s.accounts.(holidayDirectory)
	return hd, ok
}

func isHolidayPath(dp davPath) (string, bool) {
	if dp.kind != kindCalendar && dp.kind != kindCalObject {
		return "", false
	}
	return holidays.ParseCollection(dp.collection)
}

func (s *Server) appendHolidayCalendarCollections(out []msResponse, caller, user string) ([]msResponse, error) {
	if !strings.EqualFold(caller, user) {
		return out, nil
	}
	hd, ok := s.holidayDir()
	if !ok {
		return out, nil
	}
	packs, err := hd.EffectiveHolidayPacksForUser(user)
	if err != nil {
		return nil, err
	}
	for i := range packs {
		p := packs[i]
		if !p.Enabled || !p.Subscribed {
			continue
		}
		out = append(out, holidayCollectionResponse(user, p))
	}
	return out, nil
}

func holidayCollectionResponse(user string, p directory.UserHolidayPack) msResponse {
	coll := holidays.CollectionName(p.Code)
	prop := msProp{
		ResourceType:           calendarResourceType(),
		DisplayName:            p.Name,
		GetCTag:                fmt.Sprintf(`"holiday-%s-%d"`, strings.ToLower(p.Code), p.Version),
		SyncToken:              holidaySyncToken(p.Version),
		SupportedCalComp:       eventComponentSet(),
		SupportedReportSet:     calendarReportSet(),
		Owner:                  &href{Href: principalPath(user)},
		CurrentUserPrivSet:     readOnlyPrivilegeSet(),
		PrincipalCollectionSet: principalCollectionHref(),
		CalendarTimezoneID:     p.Timezone,
	}
	return msResponse{
		Href:     calendarPathColl(user, coll),
		Propstat: []msPropstat{{Prop: prop, Status: statusOK}},
	}
}

func holidaySyncToken(ver uint64) string {
	return holidaySyncTokenPrefix + strconv.FormatUint(ver, 10)
}

func parseHolidaySyncToken(tok string) uint64 {
	raw, ok := strings.CutPrefix(strings.TrimSpace(tok), holidaySyncTokenPrefix)
	if !ok {
		return 0
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func holidayETag(ver uint64, uid string) string {
	if uid == "" {
		return fmt.Sprintf(`"holiday-v%d"`, ver)
	}
	return fmt.Sprintf(`"holiday-v%d-%s"`, ver, strings.ReplaceAll(uid, `"`, ""))
}

func (s *Server) handleHolidayRequest(w http.ResponseWriter, r *http.Request, caller string, dp davPath, code string) {
	if r.Method == "OPTIONS" {
		s.handleHolidayOptions(w)
		return
	}
	if !strings.EqualFold(caller, dp.user) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if isMutatingHolidayMethod(r.Method) {
		writeHolidayReadOnlyError(w)
		return
	}
	hd, ok := s.holidayDir()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	pack, found, err := findActiveHolidayPack(hd, caller, code)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	events, err := hd.ListHolidayPackEvents(pack.Code, "", "")
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	s.dispatchHolidayMethod(w, r, caller, dp, pack, events)
}

func findActiveHolidayPack(hd holidayDirectory, user, code string) (directory.UserHolidayPack, bool, error) {
	packs, err := hd.EffectiveHolidayPacksForUser(user)
	if err != nil {
		return directory.UserHolidayPack{}, false, err
	}
	for i := range packs {
		if strings.EqualFold(packs[i].Code, code) && packs[i].Enabled && packs[i].Subscribed {
			return packs[i], true, nil
		}
	}
	return directory.UserHolidayPack{}, false, nil
}

func (s *Server) handleHolidayOptions(w http.ResponseWriter) {
	w.Header().Set("DAV", "1, 3, addressbook, calendar-access, calendar-auto-schedule, extended-mkcol, access-control, calendar-availability, calendar-managed-attachments, calendar-proxy")
	w.Header().Set("Allow", holidayAllowMethods)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) dispatchHolidayMethod(w http.ResponseWriter, r *http.Request, user string, dp davPath, pack directory.UserHolidayPack, events []holidays.Event) {
	switch r.Method {
	case "PROPFIND":
		s.handleHolidayPropfind(w, r, user, dp, pack, events)
	case http.MethodGet, http.MethodHead:
		s.handleHolidayGet(w, r, dp, pack, events)
	case "REPORT":
		s.handleHolidayReport(w, r, user, dp, pack, events)
	default:
		writeHolidayReadOnlyError(w)
	}
}

func isMutatingHolidayMethod(method string) bool {
	switch method {
	case "OPTIONS", "PROPFIND", "REPORT", http.MethodGet, http.MethodHead:
		return false
	default:
		return true
	}
}

func writeHolidayReadOnlyError(w http.ResponseWriter) {
	w.Header().Set("Allow", holidayAllowMethods)
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	if _, err := w.Write([]byte(needPrivilegesXML)); err != nil {
		return
	}
}

func (s *Server) handleHolidayPropfind(w http.ResponseWriter, r *http.Request, user string, dp davPath, pack directory.UserHolidayPack, events []holidays.Event) {
	if dp.kind == kindCalObject {
		ev, ok := findHolidayEventByName(events, dp.object)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		coll := holidays.CollectionName(pack.Code)
		s.writeMultistatus(w, &multistatus{Responses: []msResponse{holidayObjectMetaResp(user, coll, pack.Version, ev)}})
		return
	}
	rs := []msResponse{holidayCollectionResponse(user, pack)}
	if r.Header.Get("Depth") != "0" {
		coll := holidays.CollectionName(pack.Code)
		for i := range events {
			rs = append(rs, holidayObjectMetaResp(user, coll, pack.Version, events[i]))
		}
	}
	s.applyCalendarTimezoneFallback(rs, user)
	s.writeMultistatus(w, &multistatus{Responses: rs})
}

func holidayObjectMetaResp(user, coll string, ver uint64, ev holidays.Event) msResponse {
	return msResponse{
		Href: calObjectPathColl(user, coll, holidays.ObjectName(ev)),
		Propstat: []msPropstat{{
			Prop: msProp{
				GetETag:        holidayETag(ver, ev.UID),
				GetContentType: "text/calendar; charset=utf-8",
			},
			Status: statusOK,
		}},
	}
}

func (s *Server) handleHolidayGet(w http.ResponseWriter, r *http.Request, dp davPath, pack directory.UserHolidayPack, events []holidays.Event) {
	if dp.kind == kindCalendar {
		body := holidays.FormatICS(pack.Pack, events)
		s.writeHolidayICSResponse(w, r, holidayETag(pack.Version, ""), body)
		return
	}
	ev, ok := findHolidayEventByName(events, dp.object)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	body := holidays.FormatSingleEventICS(pack.Pack, ev)
	s.writeHolidayICSResponse(w, r, holidayETag(pack.Version, ev.UID), body)
}

func (s *Server) writeHolidayICSResponse(w http.ResponseWriter, r *http.Request, tag string, body []byte) {
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("ETag", tag)
	w.Header().Set("Cache-Control", "private, max-age=300")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	s.writeBody(w, body)
}

func (s *Server) handleHolidayReport(w http.ResponseWriter, r *http.Request, user string, dp davPath, pack directory.UserHolidayPack, events []holidays.Event) {
	body, err := serve.ReadBody(r.Body, s.vcardLimit())
	if err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return
	}
	var req reportReq
	if err := xml.Unmarshal(body, &req); err != nil {
		http.Error(w, "malformed report", http.StatusBadRequest)
		return
	}
	zone := holidayReportZone(pack.Timezone)
	omitTZ := omitStandardTimezones(r)
	switch req.XMLName.Local {
	case "calendar-multiget":
		s.reportHolidayMultiget(w, pack, events, req.Hrefs, req.CalData, omitTZ)
	case "calendar-query":
		s.reportHolidayQuery(w, user, pack, events, req.Filter, req.CalData, omitTZ, zone)
	case "sync-collection":
		s.reportHolidaySync(w, user, pack, events, parseHolidaySyncToken(req.SyncToken), omitTZ)
	case "free-busy-query":
		s.writeEmptyFreeBusy(w, dp.collection, req.TimeRange)
	default:
		http.Error(w, "unsupported report", http.StatusForbidden)
	}
}

func holidayReportZone(tz string) *time.Location {
	if loc := oxcical.ZoneByID(tz); loc != nil {
		return loc
	}
	return time.UTC
}

func (s *Server) reportHolidayMultiget(w http.ResponseWriter, pack directory.UserHolidayPack, events []holidays.Event, hrefs []string, cd *calDataReq, omitTZ bool) {
	ms := &multistatus{}
	for _, h := range hrefs {
		name := path.Base(strings.TrimRight(h, "/"))
		if !validObjectName(name) {
			ms.Responses = append(ms.Responses, msResponse{Href: h, Status: statusNotFound})
			continue
		}
		ev, ok := findHolidayEventByName(events, name)
		if !ok {
			ms.Responses = append(ms.Responses, msResponse{Href: h, Status: statusNotFound})
			continue
		}
		data := string(holidays.FormatSingleEventICS(pack.Pack, ev))
		ms.Responses = append(ms.Responses, msResponse{
			Href: h,
			Propstat: []msPropstat{{
				Prop:   msProp{GetETag: holidayETag(pack.Version, ev.UID), CalendarData: shapeCalData(cd, data, omitTZ)},
				Status: statusOK,
			}},
		})
	}
	s.writeMultistatus(w, ms)
}

func (s *Server) reportHolidayQuery(w http.ResponseWriter, user string, pack directory.UserHolidayPack, events []holidays.Event, filt *filter, cd *calDataReq, omitTZ bool, zone *time.Location) {
	ms := &multistatus{}
	coll := holidays.CollectionName(pack.Code)
	for i := range events {
		ev := events[i]
		data := string(holidays.FormatSingleEventICS(pack.Pack, ev))
		if !calendarMatchesWithZone(filt, data, zone) {
			continue
		}
		href := calObjectPathColl(user, coll, holidays.ObjectName(ev))
		ms.Responses = append(ms.Responses, msResponse{
			Href: href,
			Propstat: []msPropstat{{
				Prop:   msProp{GetETag: holidayETag(pack.Version, ev.UID), CalendarData: shapeCalData(cd, data, omitTZ)},
				Status: statusOK,
			}},
		})
	}
	s.writeMultistatus(w, ms)
}

func (s *Server) reportHolidaySync(w http.ResponseWriter, user string, pack directory.UserHolidayPack, events []holidays.Event, since uint64, omitTZ bool) {
	ms := &multistatus{SyncToken: holidaySyncToken(pack.Version)}
	if since < pack.Version {
		coll := holidays.CollectionName(pack.Code)
		for i := range events {
			ev := events[i]
			data := string(holidays.FormatSingleEventICS(pack.Pack, ev))
			ms.Responses = append(ms.Responses, msResponse{
				Href: calObjectPathColl(user, coll, holidays.ObjectName(ev)),
				Propstat: []msPropstat{{
					Prop:   msProp{GetETag: holidayETag(pack.Version, ev.UID), CalendarData: shapeCalData(nil, data, omitTZ)},
					Status: statusOK,
				}},
			})
		}
	}
	s.writeMultistatus(w, ms)
}

func (s *Server) writeEmptyFreeBusy(w http.ResponseWriter, _ string, tr *timeRange) {
	start, end, ok := timeRangeBounds(tr)
	if !ok {
		http.Error(w, "free-busy-query needs a valid time-range", http.StatusBadRequest)
		return
	}
	body := fmt.Sprintf("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//Public Holidays//EN\r\nBEGIN:VFREEBUSY\r\nDTSTART:%s\r\nDTEND:%s\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
		start.UTC().Format("20060102T150405Z"), end.UTC().Format("20060102T150405Z"))
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	s.writeBody(w, []byte(body))
}

func timeRangeBounds(tr *timeRange) (time.Time, time.Time, bool) {
	if tr == nil {
		return time.Time{}, time.Time{}, false
	}
	start, okS := parseFilterTime(tr.Start)
	end, okE := parseFilterTime(tr.End)
	return start, end, okS && okE && end.After(start)
}

func findHolidayEventByName(events []holidays.Event, name string) (holidays.Event, bool) {
	if !validObjectName(name) {
		return holidays.Event{}, false
	}
	for i := range events {
		if holidays.ObjectName(events[i]) == name {
			return events[i], true
		}
	}
	return holidays.Event{}, false
}
