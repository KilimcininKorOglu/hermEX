package ews

import (
	"context"
	"time"

	"hermex/internal/federation"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
)

// FederationCalendarReader adapts CalendarFreeBusy and mailbox working hours for
// internal/federation without introducing an import cycle.
func FederationCalendarReader(st *objectstore.Store, start, end time.Time, detailed bool) ([]federation.Event, *federation.WorkingHours, error) {
	events, err := CalendarFreeBusy(st, start, end, detailed)
	if err != nil {
		return nil, nil, err
	}
	out := make([]federation.Event, 0, len(events))
	for _, ev := range events {
		item := federation.Event{
			StartTime: ev.StartTime,
			EndTime:   ev.EndTime,
			BusyType:  ev.BusyType,
			Status:    ev.Status,
		}
		if ev.Details != nil {
			item.Subject = ev.Details.Subject
			item.Location = ev.Details.Location
			item.IsPrivate = ev.Details.IsPrivate
		}
		out = append(out, item)
	}
	wh, found, wErr := st.GetWorkHours()
	if wErr != nil || !found {
		wh = oxcfg.DefaultWorkHours()
	}
	days := make([]int, 0, len(wh.WorkDays))
	for _, d := range wh.WorkDays {
		days = append(days, int(d))
	}
	if len(days) == 0 {
		days = []int{1, 2, 3, 4, 5}
	}
	tz := wh.TimeZone.Name
	if tz == "" {
		tz = "UTC"
	}
	return out, &federation.WorkingHours{
		Timezone:    tz,
		StartMinute: wh.StartMinute,
		EndMinute:   wh.EndMinute,
		WorkDays:    days,
	}, nil
}

func (s *Server) federatedFreeBusyForTarget(caller, email string, windowStart, windowEnd time.Time, intervalMin int, fallbackCode string) freeBusyResponse {
	if s.Federation == nil {
		return errorFreeBusy(fallbackCode)
	}
	res := s.Federation.QueryOutbound(context.Background(), federation.QueryRequest{
		Caller:   caller,
		Target:   email,
		Start:    windowStart,
		End:      windowEnd,
		Protocol: "ews",
	})
	if !res.Allowed {
		return errorFreeBusy(fallbackCode)
	}
	events := convertFederatedEvents(res.Events, res.DetailLevel)
	viewType := "FreeBusy"
	if res.DetailLevel == federation.DetailLimitedDetails {
		viewType = "Detailed"
	}
	var bridgeWH *podbridgeWorkHoursAlias
	if res.WorkingHours != nil {
		bridgeWH = &podbridgeWorkHoursAlias{
			Timezone:    res.WorkingHours.Timezone,
			StartMinute: res.WorkingHours.StartMinute,
			EndMinute:   res.WorkingHours.EndMinute,
			WorkDays:    res.WorkingHours.WorkDays,
		}
	}
	return freeBusyResponse{
		ResponseMessage: availResponseMessage{ResponseClass: "Success", ResponseCode: "NoError"},
		FreeBusyView: &freeBusyView{
			ViewType:       viewType,
			MergedFreeBusy: buildMergedFreeBusy(events, windowStart, windowEnd, intervalMin),
			Events:         &calendarEventArray{Events: events},
			WorkingHours:   buildEWSWorkingHoursFromFed(email, bridgeWH, windowStart),
		},
	}
}

type podbridgeWorkHoursAlias struct {
	Timezone    string
	StartMinute int
	EndMinute   int
	WorkDays    []int
}

func buildEWSWorkingHoursFromFed(email string, fb *podbridgeWorkHoursAlias, ref time.Time) *ewsWorkingHours {
	wh := oxcfg.DefaultWorkHours()
	tzName := ""
	if fb != nil {
		wh.StartMinute = fb.StartMinute
		wh.EndMinute = fb.EndMinute
		tzName = fb.Timezone
		wh.WorkDays = make([]time.Weekday, 0, len(fb.WorkDays))
		for i := range fb.WorkDays {
			wh.WorkDays = append(wh.WorkDays, time.Weekday(fb.WorkDays[i]))
		}
	}
	loc := resolveWorkingLocation(nil, email, tzName)
	wh.TimeZone = oxcfg.BuildWorkHoursTimeZone(loc, loc.String(), ref.Year())
	return formatEWSWorkingHours(wh)
}

func convertFederatedEvents(in []federation.Event, detail string) []CalendarEvent {
	events := make([]CalendarEvent, 0, len(in))
	for _, ev := range in {
		ce := CalendarEvent{
			StartTime: ev.StartTime,
			EndTime:   ev.EndTime,
			BusyType:  ev.BusyType,
			Status:    ev.Status,
		}
		if detail == federation.DetailLimitedDetails && !ev.IsPrivate && (ev.Subject != "" || ev.Location != "") {
			ce.Details = &calendarEventDetails{
				Subject:   ev.Subject,
				Location:  ev.Location,
				IsPrivate: false,
			}
		}
		events = append(events, ce)
	}
	return events
}
