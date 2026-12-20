package webmailapi

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/meeting"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
)

type seriesConflictsReq struct {
	Start       string   `json:"start"`
	End         string   `json:"end"`
	AllDay      bool     `json:"allDay"`
	Recurrence  string   `json:"recurrence"`
	Timezone    string   `json:"timezone"`
	ExDates     []string `json:"exDates"`
	Targets     []string `json:"targets"`
	HorizonDays int      `json:"horizonDays"`
	ExcludeUID  string   `json:"excludeUid"`
}

type seriesTargetConflictJSON struct {
	Target          string                `json:"target"`
	Status          string                `json:"status"`
	TotalChecked    int                   `json:"totalChecked"`
	AcceptedCount   int                   `json:"acceptedCount"`
	ConflictCount   int                   `json:"conflictCount"`
	ConflictPercent int                   `json:"conflictPercent"`
	Conflicts       []seriesConflictDatum `json:"conflicts"`
}

type seriesConflictDatum struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

type timezonePreviewReq struct {
	Start        string   `json:"start"`
	End          string   `json:"end"`
	AllDay       bool     `json:"allDay"`
	Recurrence   string   `json:"recurrence"`
	Timezone     string   `json:"timezone"`
	ExDates      []string `json:"exDates"`
	Participants []string `json:"participants"`
	HorizonDays  int      `json:"horizonDays"`
}

// handleSeriesConflicts analyzes a candidate recurring event against each
// requested room, equipment, or attendee calendar across the scan horizon,
// enforcing directory.MayReach and freeBusyPerms fail-closed.
func (s *Server) handleSeriesConflicts(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req seriesConflictsReq
	if err := decodeJSON(r, &req); err != nil || !validSeriesPreviewReq(req.Start, req.Recurrence) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	horizon := clampSeriesHorizon(req.HorizonDays)
	start, err := parsePreviewStart(req.Start, req.AllDay)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad start time"})
		return
	}
	ical := buildICal(eventJSON{
		UID:        "preview-" + randomHex(),
		Summary:    "Preview",
		Start:      req.Start,
		End:        req.End,
		AllDay:     req.AllDay,
		Recurrence: req.Recurrence,
		Timezone:   req.Timezone,
		ExDates:    req.ExDates,
	}, "", 0)
	targets := limitTargets(req.Targets)
	results := make([]seriesTargetConflictJSON, 0, len(targets))
	for i := range targets {
		results = append(results, s.checkSeriesTargetConflicts(c, targets[i], ical, req.ExcludeUID, start, horizon))
	}
	writeJSON(w, http.StatusOK, map[string]any{"horizonDays": horizon, "results": results})
}

func validSeriesPreviewReq(start, recurrence string) bool {
	if strings.TrimSpace(start) == "" {
		return false
	}
	return recurrence == "" || validRRule(recurrence)
}

func clampSeriesHorizon(days int) int {
	if days <= 0 {
		return int(objectstore.DefaultConflictHorizonDays)
	}
	if days > int(objectstore.MaxConflictHorizonDays) {
		return int(objectstore.MaxConflictHorizonDays)
	}
	return days
}

func parsePreviewStart(raw string, allDay bool) (time.Time, error) {
	if allDay && len(raw) >= 10 {
		return time.Parse("2006-01-02", raw[:10])
	}
	return time.Parse(time.RFC3339, raw)
}

func limitTargets(targets []string) []string {
	cleaned := cleanAddresses(targets)
	capN := maxFreeBusyTargets()
	if len(cleaned) > capN {
		return cleaned[:capN]
	}
	return cleaned
}

func (s *Server) checkSeriesTargetConflicts(c sessionClaims, target string, ical []byte, excludeUID string, start time.Time, horizon int) seriesTargetConflictJSON {
	out := seriesTargetConflictJSON{Target: target, Status: "ok", Conflicts: make([]seriesConflictDatum, 0)}
	targetPath, found := s.accounts.Resolve(target)
	if !found {
		out.Status = "not_found"
		return out
	}
	if reach, err := directory.MayReach(s.accounts, c.Email, target); err != nil || !reach {
		out.Status = "denied"
		return out
	}
	owner := strings.EqualFold(target, c.Email) || targetPath == c.Mailbox
	if nodeID, remote := s.remoteUserNode(target); remote {
		return s.checkRemoteSeriesConflicts(c, nodeID, target, ical, start, horizon, owner)
	}
	return s.checkLocalSeriesConflicts(c, target, targetPath, ical, excludeUID, start, horizon, owner)
}

func (s *Server) checkLocalSeriesConflicts(c sessionClaims, target, targetPath string, ical []byte, excludeUID string, start time.Time, horizon int, owner bool) seriesTargetConflictJSON {
	out := seriesTargetConflictJSON{Target: target, Status: "ok", Conflicts: make([]seriesConflictDatum, 0)}
	st, ok := openOtherMailbox(targetPath, "series-conflicts-open", target)
	if !ok {
		out.Status = "error"
		return out
	}
	defer closeStore(st)
	if !owner {
		allowed, status := checkLocalFreeBusyACL(st, c.Email, target)
		if !allowed {
			out.Status = status
			return out
		}
	}
	report, isSeries, err := meeting.AnalyzeSeriesConflicts(st, ical, excludeUID, start, horizon)
	if err != nil {
		out.Status = "error"
		return out
	}
	if !isSeries {
		return out
	}
	return seriesReportToJSON(target, report)
}

func (s *Server) checkRemoteSeriesConflicts(c sessionClaims, nodeID int, target string, ical []byte, start time.Time, horizon int, owner bool) seriesTargetConflictJSON {
	out := seriesTargetConflictJSON{Target: target, Status: "ok", Conflicts: make([]seriesConflictDatum, 0)}
	rangeEnd := start.AddDate(0, 0, horizon)
	spans, recurring := oxcical.OccurrencesIn(ical, start, rangeEnd)
	if !recurring {
		return out
	}
	busy, _, status := s.remoteBusyFor(nodeID, c.Email, target, start, rangeEnd, owner)
	if status != "ok" {
		out.Status = status
		return out
	}
	busySpans := parseFindTimeSpans(busy)
	out.TotalChecked = len(spans)
	for i := range spans {
		sp := spans[i]
		if overlapsAnySpan(busySpans, sp.Start, sp.End) {
			out.Conflicts = append(out.Conflicts, seriesConflictDatum{
				Start: sp.Start.UTC().Format(time.RFC3339),
				End:   sp.End.UTC().Format(time.RFC3339),
			})
		} else {
			out.AcceptedCount++
		}
	}
	out.ConflictCount = len(out.Conflicts)
	if out.TotalChecked > 0 {
		out.ConflictPercent = (out.ConflictCount * 100) / out.TotalChecked
	}
	return out
}

func seriesReportToJSON(target string, report meeting.SeriesConflictReport) seriesTargetConflictJSON {
	items := make([]seriesConflictDatum, 0, len(report.Conflicts))
	for i := range report.Conflicts {
		items = append(items, seriesConflictDatum{
			Start: report.Conflicts[i].Start.UTC().Format(time.RFC3339),
			End:   report.Conflicts[i].End.UTC().Format(time.RFC3339),
		})
	}
	return seriesTargetConflictJSON{
		Target:          target,
		Status:          "ok",
		TotalChecked:    report.TotalChecked,
		AcceptedCount:   report.AcceptedCount,
		ConflictCount:   report.ConflictCount,
		ConflictPercent: report.ConflictPercent,
		Conflicts:       items,
	}
}

// handleTimezonePreview expands an event across international participants'
// canonical IANA zones and flags DST clock shifts.
func (s *Server) handleTimezonePreview(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req timezonePreviewReq
	if err := decodeJSON(r, &req); err != nil || !validSeriesPreviewReq(req.Start, req.Recurrence) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	start, err := parsePreviewStart(req.Start, req.AllDay)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad start time"})
		return
	}
	horizon := clampSeriesHorizon(req.HorizonDays)
	baseTZ := resolveBasePreviewTZ(req.Timezone, s.accounts, c.Email)
	participants := s.resolvePreviewParticipants(c.Email, req.Participants, baseTZ)
	ical := buildICal(eventJSON{
		UID:        "tzprev-" + randomHex(),
		Summary:    "Preview",
		Start:      req.Start,
		End:        req.End,
		AllDay:     req.AllDay,
		Recurrence: req.Recurrence,
		Timezone:   baseTZ,
		ExDates:    req.ExDates,
	}, "", 0)
	preview := oxcical.PreviewMultiTimezoneDST(ical, participants, baseTZ, start, start.AddDate(0, 0, horizon), 26)
	writeJSON(w, http.StatusOK, preview)
}

func resolveBasePreviewTZ(raw string, accounts directory.Accounts, email string) string {
	if canon, ok := oxcical.CanonicalZoneID(raw); ok {
		return canon
	}
	if accounts != nil {
		if loc := directory.UserZone(accounts, email); loc != nil {
			if canon, ok := oxcical.CanonicalZoneID(loc.String()); ok {
				return canon
			}
			return loc.String()
		}
	}
	return "UTC"
}

func (s *Server) resolvePreviewParticipants(caller string, raw []string, baseTZ string) []oxcical.TimezonePreviewParticipant {
	list := make([]string, 0, len(raw)+1)
	list = append(list, caller)
	for i := range raw {
		v := strings.TrimSpace(raw[i])
		if v != "" && !slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, v) }) {
			list = append(list, v)
		}
	}
	out := make([]oxcical.TimezonePreviewParticipant, 0, len(list))
	for i := range list {
		entry := list[i]
		if canon, ok := oxcical.CanonicalZoneID(entry); ok {
			out = append(out, oxcical.TimezonePreviewParticipant{Email: canon, Timezone: canon})
			continue
		}
		tz := baseTZ
		if s.accounts != nil && (strings.EqualFold(entry, caller) || canReadPreviewZone(s.accounts, caller, entry)) {
			if loc := directory.UserZone(s.accounts, entry); loc != nil {
				tz = loc.String()
			}
		}
		out = append(out, oxcical.TimezonePreviewParticipant{Email: entry, Timezone: tz})
	}
	return out
}

func canReadPreviewZone(accounts directory.Accounts, caller, target string) bool {
	reach, err := directory.MayReach(accounts, caller, target)
	return err == nil && reach
}
