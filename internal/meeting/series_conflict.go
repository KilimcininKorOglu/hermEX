package meeting

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
)

// ConflictItem describes a single recurring occurrence that overlaps an existing
// busy booking on a room or resource calendar.
type ConflictItem struct {
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Subject string    `json:"subject,omitempty"`
}

// SeriesConflictReport summarizes which occurrences of a recurring series are
// free versus conflicting within the scanned horizon.
type SeriesConflictReport struct {
	HorizonDays     int            `json:"horizonDays"`
	TotalChecked    int            `json:"totalChecked"`
	AcceptedCount   int            `json:"acceptedCount"`
	ConflictCount   int            `json:"conflictCount"`
	ConflictPercent int            `json:"conflictPercent"`
	PartialAccepted bool           `json:"partialAccepted"`
	DeclinedReason  string         `json:"declinedReason,omitempty"`
	Conflicts       []ConflictItem `json:"conflicts"`
	Accepted        []time.Time    `json:"accepted,omitempty"`
}

// effectiveHorizonDays resolves the recurring scan horizon in days.
func effectiveHorizonDays(configured int32) int {
	if configured <= 0 {
		return int(objectstore.DefaultConflictHorizonDays)
	}
	if configured > objectstore.MaxConflictHorizonDays {
		return int(objectstore.MaxConflictHorizonDays)
	}
	return int(configured)
}

// AnalyzeSeriesConflicts expands ical from rangeStart across horizonDays and
// reports every conflicting occurrence against the busy entries in st.
// ok is false when ical is not a recurring series.
func AnalyzeSeriesConflicts(st *objectstore.Store, ical []byte, reqUID string, rangeStart time.Time, horizonDays int) (SeriesConflictReport, bool, error) {
	if horizonDays <= 0 {
		horizonDays = int(objectstore.DefaultConflictHorizonDays)
	}
	rangeEnd := rangeStart.AddDate(0, 0, horizonDays)
	spans, recurring := oxcical.OccurrencesIn(ical, rangeStart, rangeEnd)
	if !recurring {
		return SeriesConflictReport{}, false, nil
	}
	tags, err := resolveApptTags(st)
	if err != nil {
		return SeriesConflictReport{}, true, err
	}
	return scanSeriesSpans(st, tags, reqUID, spans, horizonDays)
}

func scanSeriesSpans(st *objectstore.Store, tags apptTags, reqUID string, spans []oxcical.Span, horizonDays int) (SeriesConflictReport, bool, error) {
	report := SeriesConflictReport{
		HorizonDays:  horizonDays,
		TotalChecked: len(spans),
		Conflicts:    make([]ConflictItem, 0),
	}
	for i := range spans {
		sp := spans[i]
		busy, subj, err := findWindowConflict(st, tags, reqUID, sp.Start, sp.End)
		if err != nil {
			return SeriesConflictReport{}, true, err
		}
		if busy {
			report.Conflicts = append(report.Conflicts, ConflictItem{
				Start:   sp.Start.UTC(),
				End:     sp.End.UTC(),
				Subject: subj,
			})
			continue
		}
		report.Accepted = append(report.Accepted, sp.Start.UTC())
	}
	report.ConflictCount = len(report.Conflicts)
	report.AcceptedCount = len(report.Accepted)
	if report.TotalChecked > 0 {
		report.ConflictPercent = (report.ConflictCount * 100) / report.TotalChecked
	}
	return report, true, nil
}

func findWindowConflict(st *objectstore.Store, t apptTags, reqUID string, reqStart, reqEnd time.Time) (bool, string, error) {
	objs, err := st.ListFolderObjectsInWindow(int64(mapi.PrivateFIDCalendar), t.start, t.end, reqStart, reqEnd)
	if err != nil {
		return false, "", err
	}
	for i := range objs {
		pv, err := st.GetMessageProperties(objs[i].ID, t.start, t.end, t.busy, t.recur, t.uid, mapi.PrSubject)
		if err != nil {
			return false, "", err
		}
		if blocksWindow(pv, t, reqUID, reqStart, reqEnd) {
			return true, propStr(pv, mapi.PrSubject), nil
		}
	}
	return findSeriesWindowConflict(st, t, reqUID, reqStart, reqEnd)
}

func findSeriesWindowConflict(st *objectstore.Store, t apptTags, reqUID string, reqStart, reqEnd time.Time) (bool, string, error) {
	objs, err := st.ListFolderObjectsWithFlag(int64(mapi.PrivateFIDCalendar), t.recur)
	if err != nil {
		return false, "", err
	}
	for i := range objs {
		pv, err := st.GetMessageProperties(objs[i].ID, t.start, t.end, t.busy, t.uid, mapi.PrSubject)
		if err != nil {
			return false, "", err
		}
		if reqUID != "" && propStr(pv, t.uid) == reqUID {
			continue
		}
		if !mapi.BusyStatusOccupies(longVal(pv, t.busy)) {
			continue
		}
		busy, err := seriesOccupies(st, objs[i].ID, pv, t, reqStart, reqEnd)
		if err != nil {
			return false, "", err
		}
		if busy {
			return true, propStr(pv, mapi.PrSubject), nil
		}
	}
	return false, "", nil
}

// partialDecision evaluates whether a conflicting recurring invitation can be
// partially accepted under cfg or must be declined as a whole.
func partialDecision(report *SeriesConflictReport, cfg objectstore.MeetingConfig) (int32, bool) {
	if report.ConflictCount == 0 {
		return ResponseAccepted, false
	}
	if !cfg.DeclineConflict {
		return ResponseTentative, false
	}
	if !cfg.AllowPartialSeriesAccept {
		report.DeclinedReason = "partial_accept_disabled"
		return ResponseDeclined, false
	}
	if report.AcceptedCount == 0 {
		report.DeclinedReason = "all_occurrences_conflict"
		return ResponseDeclined, false
	}
	// #nosec G115 -- conflict count is bounded by expanded occurrences well within int32
	if cfg.MaxConflictInstances > 0 && int32(report.ConflictCount) > cfg.MaxConflictInstances {
		report.DeclinedReason = "max_conflict_instances_exceeded"
		return ResponseDeclined, false
	}
	// #nosec G115 -- conflict percent is in [0, 100]
	if cfg.MaxConflictPercent > 0 && int32(report.ConflictPercent) > cfg.MaxConflictPercent {
		report.DeclinedReason = "max_conflict_percent_exceeded"
		return ResponseDeclined, false
	}
	report.PartialAccepted = true
	return ResponseAccepted, true
}

// cloneRequestWithExcludedConflicts returns a shallow copy of req whose stored
// iCalendar and recurrence blob exclude the conflicting instants via EXDATE.
// req.Props is never mutated in place.
func cloneRequestWithExcludedConflicts(st *objectstore.Store, req *oxcmail.Message, conflicts []ConflictItem) *oxcmail.Message {
	raw, ok := icalOf(req.Props)
	if !ok || len(conflicts) == 0 {
		return req
	}
	instants := make([]time.Time, 0, len(conflicts))
	for i := range conflicts {
		instants = append(instants, conflicts[i].Start)
	}
	trimmed, ok := oxcical.CancelOccurrences(raw, instants)
	if !ok {
		return req
	}
	clonedProps := make(mapi.PropertyValues, 0, len(req.Props)+2)
	clonedProps = append(clonedProps, req.Props...)
	clonedProps.Set(mapi.PrIcalOriginal, trimmed)
	clonedProps = withRecurrence(st, clonedProps, trimmed)
	return &oxcmail.Message{
		Props:       clonedProps,
		Recipients:  req.Recipients,
		Attachments: req.Attachments,
	}
}

// FormatPartialConflictReport builds the human-readable conflict summary attached
// to iTIP REPLY text bodies and COMMENT properties.
func FormatPartialConflictReport(report SeriesConflictReport, loc *time.Location) string {
	if report.ConflictCount == 0 {
		return ""
	}
	if loc == nil {
		loc = time.UTC
	}
	lines := make([]string, 0, len(report.Conflicts)+4)
	lines = append(lines, formatReportHeader(report), "", "Conflicting dates:")
	for i := range report.Conflicts {
		c := report.Conflicts[i]
		lines = append(lines, fmt.Sprintf("- %s to %s (%s)",
			c.Start.In(loc).Format("2006-01-02 15:04 MST"),
			c.End.In(loc).Format("15:04 MST"),
			c.Start.UTC().Format(time.RFC3339),
		))
	}
	if report.PartialAccepted && len(report.Accepted) > 0 {
		lines = append(lines, "", fmt.Sprintf("Accepted occurrences: %d of %d", report.AcceptedCount, report.TotalChecked))
	}
	return strings.Join(lines, "\n")
}

func formatReportHeader(report SeriesConflictReport) string {
	if report.PartialAccepted {
		return fmt.Sprintf("Partially accepted recurring meeting (%d accepted, %d declined due to conflicts).",
			report.AcceptedCount, report.ConflictCount)
	}
	header := fmt.Sprintf("Declined recurring meeting due to conflicts on %d of %d occurrences (%d%%).",
		report.ConflictCount, report.TotalChecked, report.ConflictPercent)
	if report.DeclinedReason != "" {
		return header + fmt.Sprintf(" Reason: %s.", report.DeclinedReason)
	}
	return header
}

func conflictCommentSummary(report SeriesConflictReport) string {
	if report.ConflictCount == 0 {
		return ""
	}
	dates := make([]string, 0, len(report.Conflicts))
	for i := range report.Conflicts {
		dates = append(dates, report.Conflicts[i].Start.UTC().Format("2006-01-02T15:04Z"))
	}
	prefix := "Declined recurring meeting; conflicting dates: "
	if report.PartialAccepted {
		prefix = "Partially accepted recurring meeting; declined conflicting dates: "
	}
	return prefix + strings.Join(dates, ", ")
}

func requestSeriesICal(st *objectstore.Store, req *oxcmail.Message) ([]byte, bool) {
	if raw, ok := icalOf(req.Props); ok {
		return raw, true
	}
	raw, err := oxcical.Export(req, oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}
