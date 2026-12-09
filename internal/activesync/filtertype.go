package activesync

import (
	"strconv"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxtask"
	"hermex/internal/wbxml"
)

// Exchange ActiveSync FilterType values (MS-ASCMD 2.2.3.68).
const (
	filterTypeAll             = 0
	filterTypeOneDay          = 1
	filterTypeThreeDays       = 2
	filterTypeOneWeek         = 3
	filterTypeTwoWeeks        = 4
	filterTypeOneMonth        = 5
	filterTypeThreeMonths     = 6
	filterTypeSixMonths       = 7
	filterTypeIncompleteTasks = 8
)

const changeSoftDelete = 3

// filterTypeCutoff returns the inclusive UTC cutoff timestamp for window-based
// FilterType values (1..7). ok is false when no time cutoff applies (0 or 8).
func filterTypeCutoff(ft int, now time.Time) (time.Time, bool) {
	switch ft {
	case filterTypeOneDay:
		return now.UTC().Add(-24 * time.Hour), true
	case filterTypeThreeDays:
		return now.UTC().Add(-72 * time.Hour), true
	case filterTypeOneWeek:
		return now.UTC().Add(-7 * 24 * time.Hour), true
	case filterTypeTwoWeeks:
		return now.UTC().Add(-14 * 24 * time.Hour), true
	case filterTypeOneMonth:
		return now.UTC().AddDate(0, -1, 0), true
	case filterTypeThreeMonths:
		return now.UTC().AddDate(0, -3, 0), true
	case filterTypeSixMonths:
		return now.UTC().AddDate(0, -6, 0), true
	default:
		return time.Time{}, false
	}
}

// validateFilterType reports whether ft is permitted for the given AirSync
// collection class per MS-ASCMD 2.2.3.68.
func validateFilterType(className string, ft int) bool {
	switch className {
	case "Email":
		return ft >= filterTypeAll && ft <= filterTypeOneMonth
	case "Calendar":
		return ft >= filterTypeAll && ft <= filterTypeSixMonths
	case "Tasks":
		return ft == filterTypeAll || ft == filterTypeIncompleteTasks
	case "Contacts", "Notes":
		return ft == filterTypeAll
	default:
		return ft >= filterTypeAll && ft <= filterTypeOneMonth
	}
}

// resolveCollectionOptions applies sticky <Options> semantics per MS-ASCMD
// 2.2.3.125.6: if <Options> is omitted, saved FilterType and BodyPreference are
// reused; if present, they replace the saved options. Returns valid=false when
// the request specifies a FilterType invalid for className.
func resolveCollectionOptions(c *wbxml.Node, cstate *collectionState, className string) (filterType int, pref bodyPref, valid bool) {
	opts := c.Child(wbxml.ASOptions)
	if opts == nil {
		return cstate.FilterType, bodyPrefFromSaved(cstate.BodyPref), true
	}
	pref = parseBodyPrefFromOptions(opts)
	rawFT := opts.ChildText(wbxml.ASFilterType)
	ft := filterTypeAll
	if rawFT != "" {
		parsed, err := strconv.Atoi(rawFT)
		if err != nil || !validateFilterType(className, parsed) {
			return 0, bodyPref{}, false
		}
		ft = parsed
	}
	cstate.FilterType = ft
	cstate.HasFilterType = true
	cstate.BodyPref = toSavedBodyPref(pref)
	return ft, pref, true
}

func bodyPrefFromSaved(s *savedBodyPref) bodyPref {
	if s == nil {
		return bodyPref{}
	}
	return bodyPref{
		typ:                     s.Type,
		truncation:              s.Truncation,
		allOrNone:               s.AllOrNone,
		preview:                 s.Preview,
		mimeSupport:             s.MIMESupport,
		rightsManagementSupport: s.RightsManagementSupport,
	}
}

func toSavedBodyPref(p bodyPref) *savedBodyPref {
	return &savedBodyPref{
		Type:                    p.typ,
		Truncation:              p.truncation,
		AllOrNone:               p.allOrNone,
		Preview:                 p.preview,
		MIMESupport:             p.mimeSupport,
		RightsManagementSupport: p.rightsManagementSupport,
	}
}

func mailMatchesFilter(m objectstore.MessageInfo, ft int, now time.Time) bool {
	cutoff, hasCutoff := filterTypeCutoff(ft, now)
	if !hasCutoff {
		return true
	}
	return !m.InternalDate.Before(cutoff)
}

func objectMatchesFilter(st *objectstore.Store, className string, objectID int64, ft int, now time.Time) bool {
	if ft == filterTypeAll {
		return true
	}
	switch className {
	case "Calendar":
		return calendarMatchesFilter(st, objectID, ft, now)
	case "Tasks":
		return taskMatchesFilter(st, objectID, ft)
	default:
		return true
	}
}

func calendarMatchesFilter(st *objectstore.Store, objectID int64, ft int, now time.Time) bool {
	cutoff, hasCutoff := filterTypeCutoff(ft, now)
	if !hasCutoff {
		return true
	}
	tags, ok, err := calendarTags(st)
	if err != nil || !ok {
		return true
	}
	pv, err := st.GetMessageProperties(objectID, tags.start, tags.end, mapi.PrIcalOriginal)
	if err != nil {
		return true
	}
	start, end, recNode, hasSpan := calendarSpan(pv, tags)
	if !hasSpan {
		return true
	}
	if end.IsZero() && !start.IsZero() {
		end = start
	}
	if recNode != nil && recurrenceMatchesWindow(recNode, cutoff) {
		return true
	}
	return !end.Before(cutoff)
}

func recurrenceMatchesWindow(rec *wbxml.Node, cutoff time.Time) bool {
	untilRaw := rec.ChildText(wbxml.CalUntil)
	if untilRaw != "" {
		until, ok := parseEASCalTime(untilRaw)
		return !ok || !until.Before(cutoff)
	}
	// Never-ending recurrences or count-bounded series without an explicit Until
	// remain within the sync window per MS-ASCMD 2.2.3.68.
	return true
}

func taskMatchesFilter(st *objectstore.Store, objectID int64, ft int) bool {
	if ft != filterTypeIncompleteTasks {
		return true
	}
	msg, err := st.OpenMessage(objectID)
	if err != nil {
		return true
	}
	t, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
	if err != nil {
		return true
	}
	return !t.Complete
}

func classNameForObject(base int64) string {
	switch base {
	case int64(mapi.PrivateFIDCalendar):
		return "Calendar"
	case int64(mapi.PrivateFIDContacts):
		return "Contacts"
	case int64(mapi.PrivateFIDTasks):
		return "Tasks"
	case int64(mapi.PrivateFIDNotes):
		return "Notes"
	default:
		return "Email"
	}
}
