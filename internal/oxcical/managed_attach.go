package oxcical

import (
	"fmt"
	"strings"
	"time"
)

// ManagedAttachLine describes one RFC 8607 managed attachment to emit on a
// VEVENT (either the master VEVENT or a matching/synthesized RECURRENCE-ID VEVENT).
type ManagedAttachLine struct {
	ManagedID    string
	Filename     string
	MimeType     string
	Size         int64
	RecurrenceID string
	URL          string
}

// ExtractManagedAttachIDs returns every MANAGED-ID parameter value present on
// ATTACH properties across VEVENT components in ics.
func ExtractManagedAttachIDs(ics []byte) []string {
	cal, err := parseICal(ics)
	if err != nil {
		return nil
	}
	var ids []string
	for _, comp := range cal.comps {
		if comp.name != "VEVENT" {
			continue
		}
		for _, prop := range comp.propLines("ATTACH") {
			if id := strings.TrimSpace(prop.param("MANAGED-ID")); id != "" {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// InjectManagedAttachments embeds RFC 8607 managed ATTACH properties into ics.
// Existing ATTACH lines carrying any of the supplied MANAGED-IDs are replaced
// cleanly, and attachments targeting a specific RECURRENCE-ID without an existing
// override VEVENT receive a minimal synthesized override VEVENT (RFC 8607 §3.3).
func InjectManagedAttachments(ics []byte, list []ManagedAttachLine) ([]byte, error) {
	if len(list) == 0 {
		return ics, nil
	}
	cal, err := parseICal(ics)
	if err != nil {
		return nil, err
	}
	master := findAttachMasterEvent(cal)
	stripManagedAttachIDs(cal, list)
	var extra []*icomp
	for i := range list {
		if ov := placeManagedAttachment(cal, master, list[i]); ov != nil {
			extra = append(extra, ov)
		}
	}
	cal.comps = append(cal.comps, extra...)
	return renderCalendar(cal), nil
}

func findAttachMasterEvent(cal *icomp) *icomp {
	if m := seriesMaster(cal); m != nil {
		return m
	}
	return cal.sub("VEVENT")
}

func stripManagedAttachIDs(cal *icomp, list []ManagedAttachLine) {
	byID := make(map[string]bool, len(list))
	for i := range list {
		if list[i].ManagedID != "" {
			byID[list[i].ManagedID] = true
		}
	}
	for _, comp := range cal.comps {
		if comp.name != "VEVENT" {
			continue
		}
		filtered := comp.props[:0]
		for _, prop := range comp.props {
			if prop.name == "ATTACH" && byID[strings.TrimSpace(prop.param("MANAGED-ID"))] {
				continue
			}
			filtered = append(filtered, prop)
		}
		comp.props = filtered
	}
}

func placeManagedAttachment(cal *icomp, master *icomp, att ManagedAttachLine) *icomp {
	line := formatManagedAttachProp(att)
	rid := strings.TrimSpace(att.RecurrenceID)
	if rid == "" {
		if master != nil {
			master.props = append(master.props, line)
		}
		return nil
	}
	if target := findOverrideByRID(cal, rid); target != nil {
		target.props = append(target.props, line)
		return nil
	}
	if master == nil {
		return nil
	}
	return synthesizeOverrideEvent(master, rid, line)
}

func findOverrideByRID(cal *icomp, rid string) *icomp {
	wantTime, wantOK := parseICalInstant(&iline{value: rid})
	for _, comp := range cal.comps {
		if comp.name != "VEVENT" {
			continue
		}
		prop := comp.prop("RECURRENCE-ID")
		if prop == nil {
			continue
		}
		if strings.TrimSpace(prop.value) == rid {
			return comp
		}
		if wantOK {
			if got, ok := parseICalInstant(prop); ok && instantKey(got) == instantKey(wantTime) {
				return comp
			}
		}
	}
	return nil
}

func synthesizeOverrideEvent(master *icomp, rid string, attach iline) *icomp {
	ov := &icomp{name: "VEVENT"}
	copySingleProp(ov, master, "UID")
	copySingleProp(ov, master, "SUMMARY")
	copySingleProp(ov, master, "SEQUENCE")
	copySingleProp(ov, master, "DTSTAMP")
	ov.props = append(ov.props, iline{name: "RECURRENCE-ID", value: rid})
	if dt, ok := parseICalInstant(&iline{value: rid}); ok {
		ov.props = append(ov.props, iline{name: "DTSTART", value: formatICalUTC(dt)})
		dur := masterDuration(master)
		ov.props = append(ov.props, iline{name: "DTEND", value: formatICalUTC(dt.Add(dur))})
	}
	ov.props = append(ov.props, attach)
	return ov
}

func copySingleProp(dst, src *icomp, name string) {
	if p := src.prop(name); p != nil {
		dst.props = append(dst.props, *p)
	}
}

func masterDuration(master *icomp) time.Duration {
	st, _, ok := parseICalTime(master.prop("DTSTART"))
	if !ok {
		return time.Hour
	}
	if en, _, okE := parseICalTime(master.prop("DTEND")); okE && en.After(st) {
		return en.Sub(st)
	}
	if durProp := master.prop("DURATION"); durProp != nil {
		if d, okD := parseICalDuration(durProp.value); okD && d > 0 {
			return d
		}
	}
	return time.Hour
}

func formatManagedAttachProp(att ManagedAttachLine) iline {
	params := map[string][]string{
		"MANAGED-ID": {sanitizeAttachParam(att.ManagedID)},
		"SIZE":       {fmt.Sprintf("%d", att.Size)},
	}
	if mime := sanitizeAttachParam(att.MimeType); mime != "" {
		params["FMTTYPE"] = []string{mime}
	}
	if name := sanitizeAttachParam(att.Filename); name != "" {
		params["FILENAME"] = []string{name}
	}
	return iline{
		name:   "ATTACH",
		params: params,
		value:  strings.NewReplacer("\r", "", "\n", "").Replace(att.URL),
	}
}

func sanitizeAttachParam(s string) string {
	return strings.NewReplacer("\r", "", "\n", "", `"`, "", ";", "").Replace(strings.TrimSpace(s))
}
