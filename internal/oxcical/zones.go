package oxcical

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// ZoneNote describes one imported date-time that could not be bound to a time
// zone and was therefore read as UTC. TZID is empty when the value carried no
// TZID at all (a floating time, which RFC 5545 defines as the reader's local
// wall clock and which this package reads as UTC), and is the zone id that
// nothing could resolve otherwise.
type ZoneNote struct {
	Property string
	TZID     string
	Value    string
}

// FloatingZoneID stands, in a ZoneLosses summary, for a time that carried no zone
// id at all. It keeps the two cases apart for whoever reads the log: a sender
// whose zone id is not understood (the table can be extended) and a sender who
// wrote no zone at all (nothing to extend).
const FloatingZoneID = "(floating)"

// ZoneLosses summarizes the times one imported calendar was read as UTC for want
// of a usable zone. Its Add method is an OnUnresolvedZone callback. Every caller
// that logs this wants the same shape (which zone ids, how many times), so the
// grouping lives here rather than once per protocol package. The zero value is
// ready to use.
type ZoneLosses struct {
	times int
	ids   map[string]bool
}

// A zone id is written by the sender and goes to the shared log, so the summary
// keeps a bounded number of ids of bounded length, and never an address. No
// IANA or Windows zone name comes near either bound.
const (
	maxLoggedZoneIDLen = 64
	maxLoggedZoneIDs   = 16
	// AddressZoneID replaces a zone id that carries a mail address.
	AddressZoneID = "(address)"
)

// Add records one reported time.
func (z *ZoneLosses) Add(n ZoneNote) {
	if z.ids == nil {
		z.ids = map[string]bool{}
	}
	z.times++
	id := loggableZoneID(n.TZID)
	if len(z.ids) >= maxLoggedZoneIDs && !z.ids[id] {
		return
	}
	z.ids[id] = true
}

// loggableZoneID is the form of a sender's zone id that may be logged.
func loggableZoneID(id string) string {
	switch {
	case id == "":
		return FloatingZoneID
	case strings.Contains(id, "@"):
		return AddressZoneID
	case len(id) > maxLoggedZoneIDLen:
		return strings.ToValidUTF8(id[:maxLoggedZoneIDLen], "")
	}
	return id
}

// Times is how many date-times were read as UTC without a zone, and is zero when
// the import lost nothing.
func (z *ZoneLosses) Times() int { return z.times }

// ZoneIDs lists the distinct zone ids involved, in a stable order.
func (z *ZoneLosses) ZoneIDs() []string {
	out := make([]string, 0, len(z.ids))
	for id := range z.ids {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// bindZones resolves every TZID in a parsed calendar once and records the result
// on the content line that carries it, so parseICalDateTime never has to resolve
// a zone itself. A line whose TZID nothing resolved keeps a nil location and is
// read as UTC, which is what reportZones tells the caller about.
func bindZones(root *icomp) {
	bindComponent(root, &zoneResolver{
		streams: collectVZones(root),
		named:   map[string]*time.Location{},
	})
}

// zoneResolver answers a TZID for one calendar. A zone named by a table is the
// same for every line and is resolved once; a zone described only by the stream's
// own VTIMEZONE depends on when the value falls, because the rules in it switch
// offset, so that case is answered per value.
type zoneResolver struct {
	streams map[string]*vzone
	named   map[string]*time.Location
}

// locate resolves the zone one content line's value must be read in. It returns
// nil when nothing resolves the TZID, because reading the value as UTC and saying
// so beats storing a guessed instant.
func (zr *zoneResolver) locate(tzid, value string) *time.Location {
	loc, hit := zr.named[tzid]
	if !hit {
		loc = namedZone(tzid)
		zr.named[tzid] = loc
	}
	if loc != nil {
		return loc
	}
	if z := zr.streams[tzid]; z != nil {
		return z.at(value)
	}
	return nil
}

// ZoneByID resolves a TZID by name the way an imported calendar's TZID is
// resolved: stripping known client prefixes, checking legacy IANA aliases,
// loading the IANA zone, then mapping Windows ids. It returns nil for a name
// nothing knows, and for "" and "Local".
func ZoneByID(tzid string) *time.Location {
	canon, ok := CanonicalZoneID(tzid)
	if !ok {
		return nil
	}
	loc, err := time.LoadLocation(canon)
	if err != nil {
		return nil
	}
	return loc
}

// knownTZIDPrefixes are vendor/client prefixes commonly emitted in iCalendar
// TZID parameters by Thunderbird, libical, Citadel, Evolution, and tzurl feeds.
var knownTZIDPrefixes = []string{
	"/mozilla.org/",
	"/freeassociation.sourceforge.net/",
	"/citadel.org/",
	"/softwarestudio.org/",
	"/tzurl.org/",
}

// legacyIANAAliases maps deprecated or historical IANA zone names to their
// canonical modern identifiers so exports stay consistent across DST clients.
var legacyIANAAliases = map[string]string{
	"etc/utc":                        "UTC",
	"etc/gmt":                        "UTC",
	"gmt":                            "UTC",
	"us/eastern":                     "America/New_York",
	"us/central":                     "America/Chicago",
	"us/mountain":                    "America/Denver",
	"us/pacific":                     "America/Los_Angeles",
	"us/alaska":                      "America/Anchorage",
	"us/hawaii":                      "Pacific/Honolulu",
	"canada/eastern":                 "America/Toronto",
	"canada/central":                 "America/Winnipeg",
	"canada/mountain":                "America/Edmonton",
	"canada/pacific":                 "America/Vancouver",
	"europe/kiev":                    "Europe/Kyiv",
	"europe/constantinople":          "Europe/Istanbul",
	"asia/istanbul":                  "Europe/Istanbul",
	"asia/calcutta":                  "Asia/Kolkata",
	"asia/saigon":                    "Asia/Ho_Chi_Minh",
	"asia/rangoon":                   "Asia/Yangon",
	"asia/katmandu":                  "Asia/Kathmandu",
	"america/argentina/buenos_aires": "America/Argentina/Buenos_Aires",
	"america/buenos_aires":           "America/Argentina/Buenos_Aires",
	"america/godthab":                "America/Nuuk",
	"pacific/enderbury":              "Pacific/Kanton",
	"africa/asmera":                  "Africa/Asmara",
	"atlantic/faeroe":                "Atlantic/Faroe",
	"japan":                          "Asia/Tokyo",
	"turkey":                         "Europe/Istanbul",
	"cet":                            "Europe/Berlin",
	"eet":                            "Europe/Athens",
	"wet":                            "Europe/Lisbon",
}

// CanonicalZoneID maps a Windows id, vendor-prefixed TZID, or legacy IANA alias
// to its canonical IANA identifier. It returns ("", false) for empty, "Local", or
// unrecognized identifiers so callers never silently rewrite unknown custom zones.
func CanonicalZoneID(tzid string) (string, bool) {
	cleaned := strings.Trim(strings.TrimSpace(tzid), `"`)
	if cleaned == "" || strings.EqualFold(cleaned, "Local") {
		return "", false
	}
	candidate := stripTZIDPrefix(cleaned)
	if canon, ok := resolveCanonicalCandidate(candidate); ok {
		return canon, true
	}
	if candidate != cleaned {
		return resolveCanonicalCandidate(cleaned)
	}
	return "", false
}

// stripTZIDPrefix removes known client/vendor prefixes such as
// "/mozilla.org/20050126_1/Europe/Berlin" or
// "/freeassociation.sourceforge.net/Tzfile/America/New_York".
func stripTZIDPrefix(tzid string) string {
	low := strings.ToLower(tzid)
	for _, prefix := range knownTZIDPrefixes {
		if !strings.HasPrefix(low, prefix) {
			continue
		}
		rest := tzid[len(prefix):]
		if strings.HasPrefix(strings.ToLower(rest), "tzfile/") {
			return rest[len("tzfile/"):]
		}
		if slash := strings.IndexByte(rest, '/'); slash >= 0 && slash+1 < len(rest) {
			return rest[slash+1:]
		}
		return rest
	}
	return tzid
}

func resolveCanonicalCandidate(candidate string) (string, bool) {
	if candidate == "" || strings.EqualFold(candidate, "Local") {
		return "", false
	}
	if alias, ok := legacyIANAAliases[strings.ToLower(candidate)]; ok {
		if _, err := time.LoadLocation(alias); err == nil {
			return alias, true
		}
	}
	if loc, err := time.LoadLocation(candidate); err == nil {
		name := loc.String()
		if alias, ok := legacyIANAAliases[strings.ToLower(name)]; ok {
			return alias, true
		}
		return name, true
	}
	if iana, ok := ianaForWindows(candidate); ok {
		if alias, isLegacy := legacyIANAAliases[strings.ToLower(iana)]; isLegacy {
			iana = alias
		}
		if _, err := time.LoadLocation(iana); err == nil {
			return iana, true
		}
	}
	return "", false
}

// namedZone resolves a TZID by name: canonical IANA alias, IANA database, or Windows id.
func namedZone(tzid string) *time.Location {
	return ZoneByID(tzid)
}

// bindComponent binds the zone of every content line in one component and its
// sub-components. A VTIMEZONE is skipped whole: the DTSTART inside its STANDARD
// and DAYLIGHT rules is floating by definition and describes the zone rather than
// an instant in it. The line's own value is passed along because a zone described
// by the stream switches offset during the year.
func bindComponent(c *icomp, zr *zoneResolver) {
	if c.name == "VTIMEZONE" {
		return
	}
	for i := range c.props {
		if tzid := c.props[i].param("TZID"); tzid != "" {
			c.props[i].loc = zr.locate(tzid, c.props[i].value)
			if c.props[i].loc == nil {
				c.props[i].vzone = zr.streams[tzid]
			} else if z := zr.streams[tzid]; z != nil && namedZone(tzid) == nil {
				c.props[i].vzone = z
			}
		}
	}
	for _, sub := range c.comps {
		bindComponent(sub, zr)
	}
}

// parseUTCOffset parses an RFC 5545 UTC-OFFSET ("+0200", "-0330", "+013000") into
// seconds east of UTC.
func parseUTCOffset(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if len(s) != 5 && len(s) != 7 {
		return 0, false
	}
	sign, ok := offsetSign(s[0])
	if !ok {
		return 0, false
	}
	secs, ok := offsetSeconds(s[1:])
	if !ok {
		return 0, false
	}
	return sign * secs, true
}

// offsetSign reads the mandatory sign of a UTC-OFFSET.
func offsetSign(c byte) (int, bool) {
	switch c {
	case '+':
		return 1, true
	case '-':
		return -1, true
	}
	return 0, false
}

// offsetSeconds reads the HHMM or HHMMSS digits of a UTC-OFFSET as a magnitude in
// seconds.
func offsetSeconds(s string) (int, bool) {
	h, hok := twoDigits(s[0:2])
	m, mok := twoDigits(s[2:4])
	sec, sok := 0, true
	if len(s) == 6 {
		sec, sok = twoDigits(s[4:6])
	}
	if !hok || !mok || !sok || h > 23 || m > 59 || sec > 59 {
		return 0, false
	}
	return h*3600 + m*60 + sec, true
}

// twoDigits parses exactly two decimal digits, rejecting the signs and spaces
// strconv.Atoi would otherwise accept.
func twoDigits(s string) (int, bool) {
	if len(s) != 2 || s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// applyDefaultZone reads every floating time in the calendar in loc, the zone the
// caller says is the reader's own. A floating value means the reader's local wall
// clock (RFC 5545 §3.3.5), so without this it is read as UTC and lands wrong by
// the owner's offset.
//
// A line whose TZID failed to resolve is left alone: the sender named a zone, and
// putting the reader's zone on it would replace one wrong answer with another
// that is harder to spot. Those stay unresolved and reported.
func applyDefaultZone(c *icomp, loc *time.Location) {
	if loc == nil || c.name == "VTIMEZONE" {
		return
	}
	for i := range c.props {
		l := &c.props[i]
		if l.loc == nil && l.param("TZID") == "" && isFloatingDateTime(l) {
			l.loc = loc
		}
	}
	for _, sub := range c.comps {
		applyDefaultZone(sub, loc)
	}
}

// reportZones hands opt.OnUnresolvedZone every date-time in the calendar that is
// being read as UTC without having said so. Without it the loss is silent: the
// appointment is stored at the wrong instant and nothing in the log says which
// zone id the sender used, which is the one fact needed to extend the table.
func reportZones(root *icomp, opt Options) {
	if opt.OnUnresolvedZone == nil {
		return
	}
	var notes []ZoneNote
	collectZoneNotes(root, &notes)
	for _, n := range notes {
		opt.OnUnresolvedZone(n)
	}
}

// collectZoneNotes gathers the unbound date-times of a component and everything
// under it, in document order.
func collectZoneNotes(c *icomp, out *[]ZoneNote) {
	if c.name == "VTIMEZONE" {
		return
	}
	for i := range c.props {
		l := &c.props[i]
		if l.loc != nil || !isFloatingDateTime(l) {
			continue
		}
		*out = append(*out, ZoneNote{Property: l.name, TZID: l.param("TZID"), Value: strings.TrimSpace(l.value)})
	}
	for _, sub := range c.comps {
		collectZoneNotes(sub, out)
	}
}

// isFloatingDateTime reports whether a content line's value is a date-time with
// no zone of its own: the form YYYYMMDDTHHMMSS with no trailing Z. A date-only
// value has no zone to lose and a UTC value already carries one. For a list value
// (RDATE, EXDATE) the first entry decides, since every entry of one line shares
// the line's TZID.
func isFloatingDateTime(l *iline) bool {
	if strings.EqualFold(l.param("VALUE"), "DATE") {
		return false
	}
	v := strings.TrimSpace(l.value)
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	if len(v) != 15 || v[8] != 'T' {
		return false
	}
	for i := range len(v) {
		if i == 8 {
			continue
		}
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}
