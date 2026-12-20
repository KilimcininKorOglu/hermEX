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
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxtask"
	"hermex/internal/oxvcard"
	"hermex/internal/serve"
)

// reportReq captures the fields of the CardDAV REPORTs we support. The root
// element name selects the report; href children drive addressbook-multiget and
// sync-token drives sync-collection.
type reportReq struct {
	XMLName    xml.Name
	Hrefs      []string     `xml:"href"`
	SyncToken  string       `xml:"sync-token"`
	Filter     *filter      `xml:"filter"`
	TimeRange  *timeRange   `xml:"time-range"`         // free-busy-query's direct time-range child
	Timezone   string       `xml:"timezone"`           // RFC 4791 §9.8 CALDAV:timezone
	TimezoneID string       `xml:"timezone-id"`        // RFC 7809 §6.2 CALDAV:timezone-id
	CalData    *calDataReq  `xml:"prop>calendar-data"` // the requested calendar-data shaping
	AddrData   *addrDataReq `xml:"prop>address-data"`  // the requested address-data shaping
}

// addrDataReq is the CARDDAV:address-data element of a REPORT, selecting which vCard
// properties to return (RFC 6352 §10.4). An empty selection (no allprop, no prop)
// returns the full vCard.
type addrDataReq struct {
	AllProp *struct{} `xml:"allprop"`
	Props   []propSel `xml:"prop"`
}

// bound projects a member's vCard to the selected properties; an empty selection
// returns it unchanged (the full card).
func (a *addrDataReq) bound(data string) string {
	if a == nil || (a.AllProp == nil && len(a.Props) == 0) {
		return data
	}
	var ps []oxvcard.PropSelect
	for _, p := range a.Props {
		ps = append(ps, oxvcard.PropSelect{Name: p.Name, NoValue: strings.EqualFold(p.NoValue, "yes")})
	}
	if out, ok := oxvcard.SelectAddressData([]byte(data), ps, a.AllProp != nil); ok {
		data = string(out)
	}
	return data
}

// expandElem is a time-range directive (start inclusive, end non-inclusive) carried by
// CALDAV:expand, :limit-recurrence-set, and :limit-freebusy-set.
type expandElem struct {
	Start string `xml:"start,attr"`
	End   string `xml:"end,attr"`
}

// window parses a directive's bounds; ok is false when either is missing or malformed,
// in which case the directive is skipped and the data served unshaped.
func (e *expandElem) window() (start, end time.Time, ok bool) {
	if e == nil {
		return time.Time{}, time.Time{}, false
	}
	s, oks := parseFilterTime(e.Start)
	en, oke := parseFilterTime(e.End)
	return s, en, oks && oke
}

// calDataReq is the CALDAV:calendar-data element of a REPORT, carrying the partial-
// retrieval and recurrence/free-busy shaping directives (RFC 4791 §9.6): a comp/prop
// selection plus the time-range directives. Per the grammar, expand and
// limit-recurrence-set are mutually exclusive and limit-freebusy-set may co-occur.
type calDataReq struct {
	Comp       *compSel    `xml:"comp"`
	Expand     *expandElem `xml:"expand"`
	LimitRecur *expandElem `xml:"limit-recurrence-set"`
	LimitFB    *expandElem `xml:"limit-freebusy-set"`
}

// compSel is a CALDAV:comp partial-retrieval selection (RFC 4791 §9.6.1), recursive via
// its nested comp children. AllProp/AllComp are presence flags for <allprop>/<allcomp>.
type compSel struct {
	Name    string    `xml:"name,attr"`
	AllProp *struct{} `xml:"allprop"`
	AllComp *struct{} `xml:"allcomp"`
	Props   []propSel `xml:"prop"`
	Comps   []compSel `xml:"comp"`
}

// propSel is a CALDAV:prop selection: a property name, with novalue="yes" requesting the
// name and parameters but no value (RFC 4791 §9.6.4).
type propSel struct {
	Name    string `xml:"name,attr"`
	NoValue string `xml:"novalue,attr"`
}

// toSelect maps the parsed XML selection to the neutral oxcical form.
func (c *compSel) toSelect() oxcical.CompSelect {
	s := oxcical.CompSelect{Name: c.Name, AllProp: c.AllProp != nil, AllComp: c.AllComp != nil}
	for _, p := range c.Props {
		s.Props = append(s.Props, oxcical.PropSelect{Name: p.Name, NoValue: strings.EqualFold(p.NoValue, "yes")})
	}
	for i := range c.Comps {
		s.Comps = append(s.Comps, c.Comps[i].toSelect())
	}
	return s
}

// bound applies the calendar-data directives to one member's iCalendar: expand XOR
// limit-recurrence-set, then the comp/prop projection, then limit-freebusy-set.
func (c *calDataReq) bound(data string) string {
	if c == nil {
		return data
	}
	if s, e, ok := c.Expand.window(); ok {
		if out, ok := oxcical.ExpandRecurrence([]byte(data), s, e); ok {
			data = string(out)
		}
	} else if s, e, ok := c.LimitRecur.window(); ok {
		if out, ok := oxcical.LimitRecurrenceSet([]byte(data), s, e); ok {
			data = string(out)
		}
	}
	if c.Comp != nil {
		if out, ok := oxcical.SelectCalendarData([]byte(data), c.Comp.toSelect()); ok {
			data = string(out)
		}
	}
	if s, e, ok := c.LimitFB.window(); ok {
		if out, ok := oxcical.LimitFreeBusySet([]byte(data), s, e); ok {
			data = string(out)
		}
	}
	return data
}

// handleReport dispatches a CardDAV REPORT (RFC 6352 §8) on the addressbook
// collection: addressbook-multiget, addressbook-query, and sync-collection
// (RFC 6578). Each returns 207 Multistatus with the requested vCards.
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request, caller, mailbox string) {
	dp := classify(r.URL.Path)
	user, coll := dp.user, dp.collection
	req, body, ok := s.parseReport(w, r)
	if !ok {
		return
	}
	// Principal-search reports query the directory, not a mailbox store, so they are
	// answered before any collection is resolved (RFC 3744 §9.3/§9.5).
	if s.directoryReport(w, r, caller, user, req.XMLName.Local, body) {
		return
	}
	if user == "" {
		http.Error(w, "not a collection", http.StatusBadRequest)
		return
	}
	target, ok := s.openReportCollection(w, r, mailbox, user, coll)
	if !ok {
		return
	}
	defer s.closeStore(target.st)
	if target.isCal {
		w.Header().Add("Vary", "CalDAV-Timezones")
	}
	s.dispatchReport(w, r, caller, target, req)
}

// reportTarget is the collection a member-level REPORT runs against.
type reportTarget struct {
	st    *objectstore.Store
	fid   int64
	isCal bool
	user  string
	coll  string
}

// parseReport reads and unmarshals the REPORT body, returning the raw bytes too
// for the reports that re-parse them into their own request type.
func (s *Server) parseReport(w http.ResponseWriter, r *http.Request) (reportReq, []byte, bool) {
	var req reportReq
	body, err := serve.ReadBody(r.Body, s.vcardLimit())
	if err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return req, nil, false
	}
	if err := xml.Unmarshal(body, &req); err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return req, nil, false
	}
	return req, body, true
}

// directoryReport answers the reports served from the directory rather than a
// mailbox store, and reports whether it handled the request.
func (s *Server) directoryReport(w http.ResponseWriter, r *http.Request, caller, user, name string, body []byte) bool {
	switch name {
	case "principal-property-search":
		s.reportPrincipalSearch(w, caller, body)
	case "principal-search-property-set":
		s.reportPrincipalSearchPropSet(w)
	case "expand-property":
		s.reportExpandProperty(w, r, user, body)
	case "principal-match":
		s.reportPrincipalMatch(w, r, caller)
	default:
		return false
	}
	return true
}

// openReportCollection resolves the target collection from the URL: a calendar path
// addresses a calendar folder, an address-book path a contacts folder. The named
// collection ("calendar"/"contacts" or a user-created one) is the folder all members
// live in. The caller closes the store when ok is true.
func (s *Server) openReportCollection(w http.ResponseWriter, r *http.Request, mailbox, user, coll string) (reportTarget, bool) {
	target := reportTarget{
		isCal: strings.HasPrefix(r.URL.Path, "/dav/calendars/"),
		user:  user,
		coll:  coll,
	}
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return target, false
	}
	fid, found, err := collectionByKind(st, target.isCal, coll)
	if err != nil {
		s.closeStore(st)
		s.davError(w, err, http.StatusInternalServerError)
		return target, false
	}
	if !found {
		s.closeStore(st)
		http.Error(w, "no such collection", http.StatusNotFound)
		return target, false
	}
	target.st, target.fid = st, fid
	return target, true
}

// dispatchReport runs the member-level report the request body names.
func (s *Server) dispatchReport(w http.ResponseWriter, r *http.Request, caller string, t reportTarget, req reportReq) {
	allowPriv := canViewDAVPrivate(t.st, t.user, caller)
	omitTZ := omitStandardTimezones(r)
	reportZone := s.resolveReportZone(t.st, t.fid, t.user, req)
	switch req.XMLName.Local {
	case "addressbook-multiget":
		s.reportMultiget(w, t.st, t.fid, req.Hrefs, req.AddrData, allowPriv)
	case "addressbook-query":
		s.reportQueryOrSync(w, t.st, t.user, t.coll, t.fid, 0, false, req.Filter, req.AddrData, allowPriv)
	case "calendar-multiget":
		s.reportCalMultiget(w, t.st, t.user, t.fid, req.Hrefs, req.CalData, allowPriv, omitTZ)
	case "calendar-query":
		s.reportCalQueryOrSync(w, t.st, t.user, t.coll, t.fid, 0, false, req.Filter, req.CalData, allowPriv, omitTZ, reportZone)
	case "free-busy-query":
		s.handleFreeBusy(w, t.st, t.fid, req.TimeRange)
	case "sync-collection":
		s.reportSync(w, t, parseSyncToken(req.SyncToken), allowPriv, omitTZ, reportZone)
	case "acl-principal-prop-set":
		s.reportACLPrincipalPropSet(w, t)
	default:
		http.Error(w, "unsupported report", http.StatusForbidden)
	}
}

func (s *Server) resolveReportZone(st *objectstore.Store, fid int64, user string, req reportReq) *time.Location {
	if req.TimezoneID != "" {
		if loc := oxcical.ZoneByID(req.TimezoneID); loc != nil {
			return loc
		}
	}
	if req.Timezone != "" {
		if _, tzid, err := oxcical.ValidateCalendarTimezone([]byte(req.Timezone)); err == nil {
			if loc := oxcical.ZoneByID(tzid); loc != nil {
				return loc
			}
		}
	}
	if tzid, ok, err := st.GetCalendarTimezoneID(fid); err == nil && ok {
		if loc := oxcical.ZoneByID(tzid); loc != nil {
			return loc
		}
	}
	if loc := directory.UserZone(s.accounts, user); loc != nil {
		return loc
	}
	return time.UTC
}

// reportSync runs sync-collection against whichever collection kind the path named.
func (s *Server) reportSync(w http.ResponseWriter, t reportTarget, since uint64, allowPriv, omitTZ bool, reportZone *time.Location) {
	if t.isCal {
		s.reportCalQueryOrSync(w, t.st, t.user, t.coll, t.fid, since, true, nil, nil, allowPriv, omitTZ, reportZone)
		return
	}
	s.reportQueryOrSync(w, t.st, t.user, t.coll, t.fid, since, true, nil, nil, allowPriv)
}

// reportMultiget returns address-data for each requested href, with a 404 status
// for any href that no longer resolves.
func (s *Server) reportMultiget(w http.ResponseWriter, st *objectstore.Store, fid int64, hrefs []string, ad *addrDataReq, allowPriv bool) {
	ms := &multistatus{}
	for _, h := range hrefs {
		name := path.Base(strings.TrimRight(h, "/"))
		if !validObjectName(name) {
			// The href is client-supplied in the REPORT body; a name that is not a
			// plain object segment (traversal, separators) names nothing in this
			// collection, so it is reported as a 404 rather than probing the store.
			ms.Responses = append(ms.Responses, msResponse{Href: h, Status: statusNotFound})
			continue
		}
		obj, found, err := findObjectByName(st, fid, ".vcf", name)
		if err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return
		}
		if !found || (!allowPriv && isDAVPrivateObject(st, obj.ID)) {
			ms.Responses = append(ms.Responses, msResponse{Href: h, Status: statusNotFound})
			continue
		}
		data, err := addressData(st, obj.ID)
		if err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return
		}
		ms.Responses = append(ms.Responses, addressDataResponse(h, obj.ChangeNumber, ad.bound(data)))
	}
	s.writeMultistatus(w, ms)
}

// reportQueryOrSync returns address-data for the collection's members. For
// sync-collection only members whose change number exceeds the client's token
// are returned, the response carries a fresh sync-token, and members removed
// since the token are reported as 404 tombstones (RFC 6578). An addressbook-query
// applies the request's prop-filter/text-match against each member (RFC 6352 §8.6).
func (s *Server) reportQueryOrSync(w http.ResponseWriter, st *objectstore.Store, user, coll string, fid int64, sinceToken uint64, sync bool, filt *filter, ad *addrDataReq, allowPriv bool) {
	objs, err := st.ListFolderObjects(fid)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	ms := &multistatus{}
	filtered := filterReportObjects(st, objs, sinceToken, sync, allowPriv)
	for i := range filtered {
		o := filtered[i]
		data, err := addressData(st, o.ID)
		if err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return
		}
		// addressbook-query: skip vCards that do not satisfy the filter (RFC 6352 §10.5).
		if !vcardMatches(filt, data) {
			continue
		}
		href := objectPathColl(user, coll, objectName(st, o.ID, ".vcf"))
		ms.Responses = append(ms.Responses, addressDataResponse(href, o.ChangeNumber, ad.bound(data)))
	}
	if sync {
		href := func(id int64) string {
			return objectPathColl(user, coll, objectName(st, id, ".vcf"))
		}
		if err := appendSyncTail(ms, st, fid, sinceToken, href); err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return
		}
	}
	s.writeMultistatus(w, ms)
}

// appendSyncTail closes a sync-collection response: each member removed since the
// client's token is reported as a 404 tombstone so the client deletes it locally,
// and the response carries the collection's fresh sync-token (RFC 6578).
func appendSyncTail(ms *multistatus, st *objectstore.Store, fid int64, sinceToken uint64, href func(id int64) string) error {
	deleted, err := st.DeletedObjectsSince(fid, sinceToken)
	if err != nil {
		return err
	}
	for _, d := range deleted {
		ms.Responses = append(ms.Responses, msResponse{Href: href(d.ID), Status: statusNotFound})
	}
	syncMax, err := st.FolderObjectsSyncMax(fid)
	if err != nil {
		return err
	}
	ms.SyncToken = syncToken(syncMax)
	return nil
}

// handleFreeBusy answers a CALDAV:free-busy-query (RFC 4791 §7.10): it aggregates
// the busy (non-transparent) VEVENTs overlapping the requested range into a
// VFREEBUSY component, returned as text/calendar.
func (s *Server) handleFreeBusy(w http.ResponseWriter, st *objectstore.Store, fid int64, tr *timeRange) {
	rangeStart, rangeEnd, okS, okE, valid := freeBusyRange(tr)
	if !valid {
		http.Error(w, "free-busy-query needs a valid time-range", http.StatusBadRequest)
		return
	}
	periods, err := busyPeriods(st, fid, rangeStart, rangeEnd, okS, okE)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	avail := availabilityFBPeriods(st, freeBusyWindow{start: rangeStart, end: rangeEnd, okS: okS, okE: okE})

	b := []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//CalDAV//EN\r\nBEGIN:VFREEBUSY\r\n")
	if okS {
		b = fmt.Appendf(b, "DTSTART:%s\r\n", formatICalUTCZ(rangeStart))
	}
	if okE {
		b = fmt.Appendf(b, "DTEND:%s\r\n", formatICalUTCZ(rangeEnd))
	}
	b = fmt.Appendf(b, "DTSTAMP:%s\r\n", formatICalUTCZ(time.Now()))
	for _, a := range avail {
		b = fmt.Appendf(b, "FREEBUSY;FBTYPE=%s:%s\r\n", a.fbType, a.span)
	}
	for _, p := range periods {
		b = fmt.Appendf(b, "FREEBUSY;FBTYPE=BUSY:%s\r\n", p)
	}
	b = append(b, "END:VFREEBUSY\r\nEND:VCALENDAR\r\n"...)
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	s.writeBody(w, b)
}

// freeBusyRange reads a free-busy-query's time-range. RFC 4791 7.10 requires
// exactly one time-range, and 9.9 requires at least one of start and end, each a
// UTC date-time, with end after start when both are set; valid is false for any
// request that breaks those rules. An absent bound leaves that side open.
func freeBusyRange(tr *timeRange) (start, end time.Time, okS, okE, valid bool) {
	if tr == nil {
		return start, end, false, false, false
	}
	start, okS = parseFilterTime(tr.Start)
	end, okE = parseFilterTime(tr.End)
	parsed := (tr.Start == "" || okS) && (tr.End == "" || okE)
	return start, end, okS, okE, parsed && (okS || okE) && rangeOrdered(start, end, okS, okE)
}

// rangeOrdered reports whether a time-range's end is after its start, which RFC
// 4791 9.9 requires only when both are set.
func rangeOrdered(start, end time.Time, okS, okE bool) bool {
	return !okS || !okE || end.After(start)
}

// addressData exports a stored contact to its vCard text.
func addressData(st *objectstore.Store, id int64) (string, error) {
	msg, err := st.OpenMessage(id)
	if err != nil {
		return "", err
	}
	vcf, err := oxvcard.Export(msg, vcardOptions(st))
	if err != nil {
		return "", err
	}
	return string(vcf), nil
}

// addressDataResponse builds a 200 response carrying a member's ETag and vCard.
func addressDataResponse(href string, cn uint64, data string) msResponse {
	return msResponse{
		Href: href,
		Propstat: []msPropstat{{
			Prop:   msProp{GetETag: etag(cn), AddressData: data},
			Status: statusOK,
		}},
	}
}

// reportCalMultiget returns calendar-data for each requested href, mirroring
// reportMultiget for the Calendar folder.
func (s *Server) reportCalMultiget(w http.ResponseWriter, st *objectstore.Store, user string, fid int64, hrefs []string, cd *calDataReq, allowPriv, omitTZ bool) {
	ms := &multistatus{}
	for _, h := range hrefs {
		name := path.Base(strings.TrimRight(h, "/"))
		if !validObjectName(name) {
			// The href is client-supplied in the REPORT body; a name that is not a
			// plain object segment (traversal, separators) names nothing in this
			// collection, so it is reported as a 404 rather than probing the store.
			ms.Responses = append(ms.Responses, msResponse{Href: h, Status: statusNotFound})
			continue
		}
		obj, found, err := findObjectByName(st, fid, ".ics", name)
		if err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return
		}
		if !found || (!allowPriv && isDAVPrivateObject(st, obj.ID)) {
			ms.Responses = append(ms.Responses, msResponse{Href: h, Status: statusNotFound})
			continue
		}
		data, err := calendarObjectDataForUser(st, fid, obj.ID, name, user)
		if err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return
		}
		shaped := shapeCalData(cd, data, omitTZ)
		ms.Responses = append(ms.Responses, calendarDataResponse(h, obj.ChangeNumber, shaped))
	}
	s.writeMultistatus(w, ms)
}

func shapeCalData(cd *calDataReq, data string, omitTZ bool) string {
	shaped := cd.bound(data)
	if omitTZ {
		shaped = string(oxcical.StripStandardVTimezones([]byte(shaped)))
	}
	return shaped
}

func (s *Server) reportCalQueryOrSync(w http.ResponseWriter, st *objectstore.Store, user, coll string, fid int64, sinceToken uint64, sync bool, filt *filter, cd *calDataReq, allowPriv, omitTZ bool, reportZone *time.Location) {
	objs, err := calQueryObjects(st, fid, sync, filt)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	ms := &multistatus{}
	filtered := filterReportObjects(st, objs, sinceToken, sync, allowPriv)
	for i := range filtered {
		o := filtered[i]
		name := objectName(st, o.ID, ".ics")
		data, err := calendarObjectDataForUser(st, fid, o.ID, name, user)
		if err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return
		}
		// calendar-query: skip objects that do not satisfy the filter (RFC 4791 §9.7).
		if !calendarMatchesWithZone(filt, data, reportZone) {
			continue
		}
		href := calObjectPathColl(user, coll, name)
		ms.Responses = append(ms.Responses, calendarDataResponse(href, o.ChangeNumber, shapeCalData(cd, data, omitTZ)))
	}
	if sync {
		href := func(id int64) string {
			return calObjectPathColl(user, coll, objectName(st, id, ".ics"))
		}
		if err := appendSyncTail(ms, st, fid, sinceToken, href); err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return
		}
	}
	s.writeMultistatus(w, ms)
}

func filterReportObjects(st *objectstore.Store, objs []objectstore.FolderObject, sinceToken uint64, sync, allowPriv bool) []objectstore.FolderObject {
	out := make([]objectstore.FolderObject, 0, len(objs))
	for i := range objs {
		o := objs[i]
		if sync && o.ChangeNumber <= sinceToken {
			continue
		}
		if !allowPriv && isDAVPrivateObject(st, o.ID) {
			continue
		}
		out = append(out, o)
	}
	return out
}
func calendarData(st *objectstore.Store, id int64) (string, error) {
	msg, err := st.OpenMessage(id)
	if err != nil {
		return "", err
	}
	return exportCalWithAttachments(st, int64(mapi.PrivateFIDCalendar), id, msg, "", "")
}

func calendarObjectData(st *objectstore.Store, fid, id int64, uid string) (string, error) {
	return calendarObjectDataForUser(st, fid, id, uid, "")
}

func calendarObjectDataForUser(st *objectstore.Store, fid, id int64, uid, user string) (string, error) {
	switch fid {
	case int64(mapi.PrivateFIDTasks):
		msg, err := st.OpenMessage(id)
		if err != nil {
			return "", err
		}
		tk, err := oxtask.FromProps(msg.Props, st.GetNamedPropIDs)
		if err != nil {
			return "", err
		}
		stored, err := taskUID(st, msg, uid)
		if err != nil {
			return "", err
		}
		return string(oxcical.ExportVTODO(tk, stored, time.Time{})), nil
	case int64(mapi.PrivateFIDJournal):
		msg, err := st.OpenMessage(id)
		if err != nil {
			return "", err
		}
		return string(oxcical.ExportVJournal(msg, uid)), nil
	default:
		msg, err := st.OpenMessage(id)
		if err != nil {
			return "", err
		}
		return exportCalWithAttachments(st, fid, id, msg, uid, user)
	}
}

// calendarDataResponse builds a 200 response carrying a member's ETag and iCalendar.
// A scheduling object (one carrying an ORGANIZER) also reports its CALDAV:schedule-tag
// (RFC 6638 3.2.10); a plain appointment or a VTODO does not.
func calendarDataResponse(href string, cn uint64, data string) msResponse {
	prop := msProp{GetETag: etag(cn), CalendarData: data}
	if isSchedulingBody(data) {
		prop.ScheduleTag = scheduleTag(cn)
	}
	return msResponse{
		Href:     href,
		Propstat: []msPropstat{{Prop: prop, Status: statusOK}},
	}
}

// parseSyncToken extracts the change-number high-water mark from a sync token.
// An empty or unrecognized token means an initial sync (everything is new).
func parseSyncToken(token string) uint64 {
	const prefix = "hermex:sync:"
	if !strings.HasPrefix(token, prefix) {
		return 0
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(token, prefix), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// calQueryObjects lists the members a calendar-query has to consider. When the
// request is the ordinary "give me the VEVENTs in this range" query, the store
// applies the range and the loop never builds calendar-data for an object outside
// it; every other shape (a sync-collection, a filter over several components, an
// is-not-defined branch, an unparseable bound) falls back to the full listing.
//
// The pre-filter is sound only because compSatisfies ANDs its child comp-filters:
// with exactly one VEVENT child carrying the range, an object that fails the range
// fails the whole filter. It is also wider than that test, so an object it keeps is
// still judged by calendarMatches.
func calQueryObjects(st *objectstore.Store, fid int64, sync bool, filt *filter) ([]objectstore.FolderObject, error) {
	tr, ok := soleEventTimeRange(sync, filt)
	if !ok {
		return st.ListFolderObjects(fid)
	}
	start, okS := parseFilterTime(tr.Start)
	end, okE := parseFilterTime(tr.End)
	if !okS || !okE {
		return st.ListFolderObjects(fid)
	}
	startTag, endTag, ok := st.AppointmentTimeTags()
	if !ok {
		return st.ListFolderObjects(fid)
	}
	inWin, err := st.ListFolderObjectsInWindow(fid, startTag, endTag, start, end)
	if err != nil {
		return nil, err
	}
	ids, nErr := st.GetNamedPropIDs(false, []mapi.PropertyName{mapi.NameRecurring})
	if nErr != nil || len(ids) != 1 || ids[0] == 0 {
		return inWin, nil
	}
	recurObjs, rErr := st.ListFolderObjectsWithFlag(fid, mapi.MakeTag(ids[0], mapi.PtBoolean))
	if rErr != nil {
		return inWin, nil
	}
	return mergeDAVFolderObjects(inWin, recurObjs), nil
}

func mergeDAVFolderObjects(a, b []objectstore.FolderObject) []objectstore.FolderObject {
	seen := make(map[int64]bool, len(a))
	for i := range a {
		seen[a[i].ID] = true
	}
	for i := range b {
		if !seen[b[i].ID] {
			seen[b[i].ID] = true
			a = append(a, b[i])
		}
	}
	return a
}

// soleEventTimeRange returns the time-range of a filter shaped exactly as
// VCALENDAR > VEVENT[time-range], the query every calendar client sends for a view.
// Any other shape reports false, because only this one lets the range decide the
// whole filter.
func soleEventTimeRange(sync bool, filt *filter) (*timeRange, bool) {
	if sync || filt == nil || len(filt.CompFilters) != 1 {
		return nil, false
	}
	cal := filt.CompFilters[0]
	if cal.IsNotDefined != nil || !strings.EqualFold(cal.Name, "VCALENDAR") || len(cal.CompFilters) != 1 {
		return nil, false
	}
	ev := cal.CompFilters[0]
	if ev.IsNotDefined != nil || !strings.EqualFold(ev.Name, "VEVENT") || ev.TimeRange == nil {
		return nil, false
	}
	return ev.TimeRange, true
}
