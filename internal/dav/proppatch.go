package dav

import (
	"bytes"
	"encoding/xml"
	"net/http"
	"strings"
	"time"

	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/serve"
)

// propUpdate is a PROPPATCH request body (RFC 4918 §14.19): an ordered list of set
// and remove instructions, each carrying arbitrary property elements.
type propUpdate struct {
	XMLName xml.Name       `xml:"DAV: propertyupdate"`
	Ops     []propUpdateOp `xml:",any"`
}

// propUpdateOp is one <set> or <remove> instruction; XMLName.Local distinguishes them.
type propUpdateOp struct {
	XMLName xml.Name
	Prop    propNodes `xml:"DAV: prop"`
}

// propNodes captures the arbitrary property elements inside a <prop>.
type propNodes struct {
	Nodes []rawProp `xml:",any"`
}

// rawProp captures one property element: its qualified name and verbatim content.
type rawProp struct {
	XMLName  xml.Name
	InnerXML string `xml:",innerxml"`
}

// protectedProps are live/computed properties a client may not set or remove; an
// attempt fails the whole PROPPATCH (RFC 4918 §9.2, cannot-modify-protected-property).
var protectedProps = map[string]bool{
	nsDAV + " resourcetype":                        true,
	nsDAV + " getetag":                             true,
	nsDAV + " getcontentlength":                    true,
	nsDAV + " getcontenttype":                      true,
	nsDAV + " getlastmodified":                     true,
	nsDAV + " lockdiscovery":                       true,
	nsDAV + " supportedlock":                       true,
	nsDAV + " supported-report-set":                true,
	nsDAV + " sync-token":                          true,
	nsDAV + " current-user-principal":              true,
	nsDAV + " principal-URL":                       true,
	nsDAV + " current-user-privilege-set":          true,
	nsDAV + " owner":                               true,
	nsDAV + " acl":                                 true,
	nsDAV + " supported-privilege-set":             true,
	nsDAV + " acl-restrictions":                    true,
	nsDAV + " principal-collection-set":            true,
	nsDAV + " quota-used-bytes":                    true,
	nsDAV + " quota-available-bytes":               true,
	nsCS + " getctag":                              true,
	nsCS + " calendar-proxy-read-for":              true,
	nsCS + " calendar-proxy-write-for":             true,
	nsDAV + " group-membership":                    true,
	nsCalDAV + " supported-calendar-component-set": true,
	nsCalDAV + " supported-rscale-set":             true,
	nsCalDAV + " max-attachment-size":              true,
	nsCalDAV + " max-attachments-per-resource":     true,
	nsCalDAV + " managed-attachments-server-URL":   true,
}

// displayNameKey is the one computed property a client may also set; storing it as a
// dead property lets PROPFIND replay the client's label in place of the default.
const displayNameKey = nsDAV + " displayname"

// handleProppatch sets and removes WebDAV dead properties on a calendar or address
// book collection (RFC 4918 §9.2). Instructions are applied atomically: if any names
// a protected property, nothing changes and the response reports 403 for those and
// 424 for the rest.
func (s *Server) handleProppatch(w http.ResponseWriter, r *http.Request, mailbox string) {
	dp := classify(r.URL.Path)
	isCal := strings.HasPrefix(r.URL.Path, "/dav/calendars/")
	if dp.kind == kindCalHomeSet || dp.kind == kindScheduleInbox {
		s.handleAvailabilityProppatch(w, r, mailbox)
		return
	}
	if !proppatchableCollection(dp.kind, isCal, strings.HasPrefix(r.URL.Path, "/dav/addressbooks/")) {
		http.Error(w, "PROPPATCH is supported only on collections", http.StatusForbidden)
		return
	}
	pu, ok := s.parsePropUpdate(w, r)
	if !ok {
		return
	}
	st, fid, ok := s.openProppatchCollection(w, mailbox, isCal, dp.collection)
	if !ok {
		return
	}
	defer s.closeStore(st)
	s.applyAndReplyProppatch(w, r, st, fid, isCal, proppatchInstructions(pu))
}

func (s *Server) openProppatchCollection(w http.ResponseWriter, mailbox string, isCal bool, coll string) (*objectstore.Store, int64, bool) {
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return nil, 0, false
	}
	fid, found, err := collectionByKind(st, isCal, coll)
	if err != nil {
		s.closeStore(st)
		s.davError(w, err, http.StatusInternalServerError)
		return nil, 0, false
	}
	if !found {
		s.closeStore(st)
		http.Error(w, "no such collection", http.StatusNotFound)
		return nil, 0, false
	}
	return st, fid, true
}

func (s *Server) applyAndReplyProppatch(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid int64, isCal bool, instrs []proppatchInstruction) {
	if hasProtected(instrs) {
		s.writeMultistatus(w, protectedRefusal(r.URL.Path, instrs))
		return
	}
	if isCal && !s.validateCalTimezoneInstrs(w, instrs) {
		return
	}
	okNames, err := applyProppatch(st, fid, isCal, instrs)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	s.writeMultistatus(w, &multistatus{Responses: []msResponse{{
		Href:     r.URL.Path,
		Propstat: []msPropstat{{Prop: msProp{Extra: []byte(strings.Join(okNames, ""))}, Status: statusOK}},
	}}})
}

func currentUTCYear() int {
	return time.Now().UTC().Year()
}

func (s *Server) validateCalTimezoneInstrs(w http.ResponseWriter, instrs []proppatchInstruction) bool {
	for i := range instrs {
		in := instrs[i]
		if in.remove {
			continue
		}
		if in.key == objectstore.CalTimezonePropKey {
			raw := decodeXMLText(in.node.InnerXML)
			if _, _, err := oxcical.ValidateCalendarTimezone([]byte(raw)); err != nil {
				s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-calendar-data")
				return false
			}
		}
		if in.key == objectstore.CalTimezoneIDPropKey {
			rawID := strings.TrimSpace(decodeXMLText(in.node.InnerXML))
			if _, ok := oxcical.CanonicalZoneID(rawID); !ok {
				s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-timezone")
				return false
			}
		}
	}
	return true
}

func (s *Server) handleAvailabilityProppatch(w http.ResponseWriter, r *http.Request, mailbox string) {
	pu, ok := s.parsePropUpdate(w, r)
	if !ok {
		return
	}
	instrs := proppatchInstructions(pu)
	if !allAvailabilityProps(instrs) {
		s.writeMultistatus(w, allForbiddenRefusal(r.URL.Path, instrs))
		return
	}
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	defer s.closeStore(st)

	okNames, failed := s.applyAvailabilityInstrs(w, st, instrs)
	if failed {
		return
	}
	s.writeMultistatus(w, &multistatus{Responses: []msResponse{{
		Href: r.URL.Path,
		Propstat: []msPropstat{{
			Prop:   msProp{Extra: []byte(strings.Join(okNames, ""))},
			Status: statusOK,
		}},
	}}})
}

func allAvailabilityProps(instrs []proppatchInstruction) bool {
	if len(instrs) == 0 {
		return false
	}
	for _, in := range instrs {
		if in.key != objectstore.CalAvailabilityPropKey {
			return false
		}
	}
	return true
}

func allForbiddenRefusal(href string, instrs []proppatchInstruction) *multistatus {
	var bad []string
	for _, in := range instrs {
		bad = append(bad, propNameElement(in.node.XMLName))
	}
	return &multistatus{Responses: []msResponse{{
		Href: href,
		Propstat: []msPropstat{{
			Prop:   msProp{Extra: []byte(strings.Join(bad, ""))},
			Status: statusForbidden,
		}},
	}}}
}

func (s *Server) applyAvailabilityInstrs(w http.ResponseWriter, st *objectstore.Store, instrs []proppatchInstruction) ([]string, bool) {
	var okNames []string
	for _, in := range instrs {
		if in.remove {
			if err := st.RemoveCalendarAvailability(); err != nil {
				s.davError(w, err, http.StatusInternalServerError)
				return nil, true
			}
			okNames = append(okNames, propNameElement(in.node.XMLName))
			continue
		}
		raw := decodeXMLText(in.node.InnerXML)
		if err := oxcical.ValidateAvailability(raw); err != nil {
			s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-calendar-data")
			return nil, true
		}
		if wh, okWH := oxcical.VAvailabilityToWorkHours(raw); okWH {
			if err := st.SetWorkHours(wh); err != nil {
				s.davError(w, err, http.StatusInternalServerError)
				return nil, true
			}
		}
		if err := st.SetCalendarAvailability(raw); err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return nil, true
		}
		okNames = append(okNames, propNameElement(in.node.XMLName))
	}
	return okNames, false
}

func decodeXMLText(inner string) string {
	dec := xml.NewDecoder(bytes.NewReader([]byte("<x>" + inner + "</x>")))
	var out string
	if err := dec.Decode(&out); err == nil {
		return out
	}
	return inner
}

// proppatchableCollection reports whether the path names a collection PROPPATCH may
// write to. The dead properties live on the collection folder, so an object path or
// a home set is refused.
func proppatchableCollection(kind resourceKind, isCal, isCard bool) bool {
	switch {
	case isCal:
		return kind == kindCalendar
	case isCard:
		return kind == kindAddressbook
	default:
		return false
	}
}

// parsePropUpdate reads and unmarshals the PROPPATCH body. On failure the response
// is already written.
func (s *Server) parsePropUpdate(w http.ResponseWriter, r *http.Request) (propUpdate, bool) {
	var pu propUpdate
	body, err := serve.ReadBody(r.Body, s.vcardLimit())
	if err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return pu, false
	}
	if err := xml.Unmarshal(body, &pu); err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return pu, false
	}
	return pu, true
}

// proppatchInstruction is one set or remove the request asked for.
type proppatchInstruction struct {
	remove bool
	key    string
	node   rawProp
}

// proppatchInstructions flattens the request's set/remove operations into one
// list, in document order, which is the order they are applied in.
func proppatchInstructions(pu propUpdate) []proppatchInstruction {
	var instrs []proppatchInstruction
	for _, op := range pu.Ops {
		remove := op.XMLName.Local == "remove"
		for _, n := range op.Prop.Nodes {
			instrs = append(instrs, proppatchInstruction{remove: remove, key: propKey(n.XMLName), node: n})
		}
	}
	return instrs
}

// hasProtected reports whether any instruction names a property the server owns.
func hasProtected(instrs []proppatchInstruction) bool {
	for _, in := range instrs {
		if protectedProps[in.key] {
			return true
		}
	}
	return false
}

// protectedRefusal builds the multistatus refusing the whole request: the
// protected properties are forbidden and every other one fails as a dependency.
func protectedRefusal(href string, instrs []proppatchInstruction) *multistatus {
	var bad, dependent []string
	for _, in := range instrs {
		if protectedProps[in.key] {
			bad = append(bad, propNameElement(in.node.XMLName))
		} else {
			dependent = append(dependent, propNameElement(in.node.XMLName))
		}
	}
	resp := msResponse{Href: href}
	resp.Propstat = append(resp.Propstat, msPropstat{
		Prop:   msProp{Extra: []byte(strings.Join(bad, ""))},
		Status: statusForbidden,
	})
	if len(dependent) > 0 {
		resp.Propstat = append(resp.Propstat, msPropstat{
			Prop:   msProp{Extra: []byte(strings.Join(dependent, ""))},
			Status: statusFailedDependency,
		})
	}
	return &multistatus{Responses: []msResponse{resp}}
}

// applyProppatch writes every instruction to the collection's dead properties and
// returns the property-name elements the response reports as applied.
func applyProppatch(st *objectstore.Store, fid int64, isCal bool, instrs []proppatchInstruction) ([]string, error) {
	var okNames []string
	for _, in := range instrs {
		if isCal && isCalendarTimezoneKey(in.key) {
			if err := applyCalendarTimezoneInstr(st, fid, in); err != nil {
				return nil, err
			}
			okNames = append(okNames, propNameElement(in.node.XMLName))
			continue
		}
		if in.remove {
			if err := st.RemoveDeadProp(fid, in.key); err != nil {
				return nil, err
			}
		} else if err := st.SetDeadProp(fid, in.key, propValueElement(in.node)); err != nil {
			return nil, err
		}
		okNames = append(okNames, propNameElement(in.node.XMLName))
	}
	return okNames, nil
}

func isCalendarTimezoneKey(key string) bool {
	return key == objectstore.CalTimezonePropKey || key == objectstore.CalTimezoneIDPropKey
}

func applyCalendarTimezoneInstr(st *objectstore.Store, fid int64, in proppatchInstruction) error {
	if in.remove {
		if in.key == objectstore.CalTimezonePropKey {
			return st.RemoveCalendarTimezone(fid)
		}
		return st.RemoveCalendarTimezoneID(fid)
	}
	val := strings.TrimSpace(decodeXMLText(in.node.InnerXML))
	if in.key == objectstore.CalTimezonePropKey {
		norm, tzid, err := oxcical.ValidateCalendarTimezone([]byte(val))
		if err != nil {
			return err
		}
		if err := st.SetCalendarTimezone(fid, string(norm)); err != nil {
			return err
		}
		if tzid != "" {
			return st.SetCalendarTimezoneID(fid, tzid)
		}
		return nil
	}
	canon, ok := oxcical.CanonicalZoneID(val)
	if !ok {
		return oxcical.ErrInvalidTimezone()
	}
	if err := st.SetCalendarTimezoneID(fid, canon); err != nil {
		return err
	}
	if loc := oxcical.ZoneByID(canon); loc != nil {
		nowYear := currentUTCYear()
		vtz := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//CalDAV//EN\r\n" +
			strings.Join(oxcical.VTimezoneNormalized(loc, nowYear, nowYear+1), "\r\n") +
			"\r\nEND:VCALENDAR\r\n"
		return st.SetCalendarTimezone(fid, vtz)
	}
	return nil
}

// applyDeadProps attaches a collection's stored dead properties to a PROPFIND prop
// set: each is appended verbatim, and a stored DAV:displayname replaces the computed
// one so the client's chosen label is not duplicated.
func applyDeadProps(prop *msProp, dead []objectstore.DeadProp) {
	if len(dead) == 0 {
		return
	}
	var b []byte
	for _, d := range dead {
		if d.Name == objectstore.CalAvailabilityPropKey || isCalendarTimezoneKey(d.Name) {
			continue
		}
		if d.Name == displayNameKey {
			prop.DisplayName = ""
		}
		b = append(b, d.Raw...)
	}
	prop.Extra = b
}

// propKey is the "{namespace} local" identity of a property element.
func propKey(n xml.Name) string { return n.Space + " " + n.Local }

// propNameElement renders an empty property element (for a propstat <prop>), with
// the namespace as a default declaration so it stands alone.
func propNameElement(n xml.Name) string {
	if n.Space == "" {
		return "<" + n.Local + "/>"
	}
	return "<" + n.Local + ` xmlns="` + escapeAttr(n.Space) + `"/>`
}

// propValueElement renders a property element with its stored value, replayed
// verbatim by PROPFIND.
func propValueElement(p rawProp) string {
	if p.XMLName.Space == "" {
		return "<" + p.XMLName.Local + ">" + p.InnerXML + "</" + p.XMLName.Local + ">"
	}
	return "<" + p.XMLName.Local + ` xmlns="` + escapeAttr(p.XMLName.Space) + `">` +
		p.InnerXML + "</" + p.XMLName.Local + ">"
}

// escapeAttr escapes the XML attribute-significant characters in a namespace URI.
func escapeAttr(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;")
	return r.Replace(s)
}
