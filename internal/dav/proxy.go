package dav

import (
	"encoding/xml"
	"net/http"
	"slices"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
)

const (
	proxyReadName  = "calendar-proxy-read"
	proxyWriteName = "calendar-proxy-write"

	proxyReadRights  = mapi.FrightsReadAny | mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed
	proxyWriteRights = proxyReadRights | mapi.FrightsCreate | mapi.FrightsEditOwned | mapi.FrightsEditAny | mapi.FrightsDeleteOwned | mapi.FrightsDeleteAny
	groupMemberKey   = nsDAV + " group-member-set"
)

func proxyReadPath(user string) string  { return principalPath(user) + proxyReadName + "/" }
func proxyWritePath(user string) string { return principalPath(user) + proxyWriteName + "/" }

func classifyPrincipal(parts []string) davPath {
	if len(parts) < 3 || parts[2] == "" {
		return davPath{kind: kindUnknown}
	}
	if len(parts) == 3 {
		return davPath{kind: kindPrincipal, user: parts[2]}
	}
	if len(parts) == 4 {
		switch parts[3] {
		case proxyReadName:
			return davPath{kind: kindProxyRead, user: parts[2]}
		case proxyWriteName:
			return davPath{kind: kindProxyWrite, user: parts[2]}
		}
	}
	return davPath{kind: kindUnknown}
}

func supportedRScaleSetXML() *supportedRScaleSet {
	scales := oxcical.SupportedRScales()
	return &supportedRScaleSet{Scales: scales}
}

func isProxyWriteEntry(rights uint32) bool {
	return rights&(mapi.FrightsCreate|mapi.FrightsEditAny) == (mapi.FrightsCreate | mapi.FrightsEditAny)
}

func isProxyReadEntry(rights uint32) bool {
	return rights&mapi.FrightsReadAny != 0 && !isProxyWriteEntry(rights)
}

func (s *Server) proxyGroupResponse(mailbox, owner string, write bool) (msResponse, error) {
	hrefs, err := proxyMembersSafe(s, mailbox, owner, write)
	if err != nil {
		return msResponse{}, err
	}
	pPath := proxyReadPath(owner)
	rt := &resourceType{Principal: empty, CalendarProxyRead: empty}
	display := "Calendar Proxy Read"
	if write {
		pPath = proxyWritePath(owner)
		rt = &resourceType{Principal: empty, CalendarProxyWrite: empty}
		display = "Calendar Proxy Write"
	}
	return msResponse{
		Href: pPath,
		Propstat: []msPropstat{{
			Prop: msProp{
				ResourceType:       rt,
				DisplayName:        display,
				PrincipalURL:       &href{Href: pPath},
				Owner:              &href{Href: principalPath(owner)},
				CurrentUserPrivSet: ownerPrivilegeSet(),
				GroupMemberSet:     &hrefSet{Hrefs: hrefs},
			},
			Status: statusOK,
		}},
	}, nil
}

func proxyMembersSafe(s *Server, mailbox, owner string, write bool) ([]string, error) {
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return nil, err
	}
	defer s.closeStore(st)
	return listProxyMemberHrefs(st, owner, write)
}

func matchesProxyKind(rights uint32, write bool) bool {
	if write {
		return isProxyWriteEntry(rights)
	}
	return isProxyReadEntry(rights)
}

func listProxyMemberHrefs(st *objectstore.Store, owner string, write bool) ([]string, error) {
	entries, err := st.ListPermissions(int64(mapi.PrivateFIDCalendar))
	if err != nil {
		return nil, err
	}
	var hrefs []string
	for _, e := range entries {
		if !isManageableProxyEntry(e, owner) || !matchesProxyKind(e.Rights, write) {
			continue
		}
		hrefs = append(hrefs, principalPath(strings.ToLower(strings.TrimSpace(e.Name))))
	}
	slices.Sort(hrefs)
	return hrefs, nil
}

func (s *Server) proxyForLists(user string) (readFor, writeFor, membership []string, err error) {
	shared, err := s.readableShared(user, int64(mapi.PrivateFIDCalendar))
	if err != nil {
		return nil, nil, nil, err
	}
	for _, c := range shared {
		owner := c.owner.Address
		if isProxyWriteEntry(c.rights) {
			writeFor = append(writeFor, principalPath(owner))
			membership = append(membership, proxyWritePath(owner))
			continue
		}
		if isProxyReadEntry(c.rights) {
			readFor = append(readFor, principalPath(owner))
			membership = append(membership, proxyReadPath(owner))
		}
	}
	slices.Sort(readFor)
	slices.Sort(writeFor)
	slices.Sort(membership)
	return readFor, writeFor, membership, nil
}

func (s *Server) applyRequestedProxyProps(rs []msResponse, kind resourceKind, pathUser string, want map[string]bool) error {
	if len(want) == 0 {
		return nil
	}
	if kind == kindCalHomeSet || kind == kindCalendar {
		applySupportedRScale(rs, want["supported-rscale-set"])
		return nil
	}
	if kind != kindPrincipal {
		return nil
	}
	needRead := want["calendar-proxy-read-for"]
	needWrite := want["calendar-proxy-write-for"]
	needMem := want["group-membership"]
	if !needRead && !needWrite && !needMem {
		return nil
	}
	readFor, writeFor, membership, err := s.proxyForLists(pathUser)
	if err != nil {
		return err
	}
	setPrincipalProxyFields(rs, pathUser, needRead, needWrite, needMem, readFor, writeFor, membership)
	return nil
}

func applySupportedRScale(rs []msResponse, want bool) {
	if !want {
		return
	}
	rsSet := supportedRScaleSetXML()
	for i := range rs {
		for j := range rs[i].Propstat {
			rs[i].Propstat[j].Prop.SupportedRScaleSet = rsSet
		}
	}
}

func setPrincipalProxyFields(rs []msResponse, pathUser string, needRead, needWrite, needMem bool, readFor, writeFor, membership []string) {
	targetHref := principalPath(pathUser)
	for i := range rs {
		if rs[i].Href != targetHref {
			continue
		}
		for j := range rs[i].Propstat {
			p := &rs[i].Propstat[j].Prop
			if needRead {
				p.CalendarProxyReadFor = &hrefSet{Hrefs: readFor}
			}
			if needWrite {
				p.CalendarProxyWriteFor = &hrefSet{Hrefs: writeFor}
			}
			if needMem {
				p.GroupMembership = &hrefSet{Hrefs: membership}
			}
		}
	}
}

// handleProxyProppatch updates DAV:group-member-set on the owner's
// calendar-proxy-read or calendar-proxy-write group principal resource.
func (s *Server) handleProxyProppatch(w http.ResponseWriter, r *http.Request, caller, mailbox string, write bool) {
	dp := classify(r.URL.Path)
	if !strings.EqualFold(caller, dp.user) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pu, ok := s.parsePropUpdate(w, r)
	if !ok {
		return
	}
	instrs := proppatchInstructions(pu)
	members, instrOK := s.extractProxyMembers(w, r, dp.user, instrs)
	if !instrOK {
		return
	}
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	defer s.closeStore(st)
	if err := replaceProxyMembers(st, dp.user, members, write); err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	s.writeMultistatus(w, &multistatus{Responses: []msResponse{{
		Href:     r.URL.Path,
		Propstat: []msPropstat{{Prop: msProp{Extra: []byte(`<group-member-set xmlns="DAV:"/>`)}, Status: statusOK}},
	}}})
}

func proxyProtectedRefusal(href string, instrs []proppatchInstruction) *multistatus {
	var bad, dependent []string
	for _, in := range instrs {
		if in.key != groupMemberKey {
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

func (s *Server) extractProxyMembers(w http.ResponseWriter, r *http.Request, owner string, instrs []proppatchInstruction) ([]string, bool) {
	for i := range instrs {
		if instrs[i].key != groupMemberKey {
			s.writeMultistatus(w, proxyProtectedRefusal(r.URL.Path, instrs))
			return nil, false
		}
	}
	var rawHrefs []string
	for i := range instrs {
		if instrs[i].remove {
			rawHrefs = nil
			continue
		}
		parsed, err := parseGroupMemberHrefs(instrs[i].node.InnerXML)
		if err != nil {
			http.Error(w, "invalid group-member-set", http.StatusBadRequest)
			return nil, false
		}
		rawHrefs = parsed
	}
	return s.validateProxyTargets(w, owner, rawHrefs)
}

func parseGroupMemberHrefs(inner string) ([]string, error) {
	var wrapper struct {
		Hrefs []string `xml:"DAV: href"`
	}
	wrapped := `<wrap xmlns:D="DAV:" xmlns="DAV:">` + inner + `</wrap>`
	if err := xml.Unmarshal([]byte(wrapped), &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Hrefs, nil
}

func (s *Server) validateProxyTargets(w http.ResponseWriter, owner string, hrefs []string) ([]string, bool) {
	seen := map[string]bool{}
	var out []string
	for _, raw := range hrefs {
		target, valid := parseACLPrincipalHref(owner, &davPrincipal{Href: raw})
		if !valid || strings.EqualFold(target, owner) {
			s.writeDAVError(w, http.StatusForbidden, nsDAV, "recognized-principal")
			return nil, false
		}
		if _, exists := s.accounts.Resolve(target); !exists {
			s.writeDAVError(w, http.StatusForbidden, nsDAV, "recognized-principal")
			return nil, false
		}
		reach, err := directory.MayReach(s.accounts, target, owner)
		if err != nil || !reach {
			s.writeDAVError(w, http.StatusForbidden, nsDAV, "allowed-principal")
			return nil, false
		}
		lower := strings.ToLower(target)
		if !seen[lower] {
			seen[lower] = true
			out = append(out, lower)
		}
	}
	return out, true
}

func replaceProxyMembers(st *objectstore.Store, owner string, desired []string, write bool) error {
	fid := int64(mapi.PrivateFIDCalendar)
	existing, err := st.ListPermissions(fid)
	if err != nil {
		return err
	}
	want := make(map[string]bool, len(desired))
	for _, u := range desired {
		want[u] = true
	}
	rights := uint32(proxyReadRights)
	if write {
		rights = uint32(proxyWriteRights)
	}
	changes := buildProxyPermChanges(existing, owner, want, rights, write)
	return st.ModifyPermissions(fid, false, changes)
}

func isManageableProxyEntry(e objectstore.PermissionEntry, owner string) bool {
	name := strings.ToLower(strings.TrimSpace(e.Name))
	if e.MemberID == mapi.MemberIDDefault || e.MemberID == mapi.MemberIDAnonymous {
		return false
	}
	return name != "" && !strings.EqualFold(name, owner) && e.Rights&mapi.FrightsOwner == 0
}

func proxyPermChangeForEntry(e objectstore.PermissionEntry, want map[string]bool, rights uint32, write bool) (change objectstore.PermissionChange, matched, hasChange bool) {
	name := strings.ToLower(strings.TrimSpace(e.Name))
	if want[name] {
		if e.Rights != rights {
			return objectstore.PermissionChange{Op: objectstore.PermAdd, Username: name, Rights: rights}, true, true
		}
		return objectstore.PermissionChange{}, true, false
	}
	if matchesProxyKind(e.Rights, write) {
		return objectstore.PermissionChange{Op: objectstore.PermRemove, MemberID: e.MemberID}, false, true
	}
	return objectstore.PermissionChange{}, false, false
}

func buildProxyPermChanges(existing []objectstore.PermissionEntry, owner string, want map[string]bool, rights uint32, write bool) []objectstore.PermissionChange {
	var changes []objectstore.PermissionChange
	seen := map[string]bool{}
	for _, e := range existing {
		if !isManageableProxyEntry(e, owner) {
			continue
		}
		ch, matched, hasChange := proxyPermChangeForEntry(e, want, rights, write)
		if matched {
			seen[strings.ToLower(strings.TrimSpace(e.Name))] = true
		}
		if hasChange {
			changes = append(changes, ch)
		}
	}
	for name := range want {
		if !seen[name] {
			changes = append(changes, objectstore.PermissionChange{Op: objectstore.PermAdd, Username: name, Rights: rights})
		}
	}
	return changes
}
