package dav

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/serve"
)

// supportedPrivilegeTree builds DAV:supported-privilege-set (RFC 3744 §5.3).
func supportedPrivilegeTree() *supportedPrivilegeSet {
	return &supportedPrivilegeSet{Privileges: []supportedPrivilege{{
		Privilege:   privilege{All: empty},
		Description: privilegeDesc{Lang: "en", Text: "Any operation"},
		Sub: []supportedPrivilege{
			{
				Privilege:   privilege{Read: empty},
				Description: privilegeDesc{Lang: "en", Text: "Read objects"},
				Sub: []supportedPrivilege{
					{Privilege: privilege{ReadACL: empty}, Description: privilegeDesc{Lang: "en", Text: "Read ACL"}},
					{Privilege: privilege{ReadCurrentUserPrivilegeSet: empty}, Description: privilegeDesc{Lang: "en", Text: "Read current user privilege set"}},
					{Privilege: privilege{ReadFreeBusy: empty}, Description: privilegeDesc{Lang: "en", Text: "Read free/busy"}},
				},
			},
			{
				Privilege:   privilege{Write: empty},
				Description: privilegeDesc{Lang: "en", Text: "Write objects"},
				Sub: []supportedPrivilege{
					{Privilege: privilege{WriteContent: empty}, Description: privilegeDesc{Lang: "en", Text: "Write content"}},
					{Privilege: privilege{WriteProperties: empty}, Description: privilegeDesc{Lang: "en", Text: "Write properties"}},
					{Privilege: privilege{Bind: empty}, Description: privilegeDesc{Lang: "en", Text: "Create resources"}},
					{Privilege: privilege{Unbind: empty}, Description: privilegeDesc{Lang: "en", Text: "Delete resources"}},
				},
			},
			{Privilege: privilege{WriteACL: empty}, Description: privilegeDesc{Lang: "en", Text: "Write ACL"}},
		},
	}}}
}

func defaultACLRestrictions() *davACLRestrictions {
	return &davACLRestrictions{GrantOnly: empty, NoInvert: empty}
}

func principalCollectionHref() *href {
	return &href{Href: "/dav/principals/"}
}

// buildCollectionACL renders DAV:acl from MAPI folder permissions plus the
// protected owner ACE (RFC 3744 §5.5).
func buildCollectionACL(st *objectstore.Store, fid int64, ownerUser string) (*davACL, error) {
	entries, err := st.ListPermissions(fid)
	if err != nil {
		return nil, err
	}
	aces := []davACE{{
		Principal: &davPrincipal{Href: principalPath(ownerUser)},
		Grant:     &davGrantDeny{Privileges: []privilege{{All: empty}}},
		Protected: empty,
	}}
	for _, e := range entries {
		if e.Rights == 0 || strings.EqualFold(e.Name, ownerUser) {
			continue
		}
		p := aclPrincipalForEntry(e)
		if p == nil {
			continue
		}
		aces = append(aces, davACE{
			Principal: p,
			Grant:     &davGrantDeny{Privileges: rightsToDAVPrivileges(e.Rights)},
		})
	}
	return &davACL{ACEs: aces}, nil
}

func aclPrincipalForEntry(e objectstore.PermissionEntry) *davPrincipal {
	switch e.MemberID {
	case mapi.MemberIDDefault:
		return &davPrincipal{Authenticated: empty}
	case mapi.MemberIDAnonymous:
		return nil
	default:
		if strings.TrimSpace(e.Name) == "" {
			return nil
		}
		return &davPrincipal{Href: principalPath(e.Name)}
	}
}

func rightsToDAVPrivileges(rights uint32) []privilege {
	if rights&mapi.RightsAll == mapi.RightsAll {
		return []privilege{{All: empty}}
	}
	var out []privilege
	if rights&mapi.FrightsReadAny != 0 {
		out = append(out, privilege{Read: empty})
	}
	if rights&(mapi.FrightsFreeBusySimple|mapi.FrightsFreeBusyDetailed) != 0 {
		out = append(out, privilege{ReadFreeBusy: empty})
	}
	if rights&mapi.FrightsCreate != 0 {
		out = append(out, privilege{Bind: empty})
	}
	if rights&mapi.FrightsEditAny != 0 {
		out = append(out, privilege{WriteContent: empty})
	}
	if rights&mapi.FrightsEditOwned != 0 {
		out = append(out, privilege{WriteProperties: empty})
	}
	if rights&mapi.FrightsDeleteAny != 0 {
		out = append(out, privilege{Unbind: empty})
	}
	if rights&mapi.FrightsOwner != 0 {
		out = append(out, privilege{ReadACL: empty}, privilege{WriteACL: empty})
	}
	return out
}

// writeDAVError writes an RFC 4918/3744/8607 <D:error> precondition XML body.
func (s *Server) writeDAVError(w http.ResponseWriter, status int, ns, elem string) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(status)
	var body []byte
	if ns == nsDAV || ns == "" {
		body = fmt.Appendf(nil, "%s<D:error xmlns:D=\"DAV:\"><D:%s/></D:error>\n", xml.Header, elem)
	} else {
		body = fmt.Appendf(nil, "%s<D:error xmlns:D=\"DAV:\" xmlns:C=\"%s\"><C:%s/></D:error>\n", xml.Header, ns, elem)
	}
	s.writeBody(w, body)
}

// handleACL implements the WebDAV ACL method (RFC 3744 §8.1) on calendar and
// addressbook collections with atomic replace semantics in MAPI permissions.
func (s *Server) handleACL(w http.ResponseWriter, r *http.Request, caller, mailbox string) {
	dp := classify(r.URL.Path)
	isCal := dp.kind == kindCalendar
	if !isCal && dp.kind != kindAddressbook {
		s.writeDAVError(w, http.StatusForbidden, nsDAV, "not-supported-privilege")
		return
	}
	aclReq, ok := s.parseACLRequest(w, r)
	if !ok {
		return
	}
	ownerUser := dp.user
	if ownerUser == "" {
		ownerUser = caller
	}
	st, fid, ok := s.openACLTarget(w, mailbox, isCal, dp.collection, caller, ownerUser)
	if !ok {
		return
	}
	defer s.closeStore(st)

	changes, ok := s.buildACLChanges(w, ownerUser, aclReq)
	if !ok {
		return
	}
	if err := st.ModifyPermissions(fid, true, changes); err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	s.auditACLChange(r, caller, ownerUser, r.URL.Path, len(changes))
	w.WriteHeader(http.StatusOK)
}

func (s *Server) parseACLRequest(w http.ResponseWriter, r *http.Request) (davACL, bool) {
	var aclReq davACL
	body, err := serve.ReadBody(r.Body, s.vcardLimit())
	if err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return aclReq, false
	}
	if err := xml.Unmarshal(body, &aclReq); err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return aclReq, false
	}
	return aclReq, true
}

func (s *Server) openACLTarget(w http.ResponseWriter, mailbox string, isCal bool, coll, caller, owner string) (*objectstore.Store, int64, bool) {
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
	if !strings.EqualFold(caller, owner) {
		ok, rerr := hasRights(st, fid, caller, mapi.FrightsOwner)
		if rerr != nil || !ok {
			s.closeStore(st)
			http.Error(w, "forbidden", http.StatusForbidden)
			return nil, 0, false
		}
	}
	return st, fid, true
}

func (s *Server) buildACLChanges(w http.ResponseWriter, owner string, req davACL) ([]objectstore.PermissionChange, bool) {
	seen := map[string]int{}
	var changes []objectstore.PermissionChange
	for _, ace := range req.ACEs {
		change, isProtectedOwner, ok := s.convertACE(w, owner, ace)
		if !ok {
			return nil, false
		}
		if isProtectedOwner {
			continue
		}
		key := aclChangeKey(change)
		if idx, dup := seen[key]; dup {
			changes[idx].Rights |= change.Rights
			continue
		}
		seen[key] = len(changes)
		changes = append(changes, change)
	}
	return changes, true
}

func aclChangeKey(c objectstore.PermissionChange) string {
	if c.Username == "" {
		return fmt.Sprintf("special:%d", c.MemberID)
	}
	return "user:" + strings.ToLower(c.Username)
}

func (s *Server) convertACE(w http.ResponseWriter, owner string, ace davACE) (objectstore.PermissionChange, bool, bool) {
	if ace.Deny != nil {
		s.writeDAVError(w, http.StatusForbidden, nsDAV, "grant-only")
		return objectstore.PermissionChange{}, false, false
	}
	if ace.Invert != nil {
		s.writeDAVError(w, http.StatusForbidden, nsDAV, "no-invert")
		return objectstore.PermissionChange{}, false, false
	}
	if ace.Principal == nil || ace.Grant == nil || len(ace.Grant.Privileges) == 0 {
		http.Error(w, "malformed ACE", http.StatusBadRequest)
		return objectstore.PermissionChange{}, false, false
	}
	rights, ok := davPrivilegesToRights(ace.Grant.Privileges)
	if !ok {
		s.writeDAVError(w, http.StatusForbidden, nsDAV, "not-supported-privilege")
		return objectstore.PermissionChange{}, false, false
	}
	return s.resolveACEPrincipal(w, owner, ace, rights)
}

func (s *Server) resolveACEPrincipal(w http.ResponseWriter, owner string, ace davACE, rights uint32) (objectstore.PermissionChange, bool, bool) {
	if ace.Principal.Authenticated != nil {
		if ace.Protected != nil {
			s.writeDAVError(w, http.StatusForbidden, nsDAV, "no-protected-ace-conflict")
			return objectstore.PermissionChange{}, false, false
		}
		return objectstore.PermissionChange{Op: objectstore.PermAdd, MemberID: mapi.MemberIDDefault, Rights: rights}, false, true
	}
	if ace.Principal.Unauthenticated != nil || ace.Principal.All != nil {
		s.writeDAVError(w, http.StatusForbidden, nsDAV, "allowed-principal")
		return objectstore.PermissionChange{}, false, false
	}
	return s.resolveHrefACEPrincipal(w, owner, ace, rights)
}

func (s *Server) resolveHrefACEPrincipal(w http.ResponseWriter, owner string, ace davACE, rights uint32) (objectstore.PermissionChange, bool, bool) {
	target, valid := parseACLPrincipalHref(owner, ace.Principal)
	if !valid {
		s.writeDAVError(w, http.StatusForbidden, nsDAV, "recognized-principal")
		return objectstore.PermissionChange{}, false, false
	}
	if strings.EqualFold(target, owner) {
		if rights&mapi.RightsAll != mapi.RightsAll {
			s.writeDAVError(w, http.StatusForbidden, nsDAV, "no-protected-ace-conflict")
			return objectstore.PermissionChange{}, false, false
		}
		return objectstore.PermissionChange{}, true, true
	}
	if ace.Protected != nil {
		s.writeDAVError(w, http.StatusForbidden, nsDAV, "no-protected-ace-conflict")
		return objectstore.PermissionChange{}, false, false
	}
	return s.validateRemoteACLTarget(w, owner, target, rights)
}

func (s *Server) validateRemoteACLTarget(w http.ResponseWriter, owner, target string, rights uint32) (objectstore.PermissionChange, bool, bool) {
	if _, exists := s.accounts.Resolve(target); !exists {
		s.writeDAVError(w, http.StatusForbidden, nsDAV, "recognized-principal")
		return objectstore.PermissionChange{}, false, false
	}
	reach, err := directory.MayReach(s.accounts, target, owner)
	if err != nil || !reach {
		s.writeDAVError(w, http.StatusForbidden, nsDAV, "allowed-principal")
		return objectstore.PermissionChange{}, false, false
	}
	return objectstore.PermissionChange{
		Op:       objectstore.PermAdd,
		Username: strings.ToLower(target),
		Rights:   mapi.NormalizeRights(rights, true),
	}, false, true
}

func parseACLPrincipalHref(owner string, p *davPrincipal) (string, bool) {
	if p.Self != nil {
		return owner, true
	}
	raw := strings.TrimSpace(p.Href)
	if raw == "" || p.Property != nil {
		return "", false
	}
	if len(raw) >= 7 && strings.EqualFold(raw[:7], "mailto:") {
		addr := strings.TrimSpace(raw[7:])
		return addr, strings.Contains(addr, "@")
	}
	trimmed := strings.Trim(raw, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) == 3 && parts[0] == "dav" && parts[1] == "principals" && parts[2] != "" {
		return parts[2], true
	}
	return "", false
}

func davPrivilegesToRights(privs []privilege) (uint32, bool) {
	var rights uint32
	for _, p := range privs {
		mask, ok := onePrivilegeRights(p)
		if !ok {
			return 0, false
		}
		rights |= mask
	}
	return rights, rights != 0
}

func onePrivilegeRights(p privilege) (uint32, bool) {
	if len(p.Unknown) > 0 {
		return 0, false
	}
	if r, ok := readPrivilegeRights(p); ok {
		return r, true
	}
	return writePrivilegeRights(p)
}

func readPrivilegeRights(p privilege) (uint32, bool) {
	switch {
	case p.All != nil:
		return mapi.RightsAll | mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed, true
	case p.Read != nil:
		return mapi.FrightsReadAny | mapi.FrightsVisible | mapi.FrightsFreeBusySimple | mapi.FrightsFreeBusyDetailed, true
	case p.ReadFreeBusy != nil:
		return mapi.FrightsFreeBusySimple, true
	case p.ReadCurrentUserPrivilegeSet != nil:
		return mapi.FrightsVisible, true
	case p.ReadACL != nil:
		return mapi.FrightsVisible | mapi.FrightsOwner, true
	}
	return 0, false
}

func writePrivilegeRights(p privilege) (uint32, bool) {
	switch {
	case p.Write != nil:
		return mapi.FrightsCreate | mapi.FrightsEditAny | mapi.FrightsEditOwned | mapi.FrightsDeleteAny | mapi.FrightsDeleteOwned | mapi.FrightsVisible, true
	case p.WriteContent != nil:
		return mapi.FrightsEditAny | mapi.FrightsEditOwned | mapi.FrightsVisible, true
	case p.WriteProperties != nil:
		return mapi.FrightsEditOwned | mapi.FrightsVisible, true
	case p.Bind != nil:
		return mapi.FrightsCreate | mapi.FrightsVisible, true
	case p.Unbind != nil:
		return mapi.FrightsDeleteAny | mapi.FrightsDeleteOwned | mapi.FrightsVisible, true
	case p.WriteACL != nil:
		return mapi.FrightsOwner | mapi.FrightsVisible, true
	}
	return 0, false
}

func (s *Server) auditACLChange(r *http.Request, caller, owner, path string, count int) {
	actorType := directory.AuditActorOwner
	if !strings.EqualFold(caller, owner) {
		actorType = directory.AuditActorDelegate
	}
	ev := directory.AuditEvent{
		Source:      directory.AuditSourceDAV,
		Category:    "mailbox",
		Action:      "dav.acl",
		Outcome:     "success",
		Actor:       caller,
		ActorType:   actorType,
		AuthMethod:  "basic",
		RemoteIP:    serve.ClientAddr(r),
		TargetType:  "mailbox",
		Target:      owner,
		DetailsJSON: fmt.Sprintf(`{"path":%q,"aces":%d}`, path, count),
	}
	recOK, err := directory.RecordScopedAudit(s.accounts, ev, owner)
	if err != nil {
		s.Logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.DAV, Name: "audit.fail", User: caller, Err: err.Error(), Fields: logging.Fields{"recorded": recOK}})
	}
}
