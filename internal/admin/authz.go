package admin

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

// adminPerms resolves a caller's effective permissions through the directory's
// single resolution path (named roles unioned with the equivalents of their
// direct tier grants). It returns an empty set on error, so a resolution
// failure denies rather than grants.
func (s *Server) adminPerms(userID int64) []directory.Permission {
	perms, err := s.dir.EffectivePermissions(userID)
	if err != nil {
		return nil
	}
	return perms
}

// isPanelPermission reports whether a permission is authority in this panel.
// ApplicationImpersonation is not: it lets a service account act as mailboxes
// over EWS, so a role holding only it must not open an admin session.
func isPanelPermission(p directory.Permission) bool {
	return p.Name != directory.PermImpersonation
}

// hasPerm reports whether a permission set contains an exact (name, params) pair.
func hasPerm(perms []directory.Permission, name, params string) bool {
	for _, p := range perms {
		if p.Name == name && p.Params == params {
			return true
		}
	}
	return false
}

// isSystemReadAdmin reports whether a user may read every administrative
// resource: a full system administrator or a read-only system administrator.
func (s *Server) isSystemReadAdmin(userID int64) bool {
	perms := s.adminPerms(userID)
	return hasPerm(perms, directory.PermSystemAdmin, "") ||
		hasPerm(perms, directory.PermSystemAdminRO, "")
}

func (s *Server) hasNamedPerm(userID int64, name string) bool {
	return hasPerm(s.adminPerms(userID), name, "")
}

// hasDiscoveryAccess reports whether a user may search or export preserved
// eDiscovery mailbox items. Read-only roles, general domain/org admins, and
// non-discovery ComplianceAdmin callers are excluded for separation of duties.
func (s *Server) hasDiscoveryAccess(userID int64) bool {
	perms := s.adminPerms(userID)
	return hasPerm(perms, directory.PermSystemAdmin, "") ||
		hasPerm(perms, directory.PermDiscoveryManagement, "")
}

func (s *Server) canReadComplianceSystem(userID int64) bool {
	return s.isSystemReadAdmin(userID) || s.hasNamedPerm(userID, directory.PermComplianceAdmin)
}

func (s *Server) canWriteComplianceSystem(userID int64) bool {
	return s.isSystemAdmin(userID) || s.hasNamedPerm(userID, directory.PermComplianceAdmin)
}

func (s *Server) canVerifyAudit(userID int64) bool {
	return s.isSystemReadAdmin(userID) || s.hasNamedPerm(userID, directory.PermAuditReader)
}

func (s *Server) canReadQueue(userID int64) bool {
	return s.isSystemReadAdmin(userID) || s.hasNamedPerm(userID, directory.PermQueueOperator)
}

func (s *Server) canOperateQueue(userID int64) bool {
	return s.isSystemAdmin(userID) || s.hasNamedPerm(userID, directory.PermQueueOperator)
}

func (s *Server) canReadQuarantine(userID int64) bool {
	return s.isSystemReadAdmin(userID) || s.hasNamedPerm(userID, directory.PermQuarantineOperator)
}

func (s *Server) canOperateQuarantine(userID int64) bool {
	return s.isSystemAdmin(userID) || s.hasNamedPerm(userID, directory.PermQuarantineOperator)
}

func (s *Server) canReadAllZAP(userID int64) bool {
	return s.isSystemReadAdmin(userID) ||
		s.hasNamedPerm(userID, directory.PermQuarantineOperator) ||
		s.hasNamedPerm(userID, directory.PermComplianceAdmin) ||
		s.hasNamedPerm(userID, directory.PermAuditReader)
}

func (s *Server) canOperateAllZAP(userID int64) bool {
	return s.isSystemAdmin(userID) || s.hasNamedPerm(userID, directory.PermQuarantineOperator)
}

func (s *Server) callerZAPReadScope(userID int64) (all bool, domIDs, orgIDs []int64, allowed bool, err error) {
	if s.canReadAllZAP(userID) {
		return true, nil, nil, true, nil
	}
	sc, err := s.callerRuleScopes(userID)
	if err != nil {
		return false, nil, nil, false, err
	}
	if sc.allRead {
		return true, nil, nil, true, nil
	}
	doms, err := s.expandScopeDomainIDs(sc.domReadIDs, sc.orgReadIDs)
	if err != nil {
		return false, nil, nil, false, err
	}
	return false, doms, sc.orgReadIDs, sc.hasAnyRead(), nil
}

func (s *Server) callerZAPWriteScope(userID int64) (all bool, domIDs, orgIDs []int64, allowed bool, err error) {
	if s.canOperateAllZAP(userID) {
		return true, nil, nil, true, nil
	}
	sc, err := s.callerRuleScopes(userID)
	if err != nil {
		return false, nil, nil, false, err
	}
	if sc.allWrite {
		return true, nil, nil, true, nil
	}
	doms, err := s.expandScopeDomainIDs(sc.domWriteIDs, sc.orgWriteIDs)
	if err != nil {
		return false, nil, nil, false, err
	}
	return false, doms, sc.orgWriteIDs, sc.hasAnyWrite(), nil
}

func (s *Server) canReadAllAntiBEC(userID int64) bool {
	return s.isSystemReadAdmin(userID) ||
		s.hasNamedPerm(userID, directory.PermComplianceAdmin) ||
		s.hasNamedPerm(userID, directory.PermQuarantineOperator) ||
		s.hasNamedPerm(userID, directory.PermAuditReader)
}

func (s *Server) canWriteAllAntiBEC(userID int64) bool {
	return s.isSystemAdmin(userID) || s.hasNamedPerm(userID, directory.PermComplianceAdmin)
}

func (s *Server) callerAntiBECReadScope(userID int64) (all bool, domIDs, orgIDs []int64, allowed bool, err error) {
	if s.canReadAllAntiBEC(userID) {
		return true, nil, nil, true, nil
	}
	sc, err := s.callerRuleScopes(userID)
	if err != nil {
		return false, nil, nil, false, err
	}
	if sc.allRead {
		return true, nil, nil, true, nil
	}
	doms, err := s.expandScopeDomainIDs(sc.domReadIDs, sc.orgReadIDs)
	if err != nil {
		return false, nil, nil, false, err
	}
	return false, doms, sc.orgReadIDs, sc.hasAnyRead(), nil
}

func (s *Server) callerAntiBECWriteScope(userID int64) (all bool, domIDs, orgIDs []int64, allowed bool, err error) {
	if s.canWriteAllAntiBEC(userID) {
		return true, nil, nil, true, nil
	}
	sc, err := s.callerRuleScopes(userID)
	if err != nil {
		return false, nil, nil, false, err
	}
	if sc.allWrite {
		return true, nil, nil, true, nil
	}
	doms, err := s.expandScopeDomainIDs(sc.domWriteIDs, sc.orgWriteIDs)
	if err != nil {
		return false, nil, nil, false, err
	}
	return false, doms, sc.orgWriteIDs, sc.hasAnyWrite(), nil
}

func (s *Server) expandScopeDomainIDs(directDomIDs, orgIDs []int64) ([]int64, error) {
	out := append([]int64(nil), directDomIDs...)
	if len(orgIDs) == 0 {
		return out, nil
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return nil, err
	}
	for i := range domains {
		d := domains[i]
		if d.OrgID > 0 && slices.Contains(orgIDs, d.OrgID) && !slices.Contains(out, d.ID) {
			out = append(out, d.ID)
		}
	}
	return out, nil
}

func (s *Server) canReadAllMessageTraces(userID int64) bool {
	return s.isSystemReadAdmin(userID) ||
		s.hasNamedPerm(userID, directory.PermQueueOperator) ||
		s.hasNamedPerm(userID, directory.PermComplianceAdmin) ||
		s.hasNamedPerm(userID, directory.PermAuditReader)
}

// callerMessageTraceScope resolves whether a caller sees all message traces or
// only traces involving specific domain IDs (OrgAdmin/DomainAdmin/RO).
func (s *Server) callerMessageTraceScope(userID int64) (all bool, ids []int64, allowed bool, err error) {
	if s.canReadAllMessageTraces(userID) {
		return true, nil, true, nil
	}
	sc, err := s.callerRuleScopes(userID)
	if err != nil {
		return false, nil, false, err
	}
	if sc.allRead {
		return true, nil, true, nil
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false, nil, false, err
	}
	seen := map[int64]bool{}
	for idx := range domains {
		d := domains[idx]
		if slices.Contains(sc.domReadIDs, d.ID) || (d.OrgID > 0 && slices.Contains(sc.orgReadIDs, d.OrgID)) {
			if !seen[d.ID] {
				seen[d.ID] = true
				ids = append(ids, d.ID)
			}
		}
	}
	return false, ids, sc.hasAnyRead(), nil
}

// callerQuarantineReadScope returns whether a caller may list quarantine or
// phishing metadata and which domain IDs apply (OrgAdmin and DomainAdmin/RO are
// restricted to their domains; SystemAdmin/RO and QuarantineOperator see all).
func (s *Server) callerQuarantineReadScope(userID int64) (all bool, ids []int64, allowed bool, err error) {
	if s.canReadQuarantine(userID) {
		return true, nil, true, nil
	}
	sc, err := s.callerRuleScopes(userID)
	if err != nil {
		return false, nil, false, err
	}
	if sc.allRead {
		return true, nil, true, nil
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false, nil, false, err
	}
	seen := map[int64]bool{}
	for _, d := range domains {
		if slices.Contains(sc.domReadIDs, d.ID) || (d.OrgID > 0 && slices.Contains(sc.orgReadIDs, d.OrgID)) {
			if !seen[d.ID] {
				seen[d.ID] = true
				ids = append(ids, d.ID)
			}
		}
	}
	return false, ids, sc.hasAnyRead(), nil
}

func (s *Server) canReadBackups(userID int64) bool {
	return s.isSystemReadAdmin(userID) || s.hasNamedPerm(userID, directory.PermBackupOperator)
}

func (s *Server) canOperateBackups(userID int64) bool {
	return s.isSystemAdmin(userID) || s.hasNamedPerm(userID, directory.PermBackupOperator)
}

func (s *Server) requireMethodCap(readFn, writeFn func(int64) bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid := claimsOf(r).UserID
		allowed := writeFn(uid)
		if isReadMethod(r.Method) {
			allowed = readFn(uid)
		}
		if !allowed {
			http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) uiRequireCapPage(checkFn func(int64) bool, w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, false
	}
	if !checkFn(cl.UserID) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

func (s *Server) uiRequireCapAction(checkFn func(int64) bool, w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	if !checkFn(cl.UserID) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

// isReadMethod reports whether an HTTP method only reads state, so a read-only
// administrator may perform it.
func isReadMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead
}

// domainWriteAllowed reports whether a permission set may WRITE a domain's
// users: a full system admin, or a domain admin over all domains or this one.
func domainWriteAllowed(perms []directory.Permission, domainID int64) bool {
	return hasPerm(perms, directory.PermSystemAdmin, "") ||
		hasPerm(perms, directory.PermDomainAdmin, "*") ||
		hasPerm(perms, directory.PermDomainAdmin, strconv.FormatInt(domainID, 10))
}

// domainReadAllowed reports whether a permission set may READ a domain's users:
// write scope, or a read-only admin (system-wide, or domain, all or this one).
func domainReadAllowed(perms []directory.Permission, domainID int64) bool {
	return domainWriteAllowed(perms, domainID) ||
		hasPerm(perms, directory.PermSystemAdminRO, "") ||
		hasPerm(perms, directory.PermDomainAdminRO, "*") ||
		hasPerm(perms, directory.PermDomainAdminRO, strconv.FormatInt(domainID, 10))
}

// scopedReadDomains reports the domains a caller may read: all=true for a system
// read admin or a domain admin over all domains, otherwise the specific id set.
// It drives list filtering so a domain admin sees only their domains' rows.
func (s *Server) scopedReadDomains(userID int64) (all bool, ids map[int64]bool) {
	perms := s.adminPerms(userID)
	if hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermSystemAdminRO, "") ||
		hasPerm(perms, directory.PermDomainAdmin, "*") || hasPerm(perms, directory.PermDomainAdminRO, "*") {
		return true, nil
	}
	ids = map[int64]bool{}
	for _, p := range perms {
		if p.Name == directory.PermDomainAdmin || p.Name == directory.PermDomainAdminRO {
			if id, err := strconv.ParseInt(p.Params, 10, 64); err == nil {
				ids[id] = true
			}
		}
	}
	return false, ids
}

// userOutlookSyncReadAllowed admits SystemAdmin, SystemAdminRO, the target
// domain's DomainAdmin/DomainAdminRO, and Helpdesk (PermResetPasswd).
func userOutlookSyncReadAllowed(perms []directory.Permission, domainID int64) bool {
	return domainReadAllowed(perms, domainID) || hasPerm(perms, directory.PermResetPasswd, "")
}

// userOutlookSyncWriteAllowed admits SystemAdmin and the target domain's DomainAdmin.
func userOutlookSyncWriteAllowed(perms []directory.Permission, domainID int64) bool {
	return domainWriteAllowed(perms, domainID)
}

func (s *Server) requireUserOutlookSyncScope(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, found, err := s.dir.GetUser(r.PathValue("email"))
		if err != nil {
			s.fail(w, "server error", err, http.StatusInternalServerError)
			return
		}
		if !found {
			http.Error(w, "no such user", http.StatusNotFound)
			return
		}
		perms := s.adminPerms(claimsOf(r).UserID)
		allowed := userOutlookSyncWriteAllowed(perms, u.DomainID)
		if isReadMethod(r.Method) {
			allowed = userOutlookSyncReadAllowed(perms, u.DomainID)
		}
		if !allowed {
			http.Error(w, "forbidden: insufficient privileges for this user", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) uiRequireOutlookSyncPage(w http.ResponseWriter, r *http.Request) (claims, directory.UserDetail, bool, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, directory.UserDetail{}, false, false
	}
	u, found, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, directory.UserDetail{}, false, false
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return claims{}, directory.UserDetail{}, false, false
	}
	perms := s.adminPerms(cl.UserID)
	if !userOutlookSyncReadAllowed(perms, u.DomainID) {
		http.Error(w, "forbidden: insufficient privileges for this user", http.StatusForbidden)
		return claims{}, directory.UserDetail{}, false, false
	}
	return cl, u, userOutlookSyncWriteAllowed(perms, u.DomainID), true
}

func (s *Server) uiRequireOutlookSyncAction(w http.ResponseWriter, r *http.Request) (claims, directory.UserDetail, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, directory.UserDetail{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, directory.UserDetail{}, false
	}
	u, found, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, directory.UserDetail{}, false
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return claims{}, directory.UserDetail{}, false
	}
	if !userOutlookSyncWriteAllowed(s.adminPerms(cl.UserID), u.DomainID) {
		http.Error(w, "forbidden: requires a domain or system administrator", http.StatusForbidden)
		return claims{}, directory.UserDetail{}, false
	}
	return cl, u, true
}

// requireUserScope gates a per-user management route on the target user's domain,
// method-aware: a read admits a read-only domain (or system) admin, a write
// requires domain write scope. The target is the {email} path value; an unknown
// user is 404. Role-assignment routes are deliberately NOT wrapped by this, they
// stay full-system-admin-only so a domain admin cannot grant itself authority.
func (s *Server) requireUserScope(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, found, err := s.dir.GetUser(r.PathValue("email"))
		if err != nil {
			s.fail(w, "server error", err, http.StatusInternalServerError)
			return
		}
		if !found {
			http.Error(w, "no such user", http.StatusNotFound)
			return
		}
		perms := s.adminPerms(claimsOf(r).UserID)
		allowed := domainWriteAllowed(perms, u.DomainID)
		if isReadMethod(r.Method) {
			allowed = domainReadAllowed(perms, u.DomainID)
		}
		if !allowed {
			http.Error(w, "forbidden: requires an administrator of this user's domain", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// addressScopeError reports the first address whose e-mail domain the caller may
// not write to, or ok=true when every address is in scope. It closes a hole that
// requireUserScope cannot see: requireUserScope authorizes the TARGET user's
// domain, but several settings on that user name a SECOND, independent address,
// and nothing about the target's domain constrains it.
//
// Two families of setting need it. An alias or alternative name is written into
// the global resolver (resolve() and GetForward() match inbound mail and logins
// over username/altname/alias), so a domain admin could edit an in-scope user yet
// point a foreign served domain's mail and logins at their own mailbox (aliasing
// alice@acme.test to ceo@victim.test). A send-as grantee, an additional store
// owner, or a folder-permission member is an access grant handed to that second
// address, so the same admin could otherwise plant a standing grant for an account
// in a domain they have no authority over. The store-owner grant is the sharpest:
// it is full read-write access to the whole mailbox, and webmail honours it on its
// own.
//
// A full system administrator is unrestricted (every value passes), matching their
// authority over the whole deployment. For any other caller, a domain-qualified
// address must name a SERVED domain the caller administers (domainWriteAllowed): a
// domain admin over "*" passes any served domain, a scoped one only its own. Bare
// values (no "@", used as alternative login names) carry no domain to escape into
// and are always allowed. On a directory-resolution failure it denies (fail closed).
func (s *Server) addressScopeError(perms []directory.Permission, values []string) (bad string, ok bool) {
	if hasPerm(perms, directory.PermSystemAdmin, "") {
		return "", true
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return "", false
	}
	idByName := make(map[string]int64, len(domains))
	for _, d := range domains {
		idByName[strings.ToLower(d.Name)] = d.ID
	}
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		at := strings.LastIndex(v, "@")
		if at < 0 {
			continue // bare login name: no domain to claim
		}
		id, served := idByName[v[at+1:]]
		if !served || !domainWriteAllowed(perms, id) {
			return v, false
		}
	}
	return "", true
}

// scopeRefusal builds the 403 message for an out-of-scope alias/altname value. It
// names the offending address when known, falling back to a generic message when
// the denial came from a resolution failure (bad == "").
func scopeRefusal(kind, bad string) string {
	if bad == "" {
		return "forbidden: an " + kind + " is outside your administrative domains"
	}
	return "forbidden: " + kind + " " + bad + " is outside your administrative domains"
}

// scopeRefusalMsg is scopeRefusal for a panel: kind is a "scope.*" catalogue key,
// and the result is a message the template translates. The JSON API keeps
// scopeRefusal, so its English text is unchanged.
func scopeRefusalMsg(kind, bad string) string {
	if bad == "" {
		return msg("scope.refused", kind)
	}
	return msg("scope.refusedNamed", kind, bad)
}

// requirePurge gates the destructive domain-purge endpoint: a full system admin,
// or any holder of the DomainPurge capability. No other admin, not even a domain
// admin of the target, may purge, matching the capability's all-or-nothing scope.
func (s *Server) requirePurge(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		perms := s.adminPerms(claimsOf(r).UserID)
		if hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermDomainPurge, "") {
			next(w, r)
			return
		}
		http.Error(w, "forbidden: requires domain-purge authority", http.StatusForbidden)
	}
}

// requirePasswordScope gates the password-reset endpoint: a ResetPasswd holder
// (any user, the additive capability), or an administrator with write scope over
// the target user's domain (which covers a full system admin). A read-only admin
// without ResetPasswd is refused, so the capability is additive rather than a
// write bypass.
func (s *Server) requirePasswordScope(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		perms := s.adminPerms(claimsOf(r).UserID)
		if hasPerm(perms, directory.PermResetPasswd, "") {
			next(w, r)
			return
		}
		u, found, err := s.dir.GetUser(r.PathValue("email"))
		if err != nil {
			s.fail(w, "server error", err, http.StatusInternalServerError)
			return
		}
		if !found {
			http.Error(w, "no such user", http.StatusNotFound)
			return
		}
		if domainWriteAllowed(perms, u.DomainID) {
			next(w, r)
			return
		}
		http.Error(w, "forbidden: requires password-reset authority", http.StatusForbidden)
	}
}

type ruleAccessScopes struct {
	allRead     bool
	allWrite    bool
	orgReadIDs  []int64
	orgWriteIDs []int64
	domReadIDs  []int64
	domWriteIDs []int64
}

func (a ruleAccessScopes) hasAnyRead() bool {
	return a.allRead || len(a.orgReadIDs) > 0 || len(a.domReadIDs) > 0
}

func (a ruleAccessScopes) hasAnyWrite() bool {
	return a.allWrite || len(a.orgWriteIDs) > 0 || len(a.domWriteIDs) > 0
}

func (a ruleAccessScopes) canReadScope(scopeType string, scopeID int64) bool {
	if a.allRead {
		return true
	}
	if scopeType == directory.RuleScopeOrg {
		return slices.Contains(a.orgReadIDs, scopeID)
	}
	if scopeType == directory.RuleScopeDomain {
		return slices.Contains(a.domReadIDs, scopeID)
	}
	return false
}

func (a ruleAccessScopes) canReadRule(r directory.TransportRule) bool {
	return a.canReadScope(r.ScopeType, r.ScopeID)
}

func (a ruleAccessScopes) canWriteScope(scopeType string, scopeID int64) bool {
	if a.allWrite {
		return true
	}
	if scopeType == directory.RuleScopeOrg {
		return slices.Contains(a.orgWriteIDs, scopeID)
	}
	if scopeType == directory.RuleScopeDomain {
		return slices.Contains(a.domWriteIDs, scopeID)
	}
	return false
}

func (a ruleAccessScopes) canReadModeration(rec directory.ModerationRecord) bool {
	if a.allRead {
		return true
	}
	return (rec.OrgID > 0 && slices.Contains(a.orgReadIDs, rec.OrgID)) ||
		(rec.DomainID > 0 && slices.Contains(a.domReadIDs, rec.DomainID))
}

func (a ruleAccessScopes) canWriteModeration(rec directory.ModerationRecord) bool {
	if a.allWrite {
		return true
	}
	return (rec.OrgID > 0 && slices.Contains(a.orgWriteIDs, rec.OrgID)) ||
		(rec.DomainID > 0 && slices.Contains(a.domWriteIDs, rec.DomainID))
}

func (s *Server) callerRuleScopes(userID int64) (ruleAccessScopes, error) {
	perms := s.adminPerms(userID)
	sc := ruleAccessScopes{
		allWrite: hasPerm(perms, directory.PermSystemAdmin, ""),
	}
	sc.allRead = sc.allWrite || hasPerm(perms, directory.PermSystemAdminRO, "")
	if sc.allRead && sc.allWrite {
		return sc, nil
	}
	if err := s.collectOrgRuleScopes(perms, &sc); err != nil {
		return ruleAccessScopes{}, err
	}
	if err := s.collectDomainRuleScopes(perms, &sc); err != nil {
		return ruleAccessScopes{}, err
	}
	return sc, nil
}

func (s *Server) callerComplianceScopes(userID int64, includeDiscovery bool) (ruleAccessScopes, error) {
	sc, err := s.callerRuleScopes(userID)
	if err != nil {
		return ruleAccessScopes{}, err
	}
	perms := s.adminPerms(userID)
	if hasPerm(perms, directory.PermComplianceAdmin, "") ||
		(includeDiscovery && hasPerm(perms, directory.PermDiscoveryManagement, "")) {
		sc.allRead = true
		sc.allWrite = true
	}
	return sc, nil
}

func (s *Server) callerAuditScopes(userID int64) (ruleAccessScopes, error) {
	sc, err := s.callerRuleScopes(userID)
	if err != nil {
		return ruleAccessScopes{}, err
	}
	if s.hasNamedPerm(userID, directory.PermAuditReader) {
		sc.allRead = true
	}
	return sc, nil
}

func (s *Server) uiComplianceRulePage(w http.ResponseWriter, r *http.Request, includeDiscovery bool) (claims, ruleAccessScopes, bool) {
	cl, authed := s.uiClaims(r)
	if !authed {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, ruleAccessScopes{}, false
	}
	sc, err := s.callerComplianceScopes(cl.UserID, includeDiscovery)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, ruleAccessScopes{}, false
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires a domain, organization, or compliance administrator", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, false
	}
	return cl, sc, true
}

func (s *Server) uiComplianceRuleAction(w http.ResponseWriter, r *http.Request, includeDiscovery bool) (claims, ruleAccessScopes, bool) {
	cl, authed := s.uiClaims(r)
	if !authed {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, ruleAccessScopes{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, false
	}
	sc, err := s.callerComplianceScopes(cl.UserID, includeDiscovery)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, ruleAccessScopes{}, false
	}
	return cl, sc, true
}

func (s *Server) collectOrgRuleScopes(perms []directory.Permission, sc *ruleAccessScopes) error {
	for i := range perms {
		p := perms[i]
		if p.Name != directory.PermOrgAdmin {
			continue
		}
		if p.Params == "*" {
			orgs, err := s.dir.ListOrgs()
			if err != nil {
				return err
			}
			for j := range orgs {
				sc.addOrgWrite(orgs[j].ID)
				if err := s.addOrgDomains(orgs[j].ID, sc); err != nil {
					return err
				}
			}
			continue
		}
		if id, err := strconv.ParseInt(p.Params, 10, 64); err == nil && id > 0 {
			sc.addOrgWrite(id)
			if err := s.addOrgDomains(id, sc); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) addOrgDomains(orgID int64, sc *ruleAccessScopes) error {
	domIDs, err := s.dir.OrgDomainIDs(orgID)
	if err != nil {
		return err
	}
	for i := range domIDs {
		sc.addDomWrite(domIDs[i])
	}
	return nil
}

func (s *Server) collectDomainRuleScopes(perms []directory.Permission, sc *ruleAccessScopes) error {
	for i := range perms {
		p := perms[i]
		if p.Name != directory.PermDomainAdmin && p.Name != directory.PermDomainAdminRO {
			continue
		}
		write := p.Name == directory.PermDomainAdmin
		if p.Params == "*" {
			if err := s.addAllDomainsScope(write, sc); err != nil {
				return err
			}
			continue
		}
		if id, err := strconv.ParseInt(p.Params, 10, 64); err == nil && id > 0 {
			sc.addDomainScope(id, write)
		}
	}
	return nil
}

func (s *Server) addAllDomainsScope(write bool, sc *ruleAccessScopes) error {
	domains, err := s.dir.ListDomains()
	if err != nil {
		return err
	}
	for i := range domains {
		sc.addDomainScope(domains[i].ID, write)
	}
	return nil
}

func (a *ruleAccessScopes) addOrgWrite(id int64) {
	a.orgReadIDs = appendUniqueInt64(a.orgReadIDs, id)
	a.orgWriteIDs = appendUniqueInt64(a.orgWriteIDs, id)
}

func (a *ruleAccessScopes) addDomWrite(id int64) {
	a.domReadIDs = appendUniqueInt64(a.domReadIDs, id)
	a.domWriteIDs = appendUniqueInt64(a.domWriteIDs, id)
}

func (a *ruleAccessScopes) addDomainScope(id int64, write bool) {
	a.domReadIDs = appendUniqueInt64(a.domReadIDs, id)
	if write {
		a.domWriteIDs = appendUniqueInt64(a.domWriteIDs, id)
	}
}

func appendUniqueInt64(list []int64, id int64) []int64 {
	if slices.Contains(list, id) {
		return list
	}
	return append(list, id)
}
