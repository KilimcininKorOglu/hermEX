package admin

import (
	"errors"
	"maps"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

// handleUIDomains renders the domains management page (system administrators only).
// The create form carries the system create-default user limit, so it is hidden
// when that default could not be read: it would offer 0, and a domain created from
// it would skip the limit.
func (s *Server) handleUIDomains(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	data := s.domainsPanelData(r, "")
	def, _, err := s.dir.GetCreateDefaults(0)
	data["Nav"] = "domains"
	data["DefaultMaxUser"] = def.Domain.MaxUser
	if err != nil {
		data["DefaultsError"] = s.notice("domains.defaultsUnread", err)
	}
	s.render(w, r, "domains.html", data)
}

// domainsPanelData returns what the domains list renders: every domain, the
// name of each organization by id so a row names its organization rather than
// a number, and the outcome message of the request. A failed read of either list
// is reported rather than shown as no domains or as domains in no organization.
func (s *Server) domainsPanelData(r *http.Request, errMsg string) map[string]any {
	domains, domainsErr := s.dir.ListDomains()
	orgs, orgsErr := s.dir.ListOrgs()
	orgNames := make(map[int64]string, len(orgs))
	for _, o := range orgs {
		orgNames[o.ID] = o.Name
	}
	aliasCounts := map[int64]int{}
	if st, ok := s.domainAliasStore(); ok {
		if aliases, aErr := st.ListDomainAliases(); aErr == nil {
			for i := range aliases {
				aliasCounts[aliases[i].TargetDomainID]++
			}
		}
	}
	return map[string]any{
		"Domains": domains, "DomainsError": s.listFailure("what.domains", domainsErr),
		"OrgNames": orgNames, "OrgsError": s.listFailure("what.orgs", orgsErr),
		"AliasCounts": aliasCounts,
		"Error":       errMsg, "CSRF": csrfCookieValue(r),
	}
}

// handleUICreateDomain creates a domain from the management form and returns the
// refreshed panel for htmx to swap in. The form carries the maximum-users limit
// (pre-filled from the system create-default); a positive value is applied to the
// new domain.
func (s *Server) handleUICreateDomain(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	name := r.PostFormValue("name")
	maxUser := int64(formInt(r, "maxUser"))
	var errMsg string
	if name == "" {
		errMsg = "domains.nameRequired"
	} else if maxUser < 0 {
		// Checked before the domain exists, so a typo never leaves one created with
		// no limit.
		errMsg = "domains.maxUserInvalid"
	} else if id, err := s.dir.CreateDomain(name, s.paths.HomedirFor(name)); err != nil {
		errMsg = s.notice("domains.createFailed", err)
	} else if maxUser > 0 {
		upd := directory.DomainUpdate{MaxUser: maxUser}
		if dd, found, gErr := s.dir.GetDomain(id); gErr == nil && found {
			upd.Homeserver = dd.Homeserver
		}
		if _, err := s.dir.UpdateDomain(id, upd); err != nil {
			errMsg = s.notice("domains.limitFailed", err)
		}
	}
	s.render(w, r, "domains-panel", s.domainsPanelData(r, errMsg))
}

// handleUIPurgeDomain purges a domain from the management page and returns the
// refreshed panel; deleteFiles also removes the on-disk mailboxes. It is gated by
// uiAuthorized (full system admin), the same as every other console mutation.
func (s *Server) handleUIPurgeDomain(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		s.render(w, r, "domains-panel", s.domainsPanelData(r, "domains.invalidID"))
		return
	}
	if handled := s.maybeQueueUIPurgeDomain(w, r, cl, id); handled {
		return
	}
	errMsg := s.execUIPurgeDomain(id, r.PostFormValue("deleteFiles") == "true")
	if errMsg == "" && r.PostFormValue("from") == "detail" {
		w.Header().Set("HX-Redirect", "/admin/ui/domains")
		w.WriteHeader(http.StatusOK)
		return
	}
	s.render(w, r, "domains-panel", s.domainsPanelData(r, errMsg))
}

func (s *Server) maybeQueueUIPurgeDomain(w http.ResponseWriter, r *http.Request, cl claims, id int64) bool {
	dom, found, err := s.dir.GetDomain(id)
	if err != nil || !found {
		return false
	}
	queued, notice := s.maybeQueueApprovalUI(r, cl, approvalSpec{
		Action:        directory.ApprovalActionDomainDelete,
		TargetType:    "domain",
		TargetLabel:   dom.Name,
		ScopeDomainID: dom.ID,
		ScopeOrgID:    dom.OrgID,
		Payload:       directory.ApprovalDomainDeletePayload{DomainID: id, DeleteFiles: r.PostFormValue("deleteFiles") == "true"},
	})
	if !queued {
		return false
	}
	if r.PostFormValue("from") == "detail" {
		s.render(w, r, "user-status", map[string]any{"Notice": notice})
		return true
	}
	data := s.domainsPanelData(r, "")
	data["Notice"] = notice
	s.render(w, r, "domains-panel", data)
	return true
}

func (s *Server) execUIPurgeDomain(id int64, deleteFiles bool) string {
	_, err := s.dir.PurgeDomain(id, deleteFiles)
	switch {
	case errors.Is(err, directory.ErrLitigationHoldActive):
		return "domains.purgeLitigationHold"
	case errors.Is(err, directory.ErrPurgeFilesRemain):
		return s.notice("domains.purgeFilesRemain", err)
	case err != nil:
		return s.notice("domains.purgeFailed", err)
	default:
		return ""
	}
}

// handleUIDomainDetail renders one domain's management page: edit its status,
// organization, mailbox cap, and contact fields, see its user counts, and purge
// it (system administrators only).
func (s *Server) handleUIDomainDetail(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	if !domainReadAllowed(s.adminPerms(cl.UserID), id) {
		http.Error(w, "forbidden: requires an administrator of this domain", http.StatusForbidden)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	failed := readFailures{}
	data := map[string]any{
		"Nav":                       "domains",
		"CSRF":                      csrfCookieValue(r),
		"Domain":                    dd,
		"DefaultRelayPriorityValue": formatOptionalInt(dd.DefaultRelayPriority),
		"ReadFailed":                failed,
	}
	orgs, err := s.dir.ListOrgs()
	if s.noteRead(failed, "details", "what.orgs", err) {
		data["Orgs"] = orgs
	}
	if servers, sErr := s.dir.ListServers(); sErr == nil {
		data["Servers"] = servers
		data["HasSelectedServer"] = serverListHasID(servers, dd.Homeserver)
	}
	s.addDomainMembers(data, failed, id, dd.Name)
	s.addDomainMailHandling(data, failed, id, dd.Name)
	s.addDomainPolicies(data, failed, dd)
	canned, cannedErr := s.dir.ListDomainCannedResponses(id)
	data["CannedResponses"] = canned
	data["CannedWorkspaces"] = s.domainWorkspaces(id)
	if cannedErr != nil {
		data["CannedReadError"] = s.notice("domainDetail.cannedUnread", cannedErr)
	}
	maps.Copy(data, s.dkimData(dd.Name))
	s.addDomainGateway(data, failed, dd.Name)
	s.addDomainEgress(data, failed, dd)
	s.addDomainDNSRecords(data, dd.Name, dd.MTASTSEnabled, dd.WKDEnabled, dd.HKPEnabled, dd.DANEEnabled, dd.LDAPSRVEnabled)
	s.addDomainAliasesData(data, id)
	s.render(w, r, "domain_detail.html", data)
}

func (s *Server) addDomainAliasesData(data map[string]any, domID int64) {
	data["DomainID"] = domID
	st, ok := s.domainAliasStore()
	if !ok {
		return
	}
	list, err := st.ListDomainAliasesForDomain(domID)
	if err != nil {
		data["AliasesError"] = s.listFailure("what.domainAliases", err)
		return
	}
	dkimState := map[int64]bool{}
	for i := range list {
		if info, has, dErr := s.dir.GetDKIMKeyInfo(list[i].AliasDomain); dErr == nil && has {
			dkimState[list[i].ID] = info.Enabled
		}
	}
	data["DomainAliases"] = list
	data["AliasDKIMEnabled"] = dkimState
}

// addDomainMembers lists a domain's users, contacts and groups on its detail page,
// or reports a list that could not be read, which the page must not show as empty.
// The catch-all form chooses among the users, so it is hidden when either they or
// the stored catch-all cannot be read.
func (s *Server) addDomainMembers(data map[string]any, failed readFailures, id int64, domain string) {
	users, usersErr := s.dir.ListUsersInDomain(id)
	data["DomainUsers"] = users
	if usersErr != nil {
		data["DomainUsersError"] = s.notice("domainDetail.usersUnread", usersErr)
	}
	contacts, err := s.dir.ListContactsInDomain(id)
	data["DomainContacts"] = contacts
	if err != nil {
		data["DomainContactsError"] = s.notice("domainDetail.contactsUnread", err)
	}
	groups, err := s.dir.ListMListsInDomain(id)
	data["DomainGroups"] = groups
	if err != nil {
		data["DomainGroupsError"] = s.notice("domainDetail.groupsUnread", err)
	}
	catchAll, _, err := s.dir.GetDomainCatchAll(domain)
	if s.noteRead(failed, "catchall", "what.domainUsers", usersErr) &&
		s.noteRead(failed, "catchall", "what.catchall", err) {
		data["CatchAll"] = catchAll
	}
}

// addDomainMailHandling fills the detail page's mail handling forms, hiding each one
// whose stored value could not be read.
func (s *Server) addDomainMailHandling(data map[string]any, failed readFailures, domainID int64, domain string) {
	threshold, err := s.dir.GetDomainSpamThreshold(domain)
	if s.noteRead(failed, "spam", "what.spamThreshold", err) {
		data["SpamThreshold"] = threshold
	}
	avIn, avOut, err := s.dir.GetDomainAVScan(domain)
	if s.noteRead(failed, "avscan", "what.avScan", err) {
		data["AVScanInbound"], data["AVScanOutbound"] = avIn, avOut
	}
	avPol, polErr := s.dir.GetDomainAVUserPolicy(domain)
	if polErr == nil {
		data["AVUserPolicy"] = avPol
	}
	if domainID > 0 {
		archOv, hasOv, ovErr := s.dir.GetDomainArchivePolicy(domainID)
		if ovErr == nil {
			if !hasOv {
				if gl, gErr := s.dir.GetArchivePolicySettings(); gErr == nil {
					archOv = gl
				}
			}
			data["DomainArchiveOverride"] = hasOv
			data["DomainArchivePolicy"] = archOv
			data["DomainArchiveMaxMiB"] = max(archOv.MaxUncompressedBytes/(1024*1024), 1)
		}
	}
	host, err := s.dir.SplitRelayHost(domain)
	if s.noteRead(failed, "split", "what.splitHost", err) {
		data["SplitRelayHost"] = host
	}
	internal, external, err := s.dir.GetDomainNameTemplates(domain)
	if s.noteRead(failed, "sendername", "what.senderName", err) {
		data["SenderNameInternal"], data["SenderNameExternal"] = internal, external
	}
}

// addDomainPolicies fills the detail page's policy forms, hiding each one whose
// stored value could not be read.
func (s *Server) addDomainPolicies(data map[string]any, failed readFailures, dd directory.DomainDetail) {
	policy, err := s.dir.GetDomainSyncPolicy(dd.Name)
	if s.noteRead(failed, "policy", "what.domainPolicy", err) {
		data["PolicyFields"] = policyView(policy)
	}
	override, _, err := s.dir.GetCreateDefaults(dd.ID)
	if s.noteRead(failed, "override", "what.defaultsOverride", err) {
		data["Override"] = userOverrideViewOf(override.User)
	}
	retPolicies, rErr := s.dir.ListRetentionPolicies()
	if s.noteRead(failed, "retention", "what.mrmPolicies", rErr) {
		data["RetentionPolicies"] = retPolicies
	}
	s.fillDomainHolidayPacks(data, failed, dd.ID)
	branding, _, err := s.dir.GetDomainBranding(dd.Name)
	if s.noteRead(failed, "branding", "what.branding", err) {
		data["Branding"] = branding
	}
	s.addDomainBrandingAssets(data, dd.ID)
}

// addDomainDNSRecords prescribes the DNS records the domain owner must publish,
// reusing the DKIM record dkimData merged (empty when no key exists yet) and adding
// the MTA-STS/TLSRPT records when publishing is enabled globally and for this domain.
// When either input could not be read no list is built, because it would tell the
// owner to generate a key that may exist, or leave out the MTA-STS records the domain needs.
func (s *Server) addDomainDNSRecords(data map[string]any, domain string, domainSTSEnabled, domainWKDEnabled, domainHKPEnabled, domainDANEEnabled, domainLDAPSRVEnabled bool) {
	sts, stsFound, err := s.dir.GetMTASTSSettings()
	if !stsFound {
		sts = directory.MTASTSSettings{}
	}
	switch {
	case err != nil:
		data["DNSRecordsError"] = s.notice("domainDetail.mtastsUnread", err)
	case data["DKIMError"] != nil:
		data["DNSRecordsError"] = "domainDetail.dkimUnreadRecords"
	default:
		dkimName := ""
		if nameVal, ok := data["DKIMRecordName"].(string); ok {
			dkimName = nameVal
		}
		dkimValue := ""
		if txtVal, ok := data["DKIMPublicTXT"].(string); ok {
			dkimValue = txtVal
		}
		var extraKeys []directory.DKIMKeyInfo
		if ks, ok := data["DKIMKeys"].([]directory.DKIMKeyInfo); ok {
			extraKeys = ks
		}
		httpsRec, hasHTTPS := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname())
		opts := DomainDNSOptions{
			MTASTSEnabled:       domainSTSEnabled,
			WKDEnabled:          domainWKDEnabled,
			HKPEnabled:          domainHKPEnabled,
			DANEEnabled:         domainDANEEnabled,
			LDAPSRVEnabled:      domainLDAPSRVEnabled,
			TLSAValue:           ComputeServerTLSA(s.dir, s.paths.ServerHostname(), ""),
			EgressIPs:           s.domainEgressIPs(domain),
			ACMEChallengeTarget: s.acmeChallengeTargetForDomain(domain),
			ExtraDKIMKeys:       extraKeys,
			DMARCPolicy:         s.domainDMARCPolicyOptByName(domain),
			SPFFlattener:        s.domainSPFFlattenerOptByName(domain),
			WildcardSubdomainMX: s.wildcardSubdomainMXEnabled(domain),
			HTTPSRecordEnabled:  hasHTTPS,
			HTTPSRecordValue:    httpsRec,
		}
		data["DNSRecords"] = PrescribeDomainDNSWithOptions(domain, s.paths.ServerHostname(), dkimName, dkimValue, sts, opts)
	}
	if dd, ok := data["Domain"].(directory.DomainDetail); ok && dd.ID > 0 {
		s.addDomainDNSSyncData(data, dd.ID)
	}
}

// handleUISaveDomain saves a domain's edited fields from the detail form and
// returns the refreshed status panel. The form carries every field, so the write
// is a full replace (no read-merge needed); the organization is applied separately
// through AssignDomainToOrg (0 detaches).
func (s *Server) handleUISaveDomain(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	if !domainWriteAllowed(s.adminPerms(cl.UserID), id) {
		http.Error(w, "forbidden: requires write access to this domain", http.StatusForbidden)
		return
	}
	data := s.saveDomainUpdate(id, cl.UserID, r)
	s.render(w, r, "user-status", data)
}

func (s *Server) saveDomainUpdate(id, uid int64, r *http.Request) map[string]any {
	data := map[string]any{}
	cur, ok, curErr := s.dir.GetDomain(id)
	if curErr != nil {
		data["Error"] = s.notice("userDetail.saveFailed", curErr)
		return data
	}
	if !ok {
		data["Error"] = "domains.noSuchDomain"
		return data
	}
	hs := domainFormHomeserver(cur.Homeserver, s.isSystemAdmin(uid), r)
	sieveMode := strings.TrimSpace(r.PostFormValue("sieveRuleMode"))
	if !directory.ValidDomainSieveRuleMode(sieveMode) {
		data["Error"] = "domainDetail.sieveRuleModeInvalid"
		return data
	}
	defaultPrio, pOK := parseOptionalRelayPriorityForm(r.PostFormValue("defaultRelayPriority"))
	if !pOK {
		data["Error"] = "domainDetail.relayPriorityInvalid"
		return data
	}
	found, err := s.dir.UpdateDomain(id, buildUIDomainUpdate(r, hs, sieveMode, defaultPrio))
	if err != nil {
		data["Error"] = s.notice("userDetail.saveFailed", err)
		return data
	}
	if !found {
		data["Error"] = "domains.noSuchDomain"
		return data
	}
	s.applyDomainOrg(id, uid, formInt(r, "org"), data)
	return data
}

func domainFormHomeserver(current int, sysAdmin bool, r *http.Request) int {
	if !sysAdmin || strings.TrimSpace(r.PostFormValue("homeserver")) == "" {
		return current
	}
	return formInt(r, "homeserver")
}

func buildUIDomainUpdate(r *http.Request, hs int, sieveMode string, defaultPrio *int) directory.DomainUpdate {
	mcEnabled := formChecked(r, "mobileconfigEnabled")
	ldapSRV := formChecked(r, "ldapSrvEnabled")
	return directory.DomainUpdate{
		Status:               formInt(r, "status"),
		Homeserver:           hs,
		MaxUser:              int64(formInt(r, "maxUser")),
		Title:                r.PostFormValue("title"),
		Address:              r.PostFormValue("address"),
		AdminName:            r.PostFormValue("adminName"),
		Tel:                  r.PostFormValue("tel"),
		PlusAddressing:       formChecked(r, "plusAddressing"),
		MTASTSEnabled:        formChecked(r, "mtaSTSEnabled"),
		WKDEnabled:           formChecked(r, "wkdEnabled"),
		AutocryptEnabled:     formChecked(r, "autocryptEnabled"),
		HKPEnabled:           formChecked(r, "hkpEnabled"),
		DANEEnabled:          formChecked(r, "daneEnabled"),
		LDAPSRVEnabled:       &ldapSRV,
		MobileConfigEnabled:  &mcEnabled,
		SieveRuleMode:        sieveMode,
		DefaultRelayPriority: defaultPrio,
	}
}

func formatOptionalInt(v *int) string {
	if v == nil {
		return ""
	}
	return strconv.Itoa(*v)
}

func parseOptionalRelayPriorityForm(raw string) (*int, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, true
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < -9 || n > 9 {
		return nil, false
	}
	return &n, true
}

func formChecked(r *http.Request, field string) bool {
	v := r.PostFormValue(field)
	return v == "1" || v == "on"
}

func serverListHasID(list []directory.Server, id int) bool {
	for idx := range list {
		if list[idx].ID == id {
			return true
		}
	}
	return false
}

func (s *Server) applyDomainOrg(id, uid int64, orgID int, data map[string]any) {
	if !s.isSystemAdmin(uid) {
		data["Saved"] = true
		return
	}
	res, err := s.dir.AssignDomainToOrg(id, int64(orgID))
	if err != nil {
		data["Error"] = s.notice("domainDetail.orgFailed", err)
		return
	}
	if res || !res {
		data["Saved"] = true
	}
}

// handleUIAliases renders the aliases management page (system administrators only).
func (s *Server) handleUIAliases(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	aliases, err := s.dir.ListAliases()
	s.render(w, r, "aliases.html", map[string]any{
		"Nav": "aliases", "CSRF": csrfCookieValue(r),
		"Aliases": aliases, "AliasesError": s.listFailure("what.aliases", err),
	})

}

// handleUICreateAlias creates an alias from the management form and returns the
// refreshed panel for htmx to swap in.
func (s *Server) handleUICreateAlias(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	alias, main := r.PostFormValue("alias"), r.PostFormValue("main")
	var errMsg string
	switch {
	case alias == "" || main == "":
		errMsg = "aliases.required"
	default:
		if err := s.dir.CreateAlias(alias, main); err != nil {
			errMsg = s.notice("aliases.createFailed", err)
		}
	}
	aliases, err := s.dir.ListAliases()
	s.render(w, r, "aliases-panel", map[string]any{
		"Aliases": aliases, "AliasesError": s.listFailure("what.aliases", err), "Error": errMsg,
	})

}
