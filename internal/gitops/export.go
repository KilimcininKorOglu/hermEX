package gitops

import (
	"fmt"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

type exportIndex struct {
	orgByID    map[int64]string
	domByID    map[int64]string
	userByID   map[int64]string
	polByID    map[int64]string
	tagByID    map[int64]string
	poolByID   map[int64]string
	egressSnap directory.EgressRuntimeSnapshot
}

func buildExportIndex(store Store) (exportIndex, error) {
	idx := exportIndex{
		orgByID:  map[int64]string{},
		domByID:  map[int64]string{},
		userByID: map[int64]string{},
		polByID:  map[int64]string{},
		tagByID:  map[int64]string{},
		poolByID: map[int64]string{},
	}
	if err := loadOrgDomUserIndex(store, &idx); err != nil {
		return idx, err
	}
	if err := loadMRMAndEgressIndex(store, &idx); err != nil {
		return idx, err
	}
	return idx, nil
}

func loadOrgDomUserIndex(store Store, idx *exportIndex) error {
	orgs, err := store.ListOrgs()
	if err != nil {
		return err
	}
	for i := range orgs {
		idx.orgByID[orgs[i].ID] = orgs[i].Name
	}
	doms, err := store.ListDomains()
	if err != nil {
		return err
	}
	for i := range doms {
		idx.domByID[doms[i].ID] = doms[i].Name
	}
	users, err := store.ListUsers()
	if err != nil {
		return err
	}
	for i := range users {
		idx.userByID[users[i].ID] = users[i].Username
	}
	return nil
}

func loadMRMAndEgressIndex(store Store, idx *exportIndex) error {
	tags, err := store.ListRetentionTags()
	if err != nil {
		return err
	}
	for i := range tags {
		idx.tagByID[tags[i].ID] = tags[i].GUID
	}
	pols, err := store.ListRetentionPolicies()
	if err != nil {
		return err
	}
	for i := range pols {
		idx.polByID[pols[i].ID] = pols[i].Name
	}
	snap, err := store.LoadEgressRuntimeSnapshot()
	if err != nil {
		return err
	}
	idx.egressSnap = snap
	for i := range snap.Pools {
		idx.poolByID[snap.Pools[i].ID] = snap.Pools[i].Name
	}
	return nil
}

func buildSectionSet(sections []string) map[string]bool {
	out := map[string]bool{}
	if len(sections) == 0 {
		for i := range AllSections {
			out[AllSections[i]] = true
		}
		return out
	}
	for i := range sections {
		clean := strings.ToLower(strings.TrimSpace(sections[i]))
		if clean != "" {
			out[clean] = true
		}
	}
	return out
}

// Export reads selected sections (or all sections when empty) into a canonical Manifest.
func Export(store Store, sections []string) (Manifest, error) {
	idx, err := buildExportIndex(store)
	if err != nil {
		return Manifest{}, err
	}
	sel := buildSectionSet(sections)
	m := Manifest{APIVersion: APIVersion, Kind: Kind}
	if err := exportCoreSections(store, idx, sel, &m); err != nil {
		return Manifest{}, err
	}
	if err := exportPolicySections(store, idx, sel, &m); err != nil {
		return Manifest{}, err
	}
	return Canonicalize(m), nil
}

func exportCoreSections(store Store, idx exportIndex, sel map[string]bool, m *Manifest) error {
	if err := exportAntispamAndIRM(store, sel, m); err != nil {
		return err
	}
	if sel["domains"] {
		doms, err := exportDomains(store, idx)
		if err != nil {
			return err
		}
		m.Domains = doms
	}
	if sel["mrm"] {
		mrm, err := exportMRM(store, idx)
		if err != nil {
			return err
		}
		m.MRM = mrm
	}
	if sel["egress_pools"] {
		m.EgressPools = exportEgressPools(idx)
	}
	return nil
}

func exportAntispamAndIRM(store Store, sel map[string]bool, m *Manifest) error {
	if sel["antispam"] {
		as, found, err := store.GetAntispamSettings()
		if err != nil {
			return err
		}
		if found {
			m.Antispam = antispamToSpec(as)
		}
	}
	if sel["irm"] {
		irmSpec, err := exportIRM(store)
		if err != nil {
			return err
		}
		m.IRM = irmSpec
	}
	return exportPolicyExtras(store, sel, m)
}

func exportPolicyExtras(store Store, sel map[string]bool, m *Manifest) error {
	if sel["item_versioning"] {
		iv, err := exportItemVersioning(store)
		if err != nil {
			return err
		}
		m.ItemVersioning = iv
	}
	if sel["user_mcp"] {
		um, err := exportUserMCP(store)
		if err != nil {
			return err
		}
		m.UserMCP = um
	}
	if sel["jit_access"] {
		ja, err := exportJITAccess(store)
		if err != nil {
			return err
		}
		m.JITAccess = ja
	}
	if sel["security_center"] {
		sc, err := exportSecurityCenter(store)
		if err != nil {
			return err
		}
		m.SecurityCenter = sc
	}
	return nil
}

func exportSecurityCenter(store Store) (*SecurityCenterSpec, error) {
	st, found, err := store.GetSecurityCenterSettings()
	if err != nil || !found {
		return nil, err
	}
	return &SecurityCenterSpec{
		Enabled:                 st.Enabled,
		GeoIPMMDBPath:           st.GeoIPMMDBPath,
		AlertEmailEnabled:       st.AlertEmailEnabled,
		SuspiciousFailThreshold: st.SuspiciousFailThreshold,
		SuspiciousWindowMin:     st.SuspiciousWindowMin,
		RetentionDays:           st.RetentionDays,
		DedupWindowSec:          st.DedupWindowSec,
	}, nil
}

func exportJITAccess(store Store) (*JITAccessSpec, error) {
	st, found, err := store.GetJITAccessSettings()
	if err != nil || !found {
		return nil, err
	}
	return &JITAccessSpec{
		Enabled:            st.Enabled,
		DefaultDurationMin: st.DefaultDurationMin,
		MaxDurationMin:     st.MaxDurationMin,
		MinReasonLen:       st.MinReasonLen,
		RequireApproval:    st.RequireApproval,
		NotifyEnabled:      st.NotifyEnabled,
		AllowedPermissions: append([]string(nil), st.AllowedPermissions...),
	}, nil
}

func exportUserMCP(store Store) (*UserMCPSpec, error) {
	st, found, err := store.GetUserMCPSettings()
	if err != nil || !found {
		return nil, err
	}
	return &UserMCPSpec{
		Enabled:            st.Enabled,
		AllowSend:          st.AllowSend,
		AllowShared:        st.AllowShared,
		AllowPublicFolders: st.AllowPublicFolders,
		RateLimitPerMin:    st.RateLimitPerMin,
		MaxTokenTTLDays:    st.MaxTokenTTLDays,
		MaxBodyBytes:       st.MaxBodyBytes,
	}, nil
}

func exportItemVersioning(store Store) (*ItemVersionSpec, error) {
	st, found, err := store.GetItemVersionSettings()
	if err != nil || !found {
		return nil, err
	}
	return &ItemVersionSpec{
		Enabled:             st.Enabled,
		IncludePersonal:     st.IncludePersonal,
		RequireLock:         st.RequireLock,
		MaxRevisionsPerItem: st.MaxRevisionsPerItem,
		RetentionDays:       st.RetentionDays,
	}, nil
}

func exportPolicySections(store Store, idx exportIndex, sel map[string]bool, m *Manifest) error {
	if sel["transport_rules"] {
		tr, err := exportTransportRules(store, idx)
		if err != nil {
			return err
		}
		m.TransportRules = tr
	}
	if sel["dlp_rules"] {
		dlp, err := exportDLPRules(store, idx)
		if err != nil {
			return err
		}
		m.DLPRules = dlp
	}
	if sel["rbac_roles"] {
		roles, err := exportRoles(store, idx)
		if err != nil {
			return err
		}
		m.RBACRoles = roles
	}
	if sel["webhooks"] {
		wh, err := exportWebhooks(store, idx)
		if err != nil {
			return err
		}
		m.Webhooks = wh
	}
	return nil
}

func antispamToSpec(as directory.AntispamSettings) *AntispamSpec {
	return &AntispamSpec{
		SPFFail: as.SPFFail, SPFSoftFail: as.SPFSoftFail, DKIMFail: as.DKIMFail,
		DMARCFail: as.DMARCFail, DNSBLHit: as.DNSBLHit, BayesSpam: as.BayesSpam,
		SARulesHit: as.SARulesHit, Threshold: as.Threshold, Zones: as.Zones,
		BayesProb: as.BayesProb, SAThreshold: as.SAThreshold, DMARCSMTPReject: as.DMARCSMTPReject,
		URIBLHit: as.URIBLHit, URIBLZones: as.URIBLZones,
		AbuseIPDBHit: as.AbuseIPDBHit, AbuseIPDBMinScore: as.AbuseIPDBMinScore,
		VirusTotalHit: as.VirusTotalHit, VirusTotalMinMalicious: as.VirusTotalMinMalicious,
	}
}

func exportDomains(store Store, idx exportIndex) ([]DomainSpec, error) {
	list, err := store.ListDomains()
	if err != nil {
		return nil, err
	}
	out := make([]DomainSpec, 0, len(list))
	for i := range list {
		dd, found, gErr := store.GetDomain(list[i].ID)
		if gErr != nil {
			return nil, gErr
		}
		if !found {
			continue
		}
		out = append(out, buildDomainSpec(store, idx, dd))
	}
	return out, nil
}

func buildDomainSpec(store Store, idx exportIndex, dd directory.DomainDetail) DomainSpec {
	avIn, avOut, avErr := store.GetDomainAVScan(dd.Name)
	if avErr != nil {
		avIn, avOut = false, false
	}
	catchAll, caFound, caErr := store.GetDomainCatchAll(dd.Name)
	if caErr != nil || !caFound {
		catchAll = ""
	}
	poolName := ""
	if pid, ok := idx.egressSnap.DomainPool[strings.ToLower(dd.Name)]; ok {
		poolName = idx.poolByID[pid]
	}
	mcEnabled := dd.MobileConfigEnabled
	ldapSRV := dd.LDAPSRVEnabled
	return DomainSpec{
		Name: dd.Name, Org: idx.orgByID[dd.OrgID], Status: dd.Status, Homeserver: dd.Homeserver,
		MaxUser: dd.MaxUser, Title: dd.Title, Address: dd.Address, AdminName: dd.AdminName, Tel: dd.Tel,
		PlusAddressing: dd.PlusAddressing, MTASTSEnabled: dd.MTASTSEnabled, WKDEnabled: dd.WKDEnabled,
		AutocryptEnabled: dd.AutocryptEnabled, HKPEnabled: dd.HKPEnabled,
		DANEEnabled: dd.DANEEnabled, LDAPSRVEnabled: &ldapSRV, MobileConfigEnabled: &mcEnabled, SieveRuleMode: dd.SieveRuleMode,
		DefaultRetentionPolicy: idx.polByID[dd.DefaultRetentionPolicyID],
		EgressPool:             poolName, AVInbound: avIn, AVOutbound: avOut, CatchAll: catchAll,
	}
}

func exportTransportRules(store Store, idx exportIndex) ([]TransportRuleSpec, error) {
	list, err := store.ListTransportRules()
	if err != nil {
		return nil, err
	}
	out := make([]TransportRuleSpec, 0, len(list))
	for i := range list {
		r := list[i]
		out = append(out, TransportRuleSpec{
			Name: r.Name, ScopeType: r.ScopeType, ScopeTarget: scopeTargetName(idx, r.ScopeType, r.ScopeID),
			Priority: r.Priority, Enabled: r.Enabled, Direction: r.Direction, StopProcessing: r.StopProcessing,
			Conditions: r.Conditions, Exceptions: r.Exceptions, Actions: r.Actions,
		})
	}
	return out, nil
}

func exportDLPRules(store Store, idx exportIndex) ([]DLPRuleSpec, error) {
	list, err := store.ListDLPRules()
	if err != nil {
		return nil, err
	}
	out := make([]DLPRuleSpec, 0, len(list))
	for i := range list {
		r := list[i]
		out = append(out, DLPRuleSpec{
			Name: r.Name, ScopeType: r.ScopeType, ScopeTarget: scopeTargetName(idx, r.ScopeType, r.ScopeID),
			Priority: r.Priority, Enabled: r.Enabled, Direction: r.Direction, StopProcessing: r.StopProcessing,
			Detectors: r.Detectors, Exceptions: r.Exceptions, Action: r.Action, RejectReason: r.RejectReason,
			PolicyTip: r.PolicyTip, AllowOverride: r.AllowOverride, NotifyAdmins: r.NotifyAdmins,
			NotifyEmails: r.NotifyEmails, Moderators: r.Moderators, ExpireHours: r.ExpireHours,
		})
	}
	return out, nil
}

func exportMRM(store Store, idx exportIndex) (*MRMSpec, error) {
	spec := &MRMSpec{Tags: []RetentionTagSpec{}, Policies: []RetentionPolSpec{}}
	if st, found, err := store.GetMRMSettings(); err != nil {
		return nil, err
	} else if found {
		spec.Settings = &MRMSettingsSpec{Enabled: st.Enabled, IntervalMinutes: st.IntervalMinutes, BatchSize: st.BatchSize, DryRun: st.DryRun}
	}
	tags, err := store.ListRetentionTags()
	if err != nil {
		return nil, err
	}
	for i := range tags {
		t := tags[i]
		spec.Tags = append(spec.Tags, RetentionTagSpec{
			GUID: t.GUID, Name: t.Name, Description: t.Description, TagType: t.TagType,
			CategoryName: t.CategoryName, RetentionDays: t.RetentionDays, Action: t.Action,
			IsVisible: t.IsVisible, IsSystem: t.IsSystem,
		})
	}
	pols, err := store.ListRetentionPolicies()
	if err != nil {
		return nil, err
	}
	for i := range pols {
		p := pols[i]
		guids := make([]string, 0, len(p.TagIDs))
		for j := range p.TagIDs {
			if g := idx.tagByID[p.TagIDs[j]]; g != "" {
				guids = append(guids, g)
			}
		}
		spec.Policies = append(spec.Policies, RetentionPolSpec{Name: p.Name, Description: p.Description, IsDefaultTemplate: p.IsDefaultTemplate, TagGUIDs: guids})
	}
	return spec, nil
}

func exportRoles(store Store, idx exportIndex) ([]RBACRoleSpec, error) {
	infos, err := store.ListRoles()
	if err != nil {
		return nil, err
	}
	out := make([]RBACRoleSpec, 0, len(infos))
	for i := range infos {
		det, found, gErr := store.GetRole(infos[i].ID)
		if gErr != nil {
			return nil, gErr
		}
		if !found {
			continue
		}
		out = append(out, buildRoleSpec(idx, det))
	}
	return out, nil
}

func buildRoleSpec(idx exportIndex, det directory.RoleDetail) RBACRoleSpec {
	perms := make([]RolePermissionSpec, 0, len(det.Permissions))
	for i := range det.Permissions {
		p := det.Permissions[i]
		perms = append(perms, RolePermissionSpec{Name: p.Name, Params: exportPermParam(idx, p)})
	}
	members := make([]string, 0, len(det.UserIDs))
	for i := range det.UserIDs {
		if u := idx.userByID[det.UserIDs[i]]; u != "" {
			members = append(members, u)
		}
	}
	return RBACRoleSpec{Name: det.Name, Description: det.Description, Permissions: perms, Members: members}
}

func exportPermParam(idx exportIndex, p directory.Permission) string {
	if p.Params == "" || p.Params == "*" {
		return p.Params
	}
	id, err := strconv.ParseInt(p.Params, 10, 64)
	if err != nil {
		return p.Params
	}
	switch p.Name {
	case directory.PermOrgAdmin:
		if name := idx.orgByID[id]; name != "" {
			return name
		}
	case directory.PermDomainAdmin, directory.PermDomainAdminRO, directory.PermImpersonation:
		if name := idx.domByID[id]; name != "" {
			return name
		}
	}
	return p.Params
}

func exportWebhooks(store Store, idx exportIndex) ([]WebhookSpec, error) {
	subs, err := store.ListWebhookSubscriptions(true, nil)
	if err != nil {
		return nil, err
	}
	out := make([]WebhookSpec, 0, len(subs))
	for i := range subs {
		s := subs[i]
		dom := s.DomainName
		if dom == "" && s.DomainID > 0 {
			dom = idx.domByID[s.DomainID]
		}
		out = append(out, WebhookSpec{
			Name: s.Name, ScopeType: s.ScopeType, Domain: dom, URL: s.URL,
			Events: s.Events, Enabled: s.Enabled, AllowInternal: s.AllowInternal,
			IncludeSubject: s.IncludeSubject, MaxAttempts: s.MaxAttempts,
			SecretConfigured: s.SecretSet || s.Secret != "",
		})
	}
	return out, nil
}

func exportEgressPools(idx exportIndex) []EgressPoolSpec {
	snap := idx.egressSnap
	ipsByPool := map[int64][]EgressIPSpec{}
	for i := range snap.IPs {
		ip := snap.IPs[i]
		ipsByPool[ip.PoolID] = append(ipsByPool[ip.PoolID], EgressIPSpec{
			IP: ip.IP, HeloName: ip.HeloName, PTRHost: ip.PTRHost, ServerID: ip.ServerID,
			Weight: ip.Weight, Enabled: ip.Enabled, WarmupEnabled: ip.WarmupEnabled,
			WarmupProfile: ip.WarmupProfile, WarmupScheduleJSON: ip.WarmupScheduleJSON,
			WarmupHourlyPacing: ip.WarmupHourlyPacing, WarmupAutoPause: ip.WarmupAutoPause,
			WarmupErrorThresholdPct: ip.WarmupErrorThresholdPct,
		})
	}
	orgsByPool := map[int64][]string{}
	for orgID, pid := range snap.OrgPool {
		if name := idx.orgByID[orgID]; name != "" {
			orgsByPool[pid] = append(orgsByPool[pid], name)
		}
	}
	out := make([]EgressPoolSpec, 0, len(snap.Pools))
	for i := range snap.Pools {
		p := snap.Pools[i]
		over := ""
		if p.OverflowPoolID != nil {
			over = idx.poolByID[*p.OverflowPoolID]
		}
		out = append(out, EgressPoolSpec{
			Name: p.Name, Description: p.Description, IsDefault: p.IsDefault,
			OverflowPool: over, StrictLocal: p.StrictLocal, Enabled: p.Enabled,
			AssignedOrgs: orgsByPool[p.ID], IPs: ipsByPool[p.ID],
		})
	}
	return out
}

func scopeTargetName(idx exportIndex, scopeType string, scopeID int64) string {
	switch scopeType {
	case directory.RuleScopeOrg:
		return idx.orgByID[scopeID]
	case directory.RuleScopeDomain:
		return idx.domByID[scopeID]
	default:
		return ""
	}
}

func presentSections(m Manifest) []string {
	checks := []struct {
		name string
		set  bool
	}{
		{"antispam", m.Antispam != nil},
		{"domains", m.Domains != nil},
		{"transport_rules", m.TransportRules != nil},
		{"dlp_rules", m.DLPRules != nil},
		{"mrm", m.MRM != nil},
		{"irm", m.IRM != nil},
		{"item_versioning", m.ItemVersioning != nil},
		{"user_mcp", m.UserMCP != nil},
		{"jit_access", m.JITAccess != nil},
		{"security_center", m.SecurityCenter != nil},
		{"rbac_roles", m.RBACRoles != nil},
		{"webhooks", m.Webhooks != nil},
		{"egress_pools", m.EgressPools != nil},
	}
	var out []string
	for _, c := range checks {
		if c.set {
			out = append(out, c.name)
		}
	}
	return out
}

func exportIRM(store Store) (*IRMSpec, error) {
	spec := &IRMSpec{Templates: []IRMTemplateSpec{}}
	st, found, err := store.GetIRMSettings()
	if err != nil {
		return nil, err
	}
	if found {
		spec.Settings = &IRMSettingsSpec{
			Enabled:             st.Enabled,
			ExternalPolicy:      st.ExternalPolicy,
			EnforceIMAPPOP3JMAP: st.EnforceIMAPPOP3JMAP,
			WatermarkEnabled:    st.WatermarkEnabled,
			WatermarkText:       st.WatermarkText,
			WatermarkOpacity:    st.WatermarkOpacity,
		}
	}
	tpls, err := store.ListIRMTemplates()
	if err != nil {
		return nil, err
	}
	for i := range tpls {
		t := tpls[i]
		spec.Templates = append(spec.Templates, IRMTemplateSpec{
			TemplateUUID:              t.TemplateUUID,
			Name:                      t.Name,
			Description:               t.Description,
			EditAllowed:               t.EditAllowed,
			ReplyAllowed:              t.ReplyAllowed,
			ReplyAllAllowed:           t.ReplyAllAllowed,
			ForwardAllowed:            t.ForwardAllowed,
			ModifyRecipientsAllowed:   t.ModifyRecipientsAllowed,
			ExtractAllowed:            t.ExtractAllowed,
			PrintAllowed:              t.PrintAllowed,
			ExportAllowed:             t.ExportAllowed,
			ProgrammaticAccessAllowed: t.ProgrammaticAccessAllowed,
			ContentExpiryDays:         t.ContentExpiryDays,
			WatermarkEnabled:          t.WatermarkEnabled,
			WatermarkText:             t.WatermarkText,
			IsBuiltin:                 t.IsBuiltin,
			Enabled:                   t.Enabled,
		})
	}
	return spec, nil
}

func fmtAny(v any) string {
	return fmt.Sprintf("%v", v)
}
