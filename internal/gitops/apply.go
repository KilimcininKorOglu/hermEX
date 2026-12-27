package gitops

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

type applyLookup struct {
	orgByName  map[string]int64
	domByName  map[string]int64
	userByName map[string]int64
	tagByGUID  map[string]int64
	polByName  map[string]int64
	poolByName map[string]int64
}

// Apply reconciles store with desired manifest in dependency order and returns an ApplyReport.
func Apply(store Store, desired Manifest, opts ApplyOptions) (ApplyReport, error) {
	if err := Validate(desired, opts.AllowEnvSecrets); err != nil {
		return ApplyReport{}, err
	}
	des := Canonicalize(desired)
	cur, err := Export(store, presentSections(des))
	if err != nil {
		return ApplyReport{}, err
	}
	plan := Diff(cur, des, opts.Prune)
	if opts.DryRun {
		return ApplyReport{Plan: plan, DryRun: true, Applied: false}, nil
	}
	if err := executeApply(store, des, opts); err != nil {
		return ApplyReport{Plan: plan, Errors: []string{err.Error()}}, err
	}
	return ApplyReport{Plan: plan, Applied: true}, nil
}

func executeApply(store Store, des Manifest, opts ApplyOptions) error {
	lk, err := loadApplyLookup(store)
	if err != nil {
		return err
	}
	if err := applyCoreResources(store, &lk, des, opts); err != nil {
		return err
	}
	if err := applyPolicyResources(store, &lk, des, opts); err != nil {
		return err
	}
	if opts.Prune {
		return pruneResources(store, des)
	}
	return nil
}

func loadApplyLookup(store Store) (applyLookup, error) {
	lk := applyLookup{
		orgByName: map[string]int64{}, domByName: map[string]int64{},
		userByName: map[string]int64{}, tagByGUID: map[string]int64{},
		polByName: map[string]int64{}, poolByName: map[string]int64{},
	}
	if err := refreshApplyRefs(store, &lk); err != nil {
		return lk, err
	}
	return lk, nil
}

func refreshApplyRefs(store Store, lk *applyLookup) error {
	orgs, err := store.ListOrgs()
	if err != nil {
		return err
	}
	for i := range orgs {
		lk.orgByName[strings.ToLower(orgs[i].Name)] = orgs[i].ID
	}
	doms, err := store.ListDomains()
	if err != nil {
		return err
	}
	for i := range doms {
		lk.domByName[strings.ToLower(doms[i].Name)] = doms[i].ID
	}
	users, err := store.ListUsers()
	if err != nil {
		return err
	}
	for i := range users {
		lk.userByName[strings.ToLower(users[i].Username)] = users[i].ID
	}
	return refreshMRMAndPoolRefs(store, lk)
}

func refreshMRMAndPoolRefs(store Store, lk *applyLookup) error {
	tags, err := store.ListRetentionTags()
	if err != nil {
		return err
	}
	for i := range tags {
		lk.tagByGUID[strings.ToUpper(tags[i].GUID)] = tags[i].ID
	}
	pols, err := store.ListRetentionPolicies()
	if err != nil {
		return err
	}
	for i := range pols {
		lk.polByName[strings.ToLower(pols[i].Name)] = pols[i].ID
	}
	snap, err := store.LoadEgressRuntimeSnapshot()
	if err != nil {
		return err
	}
	for i := range snap.Pools {
		lk.poolByName[strings.ToLower(snap.Pools[i].Name)] = snap.Pools[i].ID
	}
	return nil
}

func applyCoreResources(store Store, lk *applyLookup, des Manifest, opts ApplyOptions) error {
	if err := applyGlobalSettings(store, lk, des); err != nil {
		return err
	}
	if des.EgressPools != nil {
		if err := applyEgressPools(store, lk, des.EgressPools); err != nil {
			return err
		}
	}
	if des.Domains != nil {
		if err := applyDomains(store, lk, des.Domains, opts); err != nil {
			return err
		}
	}
	return nil
}

func applyGlobalSettings(store Store, lk *applyLookup, des Manifest) error {
	if des.Antispam != nil {
		if err := applyAntispam(store, *des.Antispam); err != nil {
			return err
		}
	}
	if des.MRM != nil {
		if err := applyMRM(store, lk, *des.MRM); err != nil {
			return err
		}
	}
	if des.IRM != nil {
		if err := applyIRM(store, *des.IRM); err != nil {
			return err
		}
	}
	return applyGovernanceSettings(store, des)
}

func applyGovernanceSettings(store Store, des Manifest) error {
	if des.ItemVersioning != nil {
		if err := applyItemVersioning(store, *des.ItemVersioning); err != nil {
			return err
		}
	}
	if des.UserMCP != nil {
		if err := applyUserMCP(store, *des.UserMCP); err != nil {
			return err
		}
	}
	if des.JITAccess != nil {
		if err := applyJITAccess(store, *des.JITAccess); err != nil {
			return err
		}
	}
	if des.SecurityCenter != nil {
		if err := applySecurityCenter(store, *des.SecurityCenter); err != nil {
			return err
		}
	}
	return nil
}

func applySecurityCenter(store Store, spec SecurityCenterSpec) error {
	return store.SetSecurityCenterSettings(directory.SecurityCenterSettings{
		Enabled:                 spec.Enabled,
		GeoIPMMDBPath:           spec.GeoIPMMDBPath,
		AlertEmailEnabled:       spec.AlertEmailEnabled,
		SuspiciousFailThreshold: spec.SuspiciousFailThreshold,
		SuspiciousWindowMin:     spec.SuspiciousWindowMin,
		RetentionDays:           spec.RetentionDays,
		DedupWindowSec:          spec.DedupWindowSec,
	})
}

func applyJITAccess(store Store, spec JITAccessSpec) error {
	return store.SetJITAccessSettings(directory.JITAccessSettings{
		Enabled:            spec.Enabled,
		DefaultDurationMin: spec.DefaultDurationMin,
		MaxDurationMin:     spec.MaxDurationMin,
		MinReasonLen:       spec.MinReasonLen,
		RequireApproval:    spec.RequireApproval,
		NotifyEnabled:      spec.NotifyEnabled,
		AllowedPermissions: spec.AllowedPermissions,
	})
}

func applyUserMCP(store Store, spec UserMCPSpec) error {
	return store.SetUserMCPSettings(directory.UserMCPSettings{
		Enabled:            spec.Enabled,
		AllowSend:          spec.AllowSend,
		AllowShared:        spec.AllowShared,
		AllowPublicFolders: spec.AllowPublicFolders,
		RateLimitPerMin:    spec.RateLimitPerMin,
		MaxTokenTTLDays:    spec.MaxTokenTTLDays,
		MaxBodyBytes:       spec.MaxBodyBytes,
	})
}

func applyItemVersioning(store Store, spec ItemVersionSpec) error {
	return store.SetItemVersionSettings(directory.ItemVersionSettings{
		Enabled:             spec.Enabled,
		IncludePersonal:     spec.IncludePersonal,
		RequireLock:         spec.RequireLock,
		MaxRevisionsPerItem: spec.MaxRevisionsPerItem,
		RetentionDays:       spec.RetentionDays,
	})
}

func applyPolicyResources(store Store, lk *applyLookup, des Manifest, opts ApplyOptions) error {
	if des.RBACRoles != nil {
		if err := applyRoles(store, lk, des.RBACRoles); err != nil {
			return err
		}
	}
	if des.TransportRules != nil {
		if err := applyTransportRules(store, lk, des.TransportRules); err != nil {
			return err
		}
	}
	if des.DLPRules != nil {
		if err := applyDLPRules(store, lk, des.DLPRules); err != nil {
			return err
		}
	}
	if des.Webhooks != nil {
		if err := applyWebhooks(store, lk, des.Webhooks, opts.AllowEnvSecrets); err != nil {
			return err
		}
	}
	return nil
}

func applyAntispam(store Store, s AntispamSpec) error {
	cur, found, err := store.GetAntispamSettings()
	if err != nil {
		return err
	}
	next := directory.AntispamSettings{
		SPFFail: s.SPFFail, SPFSoftFail: s.SPFSoftFail, DKIMFail: s.DKIMFail,
		DMARCFail: s.DMARCFail, DNSBLHit: s.DNSBLHit, BayesSpam: s.BayesSpam,
		SARulesHit: s.SARulesHit, Threshold: s.Threshold, Zones: s.Zones,
		BayesProb: s.BayesProb, SAThreshold: s.SAThreshold, DMARCSMTPReject: s.DMARCSMTPReject,
		URIBLHit: s.URIBLHit, URIBLZones: s.URIBLZones,
		AbuseIPDBHit: s.AbuseIPDBHit, AbuseIPDBMinScore: s.AbuseIPDBMinScore,
		VirusTotalHit: s.VirusTotalHit, VirusTotalMinMalicious: s.VirusTotalMinMalicious,
	}
	if found {
		next.SpamhausDQSKey = cur.SpamhausDQSKey
		next.AbuseIPDBAPIKey = cur.AbuseIPDBAPIKey
		next.VirusTotalAPIKey = cur.VirusTotalAPIKey
	}
	return store.SetAntispamSettings(next)
}

func applyMRM(store Store, lk *applyLookup, m MRMSpec) error {
	if m.Settings != nil {
		if err := store.SetMRMSettings(directory.MRMSettings{
			Enabled: m.Settings.Enabled, IntervalMinutes: m.Settings.IntervalMinutes,
			BatchSize: m.Settings.BatchSize, DryRun: m.Settings.DryRun,
		}); err != nil {
			return err
		}
	}
	if err := applyMRMTags(store, lk, m.Tags); err != nil {
		return err
	}
	return applyMRMPolicies(store, lk, m.Policies)
}

func applyMRMTags(store Store, lk *applyLookup, tags []RetentionTagSpec) error {
	for i := range tags {
		t := tags[i]
		row := directory.RetentionTag{
			GUID: t.GUID, Name: t.Name, Description: t.Description, TagType: t.TagType,
			CategoryName: t.CategoryName, RetentionDays: t.RetentionDays, Action: t.Action,
			IsVisible: t.IsVisible, IsSystem: t.IsSystem,
		}
		if id, ok := lk.tagByGUID[strings.ToUpper(t.GUID)]; ok {
			row.ID = id
			if _, err := store.UpdateRetentionTag(row); err != nil {
				return err
			}
			continue
		}
		id, err := store.CreateRetentionTag(row)
		if err != nil {
			return err
		}
		lk.tagByGUID[strings.ToUpper(t.GUID)] = id
	}
	return nil
}

func applyMRMPolicies(store Store, lk *applyLookup, pols []RetentionPolSpec) error {
	for i := range pols {
		p := pols[i]
		tagIDs := make([]int64, 0, len(p.TagGUIDs))
		for j := range p.TagGUIDs {
			id, ok := lk.tagByGUID[strings.ToUpper(p.TagGUIDs[j])]
			if !ok {
				return fmt.Errorf("gitops: retention policy %q references unknown tag GUID %q", p.Name, p.TagGUIDs[j])
			}
			tagIDs = append(tagIDs, id)
		}
		row := directory.RetentionPolicy{Name: p.Name, Description: p.Description, IsDefaultTemplate: p.IsDefaultTemplate, TagIDs: tagIDs}
		if id, ok := lk.polByName[strings.ToLower(p.Name)]; ok {
			row.ID = id
			if _, err := store.UpdateRetentionPolicy(row); err != nil {
				return err
			}
			continue
		}
		id, err := store.CreateRetentionPolicy(row)
		if err != nil {
			return err
		}
		lk.polByName[strings.ToLower(p.Name)] = id
	}
	return nil
}

func applyEgressPools(store Store, lk *applyLookup, pools []EgressPoolSpec) error {
	snap, err := store.LoadEgressRuntimeSnapshot()
	if err != nil {
		return err
	}
	for i := range pools {
		if err := upsertPoolBase(store, lk, pools[i]); err != nil {
			return err
		}
	}
	return bindPoolOverflowIPsAndOrgs(store, lk, snap, pools)
}

func upsertPoolBase(store Store, lk *applyLookup, p EgressPoolSpec) error {
	row := directory.EgressIPPool{Name: p.Name, Description: p.Description, IsDefault: p.IsDefault, StrictLocal: p.StrictLocal, Enabled: p.Enabled}
	if id, ok := lk.poolByName[strings.ToLower(p.Name)]; ok {
		row.ID = id
		_, err := store.UpdateEgressIPPool(row)
		return err
	}
	id, err := store.CreateEgressIPPool(row)
	if err != nil {
		return err
	}
	lk.poolByName[strings.ToLower(p.Name)] = id
	return nil
}

func bindPoolOverflowIPsAndOrgs(store Store, lk *applyLookup, snap directory.EgressRuntimeSnapshot, pools []EgressPoolSpec) error {
	for i := range pools {
		p := pools[i]
		pid := lk.poolByName[strings.ToLower(p.Name)]
		if p.OverflowPool != "" {
			overID, ok := lk.poolByName[strings.ToLower(p.OverflowPool)]
			if !ok {
				return fmt.Errorf("gitops: egress pool %q references unknown overflow_pool %q", p.Name, p.OverflowPool)
			}
			if _, err := store.UpdateEgressIPPool(directory.EgressIPPool{
				ID: pid, Name: p.Name, Description: p.Description, IsDefault: p.IsDefault,
				OverflowPoolID: &overID, StrictLocal: p.StrictLocal, Enabled: p.Enabled,
			}); err != nil {
				return err
			}
		}
		if err := syncPoolIPsAndOrgs(store, lk, snap, pid, p); err != nil {
			return err
		}
	}
	return nil
}

func syncPoolIPsAndOrgs(store Store, lk *applyLookup, snap directory.EgressRuntimeSnapshot, pid int64, p EgressPoolSpec) error {
	existing := map[string]directory.EgressIP{}
	for i := range snap.IPs {
		if snap.IPs[i].PoolID == pid {
			existing[snap.IPs[i].IP] = snap.IPs[i]
		}
	}
	for i := range p.IPs {
		spec := p.IPs[i]
		if cur, ok := existing[spec.IP]; ok {
			cur.HeloName, cur.PTRHost, cur.ServerID = spec.HeloName, spec.PTRHost, spec.ServerID
			cur.Weight, cur.Enabled = spec.Weight, spec.Enabled
			cur.WarmupEnabled, cur.WarmupProfile, cur.WarmupScheduleJSON = spec.WarmupEnabled, spec.WarmupProfile, spec.WarmupScheduleJSON
			cur.WarmupHourlyPacing, cur.WarmupAutoPause, cur.WarmupErrorThresholdPct = spec.WarmupHourlyPacing, spec.WarmupAutoPause, spec.WarmupErrorThresholdPct
			if _, err := store.UpdateEgressIP(cur); err != nil {
				return err
			}
			continue
		}
		if _, err := store.AddEgressIP(directory.EgressIP{
			PoolID: pid, IP: spec.IP, HeloName: spec.HeloName, PTRHost: spec.PTRHost, ServerID: spec.ServerID,
			Weight: spec.Weight, Enabled: spec.Enabled, WarmupEnabled: spec.WarmupEnabled,
			WarmupProfile: spec.WarmupProfile, WarmupScheduleJSON: spec.WarmupScheduleJSON,
			WarmupHourlyPacing: spec.WarmupHourlyPacing, WarmupAutoPause: spec.WarmupAutoPause,
			WarmupErrorThresholdPct: spec.WarmupErrorThresholdPct,
		}); err != nil {
			return err
		}
	}
	for i := range p.AssignedOrgs {
		orgID, ok := lk.orgByName[strings.ToLower(p.AssignedOrgs[i])]
		if !ok {
			return fmt.Errorf("gitops: egress pool %q references unknown org %q", p.Name, p.AssignedOrgs[i])
		}
		if err := store.SetEgressPoolAssignment(directory.EgressScopeOrg, orgID, pid); err != nil {
			return err
		}
	}
	return nil
}

func applyDomains(store Store, lk *applyLookup, doms []DomainSpec, opts ApplyOptions) error {
	for i := range doms {
		d := doms[i]
		domID, err := ensureDomainID(store, lk, d.Name, opts)
		if err != nil {
			return err
		}
		if err := updateDomainFieldsAndLinks(store, lk, domID, d); err != nil {
			return err
		}
	}
	return nil
}

func ensureDomainID(store Store, lk *applyLookup, name string, opts ApplyOptions) (int64, error) {
	key := strings.ToLower(name)
	if id, ok := lk.domByName[key]; ok {
		return id, nil
	}
	homedir := filepath.Join("/var/lib/hermex/mail", key)
	if opts.DomainHomedir != nil {
		homedir = opts.DomainHomedir(key)
	}
	id, err := store.CreateDomain(key, homedir)
	if err != nil {
		return 0, err
	}
	lk.domByName[key] = id
	return id, nil
}

func updateDomainFieldsAndLinks(store Store, lk *applyLookup, domID int64, d DomainSpec) error {
	cur, found, err := store.GetDomain(domID)
	if err != nil || !found {
		return fmt.Errorf("gitops: load domain %q: found=%t err=%v", d.Name, found, err)
	}
	polID := int64(0)
	if d.DefaultRetentionPolicy != "" {
		id, ok := lk.polByName[strings.ToLower(d.DefaultRetentionPolicy)]
		if !ok {
			return fmt.Errorf("gitops: domain %q references unknown retention policy %q", d.Name, d.DefaultRetentionPolicy)
		}
		polID = id
	}
	upd := directory.DomainUpdate{
		Status: d.Status, Homeserver: d.Homeserver, MaxUser: d.MaxUser, Title: d.Title,
		Address: d.Address, AdminName: d.AdminName, Tel: d.Tel, PlusAddressing: d.PlusAddressing,
		MTASTSEnabled: d.MTASTSEnabled, WKDEnabled: d.WKDEnabled, AutocryptEnabled: d.AutocryptEnabled, HKPEnabled: d.HKPEnabled, DANEEnabled: d.DANEEnabled,
		LDAPSRVEnabled: d.LDAPSRVEnabled, MobileConfigEnabled: d.MobileConfigEnabled,
		SieveRuleMode: d.SieveRuleMode, DefaultRetentionPolicyID: polID,
		ACMEDNSProviderID: cur.ACMEDNSProviderID, ACMEWildcard: cur.ACMEWildcard,
		DefaultRelayPriority: cur.DefaultRelayPriority,
	}
	if _, err := store.UpdateDomain(domID, upd); err != nil {
		return err
	}
	return applyDomainExtras(store, lk, domID, d)
}

func applyDomainExtras(store Store, lk *applyLookup, domID int64, d DomainSpec) error {
	if err := store.SetDomainAVScan(d.Name, d.AVInbound, d.AVOutbound); err != nil {
		return err
	}
	if err := store.SetDomainCatchAll(d.Name, d.CatchAll); err != nil {
		return err
	}
	if d.Org != "" {
		orgID, ok := lk.orgByName[strings.ToLower(d.Org)]
		if !ok {
			return fmt.Errorf("gitops: domain %q references unknown org %q", d.Name, d.Org)
		}
		if _, err := store.AssignDomainToOrg(domID, orgID); err != nil {
			return err
		}
	}
	poolID := int64(0)
	if d.EgressPool != "" {
		id, ok := lk.poolByName[strings.ToLower(d.EgressPool)]
		if !ok {
			return fmt.Errorf("gitops: domain %q references unknown egress_pool %q", d.Name, d.EgressPool)
		}
		poolID = id
	}
	return store.SetEgressPoolAssignment(directory.EgressScopeDomain, domID, poolID)
}

func applyRoles(store Store, lk *applyLookup, roles []RBACRoleSpec) error {
	existing, err := store.ListRoles()
	if err != nil {
		return err
	}
	byName := map[string]int64{}
	for i := range existing {
		byName[strings.ToLower(existing[i].Name)] = existing[i].ID
	}
	for i := range roles {
		r := roles[i]
		perms, userIDs, rErr := resolveRoleRefs(lk, r)
		if rErr != nil {
			return rErr
		}
		if id, ok := byName[strings.ToLower(r.Name)]; ok {
			if _, err := store.UpdateRole(id, r.Name, r.Description, perms, userIDs); err != nil {
				return err
			}
			continue
		}
		if _, err := store.CreateRole(r.Name, r.Description, perms, userIDs); err != nil {
			return err
		}
	}
	return nil
}

func resolveRoleRefs(lk *applyLookup, r RBACRoleSpec) ([]directory.Permission, []int64, error) {
	perms := make([]directory.Permission, 0, len(r.Permissions))
	for i := range r.Permissions {
		param, err := resolvePermParam(lk, r.Permissions[i])
		if err != nil {
			return nil, nil, err
		}
		perms = append(perms, directory.Permission{Name: r.Permissions[i].Name, Params: param})
	}
	userIDs := make([]int64, 0, len(r.Members))
	for i := range r.Members {
		uid, ok := lk.userByName[strings.ToLower(r.Members[i])]
		if !ok {
			return nil, nil, fmt.Errorf("gitops: role %q references unknown user %q", r.Name, r.Members[i])
		}
		userIDs = append(userIDs, uid)
	}
	return perms, userIDs, nil
}

func resolvePermParam(lk *applyLookup, p RolePermissionSpec) (string, error) {
	if p.Params == "" || p.Params == "*" {
		return p.Params, nil
	}
	if _, err := strconv.ParseInt(p.Params, 10, 64); err == nil {
		return p.Params, nil
	}
	key := strings.ToLower(p.Params)
	if p.Name == directory.PermOrgAdmin {
		id, ok := lk.orgByName[key]
		if !ok {
			return "", fmt.Errorf("gitops: unknown org %q for permission %s", p.Params, p.Name)
		}
		return strconv.FormatInt(id, 10), nil
	}
	id, ok := lk.domByName[key]
	if !ok {
		return "", fmt.Errorf("gitops: unknown domain %q for permission %s", p.Params, p.Name)
	}
	return strconv.FormatInt(id, 10), nil
}

func applyTransportRules(store Store, lk *applyLookup, rules []TransportRuleSpec) error {
	existing, err := store.ListTransportRules()
	if err != nil {
		return err
	}
	idx, err := buildExportIndex(store)
	if err != nil {
		return err
	}
	byKey := map[string]int64{}
	for i := range existing {
		r := existing[i]
		spec := TransportRuleSpec{Name: r.Name, ScopeType: r.ScopeType, ScopeTarget: scopeTargetName(idx, r.ScopeType, r.ScopeID)}
		byKey[transportRuleKey(spec)] = r.ID
	}
	for i := range rules {
		r := rules[i]
		scopeID, sErr := resolveScopeTarget(lk, r.ScopeType, r.ScopeTarget)
		if sErr != nil {
			return sErr
		}
		row := directory.TransportRule{
			Name: r.Name, ScopeType: r.ScopeType, ScopeID: scopeID, Priority: r.Priority,
			Enabled: r.Enabled, Direction: r.Direction, StopProcessing: r.StopProcessing,
			Conditions: r.Conditions, Exceptions: r.Exceptions, Actions: r.Actions,
		}
		if id, ok := byKey[transportRuleKey(r)]; ok {
			row.ID = id
			if _, err := store.UpdateTransportRule(row); err != nil {
				return err
			}
			continue
		}
		if _, err := store.CreateTransportRule(row); err != nil {
			return err
		}
	}
	return nil
}

func applyDLPRules(store Store, lk *applyLookup, rules []DLPRuleSpec) error {
	existing, err := store.ListDLPRules()
	if err != nil {
		return err
	}
	idx, err := buildExportIndex(store)
	if err != nil {
		return err
	}
	byKey := map[string]int64{}
	for i := range existing {
		r := existing[i]
		spec := DLPRuleSpec{Name: r.Name, ScopeType: r.ScopeType, ScopeTarget: scopeTargetName(idx, r.ScopeType, r.ScopeID)}
		byKey[dlpRuleKey(spec)] = r.ID
	}
	for i := range rules {
		r := rules[i]
		scopeID, sErr := resolveScopeTarget(lk, r.ScopeType, r.ScopeTarget)
		if sErr != nil {
			return sErr
		}
		row := directory.DLPRule{
			Name: r.Name, ScopeType: r.ScopeType, ScopeID: scopeID, Priority: r.Priority,
			Enabled: r.Enabled, Direction: r.Direction, StopProcessing: r.StopProcessing,
			Detectors: r.Detectors, Exceptions: r.Exceptions, Action: r.Action, RejectReason: r.RejectReason,
			PolicyTip: r.PolicyTip, AllowOverride: r.AllowOverride, NotifyAdmins: r.NotifyAdmins,
			NotifyEmails: r.NotifyEmails, Moderators: r.Moderators, ExpireHours: r.ExpireHours,
		}
		if id, ok := byKey[dlpRuleKey(r)]; ok {
			row.ID = id
			if _, err := store.UpdateDLPRule(row); err != nil {
				return err
			}
			continue
		}
		if _, err := store.CreateDLPRule(row); err != nil {
			return err
		}
	}
	return nil
}

func applyWebhooks(store Store, lk *applyLookup, subs []WebhookSpec, allowEnv bool) error {
	existing, err := store.ListWebhookSubscriptions(true, nil)
	if err != nil {
		return err
	}
	idx, err := buildExportIndex(store)
	if err != nil {
		return err
	}
	byKey := map[string]int64{}
	for i := range existing {
		s := existing[i]
		dom := s.DomainName
		if dom == "" && s.DomainID > 0 {
			dom = idx.domByID[s.DomainID]
		}
		byKey[webhookKey(WebhookSpec{Name: s.Name, ScopeType: s.ScopeType, Domain: dom})] = s.ID
	}
	for i := range subs {
		if err := upsertOneWebhook(store, lk, byKey, subs[i], allowEnv); err != nil {
			return err
		}
	}
	return nil
}

func upsertOneWebhook(store Store, lk *applyLookup, byKey map[string]int64, w WebhookSpec, allowEnv bool) error {
	domID := int64(0)
	if w.ScopeType == directory.WebhookScopeDomain {
		id, ok := lk.domByName[strings.ToLower(w.Domain)]
		if !ok {
			return fmt.Errorf("gitops: webhook %q references unknown domain %q", w.Name, w.Domain)
		}
		domID = id
	}
	secret, hdrs := resolveWebhookSecrets(w, allowEnv)
	row := directory.WebhookSubscription{
		Name: w.Name, ScopeType: w.ScopeType, DomainID: domID, DomainName: w.Domain, URL: w.URL,
		Secret: secret, CustomHeaders: hdrs, Events: w.Events, Enabled: w.Enabled,
		AllowInternal: w.AllowInternal, IncludeSubject: w.IncludeSubject, MaxAttempts: w.MaxAttempts,
	}
	if id, ok := byKey[webhookKey(w)]; ok {
		row.ID = id
		_, err := store.UpdateWebhookSubscription(row)
		return err
	}
	if row.Secret == "" {
		row.Secret = randomWebhookSecret()
	}
	_, err := store.CreateWebhookSubscription(row)
	return err
}

func resolveWebhookSecrets(w WebhookSpec, allowEnv bool) (secret, hdrs string) {
	if !allowEnv {
		return "", ""
	}
	if w.SecretEnv != "" {
		secret = os.Getenv(w.SecretEnv)
	}
	if w.CustomHeadersEnv != "" {
		hdrs = os.Getenv(w.CustomHeadersEnv)
	}
	return secret, hdrs
}

func randomWebhookSecret() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "hermex-generated-fallback-secret-rotate"
	}
	return hex.EncodeToString(buf)
}

func resolveScopeTarget(lk *applyLookup, scopeType, target string) (int64, error) {
	key := strings.ToLower(strings.TrimSpace(target))
	switch scopeType {
	case directory.RuleScopeGlobal:
		return 0, nil
	case directory.RuleScopeOrg:
		id, ok := lk.orgByName[key]
		if !ok {
			return 0, fmt.Errorf("gitops: unknown org scope_target %q", target)
		}
		return id, nil
	case directory.RuleScopeDomain:
		id, ok := lk.domByName[key]
		if !ok {
			return 0, fmt.Errorf("gitops: unknown domain scope_target %q", target)
		}
		return id, nil
	default:
		return 0, fmt.Errorf("gitops: invalid scope_type %q", scopeType)
	}
}

func pruneResources(store Store, des Manifest) error {
	idx, err := buildExportIndex(store)
	if err != nil {
		return err
	}
	if err := pruneWebhooksAndRules(store, idx, des); err != nil {
		return err
	}
	return pruneRolesMRMAndPools(store, idx, des)
}

func pruneWebhooksAndRules(store Store, idx exportIndex, des Manifest) error {
	if des.Webhooks != nil {
		keep := indexBy(des.Webhooks, webhookKey)
		subs, err := store.ListWebhookSubscriptions(true, nil)
		if err != nil {
			return err
		}
		for i := range subs {
			s := subs[i]
			dom := s.DomainName
			if dom == "" && s.DomainID > 0 {
				dom = idx.domByID[s.DomainID]
			}
			if _, ok := keep[webhookKey(WebhookSpec{Name: s.Name, ScopeType: s.ScopeType, Domain: dom})]; !ok {
				if _, dErr := store.DeleteWebhookSubscription(s.ID); dErr != nil {
					return dErr
				}
			}
		}
	}
	if err := pruneTransportAndDLP(store, idx, des); err != nil {
		return err
	}
	return nil
}

func pruneTransportAndDLP(store Store, idx exportIndex, des Manifest) error {
	if err := pruneTransportRules(store, idx, des.TransportRules); err != nil {
		return err
	}
	return pruneDLPRules(store, idx, des.DLPRules)
}

func pruneTransportRules(store Store, idx exportIndex, desired []TransportRuleSpec) error {
	if desired == nil {
		return nil
	}
	keep := indexBy(desired, transportRuleKey)
	list, err := store.ListTransportRules()
	if err != nil {
		return err
	}
	for i := range list {
		r := list[i]
		key := transportRuleKey(TransportRuleSpec{Name: r.Name, ScopeType: r.ScopeType, ScopeTarget: scopeTargetName(idx, r.ScopeType, r.ScopeID)})
		if _, ok := keep[key]; !ok {
			if _, dErr := store.DeleteTransportRule(r.ID); dErr != nil {
				return dErr
			}
		}
	}
	return nil
}

func pruneDLPRules(store Store, idx exportIndex, desired []DLPRuleSpec) error {
	if desired == nil {
		return nil
	}
	keep := indexBy(desired, dlpRuleKey)
	list, err := store.ListDLPRules()
	if err != nil {
		return err
	}
	for i := range list {
		r := list[i]
		key := dlpRuleKey(DLPRuleSpec{Name: r.Name, ScopeType: r.ScopeType, ScopeTarget: scopeTargetName(idx, r.ScopeType, r.ScopeID)})
		if _, ok := keep[key]; !ok {
			if _, dErr := store.DeleteDLPRule(r.ID); dErr != nil {
				return dErr
			}
		}
	}
	return nil
}

func pruneRolesMRMAndPools(store Store, idx exportIndex, des Manifest) error {
	if err := pruneRoles(store, des.RBACRoles); err != nil {
		return err
	}
	if des.MRM != nil {
		if err := pruneMRM(store, *des.MRM); err != nil {
			return err
		}
	}
	if des.IRM != nil {
		if err := pruneIRMTemplates(store, des.IRM.Templates); err != nil {
			return err
		}
	}
	if des.EgressPools != nil {
		return pruneEgressPools(store, idx.egressSnap, des.EgressPools)
	}
	return nil
}

func pruneRoles(store Store, desired []RBACRoleSpec) error {
	if desired == nil {
		return nil
	}
	keep := indexBy(desired, func(r RBACRoleSpec) string { return strings.ToLower(r.Name) })
	list, err := store.ListRoles()
	if err != nil {
		return err
	}
	for i := range list {
		if _, ok := keep[strings.ToLower(list[i].Name)]; !ok {
			if _, dErr := store.DeleteRole(list[i].ID); dErr != nil {
				return dErr
			}
		}
	}
	return nil
}

func pruneMRM(store Store, m MRMSpec) error {
	if err := pruneRetentionPolicies(store, m.Policies); err != nil {
		return err
	}
	return pruneRetentionTags(store, m.Tags)
}

func applyIRM(store Store, spec IRMSpec) error {
	if spec.Settings != nil {
		s := spec.Settings
		if err := store.SetIRMSettings(directory.IRMSettings{
			Enabled:             s.Enabled,
			ExternalPolicy:      s.ExternalPolicy,
			EnforceIMAPPOP3JMAP: s.EnforceIMAPPOP3JMAP,
			WatermarkEnabled:    s.WatermarkEnabled,
			WatermarkText:       s.WatermarkText,
			WatermarkOpacity:    s.WatermarkOpacity,
		}); err != nil {
			return err
		}
	}
	return applyIRMTemplates(store, spec.Templates)
}

func applyIRMTemplates(store Store, tpls []IRMTemplateSpec) error {
	existing, err := store.ListIRMTemplates()
	if err != nil {
		return err
	}
	byUUID := make(map[string]directory.IRMTemplate, len(existing))
	for i := range existing {
		byUUID[strings.ToLower(existing[i].TemplateUUID)] = existing[i]
	}
	for i := range tpls {
		t := tpls[i]
		row := directory.IRMTemplate{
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
		}
		if cur, ok := byUUID[strings.ToLower(t.TemplateUUID)]; ok {
			row.ID = cur.ID
			row.IsBuiltin = cur.IsBuiltin
			if _, uErr := store.UpdateIRMTemplate(row); uErr != nil {
				return uErr
			}
			continue
		}
		if _, cErr := store.CreateIRMTemplate(row); cErr != nil {
			return cErr
		}
	}
	return nil
}

func pruneIRMTemplates(store Store, desired []IRMTemplateSpec) error {
	if desired == nil {
		return nil
	}
	keep := indexBy(desired, func(t IRMTemplateSpec) string { return strings.ToLower(t.TemplateUUID) })
	existing, err := store.ListIRMTemplates()
	if err != nil {
		return err
	}
	for i := range existing {
		if existing[i].IsBuiltin {
			continue
		}
		if _, ok := keep[strings.ToLower(existing[i].TemplateUUID)]; !ok {
			if _, dErr := store.DeleteIRMTemplate(existing[i].ID); dErr != nil {
				return dErr
			}
		}
	}
	return nil
}

func pruneRetentionPolicies(store Store, desired []RetentionPolSpec) error {
	if desired == nil {
		return nil
	}
	keep := indexBy(desired, func(p RetentionPolSpec) string { return strings.ToLower(p.Name) })
	pols, err := store.ListRetentionPolicies()
	if err != nil {
		return err
	}
	for i := range pols {
		if _, ok := keep[strings.ToLower(pols[i].Name)]; !ok {
			if _, dErr := store.DeleteRetentionPolicy(pols[i].ID); dErr != nil {
				return dErr
			}
		}
	}
	return nil
}

func pruneRetentionTags(store Store, desired []RetentionTagSpec) error {
	if desired == nil {
		return nil
	}
	keep := indexBy(desired, func(t RetentionTagSpec) string { return strings.ToUpper(t.GUID) })
	tags, err := store.ListRetentionTags()
	if err != nil {
		return err
	}
	for i := range tags {
		if tags[i].IsSystem {
			continue
		}
		if _, ok := keep[strings.ToUpper(tags[i].GUID)]; !ok {
			if _, dErr := store.DeleteRetentionTag(tags[i].ID); dErr != nil {
				return dErr
			}
		}
	}
	return nil
}

func pruneEgressPools(store Store, snap directory.EgressRuntimeSnapshot, desired []EgressPoolSpec) error {
	keepPools := indexBy(desired, func(p EgressPoolSpec) string { return strings.ToLower(p.Name) })
	for i := range snap.Pools {
		p := snap.Pools[i]
		spec, ok := keepPools[strings.ToLower(p.Name)]
		if !ok {
			if _, err := store.DeleteEgressIPPool(p.ID); err != nil {
				return err
			}
			continue
		}
		keepIPs := indexBy(spec.IPs, func(ip EgressIPSpec) string { return ip.IP })
		for j := range snap.IPs {
			ip := snap.IPs[j]
			if ip.PoolID == p.ID {
				if _, okIP := keepIPs[ip.IP]; !okIP {
					if _, err := store.DeleteEgressIP(ip.ID); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}
