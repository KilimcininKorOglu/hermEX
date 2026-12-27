package gitops

import (
	"bytes"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type memGitOpsStore struct {
	domains     []directory.DomainDetail
	domSeq      int64
	av          map[string][2]bool
	catchAll    map[string]string
	orgs        []directory.OrgInfo
	users       []directory.UserInfo
	antispam    directory.AntispamSettings
	hasAntispam bool
	trRules     []directory.TransportRule
	trSeq       int64
	dlpRules    []directory.DLPRule
	dlpSeq      int64
	tags        []directory.RetentionTag
	tagSeq      int64
	policies    []directory.RetentionPolicy
	polSeq      int64
	mrm         directory.MRMSettings
	hasMRM      bool
	irm         directory.IRMSettings
	hasIRM      bool
	irmTpls     []directory.IRMTemplate
	irmSeq      int64
	itemVer     directory.ItemVersionSettings
	hasItemVer  bool
	userMCP     directory.UserMCPSettings
	hasUserMCP  bool
	jitAccess   directory.JITAccessSettings
	hasJIT      bool
	secCenter   directory.SecurityCenterSettings
	hasSecCtr   bool
	roles       []directory.RoleDetail
	roleSeq     int64
	webhooks    []directory.WebhookSubscription
	whSeq       int64
	pools       []directory.EgressIPPool
	poolSeq     int64
	ips         []directory.EgressIP
	ipSeq       int64
	domainPool  map[string]int64
	orgPool     map[int64]int64
}

func newMemGitOpsStore() *memGitOpsStore {
	return &memGitOpsStore{
		av:         map[string][2]bool{},
		catchAll:   map[string]string{},
		domainPool: map[string]int64{},
		orgPool:    map[int64]int64{},
		orgs:       []directory.OrgInfo{{ID: 1, Name: "Acme"}},
		users:      []directory.UserInfo{{ID: 10, Username: "admin@acme.test"}},
	}
}

func (m *memGitOpsStore) ListDomains() ([]directory.DomainInfo, error) {
	out := make([]directory.DomainInfo, 0, len(m.domains))
	for i := range m.domains {
		d := m.domains[i]
		out = append(out, directory.DomainInfo{ID: d.ID, Name: d.Name, OrgID: d.OrgID, Status: d.Status, Homeserver: d.Homeserver})
	}
	return out, nil
}
func (m *memGitOpsStore) GetDomain(id int64) (directory.DomainDetail, bool, error) {
	for i := range m.domains {
		if m.domains[i].ID == id {
			return m.domains[i], true, nil
		}
	}
	return directory.DomainDetail{}, false, nil
}
func (m *memGitOpsStore) CreateDomain(name, homedir string) (int64, error) {
	m.domSeq++
	m.domains = append(m.domains, directory.DomainDetail{ID: m.domSeq, Name: name, Homedir: homedir})
	return m.domSeq, nil
}
func (m *memGitOpsStore) UpdateDomain(id int64, u directory.DomainUpdate) (bool, error) {
	for i := range m.domains {
		if m.domains[i].ID == id {
			d := &m.domains[i]
			d.Status, d.Homeserver, d.MaxUser = u.Status, u.Homeserver, u.MaxUser
			d.Title, d.Address, d.AdminName, d.Tel = u.Title, u.Address, u.AdminName, u.Tel
			d.PlusAddressing, d.MTASTSEnabled, d.WKDEnabled, d.DANEEnabled = u.PlusAddressing, u.MTASTSEnabled, u.WKDEnabled, u.DANEEnabled
			if u.MobileConfigEnabled != nil {
				d.MobileConfigEnabled = *u.MobileConfigEnabled
			}
			if u.LDAPSRVEnabled != nil {
				d.LDAPSRVEnabled = *u.LDAPSRVEnabled
			}
			d.SieveRuleMode, d.DefaultRetentionPolicyID = u.SieveRuleMode, u.DefaultRetentionPolicyID
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) GetDomainAVScan(domain string) (bool, bool, error) {
	v := m.av[domain]
	return v[0], v[1], nil
}
func (m *memGitOpsStore) SetDomainAVScan(domain string, in, out bool) error {
	m.av[domain] = [2]bool{in, out}
	return nil
}
func (m *memGitOpsStore) GetDomainCatchAll(domain string) (string, bool, error) {
	v, ok := m.catchAll[domain]
	return v, ok, nil
}
func (m *memGitOpsStore) SetDomainCatchAll(domain, addr string) error {
	m.catchAll[domain] = addr
	return nil
}
func (m *memGitOpsStore) ListOrgs() ([]directory.OrgInfo, error)   { return m.orgs, nil }
func (m *memGitOpsStore) ListUsers() ([]directory.UserInfo, error) { return m.users, nil }
func (m *memGitOpsStore) AssignDomainToOrg(domID, orgID int64) (bool, error) {
	for i := range m.domains {
		if m.domains[i].ID == domID {
			m.domains[i].OrgID = orgID
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) GetAntispamSettings() (directory.AntispamSettings, bool, error) {
	return m.antispam, m.hasAntispam, nil
}
func (m *memGitOpsStore) SetAntispamSettings(s directory.AntispamSettings) error {
	m.antispam = s
	m.hasAntispam = true
	return nil
}
func (m *memGitOpsStore) ListTransportRules() ([]directory.TransportRule, error) {
	return append([]directory.TransportRule(nil), m.trRules...), nil
}
func (m *memGitOpsStore) CreateTransportRule(r directory.TransportRule) (int64, error) {
	m.trSeq++
	r.ID = m.trSeq
	m.trRules = append(m.trRules, r)
	return r.ID, nil
}
func (m *memGitOpsStore) UpdateTransportRule(r directory.TransportRule) (bool, error) {
	for i := range m.trRules {
		if m.trRules[i].ID == r.ID {
			m.trRules[i] = r
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) DeleteTransportRule(id int64) (bool, error) {
	for i := range m.trRules {
		if m.trRules[i].ID == id {
			m.trRules = append(m.trRules[:i], m.trRules[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) ListDLPRules() ([]directory.DLPRule, error) {
	return append([]directory.DLPRule(nil), m.dlpRules...), nil
}
func (m *memGitOpsStore) CreateDLPRule(r directory.DLPRule) (int64, error) {
	m.dlpSeq++
	r.ID = m.dlpSeq
	m.dlpRules = append(m.dlpRules, r)
	return r.ID, nil
}
func (m *memGitOpsStore) UpdateDLPRule(r directory.DLPRule) (bool, error) {
	for i := range m.dlpRules {
		if m.dlpRules[i].ID == r.ID {
			m.dlpRules[i] = r
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) DeleteDLPRule(id int64) (bool, error) {
	for i := range m.dlpRules {
		if m.dlpRules[i].ID == id {
			m.dlpRules = append(m.dlpRules[:i], m.dlpRules[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) ListRetentionTags() ([]directory.RetentionTag, error) {
	return append([]directory.RetentionTag(nil), m.tags...), nil
}
func (m *memGitOpsStore) CreateRetentionTag(t directory.RetentionTag) (int64, error) {
	m.tagSeq++
	t.ID = m.tagSeq
	m.tags = append(m.tags, t)
	return t.ID, nil
}
func (m *memGitOpsStore) UpdateRetentionTag(t directory.RetentionTag) (bool, error) {
	for i := range m.tags {
		if m.tags[i].ID == t.ID {
			m.tags[i] = t
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) DeleteRetentionTag(id int64) (bool, error) {
	for i := range m.tags {
		if m.tags[i].ID == id {
			m.tags = append(m.tags[:i], m.tags[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) ListRetentionPolicies() ([]directory.RetentionPolicy, error) {
	return append([]directory.RetentionPolicy(nil), m.policies...), nil
}
func (m *memGitOpsStore) CreateRetentionPolicy(p directory.RetentionPolicy) (int64, error) {
	m.polSeq++
	p.ID = m.polSeq
	m.policies = append(m.policies, p)
	return p.ID, nil
}
func (m *memGitOpsStore) UpdateRetentionPolicy(p directory.RetentionPolicy) (bool, error) {
	for i := range m.policies {
		if m.policies[i].ID == p.ID {
			m.policies[i] = p
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) DeleteRetentionPolicy(id int64) (bool, error) {
	for i := range m.policies {
		if m.policies[i].ID == id {
			m.policies = append(m.policies[:i], m.policies[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) SetDomainDefaultRetentionPolicy(domID int64, polID *int64) (bool, error) {
	for i := range m.domains {
		if m.domains[i].ID == domID {
			if polID == nil {
				m.domains[i].DefaultRetentionPolicyID = 0
			} else {
				m.domains[i].DefaultRetentionPolicyID = *polID
			}
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) GetMRMSettings() (directory.MRMSettings, bool, error) {
	return m.mrm, m.hasMRM, nil
}
func (m *memGitOpsStore) SetMRMSettings(s directory.MRMSettings) error {
	m.mrm = s
	m.hasMRM = true
	return nil
}
func (m *memGitOpsStore) GetIRMSettings() (directory.IRMSettings, bool, error) {
	return m.irm, m.hasIRM, nil
}
func (m *memGitOpsStore) SetIRMSettings(s directory.IRMSettings) error {
	m.irm = s
	m.hasIRM = true
	return nil
}
func (m *memGitOpsStore) ListIRMTemplates() ([]directory.IRMTemplate, error) {
	return append([]directory.IRMTemplate(nil), m.irmTpls...), nil
}
func (m *memGitOpsStore) CreateIRMTemplate(t directory.IRMTemplate) (int64, error) {
	m.irmSeq++
	t.ID = m.irmSeq
	m.irmTpls = append(m.irmTpls, t)
	return t.ID, nil
}
func (m *memGitOpsStore) UpdateIRMTemplate(t directory.IRMTemplate) (bool, error) {
	for i := range m.irmTpls {
		if m.irmTpls[i].ID == t.ID {
			if m.irmTpls[i].IsBuiltin {
				t.TemplateUUID = m.irmTpls[i].TemplateUUID
				t.IsBuiltin = true
			}
			m.irmTpls[i] = t
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) DeleteIRMTemplate(id int64) (bool, error) {
	for i := range m.irmTpls {
		if m.irmTpls[i].ID == id {
			if m.irmTpls[i].IsBuiltin {
				return false, directory.ErrBuiltinIRMTemplate
			}
			m.irmTpls = append(m.irmTpls[:i], m.irmTpls[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) GetItemVersionSettings() (directory.ItemVersionSettings, bool, error) {
	return m.itemVer, m.hasItemVer, nil
}
func (m *memGitOpsStore) SetItemVersionSettings(s directory.ItemVersionSettings) error {
	m.itemVer = s
	m.hasItemVer = true
	return nil
}
func (m *memGitOpsStore) GetUserMCPSettings() (directory.UserMCPSettings, bool, error) {
	return m.userMCP, m.hasUserMCP, nil
}
func (m *memGitOpsStore) SetUserMCPSettings(s directory.UserMCPSettings) error {
	m.userMCP = s
	m.hasUserMCP = true
	return nil
}
func (m *memGitOpsStore) GetJITAccessSettings() (directory.JITAccessSettings, bool, error) {
	return m.jitAccess, m.hasJIT, nil
}
func (m *memGitOpsStore) SetJITAccessSettings(s directory.JITAccessSettings) error {
	m.jitAccess = s
	m.hasJIT = true
	return nil
}
func (m *memGitOpsStore) GetSecurityCenterSettings() (directory.SecurityCenterSettings, bool, error) {
	return m.secCenter, m.hasSecCtr, nil
}
func (m *memGitOpsStore) SetSecurityCenterSettings(s directory.SecurityCenterSettings) error {
	m.secCenter = s
	m.hasSecCtr = true
	return nil
}
func (m *memGitOpsStore) ListRoles() ([]directory.RoleInfo, error) {
	out := make([]directory.RoleInfo, 0, len(m.roles))
	for i := range m.roles {
		out = append(out, m.roles[i].RoleInfo)
	}
	return out, nil
}
func (m *memGitOpsStore) GetRole(id int64) (directory.RoleDetail, bool, error) {
	for i := range m.roles {
		if m.roles[i].ID == id {
			return m.roles[i], true, nil
		}
	}
	return directory.RoleDetail{}, false, nil
}
func (m *memGitOpsStore) CreateRole(name, desc string, perms []directory.Permission, userIDs []int64) (int64, error) {
	m.roleSeq++
	m.roles = append(m.roles, directory.RoleDetail{
		RoleInfo:    directory.RoleInfo{ID: m.roleSeq, Name: name, Description: desc, UserCount: len(userIDs), PermCount: len(perms)},
		Permissions: perms,
		UserIDs:     userIDs,
	})
	return m.roleSeq, nil
}
func (m *memGitOpsStore) UpdateRole(id int64, name, desc string, perms []directory.Permission, userIDs []int64) (bool, error) {
	for i := range m.roles {
		if m.roles[i].ID == id {
			m.roles[i] = directory.RoleDetail{
				RoleInfo:    directory.RoleInfo{ID: id, Name: name, Description: desc, UserCount: len(userIDs), PermCount: len(perms)},
				Permissions: perms,
				UserIDs:     userIDs,
			}
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) DeleteRole(id int64) (bool, error) {
	for i := range m.roles {
		if m.roles[i].ID == id {
			m.roles = append(m.roles[:i], m.roles[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) ListWebhookSubscriptions(all bool, domIDs []int64) ([]directory.WebhookSubscription, error) {
	return append([]directory.WebhookSubscription(nil), m.webhooks...), nil
}
func (m *memGitOpsStore) CreateWebhookSubscription(s directory.WebhookSubscription) (int64, error) {
	m.whSeq++
	s.ID = m.whSeq
	s.SecretSet = s.Secret != ""
	s.CustomHeadersSet = s.CustomHeaders != ""
	m.webhooks = append(m.webhooks, s)
	return s.ID, nil
}
func (m *memGitOpsStore) UpdateWebhookSubscription(s directory.WebhookSubscription) (bool, error) {
	for i := range m.webhooks {
		if m.webhooks[i].ID == s.ID {
			if s.Secret == "" {
				s.Secret = m.webhooks[i].Secret
			}
			if s.CustomHeaders == "" {
				s.CustomHeaders = m.webhooks[i].CustomHeaders
			}
			s.SecretSet = s.Secret != ""
			s.CustomHeadersSet = s.CustomHeaders != ""
			m.webhooks[i] = s
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) DeleteWebhookSubscription(id int64) (bool, error) {
	for i := range m.webhooks {
		if m.webhooks[i].ID == id {
			m.webhooks = append(m.webhooks[:i], m.webhooks[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) LoadEgressRuntimeSnapshot() (directory.EgressRuntimeSnapshot, error) {
	domOrg := map[string]int64{}
	for i := range m.domains {
		if m.domains[i].OrgID > 0 {
			domOrg[m.domains[i].Name] = m.domains[i].OrgID
		}
	}
	return directory.EgressRuntimeSnapshot{
		Pools:      append([]directory.EgressIPPool(nil), m.pools...),
		IPs:        append([]directory.EgressIP(nil), m.ips...),
		DomainPool: m.domainPool,
		OrgPool:    m.orgPool,
		DomainOrg:  domOrg,
	}, nil
}
func (m *memGitOpsStore) CreateEgressIPPool(p directory.EgressIPPool) (int64, error) {
	m.poolSeq++
	p.ID = m.poolSeq
	m.pools = append(m.pools, p)
	return p.ID, nil
}
func (m *memGitOpsStore) UpdateEgressIPPool(p directory.EgressIPPool) (bool, error) {
	for i := range m.pools {
		if m.pools[i].ID == p.ID {
			m.pools[i] = p
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) DeleteEgressIPPool(poolID int64) (bool, error) {
	for i := range m.pools {
		if m.pools[i].ID == poolID {
			m.pools = append(m.pools[:i], m.pools[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) AddEgressIP(ip directory.EgressIP) (int64, error) {
	m.ipSeq++
	ip.ID = m.ipSeq
	m.ips = append(m.ips, ip)
	return ip.ID, nil
}
func (m *memGitOpsStore) UpdateEgressIP(ip directory.EgressIP) (bool, error) {
	for i := range m.ips {
		if m.ips[i].ID == ip.ID {
			m.ips[i] = ip
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) DeleteEgressIP(ipID int64) (bool, error) {
	for i := range m.ips {
		if m.ips[i].ID == ipID {
			m.ips = append(m.ips[:i], m.ips[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (m *memGitOpsStore) SetEgressPoolAssignment(scopeType string, scopeID, poolID int64) error {
	if scopeType == directory.EgressScopeOrg {
		if poolID == 0 {
			delete(m.orgPool, scopeID)
		} else {
			m.orgPool[scopeID] = poolID
		}
		return nil
	}
	for i := range m.domains {
		if m.domains[i].ID == scopeID {
			if poolID == 0 {
				delete(m.domainPool, m.domains[i].Name)
			} else {
				m.domainPool[m.domains[i].Name] = poolID
			}
		}
	}
	return nil
}

func sampleManifest() Manifest {
	return Manifest{
		APIVersion: APIVersion,
		Kind:       Kind,
		Antispam:   &AntispamSpec{SPFFail: 5, Threshold: 10, Zones: "zen.spamhaus.org", BayesProb: 0.9, SAThreshold: 4.5},
		Domains:    []DomainSpec{{Name: "acme.test", Org: "Acme", MTASTSEnabled: true, AVInbound: true, AVOutbound: true, DefaultRetentionPolicy: "corp-pol", EgressPool: "primary"}},
		TransportRules: []TransportRuleSpec{
			{Name: "tag-ext", ScopeType: "global", Priority: 10, Enabled: true, Direction: "inbound"},
		},
		DLPRules: []DLPRuleSpec{
			{Name: "block-cc", ScopeType: "domain", ScopeTarget: "acme.test", Priority: 20, Enabled: true, Direction: "outbound", Action: "block"},
		},
		MRM: &MRMSpec{
			Settings: &MRMSettingsSpec{Enabled: true, IntervalMinutes: 60, BatchSize: 100},
			Tags:     []RetentionTagSpec{{GUID: "11111111-1111-1111-1111-111111111111", Name: "corp-2y", TagType: "default", RetentionDays: 730, Action: "archive"}},
			Policies: []RetentionPolSpec{{Name: "corp-pol", IsDefaultTemplate: true, TagGUIDs: []string{"11111111-1111-1111-1111-111111111111"}}},
		},
		IRM: &IRMSpec{
			Settings: &IRMSettingsSpec{
				Enabled: true, ExternalPolicy: directory.IRMExternalBlock,
				EnforceIMAPPOP3JMAP: true, WatermarkEnabled: true,
				WatermarkText: "{email} | {template}", WatermarkOpacity: 20,
			},
			Templates: []IRMTemplateSpec{
				{TemplateUUID: directory.BuiltinDoNotForwardUUID, Name: "Do Not Forward", ReplyAllowed: true, ReplyAllAllowed: true, WatermarkEnabled: true, IsBuiltin: true, Enabled: true},
			},
		},
		ItemVersioning: &ItemVersionSpec{
			Enabled:             true,
			IncludePersonal:     true,
			RequireLock:         false,
			MaxRevisionsPerItem: 40,
			RetentionDays:       60,
		},
		UserMCP: &UserMCPSpec{
			Enabled:            true,
			AllowSend:          false,
			AllowShared:        true,
			AllowPublicFolders: true,
			RateLimitPerMin:    60,
			MaxTokenTTLDays:    90,
			MaxBodyBytes:       65536,
		},
		JITAccess: &JITAccessSpec{
			Enabled:            true,
			DefaultDurationMin: 60,
			MaxDurationMin:     240,
			MinReasonLen:       10,
			RequireApproval:    false,
			NotifyEnabled:      true,
			AllowedPermissions: []string{directory.PermComplianceAdmin, directory.PermDiscoveryManagement, directory.PermSystemAdmin},
		},
		SecurityCenter: &SecurityCenterSpec{
			Enabled:                 true,
			GeoIPMMDBPath:           "",
			AlertEmailEnabled:       true,
			SuspiciousFailThreshold: 3,
			SuspiciousWindowMin:     15,
			RetentionDays:           90,
			DedupWindowSec:          60,
		},
		RBACRoles: []RBACRoleSpec{
			{Name: "ops-ro", Description: "Read only ops", Permissions: []RolePermissionSpec{{Name: directory.PermDomainAdminRO, Params: "acme.test"}}, Members: []string{"admin@acme.test"}},
		},
		Webhooks: []WebhookSpec{
			{Name: "audit-hook", ScopeType: "global", URL: "https://hooks.example.test/in", Events: []string{"config.*"}, Enabled: true, MaxAttempts: 5, SecretEnv: "TEST_HOOK_SECRET"},
		},
		EgressPools: []EgressPoolSpec{
			{Name: "primary", IsDefault: true, Enabled: true, AssignedOrgs: []string{"Acme"}, IPs: []EgressIPSpec{{IP: "198.51.100.10", HeloName: "mta1.acme.test", Weight: 100, Enabled: true, WarmupProfile: "standard"}}},
		},
	}
}

func TestGitOpsCodecDeterminismAndHostileInputs(t *testing.T) {
	m := sampleManifest()
	y1, err := EncodeYAML(m)
	if err != nil {
		t.Fatalf("EncodeYAML 1: %v", err)
	}
	y2, err := EncodeYAML(m)
	if err != nil || !bytes.Equal(y1, y2) {
		t.Fatalf("EncodeYAML must be deterministic, err=%v", err)
	}
	dec, fmtName, err := Decode(y1, "")
	if err != nil || fmtName != "yaml" || dec.APIVersion != APIVersion {
		t.Fatalf("Decode YAML failed: fmt=%q err=%v", fmtName, err)
	}
	assertHostileManifestsRejected(t)
}

func assertHostileManifestsRejected(t *testing.T) {
	t.Helper()
	if _, _, err := Decode([]byte("apiVersion: hermex.io/v1\nkind: DeclarativeConfig\nunknown_field: 1\n"), "yaml"); err == nil {
		t.Fatal("expected unknown YAML field to fail")
	}
	if _, _, err := Decode([]byte(`{"apiVersion":"hermex.io/v1","kind":"DeclarativeConfig","bad":1}`), "json"); err == nil {
		t.Fatal("expected unknown JSON field to fail")
	}
	oversized := make([]byte, MaxManifestBytes+10)
	if _, _, err := Decode(oversized, "yaml"); err == nil {
		t.Fatal("expected oversized manifest to fail")
	}
	m := sampleManifest()
	if err := Validate(m, false); err == nil {
		t.Fatal("expected secret_env to be rejected when AllowEnvSecrets is false")
	}
	m.Webhooks[0].SecretEnv = "../bad"
	if err := Validate(m, true); err == nil {
		t.Fatal("expected malformed secret_env identifier to fail")
	}
}

func TestGitOpsApplyIdempotencySecretPreservationAndPrune(t *testing.T) {
	t.Setenv("TEST_HOOK_SECRET", "super-secret-value")
	store := newMemGitOpsStore()
	if _, err := store.CreateRetentionTag(directory.RetentionTag{GUID: "99999999-9999-9999-9999-999999999999", Name: "sys-keep", TagType: "default", RetentionDays: 30, Action: "archive", IsSystem: true}); err != nil {
		t.Fatalf("seed sys tag: %v", err)
	}
	if _, err := store.CreateDomain("legacy.test", "/mail/legacy.test"); err != nil {
		t.Fatalf("seed legacy domain: %v", err)
	}
	if _, err := store.CreateTransportRule(directory.TransportRule{Name: "extra-rule", ScopeType: "global", Priority: 99, Enabled: true, Direction: "any"}); err != nil {
		t.Fatalf("seed extra rule: %v", err)
	}
	desired := sampleManifest()
	rep, err := Apply(store, desired, ApplyOptions{Prune: true, AllowEnvSecrets: true})
	if err != nil || !rep.Applied || rep.Plan.Creates == 0 || rep.Plan.Deletes != 1 {
		t.Fatalf("first apply unexpected: rep=%+v err=%v", rep, err)
	}
	assertStoreAfterApply(t, store)
}

func assertStoreAfterApply(t *testing.T, store *memGitOpsStore) {
	t.Helper()
	if len(store.domains) != 2 {
		t.Fatalf("domains must never be pruned, got %d", len(store.domains))
	}
	if len(store.tags) != 2 {
		t.Fatalf("system retention tag must never be pruned, got %d", len(store.tags))
	}
	if store.webhooks[0].Secret != "super-secret-value" {
		t.Fatalf("expected webhook secret loaded from env, got %q", store.webhooks[0].Secret)
	}
	exported, err := Export(store, nil)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	raw, err := EncodeYAML(exported)
	if err != nil || strings.Contains(string(raw), "super-secret-value") {
		t.Fatalf("exported YAML leaked plaintext secret or failed: %v", err)
	}
	desiredNoEnv := sampleManifest()
	desiredNoEnv.Webhooks[0].SecretEnv = ""
	rep2, err := Apply(store, desiredNoEnv, ApplyOptions{Prune: false, AllowEnvSecrets: false})
	if err != nil || rep2.Plan.HasDrift() {
		t.Fatalf("second apply must be idempotent (0 drift), got rep=%+v err=%v", rep2, err)
	}
	if store.webhooks[0].Secret != "super-secret-value" {
		t.Fatalf("second apply without secret_env must preserve existing secret")
	}
}

func TestGitOpsApplyAntispamPreservesSecrets(t *testing.T) {
	store := newMemGitOpsStore()
	store.hasAntispam = true
	store.antispam = directory.AntispamSettings{
		Threshold:        8,
		SpamhausDQSKey:   "keepDqs",
		AbuseIPDBAPIKey:  "keepAbuse",
		VirusTotalAPIKey: "keepVT",
	}
	if err := applyAntispam(store, AntispamSpec{Threshold: 12, AbuseIPDBHit: 4, AbuseIPDBMinScore: 80}); err != nil {
		t.Fatalf("applyAntispam: %v", err)
	}
	if store.antispam.SpamhausDQSKey != "keepDqs" || store.antispam.AbuseIPDBAPIKey != "keepAbuse" || store.antispam.VirusTotalAPIKey != "keepVT" {
		t.Fatalf("applyAntispam wiped encrypted keys: %+v", store.antispam)
	}
	spec := antispamToSpec(store.antispam)
	if spec.Threshold != 12 || spec.AbuseIPDBHit != 4 || spec.AbuseIPDBMinScore != 80 {
		t.Fatalf("unexpected exported spec: %+v", spec)
	}
}
