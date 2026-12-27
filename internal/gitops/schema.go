// Package gitops implements deterministic YAML/JSON export, validation,
// field-level drift detection, and idempotent apply for hermEX configuration.
package gitops

import "hermex/internal/directory"

// Manifest schema version and kind constants.
const (
	APIVersion = "hermex.io/v1"
	Kind       = "DeclarativeConfig"

	MaxManifestBytes = 4 << 20 // 4 MiB

	ActionCreate    = "create"
	ActionUpdate    = "update"
	ActionDelete    = "delete"
	ActionUnmanaged = "unmanaged"
)

// AllSections lists the canonical section names supported by export/diff/apply.
var AllSections = []string{
	"antispam",
	"domains",
	"transport_rules",
	"dlp_rules",
	"mrm",
	"irm",
	"item_versioning",
	"user_mcp",
	"jit_access",
	"security_center",
	"rbac_roles",
	"webhooks",
	"egress_pools",
}

// Store is the directory surface required by Export, Diff, and Apply.
// Both *directory.SQLDirectory and admin.Directory satisfy it.
type Store interface {
	ListDomains() ([]directory.DomainInfo, error)
	GetDomain(id int64) (directory.DomainDetail, bool, error)
	CreateDomain(domainname, homedir string) (int64, error)
	UpdateDomain(id int64, u directory.DomainUpdate) (bool, error)
	GetDomainAVScan(domain string) (inbound, outbound bool, err error)
	SetDomainAVScan(domain string, inbound, outbound bool) error
	GetDomainCatchAll(domain string) (address string, found bool, err error)
	SetDomainCatchAll(domain, address string) error
	ListOrgs() ([]directory.OrgInfo, error)
	AssignDomainToOrg(domainID, orgID int64) (bool, error)
	ListUsers() ([]directory.UserInfo, error)

	GetAntispamSettings() (directory.AntispamSettings, bool, error)
	SetAntispamSettings(s directory.AntispamSettings) error

	ListTransportRules() ([]directory.TransportRule, error)
	CreateTransportRule(r directory.TransportRule) (int64, error)
	UpdateTransportRule(r directory.TransportRule) (bool, error)
	DeleteTransportRule(id int64) (bool, error)

	ListDLPRules() ([]directory.DLPRule, error)
	CreateDLPRule(r directory.DLPRule) (int64, error)
	UpdateDLPRule(r directory.DLPRule) (bool, error)
	DeleteDLPRule(id int64) (bool, error)

	ListRetentionTags() ([]directory.RetentionTag, error)
	CreateRetentionTag(t directory.RetentionTag) (int64, error)
	UpdateRetentionTag(t directory.RetentionTag) (bool, error)
	DeleteRetentionTag(id int64) (bool, error)
	ListRetentionPolicies() ([]directory.RetentionPolicy, error)
	CreateRetentionPolicy(p directory.RetentionPolicy) (int64, error)
	UpdateRetentionPolicy(p directory.RetentionPolicy) (bool, error)
	DeleteRetentionPolicy(id int64) (bool, error)
	SetDomainDefaultRetentionPolicy(domainID int64, policyID *int64) (bool, error)
	GetMRMSettings() (directory.MRMSettings, bool, error)
	SetMRMSettings(s directory.MRMSettings) error

	GetIRMSettings() (directory.IRMSettings, bool, error)
	SetIRMSettings(s directory.IRMSettings) error
	ListIRMTemplates() ([]directory.IRMTemplate, error)
	CreateIRMTemplate(t directory.IRMTemplate) (int64, error)
	UpdateIRMTemplate(t directory.IRMTemplate) (bool, error)
	DeleteIRMTemplate(id int64) (bool, error)

	GetItemVersionSettings() (directory.ItemVersionSettings, bool, error)
	SetItemVersionSettings(s directory.ItemVersionSettings) error

	GetUserMCPSettings() (directory.UserMCPSettings, bool, error)
	SetUserMCPSettings(s directory.UserMCPSettings) error

	GetJITAccessSettings() (directory.JITAccessSettings, bool, error)
	SetJITAccessSettings(s directory.JITAccessSettings) error

	GetSecurityCenterSettings() (directory.SecurityCenterSettings, bool, error)
	SetSecurityCenterSettings(s directory.SecurityCenterSettings) error

	ListRoles() ([]directory.RoleInfo, error)
	GetRole(id int64) (directory.RoleDetail, bool, error)
	CreateRole(name, description string, perms []directory.Permission, userIDs []int64) (int64, error)
	UpdateRole(id int64, name, description string, perms []directory.Permission, userIDs []int64) (bool, error)
	DeleteRole(id int64) (bool, error)

	ListWebhookSubscriptions(all bool, domainIDs []int64) ([]directory.WebhookSubscription, error)
	CreateWebhookSubscription(s directory.WebhookSubscription) (int64, error)
	UpdateWebhookSubscription(s directory.WebhookSubscription) (bool, error)
	DeleteWebhookSubscription(id int64) (bool, error)

	LoadEgressRuntimeSnapshot() (directory.EgressRuntimeSnapshot, error)
	CreateEgressIPPool(p directory.EgressIPPool) (int64, error)
	UpdateEgressIPPool(p directory.EgressIPPool) (bool, error)
	DeleteEgressIPPool(poolID int64) (bool, error)
	AddEgressIP(ip directory.EgressIP) (int64, error)
	UpdateEgressIP(ip directory.EgressIP) (bool, error)
	DeleteEgressIP(ipID int64) (bool, error)
	SetEgressPoolAssignment(scopeType string, scopeID, poolID int64) error
}

// Manifest is the root declarative Config-as-Code document.
// Nil slices/pointers omit that section from diff and apply management.
type Manifest struct {
	APIVersion     string              `yaml:"apiVersion" json:"apiVersion"`
	Kind           string              `yaml:"kind" json:"kind"`
	Antispam       *AntispamSpec       `yaml:"antispam,omitempty" json:"antispam,omitempty"`
	Domains        []DomainSpec        `yaml:"domains,omitempty" json:"domains,omitempty"`
	TransportRules []TransportRuleSpec `yaml:"transport_rules,omitempty" json:"transport_rules,omitempty"`
	DLPRules       []DLPRuleSpec       `yaml:"dlp_rules,omitempty" json:"dlp_rules,omitempty"`
	MRM            *MRMSpec            `yaml:"mrm,omitempty" json:"mrm,omitempty"`
	IRM            *IRMSpec            `yaml:"irm,omitempty" json:"irm,omitempty"`
	ItemVersioning *ItemVersionSpec    `yaml:"item_versioning,omitempty" json:"item_versioning,omitempty"`
	UserMCP        *UserMCPSpec        `yaml:"user_mcp,omitempty" json:"user_mcp,omitempty"`
	JITAccess      *JITAccessSpec      `yaml:"jit_access,omitempty" json:"jit_access,omitempty"`
	SecurityCenter *SecurityCenterSpec `yaml:"security_center,omitempty" json:"security_center,omitempty"`
	RBACRoles      []RBACRoleSpec      `yaml:"rbac_roles,omitempty" json:"rbac_roles,omitempty"`
	Webhooks       []WebhookSpec       `yaml:"webhooks,omitempty" json:"webhooks,omitempty"`
	EgressPools    []EgressPoolSpec    `yaml:"egress_pools,omitempty" json:"egress_pools,omitempty"`
}

// AntispamSpec captures global antispam weights, thresholds, and DNSBL/URIBL zones.
type AntispamSpec struct {
	SPFFail                int     `yaml:"spf_fail" json:"spf_fail"`
	SPFSoftFail            int     `yaml:"spf_softfail" json:"spf_softfail"`
	DKIMFail               int     `yaml:"dkim_fail" json:"dkim_fail"`
	DMARCFail              int     `yaml:"dmarc_fail" json:"dmarc_fail"`
	DNSBLHit               int     `yaml:"dnsbl_hit" json:"dnsbl_hit"`
	BayesSpam              int     `yaml:"bayes_spam" json:"bayes_spam"`
	SARulesHit             int     `yaml:"sa_rules_hit" json:"sa_rules_hit"`
	Threshold              int     `yaml:"threshold" json:"threshold"`
	Zones                  string  `yaml:"zones" json:"zones"`
	BayesProb              float64 `yaml:"bayes_prob" json:"bayes_prob"`
	SAThreshold            float64 `yaml:"sa_threshold" json:"sa_threshold"`
	DMARCSMTPReject        bool    `yaml:"dmarc_smtp_reject" json:"dmarc_smtp_reject"`
	URIBLHit               int     `yaml:"uribl_hit" json:"uribl_hit"`
	URIBLZones             string  `yaml:"uribl_zones" json:"uribl_zones"`
	AbuseIPDBHit           int     `yaml:"abuseipdb_hit,omitempty" json:"abuseipdb_hit,omitempty"`
	AbuseIPDBMinScore      int     `yaml:"abuseipdb_min_score,omitempty" json:"abuseipdb_min_score,omitempty"`
	VirusTotalHit          int     `yaml:"virustotal_hit,omitempty" json:"virustotal_hit,omitempty"`
	VirusTotalMinMalicious int     `yaml:"virustotal_min_malicious,omitempty" json:"virustotal_min_malicious,omitempty"`
}

// DomainSpec represents one hosted domain using natural names rather than DB IDs.
type DomainSpec struct {
	Name                   string `yaml:"name" json:"name"`
	Org                    string `yaml:"org,omitempty" json:"org,omitempty"`
	Status                 int    `yaml:"status" json:"status"`
	Homeserver             int    `yaml:"homeserver" json:"homeserver"`
	MaxUser                int64  `yaml:"max_user" json:"max_user"`
	Title                  string `yaml:"title,omitempty" json:"title,omitempty"`
	Address                string `yaml:"address,omitempty" json:"address,omitempty"`
	AdminName              string `yaml:"admin_name,omitempty" json:"admin_name,omitempty"`
	Tel                    string `yaml:"tel,omitempty" json:"tel,omitempty"`
	PlusAddressing         bool   `yaml:"plus_addressing" json:"plus_addressing"`
	MTASTSEnabled          bool   `yaml:"mta_sts_enabled" json:"mta_sts_enabled"`
	WKDEnabled             bool   `yaml:"wkd_enabled" json:"wkd_enabled"`
	AutocryptEnabled       bool   `yaml:"autocrypt_enabled" json:"autocrypt_enabled"`
	HKPEnabled             bool   `yaml:"hkp_enabled" json:"hkp_enabled"`
	DANEEnabled            bool   `yaml:"dane_enabled" json:"dane_enabled"`
	LDAPSRVEnabled         *bool  `yaml:"ldap_srv_enabled,omitempty" json:"ldap_srv_enabled,omitempty"`
	MobileConfigEnabled    *bool  `yaml:"mobileconfig_enabled,omitempty" json:"mobileconfig_enabled,omitempty"`
	SieveRuleMode          string `yaml:"sieve_rule_mode,omitempty" json:"sieve_rule_mode,omitempty"`
	DefaultRetentionPolicy string `yaml:"default_retention_policy,omitempty" json:"default_retention_policy,omitempty"`
	EgressPool             string `yaml:"egress_pool,omitempty" json:"egress_pool,omitempty"`
	AVInbound              bool   `yaml:"av_inbound" json:"av_inbound"`
	AVOutbound             bool   `yaml:"av_outbound" json:"av_outbound"`
	CatchAll               string `yaml:"catch_all,omitempty" json:"catch_all,omitempty"`
}

// TransportRuleSpec represents one transport rule keyed by scope + scope_target + name.
type TransportRuleSpec struct {
	Name           string                            `yaml:"name" json:"name"`
	ScopeType      string                            `yaml:"scope_type" json:"scope_type"`
	ScopeTarget    string                            `yaml:"scope_target,omitempty" json:"scope_target,omitempty"`
	Priority       int                               `yaml:"priority" json:"priority"`
	Enabled        bool                              `yaml:"enabled" json:"enabled"`
	Direction      string                            `yaml:"direction" json:"direction"`
	StopProcessing bool                              `yaml:"stop_processing" json:"stop_processing"`
	Conditions     directory.TransportRuleConditions `yaml:"conditions,omitempty" json:"conditions,omitempty"`
	Exceptions     directory.TransportRuleConditions `yaml:"exceptions,omitempty" json:"exceptions,omitempty"`
	Actions        directory.TransportRuleActions    `yaml:"actions,omitempty" json:"actions,omitempty"`
}

// DLPRuleSpec represents one DLP rule keyed by scope + scope_target + name.
type DLPRuleSpec struct {
	Name           string                  `yaml:"name" json:"name"`
	ScopeType      string                  `yaml:"scope_type" json:"scope_type"`
	ScopeTarget    string                  `yaml:"scope_target,omitempty" json:"scope_target,omitempty"`
	Priority       int                     `yaml:"priority" json:"priority"`
	Enabled        bool                    `yaml:"enabled" json:"enabled"`
	Direction      string                  `yaml:"direction" json:"direction"`
	StopProcessing bool                    `yaml:"stop_processing" json:"stop_processing"`
	Detectors      directory.DLPDetectors  `yaml:"detectors,omitempty" json:"detectors,omitempty"`
	Exceptions     directory.DLPExceptions `yaml:"exceptions,omitempty" json:"exceptions,omitempty"`
	Action         string                  `yaml:"action" json:"action"`
	RejectReason   string                  `yaml:"reject_reason,omitempty" json:"reject_reason,omitempty"`
	PolicyTip      string                  `yaml:"policy_tip,omitempty" json:"policy_tip,omitempty"`
	AllowOverride  bool                    `yaml:"allow_override" json:"allow_override"`
	NotifyAdmins   bool                    `yaml:"notify_admins" json:"notify_admins"`
	NotifyEmails   []string                `yaml:"notify_emails,omitempty" json:"notify_emails,omitempty"`
	Moderators     []string                `yaml:"moderators,omitempty" json:"moderators,omitempty"`
	ExpireHours    int                     `yaml:"expire_hours,omitempty" json:"expire_hours,omitempty"`
}

// MRMSpec groups MRM assistant settings, retention tags, and retention policies.
type MRMSpec struct {
	Settings *MRMSettingsSpec   `yaml:"settings,omitempty" json:"settings,omitempty"`
	Tags     []RetentionTagSpec `yaml:"tags,omitempty" json:"tags,omitempty"`
	Policies []RetentionPolSpec `yaml:"policies,omitempty" json:"policies,omitempty"`
}

// MRMSettingsSpec captures Managed Folder Assistant settings.
type MRMSettingsSpec struct {
	Enabled         bool `yaml:"enabled" json:"enabled"`
	IntervalMinutes int  `yaml:"interval_minutes" json:"interval_minutes"`
	BatchSize       int  `yaml:"batch_size" json:"batch_size"`
	DryRun          bool `yaml:"dry_run" json:"dry_run"`
}

// RetentionTagSpec represents one MRM retention tag keyed by GUID (or name fallback).
type RetentionTagSpec struct {
	GUID          string `yaml:"guid" json:"guid"`
	Name          string `yaml:"name" json:"name"`
	Description   string `yaml:"description,omitempty" json:"description,omitempty"`
	TagType       string `yaml:"tag_type" json:"tag_type"`
	CategoryName  string `yaml:"category_name,omitempty" json:"category_name,omitempty"`
	RetentionDays int    `yaml:"retention_days" json:"retention_days"`
	Action        string `yaml:"action" json:"action"`
	IsVisible     bool   `yaml:"is_visible" json:"is_visible"`
	IsSystem      bool   `yaml:"is_system,omitempty" json:"is_system,omitempty"`
}

// RetentionPolSpec represents one MRM retention policy referencing tags by GUID.
type RetentionPolSpec struct {
	Name              string   `yaml:"name" json:"name"`
	Description       string   `yaml:"description,omitempty" json:"description,omitempty"`
	IsDefaultTemplate bool     `yaml:"is_default_template" json:"is_default_template"`
	TagGUIDs          []string `yaml:"tag_guids,omitempty" json:"tag_guids,omitempty"`
}

// IRMSpec groups global IRM settings and rights policy templates.
type IRMSpec struct {
	Settings  *IRMSettingsSpec  `yaml:"settings,omitempty" json:"settings,omitempty"`
	Templates []IRMTemplateSpec `yaml:"templates,omitempty" json:"templates,omitempty"`
}

// ItemVersionSpec captures global optimistic-locking and revision settings.
type ItemVersionSpec struct {
	Enabled             bool `yaml:"enabled" json:"enabled"`
	IncludePersonal     bool `yaml:"include_personal" json:"include_personal"`
	RequireLock         bool `yaml:"require_lock" json:"require_lock"`
	MaxRevisionsPerItem int  `yaml:"max_revisions_per_item" json:"max_revisions_per_item"`
	RetentionDays       int  `yaml:"retention_days" json:"retention_days"`
}

// UserMCPSpec captures global governance settings for the personal /mcp/user endpoint.
type UserMCPSpec struct {
	Enabled            bool `yaml:"enabled" json:"enabled"`
	AllowSend          bool `yaml:"allow_send" json:"allow_send"`
	AllowShared        bool `yaml:"allow_shared" json:"allow_shared"`
	AllowPublicFolders bool `yaml:"allow_public_folders" json:"allow_public_folders"`
	RateLimitPerMin    int  `yaml:"rate_limit_per_min" json:"rate_limit_per_min"`
	MaxTokenTTLDays    int  `yaml:"max_token_ttl_days" json:"max_token_ttl_days"`
	MaxBodyBytes       int  `yaml:"max_body_bytes" json:"max_body_bytes"`
}

// JITAccessSpec captures global policy settings for Just-In-Time privileged access.
type JITAccessSpec struct {
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	DefaultDurationMin int      `yaml:"default_duration_min" json:"default_duration_min"`
	MaxDurationMin     int      `yaml:"max_duration_min" json:"max_duration_min"`
	MinReasonLen       int      `yaml:"min_reason_len" json:"min_reason_len"`
	RequireApproval    bool     `yaml:"require_approval" json:"require_approval"`
	NotifyEnabled      bool     `yaml:"notify_enabled" json:"notify_enabled"`
	AllowedPermissions []string `yaml:"allowed_permissions,omitempty" json:"allowed_permissions,omitempty"`
}

// SecurityCenterSpec captures global policy settings for login history and security alerts.
type SecurityCenterSpec struct {
	Enabled                 bool   `yaml:"enabled" json:"enabled"`
	GeoIPMMDBPath           string `yaml:"geoip_mmdb_path,omitempty" json:"geoip_mmdb_path,omitempty"`
	AlertEmailEnabled       bool   `yaml:"alert_email_enabled" json:"alert_email_enabled"`
	SuspiciousFailThreshold int    `yaml:"suspicious_fail_threshold" json:"suspicious_fail_threshold"`
	SuspiciousWindowMin     int    `yaml:"suspicious_window_min" json:"suspicious_window_min"`
	RetentionDays           int    `yaml:"retention_days" json:"retention_days"`
	DedupWindowSec          int    `yaml:"dedup_window_sec" json:"dedup_window_sec"`
}

// IRMSettingsSpec captures global IRM enforcement and dynamic watermark settings.
type IRMSettingsSpec struct {
	Enabled             bool   `yaml:"enabled" json:"enabled"`
	ExternalPolicy      string `yaml:"external_policy" json:"external_policy"`
	EnforceIMAPPOP3JMAP bool   `yaml:"enforce_imap_pop3_jmap" json:"enforce_imap_pop3_jmap"`
	WatermarkEnabled    bool   `yaml:"watermark_enabled" json:"watermark_enabled"`
	WatermarkText       string `yaml:"watermark_text" json:"watermark_text"`
	WatermarkOpacity    int    `yaml:"watermark_opacity" json:"watermark_opacity"`
}

// IRMTemplateSpec represents one IRM rights policy template keyed by template_uuid.
type IRMTemplateSpec struct {
	TemplateUUID              string `yaml:"template_uuid" json:"template_uuid"`
	Name                      string `yaml:"name" json:"name"`
	Description               string `yaml:"description,omitempty" json:"description,omitempty"`
	EditAllowed               bool   `yaml:"edit_allowed" json:"edit_allowed"`
	ReplyAllowed              bool   `yaml:"reply_allowed" json:"reply_allowed"`
	ReplyAllAllowed           bool   `yaml:"reply_all_allowed" json:"reply_all_allowed"`
	ForwardAllowed            bool   `yaml:"forward_allowed" json:"forward_allowed"`
	ModifyRecipientsAllowed   bool   `yaml:"modify_recipients_allowed" json:"modify_recipients_allowed"`
	ExtractAllowed            bool   `yaml:"extract_allowed" json:"extract_allowed"`
	PrintAllowed              bool   `yaml:"print_allowed" json:"print_allowed"`
	ExportAllowed             bool   `yaml:"export_allowed" json:"export_allowed"`
	ProgrammaticAccessAllowed bool   `yaml:"programmatic_access_allowed" json:"programmatic_access_allowed"`
	ContentExpiryDays         int    `yaml:"content_expiry_days" json:"content_expiry_days"`
	WatermarkEnabled          bool   `yaml:"watermark_enabled" json:"watermark_enabled"`
	WatermarkText             string `yaml:"watermark_text,omitempty" json:"watermark_text,omitempty"`
	IsBuiltin                 bool   `yaml:"is_builtin,omitempty" json:"is_builtin,omitempty"`
	Enabled                   bool   `yaml:"enabled" json:"enabled"`
}

// RolePermissionSpec represents one RBAC permission with human-readable scope target.
type RolePermissionSpec struct {
	Name   string `yaml:"name" json:"name"`
	Params string `yaml:"params,omitempty" json:"params,omitempty"`
}

// RBACRoleSpec represents one custom admin RBAC role keyed by name.
type RBACRoleSpec struct {
	Name        string               `yaml:"name" json:"name"`
	Description string               `yaml:"description,omitempty" json:"description,omitempty"`
	Permissions []RolePermissionSpec `yaml:"permissions,omitempty" json:"permissions,omitempty"`
	Members     []string             `yaml:"members,omitempty" json:"members,omitempty"`
}

// WebhookSpec represents one event webhook subscription without plaintext secrets.
type WebhookSpec struct {
	Name             string   `yaml:"name" json:"name"`
	ScopeType        string   `yaml:"scope_type" json:"scope_type"`
	Domain           string   `yaml:"domain,omitempty" json:"domain,omitempty"`
	URL              string   `yaml:"url" json:"url"`
	Events           []string `yaml:"events" json:"events"`
	Enabled          bool     `yaml:"enabled" json:"enabled"`
	AllowInternal    bool     `yaml:"allow_internal" json:"allow_internal"`
	IncludeSubject   bool     `yaml:"include_subject" json:"include_subject"`
	MaxAttempts      int      `yaml:"max_attempts" json:"max_attempts"`
	SecretConfigured bool     `yaml:"secret_configured,omitempty" json:"secret_configured,omitempty"`
	SecretEnv        string   `yaml:"secret_env,omitempty" json:"secret_env,omitempty"`
	CustomHeadersEnv string   `yaml:"custom_headers_env,omitempty" json:"custom_headers_env,omitempty"`
}

// EgressIPSpec represents one outbound IP address belonging to an egress pool.
type EgressIPSpec struct {
	IP                      string `yaml:"ip" json:"ip"`
	HeloName                string `yaml:"helo_name,omitempty" json:"helo_name,omitempty"`
	PTRHost                 string `yaml:"ptr_host,omitempty" json:"ptr_host,omitempty"`
	ServerID                *int   `yaml:"server_id,omitempty" json:"server_id,omitempty"`
	Weight                  int    `yaml:"weight" json:"weight"`
	Enabled                 bool   `yaml:"enabled" json:"enabled"`
	WarmupEnabled           bool   `yaml:"warmup_enabled" json:"warmup_enabled"`
	WarmupProfile           string `yaml:"warmup_profile,omitempty" json:"warmup_profile,omitempty"`
	WarmupScheduleJSON      string `yaml:"warmup_schedule_json,omitempty" json:"warmup_schedule_json,omitempty"`
	WarmupHourlyPacing      bool   `yaml:"warmup_hourly_pacing" json:"warmup_hourly_pacing"`
	WarmupAutoPause         bool   `yaml:"warmup_auto_pause" json:"warmup_auto_pause"`
	WarmupErrorThresholdPct int    `yaml:"warmup_error_threshold_pct" json:"warmup_error_threshold_pct"`
}

// EgressPoolSpec represents one outbound egress IP pool keyed by name.
type EgressPoolSpec struct {
	Name         string         `yaml:"name" json:"name"`
	Description  string         `yaml:"description,omitempty" json:"description,omitempty"`
	IsDefault    bool           `yaml:"is_default" json:"is_default"`
	OverflowPool string         `yaml:"overflow_pool,omitempty" json:"overflow_pool,omitempty"`
	StrictLocal  bool           `yaml:"strict_local" json:"strict_local"`
	Enabled      bool           `yaml:"enabled" json:"enabled"`
	AssignedOrgs []string       `yaml:"assigned_orgs,omitempty" json:"assigned_orgs,omitempty"`
	IPs          []EgressIPSpec `yaml:"ips,omitempty" json:"ips,omitempty"`
}

// FieldDiff describes one changed field within an updated resource.
type FieldDiff struct {
	Field  string `json:"field"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

// Change describes one planned or applied mutation against a single resource.
type Change struct {
	Section string      `json:"section"`
	Key     string      `json:"key"`
	Action  string      `json:"action"`
	Fields  []FieldDiff `json:"fields,omitempty"`
	Reason  string      `json:"reason,omitempty"`
}

// Plan summarizes the diff between live directory state and a desired manifest.
type Plan struct {
	Changes   []Change `json:"changes"`
	Creates   int      `json:"creates"`
	Updates   int      `json:"updates"`
	Deletes   int      `json:"deletes"`
	Unmanaged int      `json:"unmanaged"`
}

// HasDrift reports whether the plan contains any actionable mutation.
func (p Plan) HasDrift() bool {
	return p.Creates > 0 || p.Updates > 0 || p.Deletes > 0
}

// ApplyOptions controls safety flags for Apply.
type ApplyOptions struct {
	Prune           bool
	DryRun          bool
	AllowEnvSecrets bool
	DomainHomedir   func(domain string) string
}

// ApplyReport summarizes the outcome of Apply.
type ApplyReport struct {
	Plan    Plan     `json:"plan"`
	DryRun  bool     `json:"dry_run"`
	Applied bool     `json:"applied"`
	Errors  []string `json:"errors,omitempty"`
}
