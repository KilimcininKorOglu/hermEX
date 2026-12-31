package admin

import (
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"hermex/internal/activesync"
	"hermex/internal/directory"
	"hermex/internal/easpolicy"
	"hermex/internal/holidays"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/ruleconv"
	"hermex/internal/securitytxt"
)

// fakeDir is a scripted Directory for the admin server tests.
type fakeDir struct {
	// sameOrg names the domains that belong to one organization, so SameScope
	// joins them; a domain absent from it stands alone.
	sameOrg                  map[string]bool
	authOK                   bool
	password                 string // when set, Authenticate accepts only this password (else authOK alone governs)
	uid                      int64
	uiPrefs                  map[string]directory.UserPrefs // interface preferences by login
	healthTargets            []directory.HealthTarget       // the Live status page's stored targets
	settingsEpoch            directory.SettingsEpoch
	benchRuns                []directory.BenchRun
	benchNextID              int64
	webhookMu                sync.Mutex
	webhookNextSubID         int64
	webhookNextDelivID       int64
	webhookSubs              []directory.WebhookSubscription
	webhookDeliveries        []directory.WebhookDelivery
	webhookErr               error
	siemNextID               int64
	siemSinks                []directory.SIEMSink
	siemErr                  error
	roles                    []directory.AdminRole
	perms                    []directory.Permission
	domains                  []directory.DomainInfo
	users                    []directory.UserInfo
	rooms                    []directory.GALEntry
	createdRoom              string
	createdRoomName          string
	createdRoomCap           int
	createdRoomEquip         bool
	aliases                  []directory.AliasInfo
	listUsersErr             error
	fetchSettings            directory.FetchSettings
	fetchSettingsFound       bool
	calendarSharing          directory.CalendarSharingSettings
	calendarSharingFound     bool
	unsubscribeSettings      directory.UnsubscribeSettings
	unsubscribeSettingsFound bool
	rssSettings              directory.RSSSettings
	rssSettingsFound         bool
	teamOOOSettings          directory.TeamOOOSettings
	teamOOOSettingsFound     bool
	kanbanSettings           directory.KanbanSettings
	kanbanSettingsFound      bool
	leaveRequests            map[int64]directory.LeaveRequest
	privacyProxySettings     directory.PrivacyProxySettings
	privacyProxyFound        bool
	docPreviewSettings       directory.DocumentPreviewSettings
	docPreviewFound          bool
	recurringMailSettings    directory.RecurringMailSettings
	recurringMailFound       bool
	recurringMailRules       []directory.RecurringMailRule
	structuredCardSettings   directory.StructuredCardSettings
	structuredCardFound      bool
	meetingPollSettings      directory.MeetingPollSettings
	meetingPollFound         bool
	meetingPolls             []directory.MeetingPoll
	dnsSyncSettingsSet       bool
	dnsSyncSettings          directory.DNSSyncSettings
	dnsSyncPolicies          map[int64]directory.DomainDNSSyncPolicy
	dnsSyncRuns              map[int64]directory.DNSSyncRun
	nextDNSSyncRunID         int64
	votingButtonSettings     directory.VotingButtonSettings
	votingButtonFound        bool
	votingMessages           []directory.VotingMessage
	contactDedupSettings     directory.ContactDedupSettings
	contactDedupFound        bool
	contactMergeRecords      []directory.ContactMergeRecord
	roomKioskSettings        directory.RoomKioskSettings
	roomKioskSettingsFound   bool
	roomKioskConfigs         map[string]directory.RoomKioskConfig
	roomCheckins             []directory.RoomMeetingCheckin
	cateringItems            map[int64]directory.CateringCatalogItem
	nextCateringID           int64
	roomServiceRequests      map[int64]directory.RoomServiceRequest
	nextRoomServiceID        int64
	maskedEmailSettings      directory.MaskedEmailSettings
	maskedEmailSettingsFound bool
	maskedEmails             map[string]directory.MaskedEmail
	sigTemplates             map[int64]directory.CentralSignatureTemplate
	nextSigTplID             int64
	campaignBanners          map[int64]directory.CampaignBanner
	nextBannerID             int64
	mobilePushCfgs           map[string]directory.MobilePushConfig
	mobilePushDevs           map[int64]directory.MobilePushDevice
	mobilePushDelivs         []directory.MobilePushDelivery
	smimeIssuers             map[int64]directory.SMIMEIssuerProfile
	smimeCerts               map[string]directory.SMIMEUserCert
	gatewayRules             map[int64]directory.GatewayEncryptionRule
	gatewayPartnerKeys       map[int64]directory.GatewayPartnerKey
	gatewayEvents            []directory.GatewayEncryptionEvent
	smimeNextID              int64
	userGroups               map[string][]string
	mailMergeSettings        directory.MailMergeSettings
	mailMergeSettingsFound   bool
	mailMergeJobs            []directory.MailMergeJob
	calendarSubscriptions    []directory.CalendarSubscription
	calendarPublicLinks      []directory.CalendarPublicLink
	holidayPacks             []holidays.Pack
	holidayEvents            map[string][]holidays.Event
	domainHolidays           map[int64][]directory.DomainHolidayPack
	maildirs                 []string
	ldapHidden               map[string]bool
	verdicts                 []directory.SpamVerdict
	spamHistory              directory.SpamHistorySettings
	spamHistoryFound         bool
	settings                 directory.AntispamSettings
	settingsFound            bool
	avInbound                bool
	avOutbound               bool
	splitHost                string
	quarantine               []directory.QuarantineRecord
	quarantineIDs            []int64 // the domain scope the last ListQuarantine was given
	contactsDomainID         int64   // the domain the last ListContactsInDomain named
	mlistsDomainID           int64   // the domain the last ListMListsInDomain named
	quarantineAll            bool
	reports                  fakeReports
	senderRules              []directory.SenderRule
	greylistOn               bool
	greylistTimings          directory.GreylistTimings
	greylistTimingsSet       bool
	rateLimit                directory.RateLimitSettings
	rateLimitFound           bool
	httpRateLimit            directory.HTTPRateLimitSettings
	httpRateLimitFound       bool
	connLimit                directory.ConnLimitSettings
	connLimitFound           bool
	loginLockout             directory.LoginLockoutSettings
	loginLockoutFound        bool
	// minPwLen, when set, is the stored minimum password length the fake enforces
	// on CreateUser and SetPassword the way the directory does.
	minPwLen                int
	messageSize             directory.MessageSizeSettings
	messageSizeFound        bool
	oabSettings             directory.OABSettings
	oabSettingsSet          bool
	oabTenants              map[string]directory.OABTenantState
	oabOALs                 map[string]map[string]directory.OABOALState
	oabRecords              map[string][]directory.OABRecord
	sizeLimits              directory.SizeLimits
	sizeLimitsFound         bool
	sieveSettings           directory.SieveSettings
	sieveFound              bool
	sieveGlobalScripts      []directory.SieveGlobalScript
	sieveExtLists           []directory.SieveExtList
	ldapServerSettings      directory.LDAPServerSettings
	ldapServerSet           bool
	ldapServiceBinds        []directory.LDAPServiceBind
	ldapServiceBindSeq      int64
	jmapSettings            directory.JMAPSettings
	jmapFound               bool
	irmSettings             directory.IRMSettings
	irmSettingsFound        bool
	itemVersionSettings     directory.ItemVersionSettings
	itemVersionSettingsSet  bool
	userMCPSettings         directory.UserMCPSettings
	userMCPSettingsSet      bool
	userMCPTokens           []directory.UserMCPTokenInfo
	mobileConfigSettings    directory.MobileConfigSettings
	mobileConfigSettingsSet bool
	jitSettings             directory.JITAccessSettings
	jitSettingsSet          bool
	secCenterSettings       directory.SecurityCenterSettings
	secCenterSettingsSet    bool
	irmTemplates            []directory.IRMTemplate
	nextIRMID               int64
	logRetention            int
	logRetentionFound       bool
	logSpillMB              int
	logSpillSet             bool
	recoverable             directory.RecoverableSettings
	recoverableFound        bool
	outbound                directory.OutboundSettings
	outboundFound           bool
	autoReply               directory.AutoReplySettings
	autoReplyFound          bool
	relay                   directory.RelaySettings
	relayFound              bool
	gateways                map[string]directory.SMTPGateway
	gatewayErr              error
	obsReport               directory.DeliverabilityObservatoryReport
	obsLastFilter           directory.DeliverabilityFilter
	obsErr                  error
	// readErrs makes the named read method fail, so a test can prove a page
	// does not render a form from a read that failed.
	readErrs             map[string]error
	catchAll             map[string]string
	resolvable           map[string]bool
	digest               directory.DigestSettings
	digestFound          bool
	dkimSelector         string
	dkimPublicTXT        string
	dkimPrivPEM          []byte
	dkimEnabled          bool
	dkimFound            bool
	dkimKeys             map[string][]directory.DKIMKeyInfo
	dkimPrivKeys         map[string]string
	dkimRotationDefaults *directory.DKIMRotationDefaults
	dkimRotationPolicies map[string]directory.DKIMRotationPolicy

	tlsCerts           []directory.TLSCertInfo
	tlsCertPEMs        map[string]string
	tlsSettings        *directory.TLSSettings
	acmeDNSProviders   map[int64]directory.ACMEDNSProvider
	acmeDNSProviderSeq int64
	bimiRoots          []directory.BIMIRootCA
	bimiRootSeq        int64
	mtastsSettings     *directory.MTASTSSettings
	servers            []directory.Server

	userSpamThreshold        *int
	userSpamThresholdSet     bool
	domainSpamThreshold      *int
	domainSpamThresholdSet   bool
	cannedResponses          []directory.CannedResponse
	cannedSeq                int64
	cannedAttachments        []directory.CannedResponseAttachment
	cannedAttSeq             int64
	auditMu                  sync.Mutex
	auditEvents              []directory.AuditEvent
	auditSettings            directory.AuditSettings
	auditSettingsFound       bool
	transportSettings        *directory.TransportSecuritySettings
	echKeys                  []directory.ECHKey
	echSeq                   int64
	browserReports           []directory.BrowserSecurityReport
	branding                 directory.DomainBranding
	brandingSet              bool
	brandingDraft            directory.DomainBranding
	brandingDraftSet         bool
	brandingPrev             directory.DomainBranding
	brandingPrevSet          bool
	brandingPubAt            int64
	orgBranding              map[int64]directory.DomainBranding
	orgBrandingDraft         map[int64]directory.DomainBranding
	orgBrandingPrev          map[int64]directory.DomainBranding
	orgBrandingPubAt         map[int64]int64
	brandingAssets           map[string]directory.BrandingAsset
	systemEmailTemplates     map[string]directory.SystemEmailTemplate
	systemEmailSettings      directory.SystemEmailSettings
	systemEmailSetFound      bool
	quotaWarningPolicies     map[string]directory.QuotaWarningPolicy
	quotaWarningStates       map[string]directory.QuotaWarningState
	storageAnalyticsSettings directory.StorageAnalyticsSettings
	storageAnalyticsSetFound bool
	chargebackPlans          map[int64]directory.ChargebackRatePlan
	storageSnapshots         []directory.StorageUsageSnapshot
	storageAttachments       []directory.StorageAttachmentStat
	storageUserActivity      []directory.StorageUserActivity
	storageMailVolume        []directory.DomainMailVolume
	senderInt, senderExt     string
	ldapConns                map[int64]directory.LDAPConnection
	ldapBindings             map[int64]directory.LDAPBinding
	lmtpSettings             directory.LMTPSettings
	lmtpSet                  bool
	milterSettings           directory.MilterServerSettings
	milterSet                bool
	milterFilters            map[int64]directory.MilterFilter
	milterNextID             int64
	defaultSyncPolicy        easpolicy.Policy

	// domain device-policy override: GetDomainSyncPolicy returns domainSyncPolicy;
	// SetDomainSyncPolicy records it and the domain (domainSyncPolicyMissing => not found)
	domainSyncPolicy          easpolicy.Policy
	setDomainSyncPolicyDomain string
	domainSyncPolicyMissing   bool

	// create-defaults by scope (0 = system, domain id = override); set in a test
	createDefaults             map[int64]directory.CreateDefaults
	effectiveUserDefaults      directory.ResolvedUserDefaults
	setCreateDefaultsScope     int64
	deletedCreateDefaultsScope int64
	activeSessions             []directory.SessionRecord
	activeSessionsErr          error
	fetchmail                  map[string][]directory.FetchmailEntry
	nextFMID                   int64
	orgs                       map[int64]directory.OrgInfo
	nextOrgID                  int64
	orgQuotas                  map[int64]directory.OrgQuotas
	onboardingSettings         directory.DomainOnboardingSettings
	onboardingHasSettings      bool
	onboardingReqs             map[int64]directory.DomainOnboardingRequest
	onboardingStatusTokens     map[string]int64
	onboardingSeq              int64
	statusPageSettings         directory.StatusPageSettings
	statusPageHasSettings      bool
	statusComponents           []directory.StatusComponent
	statusIncidents            map[int64]directory.StatusIncident
	statusIncidentSeq          int64
	statusUpdateSeq            int64
	orgUsage                   map[int64]directory.OrgUsage
	orgStorageErr              error
	namedRoles                 map[int64]directory.RoleDetail
	nextRoleID                 int64

	// captured by PurgeDomain; purgeDomainMissing makes it report ok=false and
	// purgeErr is the error it returns
	purgedDomain       int64
	purgeFiles         bool
	purgeDomainMissing bool
	purgeErr           error

	// GetDomain returns domainDetail (getDomainMissing => not found); UpdateDomain
	// records its id and argument (updateDomainMissing => not found)
	domainDetail        directory.DomainDetail
	getDomainMissing    bool
	updatedDomain       int64
	updateDomainArg     directory.DomainUpdate
	updateDomainMissing bool

	// captured by AssignDomainToOrg; assignDomainMissing makes it report ok=false
	assignDomainID, assignOrgID int64
	assignDomainMissing         bool

	// captured by the create handlers
	createdDomain, createdHomedir string
	createdUser, createdMaildir   string
	createdAlias, createdAliasTo  string
	setPwUser, setPwValue         string
	setPwMissing                  bool
	grantedRole, revokedRole      string
	grantedScope, revokedScope    int64
	transportRules                []directory.TransportRule
	nextTransportRuleID           int64
	moderationItems               []directory.ModerationRecord
	moderationSettings            directory.ModerationSettings
	moderationSettingsFound       bool
	journalRules                  []directory.JournalRule
	nextJournalRuleID             int64
	dlpRules                      []directory.DLPRule
	nextDLPRuleID                 int64
	dlpIncidents                  []directory.DLPIncident
	nextDLPIncidentID             int64
	litigationHolds               []directory.LitigationHold
	nextLitigationHoldID          int64
	heldMailboxes                 map[string]bool
	upsertedUsers                 []string
	upsertedContacts              []string
	deletedContacts               []string
	upsertNew                     bool
	createErr                     error

	// captured/scripted by the user detail/edit/delete handlers
	userDetail           directory.UserDetail
	getUserMissing       bool
	knownUsers           map[string]directory.UserDetail // when set, GetUser resolves per-name
	gotUser, updatedUser string
	updateUser           directory.UserUpdate
	updateMissing        bool
	deletedUser          string
	deleteFiles          bool
	deleteMissing        bool

	altnames        []string
	setAltnames     []string
	setAltnamesUser string
	altnamesMissing bool

	egressPools       []directory.EgressIPPool
	egressIPs         []directory.EgressIP
	egressAssignments map[string]int64
	egressPoolSeq     int64
	egressIPSeq       int64

	dnsblSettings  *directory.DNSBLMonitorSettings
	dnsblProviders []directory.DNSBLProvider
	dnsblProvSeq   int64
	dnsblStatuses  map[string]directory.DNSBLIPStatus
	dnsblRuns      []directory.DNSBLCheckRun
	dnsblRunSeq    int64

	declBaseline *directory.DeclarativeConfigBaseline
	declRuns     []directory.DeclarativeConfigRun
	declRunSeq   int64

	userAliases    []string
	setAliases     []string
	setAliasesUser string
	aliasesMissing bool

	forward        directory.ForwardInfo
	forwardSet     bool
	setForwardUser string
	setForwardType int
	setForwardDest string
	forwardMissing bool

	userProps       map[uint32]string
	setProps        map[uint32]string
	setPropsUser    string
	setPropsMissing bool

	mlists             []directory.MListInfo
	createdMList       string
	createdMListType   int
	createdMListPriv   int
	deletedMList       string
	deleteMListMissing bool
	mlistMembers       []string
	setMembersUser     string
	setMembers         []string
	mlistSpecifieds    []string
	setSpecifiedsUser  string
	setSpecifieds      []string
	setOwnerUser       string
	setOwner           string
	mlistMissing       bool

	contacts             []directory.ContactInfo
	createdContact       string
	createdContactName   string
	tasks                []directory.TaskInfo
	createdContactDomain string
	updatedContact       string
	updatedContactName   string
	updateContactMissing bool
	deletedContact       string
	deleteContactMissing bool

	migrationSettings      directory.MigrationSettings
	migrationSettingsFound bool
	migrationJobs          []directory.MigrationJob
	nextMigrationJobID     int64
	migrationEndpoints     map[int64]directory.MigrationEndpoint
	nextMigrationEPID      int64
	migrationBatches       map[int64]directory.MigrationBatch
	nextMigrationBatchID   int64
	migrationVerifications map[int64]directory.MigrationVerification
	nextMigrationVerifyID  int64
	sqliteMaintSettings    directory.SQLiteMaintenanceSettings
	sqliteMaintSettingsSet bool
	sqliteMaintRuns        map[int64]directory.SQLiteMaintenanceRun
	nextSQLiteMaintRunID   int64
	securityTxtPolicies    map[int64]directory.SecurityTxtPolicy
	securityTxtSecrets     map[int64]directory.SecurityTxtSigningSecrets
	webauthnCreds          map[string][]directory.WebAuthnCredential
	webauthnCleared        []string
	workspaces             map[string]directory.TeamWorkspace
	nextWorkspaceSeq       int
	inboundRoutes          []directory.InboundRoute
	inboundDeliveries      []directory.InboundRouteDelivery
	inboundAttachments     map[string]directory.InboundRouteAttachment
	inboundSigningKey      []byte
	nextInboundRouteID     int64
	nextInboundDelivID     int64
	oauthProviders         map[int64]directory.OAuthProvider
	oauthBindings          map[int64]directory.OAuthDomainBinding
	oauthClients           map[int64]directory.OAuthClient
	oauthGrants            []directory.OAuthGrant
	ssoProviders           map[int64]directory.SSOProvider
	ssoBindings            map[int64]directory.SSODomainBinding
	ssoStates              map[string]directory.SSOAuthState
	ssoReplays             map[string]int64
	ssoSessions            map[string]directory.SSOSession
	ssoUsers               map[string]directory.SSOUserResolution
	obsSettings            *directory.ObservabilitySettings
	alertTargets           map[int64]directory.AlertTarget
	alertRules             map[int64]directory.AlertRule
	alertEvents            []directory.AlertEvent
	nextAlertID            int64
	recentLogCounts        map[string]int64
	backupTargets          map[int64]directory.BackupTarget
	backupPolicies         map[int64]directory.BackupPolicy
	backupRuns             map[int64]directory.BackupRun
	backupDrills           map[int64]directory.BackupRestoreDrill
	backupRestores         map[int64]directory.BackupItemRestore
	nextBackupID           int64
	mrmTags                map[int64]directory.RetentionTag
	mrmPolicies            map[int64]directory.RetentionPolicy
	mrmSettings            directory.MRMSettings
	mrmSettingsFound       bool
	mrmRuns                []directory.MRMRun
	nextMRMID              int64
	userArchives           map[string]directory.ArchiveStatus
	userRetentions         map[string]directory.UserRetentionState
	domainRetPolicies      map[int64]int64
	ediscCases             map[int64]directory.EDiscoveryCase
	ediscCustodians        map[int64][]directory.EDiscoveryCustodian
	ediscHolds             map[int64]directory.EDiscoveryHold
	ediscSearches          map[int64]directory.EDiscoverySearch
	ediscExports           map[int64]directory.EDiscoveryExport
	ediscSettings          directory.EDiscoverySettings
	ediscSettingsSet       bool
	ediscSeq               int64
	avUserPolicies         map[string]string
	avSettings             directory.AVQuarantineSettings
	avSettingsSet          bool
	archivePolicy          directory.ArchivePolicySettings
	archivePolicySet       bool
	domainArchivePolicies  map[int64]directory.ArchivePolicySettings
	phishReports           map[int64]directory.PhishingReport
	phishPayloads          map[int64][]byte
	clusterHA              *directory.ClusterHASettings
	nodeHealth             map[int]directory.ClusterNodeHealth
	nodeAssignments        []directory.NodeMailboxUser
	pendingUndoCount       int
	undoByNode             map[int]int
	activeMigByNode        map[int]int
	pendingAdminTasks      int
	drainRuns              []directory.PodDrainRun
	nextDrainRunID         int64
	dagPolicies            []directory.DAGPolicy
	nextDAGPolicyID        int64
	dagCopies              []directory.DAGStoreCopy
	dagEvents              []directory.DAGFailoverEvent
	nextDAGEventID         int64
}

func (f *fakeDir) Authenticate(_, password string) (string, bool) {
	if f.authOK && (f.password == "" || password == f.password) {
		return "/mbox", true
	}
	return "", false
}
func (f *fakeDir) UserID(_ string) (int64, bool, error) { return f.uid, f.uid != 0, nil }
func (f *fakeDir) AdminRoles(int64) ([]directory.AdminRole, error) {
	if err := f.readErrs["AdminRoles"]; err != nil {
		return nil, err
	}
	return f.roles, nil
}

// EffectivePermissions mirrors the real resolver's union bridge: any explicitly
// scripted named-role permissions in f.perms, plus the equivalents of the tier
// grants in f.roles. Tests script f.roles for the legacy path and f.perms to
// exercise the read-only and capability permissions. The grants belong to the one
// scripted user, so a handler that asks for somebody else's (such as user 0 from an
// empty request context) gets none, as it would from the real directory.
func (f *fakeDir) EffectivePermissions(userID int64) ([]directory.Permission, error) {
	if userID != f.uid {
		return nil, nil
	}
	seen := map[directory.Permission]bool{}
	var out []directory.Permission
	add := func(p directory.Permission) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range f.perms {
		add(p)
	}
	for _, r := range f.roles {
		switch r.Role {
		case directory.AdminSystem:
			add(directory.Permission{Name: directory.PermSystemAdmin})
		case directory.AdminOrg:
			add(directory.Permission{Name: directory.PermOrgAdmin, Params: strconv.FormatInt(r.ScopeID, 10)})
		case directory.AdminDomain:
			add(directory.Permission{Name: directory.PermDomainAdmin, Params: strconv.FormatInt(r.ScopeID, 10)})
		}
	}
	return out, nil
}

func (f *fakeDir) ListRoles() ([]directory.RoleInfo, error) {
	if err := f.readErrs["ListRoles"]; err != nil {
		return nil, err
	}
	out := make([]directory.RoleInfo, 0, len(f.namedRoles))
	for _, r := range f.namedRoles {
		out = append(out, r.RoleInfo)
	}
	return out, nil
}

func (f *fakeDir) GetRole(id int64) (directory.RoleDetail, bool, error) {
	if err := f.readErrs["GetRole"]; err != nil {
		return directory.RoleDetail{}, false, err
	}
	r, ok := f.namedRoles[id]
	return r, ok, nil
}

func (f *fakeDir) CreateRole(name, description string, perms []directory.Permission, userIDs []int64) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	if f.namedRoles == nil {
		f.namedRoles = map[int64]directory.RoleDetail{}
	}
	f.nextRoleID++
	f.namedRoles[f.nextRoleID] = roleDetail(f.nextRoleID, name, description, perms, userIDs)
	return f.nextRoleID, nil
}

func (f *fakeDir) UpdateRole(id int64, name, description string, perms []directory.Permission, userIDs []int64) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	if _, ok := f.namedRoles[id]; !ok {
		return false, nil
	}
	f.namedRoles[id] = roleDetail(id, name, description, perms, userIDs)
	return true, nil
}

func (f *fakeDir) DeleteRole(id int64) (bool, error) {
	if _, ok := f.namedRoles[id]; !ok {
		return false, nil
	}
	delete(f.namedRoles, id)
	return true, nil
}

// roleDetail assembles a RoleDetail for the fake, mirroring the real store's
// derived counts.
func roleDetail(id int64, name, description string, perms []directory.Permission, userIDs []int64) directory.RoleDetail {
	return directory.RoleDetail{
		RoleInfo: directory.RoleInfo{
			ID: id, Name: name, Description: description,
			PermCount: len(perms), UserCount: len(userIDs),
		},
		Permissions: perms,
		UserIDs:     userIDs,
	}
}
func (f *fakeDir) GrantAdminRole(_ int64, role string, scopeID int64) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.grantedRole, f.grantedScope = role, scopeID
	return nil
}
func (f *fakeDir) RevokeAdminRole(_ int64, role string, scopeID int64) error {
	f.revokedRole, f.revokedScope = role, scopeID
	return nil
}
func (f *fakeDir) ListDomains() ([]directory.DomainInfo, error) {
	if err := f.readErrs["ListDomains"]; err != nil {
		return nil, err
	}
	return f.domains, nil
}
func (f *fakeDir) ListUsers() ([]directory.UserInfo, error) {
	if err := f.readErrs["ListUsers"]; err != nil {
		return nil, err
	}
	return f.users, f.listUsersErr
}
func (f *fakeDir) CreateDomain(name, homedir string) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	f.createdDomain, f.createdHomedir = name, homedir
	return 42, nil
}

func (f *fakeDir) PurgeDomain(domainID int64, deleteFiles bool) (bool, error) {
	f.purgedDomain, f.purgeFiles = domainID, deleteFiles
	if f.hasActiveHoldForDomain(domainID) {
		return false, directory.ErrLitigationHoldActive
	}
	return !f.purgeDomainMissing, f.purgeErr
}
func (f *fakeDir) GetDomain(id int64) (directory.DomainDetail, bool, error) {
	if err := f.readErrs["GetDomain"]; err != nil {
		return directory.DomainDetail{}, false, err
	}
	if f.getDomainMissing {
		return directory.DomainDetail{}, false, nil
	}
	return f.domainDetail, true, nil
}
func (f *fakeDir) UpdateDomain(id int64, u directory.DomainUpdate) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	f.updatedDomain, f.updateDomainArg = id, u
	return !f.updateDomainMissing, nil
}
func (f *fakeDir) CreateUser(username, password, maildir string) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	if err := f.checkPassword(password); err != nil {
		return 0, err
	}
	f.createdUser, f.createdMaildir = username, maildir
	return 43, nil
}
func (f *fakeDir) SetPassword(username, password string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	if err := f.checkPassword(password); err != nil {
		return false, err
	}
	f.setPwUser, f.setPwValue = username, password
	return !f.setPwMissing, nil
}
func (f *fakeDir) RequirePasswordChange(_ string, _ bool) (bool, error) {
	return true, nil
}
func (f *fakeDir) ListAliases() ([]directory.AliasInfo, error) {
	if err := f.readErrs["ListAliases"]; err != nil {
		return nil, err
	}
	return f.aliases, nil
}

func (f *fakeDir) GetFetchSettings() (directory.FetchSettings, bool, error) {
	return f.fetchSettings, f.fetchSettingsFound, f.readErrs["GetFetchSettings"]
}

func (f *fakeDir) SetFetchSettings(s directory.FetchSettings) error {
	f.fetchSettings, f.fetchSettingsFound = s, true
	return nil
}
func (f *fakeDir) CreateAlias(aliasname, mainname string) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.createdAlias, f.createdAliasTo = aliasname, mainname
	return nil
}
func (f *fakeDir) ListOrgs() ([]directory.OrgInfo, error) {
	out := make([]directory.OrgInfo, 0, len(f.orgs))
	for _, o := range f.orgs {
		out = append(out, o)
	}
	return out, f.readErrs["ListOrgs"]
}
func (f *fakeDir) GetOrg(id int64) (directory.OrgInfo, bool, error) {
	o, ok := f.orgs[id]
	return o, ok, nil
}
func (f *fakeDir) CreateOrg(name, description string) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	if f.orgs == nil {
		f.orgs = map[int64]directory.OrgInfo{}
	}
	f.nextOrgID++
	f.orgs[f.nextOrgID] = directory.OrgInfo{ID: f.nextOrgID, Name: name, Description: description}
	return f.nextOrgID, nil
}
func (f *fakeDir) UpdateOrg(id int64, name, description string) (bool, error) {
	o, ok := f.orgs[id]
	if !ok {
		return false, nil
	}
	o.Name, o.Description = name, description
	f.orgs[id] = o
	return true, nil
}
func (f *fakeDir) DeleteOrg(id int64) (bool, error) {
	if id == 0 {
		return false, errors.New("cannot delete the reserved organizationless id 0")
	}
	if f.hasActiveHoldForOrg(id) {
		return false, directory.ErrLitigationHoldActive
	}
	if _, ok := f.orgs[id]; !ok {
		return false, nil
	}
	delete(f.orgs, id)
	return true, nil
}
func (f *fakeDir) AssignDomainToOrg(domainID, orgID int64) (bool, error) {
	f.assignDomainID, f.assignOrgID = domainID, orgID
	return !f.assignDomainMissing, nil
}
func (f *fakeDir) GetOrgQuotas(orgID int64) (directory.OrgQuotas, bool, error) {
	if _, ok := f.orgs[orgID]; !ok {
		return directory.OrgQuotas{}, false, nil
	}
	if f.orgQuotas == nil {
		return directory.OrgQuotas{}, true, nil
	}
	return f.orgQuotas[orgID], true, nil
}
func (f *fakeDir) SetOrgQuotas(orgID int64, q directory.OrgQuotas) (bool, error) {
	if _, ok := f.orgs[orgID]; !ok {
		return false, nil
	}
	if f.orgQuotas == nil {
		f.orgQuotas = map[int64]directory.OrgQuotas{}
	}
	f.orgQuotas[orgID] = q
	return true, nil
}
func (f *fakeDir) GetOrgUsage(orgID int64, _ time.Time) (directory.OrgUsage, error) {
	if f.orgUsage == nil {
		return directory.OrgUsage{}, nil
	}
	return f.orgUsage[orgID], nil
}
func (f *fakeDir) GetOrgQuotaStatus(orgID int64, now time.Time) (directory.OrgQuotaStatus, bool, error) {
	q, ok, err := f.GetOrgQuotas(orgID)
	if err != nil || !ok {
		return directory.OrgQuotaStatus{}, ok, err
	}
	u, err := f.GetOrgUsage(orgID, now)
	return directory.OrgQuotaStatus{OrgID: orgID, Quotas: q, Usage: u}, true, err
}
func (f *fakeDir) CheckOrgStorageQuotaForNewUser(_ string, _ int64) error {
	return f.orgStorageErr
}
func (f *fakeDir) SetUserAllocatedQuotaKB(_ string, _ int64) error {
	return f.orgStorageErr
}
func (f *fakeDir) SetUserAllocatedQuotaKBByMaildir(_ string, _ int64) error {
	return f.orgStorageErr
}
func (f *fakeDir) GetDomainOnboardingSettings() (directory.DomainOnboardingSettings, bool, error) {
	if !f.onboardingHasSettings {
		return directory.DefaultDomainOnboardingSettings(), false, nil
	}
	return f.onboardingSettings, true, nil
}
func (f *fakeDir) SetDomainOnboardingSettings(s directory.DomainOnboardingSettings) error {
	if err := directory.ValidateDomainOnboardingSettings(s); err != nil {
		return err
	}
	f.onboardingSettings = s
	f.onboardingHasSettings = true
	return nil
}
func (f *fakeDir) CreateDomainOnboardingRequest(in directory.DomainOnboardingCreateInput) (directory.DomainOnboardingRequest, string, error) {
	if f.onboardingReqs == nil {
		f.onboardingReqs = map[int64]directory.DomainOnboardingRequest{}
		f.onboardingStatusTokens = map[string]int64{}
	}
	f.onboardingSeq++
	id := f.onboardingSeq
	dom := strings.ToLower(strings.TrimSpace(in.DomainName))
	tok := "fake-verify-" + strconv.FormatInt(id, 10)
	statusTok := "fake-status-" + strconv.FormatInt(id, 10)
	now := time.Now().UnixMilli()
	req := directory.DomainOnboardingRequest{
		ID: id, DomainName: dom, OrgID: in.OrgID, CreateOrg: in.CreateOrg, OrgName: in.OrgName,
		OrgDescription: in.OrgDescription, AdminLocalPart: in.AdminLocalPart, DNSProviderID: in.DNSProviderID,
		VerifyRecordName: directory.OnboardingVerifyRecordName(dom), VerifyToken: tok,
		VerifyRecordValue: directory.OnboardingVerifyRecordValue(tok), Status: directory.OnboardingStatusPending,
		RequestedBy: in.RequestedBy, RequestedIP: in.RequestedIP, ExpiresAt: now + 3600_000,
		DKIMStatus: directory.OnboardingStepPending, DNSSyncStatus: directory.OnboardingStepPending,
		ACMEStatus: directory.OnboardingStepPending, CreatedAt: now, UpdatedAt: now,
	}
	f.onboardingReqs[id] = req
	f.onboardingStatusTokens[statusTok] = id
	return req, statusTok, nil
}
func (f *fakeDir) GetDomainOnboardingRequest(id int64) (directory.DomainOnboardingRequest, bool, error) {
	r, ok := f.onboardingReqs[id]
	return r, ok, nil
}
func (f *fakeDir) GetDomainOnboardingRequestByStatusToken(tok string) (directory.DomainOnboardingRequest, bool, error) {
	id, ok := f.onboardingStatusTokens[tok]
	if !ok {
		return directory.DomainOnboardingRequest{}, false, nil
	}
	return f.GetDomainOnboardingRequest(id)
}
func (f *fakeDir) ListDomainOnboardingRequests(flt directory.DomainOnboardingFilter) ([]directory.DomainOnboardingRequest, error) {
	var out []directory.DomainOnboardingRequest
	for _, r := range f.onboardingReqs {
		if flt.Status != "" && r.Status != flt.Status {
			continue
		}
		if flt.OrgID > 0 && r.OrgID != flt.OrgID {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}
func (f *fakeDir) ListPendingDomainOnboardingDue(nowMs int64, intervalMin, _ int) ([]directory.DomainOnboardingRequest, error) {
	var out []directory.DomainOnboardingRequest
	cutoff := nowMs - int64(intervalMin)*60_000
	for _, r := range f.onboardingReqs {
		if r.Status == directory.OnboardingStatusPending && r.ExpiresAt > nowMs && (r.LastCheckedAt == 0 || r.LastCheckedAt <= cutoff) {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeDir) ExpireStaleDomainOnboardingRequests(nowMs int64) (int64, error) {
	var n int64
	for id, r := range f.onboardingReqs {
		if r.Status == directory.OnboardingStatusPending && r.ExpiresAt <= nowMs {
			r.Status = directory.OnboardingStatusExpired
			f.onboardingReqs[id] = r
			n++
		}
	}
	return n, nil
}
func (f *fakeDir) RecordDomainOnboardingCheck(id, checkedAtMs int64, lastErr string) error {
	r, ok := f.onboardingReqs[id]
	if !ok {
		return directory.ErrOnboardingNotFound
	}
	r.LastCheckedAt = checkedAtMs
	r.CheckCount++
	r.LastError = lastErr
	f.onboardingReqs[id] = r
	return nil
}
func (f *fakeDir) CancelDomainOnboardingRequest(id int64) (bool, error) {
	r, ok := f.onboardingReqs[id]
	if !ok {
		return false, nil
	}
	if r.Status != directory.OnboardingStatusPending {
		return false, directory.ErrOnboardingConflict
	}
	r.Status = directory.OnboardingStatusCancelled
	f.onboardingReqs[id] = r
	return true, nil
}
func (f *fakeDir) UpdateDomainOnboardingProvisioning(id int64, p directory.DomainOnboardingProvisioning) error {
	r, ok := f.onboardingReqs[id]
	if !ok {
		return directory.ErrOnboardingNotFound
	}
	r.DKIMStatus, r.DKIMError = p.DKIMStatus, p.DKIMError
	r.DNSSyncStatus, r.DNSSyncError = p.DNSSyncStatus, p.DNSSyncError
	r.ACMEStatus, r.ACMEError = p.ACMEStatus, p.ACMEError
	r.LastError = p.LastError
	f.onboardingReqs[id] = r
	return nil
}
func (f *fakeDir) MarkDomainOnboardingActivationFailed(id, verifiedAtMs int64, msg string) error {
	r, ok := f.onboardingReqs[id]
	if !ok {
		return directory.ErrOnboardingNotFound
	}
	r.Status = directory.OnboardingStatusFailed
	if r.VerifiedAt == 0 {
		r.VerifiedAt = verifiedAtMs
	}
	r.LastError = msg
	f.onboardingReqs[id] = r
	return nil
}
func (f *fakeDir) ActivateDomainOnboardingRequest(id int64, homedir string, _ func(string) string) (directory.DomainOnboardingRequest, error) {
	r, ok := f.onboardingReqs[id]
	if !ok {
		return directory.DomainOnboardingRequest{}, directory.ErrOnboardingNotFound
	}
	domID, err := f.CreateDomain(r.DomainName, homedir)
	if err != nil {
		return directory.DomainOnboardingRequest{}, err
	}
	f.domains = append(f.domains, directory.DomainInfo{ID: domID, Name: r.DomainName, OrgID: r.OrgID, Status: 0})
	f.domainDetail = directory.DomainDetail{ID: domID, Name: r.DomainName, OrgID: r.OrgID, Status: 0}
	r.Status = directory.OnboardingStatusActive
	r.DomainID = domID
	r.ActivatedAt = time.Now().UnixMilli()
	if r.VerifiedAt == 0 {
		r.VerifiedAt = r.ActivatedAt
	}
	f.onboardingReqs[id] = r
	return r, nil
}
func (f *fakeDir) initStatusPageFake() {
	if f.statusComponents != nil {
		return
	}
	f.statusComponents = []directory.StatusComponent{
		{Slug: "smtp", DisplayName: "SMTP", TargetsCSV: "mta", SortOrder: 10, AutoStatus: directory.StatusCompOperational},
		{Slug: "imap", DisplayName: "IMAP", TargetsCSV: "imap", SortOrder: 20, AutoStatus: directory.StatusCompOperational},
		{Slug: "webmail", DisplayName: "Webmail", TargetsCSV: "webmail", SortOrder: 40, AutoStatus: directory.StatusCompOperational},
	}
	f.statusIncidents = map[int64]directory.StatusIncident{}
}
func (f *fakeDir) GetStatusPageSettings() (directory.StatusPageSettings, bool, error) {
	if !f.statusPageHasSettings {
		return directory.DefaultStatusPageSettings(), false, nil
	}
	return f.statusPageSettings, true, nil
}
func (f *fakeDir) SetStatusPageSettings(s directory.StatusPageSettings) error {
	if err := directory.ValidateStatusPageSettings(s); err != nil {
		return err
	}
	f.statusPageSettings = s
	f.statusPageHasSettings = true
	return nil
}
func (f *fakeDir) ListStatusComponents() ([]directory.StatusComponent, error) {
	f.initStatusPageFake()
	return slices.Clone(f.statusComponents), nil
}
func (f *fakeDir) UpdateStatusComponentSnapshot(slug, autoStatus string, consecutiveDown int, checkedAtMs int64) error {
	f.initStatusPageFake()
	for i := range f.statusComponents {
		if f.statusComponents[i].Slug == slug {
			f.statusComponents[i].AutoStatus = autoStatus
			f.statusComponents[i].ConsecutiveDown = consecutiveDown
			f.statusComponents[i].LastCheckedAt = checkedAtMs
		}
	}
	return nil
}
func (f *fakeDir) CreateStatusIncident(in directory.StatusIncidentInput) (directory.StatusIncident, error) {
	f.initStatusPageFake()
	in, err := directory.ValidateStatusIncidentInput(in)
	if err != nil {
		return directory.StatusIncident{}, err
	}
	f.statusIncidentSeq++
	now := time.Now().UnixMilli()
	inc := directory.StatusIncident{
		ID: f.statusIncidentSeq, Kind: in.Kind, Title: in.Title, Status: in.Status, Impact: in.Impact,
		Components: in.Components, ScheduledStart: in.ScheduledStart, ScheduledEnd: in.ScheduledEnd,
		AutoGenerated: in.AutoGenerated, AutoComponent: in.AutoComponent, CreatedBy: in.CreatedBy,
		CreatedAt: now, UpdatedAt: now, Updates: []directory.StatusIncidentUpdate{},
	}
	if in.Message != "" {
		f.statusUpdateSeq++
		inc.Updates = append(inc.Updates, directory.StatusIncidentUpdate{
			ID: f.statusUpdateSeq, IncidentID: inc.ID, Status: inc.Status, Message: in.Message, CreatedBy: in.CreatedBy, CreatedAt: now,
		})
	}
	f.statusIncidents[inc.ID] = inc
	return inc, nil
}
func (f *fakeDir) GetStatusIncident(id int64) (directory.StatusIncident, bool, error) {
	f.initStatusPageFake()
	inc, ok := f.statusIncidents[id]
	return inc, ok, nil
}
func (f *fakeDir) ListStatusIncidents(flt directory.StatusIncidentFilter) ([]directory.StatusIncident, error) {
	f.initStatusPageFake()
	out := make([]directory.StatusIncident, 0, len(f.statusIncidents))
	for _, inc := range f.statusIncidents {
		if flt.Kind != "" && inc.Kind != flt.Kind {
			continue
		}
		if flt.OpenOnly && (inc.Status == directory.StatusIncResolved || inc.Status == directory.StatusMaintCompleted) {
			continue
		}
		out = append(out, inc)
	}
	return out, nil
}
func (f *fakeDir) AddStatusIncidentUpdate(incidentID int64, status, message, actor string) (directory.StatusIncident, bool, error) {
	f.initStatusPageFake()
	inc, ok := f.statusIncidents[incidentID]
	if !ok {
		return directory.StatusIncident{}, false, nil
	}
	f.statusUpdateSeq++
	now := time.Now().UnixMilli()
	inc.Status = status
	inc.UpdatedAt = now
	if status == directory.StatusIncResolved || status == directory.StatusMaintCompleted {
		inc.ResolvedAt = now
	}
	inc.Updates = append([]directory.StatusIncidentUpdate{{
		ID: f.statusUpdateSeq, IncidentID: incidentID, Status: status, Message: message, CreatedBy: actor, CreatedAt: now,
	}}, inc.Updates...)
	f.statusIncidents[incidentID] = inc
	return inc, true, nil
}
func (f *fakeDir) UpdateStatusIncident(id int64, in directory.StatusIncidentInput) (directory.StatusIncident, bool, error) {
	f.initStatusPageFake()
	inc, ok := f.statusIncidents[id]
	if !ok {
		return directory.StatusIncident{}, false, nil
	}
	in.Kind = inc.Kind
	in, err := directory.ValidateStatusIncidentInput(in)
	if err != nil {
		return directory.StatusIncident{}, true, err
	}
	inc.Title, inc.Status, inc.Impact, inc.Components = in.Title, in.Status, in.Impact, in.Components
	inc.ScheduledStart, inc.ScheduledEnd = in.ScheduledStart, in.ScheduledEnd
	f.statusIncidents[id] = inc
	return inc, true, nil
}
func (f *fakeDir) DeleteStatusIncident(id int64) (bool, error) {
	f.initStatusPageFake()
	if _, ok := f.statusIncidents[id]; !ok {
		return false, nil
	}
	delete(f.statusIncidents, id)
	return true, nil
}
func (f *fakeDir) FindOpenAutoIncident(slug string) (directory.StatusIncident, bool, error) {
	f.initStatusPageFake()
	for _, inc := range f.statusIncidents {
		if inc.AutoGenerated && inc.AutoComponent == slug && inc.Status != directory.StatusIncResolved {
			return inc, true, nil
		}
	}
	return directory.StatusIncident{}, false, nil
}
func (f *fakeDir) PruneOldStatusIncidents(_ int64) (int64, error) { return 0, nil }
func (f *fakeDir) BuildPublicStatusSnapshot(nowMs int64) (directory.StatusPublicSnapshot, error) {
	st, _, err := f.GetStatusPageSettings()
	if err != nil {
		return directory.StatusPublicSnapshot{}, err
	}
	comps, err := f.ListStatusComponents()
	if err != nil {
		return directory.StatusPublicSnapshot{}, err
	}
	items, err := f.ListStatusIncidents(directory.StatusIncidentFilter{Limit: 100})
	if err != nil {
		return directory.StatusPublicSnapshot{}, err
	}
	return directory.AssemblePublicStatusSnapshot(st, comps, items, nowMs), nil
}
func (f *fakeDir) UpsertLDAPUser(username string, _ []byte, _ string) (bool, error) {
	f.upsertedUsers = append(f.upsertedUsers, username)
	return f.upsertNew, nil
}
func (f *fakeDir) SetLDAPUserHidden(username string, hidden bool) (bool, error) {
	if f.ldapHidden == nil {
		f.ldapHidden = map[string]bool{}
	}
	prev := f.ldapHidden[username]
	f.ldapHidden[username] = hidden
	return prev != hidden, nil
}
func (f *fakeDir) ApplyLDAPProfile(_ string, _ map[string]string) (bool, error) { return true, nil }
func (f *fakeDir) UpsertLDAPGroup(_ string, _ []byte, _ string, _ []string) (bool, error) {
	return false, nil
}
func (f *fakeDir) UpsertLDAPContact(email string, _ []byte, _, _ string) (bool, error) {
	f.upsertedContacts = append(f.upsertedContacts, email)
	return false, nil
}
func (f *fakeDir) DeleteLDAPContact(email string) (bool, error) {
	f.deletedContacts = append(f.deletedContacts, email)
	return true, nil
}
func (f *fakeDir) CreateTask(taskType, params, createdBy string) (int64, error) {
	id := int64(len(f.tasks) + 1)
	f.tasks = append(f.tasks, directory.TaskInfo{
		ID: id, Type: taskType, Status: directory.TaskPending, Params: params, CreatedBy: createdBy,
	})
	return id, nil
}
func (f *fakeDir) ListTasks(int) ([]directory.TaskInfo, error) {
	if err := f.readErrs["ListTasks"]; err != nil {
		return nil, err
	}
	return f.tasks, nil
}
func (f *fakeDir) GetTask(id int64) (directory.TaskInfo, bool, error) {
	for _, t := range f.tasks {
		if t.ID == id {
			return t, true, nil
		}
	}
	return directory.TaskInfo{}, false, nil
}
func (f *fakeDir) ClaimNextTask() (directory.TaskInfo, bool, error) {
	for i := range f.tasks {
		if f.tasks[i].Status == directory.TaskPending {
			f.tasks[i].Status = directory.TaskRunning
			return f.tasks[i], true, nil
		}
	}
	return directory.TaskInfo{}, false, nil
}
func (f *fakeDir) FinishTask(id int64, status, message string) error {
	for i := range f.tasks {
		if f.tasks[i].ID == id {
			f.tasks[i].Status, f.tasks[i].Message = status, message
			return nil
		}
	}
	return nil
}
func (f *fakeDir) RecentSpamVerdicts(int) ([]directory.SpamVerdict, error) {
	if err := f.readErrs["RecentSpamVerdicts"]; err != nil {
		return nil, err
	}
	return f.verdicts, nil
}
func (f *fakeDir) GetSpamHistorySettings() (directory.SpamHistorySettings, bool, error) {
	return f.spamHistory, f.spamHistoryFound, f.readErrs["GetSpamHistorySettings"]
}
func (f *fakeDir) SetSpamHistorySettings(s directory.SpamHistorySettings) error {
	f.spamHistory, f.spamHistoryFound = s, true
	return nil
}
func (f *fakeDir) GetAntispamSettings() (directory.AntispamSettings, bool, error) {
	return f.settings, f.settingsFound, f.readErrs["GetAntispamSettings"]
}
func (f *fakeDir) SetAntispamSettings(s directory.AntispamSettings) error {
	f.settings, f.settingsFound = s, true
	return nil
}
func (f *fakeDir) ListSenderRules() ([]directory.SenderRule, error) { return f.senderRules, nil }
func (f *fakeDir) SetSenderRule(pattern, action string) error {
	for i := range f.senderRules {
		if f.senderRules[i].Pattern == pattern {
			f.senderRules[i].Action = action
			return nil
		}
	}
	f.senderRules = append(f.senderRules, directory.SenderRule{Pattern: pattern, Action: action})
	return nil
}
func (f *fakeDir) DeleteSenderRule(pattern string) (bool, error) {
	for i := range f.senderRules {
		if f.senderRules[i].Pattern == pattern {
			f.senderRules = append(f.senderRules[:i], f.senderRules[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeDir) GetGreylistEnabled() (bool, error) {
	return f.greylistOn, f.readErrs["GetGreylistEnabled"]
}
func (f *fakeDir) SetGreylistEnabled(on bool) error { f.greylistOn = on; return nil }
func (f *fakeDir) GetGreylistTimings() (directory.GreylistTimings, bool, error) {
	return f.greylistTimings, f.greylistTimingsSet, f.readErrs["GetGreylistTimings"]
}
func (f *fakeDir) SetGreylistTimings(t directory.GreylistTimings) error {
	f.greylistTimings, f.greylistTimingsSet = t, true
	return nil
}
func (f *fakeDir) GetRateLimitSettings() (directory.RateLimitSettings, bool, error) {
	return f.rateLimit, f.rateLimitFound, f.readErrs["GetRateLimitSettings"]
}
func (f *fakeDir) SetRateLimitSettings(s directory.RateLimitSettings) error {
	f.rateLimit, f.rateLimitFound = s, true
	return nil
}
func (f *fakeDir) GetHTTPRateLimitSettings() (directory.HTTPRateLimitSettings, bool, error) {
	return f.httpRateLimit, f.httpRateLimitFound, f.readErrs["GetHTTPRateLimitSettings"]
}
func (f *fakeDir) SetHTTPRateLimitSettings(s directory.HTTPRateLimitSettings) error {
	f.httpRateLimit, f.httpRateLimitFound = s, true
	return nil
}
func (f *fakeDir) GetConnLimitSettings() (directory.ConnLimitSettings, bool, error) {
	return f.connLimit, f.connLimitFound, f.readErrs["GetConnLimitSettings"]
}
func (f *fakeDir) SetConnLimitSettings(s directory.ConnLimitSettings) error {
	f.connLimit, f.connLimitFound = s, true
	return nil
}
func (f *fakeDir) GetLoginLockoutSettings() (directory.LoginLockoutSettings, bool, error) {
	return f.loginLockout, f.loginLockoutFound, f.readErrs["GetLoginLockoutSettings"]
}
func (f *fakeDir) SetLoginLockoutSettings(s directory.LoginLockoutSettings) error {
	f.loginLockout, f.loginLockoutFound = s, true
	return nil
}
func (f *fakeDir) GetMinPasswordLength() (int, bool, error) {
	if f.minPwLen == 0 {
		return directory.DefaultMinPasswordLength, false, f.readErrs["GetMinPasswordLength"]
	}
	return f.minPwLen, true, f.readErrs["GetMinPasswordLength"]
}
func (f *fakeDir) SetMinPasswordLength(n int) error {
	f.minPwLen = n
	return nil
}
func (f *fakeDir) checkPassword(password string) error {
	if f.minPwLen > 0 && utf8.RuneCountInString(password) < f.minPwLen {
		return &directory.PasswordTooShortError{Min: f.minPwLen}
	}
	return nil
}
func (f *fakeDir) GetMessageSizeSettings() (directory.MessageSizeSettings, bool, error) {
	return f.messageSize, f.messageSizeFound, f.readErrs["GetMessageSizeSettings"]
}
func (f *fakeDir) SetMessageSizeSettings(s directory.MessageSizeSettings) error {
	f.messageSize, f.messageSizeFound = s, true
	return nil
}
func (f *fakeDir) GetDomainAVScan(string) (bool, bool, error) {
	return f.avInbound, f.avOutbound, f.readErrs["GetDomainAVScan"]
}
func (f *fakeDir) SetDomainAVScan(_ string, inbound, outbound bool) error {
	f.avInbound, f.avOutbound = inbound, outbound
	return nil
}
func (f *fakeDir) SplitRelayHost(string) (string, error) {
	return f.splitHost, f.readErrs["SplitRelayHost"]
}
func (f *fakeDir) SetSplitRelayHost(_ string, host string) error {
	f.splitHost = host
	return nil
}
func (f *fakeDir) ListQuarantine(ids []int64, all bool, _ int) ([]directory.QuarantineRecord, error) {
	f.quarantineIDs, f.quarantineAll = ids, all
	return f.quarantine, nil
}

// fakeReports holds the stored reports. The list and summary methods apply the
// filter's domain scope the way the directory's queries do, and record the last
// filter they were given.
type fakeReports struct {
	dmarc              []directory.DMARCReport
	tls                []directory.TLSReport
	failures           []directory.DMARCFailure
	dmarcSummary       []directory.DMARCSourceSummary
	tlsSummary         []directory.TLSPolicySummary
	lastFilter         directory.ReportFilter
	settings           directory.MailReportSettings
	settingsFound      bool
	dmarcSending       directory.DMARCReportSettings
	tlsrptSending      directory.TLSRPTReportSettings
	tlsrptSendingFound bool
}

func inReportScope(f directory.ReportFilter, domainID int64) bool {
	return f.All || slices.Contains(f.DomainIDs, domainID)
}

func (f *fakeDir) ListDMARCReports(fl directory.ReportFilter) ([]directory.ReportListing, error) {
	f.reports.lastFilter = fl
	var out []directory.ReportListing
	for _, r := range f.reports.dmarc {
		if inReportScope(fl, r.DomainID) {
			out = append(out, r.ReportListing)
		}
	}
	return out, nil
}
func (f *fakeDir) ListTLSReports(fl directory.ReportFilter) ([]directory.ReportListing, error) {
	f.reports.lastFilter = fl
	var out []directory.ReportListing
	for _, r := range f.reports.tls {
		if inReportScope(fl, r.DomainID) {
			out = append(out, r.ReportListing)
		}
	}
	return out, nil
}
func (f *fakeDir) ListDMARCFailures(fl directory.ReportFilter) ([]directory.DMARCFailure, error) {
	f.reports.lastFilter = fl
	var out []directory.DMARCFailure
	for _, r := range f.reports.failures {
		if inReportScope(fl, r.DomainID) {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeDir) GetDMARCReport(id int64) (directory.DMARCReport, bool, error) {
	for _, r := range f.reports.dmarc {
		if r.ID == id {
			return r, true, nil
		}
	}
	return directory.DMARCReport{}, false, nil
}
func (f *fakeDir) GetTLSReport(id int64) (directory.TLSReport, bool, error) {
	for _, r := range f.reports.tls {
		if r.ID == id {
			return r, true, nil
		}
	}
	return directory.TLSReport{}, false, nil
}
func (f *fakeDir) GetDMARCFailure(id int64) (directory.DMARCFailure, bool, error) {
	for _, r := range f.reports.failures {
		if r.ID == id {
			return r, true, nil
		}
	}
	return directory.DMARCFailure{}, false, nil
}
func (f *fakeDir) DMARCSummary(fl directory.ReportFilter) ([]directory.DMARCSourceSummary, error) {
	if !fl.All && len(fl.DomainIDs) == 0 {
		return nil, nil
	}
	return f.reports.dmarcSummary, nil
}
func (f *fakeDir) TLSSummary(fl directory.ReportFilter) ([]directory.TLSPolicySummary, error) {
	if !fl.All && len(fl.DomainIDs) == 0 {
		return nil, nil
	}
	return f.reports.tlsSummary, nil
}
func (f *fakeDir) GetMailReportSettings() (directory.MailReportSettings, bool, error) {
	return f.reports.settings, f.reports.settingsFound, f.readErrs["GetMailReportSettings"]
}
func (f *fakeDir) SetMailReportSettings(s directory.MailReportSettings) error {
	f.reports.settings, f.reports.settingsFound = s, true
	return nil
}
func (f *fakeDir) GetDMARCReportSettings() (directory.DMARCReportSettings, bool, error) {
	return f.reports.dmarcSending, true, f.readErrs["GetDMARCReportSettings"]
}
func (f *fakeDir) SetDMARCReportSettings(s directory.DMARCReportSettings) error {
	f.reports.dmarcSending = s
	return nil
}
func (f *fakeDir) GetTLSRPTReportSettings() (directory.TLSRPTReportSettings, bool, error) {
	if !f.reports.tlsrptSendingFound {
		return directory.TLSRPTReportSettings{Enabled: true}, false, f.readErrs["GetTLSRPTReportSettings"]
	}
	return f.reports.tlsrptSending, true, f.readErrs["GetTLSRPTReportSettings"]
}
func (f *fakeDir) SetTLSRPTReportSettings(s directory.TLSRPTReportSettings) error {
	f.reports.tlsrptSending, f.reports.tlsrptSendingFound = s, true
	return nil
}
func (f *fakeDir) GetSizeLimits() (directory.SizeLimits, bool, error) {
	return f.sizeLimits, f.sizeLimitsFound, f.readErrs["GetSizeLimits"]
}
func (f *fakeDir) SetSizeLimits(s directory.SizeLimits) error {
	f.sizeLimits, f.sizeLimitsFound = s, true
	return nil
}
func (f *fakeDir) GetSieveSettings() (directory.SieveSettings, bool, error) {
	return f.sieveSettings, f.sieveFound, f.readErrs["GetSieveSettings"]
}
func (f *fakeDir) SetSieveSettings(s directory.SieveSettings) error {
	f.sieveSettings, f.sieveFound = s, true
	return nil
}
func (f *fakeDir) ListSieveGlobalScripts(domainID *int64) ([]directory.SieveGlobalScript, error) {
	if err := f.readErrs["ListSieveGlobalScripts"]; err != nil {
		return nil, err
	}
	var out []directory.SieveGlobalScript
	for _, sc := range f.sieveGlobalScripts {
		if domainID == nil || sc.DomainID == *domainID {
			out = append(out, sc)
		}
	}
	return out, nil
}
func (f *fakeDir) GetSieveGlobalScript(domainID int64, name string) (directory.SieveGlobalScript, bool, error) {
	if err := f.readErrs["GetSieveGlobalScript"]; err != nil {
		return directory.SieveGlobalScript{}, false, err
	}
	for _, sc := range f.sieveGlobalScripts {
		if sc.DomainID == domainID && sc.Name == name {
			return sc, true, nil
		}
	}
	return directory.SieveGlobalScript{}, false, nil
}
func (f *fakeDir) UpsertSieveGlobalScript(domainID int64, name, script string) error {
	if err := directory.ValidateGlobalSieveScriptName(name); err != nil {
		return err
	}
	for i := range f.sieveGlobalScripts {
		if f.sieveGlobalScripts[i].DomainID == domainID && f.sieveGlobalScripts[i].Name == name {
			f.sieveGlobalScripts[i].Script = script
			f.sieveGlobalScripts[i].UpdatedAt = time.Now().UnixMilli()
			return nil
		}
	}
	f.sieveGlobalScripts = append(f.sieveGlobalScripts, directory.SieveGlobalScript{
		ID:        int64(len(f.sieveGlobalScripts) + 1),
		DomainID:  domainID,
		Name:      name,
		Script:    script,
		UpdatedAt: time.Now().UnixMilli(),
	})
	return nil
}
func (f *fakeDir) DeleteSieveGlobalScript(domainID int64, name string) (bool, error) {
	for i := range f.sieveGlobalScripts {
		if f.sieveGlobalScripts[i].DomainID == domainID && f.sieveGlobalScripts[i].Name == name {
			f.sieveGlobalScripts = append(f.sieveGlobalScripts[:i], f.sieveGlobalScripts[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeDir) GetLDAPServerSettings() (directory.LDAPServerSettings, bool, error) {
	if err := f.readErrs["GetLDAPServerSettings"]; err != nil {
		return directory.LDAPServerSettings{}, false, err
	}
	if !f.ldapServerSet {
		return directory.DefaultLDAPServerSettings(), false, nil
	}
	return f.ldapServerSettings, true, nil
}
func (f *fakeDir) SetLDAPServerSettings(s directory.LDAPServerSettings) error {
	if err := directory.ValidateLDAPServerSettings(s); err != nil {
		return err
	}
	f.ldapServerSettings = s
	f.ldapServerSet = true
	return nil
}
func (f *fakeDir) GetLMTPSettings() (directory.LMTPSettings, bool, error) {
	if err := f.readErrs["GetLMTPSettings"]; err != nil {
		return directory.LMTPSettings{}, false, err
	}
	if !f.lmtpSet {
		return directory.DefaultLMTPSettings(), false, nil
	}
	return directory.NormalizeLMTPSettings(f.lmtpSettings), true, nil
}
func (f *fakeDir) SetLMTPSettings(s directory.LMTPSettings) error {
	s = directory.NormalizeLMTPSettings(s)
	if err := directory.ValidateLMTPSettings(s); err != nil {
		return err
	}
	f.lmtpSettings = s
	f.lmtpSet = true
	return nil
}
func (f *fakeDir) GetMilterServerSettings() (directory.MilterServerSettings, bool, error) {
	if err := f.readErrs["GetMilterServerSettings"]; err != nil {
		return directory.MilterServerSettings{}, false, err
	}
	if !f.milterSet {
		return directory.DefaultMilterServerSettings(), false, nil
	}
	return directory.NormalizeMilterServerSettings(f.milterSettings), true, nil
}
func (f *fakeDir) SetMilterServerSettings(s directory.MilterServerSettings) error {
	s = directory.NormalizeMilterServerSettings(s)
	if err := directory.ValidateMilterServerSettings(s); err != nil {
		return err
	}
	f.milterSettings = s
	f.milterSet = true
	return nil
}
func (f *fakeDir) ListMilterFilters() ([]directory.MilterFilter, error) {
	if err := f.readErrs["ListMilterFilters"]; err != nil {
		return nil, err
	}
	out := []directory.MilterFilter{}
	for _, item := range f.milterFilters {
		out = append(out, item)
	}
	return out, nil
}
func (f *fakeDir) GetMilterFilter(id int64) (directory.MilterFilter, bool, error) {
	if err := f.readErrs["GetMilterFilter"]; err != nil {
		return directory.MilterFilter{}, false, err
	}
	item, ok := f.milterFilters[id]
	return item, ok, nil
}
func (f *fakeDir) CreateMilterFilter(in directory.MilterFilterInput) (directory.MilterFilter, error) {
	in = directory.NormalizeMilterFilterInput(in)
	if err := directory.ValidateMilterFilterInput(in); err != nil {
		return directory.MilterFilter{}, err
	}
	if f.milterFilters == nil {
		f.milterFilters = map[int64]directory.MilterFilter{}
	}
	f.milterNextID++
	item := directory.MilterFilter{
		ID: f.milterNextID, Name: in.Name, Network: in.Network, Address: in.Address,
		Priority: in.Priority, TimeoutMS: in.TimeoutMS, FailMode: in.FailMode,
		ApplyInbound: in.ApplyInbound, ApplySubmission: in.ApplySubmission, Enabled: in.Enabled,
		AllowedActions: in.AllowedActions, Notes: in.Notes,
	}
	f.milterFilters[item.ID] = item
	return item, nil
}
func (f *fakeDir) UpdateMilterFilter(id int64, in directory.MilterFilterInput) (directory.MilterFilter, bool, error) {
	if _, ok := f.milterFilters[id]; !ok {
		return directory.MilterFilter{}, false, nil
	}
	in = directory.NormalizeMilterFilterInput(in)
	if err := directory.ValidateMilterFilterInput(in); err != nil {
		return directory.MilterFilter{}, false, err
	}
	item := directory.MilterFilter{
		ID: id, Name: in.Name, Network: in.Network, Address: in.Address,
		Priority: in.Priority, TimeoutMS: in.TimeoutMS, FailMode: in.FailMode,
		ApplyInbound: in.ApplyInbound, ApplySubmission: in.ApplySubmission, Enabled: in.Enabled,
		AllowedActions: in.AllowedActions, Notes: in.Notes,
	}
	f.milterFilters[id] = item
	return item, true, nil
}
func (f *fakeDir) DeleteMilterFilter(id int64) (bool, error) {
	if _, ok := f.milterFilters[id]; !ok {
		return false, nil
	}
	delete(f.milterFilters, id)
	return true, nil
}
func (f *fakeDir) ListLDAPServiceBinds(orgID, domainID *int64) ([]directory.LDAPServiceBind, error) {
	if err := f.readErrs["ListLDAPServiceBinds"]; err != nil {
		return nil, err
	}
	out := []directory.LDAPServiceBind{}
	for _, b := range f.ldapServiceBinds {
		if orgID != nil && b.OrgID != *orgID {
			continue
		}
		if domainID != nil && b.DomainID != *domainID {
			continue
		}
		out = append(out, b)
	}
	return out, nil
}
func (f *fakeDir) GetLDAPServiceBind(id int64) (directory.LDAPServiceBind, bool, error) {
	for _, b := range f.ldapServiceBinds {
		if b.ID == id {
			return b, true, nil
		}
	}
	return directory.LDAPServiceBind{}, false, nil
}
func (f *fakeDir) CreateLDAPServiceBind(in directory.LDAPServiceBindInput) (directory.LDAPServiceBind, string, error) {
	if err := directory.ValidateLDAPBindName(in.Name); err != nil {
		return directory.LDAPServiceBind{}, "", err
	}
	f.ldapServiceBindSeq++
	b := directory.LDAPServiceBind{
		ID: f.ldapServiceBindSeq, Name: strings.ToLower(strings.TrimSpace(in.Name)),
		OrgID: in.OrgID, DomainID: in.DomainID,
		BindDN:      "cn=" + strings.ToLower(strings.TrimSpace(in.Name)) + ",ou=services,dc=hermex",
		Description: in.Description, Enabled: in.Enabled,
		IncludeContacts: in.IncludeContacts, IncludeRooms: in.IncludeRooms, IncludeGroups: in.IncludeGroups,
	}
	f.ldapServiceBinds = append(f.ldapServiceBinds, b)
	pw := in.Password
	if pw == "" {
		pw = "generated-test-secret"
	}
	return b, pw, nil
}
func (f *fakeDir) UpdateLDAPServiceBind(id int64, in directory.LDAPServiceBindInput) (directory.LDAPServiceBind, bool, error) {
	for i := range f.ldapServiceBinds {
		if f.ldapServiceBinds[i].ID == id {
			f.ldapServiceBinds[i].Description = in.Description
			f.ldapServiceBinds[i].Enabled = in.Enabled
			f.ldapServiceBinds[i].IncludeContacts = in.IncludeContacts
			f.ldapServiceBinds[i].IncludeRooms = in.IncludeRooms
			f.ldapServiceBinds[i].IncludeGroups = in.IncludeGroups
			return f.ldapServiceBinds[i], true, nil
		}
	}
	return directory.LDAPServiceBind{}, false, nil
}
func (f *fakeDir) RotateLDAPServiceBindPassword(id int64, newPassword string) (string, bool, error) {
	for _, b := range f.ldapServiceBinds {
		if b.ID == id {
			if newPassword == "" {
				return "rotated-test-secret", true, nil
			}
			return newPassword, true, nil
		}
	}
	return "", false, nil
}
func (f *fakeDir) DeleteLDAPServiceBind(id int64) (bool, error) {
	for i := range f.ldapServiceBinds {
		if f.ldapServiceBinds[i].ID == id {
			f.ldapServiceBinds = append(f.ldapServiceBinds[:i], f.ldapServiceBinds[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ListSieveExtLists(domainID *int64) ([]directory.SieveExtList, error) {
	if err := f.readErrs["ListSieveExtLists"]; err != nil {
		return nil, err
	}
	var out []directory.SieveExtList
	for _, l := range f.sieveExtLists {
		if domainID == nil || l.DomainID == *domainID {
			out = append(out, l)
		}
	}
	return out, nil
}
func (f *fakeDir) GetSieveExtList(domainID int64, name string) (directory.SieveExtList, bool, error) {
	if err := f.readErrs["GetSieveExtList"]; err != nil {
		return directory.SieveExtList{}, false, err
	}
	norm := strings.ToLower(strings.TrimSpace(name))
	for _, l := range f.sieveExtLists {
		if l.DomainID == domainID && l.Name == norm {
			return l, true, nil
		}
	}
	return directory.SieveExtList{}, false, nil
}
func (f *fakeDir) UpsertSieveExtList(domainID int64, name, description string, enabled bool) (directory.SieveExtList, error) {
	if err := directory.ValidateSieveExtListName(name); err != nil {
		return directory.SieveExtList{}, err
	}
	norm := strings.ToLower(strings.TrimSpace(name))
	for i := range f.sieveExtLists {
		if f.sieveExtLists[i].DomainID == domainID && f.sieveExtLists[i].Name == norm {
			f.sieveExtLists[i].Description = description
			f.sieveExtLists[i].Enabled = enabled
			f.sieveExtLists[i].UpdatedAt = time.Now().UnixMilli()
			return f.sieveExtLists[i], nil
		}
	}
	rec := directory.SieveExtList{
		ID:          int64(len(f.sieveExtLists) + 1),
		DomainID:    domainID,
		Name:        norm,
		Description: description,
		Enabled:     enabled,
		UpdatedAt:   time.Now().UnixMilli(),
	}
	f.sieveExtLists = append(f.sieveExtLists, rec)
	return rec, nil
}
func (f *fakeDir) SetSieveExtListMembers(domainID int64, name string, members []string) (int, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	for i := range f.sieveExtLists {
		if f.sieveExtLists[i].DomainID == domainID && f.sieveExtLists[i].Name == norm {
			f.sieveExtLists[i].Members = append([]string(nil), members...)
			f.sieveExtLists[i].MemberCount = len(members)
			return len(members), nil
		}
	}
	return 0, errors.New("directory: sieve extlist not found")
}
func (f *fakeDir) DeleteSieveExtList(domainID int64, name string) (bool, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	for i := range f.sieveExtLists {
		if f.sieveExtLists[i].DomainID == domainID && f.sieveExtLists[i].Name == norm {
			f.sieveExtLists = append(f.sieveExtLists[:i], f.sieveExtLists[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeDir) GetJMAPSettings() (directory.JMAPSettings, bool, error) {
	return f.jmapSettings, f.jmapFound, f.readErrs["GetJMAPSettings"]
}
func (f *fakeDir) SetJMAPSettings(s directory.JMAPSettings) error {
	f.jmapSettings, f.jmapFound = s, true
	return nil
}
func (f *fakeDir) GetLogRetentionDays() (int, bool, error) {
	return f.logRetention, f.logRetentionFound, f.readErrs["GetLogRetentionDays"]
}
func (f *fakeDir) GetLogSpillLimitMB() (int, error) {
	if !f.logSpillSet {
		return directory.DefaultLogSpillLimitMB, f.readErrs["GetLogSpillLimitMB"]
	}
	return f.logSpillMB, f.readErrs["GetLogSpillLimitMB"]
}
func (f *fakeDir) SetLogSpillLimitMB(mb int) error {
	f.logSpillMB, f.logSpillSet = mb, true
	return nil
}
func (f *fakeDir) SetLogRetentionDays(days int) error {
	f.logRetention, f.logRetentionFound = days, true
	return nil
}
func (f *fakeDir) GetRecoverableSettings() (directory.RecoverableSettings, bool, error) {
	return f.recoverable, f.recoverableFound, f.readErrs["GetRecoverableSettings"]
}
func (f *fakeDir) SetRecoverableSettings(s directory.RecoverableSettings) error {
	f.recoverable, f.recoverableFound = s, true
	return nil
}
func (f *fakeDir) GetOutboundSettings() (directory.OutboundSettings, bool, error) {
	return f.outbound, f.outboundFound, f.readErrs["GetOutboundSettings"]
}
func (f *fakeDir) GetRelaySettings() (directory.RelaySettings, bool, error) {
	return f.relay, f.relayFound, f.readErrs["GetRelaySettings"]
}
func (f *fakeDir) GetSMTPGateway(domain string) (directory.SMTPGateway, bool, error) {
	if f.gatewayErr != nil {
		return directory.SMTPGateway{}, false, f.gatewayErr
	}
	g, ok := f.gateways[domain]
	return g, ok, nil
}
func (f *fakeDir) SetSMTPGateway(domain string, g directory.SMTPGateway) error {
	if f.gateways == nil {
		f.gateways = map[string]directory.SMTPGateway{}
	}
	f.gateways[domain] = g
	return nil
}
func (f *fakeDir) DeleteSMTPGateway(domain string) (bool, error) {
	_, ok := f.gateways[domain]
	delete(f.gateways, domain)
	return ok, nil
}
func (f *fakeDir) SetRelaySettings(s directory.RelaySettings) error {
	f.relay, f.relayFound = s, true
	return nil
}
func (f *fakeDir) SetOutboundSettings(s directory.OutboundSettings) error {
	f.outbound, f.outboundFound = s, true
	return nil
}
func (f *fakeDir) GetAutoReplySettings() (directory.AutoReplySettings, bool, error) {
	return f.autoReply, f.autoReplyFound, f.readErrs["GetAutoReplySettings"]
}
func (f *fakeDir) SetAutoReplySettings(s directory.AutoReplySettings) error {
	f.autoReply, f.autoReplyFound = s, true
	return nil
}
func (f *fakeDir) GetDigestSettings() (directory.DigestSettings, bool, error) {
	return f.digest, f.digestFound, f.readErrs["GetDigestSettings"]
}
func (f *fakeDir) SetDigestSettings(s directory.DigestSettings) error {
	f.digest, f.digestFound = s, true
	return nil
}
func (f *fakeDir) SetDKIMKey(domain, selector string, privPEM []byte, publicTXT string) error {
	f.dkimSelector, f.dkimPrivPEM, f.dkimPublicTXT, f.dkimEnabled, f.dkimFound = selector, privPEM, publicTXT, false, true
	dom := strings.ToLower(domain)
	f.ensureDKIMMap()
	active := len(f.dkimKeys[dom]) == 0
	status := directory.DKIMStatusPendingDNS
	if active {
		status = directory.DKIMStatusActive
	}
	f.dkimPrivKeys[dom+"|"+selector] = string(privPEM)
	kt := "rsa"
	if strings.Contains(strings.ToLower(publicTXT), "k=ed25519") {
		kt = "ed25519"
	}
	f.upsertFakeDKIM(dom, directory.DKIMKeyInfo{
		Selector: selector, PublicTXT: publicTXT, Active: active, Status: status, KeyType: kt, CreatedAt: time.Now().UnixMilli(),
	})
	return nil
}
func (f *fakeDir) ensureDKIMMap() {
	if f.dkimKeys == nil {
		f.dkimKeys = map[string][]directory.DKIMKeyInfo{}
	}
	if f.dkimPrivKeys == nil {
		f.dkimPrivKeys = map[string]string{}
	}
}
func (f *fakeDir) upsertFakeDKIM(dom string, item directory.DKIMKeyInfo) {
	for i := range f.dkimKeys[dom] {
		if f.dkimKeys[dom][i].Selector == item.Selector {
			item.Active = f.dkimKeys[dom][i].Active
			if item.Active {
				item.Status = directory.DKIMStatusActive
			}
			f.dkimKeys[dom][i] = item
			return
		}
	}
	f.dkimKeys[dom] = append(f.dkimKeys[dom], item)
}
func (f *fakeDir) SetDKIMEnabled(domain string, enabled bool) error {
	f.dkimEnabled = enabled
	dom := strings.ToLower(domain)
	for i := range f.dkimKeys[dom] {
		if f.dkimKeys[dom][i].Active {
			f.dkimKeys[dom][i].Enabled = enabled
		}
	}
	return nil
}
func (f *fakeDir) GetDKIMKeyInfo(domain string) (directory.DKIMKeyInfo, bool, error) {
	dom := strings.ToLower(domain)
	if len(f.dkimKeys[dom]) > 0 {
		for _, k := range f.dkimKeys[dom] {
			if k.Active {
				return k, true, f.readErrs["GetDKIMKeyInfo"]
			}
		}
		return f.dkimKeys[dom][0], true, f.readErrs["GetDKIMKeyInfo"]
	}
	return directory.DKIMKeyInfo{Selector: f.dkimSelector, PublicTXT: f.dkimPublicTXT, Enabled: f.dkimEnabled, Active: true, Status: directory.DKIMStatusActive}, f.dkimFound, f.readErrs["GetDKIMKeyInfo"]
}
func (f *fakeDir) ListDKIMKeys(domain string) ([]directory.DKIMKeyInfo, error) {
	if f.readErrs["ListDKIMKeys"] != nil {
		return nil, f.readErrs["ListDKIMKeys"]
	}
	if f.readErrs["GetDKIMKeyInfo"] != nil {
		return nil, f.readErrs["GetDKIMKeyInfo"]
	}
	dom := strings.ToLower(domain)
	if len(f.dkimKeys[dom]) > 0 {
		return append([]directory.DKIMKeyInfo(nil), f.dkimKeys[dom]...), nil
	}
	if !f.dkimFound {
		return nil, nil
	}
	return []directory.DKIMKeyInfo{{
		Selector:  f.dkimSelector,
		PublicTXT: f.dkimPublicTXT,
		Enabled:   f.dkimEnabled,
		Active:    true,
		Status:    directory.DKIMStatusActive,
	}}, nil
}
func (f *fakeDir) SetActiveDKIMKey(domain, selector string) error {
	f.dkimSelector = selector
	f.dkimEnabled = true
	dom := strings.ToLower(domain)
	targetType := fakeDKIMKeyTypeOf(f.dkimKeys[dom], selector)
	dual := f.isFakeDualDKIM(dom)
	for i := range f.dkimKeys[dom] {
		if f.dkimKeys[dom][i].Selector == selector {
			if f.dkimKeys[dom][i].Status == directory.DKIMStatusRetired {
				return errors.New("directory: cannot activate retired key")
			}
			f.dkimKeys[dom][i].Active = true
			f.dkimKeys[dom][i].Enabled = true
			f.dkimKeys[dom][i].Status = directory.DKIMStatusActive
		} else if !dual || fakeDKIMKeyType(f.dkimKeys[dom][i]) == targetType {
			f.dkimKeys[dom][i].Active = false
			if f.dkimKeys[dom][i].Status == directory.DKIMStatusActive {
				f.dkimKeys[dom][i].Status = directory.DKIMStatusPendingDNS
			}
		}
	}
	return nil
}
func (f *fakeDir) GetDKIMSigningMode(domain string) (string, error) {
	if f.isFakeDualDKIM(strings.ToLower(strings.TrimSpace(domain))) {
		return directory.DKIMSigningModeDual, nil
	}
	return directory.DKIMSigningModeSingle, nil
}
func (f *fakeDir) SetDKIMSigningMode(domain, mode string) error {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m != directory.DKIMSigningModeSingle && m != directory.DKIMSigningModeDual {
		return errors.New("directory: invalid dkim signing_mode")
	}
	if f.dkimRotationPolicies == nil {
		f.dkimRotationPolicies = map[string]directory.DKIMRotationPolicy{}
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	cur := f.dkimRotationPolicies[dom]
	cur.Domain = dom
	cur.SigningMode = m
	f.dkimRotationPolicies[dom] = cur
	return nil
}
func (f *fakeDir) isFakeDualDKIM(dom string) bool {
	eff, err := f.EffectiveDKIMRotationPolicy(dom)
	return err == nil && eff.SigningMode == directory.DKIMSigningModeDual
}
func fakeDKIMKeyType(k directory.DKIMKeyInfo) string {
	if k.KeyType == "ed25519" || strings.Contains(strings.ToLower(k.PublicTXT), "k=ed25519") {
		return "ed25519"
	}
	return "rsa"
}
func fakeDKIMKeyTypeOf(keys []directory.DKIMKeyInfo, selector string) string {
	for i := range keys {
		if keys[i].Selector == selector {
			return fakeDKIMKeyType(keys[i])
		}
	}
	return "rsa"
}
func (f *fakeDir) DeleteDKIMKey(domain string) error {
	f.dkimFound = false
	delete(f.dkimKeys, strings.ToLower(domain))
	return nil
}
func (f *fakeDir) DeleteDKIMKeySelector(domain, selector string) error {
	dom := strings.ToLower(domain)
	if len(f.dkimKeys[dom]) == 0 {
		f.dkimFound = false
		return nil
	}
	out := f.dkimKeys[dom][:0]
	for _, k := range f.dkimKeys[dom] {
		if k.Selector != selector {
			out = append(out, k)
		}
	}
	f.dkimKeys[dom] = out
	f.dkimFound = len(out) > 0
	return nil
}
func (f *fakeDir) GetDKIMRotationDefaults() (directory.DKIMRotationDefaults, bool, error) {
	if err := f.readErrs["GetDKIMRotationDefaults"]; err != nil {
		return directory.DKIMRotationDefaults{}, false, err
	}
	if f.dkimRotationDefaults == nil {
		return directory.DKIMRotationDefaults{
			IntervalDays: directory.DefaultDKIMRotationIntervalDays, GracePeriodDays: directory.DefaultDKIMRotationGraceDays,
			KeyType: "rsa", SelectorPrefix: directory.DefaultDKIMRotationSelectorPrefix,
			AutoPublishDNS: true, RevokeMode: directory.DKIMRevokeDelete, DNSCheckIntervalMinutes: directory.DefaultDKIMRotationCheckMinutes,
		}, false, nil
	}
	return *f.dkimRotationDefaults, true, nil
}
func (f *fakeDir) SetDKIMRotationDefaults(v directory.DKIMRotationDefaults) error {
	if v.IntervalDays < 7 || v.GracePeriodDays < 1 || (v.RevokeMode != "" && v.RevokeMode != directory.DKIMRevokeDelete && v.RevokeMode != directory.DKIMRevokeEmptyP) {
		return errors.New("directory: invalid dkim rotation defaults")
	}
	f.dkimRotationDefaults = &v
	return nil
}
func (f *fakeDir) GetDKIMRotationPolicy(domain string) (directory.DKIMRotationPolicy, bool, error) {
	dom := strings.ToLower(domain)
	p, ok := f.dkimRotationPolicies[dom]
	if !ok {
		return directory.DKIMRotationPolicy{Domain: dom}, false, nil
	}
	return p, true, nil
}
func (f *fakeDir) SetDKIMRotationPolicy(p directory.DKIMRotationPolicy) error {
	if p.IntervalDays != nil && *p.IntervalDays < 7 {
		return errors.New("directory: interval_days too small")
	}
	if p.GracePeriodDays != nil && *p.GracePeriodDays < 1 {
		return errors.New("directory: grace_period_days too small")
	}
	if f.dkimRotationPolicies == nil {
		f.dkimRotationPolicies = map[string]directory.DKIMRotationPolicy{}
	}
	dom := strings.ToLower(p.Domain)
	cur := f.dkimRotationPolicies[dom]
	p.Domain = dom
	if p.SigningMode == "" {
		p.SigningMode = cur.SigningMode
	}
	p.LastRotatedAt = cur.LastRotatedAt
	p.LastCheckedAt = cur.LastCheckedAt
	p.LastError = cur.LastError
	f.dkimRotationPolicies[dom] = p
	return nil
}
func (f *fakeDir) DeleteDKIMRotationPolicy(domain string) (bool, error) {
	dom := strings.ToLower(domain)
	_, ok := f.dkimRotationPolicies[dom]
	delete(f.dkimRotationPolicies, dom)
	return ok, nil
}
func (f *fakeDir) EffectiveDKIMRotationPolicy(domain string) (directory.EffectiveDKIMRotationPolicy, error) {
	defs, _, err := f.GetDKIMRotationDefaults()
	if err != nil {
		return directory.EffectiveDKIMRotationPolicy{}, err
	}
	pol, found, err := f.GetDKIMRotationPolicy(domain)
	if err != nil {
		return directory.EffectiveDKIMRotationPolicy{}, err
	}
	eff := directory.EffectiveDKIMRotationPolicy{
		Domain: pol.Domain, SigningMode: pol.SigningMode, Enabled: defs.Enabled, IntervalDays: defs.IntervalDays,
		GracePeriodDays: defs.GracePeriodDays, KeyType: defs.KeyType, SelectorPrefix: defs.SelectorPrefix,
		AutoPublishDNS: defs.AutoPublishDNS, RevokeMode: defs.RevokeMode,
		DNSProviderID: pol.DNSProviderID, LastRotatedAt: pol.LastRotatedAt, LastCheckedAt: pol.LastCheckedAt,
		LastError: pol.LastError, HasOverride: found,
	}
	applyFakeDKIMPolicyOverrides(&eff, pol)
	return eff, nil
}
func applyFakeDKIMPolicyOverrides(eff *directory.EffectiveDKIMRotationPolicy, pol directory.DKIMRotationPolicy) {
	if pol.Enabled != nil {
		eff.Enabled = *pol.Enabled
	}
	if pol.IntervalDays != nil {
		eff.IntervalDays = *pol.IntervalDays
	}
	if pol.GracePeriodDays != nil {
		eff.GracePeriodDays = *pol.GracePeriodDays
	}
	if pol.KeyType != "" {
		eff.KeyType = pol.KeyType
	}
	if pol.SelectorPrefix != "" {
		eff.SelectorPrefix = pol.SelectorPrefix
	}
	if pol.AutoPublishDNS != nil {
		eff.AutoPublishDNS = *pol.AutoPublishDNS
	}
	if pol.RevokeMode != "" {
		eff.RevokeMode = pol.RevokeMode
	}
	if eff.SigningMode == "" {
		eff.SigningMode = directory.DKIMSigningModeSingle
		if eff.KeyType == directory.DKIMKeyTypeDual {
			eff.SigningMode = directory.DKIMSigningModeDual
		}
	}
}
func (f *fakeDir) ListDKIMRotationPolicies() ([]directory.DKIMRotationPolicy, error) {
	var out []directory.DKIMRotationPolicy
	for _, p := range f.dkimRotationPolicies {
		out = append(out, p)
	}
	return out, nil
}
func (f *fakeDir) StageDKIMKey(domain, selector, keyType string, privPEM []byte, publicTXT string) error {
	dom := strings.ToLower(domain)
	f.seedLegacyFakeDKIM(dom)
	for _, k := range f.dkimKeys[dom] {
		if k.Selector == selector {
			return errors.New("directory: dkim selector already exists")
		}
	}
	f.dkimPrivKeys[dom+"|"+selector] = string(privPEM)
	f.dkimKeys[dom] = append(f.dkimKeys[dom], directory.DKIMKeyInfo{
		Selector: selector, PublicTXT: publicTXT, Status: directory.DKIMStatusPendingDNS, KeyType: keyType, CreatedAt: time.Now().UnixMilli(),
	})
	f.dkimFound = true
	return nil
}
func (f *fakeDir) seedLegacyFakeDKIM(dom string) {
	f.ensureDKIMMap()
	if len(f.dkimKeys[dom]) == 0 && f.dkimFound && f.dkimSelector != "" {
		f.dkimKeys[dom] = []directory.DKIMKeyInfo{{
			Selector: f.dkimSelector, PublicTXT: f.dkimPublicTXT, Enabled: f.dkimEnabled,
			Active: true, Status: directory.DKIMStatusActive, KeyType: "rsa", CreatedAt: time.Now().UnixMilli(),
		}}
		f.dkimPrivKeys[dom+"|"+f.dkimSelector] = string(f.dkimPrivPEM)
	}
}
func (f *fakeDir) MarkDKIMKeyDNSPublished(domain, selector string) error {
	dom := strings.ToLower(domain)
	for i := range f.dkimKeys[dom] {
		if f.dkimKeys[dom][i].Selector == selector {
			f.dkimKeys[dom][i].DNSPublished = true
		}
	}
	return nil
}
func (f *fakeDir) MarkDKIMKeyDNSVerified(domain, selector string, verifiedAtMs int64) error {
	dom := strings.ToLower(domain)
	for i := range f.dkimKeys[dom] {
		if f.dkimKeys[dom][i].Selector == selector {
			f.dkimKeys[dom][i].DNSVerifiedAt = verifiedAtMs
		}
	}
	return nil
}
func (f *fakeDir) PromoteDKIMKey(domain, selector string, graceDays int, nowMs int64) error {
	dom := strings.ToLower(domain)
	f.seedLegacyFakeDKIM(dom)
	targetType := fakeDKIMKeyTypeOf(f.dkimKeys[dom], selector)
	dual := f.isFakeDualDKIM(dom)
	retireAt := nowMs + int64(graceDays)*86400*1000
	found := false
	for i := range f.dkimKeys[dom] {
		k := &f.dkimKeys[dom][i]
		if k.Selector == selector {
			if k.Status == directory.DKIMStatusRetired {
				return errors.New("directory: cannot promote retired selector")
			}
			k.Active, k.Enabled, k.Status, k.ActivatedAt = true, true, directory.DKIMStatusActive, nowMs
			f.dkimSelector, f.dkimPublicTXT, f.dkimEnabled = k.Selector, k.PublicTXT, true
			found = true
		} else if (!dual || fakeDKIMKeyType(*k) == targetType) && (k.Active || k.Status == directory.DKIMStatusActive) {
			k.Active, k.Enabled, k.Status, k.RetireAfter = false, false, directory.DKIMStatusRetiring, retireAt
			delete(f.dkimPrivKeys, dom+"|"+k.Selector)
		}
	}
	if !found {
		return sql.ErrNoRows
	}
	return nil
}
func (f *fakeDir) RetireDKIMKey(domain, selector string, nowMs int64) error {
	dom := strings.ToLower(domain)
	f.seedLegacyFakeDKIM(dom)
	for i := range f.dkimKeys[dom] {
		if f.dkimKeys[dom][i].Selector == selector {
			f.dkimKeys[dom][i].Active = false
			f.dkimKeys[dom][i].Enabled = false
			f.dkimKeys[dom][i].Status = directory.DKIMStatusRetired
			f.dkimKeys[dom][i].RetiredAt = nowMs
			delete(f.dkimPrivKeys, dom+"|"+selector)
			return nil
		}
	}
	return sql.ErrNoRows
}
func (f *fakeDir) UpdateDKIMRotationState(domain string, lastRotatedAtMs, lastCheckedAtMs int64, lastError string) error {
	dom := strings.ToLower(domain)
	if f.dkimRotationPolicies == nil {
		f.dkimRotationPolicies = map[string]directory.DKIMRotationPolicy{}
	}
	p := f.dkimRotationPolicies[dom]
	p.Domain = dom
	if lastRotatedAtMs > 0 {
		p.LastRotatedAt = lastRotatedAtMs
	}
	if lastCheckedAtMs > 0 {
		p.LastCheckedAt = lastCheckedAtMs
	}
	p.LastError = lastError
	f.dkimRotationPolicies[dom] = p
	return nil
}
func (f *fakeDir) SetTLSCert(name, certPEM, keyPEM string, notAfter int64) error {
	if f.tlsCertPEMs == nil {
		f.tlsCertPEMs = make(map[string]string)
	}
	f.tlsCertPEMs[strings.ToLower(name)] = certPEM
	for i := range f.tlsCerts {
		if f.tlsCerts[i].Name == name {
			f.tlsCerts[i].NotAfter = notAfter
			return nil
		}
	}
	f.tlsCerts = append(f.tlsCerts, directory.TLSCertInfo{Name: name, NotAfter: notAfter})
	return nil
}
func (f *fakeDir) ListTLSCerts() ([]directory.TLSCertInfo, error) {
	return f.tlsCerts, f.readErrs["ListTLSCerts"]
}
func (f *fakeDir) DeleteTLSCert(name string) error {
	out := f.tlsCerts[:0]
	for _, c := range f.tlsCerts {
		if c.Name != name {
			out = append(out, c)
		}
	}
	f.tlsCerts = out
	if f.tlsCertPEMs != nil {
		delete(f.tlsCertPEMs, strings.ToLower(name))
	}
	return nil
}
func (f *fakeDir) FindServingTLSCertPEM(hostname string) (string, bool, error) {
	if f.tlsCertPEMs == nil {
		return "", false, nil
	}
	host := strings.ToLower(strings.TrimSpace(hostname))
	if pemStr, ok := f.tlsCertPEMs[host]; ok && pemStr != "" {
		return pemStr, true, nil
	}
	if pemStr, ok := f.tlsCertPEMs[""]; ok && pemStr != "" {
		return pemStr, true, nil
	}
	return "", false, nil
}
func (f *fakeDir) GetTLSSettings() (directory.TLSSettings, bool, error) {
	if err := f.readErrs["GetTLSSettings"]; err != nil {
		return directory.TLSSettings{}, false, err
	}
	if f.tlsSettings == nil {
		return directory.TLSSettings{Mode: "manual"}, false, nil
	}
	return *f.tlsSettings, true, nil
}
func (f *fakeDir) SetTLSSettings(s directory.TLSSettings) error {
	f.tlsSettings = &s
	return nil
}
func (f *fakeDir) GetTransportSecuritySettings() (directory.TransportSecuritySettings, bool, error) {
	if f.transportSettings == nil {
		return directory.DefaultTransportSecuritySettings(), false, nil
	}
	return *f.transportSettings, true, nil
}
func (f *fakeDir) SetTransportSecuritySettings(s directory.TransportSecuritySettings) error {
	if err := directory.ValidateTransportSecuritySettings(&s); err != nil {
		return err
	}
	cp := s
	f.transportSettings = &cp
	return nil
}
func (f *fakeDir) ListECHKeys() ([]directory.ECHKeySummary, error) {
	out := make([]directory.ECHKeySummary, 0, len(f.echKeys))
	for i := range f.echKeys {
		k := f.echKeys[i]
		out = append(out, directory.ECHKeySummary{
			ID: k.ID, ConfigID: k.ConfigID, PublicName: k.PublicName, KEMID: k.KEMID,
			ConfigListB64: k.ConfigListB64, Status: k.Status, SendAsRetry: k.SendAsRetry,
			CreatedAt: k.CreatedAt, RotatedAt: k.RotatedAt,
		})
	}
	return out, nil
}
func (f *fakeDir) ListActiveECHKeys() ([]directory.ECHKey, error) {
	out := make([]directory.ECHKey, 0, len(f.echKeys))
	for i := range f.echKeys {
		if f.echKeys[i].Status == "active" || f.echKeys[i].Status == "retiring" {
			out = append(out, f.echKeys[i])
		}
	}
	return out, nil
}
func (f *fakeDir) RotateECHKey(k directory.ECHKey) (int64, error) {
	for i := range f.echKeys {
		if f.echKeys[i].Status == "active" {
			f.echKeys[i].Status = "retiring"
			f.echKeys[i].SendAsRetry = false
		}
	}
	f.echSeq++
	k.ID = f.echSeq
	k.Status = "active"
	k.SendAsRetry = true
	f.echKeys = append([]directory.ECHKey{k}, f.echKeys...)
	return k.ID, nil
}
func (f *fakeDir) DeleteECHKey(id int64) (bool, error) {
	for i := range f.echKeys {
		if f.echKeys[i].ID == id {
			f.echKeys = append(f.echKeys[:i], f.echKeys[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeDir) RecordBrowserSecurityReport(r directory.BrowserSecurityReport) error {
	f.browserReports = append(f.browserReports, r)
	return nil
}
func (f *fakeDir) ListBrowserSecurityReports(filter directory.BrowserSecurityReportFilter) ([]directory.BrowserSecurityReport, error) {
	out := make([]directory.BrowserSecurityReport, 0, len(f.browserReports))
	for i := len(f.browserReports) - 1; i >= 0; i-- {
		r := f.browserReports[i]
		if filter.Kind != "" && r.Kind != filter.Kind {
			continue
		}
		if filter.Host != "" && r.Host != filter.Host {
			continue
		}
		out = append(out, r)
		if filter.Limit > 0 && len(out) >= filter.Limit {
			break
		}
	}
	return out, nil
}
func (f *fakeDir) PruneBrowserSecurityReports(cutoffMs int64) (int64, error) {
	var kept []directory.BrowserSecurityReport
	var del int64
	for i := range f.browserReports {
		if f.browserReports[i].CreatedAt < cutoffMs {
			del++
			continue
		}
		kept = append(kept, f.browserReports[i])
	}
	f.browserReports = kept
	return del, nil
}
func (f *fakeDir) SummarizeBrowserSecurityReports(sinceMs int64) (directory.BrowserSecurityReportSummary, error) {
	sum := directory.BrowserSecurityReportSummary{ByHost: map[string]int64{}, SinceMs: sinceMs}
	for i := range f.browserReports {
		r := f.browserReports[i]
		if r.CreatedAt < sinceMs {
			continue
		}
		sum.Total++
		switch r.Kind {
		case "csp":
			sum.CSPCount++
		case "nel":
			sum.NELCount++
		}
		sum.ByHost[r.Host]++
	}
	return sum, nil
}
func (f *fakeDir) TriggerACMEReconcile() (int64, error) {
	if err := f.readErrs["TriggerACMEReconcile"]; err != nil {
		return 0, err
	}
	now := time.Now().UnixMilli()
	if f.tlsSettings == nil {
		f.tlsSettings = &directory.TLSSettings{Mode: "manual", ACMEChallenge: directory.ACMEChallengeTLSALPN01, SMIMECipher: directory.SMIMECipherAES256GCM}
	}
	f.tlsSettings.ACMEReconcileRequestedAt = now
	return now, nil
}
func (f *fakeDir) ListACMEDNSProviders() ([]directory.ACMEDNSProvider, error) {
	if err := f.readErrs["ListACMEDNSProviders"]; err != nil {
		return nil, err
	}
	var out []directory.ACMEDNSProvider
	for _, p := range f.acmeDNSProviders {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
func (f *fakeDir) GetACMEDNSProvider(id int64) (directory.ACMEDNSProvider, bool, error) {
	p, ok := f.acmeDNSProviders[id]
	return p, ok, nil
}
func (f *fakeDir) GetACMEDNSProviderByName(name string) (directory.ACMEDNSProvider, bool, error) {
	for _, p := range f.acmeDNSProviders {
		if strings.EqualFold(p.Name, name) {
			return p, true, nil
		}
	}
	return directory.ACMEDNSProvider{}, false, nil
}
func (f *fakeDir) CreateACMEDNSProvider(p directory.ACMEDNSProvider) (int64, error) {
	if f.acmeDNSProviders == nil {
		f.acmeDNSProviders = map[int64]directory.ACMEDNSProvider{}
	}
	if p.Name == "" {
		return 0, errors.New("directory: name required")
	}
	f.acmeDNSProviderSeq++
	p.ID = f.acmeDNSProviderSeq
	p.CredentialsSet = len(p.Credentials) > 0
	if p.TTLSeconds == 0 {
		p.TTLSeconds = 120
	}
	if p.IsDefault {
		for k, cur := range f.acmeDNSProviders {
			cur.IsDefault = false
			f.acmeDNSProviders[k] = cur
		}
	}
	f.acmeDNSProviders[p.ID] = p
	return p.ID, nil
}
func (f *fakeDir) UpdateACMEDNSProvider(p directory.ACMEDNSProvider, clearCredentials bool) (bool, error) {
	cur, ok := f.acmeDNSProviders[p.ID]
	if !ok {
		return false, nil
	}
	if clearCredentials {
		p.Credentials = nil
	} else if len(p.Credentials) == 0 {
		p.Credentials = cur.Credentials
	}
	p.CredentialsSet = len(p.Credentials) > 0
	f.acmeDNSProviders[p.ID] = p
	return true, nil
}
func (f *fakeDir) DeleteACMEDNSProvider(id int64) (bool, error) {
	if _, ok := f.acmeDNSProviders[id]; !ok {
		return false, nil
	}
	delete(f.acmeDNSProviders, id)
	return true, nil
}
func (f *fakeDir) RecordACMEDNSProviderTest(id int64, ok bool, testErr string) error {
	p, found := f.acmeDNSProviders[id]
	if !found {
		return nil
	}
	p.LastTestAt = time.Now().UnixMilli()
	p.LastTestOK = ok
	p.LastTestError = testErr
	f.acmeDNSProviders[id] = p
	return nil
}
func (f *fakeDir) SetDomainACMEDNS(domainID int64, providerID *int64, wildcard *bool) (bool, error) {
	for i := range f.domains {
		if f.domains[i].ID == domainID {
			f.domains[i].ACMEDNSProviderID = providerID
			f.domains[i].ACMEWildcard = wildcard
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeDir) ResolveACMEDNSProviderForName(name string) (directory.ACMEDNSProvider, bool, error) {
	low := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "*."))
	for i := range f.domains {
		dom := f.domains[i]
		if dom.ACMEDNSProviderID != nil && (low == strings.ToLower(dom.Name) || strings.HasSuffix(low, "."+strings.ToLower(dom.Name))) {
			if p, ok := f.acmeDNSProviders[*dom.ACMEDNSProviderID]; ok && p.Enabled {
				return p, true, nil
			}
		}
	}
	for _, p := range f.acmeDNSProviders {
		if p.Enabled && p.IsDefault {
			return p, true, nil
		}
	}
	return directory.ACMEDNSProvider{}, false, nil
}
func (f *fakeDir) GetMTASTSSettings() (directory.MTASTSSettings, bool, error) {
	if err := f.readErrs["GetMTASTSSettings"]; err != nil {
		return directory.MTASTSSettings{}, false, err
	}
	if f.mtastsSettings == nil {
		return directory.MTASTSSettings{Enabled: false, Mode: "testing", MaxAge: directory.MTASTSDefaultMaxAge}, false, nil
	}
	return *f.mtastsSettings, true, nil
}
func (f *fakeDir) SetMTASTSSettings(s directory.MTASTSSettings) error {
	f.mtastsSettings = &s
	return nil
}
func (f *fakeDir) GetUserSpamThreshold(string) (*int, error) {
	return f.userSpamThreshold, f.readErrs["GetUserSpamThreshold"]
}
func (f *fakeDir) GetDomainSpamThreshold(string) (*int, error) {
	return f.domainSpamThreshold, f.readErrs["GetDomainSpamThreshold"]
}
func (f *fakeDir) SetUserSpamThreshold(_ string, th *int) error {
	f.userSpamThreshold, f.userSpamThresholdSet = th, true
	return nil
}
func (f *fakeDir) SetDomainSpamThreshold(_ string, th *int) error {
	f.domainSpamThreshold, f.domainSpamThresholdSet = th, true
	return nil
}
func (f *fakeDir) GetDomainBranding(string) (directory.DomainBranding, bool, error) {
	return f.branding, !f.branding.Empty(), f.readErrs["GetDomainBranding"]
}
func (f *fakeDir) SetDomainBranding(_ string, b directory.DomainBranding) error {
	f.branding, f.brandingSet = b, true
	return nil
}
func (f *fakeDir) GetDomainBrandingState(string) (directory.BrandingThemeState, error) {
	if err := f.readErrs["GetDomainBrandingState"]; err != nil {
		return directory.BrandingThemeState{}, err
	}
	target := f.branding
	if f.brandingDraftSet {
		target = directory.MergeBranding(f.brandingDraft, f.branding)
	}
	return directory.BrandingThemeState{
		Published:   f.branding,
		Draft:       f.brandingDraft,
		Previous:    f.brandingPrev,
		HasDraft:    f.brandingDraftSet && !f.brandingDraft.Empty(),
		HasPrevious: f.brandingPrevSet && !f.brandingPrev.Empty(),
		PublishedAt: f.brandingPubAt,
		Contrast:    directory.ComputeBrandingContrast(target),
	}, nil
}
func (f *fakeDir) SetDomainBrandingDraft(_ string, b directory.DomainBranding) error {
	if err := b.Validate(); err != nil {
		return err
	}
	f.brandingDraft, f.brandingDraftSet = b, !b.Empty()
	return nil
}
func (f *fakeDir) DiscardDomainBrandingDraft(string) error {
	f.brandingDraft, f.brandingDraftSet = directory.DomainBranding{}, false
	return nil
}
func (f *fakeDir) PublishDomainBranding(string) error {
	if !f.brandingDraftSet || f.brandingDraft.Empty() {
		return directory.ErrNoBrandingDraft
	}
	f.brandingPrev, f.brandingPrevSet = f.branding, !f.branding.Empty()
	f.branding, f.brandingSet = f.brandingDraft, true
	f.brandingDraft, f.brandingDraftSet = directory.DomainBranding{}, false
	f.brandingPubAt = 1700000000
	return nil
}
func (f *fakeDir) RollbackDomainBranding(string) (bool, error) {
	if !f.brandingPrevSet || f.brandingPrev.Empty() {
		return false, nil
	}
	f.branding, f.brandingPrev = f.brandingPrev, f.branding
	f.brandingSet, f.brandingPrevSet = !f.branding.Empty(), !f.brandingPrev.Empty()
	f.brandingPubAt = 1700000100
	return true, nil
}

func (f *fakeDir) GetOrgBranding(orgID int64) (directory.DomainBranding, bool, error) {
	if err := f.readErrs["GetOrgBranding"]; err != nil {
		return directory.DomainBranding{}, false, err
	}
	if f.orgBranding == nil {
		return directory.DomainBranding{}, false, nil
	}
	b, ok := f.orgBranding[orgID]
	return b, ok && !b.Empty(), nil
}

func (f *fakeDir) SetOrgBranding(orgID int64, b directory.DomainBranding) (bool, error) {
	if err := b.Validate(); err != nil {
		return false, err
	}
	if f.orgBranding == nil {
		f.orgBranding = map[int64]directory.DomainBranding{}
	}
	f.orgBranding[orgID] = b
	return true, nil
}

func (f *fakeDir) GetOrgBrandingState(orgID int64) (directory.BrandingThemeState, error) {
	if err := f.readErrs["GetOrgBrandingState"]; err != nil {
		return directory.BrandingThemeState{}, err
	}
	pub := f.orgBranding[orgID]
	draft := f.orgBrandingDraft[orgID]
	prev := f.orgBrandingPrev[orgID]
	target := pub
	if !draft.Empty() {
		target = directory.MergeBranding(draft, pub)
	}
	return directory.BrandingThemeState{
		Published:   pub,
		Draft:       draft,
		Previous:    prev,
		HasDraft:    !draft.Empty(),
		HasPrevious: !prev.Empty(),
		PublishedAt: f.orgBrandingPubAt[orgID],
		Contrast:    directory.ComputeBrandingContrast(target),
	}, nil
}

func (f *fakeDir) SetOrgBrandingDraft(orgID int64, b directory.DomainBranding) (bool, error) {
	if err := b.Validate(); err != nil {
		return false, err
	}
	if f.orgBrandingDraft == nil {
		f.orgBrandingDraft = map[int64]directory.DomainBranding{}
	}
	f.orgBrandingDraft[orgID] = b
	return true, nil
}

func (f *fakeDir) DiscardOrgBrandingDraft(orgID int64) (bool, error) {
	delete(f.orgBrandingDraft, orgID)
	return true, nil
}

func (f *fakeDir) PublishOrgBranding(orgID int64) (bool, error) {
	draft, ok := f.orgBrandingDraft[orgID]
	if !ok || draft.Empty() {
		return true, directory.ErrNoBrandingDraft
	}
	if f.orgBranding == nil {
		f.orgBranding = map[int64]directory.DomainBranding{}
	}
	if f.orgBrandingPrev == nil {
		f.orgBrandingPrev = map[int64]directory.DomainBranding{}
	}
	if f.orgBrandingPubAt == nil {
		f.orgBrandingPubAt = map[int64]int64{}
	}
	f.orgBrandingPrev[orgID] = f.orgBranding[orgID]
	f.orgBranding[orgID] = draft
	delete(f.orgBrandingDraft, orgID)
	f.orgBrandingPubAt[orgID] = 1700000000
	return true, nil
}

func (f *fakeDir) RollbackOrgBranding(orgID int64) (bool, error) {
	prev, ok := f.orgBrandingPrev[orgID]
	if !ok || prev.Empty() {
		return false, nil
	}
	f.orgBrandingPrev[orgID] = f.orgBranding[orgID]
	f.orgBranding[orgID] = prev
	if f.orgBrandingPubAt == nil {
		f.orgBrandingPubAt = map[int64]int64{}
	}
	f.orgBrandingPubAt[orgID] = 1700000100
	return true, nil
}

func (f *fakeDir) GetEffectiveDomainBranding(_ string) (directory.DomainBranding, bool, error) {
	if f.brandingSet {
		return f.branding, !f.branding.Empty(), nil
	}
	return directory.DomainBranding{}, false, nil
}

func fakeAssetKey(scope string, id int64, kind string) string {
	return scope + ":" + strconv.FormatInt(id, 10) + ":" + kind
}

func (f *fakeDir) UpsertBrandingAsset(scopeType string, scopeID int64, kind string, data []byte) (directory.BrandingAsset, error) {
	ct, err := directory.ValidateBrandingAssetPayload(kind, data)
	if err != nil {
		return directory.BrandingAsset{}, err
	}
	if f.brandingAssets == nil {
		f.brandingAssets = map[string]directory.BrandingAsset{}
	}
	a := directory.BrandingAsset{
		ScopeType: scopeType, ScopeID: scopeID, Kind: kind,
		ContentType: ct, Data: data, SHA256: "0123456789abcdef0123456789abcdef", SizeBytes: len(data),
		URL: directory.BrandingAssetURL(scopeType, scopeID, kind, "0123456789abcdef"),
	}
	f.brandingAssets[fakeAssetKey(scopeType, scopeID, kind)] = a
	return a, nil
}

func (f *fakeDir) GetBrandingAsset(scopeType string, scopeID int64, kind string) (directory.BrandingAsset, bool, error) {
	a, ok := f.brandingAssets[fakeAssetKey(scopeType, scopeID, kind)]
	return a, ok, nil
}

func (f *fakeDir) ListBrandingAssets(scopeType string, scopeID int64) ([]directory.BrandingAsset, error) {
	out := []directory.BrandingAsset{}
	prefix := scopeType + ":" + strconv.FormatInt(scopeID, 10) + ":"
	for k, v := range f.brandingAssets {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	return out, nil
}

func (f *fakeDir) DeleteBrandingAsset(scopeType string, scopeID int64, kind string) (bool, error) {
	key := fakeAssetKey(scopeType, scopeID, kind)
	if _, ok := f.brandingAssets[key]; !ok {
		return false, nil
	}
	delete(f.brandingAssets, key)
	return true, nil
}

func fakeTplKey(scope string, id int64, kind, lang string) string {
	norm, ok := directory.NormalizeSystemTemplateLang(lang)
	if !ok {
		norm = strings.ToLower(strings.TrimSpace(lang))
	}
	return scope + ":" + strconv.FormatInt(id, 10) + ":" + kind + ":" + norm
}

func (f *fakeDir) UpsertSystemEmailTemplate(tpl directory.SystemEmailTemplate) (directory.SystemEmailTemplate, error) {
	norm, ok := directory.NormalizeSystemTemplateLang(tpl.Lang)
	if !ok {
		return directory.SystemEmailTemplate{}, directory.ErrInvalidSystemEmailTemplate
	}
	tpl.Lang = norm
	if err := tpl.Validate(); err != nil {
		return directory.SystemEmailTemplate{}, err
	}
	if f.systemEmailTemplates == nil {
		f.systemEmailTemplates = map[string]directory.SystemEmailTemplate{}
	}
	f.systemEmailTemplates[fakeTplKey(tpl.ScopeType, tpl.ScopeID, tpl.Kind, tpl.Lang)] = tpl
	return tpl, nil
}

func (f *fakeDir) GetSystemEmailTemplate(scopeType string, scopeID int64, kind, lang string) (directory.SystemEmailTemplate, bool, error) {
	t, ok := f.systemEmailTemplates[fakeTplKey(scopeType, scopeID, kind, lang)]
	return t, ok, nil
}

func matchesFakeTpl(t directory.SystemEmailTemplate, scopeType string, scopeID int64, kind, lang string) (bool, bool) {
	if scopeType != "" && t.ScopeType != scopeType {
		return false, true
	}
	if scopeID > 0 && t.ScopeID != scopeID {
		return false, true
	}
	if kind != "" && t.Kind != kind {
		return false, true
	}
	if strings.TrimSpace(lang) != "" {
		norm, ok := directory.NormalizeSystemTemplateLang(lang)
		if !ok {
			return false, false
		}
		if t.Lang != norm {
			return false, true
		}
	}
	return true, true
}

func (f *fakeDir) ListSystemEmailTemplates(scopeType string, scopeID int64, kind, lang string) ([]directory.SystemEmailTemplate, error) {
	out := []directory.SystemEmailTemplate{}
	for _, t := range f.systemEmailTemplates {
		hit, ok := matchesFakeTpl(t, scopeType, scopeID, kind, lang)
		if !ok {
			return nil, directory.ErrInvalidSystemEmailTemplate
		}
		if hit {
			out = append(out, t)
		}
	}
	return out, nil
}

func (f *fakeDir) DeleteSystemEmailTemplate(scopeType string, scopeID int64, kind, lang string) (bool, error) {
	norm, ok := directory.NormalizeSystemTemplateLang(lang)
	if !ok {
		return false, directory.ErrInvalidSystemEmailTemplate
	}
	key := fakeTplKey(scopeType, scopeID, kind, norm)
	if _, exists := f.systemEmailTemplates[key]; !exists {
		return false, nil
	}
	delete(f.systemEmailTemplates, key)
	return true, nil
}

func (f *fakeDir) ResolveSystemEmailTemplate(_, kind, lang string) (directory.SystemEmailTemplate, bool, error) {
	if lang != "" {
		if t, ok := f.systemEmailTemplates[fakeTplKey(directory.BrandingScopeGlobal, 0, kind, lang)]; ok {
			return t, true, nil
		}
	}
	t, ok := f.systemEmailTemplates[fakeTplKey(directory.BrandingScopeGlobal, 0, kind, "")]
	return t, ok, nil
}

func (f *fakeDir) GetSystemEmailSettings() (directory.SystemEmailSettings, bool, error) {
	if err := f.readErrs["GetSystemEmailSettings"]; err != nil {
		return directory.SystemEmailSettings{}, false, err
	}
	if !f.systemEmailSetFound {
		return directory.DefaultSystemEmailSettings(), false, nil
	}
	return f.systemEmailSettings, true, nil
}

func (f *fakeDir) SetSystemEmailSettings(s directory.SystemEmailSettings) error {
	if err := directory.ValidateSystemEmailSettings(s); err != nil {
		return err
	}
	norm, err := directory.NormalizeQuotaWarnThresholds(s.QuotaWarnThresholds, s.QuotaWarnThresholdPct)
	if err != nil {
		return err
	}
	s.QuotaWarnThresholds = norm
	s.QuotaWarnThresholdPct = norm[0]
	if s.QuotaWarnAdminThresholdPct == 0 {
		s.QuotaWarnAdminThresholdPct = 95
	}
	f.systemEmailSettings = s
	f.systemEmailSetFound = true
	return nil
}

func fakeQuotaPolicyKey(scopeType string, scopeID int64) string {
	return scopeType + ":" + strconv.FormatInt(scopeID, 10)
}

func (f *fakeDir) UpsertQuotaWarningPolicy(p directory.QuotaWarningPolicy) (directory.QuotaWarningPolicy, error) {
	if p.CooldownHours == 0 {
		p.CooldownHours = 24
	}
	if p.AdminThresholdPct == 0 {
		p.AdminThresholdPct = 95
	}
	if err := directory.ValidateQuotaWarningPolicy(p); err != nil {
		return directory.QuotaWarningPolicy{}, err
	}
	norm, err := directory.NormalizeQuotaWarnThresholds(p.Thresholds, 0)
	if err != nil {
		return directory.QuotaWarningPolicy{}, err
	}
	p.Thresholds = norm
	if f.quotaWarningPolicies == nil {
		f.quotaWarningPolicies = map[string]directory.QuotaWarningPolicy{}
	}
	p.UpdatedAt = time.Now().Unix()
	f.quotaWarningPolicies[fakeQuotaPolicyKey(p.ScopeType, p.ScopeID)] = p
	return p, nil
}

func (f *fakeDir) GetQuotaWarningPolicy(scopeType string, scopeID int64) (directory.QuotaWarningPolicy, bool, error) {
	p, ok := f.quotaWarningPolicies[fakeQuotaPolicyKey(scopeType, scopeID)]
	return p, ok, nil
}

func (f *fakeDir) ListQuotaWarningPolicies(scopeType string, scopeID int64) ([]directory.QuotaWarningPolicy, error) {
	var out []directory.QuotaWarningPolicy
	for _, p := range f.quotaWarningPolicies {
		if scopeType != "" && p.ScopeType != scopeType {
			continue
		}
		if scopeID > 0 && p.ScopeID != scopeID {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ScopeType != out[j].ScopeType {
			return out[i].ScopeType < out[j].ScopeType
		}
		return out[i].ScopeID < out[j].ScopeID
	})
	return out, nil
}

func (f *fakeDir) DeleteQuotaWarningPolicy(scopeType string, scopeID int64) (bool, error) {
	k := fakeQuotaPolicyKey(scopeType, scopeID)
	if _, ok := f.quotaWarningPolicies[k]; !ok {
		return false, nil
	}
	delete(f.quotaWarningPolicies, k)
	return true, nil
}

func (f *fakeDir) ResolveQuotaWarningPolicy(domain string) (directory.EffectiveQuotaWarningPolicy, error) {
	for _, dom := range f.domains {
		if strings.EqualFold(dom.Name, domain) {
			if p, ok := f.quotaWarningPolicies[fakeQuotaPolicyKey(directory.BrandingScopeDomain, dom.ID)]; ok {
				return directory.EffectiveQuotaWarningPolicy{
					ScopeType: p.ScopeType, ScopeID: p.ScopeID, Enabled: p.Enabled,
					Thresholds: append([]int(nil), p.Thresholds...), CooldownHours: p.CooldownHours,
					NotifyAdmin: p.NotifyAdmin, AdminThresholdPct: p.AdminThresholdPct, AdminEmail: p.AdminEmail,
				}, nil
			}
			if dom.OrgID > 0 {
				if p, ok := f.quotaWarningPolicies[fakeQuotaPolicyKey(directory.BrandingScopeOrg, dom.OrgID)]; ok {
					return directory.EffectiveQuotaWarningPolicy{
						ScopeType: p.ScopeType, ScopeID: p.ScopeID, Enabled: p.Enabled,
						Thresholds: append([]int(nil), p.Thresholds...), CooldownHours: p.CooldownHours,
						NotifyAdmin: p.NotifyAdmin, AdminThresholdPct: p.AdminThresholdPct, AdminEmail: p.AdminEmail,
					}, nil
				}
			}
		}
	}
	sys, _, err := f.GetSystemEmailSettings()
	if err != nil {
		return directory.EffectiveQuotaWarningPolicy{}, err
	}
	return directory.EffectiveQuotaWarningPolicy{
		ScopeType: directory.BrandingScopeGlobal, Enabled: sys.QuotaWarnEnabled,
		Thresholds: append([]int(nil), sys.QuotaWarnThresholds...), CooldownHours: sys.QuotaWarnCooldownHours,
		NotifyAdmin: sys.QuotaWarnNotifyAdmin, AdminThresholdPct: sys.QuotaWarnAdminThresholdPct, AdminEmail: sys.QuotaWarnAdminEmail,
	}, nil
}

func (f *fakeDir) GetQuotaWarningState(userEmail string) (directory.QuotaWarningState, bool, error) {
	st, ok := f.quotaWarningStates[strings.ToLower(strings.TrimSpace(userEmail))]
	return st, ok, nil
}

func (f *fakeDir) RecordQuotaWarningTierSent(userEmail, domainName string, usedBytes, limitBytes int64, pct, thresholdPct int, adminNotified bool, at time.Time) error {
	if f.quotaWarningStates == nil {
		f.quotaWarningStates = map[string]directory.QuotaWarningState{}
	}
	em := strings.ToLower(strings.TrimSpace(userEmail))
	cur := f.quotaWarningStates[em]
	cur.UserEmail = em
	cur.DomainName = domainName
	cur.LastWarnedAt = at.Unix()
	cur.LastUsedBytes = usedBytes
	cur.LastLimitBytes = limitBytes
	cur.LastPercent = pct
	cur.LastThresholdPct = thresholdPct
	if adminNotified {
		cur.LastAdminWarnedAt = at.Unix()
		cur.LastAdminThresholdPct = thresholdPct
	}
	cur.WarnCount++
	cur.UpdatedAt = at.Unix()
	f.quotaWarningStates[em] = cur
	return nil
}

func (f *fakeDir) ClearQuotaWarningState(userEmail string) error {
	delete(f.quotaWarningStates, strings.ToLower(strings.TrimSpace(userEmail)))
	return nil
}

func (f *fakeDir) ListQuotaWarningStates(domainFilter string, minThreshold, limit int) ([]directory.QuotaWarningState, error) {
	var out []directory.QuotaWarningState
	for _, st := range f.quotaWarningStates {
		if domainFilter != "" && !strings.EqualFold(st.DomainName, domainFilter) {
			continue
		}
		if minThreshold > 0 && st.LastThresholdPct < minThreshold {
			continue
		}
		out = append(out, st)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeDir) GetQuotaWarningStats() (directory.QuotaWarningStats, error) {
	st := directory.QuotaWarningStats{ByThreshold: map[int]int{}}
	for _, row := range f.quotaWarningStates {
		st.WarnedCount++
		st.ByThreshold[row.LastThresholdPct]++
		if row.LastThresholdPct >= 95 {
			st.CriticalCount++
		}
	}
	return st, nil
}

func (f *fakeDir) GetStorageAnalyticsSettings() (directory.StorageAnalyticsSettings, bool, error) {
	if err := f.readErrs["GetStorageAnalyticsSettings"]; err != nil {
		return directory.StorageAnalyticsSettings{}, false, err
	}
	if !f.storageAnalyticsSetFound {
		return directory.DefaultStorageAnalyticsSettings(), false, nil
	}
	return f.storageAnalyticsSettings, true, nil
}

func (f *fakeDir) SetStorageAnalyticsSettings(s directory.StorageAnalyticsSettings) error {
	if err := directory.ValidateStorageAnalyticsSettings(s); err != nil {
		return err
	}
	f.storageAnalyticsSettings = s
	f.storageAnalyticsSetFound = true
	return nil
}

func (f *fakeDir) UpsertChargebackRatePlan(p directory.ChargebackRatePlan) error {
	p.Currency = strings.ToUpper(strings.TrimSpace(p.Currency))
	if err := directory.ValidateChargebackRatePlan(p); err != nil {
		return err
	}
	if f.chargebackPlans == nil {
		f.chargebackPlans = map[int64]directory.ChargebackRatePlan{}
	}
	p.UpdatedAt = time.Now().Unix()
	f.chargebackPlans[p.OrgID] = p
	return nil
}

func (f *fakeDir) GetChargebackRatePlan(orgID int64) (directory.ChargebackRatePlan, bool, error) {
	if err := f.readErrs["GetChargebackRatePlan"]; err != nil {
		return directory.ChargebackRatePlan{}, false, err
	}
	p, ok := f.chargebackPlans[orgID]
	return p, ok, nil
}

func (f *fakeDir) ListChargebackRatePlans() ([]directory.ChargebackRatePlan, error) {
	if err := f.readErrs["ListChargebackRatePlans"]; err != nil {
		return nil, err
	}
	out := make([]directory.ChargebackRatePlan, 0, len(f.chargebackPlans))
	for _, p := range f.chargebackPlans {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OrgID < out[j].OrgID })
	return out, nil
}

func (f *fakeDir) DeleteChargebackRatePlan(orgID int64) (bool, error) {
	if _, ok := f.chargebackPlans[orgID]; !ok {
		return false, nil
	}
	delete(f.chargebackPlans, orgID)
	return true, nil
}

func (f *fakeDir) UpsertStorageUsageSnapshot(s directory.StorageUsageSnapshot) error {
	for i := range f.storageSnapshots {
		if f.storageSnapshots[i].SnapshotDate == s.SnapshotDate && f.storageSnapshots[i].UserID == s.UserID {
			f.storageSnapshots[i] = s
			return nil
		}
	}
	f.storageSnapshots = append(f.storageSnapshots, s)
	return nil
}

func (f *fakeDir) ReplaceStorageAttachmentStats(snapshotDate string, userID, domainID, orgID int64, items []directory.StorageAttachmentStat) error {
	kept := make([]directory.StorageAttachmentStat, 0, len(f.storageAttachments))
	for i := range f.storageAttachments {
		if f.storageAttachments[i].SnapshotDate == snapshotDate && f.storageAttachments[i].UserID == userID {
			continue
		}
		kept = append(kept, f.storageAttachments[i])
	}
	for i := range items {
		it := items[i]
		it.SnapshotDate = snapshotDate
		it.UserID = userID
		it.DomainID = domainID
		it.OrgID = orgID
		kept = append(kept, it)
	}
	f.storageAttachments = kept
	return nil
}

func (f *fakeDir) ListStorageUsageSnapshots(sinceDate, untilDate string, orgID, domainID int64) ([]directory.StorageUsageSnapshot, error) {
	if err := f.readErrs["ListStorageUsageSnapshots"]; err != nil {
		return nil, err
	}
	out := []directory.StorageUsageSnapshot{}
	for i := range f.storageSnapshots {
		s := f.storageSnapshots[i]
		if s.SnapshotDate < sinceDate || s.SnapshotDate > untilDate {
			continue
		}
		if orgID > 0 && s.OrgID != orgID {
			continue
		}
		if domainID > 0 && s.DomainID != domainID {
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func (f *fakeDir) ListStorageAttachmentStats(snapshotDate string, orgID, domainID int64) ([]directory.StorageAttachmentStat, error) {
	if err := f.readErrs["ListStorageAttachmentStats"]; err != nil {
		return nil, err
	}
	out := []directory.StorageAttachmentStat{}
	for i := range f.storageAttachments {
		a := f.storageAttachments[i]
		if a.SnapshotDate != snapshotDate {
			continue
		}
		if orgID > 0 && a.OrgID != orgID {
			continue
		}
		if domainID > 0 && a.DomainID != domainID {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func (f *fakeDir) PruneStorageAnalytics(cutoffDate string) (int64, error) {
	var pruned int64
	snaps := make([]directory.StorageUsageSnapshot, 0, len(f.storageSnapshots))
	for i := range f.storageSnapshots {
		if f.storageSnapshots[i].SnapshotDate < cutoffDate {
			pruned++
			continue
		}
		snaps = append(snaps, f.storageSnapshots[i])
	}
	f.storageSnapshots = snaps
	atts := make([]directory.StorageAttachmentStat, 0, len(f.storageAttachments))
	for i := range f.storageAttachments {
		if f.storageAttachments[i].SnapshotDate < cutoffDate {
			pruned++
			continue
		}
		atts = append(atts, f.storageAttachments[i])
	}
	f.storageAttachments = atts
	return pruned, nil
}

func (f *fakeDir) ListStorageUserActivity() ([]directory.StorageUserActivity, error) {
	if err := f.readErrs["ListStorageUserActivity"]; err != nil {
		return nil, err
	}
	return append([]directory.StorageUserActivity(nil), f.storageUserActivity...), nil
}

func (f *fakeDir) ListDomainMailVolume(_, _ int64) ([]directory.DomainMailVolume, error) {
	if err := f.readErrs["ListDomainMailVolume"]; err != nil {
		return nil, err
	}
	return append([]directory.DomainMailVolume(nil), f.storageMailVolume...), nil
}
func (f *fakeDir) GetDomainNameTemplates(string) (string, string, error) {
	return f.senderInt, f.senderExt, f.readErrs["GetDomainNameTemplates"]
}
func (f *fakeDir) SetDomainNameTemplates(_, internal, external string) error {
	f.senderInt, f.senderExt = internal, external
	return nil
}
func (f *fakeDir) GetDefaultSyncPolicy() (easpolicy.Policy, error) {
	return f.defaultSyncPolicy, f.readErrs["GetDefaultSyncPolicy"]
}
func (f *fakeDir) SetDefaultSyncPolicy(p easpolicy.Policy) error {
	f.defaultSyncPolicy = p
	return nil
}
func (f *fakeDir) GetDomainSyncPolicy(string) (easpolicy.Policy, error) {
	return f.domainSyncPolicy, f.readErrs["GetDomainSyncPolicy"]
}
func (f *fakeDir) GetCreateDefaults(scopeID int64) (directory.CreateDefaults, bool, error) {
	cd, ok := f.createDefaults[scopeID]
	return cd, ok, f.readErrs["GetCreateDefaults"]
}
func (f *fakeDir) EffectiveUserDefaults(int64) (directory.ResolvedUserDefaults, error) {
	return f.effectiveUserDefaults, f.readErrs["EffectiveUserDefaults"]
}
func (f *fakeDir) ListHealthTargets() ([]directory.HealthTarget, error) {
	if err := f.readErrs["ListHealthTargets"]; err != nil {
		return nil, err
	}
	return f.healthTargets, nil
}
func (f *fakeDir) AddHealthTarget(t directory.HealthTarget) (int64, error) {
	if t.Name == "" || t.URL == "" {
		return 0, directory.ErrInvalidHealthTarget
	}
	for _, have := range f.healthTargets {
		if have.Name == t.Name {
			return 0, directory.ErrHealthTargetExists
		}
	}
	t.ID = int64(len(f.healthTargets) + 1)
	f.healthTargets = append(f.healthTargets, t)
	return t.ID, nil
}
func (f *fakeDir) DeleteHealthTarget(id int64) (bool, error) {
	for i, t := range f.healthTargets {
		if t.ID == id {
			f.healthTargets = append(f.healthTargets[:i], f.healthTargets[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeDir) GetUserPrefs(login string) (directory.UserPrefs, bool, error) {
	if err := f.readErrs["GetUserPrefs"]; err != nil {
		return directory.UserPrefs{}, false, err
	}
	p, ok := f.uiPrefs[login]
	return p, ok, nil
}
func (f *fakeDir) SetUserPrefs(login string, u directory.UserPrefsUpdate) (bool, error) {
	if !directory.ValidPrefs(u) {
		return false, directory.ErrInvalidPref
	}
	if f.uiPrefs == nil {
		f.uiPrefs = map[string]directory.UserPrefs{}
	}
	p := f.uiPrefs[login]
	if u.Theme != nil {
		p.Theme = *u.Theme
	}
	if u.Lang != nil {
		p.Lang = *u.Lang
	}
	if u.Timezone != nil {
		p.Timezone = *u.Timezone
	}
	if u.HighContrast != nil {
		p.HighContrast = *u.HighContrast
	}
	f.uiPrefs[login] = p
	return true, nil
}
func (f *fakeDir) ListActiveSessions(int64) ([]directory.SessionRecord, error) {
	if err := f.readErrs["ListActiveSessions"]; err != nil {
		return nil, err
	}
	return f.activeSessions, f.activeSessionsErr
}
func (f *fakeDir) SetCreateDefaults(scopeID int64, cd directory.CreateDefaults) error {
	if f.createDefaults == nil {
		f.createDefaults = map[int64]directory.CreateDefaults{}
	}
	f.createDefaults[scopeID] = cd
	f.setCreateDefaultsScope = scopeID
	return nil
}
func (f *fakeDir) DeleteCreateDefaults(scopeID int64) (bool, error) {
	_, ok := f.createDefaults[scopeID]
	delete(f.createDefaults, scopeID)
	f.deletedCreateDefaultsScope = scopeID
	return ok, nil
}
func (f *fakeDir) SetDomainSyncPolicy(domain string, p easpolicy.Policy) (bool, error) {
	f.setDomainSyncPolicyDomain, f.domainSyncPolicy = domain, p
	return !f.domainSyncPolicyMissing, nil
}
func (f *fakeDir) ListFetchmail(mailbox string) ([]directory.FetchmailEntry, error) {
	return f.fetchmail[mailbox], f.readErrs["ListFetchmail"]
}
func (f *fakeDir) CreateFetchmail(e directory.FetchmailEntry) (int64, error) {
	if err := e.Validate(); err != nil {
		return 0, err
	}
	if f.fetchmail == nil {
		f.fetchmail = map[string][]directory.FetchmailEntry{}
	}
	f.nextFMID++
	e.ID = f.nextFMID
	f.fetchmail[e.Mailbox] = append(f.fetchmail[e.Mailbox], e)
	return e.ID, nil
}
func (f *fakeDir) DeleteFetchmail(id int64) (bool, error) {
	for mb, list := range f.fetchmail {
		for i, e := range list {
			if e.ID == id {
				f.fetchmail[mb] = append(list[:i], list[i+1:]...)
				return true, nil
			}
		}
	}
	return false, nil
}
func (f *fakeDir) GetUser(username string) (directory.UserDetail, bool, error) {
	f.gotUser = username
	if err := f.readErrs["GetUser"]; err != nil {
		return directory.UserDetail{}, false, err
	}
	// "GetUser:<address>" fails the read of that one account, so a test can fail a
	// grantee's read while the mailbox owner still reads.
	if err := f.readErrs["GetUser:"+username]; err != nil {
		return directory.UserDetail{}, false, err
	}
	if f.knownUsers != nil {
		u, ok := f.knownUsers[strings.ToLower(strings.TrimSpace(username))]
		return u, ok, nil
	}
	if f.getUserMissing {
		return directory.UserDetail{}, false, nil
	}
	return f.userDetail, true, nil
}
func (f *fakeDir) UpdateUser(username string, u directory.UserUpdate) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	f.updatedUser, f.updateUser = username, u
	return !f.updateMissing, nil
}
func (f *fakeDir) DeleteUser(username string, deleteFiles bool) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	held, err := f.IsMailboxUnderLitigationHold(username, time.Now())
	if err != nil {
		return false, err
	}
	if held {
		return false, directory.ErrLitigationHoldActive
	}
	f.deletedUser, f.deleteFiles = username, deleteFiles
	return !f.deleteMissing, nil
}
func (f *fakeDir) ListAltnames(string) ([]string, error) {
	return f.altnames, f.readErrs["ListAltnames"]
}
func (f *fakeDir) SetAltnames(username string, altnames []string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	f.setAltnamesUser, f.setAltnames = username, altnames
	return !f.altnamesMissing, nil
}
func (f *fakeDir) ListAliasesFor(string) ([]string, error) {
	return f.userAliases, f.readErrs["ListAliasesFor"]
}
func (f *fakeDir) SetAliasesFor(username string, aliases []string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	f.setAliasesUser, f.setAliases = username, aliases
	return !f.aliasesMissing, nil
}
func (f *fakeDir) GetDomainCatchAll(domain string) (string, bool, error) {
	addr, ok := f.catchAll[domain]
	return addr, ok, f.readErrs["GetDomainCatchAll"]
}
func (f *fakeDir) Resolve(address string) (string, bool) {
	if f.resolvable[address] {
		return "/data/" + address, true
	}
	return "", false
}
func (f *fakeDir) SetDomainCatchAll(domain, address string) error {
	if f.catchAll == nil {
		f.catchAll = map[string]string{}
	}
	if address == "" {
		delete(f.catchAll, domain)
		return nil
	}
	f.catchAll[domain] = address
	return nil
}
func (f *fakeDir) SyncAliasesFor(username string, aliases []string) ([]string, bool, error) {
	f.setAliasesUser, f.setAliases = username, aliases
	return nil, !f.aliasesMissing, nil
}
func (f *fakeDir) GetForward(string) (directory.ForwardInfo, bool, error) {
	return f.forward, f.forwardSet, f.readErrs["GetForward"]
}
func (f *fakeDir) SetForward(username string, forwardType int, destination string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	f.setForwardUser, f.setForwardType, f.setForwardDest = username, forwardType, destination
	return !f.forwardMissing, nil
}
func (f *fakeDir) ListMLists() ([]directory.MListInfo, error) {
	if err := f.readErrs["ListMLists"]; err != nil {
		return nil, err
	}
	return f.mlists, nil
}
func (f *fakeDir) CreateMList(listname string, listType, listPriv int) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	f.createdMList, f.createdMListType, f.createdMListPriv = listname, listType, listPriv
	return 1, nil
}
func (f *fakeDir) DeleteMList(listname string) (bool, error) {
	f.deletedMList = listname
	return !f.deleteMListMissing, nil
}
func (f *fakeDir) ListMembers(string) ([]string, error) {
	return f.mlistMembers, f.readErrs["ListMembers"]
}
func (f *fakeDir) SetMembers(listname string, members []string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	f.setMembersUser, f.setMembers = listname, members
	return !f.mlistMissing, nil
}
func (f *fakeDir) ListSpecifieds(string) ([]string, error) {
	return f.mlistSpecifieds, f.readErrs["ListSpecifieds"]
}
func (f *fakeDir) SetSpecifieds(listname string, senders []string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	f.setSpecifiedsUser, f.setSpecifieds = listname, senders
	return !f.mlistMissing, nil
}
func (f *fakeDir) SetMListOwner(listname, owner string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	f.setOwnerUser, f.setOwner = listname, owner
	return !f.mlistMissing, nil
}
func (f *fakeDir) SetMListMailTip(listname, tip string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	if f.mlistMissing {
		return false, nil
	}
	for i := range f.mlists {
		if strings.EqualFold(f.mlists[i].Listname, listname) {
			f.mlists[i].CustomMailTip = tip
		}
	}
	return true, nil
}
func (f *fakeDir) SetMListModeration(listname string, enabled bool, moderators []string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	if f.mlistMissing {
		return false, nil
	}
	for i := range f.mlists {
		if strings.EqualFold(f.mlists[i].Listname, listname) {
			f.mlists[i].ModerationEnabled = enabled
			f.mlists[i].Moderators = moderators
		}
	}
	return true, nil
}
func (f *fakeDir) ListContacts() ([]directory.ContactInfo, error) {
	if err := f.readErrs["ListContacts"]; err != nil {
		return nil, err
	}
	return f.contacts, nil
}
func (f *fakeDir) ListUsersInDomain(domainID int64) ([]directory.UserInfo, error) {
	var out []directory.UserInfo
	for _, u := range f.users {
		if u.DomainID == domainID {
			out = append(out, u)
		}
	}
	return out, f.readErrs["ListUsersInDomain"]
}
func (f *fakeDir) ListContactsInDomain(id int64) ([]directory.ContactInfo, error) {
	f.contactsDomainID = id
	return f.contacts, f.readErrs["ListContactsInDomain"]
}
func (f *fakeDir) ListMListsInDomain(id int64) ([]directory.MListInfo, error) {
	f.mlistsDomainID = id
	return f.mlists, f.readErrs["ListMListsInDomain"]
}
func (f *fakeDir) CreateContact(email, displayName, domain string) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	f.createdContact, f.createdContactName, f.createdContactDomain = email, displayName, domain
	return 1, nil
}
func (f *fakeDir) UpdateContact(email, displayName string) (bool, error) {
	f.updatedContact, f.updatedContactName = email, displayName
	return !f.updateContactMissing, nil
}
func (f *fakeDir) DeleteContact(email string) (bool, error) {
	f.deletedContact = email
	return !f.deleteContactMissing, nil
}
func (f *fakeDir) ListAllRooms() ([]directory.GALEntry, error) {
	if err := f.readErrs["ListAllRooms"]; err != nil {
		return nil, err
	}
	return f.rooms, nil
}
func (f *fakeDir) CreateRoom(email, displayName, maildir string, capacity int, equipment bool) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	f.createdRoom, f.createdRoomName, f.createdRoomCap, f.createdRoomEquip = email, displayName, capacity, equipment
	return 1, nil
}
func (f *fakeDir) GetUserProperties(string) (map[uint32]string, error) {
	return f.userProps, f.readErrs["GetUserProperties"]
}
func (f *fakeDir) SetUserProperties(username string, props map[uint32]string) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	f.setPropsUser, f.setProps = username, props
	return !f.setPropsMissing, nil
}
func (f *fakeDir) Maildirs() ([]string, error) { return f.maildirs, nil }

func (f *fakeDir) ListTransportRules() ([]directory.TransportRule, error) {
	if err := f.readErrs["ListTransportRules"]; err != nil {
		return nil, err
	}
	return append([]directory.TransportRule(nil), f.transportRules...), nil
}

func (f *fakeDir) ListTransportRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]directory.TransportRule, error) {
	if err := f.readErrs["ListTransportRules"]; err != nil {
		return nil, err
	}
	if all {
		return append([]directory.TransportRule(nil), f.transportRules...), nil
	}
	var out []directory.TransportRule
	for i := range f.transportRules {
		r := f.transportRules[i]
		if (r.ScopeType == directory.RuleScopeOrg && slices.Contains(orgIDs, r.ScopeID)) ||
			(r.ScopeType == directory.RuleScopeDomain && slices.Contains(domainIDs, r.ScopeID)) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeDir) GetTransportRule(id int64) (directory.TransportRule, bool, error) {
	if err := f.readErrs["GetTransportRule"]; err != nil {
		return directory.TransportRule{}, false, err
	}
	for i := range f.transportRules {
		if f.transportRules[i].ID == id {
			return f.transportRules[i], true, nil
		}
	}
	return directory.TransportRule{}, false, nil
}

func (f *fakeDir) CreateTransportRule(r directory.TransportRule) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	r = directory.NormalizeTransportRule(r)
	if err := directory.ValidateTransportRule(r); err != nil {
		return 0, err
	}
	f.nextTransportRuleID++
	r.ID = f.nextTransportRuleID
	f.transportRules = append(f.transportRules, r)
	return r.ID, nil
}

func (f *fakeDir) UpdateTransportRule(r directory.TransportRule) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	r = directory.NormalizeTransportRule(r)
	if err := directory.ValidateTransportRule(r); err != nil {
		return false, err
	}
	for i := range f.transportRules {
		if f.transportRules[i].ID == r.ID {
			r.CreatedAt = f.transportRules[i].CreatedAt
			f.transportRules[i] = r
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DeleteTransportRule(id int64) (bool, error) {
	for i := range f.transportRules {
		if f.transportRules[i].ID == id {
			f.transportRules = append(f.transportRules[:i], f.transportRules[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) OrgDomainIDs(orgID int64) ([]int64, error) {
	if err := f.readErrs["OrgDomainIDs"]; err != nil {
		return nil, err
	}
	var out []int64
	for i := range f.domains {
		if f.domains[i].OrgID == orgID {
			out = append(out, f.domains[i].ID)
		}
	}
	return out, nil
}

func (f *fakeDir) ListModeration(status string, all bool, orgIDs, domainIDs []int64, limit int) ([]directory.ModerationRecord, error) {
	if err := f.readErrs["ListModeration"]; err != nil {
		return nil, err
	}
	var out []directory.ModerationRecord
	for i := range f.moderationItems {
		rec := f.moderationItems[i]
		if status != "" && !strings.EqualFold(rec.Status, status) {
			continue
		}
		if !all && !slices.Contains(orgIDs, rec.OrgID) && !slices.Contains(domainIDs, rec.DomainID) {
			continue
		}
		out = append(out, rec)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) GetModeration(id int64) (directory.ModerationRecord, bool, error) {
	if err := f.readErrs["GetModeration"]; err != nil {
		return directory.ModerationRecord{}, false, err
	}
	for i := range f.moderationItems {
		if f.moderationItems[i].ID == id {
			return f.moderationItems[i], true, nil
		}
	}
	return directory.ModerationRecord{}, false, nil
}

func (f *fakeDir) GetModerationSettings() (directory.ModerationSettings, bool, error) {
	if err := f.readErrs["GetModerationSettings"]; err != nil {
		return directory.ModerationSettings{}, false, err
	}
	if !f.moderationSettingsFound && f.moderationSettings.DefaultExpireHours == 0 {
		return directory.ModerationSettings{DefaultExpireHours: 48}, true, nil
	}
	return f.moderationSettings, true, nil
}

func (f *fakeDir) SetModerationSettings(s directory.ModerationSettings) error {
	if s.DefaultExpireHours < 0 || s.DefaultExpireHours > 8760 {
		return errors.New("invalid default_expire_hours")
	}
	f.moderationSettings = s
	f.moderationSettingsFound = true
	return nil
}

func (f *fakeDir) ListJournalRules() ([]directory.JournalRule, error) {
	if err := f.readErrs["ListJournalRules"]; err != nil {
		return nil, err
	}
	return append([]directory.JournalRule(nil), f.journalRules...), nil
}

func (f *fakeDir) ListJournalRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]directory.JournalRule, error) {
	if err := f.readErrs["ListJournalRules"]; err != nil {
		return nil, err
	}
	if all {
		return append([]directory.JournalRule(nil), f.journalRules...), nil
	}
	var out []directory.JournalRule
	for i := range f.journalRules {
		r := f.journalRules[i]
		if (r.ScopeType == directory.RuleScopeOrg && slices.Contains(orgIDs, r.ScopeID)) ||
			(r.ScopeType == directory.RuleScopeDomain && slices.Contains(domainIDs, r.ScopeID)) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeDir) GetJournalRule(id int64) (directory.JournalRule, bool, error) {
	if err := f.readErrs["GetJournalRule"]; err != nil {
		return directory.JournalRule{}, false, err
	}
	for i := range f.journalRules {
		if f.journalRules[i].ID == id {
			return f.journalRules[i], true, nil
		}
	}
	return directory.JournalRule{}, false, nil
}

func (f *fakeDir) CreateJournalRule(r directory.JournalRule) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	if err := directory.ValidateJournalRule(r); err != nil {
		return 0, err
	}
	r = directory.NormalizeJournalRule(r)
	f.nextJournalRuleID++
	r.ID = f.nextJournalRuleID
	f.journalRules = append(f.journalRules, r)
	return r.ID, nil
}

func (f *fakeDir) UpdateJournalRule(r directory.JournalRule) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	if err := directory.ValidateJournalRule(r); err != nil {
		return false, err
	}
	r = directory.NormalizeJournalRule(r)
	for i := range f.journalRules {
		if f.journalRules[i].ID == r.ID {
			r.CreatedAt = f.journalRules[i].CreatedAt
			f.journalRules[i] = r
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DeleteJournalRule(id int64) (bool, error) {
	for i := range f.journalRules {
		if f.journalRules[i].ID == id {
			f.journalRules = append(f.journalRules[:i], f.journalRules[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DomainScope(domain string) (int64, int64, bool, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	for i := range f.domains {
		if strings.EqualFold(f.domains[i].Name, dom) {
			return f.domains[i].ID, f.domains[i].OrgID, true, nil
		}
	}
	return 0, 0, false, nil
}

func (f *fakeDir) ListDLPRules() ([]directory.DLPRule, error) {
	if err := f.readErrs["ListDLPRules"]; err != nil {
		return nil, err
	}
	return append([]directory.DLPRule(nil), f.dlpRules...), nil
}

func (f *fakeDir) ListDLPRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]directory.DLPRule, error) {
	if err := f.readErrs["ListDLPRules"]; err != nil {
		return nil, err
	}
	if all {
		return append([]directory.DLPRule(nil), f.dlpRules...), nil
	}
	var out []directory.DLPRule
	for i := range f.dlpRules {
		r := f.dlpRules[i]
		if (r.ScopeType == directory.RuleScopeOrg && slices.Contains(orgIDs, r.ScopeID)) ||
			(r.ScopeType == directory.RuleScopeDomain && slices.Contains(domainIDs, r.ScopeID)) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeDir) GetDLPRule(id int64) (directory.DLPRule, bool, error) {
	if err := f.readErrs["GetDLPRule"]; err != nil {
		return directory.DLPRule{}, false, err
	}
	for i := range f.dlpRules {
		if f.dlpRules[i].ID == id {
			return f.dlpRules[i], true, nil
		}
	}
	return directory.DLPRule{}, false, nil
}

func (f *fakeDir) CreateDLPRule(r directory.DLPRule) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	if err := directory.ValidateDLPRule(r); err != nil {
		return 0, err
	}
	r = directory.NormalizeDLPRule(r)
	f.nextDLPRuleID++
	r.ID = f.nextDLPRuleID
	f.dlpRules = append(f.dlpRules, r)
	return r.ID, nil
}

func (f *fakeDir) UpdateDLPRule(r directory.DLPRule) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	if err := directory.ValidateDLPRule(r); err != nil {
		return false, err
	}
	r = directory.NormalizeDLPRule(r)
	for i := range f.dlpRules {
		if f.dlpRules[i].ID == r.ID {
			r.CreatedAt = f.dlpRules[i].CreatedAt
			f.dlpRules[i] = r
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DeleteDLPRule(id int64) (bool, error) {
	for i := range f.dlpRules {
		if f.dlpRules[i].ID == id {
			f.dlpRules = append(f.dlpRules[:i], f.dlpRules[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) RecordDLPIncident(inc directory.DLPIncident) (int64, error) {
	f.nextDLPIncidentID++
	inc.ID = f.nextDLPIncidentID
	f.dlpIncidents = append(f.dlpIncidents, inc)
	return inc.ID, nil
}

func (f *fakeDir) GetDLPIncident(id int64) (directory.DLPIncident, bool, error) {
	for i := range f.dlpIncidents {
		if f.dlpIncidents[i].ID == id {
			return f.dlpIncidents[i], true, nil
		}
	}
	return directory.DLPIncident{}, false, nil
}

func (f *fakeDir) ListDLPIncidents(action string, all bool, orgIDs, domainIDs []int64, limit int) ([]directory.DLPIncident, error) {
	if err := f.readErrs["ListDLPIncidents"]; err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 200
	}
	var out []directory.DLPIncident
	for _, inc := range slices.Backward(f.dlpIncidents) {
		if action != "" && inc.Action != action {
			continue
		}
		if !all && !slices.Contains(orgIDs, inc.OrgID) && !slices.Contains(domainIDs, inc.DomainID) {
			continue
		}
		out = append(out, inc)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) PurgeDLPIncidents(beforeUnix int64) (int64, error) {
	var kept []directory.DLPIncident
	var removed int64
	for i := range f.dlpIncidents {
		if f.dlpIncidents[i].CreatedAt < beforeUnix {
			removed++
			continue
		}
		kept = append(kept, f.dlpIncidents[i])
	}
	f.dlpIncidents = kept
	return removed, nil
}

func (f *fakeDir) ListLitigationHolds() ([]directory.LitigationHold, error) {
	if err := f.readErrs["ListLitigationHolds"]; err != nil {
		return nil, err
	}
	return append([]directory.LitigationHold(nil), f.litigationHolds...), nil
}

func (f *fakeDir) ListLitigationHoldsForScopes(all bool, orgIDs, domainIDs []int64) ([]directory.LitigationHold, error) {
	if err := f.readErrs["ListLitigationHolds"]; err != nil {
		return nil, err
	}
	if all {
		return append([]directory.LitigationHold(nil), f.litigationHolds...), nil
	}
	var out []directory.LitigationHold
	for i := range f.litigationHolds {
		h := f.litigationHolds[i]
		if f.holdVisible(h, orgIDs, domainIDs) {
			out = append(out, h)
		}
	}
	return out, nil
}

func (f *fakeDir) holdVisible(h directory.LitigationHold, orgIDs, domainIDs []int64) bool {
	switch h.TargetType {
	case directory.HoldTargetOrg:
		return slices.Contains(orgIDs, h.TargetID)
	case directory.HoldTargetDomain:
		return slices.Contains(domainIDs, h.TargetID)
	case directory.HoldTargetUser:
		if u, ok := f.knownUsers[h.TargetLabel]; ok {
			return slices.Contains(domainIDs, u.DomainID)
		}
		return f.userDetail.Username == h.TargetLabel && slices.Contains(domainIDs, f.userDetail.DomainID)
	default:
		return false
	}
}

func (f *fakeDir) GetLitigationHold(id int64) (directory.LitigationHold, bool, error) {
	if err := f.readErrs["GetLitigationHold"]; err != nil {
		return directory.LitigationHold{}, false, err
	}
	for i := range f.litigationHolds {
		if f.litigationHolds[i].ID == id {
			return f.litigationHolds[i], true, nil
		}
	}
	return directory.LitigationHold{}, false, nil
}

func (f *fakeDir) GetLitigationHoldByTarget(targetType string, targetID int64) (directory.LitigationHold, bool, error) {
	for i := range f.litigationHolds {
		if f.litigationHolds[i].TargetType == targetType && f.litigationHolds[i].TargetID == targetID {
			return f.litigationHolds[i], true, nil
		}
	}
	return directory.LitigationHold{}, false, nil
}

func (f *fakeDir) CreateLitigationHold(h directory.LitigationHold) (int64, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	if err := directory.ValidateLitigationHold(h); err != nil {
		return 0, err
	}
	h = directory.NormalizeLitigationHold(h)
	f.resolveFakeHoldTarget(&h)
	if _, dup, err := f.GetLitigationHoldByTarget(h.TargetType, h.TargetID); err == nil && dup {
		return 0, errors.New("directory: litigation hold already exists for target")
	}
	f.nextLitigationHoldID++
	h.ID = f.nextLitigationHoldID
	f.litigationHolds = append(f.litigationHolds, h)
	return h.ID, nil
}

func (f *fakeDir) resolveFakeHoldTarget(h *directory.LitigationHold) {
	switch h.TargetType {
	case directory.HoldTargetUser:
		f.resolveFakeUserHold(h)
	case directory.HoldTargetDomain:
		f.resolveFakeDomainHold(h)
	case directory.HoldTargetOrg:
		f.resolveFakeOrgHold(h)
	}
}

func (f *fakeDir) resolveFakeUserHold(h *directory.LitigationHold) {
	if u, ok := f.knownUsers[h.TargetLabel]; ok && h.TargetID == 0 {
		h.TargetID = u.ID
		h.TargetLabel = u.Username
	}
	if h.TargetID == 0 {
		h.TargetID = 100 + f.nextLitigationHoldID + 1
	}
}

func (f *fakeDir) resolveFakeDomainHold(h *directory.LitigationHold) {
	for i := range f.domains {
		if f.domains[i].Name == h.TargetLabel || f.domains[i].ID == h.TargetID {
			h.TargetID = f.domains[i].ID
			h.TargetLabel = f.domains[i].Name
			return
		}
	}
}

func (f *fakeDir) resolveFakeOrgHold(h *directory.LitigationHold) {
	for id, org := range f.orgs {
		if org.Name == h.TargetLabel || id == h.TargetID {
			h.TargetID = id
			h.TargetLabel = org.Name
			return
		}
	}
}

func (f *fakeDir) UpdateLitigationHold(h directory.LitigationHold) (bool, error) {
	if f.createErr != nil {
		return false, f.createErr
	}
	for i := range f.litigationHolds {
		if f.litigationHolds[i].ID == h.ID {
			f.litigationHolds[i].Enabled = h.Enabled
			f.litigationHolds[i].Reason = strings.TrimSpace(h.Reason)
			f.litigationHolds[i].ExpiresAt = h.ExpiresAt
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DeleteLitigationHold(id int64) (bool, error) {
	for i := range f.litigationHolds {
		if f.litigationHolds[i].ID == id {
			f.litigationHolds = append(f.litigationHolds[:i], f.litigationHolds[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) IsMailboxUnderLitigationHold(addressOrUsername string, now time.Time) (bool, error) {
	if err := f.readErrs["IsMailboxUnderLitigationHold"]; err != nil {
		return false, err
	}
	low := strings.ToLower(strings.TrimSpace(addressOrUsername))
	if f.heldMailboxes[low] {
		return true, nil
	}
	for i := range f.litigationHolds {
		h := f.litigationHolds[i]
		if !h.IsActive(now) {
			continue
		}
		if h.TargetType == directory.HoldTargetUser && h.TargetLabel == low {
			return true, nil
		}
		if u, ok := f.knownUsers[low]; ok {
			if h.TargetType == directory.HoldTargetDomain && h.TargetID == u.DomainID {
				return true, nil
			}
		}
	}
	return false, nil
}

func (f *fakeDir) hasActiveHoldForDomain(domID int64) bool {
	now := time.Now()
	for i := range f.litigationHolds {
		h := f.litigationHolds[i]
		if !h.IsActive(now) {
			continue
		}
		if h.TargetType == directory.HoldTargetDomain && h.TargetID == domID {
			return true
		}
	}
	return false
}

func (f *fakeDir) hasActiveHoldForOrg(orgID int64) bool {
	now := time.Now()
	for i := range f.litigationHolds {
		h := f.litigationHolds[i]
		if h.IsActive(now) && h.TargetType == directory.HoldTargetOrg && h.TargetID == orgID {
			return true
		}
	}
	return false
}

func (f *fakeDir) ListWebAuthnCredentials(user string) ([]directory.WebAuthnCredential, error) {
	if err := f.readErrs["ListWebAuthnCredentials"]; err != nil {
		return nil, err
	}
	return append([]directory.WebAuthnCredential(nil), f.webauthnCreds[strings.ToLower(strings.TrimSpace(user))]...), nil
}

func (f *fakeDir) DeleteWebAuthnCredential(user string, id int64) (bool, error) {
	u := strings.ToLower(strings.TrimSpace(user))
	list := f.webauthnCreds[u]
	for i := range list {
		if list[i].ID == id {
			f.webauthnCreds[u] = append(list[:i], list[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ClearUserSecondFactor(user string) error {
	u := strings.ToLower(strings.TrimSpace(user))
	delete(f.webauthnCreds, u)
	f.webauthnCleared = append(f.webauthnCleared, u)
	return nil
}

// fakePaths derives resource paths under a fixed root for the tests.
type fakePaths struct{ root string }

func (p fakePaths) HomedirFor(domain string) string         { return p.root + "/dom/" + domain }
func (p fakePaths) MaildirFor(address string) string        { return p.root + "/mbox/" + address }
func (p fakePaths) ArchiveMaildirFor(address string) string { return p.root + "/archive/" + address }
func (p fakePaths) RelaySpoolPath() string                  { return p.root + "/relay.sqlite3" }
func (p fakePaths) RelayDSN() string                        { return p.RelaySpoolPath() }
func (p fakePaths) AntispamModelPath() string               { return p.root + "/antispam-model.json" }
func (p fakePaths) AntispamRulesPath() string               { return p.root + "/antispam-rules.cf" }
func (p fakePaths) ModerationPath(id int64) string {
	return p.root + "/moderation/" + strconv.FormatInt(id, 10) + ".eml"
}
func (p fakePaths) OABDir() string         { return p.root + "/oab" }
func (p fakePaths) EDiscoveryDir() string  { return p.root + "/ediscovery" }
func (p fakePaths) ServerHostname() string { return "mail.hermex.test" }

// fakeStore is a scripted MailboxStore for the admin store-backed tabs: it holds
// the out-of-office settings and the device list keyed by maildir, and captures
// the last write or device action. readErrs fails a read method, keyed by its name.
type fakeStore struct {
	oof      map[string]objectstore.OOFSettings
	setDir   string
	setOOF   objectstore.OOFSettings
	readErrs map[string]error
	setErr   error

	devices         map[string][]activesync.DeviceInfo
	deviceAction    string // "resync"/"delete"/"wipe"/"wipe-account"/"cancel"
	deviceActionDir string
	deviceActionID  string

	quota       map[string]objectstore.QuotaLimits
	used        map[string]int64
	setQuotaDir string
	setQuotaVal objectstore.QuotaLimits

	delegates        map[string][]string
	delegateAccess   map[string]objectstore.DelegateAccess
	delegateSettings map[string]objectstore.DelegateSettings
	photos           map[string][]byte
	setDelegatesDir  string
	setDelegatesVal  []string

	sendAs       map[string][]string
	setSendAsDir string
	setSendAsVal []string

	sendOnBehalf       map[string][]string
	setSendOnBehalfDir string
	setSendOnBehalfVal []string

	sentCopy       map[string]objectstore.SentCopyConfig
	setSentCopyDir string
	setSentCopyVal objectstore.SentCopyConfig

	meetingConfig    map[string]objectstore.MeetingConfig
	setMeetingDir    string
	setMeetingConfig objectstore.MeetingConfig

	storeOwners       map[string][]string
	setStoreOwnersDir string
	setStoreOwnersVal []string

	syncPolicy    map[string]easpolicy.Policy
	setSyncDir    string
	setSyncPolicy easpolicy.Policy

	folders     map[string][]objectstore.FolderInfo
	folderPerms map[string][]objectstore.PermissionEntry

	setPermDir    string
	setPermFolder int64
	setPermUser   string
	setPermRights uint32
	rmPermDir     string
	rmPermFolder  int64
	rmPermMember  int64

	heldItems  map[string][]objectstore.HeldItem
	heldExport map[string]map[int64][]byte

	openpgpIdentities   map[string]objectstore.OpenPGPIdentity
	clearedOpenPGPDir   string
	rulesToSieveResp    map[string]ruleconv.MailboxRulesToSieveResp
	sieveToRulesResp    map[string]ruleconv.MailboxSieveToRulesResp
	lastRulesToSieveReq ruleconv.MailboxRulesToSieveReq
	storageAnalytics    map[string]objectstore.StoreStorageAnalytics
	lastSieveToRulesReq ruleconv.MailboxSieveToRulesReq
	convErr             error
	searchFolders       map[string][]objectstore.SearchFolderSummary
	quickSteps          map[string][]oxcfg.QuickStep
	categories          map[string]oxcfg.List
	nextSyncID          int64
}

func (f *fakeStore) GetOOFSettings(maildir string) (objectstore.OOFSettings, error) {
	if err := f.readErrs["GetOOFSettings"]; err != nil {
		return objectstore.OOFSettings{}, err
	}
	return f.oof[maildir], nil
}

func (f *fakeStore) SetOOFSettings(maildir string, cfg objectstore.OOFSettings) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.oof == nil {
		f.oof = map[string]objectstore.OOFSettings{}
	}
	f.oof[maildir] = cfg
	f.setDir, f.setOOF = maildir, cfg
	return nil
}

func (f *fakeStore) ListDevices(maildir string) ([]activesync.DeviceInfo, error) {
	if err := f.readErrs["ListDevices"]; err != nil {
		return nil, err
	}
	return f.devices[maildir], nil
}

func (f *fakeStore) ResyncDevice(maildir, deviceID string) error {
	return f.recordDeviceAction("resync", maildir, deviceID)
}

func (f *fakeStore) DeleteDevice(maildir, deviceID string) error {
	return f.recordDeviceAction("delete", maildir, deviceID)
}

func (f *fakeStore) WipeDevice(maildir, deviceID string, accountOnly bool) error {
	action := "wipe"
	if accountOnly {
		action = "wipe-account"
	}
	return f.recordDeviceAction(action, maildir, deviceID)
}

func (f *fakeStore) CancelDeviceWipe(maildir, deviceID string) error {
	return f.recordDeviceAction("cancel", maildir, deviceID)
}

// recordDeviceAction captures the last per-device action for assertions.
func (f *fakeStore) recordDeviceAction(action, maildir, deviceID string) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.deviceAction, f.deviceActionDir, f.deviceActionID = action, maildir, deviceID
	return nil
}

func (f *fakeStore) GetQuota(maildir string) (objectstore.QuotaLimits, int64, error) {
	if err := f.readErrs["GetQuota"]; err != nil {
		return objectstore.QuotaLimits{}, 0, err
	}
	return f.quota[maildir], f.used[maildir], nil
}

func (f *fakeStore) SetQuota(maildir string, q objectstore.QuotaLimits) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.setQuotaDir, f.setQuotaVal = maildir, q
	return nil
}

func (f *fakeStore) GetDelegates(maildir string) ([]string, error) {
	if err := f.readErrs["GetDelegates"]; err != nil {
		return nil, err
	}
	return f.delegates[maildir], nil
}

func (f *fakeStore) SetDelegates(maildir string, list []string) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.delegates == nil {
		f.delegates = map[string][]string{}
	}
	f.delegates[maildir] = list
	f.setDelegatesDir, f.setDelegatesVal = maildir, list
	return nil
}

func (f *fakeStore) GetDelegateAccess(maildir string, grantees []string) (map[string]objectstore.DelegateAccess, error) {
	if err := f.readErrs["GetDelegateAccess"]; err != nil {
		return nil, err
	}
	out := map[string]objectstore.DelegateAccess{}
	for _, g := range grantees {
		out[g] = f.delegateAccess[maildir+"|"+g]
	}
	return out, nil
}

func (f *fakeStore) SetDelegateAccess(maildir, grantee string, access objectstore.DelegateAccess) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.delegateAccess == nil {
		f.delegateAccess = map[string]objectstore.DelegateAccess{}
	}
	f.delegateAccess[maildir+"|"+grantee] = access
	return nil
}

func (f *fakeStore) GetDelegateSettings(maildir string) (objectstore.DelegateSettings, error) {
	if err := f.readErrs["GetDelegateSettings"]; err != nil {
		return objectstore.DelegateSettings{}, err
	}
	if ds, ok := f.delegateSettings[maildir]; ok {
		return ds, nil
	}
	return objectstore.DelegateSettings{DeliverMeetingRequests: objectstore.DeliverDelegatesAndMe, Flags: map[string]objectstore.DelegateFlags{}}, nil
}

func (f *fakeStore) SetDelegateSettings(maildir string, cfg objectstore.DelegateSettings) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.delegateSettings == nil {
		f.delegateSettings = map[string]objectstore.DelegateSettings{}
	}
	f.delegateSettings[maildir] = cfg
	return nil
}

func (f *fakeStore) GetUserPhoto(maildir string) ([]byte, error) {
	if err := f.readErrs["GetUserPhoto"]; err != nil {
		return nil, err
	}
	return f.photos[maildir], nil
}

func (f *fakeStore) SetUserPhoto(maildir string, photo []byte) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.photos == nil {
		f.photos = map[string][]byte{}
	}
	f.photos[maildir] = photo
	return nil
}

func (f *fakeStore) GetSendAs(maildir string) ([]string, error) {
	if err := f.readErrs["GetSendAs"]; err != nil {
		return nil, err
	}
	return f.sendAs[maildir], nil
}

func (f *fakeStore) GetStoreOwners(maildir string) ([]string, error) {
	if err := f.readErrs["GetStoreOwners"]; err != nil {
		return nil, err
	}
	return f.storeOwners[maildir], nil
}

func (f *fakeStore) GetSyncPolicy(maildir string) (easpolicy.Policy, error) {
	if err := f.readErrs["GetSyncPolicy"]; err != nil {
		return nil, err
	}
	return f.syncPolicy[maildir], nil
}

func (f *fakeStore) SetSyncPolicy(maildir string, p easpolicy.Policy) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.syncPolicy == nil {
		f.syncPolicy = map[string]easpolicy.Policy{}
	}
	f.syncPolicy[maildir] = p
	f.setSyncDir, f.setSyncPolicy = maildir, p
	return nil
}

func (f *fakeStore) SetStoreOwners(maildir string, list []string) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.storeOwners == nil {
		f.storeOwners = map[string][]string{}
	}
	f.storeOwners[maildir] = list
	f.setStoreOwnersDir, f.setStoreOwnersVal = maildir, list
	return nil
}

func (f *fakeStore) GetMeetingConfig(maildir string) (objectstore.MeetingConfig, error) {
	if err := f.readErrs["GetMeetingConfig"]; err != nil {
		return objectstore.MeetingConfig{}, err
	}
	return f.meetingConfig[maildir], nil
}

func (f *fakeStore) SetMeetingConfig(maildir string, cfg objectstore.MeetingConfig) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.meetingConfig == nil {
		f.meetingConfig = map[string]objectstore.MeetingConfig{}
	}
	f.meetingConfig[maildir] = cfg
	f.setMeetingDir, f.setMeetingConfig = maildir, cfg
	return nil
}

func (f *fakeStore) SetSendAs(maildir string, list []string) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.sendAs == nil {
		f.sendAs = map[string][]string{}
	}
	f.sendAs[maildir] = list
	f.setSendAsDir, f.setSendAsVal = maildir, list
	return nil
}

func (f *fakeStore) GetSendOnBehalf(maildir string) ([]string, error) {
	if err := f.readErrs["GetSendOnBehalf"]; err != nil {
		return nil, err
	}
	return f.sendOnBehalf[maildir], nil
}

func (f *fakeStore) SetSendOnBehalf(maildir string, list []string) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.sendOnBehalf == nil {
		f.sendOnBehalf = map[string][]string{}
	}
	f.sendOnBehalf[maildir] = list
	f.setSendOnBehalfDir, f.setSendOnBehalfVal = maildir, list
	return nil
}

func (f *fakeStore) GetSentCopyConfig(maildir string) (objectstore.SentCopyConfig, error) {
	if err := f.readErrs["GetSentCopyConfig"]; err != nil {
		return objectstore.SentCopyConfig{}, err
	}
	return f.sentCopy[maildir], nil
}

func (f *fakeStore) SetSentCopyConfig(maildir string, cfg objectstore.SentCopyConfig) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.sentCopy == nil {
		f.sentCopy = map[string]objectstore.SentCopyConfig{}
	}
	f.sentCopy[maildir] = cfg
	f.setSentCopyDir, f.setSentCopyVal = maildir, cfg
	return nil
}

func (f *fakeStore) ListFolders(maildir string) ([]objectstore.FolderInfo, error) {
	if err := f.readErrs["ListFolders"]; err != nil {
		return nil, err
	}
	return f.folders[maildir], nil
}

func (f *fakeStore) ListFolderPermissions(maildir string, folderID int64) ([]objectstore.PermissionEntry, error) {
	if err := f.readErrs["ListFolderPermissions"]; err != nil {
		return nil, err
	}
	return f.folderPerms[maildir], nil
}

func (f *fakeStore) SetFolderPermission(maildir string, folderID int64, username string, rights uint32) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.setPermDir, f.setPermFolder, f.setPermUser, f.setPermRights = maildir, folderID, username, rights
	return nil
}

func (f *fakeStore) RemoveFolderPermission(maildir string, folderID, memberID int64) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.rmPermDir, f.rmPermFolder, f.rmPermMember = maildir, folderID, memberID
	return nil
}

func (f *fakeStore) ListHeldItems(maildir string, limit int) ([]objectstore.HeldItem, error) {
	if err := f.readErrs["ListHeldItems"]; err != nil {
		return nil, err
	}
	items := f.heldItems[maildir]
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return append([]objectstore.HeldItem(nil), items...), nil
}

func (f *fakeStore) ExportHeldItem(maildir string, messageID int64) ([]byte, error) {
	if err := f.readErrs["ExportHeldItem"]; err != nil {
		return nil, err
	}
	if byID := f.heldExport[maildir]; byID != nil {
		if raw, ok := byID[messageID]; ok {
			return raw, nil
		}
	}
	return nil, objectstore.ErrNotFound
}

func (f *fakeStore) GetOpenPGPIdentity(maildir string) (objectstore.OpenPGPIdentity, bool, error) {
	if err := f.readErrs["GetOpenPGPIdentity"]; err != nil {
		return objectstore.OpenPGPIdentity{}, false, err
	}
	id, ok := f.openpgpIdentities[maildir]
	return id, ok, nil
}

func (f *fakeStore) ClearOpenPGPIdentity(maildir string) error {
	if f.setErr != nil {
		return f.setErr
	}
	delete(f.openpgpIdentities, maildir)
	f.clearedOpenPGPDir = maildir
	return nil
}

func (f *fakeStore) ConvertRulesToSieve(maildir string, req ruleconv.MailboxRulesToSieveReq) (ruleconv.MailboxRulesToSieveResp, error) {
	f.lastRulesToSieveReq = req
	if f.convErr != nil {
		return f.rulesToSieveResp[maildir], f.convErr
	}
	if f.setErr != nil && !req.DryRun {
		return ruleconv.MailboxRulesToSieveResp{}, f.setErr
	}
	return f.rulesToSieveResp[maildir], nil
}

func (f *fakeStore) ConvertSieveToRules(maildir string, req ruleconv.MailboxSieveToRulesReq) (ruleconv.MailboxSieveToRulesResp, error) {
	f.lastSieveToRulesReq = req
	if f.convErr != nil {
		return f.sieveToRulesResp[maildir], f.convErr
	}
	if f.setErr != nil && !req.DryRun {
		return ruleconv.MailboxSieveToRulesResp{}, f.setErr
	}
	return f.sieveToRulesResp[maildir], nil
}

func (f *fakeStore) GetStorageAnalytics(maildir string) (objectstore.StoreStorageAnalytics, error) {
	if err := f.readErrs["GetStorageAnalytics"]; err != nil {
		return objectstore.StoreStorageAnalytics{}, err
	}
	return f.storageAnalytics[maildir], nil
}

func (f *fakeStore) ImportRestoreBundle(_ string, bundle objectstore.ItemRestoreBundle, opts objectstore.ItemRestoreOptions) (objectstore.ItemRestoreOutcome, error) {
	if f.setErr != nil {
		return objectstore.ItemRestoreOutcome{}, f.setErr
	}
	return objectstore.ItemRestoreOutcome{
		RequestedCount:    len(bundle.Items),
		RestoredCount:     len(bundle.Items),
		DestinationFolder: opts.DestinationFolder,
	}, nil
}

func (f *fakeStore) ListSearchFolders(maildir string) ([]objectstore.SearchFolderSummary, error) {
	if err := f.readErrs["ListSearchFolders"]; err != nil {
		return nil, err
	}
	return append([]objectstore.SearchFolderSummary(nil), f.searchFolders[maildir]...), nil
}

func (f *fakeStore) CreateSearchFolder(maildir string, in objectstore.SearchFolderInput) (objectstore.SearchFolderSummary, error) {
	if f.setErr != nil {
		return objectstore.SearchFolderSummary{}, f.setErr
	}
	if strings.TrimSpace(in.Name) == "" {
		return objectstore.SearchFolderSummary{}, objectstore.ErrInvalidInput
	}
	if f.searchFolders == nil {
		f.searchFolders = map[string][]objectstore.SearchFolderSummary{}
	}
	f.nextSyncID++
	out := objectstore.SearchFolderSummary{
		ID: f.nextSyncID, Name: strings.TrimSpace(in.Name), From: in.From, Subject: in.Subject,
		Body: in.Body, HasAttachment: in.HasAttachment, BaseFolders: in.BaseFolders, GUID: fmt.Sprintf("sf-%d", f.nextSyncID),
	}
	f.searchFolders[maildir] = append(f.searchFolders[maildir], out)
	return out, nil
}

func (f *fakeStore) UpdateSearchFolder(maildir string, fid int64, in objectstore.SearchFolderInput) (objectstore.SearchFolderSummary, error) {
	if f.setErr != nil {
		return objectstore.SearchFolderSummary{}, f.setErr
	}
	if strings.TrimSpace(in.Name) == "" {
		return objectstore.SearchFolderSummary{}, objectstore.ErrInvalidInput
	}
	items := f.searchFolders[maildir]
	for i := range items {
		if items[i].ID == fid {
			items[i].Name = strings.TrimSpace(in.Name)
			items[i].From = in.From
			items[i].Subject = in.Subject
			items[i].Body = in.Body
			items[i].HasAttachment = in.HasAttachment
			items[i].BaseFolders = in.BaseFolders
			return items[i], nil
		}
	}
	return objectstore.SearchFolderSummary{}, objectstore.ErrNotFound
}

func (f *fakeStore) DeleteSearchFolder(maildir string, fid int64) error {
	if f.setErr != nil {
		return f.setErr
	}
	items := f.searchFolders[maildir]
	for i := range items {
		if items[i].ID == fid {
			f.searchFolders[maildir] = slices.Delete(items, i, i+1)
			return nil
		}
	}
	return objectstore.ErrNotFound
}

func (f *fakeStore) ListQuickSteps(maildir string) ([]oxcfg.QuickStep, error) {
	if err := f.readErrs["ListQuickSteps"]; err != nil {
		return nil, err
	}
	return append([]oxcfg.QuickStep(nil), f.quickSteps[maildir]...), nil
}

func (f *fakeStore) CreateQuickStep(maildir string, qs oxcfg.QuickStep) (oxcfg.QuickStep, error) {
	if f.setErr != nil {
		return oxcfg.QuickStep{}, f.setErr
	}
	if f.quickSteps == nil {
		f.quickSteps = map[string][]oxcfg.QuickStep{}
	}
	f.nextSyncID++
	qs.ID = f.nextSyncID
	f.quickSteps[maildir] = append(f.quickSteps[maildir], qs)
	return qs, nil
}

func (f *fakeStore) UpdateQuickStep(maildir string, id int64, qs oxcfg.QuickStep) (oxcfg.QuickStep, error) {
	if f.setErr != nil {
		return oxcfg.QuickStep{}, f.setErr
	}
	items := f.quickSteps[maildir]
	for i := range items {
		if items[i].ID == id {
			qs.ID = id
			items[i] = qs
			return qs, nil
		}
	}
	return oxcfg.QuickStep{}, objectstore.ErrNotFound
}

func (f *fakeStore) DeleteQuickStep(maildir string, id int64) error {
	if f.setErr != nil {
		return f.setErr
	}
	items := f.quickSteps[maildir]
	for i := range items {
		if items[i].ID == id {
			f.quickSteps[maildir] = slices.Delete(items, i, i+1)
			return nil
		}
	}
	return objectstore.ErrNotFound
}

func (f *fakeStore) GetCategoryList(maildir string) (oxcfg.List, bool, error) {
	if err := f.readErrs["GetCategoryList"]; err != nil {
		return oxcfg.List{}, false, err
	}
	l, ok := f.categories[maildir]
	return l, ok, nil
}

func (f *fakeStore) SetCategoryList(maildir string, l oxcfg.List) error {
	if f.setErr != nil {
		return f.setErr
	}
	norm, err := objectstore.ValidateAndNormalizeCategoryList(l)
	if err != nil {
		return err
	}
	if f.categories == nil {
		f.categories = map[string]oxcfg.List{}
	}
	f.categories[maildir] = norm
	return nil
}

// adminServer builds a test server with an empty fake mailbox store, so no test
// ever opens a real object store. OOF tests that inspect the store use
// adminServerStore.
func adminServer(t *testing.T, d Directory) *httptest.Server {
	return adminServerStore(t, d, &fakeStore{})
}

// adminServerStore builds a test server whose store-backed tabs are served by the
// given MailboxStore, which the caller keeps a handle to for assertions.
func adminServerStore(t *testing.T, d Directory, store MailboxStore) *httptest.Server {
	t.Helper()
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	srv.store = store
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// adminServerDNS builds a server with a scripted DNS resolver for the health-check
// tests.
func adminServerDNS(t *testing.T, d Directory, resolver dnsResolver) *httptest.Server {
	t.Helper()
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("test-secret"))
	srv.store = &fakeStore{}
	srv.resolver = resolver
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// readBody reads a response body and fails the test when the read fails, so a
// truncated body is never asserted on as if it were the whole page.
func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the response body: %v", err)
	}
	return body
}

// newRequest builds a client request and fails the test when it cannot, so a
// malformed URL is never sent as a nil request.
func newRequest(t *testing.T, method, url string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, url, err)
	}
	return req
}

func login(t *testing.T, ts *httptest.Server) (*http.Response, string) {
	t.Helper()
	resp, err := http.Post(ts.URL+"/admin/login", "application/json",
		strings.NewReader(`{"login":"admin@hermex.test","password":"pw"}`))
	if err != nil {
		t.Fatal(err)
	}
	return resp, resp.Header.Get("Set-Cookie")
}

// cookieValue extracts a named cookie's value from a Set-Cookie header (the
// Secure cookies would otherwise not ride back over httptest's plain HTTP).
func cookieValue(setCookie, name string) string {
	return strings.SplitN(strings.TrimPrefix(setCookie, name+"="), ";", 2)[0]
}

// loginCookies logs in and returns the session and CSRF cookie values.
func loginCookies(t *testing.T, ts *httptest.Server) (session, csrf string) {
	t.Helper()
	resp, _ := login(t, ts)
	closeBody(t, resp.Body)
	for _, sc := range resp.Header["Set-Cookie"] {
		if strings.HasPrefix(sc, sessionCookie+"=") {
			session = cookieValue(sc, sessionCookie)
		}
		if strings.HasPrefix(sc, csrfCookie+"=") {
			csrf = cookieValue(sc, csrfCookie)
		}
	}
	return session, csrf
}

// TestAdminLoginAndWhoami proves a valid admin login sets a session and whoami
// reports the admin's identity and roles.
func TestAdminLoginAndWhoami(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)

	resp, setCookie := login(t, ts)
	closeBody(t, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(setCookie, sessionCookie+"=") {
		t.Fatalf("login set no session cookie: %q", setCookie)
	}

	req := newRequest(t, "GET", ts.URL+"/admin/whoami", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookieValue(setCookie, sessionCookie)})
	who, err := http.DefaultClient.Do(req)
	mustNoErr(t, err, "whoami request")
	body := wantBody(t, who, http.StatusOK, "whoami")
	if !strings.Contains(body, "admin@hermex.test") || !strings.Contains(body, "system") {
		t.Errorf("whoami body = %s, want the login and the system role", body)
	}
}

// TestAdminLoginBadCreds proves wrong credentials are refused.
func TestAdminLoginBadCreds(t *testing.T) {
	ts := adminServer(t, &fakeDir{authOK: false})
	resp, setCookie := login(t, ts)
	wantStatus(t, resp, http.StatusUnauthorized, "bad-credentials login")
	if strings.Contains(setCookie, sessionCookie+"=") {
		t.Errorf("a refused login set a session cookie: %q", setCookie)
	}
}

// TestAdminLoginNonAdmin proves a user who authenticates but holds no admin role
// is refused with 401, the same status as wrong credentials, so a valid
// non-admin login is not an oracle confirming the password was correct.
func TestAdminLoginNonAdmin(t *testing.T) {
	ts := adminServer(t, &fakeDir{authOK: true, uid: 7, roles: nil})
	resp, setCookie := login(t, ts)
	wantStatus(t, resp, http.StatusUnauthorized, "non-admin login")
	if strings.Contains(setCookie, sessionCookie+"=") {
		t.Errorf("a non-admin login set a session cookie: %q", setCookie)
	}
}

// TestAdminCSRF proves a state-changing request needs a matching CSRF token: a
// logout with the session but no CSRF header is refused, and one carrying the
// header succeeds.
func TestAdminCSRF(t *testing.T) {
	d := &fakeDir{authOK: true, uid: 7, roles: []directory.AdminRole{{Role: directory.AdminSystem}}}
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)
	if session == "" || csrf == "" {
		t.Fatalf("login set session=%q csrf=%q, want both", session, csrf)
	}

	withCookies := func(header string) int {
		req := newRequest(t, "POST", ts.URL+"/admin/logout", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		if header != "" {
			req.Header.Set(csrfHeader, header)
		}
		resp, err := http.DefaultClient.Do(req)
		mustNoErr(t, err, "logout request")
		closeBody(t, resp.Body)
		return resp.StatusCode
	}

	if code := withCookies(""); code != http.StatusForbidden {
		t.Errorf("logout without CSRF header = %d, want 403", code)
	}
	// A header that does not match the cookie is what a cross-site page can send.
	if code := withCookies(csrf + "x"); code != http.StatusForbidden {
		t.Errorf("logout with a forged CSRF header = %d, want 403", code)
	}
	if code := withCookies(csrf); code != http.StatusNoContent {
		t.Errorf("logout with CSRF header = %d, want 204", code)
	}
}

// TestAdminWhoamiNoSession proves a protected endpoint refuses an unauthenticated
// request.
func TestAdminWhoamiNoSession(t *testing.T) {
	ts := adminServer(t, &fakeDir{})
	resp, err := http.Get(ts.URL + "/admin/whoami")
	mustNoErr(t, err, "unauth whoami")
	wantStatus(t, resp, http.StatusUnauthorized, "no-session whoami")
}

// SameScope implements directory.ScopeChecker with the directory's rule: two
// addresses share a scope when their domains (after the last '@') are equal, or
// when sameOrg puts both domains in one organization.
func (f *fakeDir) SameScope(caller, other string) (bool, error) {
	if err := f.readErrs["SameScope"]; err != nil {
		return false, err
	}
	domain := func(a string) string {
		a = strings.ToLower(strings.TrimSpace(a))
		if at := strings.LastIndex(a, "@"); at >= 0 {
			return a[at+1:]
		}
		return ""
	}
	a, b := domain(caller), domain(other)
	if a == "" || b == "" {
		return false, nil
	}
	return a == b || (f.sameOrg[a] && f.sameOrg[b]), nil
}

func (f *fakeDir) GetOABSettings() (directory.OABSettings, bool, error) {
	if err := f.readErrs["GetOABSettings"]; err != nil {
		return directory.OABSettings{}, false, err
	}
	return f.oabSettings, f.oabSettingsSet, nil
}

func (f *fakeDir) SetOABSettings(s directory.OABSettings) error {
	if s.RefreshMinutes < directory.MinOABRefreshMinutes || s.RefreshMinutes > directory.MaxOABRefreshMinutes {
		return errors.New("invalid refresh_minutes")
	}
	if s.DiffRetention < 0 || s.DiffRetention > directory.MaxOABDiffRetention {
		return errors.New("invalid diff_retention")
	}
	s.UpdatedAt = time.Now().Unix()
	f.oabSettings = s
	f.oabSettingsSet = true
	return nil
}

func (f *fakeDir) ListOABTenantScopes() ([]directory.OABTenantScope, error) {
	if err := f.readErrs["ListOABTenantScopes"]; err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []directory.OABTenantScope
	for i := range f.domains {
		d := f.domains[i]
		scopeType, scopeID, name := directory.RuleScopeDomain, d.ID, d.Name
		if d.OrgID != 0 {
			scopeType, scopeID = directory.RuleScopeOrg, d.OrgID
			if org, ok := f.orgs[d.OrgID]; ok {
				name = org.Name
			}
		}
		key := scopeType + ":" + strconv.FormatInt(scopeID, 10)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, directory.OABTenantScope{ScopeType: scopeType, ScopeID: scopeID, Name: name})
	}
	return out, nil
}

func (f *fakeDir) ResolveUserOABScope(user string) (string, int64, bool, error) {
	u, ok := f.knownUsers[strings.ToLower(strings.TrimSpace(user))]
	if !ok {
		return "", 0, false, nil
	}
	for i := range f.domains {
		if f.domains[i].ID == u.DomainID && f.domains[i].OrgID != 0 {
			return directory.RuleScopeOrg, f.domains[i].OrgID, true, nil
		}
	}
	return directory.RuleScopeDomain, u.DomainID, true, nil
}

func (f *fakeDir) EnsureOABTenant(scopeType string, scopeID int64) (directory.OABTenantState, error) {
	if f.oabTenants == nil {
		f.oabTenants = map[string]directory.OABTenantState{}
	}
	key := scopeType + ":" + strconv.FormatInt(scopeID, 10)
	if st, ok := f.oabTenants[key]; ok {
		return st, nil
	}
	n := len(f.oabTenants) + 1
	guid := "aaaaaaaa-0000-4000-8000-00000000000" + strconv.Itoa(n)
	st := directory.OABTenantState{ScopeType: scopeType, ScopeID: scopeID, OABGUID: guid}
	f.oabTenants[key] = st
	return st, nil
}

func (f *fakeDir) GetOABTenantByGUID(guid string) (directory.OABTenantState, bool, error) {
	for _, st := range f.oabTenants {
		if st.OABGUID == guid {
			return f.attachFakeOALs(st), true, nil
		}
	}
	return directory.OABTenantState{}, false, nil
}

func (f *fakeDir) GetOABTenantByScope(scopeType string, scopeID int64) (directory.OABTenantState, bool, error) {
	key := scopeType + ":" + strconv.FormatInt(scopeID, 10)
	st, ok := f.oabTenants[key]
	if !ok {
		return directory.OABTenantState{}, false, nil
	}
	return f.attachFakeOALs(st), true, nil
}

func (f *fakeDir) ListOABTenants() ([]directory.OABTenantState, error) {
	if err := f.readErrs["ListOABTenants"]; err != nil {
		return nil, err
	}
	out := make([]directory.OABTenantState, 0, len(f.oabTenants))
	for _, st := range f.oabTenants {
		out = append(out, f.attachFakeOALs(st))
	}
	return out, nil
}

func (f *fakeDir) attachFakeOALs(st directory.OABTenantState) directory.OABTenantState {
	if st.ScopeType == directory.RuleScopeOrg {
		if org, ok := f.orgs[st.ScopeID]; ok {
			st.ScopeName = org.Name
		}
	} else {
		for i := range f.domains {
			if f.domains[i].ID == st.ScopeID {
				st.ScopeName = f.domains[i].Name
			}
		}
	}
	for _, o := range f.oabOALs[st.OABGUID] {
		st.OALs = append(st.OALs, o)
	}
	return st
}

func (f *fakeDir) UpdateOABTenantBuild(oabGUID string, builtAt int64, lastErr string) error {
	for k, st := range f.oabTenants {
		if st.OABGUID == oabGUID {
			st.LastBuiltAt = builtAt
			st.LastError = lastErr
			f.oabTenants[k] = st
		}
	}
	return nil
}

func (f *fakeDir) EnsureOABOAL(oabGUID, listKey string) (directory.OABOALState, error) {
	if f.oabOALs == nil {
		f.oabOALs = map[string]map[string]directory.OABOALState{}
	}
	if f.oabOALs[oabGUID] == nil {
		f.oabOALs[oabGUID] = map[string]directory.OABOALState{}
	}
	if st, ok := f.oabOALs[oabGUID][listKey]; ok {
		return st, nil
	}
	idx := len(f.oabOALs[oabGUID]) + 1
	guid := "bbbbbbbb-0000-4000-8000-00000000000" + strconv.Itoa(idx)
	st := directory.OABOALState{OABGUID: oabGUID, ListKey: listKey, OALGUID: guid}
	f.oabOALs[oabGUID][listKey] = st
	return st, nil
}

func (f *fakeDir) SaveOABOAL(st directory.OABOALState) error {
	if f.oabOALs == nil {
		f.oabOALs = map[string]map[string]directory.OABOALState{}
	}
	if f.oabOALs[st.OABGUID] == nil {
		f.oabOALs[st.OABGUID] = map[string]directory.OABOALState{}
	}
	f.oabOALs[st.OABGUID][st.ListKey] = st
	return nil
}

func (f *fakeDir) ListOABRecordsForScope(scopeType string, scopeID int64) ([]directory.OABRecord, error) {
	key := scopeType + ":" + strconv.FormatInt(scopeID, 10)
	if recs, ok := f.oabRecords[key]; ok {
		return append([]directory.OABRecord(nil), recs...), nil
	}
	var out []directory.OABRecord
	for i := range f.users {
		u := f.users[i]
		out = append(out, directory.OABRecord{
			Address: u.Username, DisplayName: u.Username, DisplayType: 0, Props: map[uint32]string{},
		})
	}
	return out, nil
}

func (f *fakeDir) GetMigrationSettings() (directory.MigrationSettings, bool, error) {
	return f.migrationSettings, f.migrationSettingsFound, f.readErrs["GetMigrationSettings"]
}

func (f *fakeDir) SetMigrationSettings(s directory.MigrationSettings) error {
	f.migrationSettings, f.migrationSettingsFound = s, true
	return nil
}

func (f *fakeDir) CreateMigrationJob(j directory.MigrationJob) (int64, error) {
	f.nextMigrationJobID++
	j.ID = f.nextMigrationJobID
	j.Status = directory.MigrationStatusPending
	if j.Phase == "" {
		j.Phase = directory.MigrationPhaseInitial
	}
	j.SourcePassSet = j.SourcePass != ""
	j.OAuthTokenSet = j.OAuthToken != ""
	j.SourcePass = ""
	j.OAuthToken = ""
	j.CreatedAt = time.Now().Unix()
	j.UpdatedAt = j.CreatedAt
	f.migrationJobs = append(f.migrationJobs, j)
	return j.ID, nil
}

func (f *fakeDir) GetMigrationJob(id int64) (directory.MigrationJob, bool, error) {
	for _, j := range f.migrationJobs {
		if j.ID == id {
			return j, true, nil
		}
	}
	return directory.MigrationJob{}, false, nil
}

func (f *fakeDir) ListMigrationJobs(domainIDs []int64, all bool, limit int) ([]directory.MigrationJob, error) {
	if err := f.readErrs["ListMigrationJobs"]; err != nil {
		return nil, err
	}
	if !all && len(domainIDs) == 0 {
		return nil, nil
	}
	allow := map[int64]bool{}
	for _, did := range domainIDs {
		allow[did] = true
	}
	var out []directory.MigrationJob
	for idx := range slices.Backward(f.migrationJobs) {
		j := f.migrationJobs[idx]
		if all || allow[j.DomainID] {
			out = append(out, j)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeDir) CancelMigrationJob(id int64) (bool, bool, error) {
	for i := range f.migrationJobs {
		if f.migrationJobs[i].ID == id {
			if f.migrationJobs[i].Status == directory.MigrationStatusRunning {
				return true, true, nil
			}
			f.migrationJobs[i].Status = directory.MigrationStatusCancelled
			f.migrationJobs[i].SourcePassSet = false
			return false, true, nil
		}
	}
	return false, false, nil
}

func (f *fakeDir) ResumeMigrationJob(id int64, newPass string) (bool, error) {
	for i := range f.migrationJobs {
		if f.migrationJobs[i].ID == id {
			if newPass == "" && !f.migrationJobs[i].SourcePassSet {
				return true, errors.New("password required")
			}
			f.migrationJobs[i].Status = directory.MigrationStatusPending
			if newPass != "" {
				f.migrationJobs[i].SourcePassSet = true
			}
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) HasActivePodMove(email string) (bool, error) {
	for i := range f.migrationJobs {
		j := f.migrationJobs[i]
		if j.Kind != directory.MigrationKindPodMove || !strings.EqualFold(j.TargetEmail, email) {
			continue
		}
		if j.Status == directory.MigrationStatusPending || j.Status == directory.MigrationStatusRunning {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) CreateMigrationEndpoint(ep directory.MigrationEndpoint) (int64, error) {
	if !directory.ValidMigrationProvider(ep.Provider) {
		return 0, fmt.Errorf("invalid provider %q", ep.Provider)
	}
	if strings.TrimSpace(ep.Name) == "" {
		return 0, errors.New("endpoint name required")
	}
	if f.migrationEndpoints == nil {
		f.migrationEndpoints = map[int64]directory.MigrationEndpoint{}
	}
	f.nextMigrationEPID++
	ep.ID = f.nextMigrationEPID
	ep.ClientSecretSet = ep.ClientSecret != ""
	ep.ServiceAccountSet = ep.ServiceAccountJSON != ""
	ep.PasswordSet = ep.Password != ""
	ep.CreatedAt = time.Now().Unix()
	ep.UpdatedAt = ep.CreatedAt
	f.migrationEndpoints[ep.ID] = ep
	return ep.ID, nil
}

func (f *fakeDir) UpdateMigrationEndpoint(ep directory.MigrationEndpoint) (bool, error) {
	cur, ok := f.migrationEndpoints[ep.ID]
	if !ok {
		return false, nil
	}
	if ep.Provider == "" {
		ep.Provider = cur.Provider
	}
	if ep.ClientSecret == "" {
		ep.ClientSecret = cur.ClientSecret
	}
	if ep.ServiceAccountJSON == "" {
		ep.ServiceAccountJSON = cur.ServiceAccountJSON
	}
	if ep.Password == "" {
		ep.Password = cur.Password
	}
	ep.ClientSecretSet = ep.ClientSecret != ""
	ep.ServiceAccountSet = ep.ServiceAccountJSON != ""
	ep.PasswordSet = ep.Password != ""
	ep.UpdatedAt = time.Now().Unix()
	f.migrationEndpoints[ep.ID] = ep
	return true, nil
}

func (f *fakeDir) GetMigrationEndpoint(id int64) (directory.MigrationEndpoint, bool, error) {
	ep, ok := f.migrationEndpoints[id]
	if !ok {
		return directory.MigrationEndpoint{}, false, nil
	}
	ep.ClientSecret = ""
	ep.ServiceAccountJSON = ""
	ep.Password = ""
	return ep, true, nil
}

func (f *fakeDir) GetMigrationEndpointWithSecrets(id int64) (directory.MigrationEndpoint, bool, error) {
	ep, ok := f.migrationEndpoints[id]
	return ep, ok, nil
}

func (f *fakeDir) ListMigrationEndpoints(domainIDs []int64, all bool) ([]directory.MigrationEndpoint, error) {
	allow := map[int64]bool{}
	for _, did := range domainIDs {
		allow[did] = true
	}
	var out []directory.MigrationEndpoint
	for id := range f.migrationEndpoints {
		ep := f.migrationEndpoints[id]
		if !all && !allow[ep.DomainID] {
			continue
		}
		ep.ClientSecret = ""
		ep.ServiceAccountJSON = ""
		ep.Password = ""
		out = append(out, ep)
	}
	return out, nil
}

func (f *fakeDir) DeleteMigrationEndpoint(id int64) (bool, error) {
	if _, ok := f.migrationEndpoints[id]; !ok {
		return false, nil
	}
	delete(f.migrationEndpoints, id)
	return true, nil
}

func (f *fakeDir) CreateMigrationBatch(b directory.MigrationBatch, mappings []directory.MigrationBatchMapping) (int64, error) {
	ep, ok := f.migrationEndpoints[b.EndpointID]
	if !ok {
		return 0, errors.New("endpoint not found")
	}
	if f.migrationBatches == nil {
		f.migrationBatches = map[int64]directory.MigrationBatch{}
	}
	f.nextMigrationBatchID++
	b.ID = f.nextMigrationBatchID
	b.Status = directory.MigrationStatusPending
	b.CreatedAt = time.Now().Unix()
	b.UpdatedAt = b.CreatedAt
	f.migrationBatches[b.ID] = b
	kind := directory.MigrationProviderJobKind(ep.Provider)
	for _, m := range mappings {
		f.nextMigrationJobID++
		f.migrationJobs = append(f.migrationJobs, directory.MigrationJob{
			ID:                  f.nextMigrationJobID,
			Kind:                kind,
			Status:              directory.MigrationStatusPending,
			Phase:               directory.MigrationPhaseInitial,
			DomainID:            b.DomainID,
			EndpointID:          b.EndpointID,
			BatchID:             b.ID,
			TargetEmail:         m.TargetEmail,
			SourceUser:          m.SourceUser,
			SourceHost:          ep.EndpointURL,
			AuthMode:            ep.AuthMode,
			SyncIntervalMinutes: b.SyncIntervalMinutes,
			CutoverAt:           b.CutoverAt,
			CreatedAt:           b.CreatedAt,
		})
	}
	return b.ID, nil
}

func (f *fakeDir) GetMigrationBatch(id int64) (directory.MigrationBatchDetail, bool, error) {
	b, ok := f.migrationBatches[id]
	if !ok {
		return directory.MigrationBatchDetail{}, false, nil
	}
	jobs, err := f.ListMigrationJobsByBatch(id)
	return directory.MigrationBatchDetail{Batch: b, Jobs: jobs}, true, err
}

func (f *fakeDir) ListMigrationBatches(domainIDs []int64, all bool) ([]directory.MigrationBatch, error) {
	allow := map[int64]bool{}
	for _, did := range domainIDs {
		allow[did] = true
	}
	var out []directory.MigrationBatch
	for id := range f.migrationBatches {
		b := f.migrationBatches[id]
		if all || allow[b.DomainID] {
			out = append(out, b)
		}
	}
	return out, nil
}

func (f *fakeDir) ListMigrationJobsByBatch(batchID int64) ([]directory.MigrationJob, error) {
	var out []directory.MigrationJob
	for i := range f.migrationJobs {
		if f.migrationJobs[i].BatchID == batchID {
			out = append(out, f.migrationJobs[i])
		}
	}
	return out, nil
}

func (f *fakeDir) TriggerMigrationDelta(id int64) (bool, error) {
	for i := range f.migrationJobs {
		j := &f.migrationJobs[i]
		if j.ID == id && (j.Status == directory.MigrationStatusSynced || j.Status == directory.MigrationStatusPaused || j.Status == directory.MigrationStatusFailed) {
			j.Status = directory.MigrationStatusPending
			j.Phase = directory.MigrationPhaseDelta
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) TriggerMigrationCutover(id int64, cutoverAt int64) (bool, error) {
	for i := range f.migrationJobs {
		j := &f.migrationJobs[i]
		if j.ID == id && j.Status != directory.MigrationStatusCompleted && j.Status != directory.MigrationStatusCancelled && j.Status != directory.MigrationStatusDone {
			j.Status = directory.MigrationStatusPending
			j.Phase = directory.MigrationPhaseCutover
			j.CutoverAt = cutoverAt
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) TriggerMigrationBatchDelta(batchID int64) (int64, error) {
	var n int64
	for i := range f.migrationJobs {
		j := &f.migrationJobs[i]
		if j.BatchID == batchID && (j.Status == directory.MigrationStatusSynced || j.Status == directory.MigrationStatusPaused || j.Status == directory.MigrationStatusFailed) {
			j.Status = directory.MigrationStatusPending
			j.Phase = directory.MigrationPhaseDelta
			n++
		}
	}
	return n, nil
}

func (f *fakeDir) TriggerMigrationBatchCutover(batchID int64, cutoverAt int64) (int64, error) {
	var n int64
	for i := range f.migrationJobs {
		j := &f.migrationJobs[i]
		if j.BatchID == batchID && j.Status != directory.MigrationStatusCompleted && j.Status != directory.MigrationStatusCancelled {
			j.Status = directory.MigrationStatusPending
			j.Phase = directory.MigrationPhaseCutover
			j.CutoverAt = cutoverAt
			n++
		}
	}
	if b, ok := f.migrationBatches[batchID]; ok {
		b.Status = directory.MigrationStatusPending
		f.migrationBatches[batchID] = b
	}
	return n, nil
}

func (f *fakeDir) PauseMigrationBatch(batchID int64) (bool, error) {
	if b, ok := f.migrationBatches[batchID]; ok {
		b.Status = directory.MigrationStatusPaused
		f.migrationBatches[batchID] = b
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) ResumeMigrationBatch(batchID int64) (bool, error) {
	if b, ok := f.migrationBatches[batchID]; ok {
		b.Status = directory.MigrationStatusPending
		f.migrationBatches[batchID] = b
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) CancelMigrationBatch(batchID int64) (bool, error) {
	if b, ok := f.migrationBatches[batchID]; ok {
		b.Status = directory.MigrationStatusCancelled
		f.migrationBatches[batchID] = b
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) DeleteMigrationBatch(batchID int64) (bool, error) {
	if _, ok := f.migrationBatches[batchID]; !ok {
		return false, nil
	}
	delete(f.migrationBatches, batchID)
	return true, nil
}

func (f *fakeDir) RecomputeMigrationBatchStatus(int64) error {
	return nil
}

func (f *fakeDir) CreateMigrationVerification(v directory.MigrationVerification) (int64, error) {
	if f.migrationVerifications == nil {
		f.migrationVerifications = map[int64]directory.MigrationVerification{}
	}
	f.nextMigrationVerifyID++
	v.ID = f.nextMigrationVerifyID
	f.migrationVerifications[v.ID] = v
	return v.ID, nil
}

func (f *fakeDir) GetMigrationVerification(id int64) (directory.MigrationVerification, bool, error) {
	v, ok := f.migrationVerifications[id]
	return v, ok, nil
}

func (f *fakeDir) ListMigrationVerifications(flt directory.MigrationVerificationFilter) ([]directory.MigrationVerification, error) {
	out := []directory.MigrationVerification{}
	for _, v := range f.migrationVerifications {
		if !fakeVerifyMatches(v, flt) {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

func fakeVerifyMatches(v directory.MigrationVerification, flt directory.MigrationVerificationFilter) bool {
	if !flt.AllDomains {
		match := false
		for _, id := range flt.DomainIDs {
			if v.DomainID == id {
				match = true
			}
		}
		if !match {
			return false
		}
	}
	if flt.TargetEmail != "" && !strings.EqualFold(v.TargetEmail, flt.TargetEmail) {
		return false
	}
	return flt.JobID == 0 || v.JobID == flt.JobID
}

func (f *fakeDir) DeleteMigrationVerification(id int64) (bool, error) {
	if _, ok := f.migrationVerifications[id]; !ok {
		return false, nil
	}
	delete(f.migrationVerifications, id)
	return true, nil
}

func (f *fakeDir) GetSQLiteMaintenanceSettings() (directory.SQLiteMaintenanceSettings, bool, error) {
	if !f.sqliteMaintSettingsSet {
		return directory.DefaultSQLiteMaintenanceSettings(), false, nil
	}
	return f.sqliteMaintSettings, true, nil
}

func (f *fakeDir) SetSQLiteMaintenanceSettings(s directory.SQLiteMaintenanceSettings) error {
	norm, err := directory.NormalizeAndValidateSQLiteMaintenanceSettings(s)
	if err != nil {
		return err
	}
	norm.UpdatedAt = time.Now().UnixMilli()
	f.sqliteMaintSettings = norm
	f.sqliteMaintSettingsSet = true
	return nil
}

func (f *fakeDir) CreateSQLiteMaintenanceRun(r directory.SQLiteMaintenanceRun) (int64, error) {
	if f.sqliteMaintRuns == nil {
		f.sqliteMaintRuns = map[int64]directory.SQLiteMaintenanceRun{}
	}
	f.nextSQLiteMaintRunID++
	r.ID = f.nextSQLiteMaintRunID
	if r.FindingsJSON == "" {
		r.FindingsJSON = "[]"
	}
	f.sqliteMaintRuns[r.ID] = r
	return r.ID, nil
}

func (f *fakeDir) GetSQLiteMaintenanceRun(id int64) (directory.SQLiteMaintenanceRun, bool, error) {
	r, ok := f.sqliteMaintRuns[id]
	return r, ok, nil
}

func (f *fakeDir) ListSQLiteMaintenanceRuns(flt directory.SQLiteMaintenanceRunFilter) ([]directory.SQLiteMaintenanceRun, error) {
	out := []directory.SQLiteMaintenanceRun{}
	for _, r := range f.sqliteMaintRuns {
		if flt.NodeID != nil && r.NodeID != *flt.NodeID {
			continue
		}
		if flt.Status != "" && !strings.EqualFold(r.Status, flt.Status) {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FinishedAt != out[j].FinishedAt {
			return out[i].FinishedAt > out[j].FinishedAt
		}
		return out[i].ID > out[j].ID
	})
	if flt.Limit > 0 && len(out) > flt.Limit {
		out = out[:flt.Limit]
	}
	return out, nil
}

func (f *fakeDir) DeleteSQLiteMaintenanceRun(id int64) (bool, error) {
	if _, ok := f.sqliteMaintRuns[id]; !ok {
		return false, nil
	}
	delete(f.sqliteMaintRuns, id)
	return true, nil
}

func (f *fakeDir) PruneSQLiteMaintenanceRuns(cutoffMs int64) (int64, error) {
	var n int64
	for id, r := range f.sqliteMaintRuns {
		if r.FinishedAt < cutoffMs {
			delete(f.sqliteMaintRuns, id)
			n++
		}
	}
	return n, nil
}

func (f *fakeDir) GetSecurityTxtPolicy(domainID int64) (directory.SecurityTxtPolicy, bool, error) {
	p, ok := f.securityTxtPolicies[domainID]
	if !ok {
		return directory.DefaultSecurityTxtPolicy(domainID), false, nil
	}
	return p, true, nil
}

func (f *fakeDir) GetSettingsEpoch() (directory.SettingsEpoch, error) {
	if f.settingsEpoch.Epoch == 0 {
		return directory.SettingsEpoch{Epoch: 1, Reason: "initial", UpdatedBy: "system"}, nil
	}
	return f.settingsEpoch, nil
}

func (f *fakeDir) BumpSettingsEpoch(reason, updatedBy string) (directory.SettingsEpoch, error) {
	if f.settingsEpoch.Epoch == 0 {
		f.settingsEpoch.Epoch = 1
	}
	f.settingsEpoch.Epoch++
	f.settingsEpoch.Reason = reason
	f.settingsEpoch.UpdatedBy = updatedBy
	f.settingsEpoch.UpdatedAt = time.Now().Unix()
	return f.settingsEpoch, nil
}

func (f *fakeDir) CreateBenchRun(r directory.BenchRun) (int64, error) {
	f.benchNextID++
	r.ID = f.benchNextID
	f.benchRuns = append(f.benchRuns, r)
	return r.ID, nil
}

func (f *fakeDir) GetBenchRun(id int64) (directory.BenchRun, bool, error) {
	for i := range f.benchRuns {
		if f.benchRuns[i].ID == id {
			return f.benchRuns[i], true, nil
		}
	}
	return directory.BenchRun{}, false, nil
}

func (f *fakeDir) ListBenchRuns(limit int) ([]directory.BenchRun, error) {
	out := make([]directory.BenchRun, 0, len(f.benchRuns))
	for i := len(f.benchRuns) - 1; i >= 0; i-- {
		out = append(out, f.benchRuns[i])
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) DeleteBenchRun(id int64) (bool, error) {
	for i := range f.benchRuns {
		if f.benchRuns[i].ID == id {
			f.benchRuns = append(f.benchRuns[:i], f.benchRuns[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ListSecurityTxtOverrides() ([]directory.SecurityTxtPolicy, error) {
	out := []directory.SecurityTxtPolicy{}
	for id, p := range f.securityTxtPolicies {
		if id > 0 {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DomainID < out[j].DomainID })
	return out, nil
}

func (f *fakeDir) SetSecurityTxtPolicy(p directory.SecurityTxtPolicy) error {
	if f.securityTxtPolicies == nil {
		f.securityTxtPolicies = map[int64]directory.SecurityTxtPolicy{}
	}
	existing := f.securityTxtPolicies[p.DomainID]
	doc := p.ToDocument()
	if doc.PublicKeyArmor == "" {
		doc.PublicKeyArmor = existing.PGPPublicKey
	}
	norm, err := securitytxt.NormalizeAndValidate(doc, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("%w: %v", directory.ErrInvalidSecurityTxtPolicy, err)
	}
	if norm.Enabled && norm.SignMode == securitytxt.SignModeManaged && !existing.HasSigningKey {
		return fmt.Errorf("%w: signing key required", directory.ErrInvalidSecurityTxtPolicy)
	}
	saved := directory.SecurityTxtPolicy{
		DomainID: p.DomainID, Enabled: norm.Enabled, SignMode: norm.SignMode,
		Contacts: norm.Contacts, ExpiresAt: norm.ExpiresAt, AutoCanonical: norm.AutoCanonical,
		CanonicalURLs: norm.CanonicalURLs, PublishEncryptionURL: norm.PublishEncryptionURL,
		EncryptionURLs: norm.EncryptionURLs, AcknowledgmentsURLs: norm.AcknowledgmentsURLs,
		HiringURLs: norm.HiringURLs, PolicyURLs: norm.PolicyURLs,
		PreferredLanguages: norm.PreferredLanguages, Comments: norm.Comments, ExtFields: norm.ExtFields,
		PresignedBody: norm.PresignedBody, PGPPublicKey: existing.PGPPublicKey,
		PGPFingerprint: existing.PGPFingerprint, PGPKeyID: existing.PGPKeyID,
		PGPAlgorithm: existing.PGPAlgorithm, PGPExpiresAt: existing.PGPExpiresAt,
		HasSigningKey: existing.HasSigningKey, UpdatedAt: time.Now().UnixMilli(),
	}
	if norm.PublicKeyArmor != "" {
		saved.PGPPublicKey = norm.PublicKeyArmor
	}
	f.securityTxtPolicies[p.DomainID] = saved
	return nil
}

func (f *fakeDir) DeleteSecurityTxtPolicy(domainID int64) (bool, error) {
	if domainID <= 0 {
		return false, directory.ErrInvalidSecurityTxtPolicy
	}
	if _, ok := f.securityTxtPolicies[domainID]; !ok {
		return false, nil
	}
	delete(f.securityTxtPolicies, domainID)
	delete(f.securityTxtSecrets, domainID)
	return true, nil
}

func (f *fakeDir) SetSecurityTxtKey(domainID int64, pubArmor, privArmor, passphrase, fingerprint, keyID, algo string, expiresAt int64) error {
	if f.securityTxtPolicies == nil {
		f.securityTxtPolicies = map[int64]directory.SecurityTxtPolicy{}
	}
	if f.securityTxtSecrets == nil {
		f.securityTxtSecrets = map[int64]directory.SecurityTxtSigningSecrets{}
	}
	p, ok := f.securityTxtPolicies[domainID]
	if !ok {
		p = directory.DefaultSecurityTxtPolicy(domainID)
		p.SignMode = securitytxt.SignModeManaged
	}
	p.PGPPublicKey = pubArmor
	p.PGPFingerprint = fingerprint
	p.PGPKeyID = keyID
	p.PGPAlgorithm = algo
	p.PGPExpiresAt = expiresAt
	p.HasSigningKey = true
	p.UpdatedAt = time.Now().UnixMilli()
	f.securityTxtPolicies[domainID] = p
	f.securityTxtSecrets[domainID] = directory.SecurityTxtSigningSecrets{
		PublicKeyArmor: pubArmor, PrivateKeyArmor: privArmor, Passphrase: passphrase, Fingerprint: fingerprint,
	}
	return nil
}

func (f *fakeDir) GetSecurityTxtSigningSecrets(domainID int64) (directory.SecurityTxtSigningSecrets, bool, error) {
	s, ok := f.securityTxtSecrets[domainID]
	return s, ok, nil
}

func (f *fakeDir) DeleteSecurityTxtKey(domainID int64) (bool, error) {
	p, ok := f.securityTxtPolicies[domainID]
	if !ok {
		return false, nil
	}
	p.PGPPublicKey = ""
	p.PGPFingerprint = ""
	p.PGPKeyID = ""
	p.PGPAlgorithm = ""
	p.PGPExpiresAt = 0
	p.HasSigningKey = false
	if p.SignMode == securitytxt.SignModeManaged {
		p.SignMode = securitytxt.SignModeUnsigned
	}
	f.securityTxtPolicies[domainID] = p
	delete(f.securityTxtSecrets, domainID)
	return true, nil
}

func (f *fakeDir) ListDomainCannedResponses(domainID int64) ([]directory.CannedResponse, error) {
	if err := f.readErrs["ListDomainCannedResponses"]; err != nil {
		return nil, err
	}
	var out []directory.CannedResponse
	for _, cr := range f.cannedResponses {
		if cr.DomainID == domainID {
			out = append(out, f.hydrateFakeCanned(cr))
		}
	}
	return out, nil
}

func (f *fakeDir) hydrateFakeCanned(cr directory.CannedResponse) directory.CannedResponse {
	var atts []directory.CannedResponseAttachment
	for i := range f.cannedAttachments {
		if f.cannedAttachments[i].CannedID == cr.ID {
			meta := f.cannedAttachments[i]
			meta.Data = nil
			atts = append(atts, meta)
		}
	}
	cr.Attachments = atts
	return cr
}

func (f *fakeDir) GetCannedResponse(domainID, id int64) (directory.CannedResponse, bool, error) {
	if err := f.readErrs["GetCannedResponse"]; err != nil {
		return directory.CannedResponse{}, false, err
	}
	for i := range f.cannedResponses {
		if f.cannedResponses[i].DomainID == domainID && f.cannedResponses[i].ID == id {
			return f.hydrateFakeCanned(f.cannedResponses[i]), true, nil
		}
	}
	return directory.CannedResponse{}, false, nil
}

func (f *fakeDir) fakeWorkspacesInDomain(domainID int64, wsIDs []string) bool {
	for _, id := range wsIDs {
		ws, ok := f.workspaces[id]
		if !ok || ws.DomainID != domainID {
			return false
		}
	}
	return true
}

func (f *fakeDir) CreateDomainCannedResponse(cr directory.CannedResponse) (int64, error) {
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		return 0, err
	}
	if !f.fakeWorkspacesInDomain(cr.DomainID, cr.WorkspaceIDs) {
		return 0, directory.ErrInvalidCannedWorkspace
	}
	if f.hasCannedConflict(cr) {
		return 0, directory.ErrDuplicateCannedResponse
	}
	f.cannedSeq++
	cr.ID = f.cannedSeq
	now := time.Now().Unix()
	cr.CreatedAt, cr.UpdatedAt = now, now
	f.cannedResponses = append(f.cannedResponses, cr)
	return cr.ID, nil
}

func cannedKeyMatches(cur, cr directory.CannedResponse) bool {
	return strings.EqualFold(cur.Name, cr.Name) || (cr.Shortcut != "" && cur.Shortcut == cr.Shortcut)
}

func cannedScopesOverlap(cur, cr directory.CannedResponse) bool {
	if cr.Scope == directory.CannedScopePersonal {
		return cur.Scope == directory.CannedScopePersonal && cur.OwnerEmail == cr.OwnerEmail
	}
	return cur.Scope != directory.CannedScopePersonal
}

func (f *fakeDir) hasCannedConflict(cr directory.CannedResponse) bool {
	for i := range f.cannedResponses {
		cur := f.cannedResponses[i]
		if cur.DomainID != cr.DomainID || cur.ID == cr.ID {
			continue
		}
		if cannedScopesOverlap(cur, cr) && cannedKeyMatches(cur, cr) {
			return true
		}
	}
	return false
}

func (f *fakeDir) UpdateDomainCannedResponse(cr directory.CannedResponse) (bool, error) {
	if err := directory.ValidateCannedResponse(&cr); err != nil {
		return false, err
	}
	if !f.fakeWorkspacesInDomain(cr.DomainID, cr.WorkspaceIDs) {
		return false, directory.ErrInvalidCannedWorkspace
	}
	if f.hasCannedConflict(cr) {
		return false, directory.ErrDuplicateCannedResponse
	}
	for i := range f.cannedResponses {
		if f.cannedResponses[i].ID == cr.ID && f.cannedResponses[i].DomainID == cr.DomainID {
			cr.CreatedAt = f.cannedResponses[i].CreatedAt
			cr.UpdatedAt = time.Now().Unix()
			f.cannedResponses[i] = cr
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DeleteDomainCannedResponse(domainID, id int64) (bool, error) {
	for i := range f.cannedResponses {
		if f.cannedResponses[i].ID == id && f.cannedResponses[i].DomainID == domainID {
			f.cannedResponses = append(f.cannedResponses[:i], f.cannedResponses[i+1:]...)
			kept := f.cannedAttachments[:0]
			for j := range f.cannedAttachments {
				if f.cannedAttachments[j].CannedID != id {
					kept = append(kept, f.cannedAttachments[j])
				}
			}
			f.cannedAttachments = kept
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) AddCannedResponseAttachment(domainID, cannedID int64, filename string, data []byte) (directory.CannedResponseAttachment, error) {
	cleanName, safeCT, sum, err := directory.ValidateCannedAttachment(filename, data)
	if err != nil {
		return directory.CannedResponseAttachment{}, err
	}
	if _, found, err := f.GetCannedResponse(domainID, cannedID); err != nil {
		return directory.CannedResponseAttachment{}, err
	} else if !found {
		return directory.CannedResponseAttachment{}, directory.ErrCannedResponseNotFound
	}
	count, total := 0, 0
	for i := range f.cannedAttachments {
		if f.cannedAttachments[i].CannedID == cannedID {
			count++
			total += f.cannedAttachments[i].SizeBytes
		}
	}
	if count >= directory.MaxCannedAttachments || total+len(data) > directory.MaxCannedTotalAttachmentBytes {
		return directory.CannedResponseAttachment{}, directory.ErrCannedAttachmentLimit
	}
	f.cannedAttSeq++
	att := directory.CannedResponseAttachment{
		ID: f.cannedAttSeq, CannedID: cannedID, Filename: cleanName, ContentType: safeCT,
		SizeBytes: len(data), SHA256: sum, CreatedAt: time.Now().Unix(), Data: append([]byte(nil), data...),
	}
	f.cannedAttachments = append(f.cannedAttachments, att)
	meta := att
	meta.Data = nil
	return meta, nil
}

func (f *fakeDir) GetCannedResponseAttachment(domainID, cannedID, attID int64) (directory.CannedResponseAttachment, bool, error) {
	if _, found, err := f.GetCannedResponse(domainID, cannedID); err != nil || !found {
		return directory.CannedResponseAttachment{}, false, err
	}
	for i := range f.cannedAttachments {
		if f.cannedAttachments[i].CannedID == cannedID && f.cannedAttachments[i].ID == attID {
			return f.cannedAttachments[i], true, nil
		}
	}
	return directory.CannedResponseAttachment{}, false, nil
}

func (f *fakeDir) DeleteCannedResponseAttachment(domainID, cannedID, attID int64) (bool, error) {
	if _, found, err := f.GetCannedResponse(domainID, cannedID); err != nil || !found {
		return false, err
	}
	for i := range f.cannedAttachments {
		if f.cannedAttachments[i].CannedID == cannedID && f.cannedAttachments[i].ID == attID {
			f.cannedAttachments = append(f.cannedAttachments[:i], f.cannedAttachments[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
	f.auditMu.Lock()
	defer f.auditMu.Unlock()
	if err := f.readErrs["RecordAuditEvent"]; err != nil {
		return 0, err
	}
	if ev.OccurredAt == 0 {
		ev.OccurredAt = time.Now().Unix()
	}
	if ev.Outcome == "" {
		ev.Outcome = directory.AuditOutcomeSuccess
	}
	if ev.ActorType == "" {
		ev.ActorType = directory.AuditActorAdmin
	}
	if ev.DetailsJSON == "" {
		ev.DetailsJSON = "{}"
	}
	prevHash := directory.AuditGenesisHash
	if len(f.auditEvents) > 0 {
		prevHash = f.auditEvents[len(f.auditEvents)-1].EventHash
	} else if f.auditSettings.PrunedAnchorHash != "" {
		prevHash = f.auditSettings.PrunedAnchorHash
	}
	ev.ID = int64(len(f.auditEvents) + 1)
	ev.PrevHash = prevHash
	ev.EventHash = directory.ComputeAuditHash(prevHash, ev)
	f.auditEvents = append(f.auditEvents, ev)
	return ev.ID, nil
}

func eqOrEmpty(val, want string) bool {
	return want == "" || val == want
}

func (f *fakeDir) auditMatchesFilter(ev directory.AuditEvent, flt directory.AuditFilter) bool {
	if !flt.AllScopes && !slices.Contains(flt.OrgIDs, ev.OrgID) && !slices.Contains(flt.DomainIDs, ev.DomainID) {
		return false
	}
	if !eqOrEmpty(ev.Source, flt.Source) || !eqOrEmpty(ev.Category, flt.Category) {
		return false
	}
	if !eqOrEmpty(ev.Action, flt.Action) || !eqOrEmpty(ev.Outcome, flt.Outcome) {
		return false
	}
	return f.auditMatchesIdentityAndTime(ev, flt)
}

func (f *fakeDir) auditMatchesIdentityAndTime(ev directory.AuditEvent, flt directory.AuditFilter) bool {
	if !eqOrEmpty(ev.Actor, flt.Actor) || !eqOrEmpty(ev.Target, flt.Target) {
		return false
	}
	if flt.AuthTokenID > 0 && ev.AuthTokenID != flt.AuthTokenID {
		return false
	}
	if !eqOrEmpty(ev.SessionID, flt.SessionID) || !eqOrEmpty(ev.CorrelationID, flt.CorrelationID) || !eqOrEmpty(ev.RemoteIP, flt.RemoteIP) {
		return false
	}
	return f.auditMatchesBoundsAndQuery(ev, flt)
}

func (f *fakeDir) auditMatchesBoundsAndQuery(ev directory.AuditEvent, flt directory.AuditFilter) bool {
	if flt.Since > 0 && ev.OccurredAt < flt.Since {
		return false
	}
	if flt.Until > 0 && ev.OccurredAt > flt.Until {
		return false
	}
	if flt.Query == "" {
		return true
	}
	q := strings.ToLower(flt.Query)
	return strings.Contains(strings.ToLower(ev.Actor), q) ||
		strings.Contains(strings.ToLower(ev.Target), q) ||
		strings.Contains(strings.ToLower(ev.Action), q) ||
		strings.Contains(strings.ToLower(ev.AuthTokenName), q) ||
		strings.Contains(strings.ToLower(ev.DetailsJSON), q)
}

func (f *fakeDir) ListAuditEvents(flt directory.AuditFilter) ([]directory.AuditEvent, int, error) {
	f.auditMu.Lock()
	defer f.auditMu.Unlock()
	if err := f.readErrs["ListAuditEvents"]; err != nil {
		return nil, 0, err
	}
	if !flt.AllScopes && len(flt.OrgIDs) == 0 && len(flt.DomainIDs) == 0 {
		return []directory.AuditEvent{}, 0, nil
	}
	var matched []directory.AuditEvent
	for idx := range slices.Backward(f.auditEvents) {
		if f.auditMatchesFilter(f.auditEvents[idx], flt) {
			matched = append(matched, f.auditEvents[idx])
		}
	}
	limit := flt.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	offset := min(max(flt.Offset, 0), len(matched))
	end := min(offset+limit, len(matched))
	return matched[offset:end], len(matched), nil
}

func (f *fakeDir) GetAuditEvent(id int64) (directory.AuditEvent, bool, error) {
	f.auditMu.Lock()
	defer f.auditMu.Unlock()
	if err := f.readErrs["GetAuditEvent"]; err != nil {
		return directory.AuditEvent{}, false, err
	}
	for idx := range f.auditEvents {
		if f.auditEvents[idx].ID == id {
			return f.auditEvents[idx], true, nil
		}
	}
	return directory.AuditEvent{}, false, nil
}

func (f *fakeDir) VerifyAuditChain() (directory.AuditVerifyResult, error) {
	f.auditMu.Lock()
	defer f.auditMu.Unlock()
	if err := f.readErrs["VerifyAuditChain"]; err != nil {
		return directory.AuditVerifyResult{}, err
	}
	res := directory.AuditVerifyResult{Valid: true, PrunedThroughID: f.auditSettings.PrunedThroughID}
	prev := directory.AuditGenesisHash
	if f.auditSettings.PrunedAnchorHash != "" {
		prev = f.auditSettings.PrunedAnchorHash
	}
	for i, ev := range f.auditEvents {
		if i == 0 {
			res.FirstID = ev.ID
		}
		res.LastID = ev.ID
		res.Checked++
		if ev.PrevHash != prev || directory.ComputeAuditHash(ev.PrevHash, ev) != ev.EventHash {
			res.Valid, res.BrokenID, res.Reason = false, ev.ID, "hash mismatch"
			return res, nil
		}
		prev = ev.EventHash
	}
	return res, nil
}

func (f *fakeDir) GetAuditSettings() (directory.AuditSettings, bool, error) {
	if err := f.readErrs["GetAuditSettings"]; err != nil {
		return directory.AuditSettings{}, false, err
	}
	if !f.auditSettingsFound {
		return directory.AuditSettings{RetentionDays: directory.DefaultAuditRetentionDays}, false, nil
	}
	return f.auditSettings, true, nil
}

func (f *fakeDir) SetAuditRetentionDays(days int) error {
	if days < 0 {
		return errors.New("audit retention days must be >= 0")
	}
	f.auditSettings.RetentionDays = days
	f.auditSettings.UpdatedAt = time.Now().Unix()
	f.auditSettingsFound = true
	return nil
}

func (f *fakeDir) ListServers() ([]directory.Server, error) {
	if err := f.readErrs["ListServers"]; err != nil {
		return nil, err
	}
	return f.servers, nil
}

func (f *fakeDir) GetServer(id int) (directory.Server, bool, error) {
	if err := f.readErrs["GetServer"]; err != nil {
		return directory.Server{}, false, err
	}
	for idx := range f.servers {
		if f.servers[idx].ID == id {
			return f.servers[idx], true, nil
		}
	}
	return directory.Server{}, false, nil
}

func (f *fakeDir) UpsertServer(s directory.Server) error {
	if err := directory.ValidateServer(s); err != nil {
		return err
	}
	if s.IsDefault {
		for idx := range f.servers {
			f.servers[idx].IsDefault = false
		}
	}
	for idx := range f.servers {
		if f.servers[idx].ID == s.ID {
			f.servers[idx] = s
			return nil
		}
	}
	f.servers = append(f.servers, s)
	return nil
}

func (f *fakeDir) DeleteServer(id int) (bool, error) {
	if id == 0 {
		return false, errors.New("primary node 0 cannot be deleted")
	}
	if f.domainDetail.Homeserver == id || f.userDetail.Homeserver == id {
		return false, directory.ErrServerInUse
	}
	for idx := range f.servers {
		if f.servers[idx].ID == id {
			f.servers = append(f.servers[:idx], f.servers[idx+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) GetCalendarSharingSettings() (directory.CalendarSharingSettings, bool, error) {
	if err := f.readErrs["GetCalendarSharingSettings"]; err != nil {
		return directory.CalendarSharingSettings{}, false, err
	}
	return f.calendarSharing, f.calendarSharingFound, nil
}

func (f *fakeDir) SetCalendarSharingSettings(s directory.CalendarSharingSettings) error {
	f.calendarSharing = s
	f.calendarSharingFound = true
	return nil
}

func (f *fakeDir) GetUnsubscribeSettings() (directory.UnsubscribeSettings, bool, error) {
	if err := f.readErrs["GetUnsubscribeSettings"]; err != nil {
		return directory.UnsubscribeSettings{}, false, err
	}
	return f.unsubscribeSettings, f.unsubscribeSettingsFound, nil
}

func (f *fakeDir) SetUnsubscribeSettings(s directory.UnsubscribeSettings) error {
	f.unsubscribeSettings = s
	f.unsubscribeSettingsFound = true
	return nil
}

func (f *fakeDir) GetRSSSettings() (directory.RSSSettings, bool, error) {
	if err := f.readErrs["GetRSSSettings"]; err != nil {
		return directory.RSSSettings{}, false, err
	}
	return f.rssSettings, f.rssSettingsFound, nil
}

func (f *fakeDir) SetRSSSettings(s directory.RSSSettings) error {
	f.rssSettings = s
	f.rssSettingsFound = true
	return nil
}

func (f *fakeDir) GetTeamOOOSettings() (directory.TeamOOOSettings, bool, error) {
	if err := f.readErrs["GetTeamOOOSettings"]; err != nil {
		return directory.TeamOOOSettings{}, false, err
	}
	return f.teamOOOSettings, f.teamOOOSettingsFound, nil
}

func (f *fakeDir) SetTeamOOOSettings(s directory.TeamOOOSettings) error {
	f.teamOOOSettings = s
	f.teamOOOSettingsFound = true
	return nil
}

func (f *fakeDir) GetKanbanSettings() (directory.KanbanSettings, bool, error) {
	if err := f.readErrs["GetKanbanSettings"]; err != nil {
		return directory.KanbanSettings{}, false, err
	}
	return f.kanbanSettings, f.kanbanSettingsFound, nil
}

func (f *fakeDir) SetKanbanSettings(s directory.KanbanSettings) error {
	f.kanbanSettings = s
	f.kanbanSettingsFound = true
	return nil
}

func (f *fakeDir) GetLeaveRequest(id int64) (directory.LeaveRequest, bool, error) {
	lr, ok := f.leaveRequests[id]
	return lr, ok, nil
}

func (f *fakeDir) ListLeaveRequests(flt directory.LeaveRequestFilter) ([]directory.LeaveRequest, error) {
	out := make([]directory.LeaveRequest, 0)
	for _, lr := range f.leaveRequests {
		if flt.Status != "" && lr.Status != flt.Status {
			continue
		}
		if len(flt.DomainIDs) > 0 && !containsInt64(flt.DomainIDs, lr.DomainID) {
			continue
		}
		out = append(out, lr)
	}
	return out, nil
}

func (f *fakeDir) DecideLeaveRequest(id int64, nextStatus, decidedBy, note string) (directory.LeaveRequest, bool, error) {
	lr, ok := f.leaveRequests[id]
	if !ok {
		return directory.LeaveRequest{}, false, nil
	}
	lr.Status = nextStatus
	lr.DecidedBy = decidedBy
	lr.DecisionNote = note
	f.leaveRequests[id] = lr
	return lr, true, nil
}

func (f *fakeDir) SetLeaveCalendarEventID(id, eventID int64) error {
	lr := f.leaveRequests[id]
	lr.CalendarEventID = eventID
	f.leaveRequests[id] = lr
	return nil
}

func (f *fakeDir) GetPrivacyProxySettings() (directory.PrivacyProxySettings, bool, error) {
	if err := f.readErrs["GetPrivacyProxySettings"]; err != nil {
		return directory.PrivacyProxySettings{}, false, err
	}
	return f.privacyProxySettings, f.privacyProxyFound, nil
}

func (f *fakeDir) SetPrivacyProxySettings(s directory.PrivacyProxySettings) error {
	f.privacyProxySettings = s
	f.privacyProxyFound = true
	return nil
}

func (f *fakeDir) GetDocumentPreviewSettings() (directory.DocumentPreviewSettings, bool, error) {
	if err := f.readErrs["GetDocumentPreviewSettings"]; err != nil {
		return directory.DocumentPreviewSettings{}, false, err
	}
	if !f.docPreviewFound {
		return directory.DefaultDocumentPreviewSettings(), false, nil
	}
	return f.docPreviewSettings, true, nil
}

func (f *fakeDir) SetDocumentPreviewSettings(s directory.DocumentPreviewSettings) error {
	prev := f.docPreviewSettings.OnlyOfficeJWTSecret
	s.OnlyOfficeURL = strings.TrimRight(strings.TrimSpace(s.OnlyOfficeURL), "/")
	s.OnlyOfficePublicBaseURL = strings.TrimRight(strings.TrimSpace(s.OnlyOfficePublicBaseURL), "/")
	switch {
	case s.ClearOnlyOfficeJWTSecret:
		s.OnlyOfficeJWTSecret = ""
	case strings.TrimSpace(s.OnlyOfficeJWTSecretInput) != "":
		s.OnlyOfficeJWTSecret = strings.TrimSpace(s.OnlyOfficeJWTSecretInput)
	case strings.TrimSpace(s.OnlyOfficeJWTSecret) == "":
		s.OnlyOfficeJWTSecret = prev
	}
	s.OnlyOfficeJWTSecretInput = ""
	s.ClearOnlyOfficeJWTSecret = false
	s.OnlyOfficeJWTSecretSet = s.OnlyOfficeJWTSecret != ""
	f.docPreviewSettings = s
	f.docPreviewFound = true
	return nil
}

func (f *fakeDir) GetRecurringMailSettings() (directory.RecurringMailSettings, bool, error) {
	if err := f.readErrs["GetRecurringMailSettings"]; err != nil {
		return directory.RecurringMailSettings{}, false, err
	}
	if !f.recurringMailFound {
		return directory.DefaultRecurringMailSettings(), false, nil
	}
	return f.recurringMailSettings, true, nil
}

func (f *fakeDir) SetRecurringMailSettings(s directory.RecurringMailSettings) error {
	f.recurringMailSettings = s
	f.recurringMailFound = true
	return nil
}

func (f *fakeDir) GetStructuredCardSettings() (directory.StructuredCardSettings, bool, error) {
	if err := f.readErrs["GetStructuredCardSettings"]; err != nil {
		return directory.StructuredCardSettings{}, false, err
	}
	if !f.structuredCardFound {
		return directory.DefaultStructuredCardSettings(), false, nil
	}
	return f.structuredCardSettings, true, nil
}

func (f *fakeDir) SetStructuredCardSettings(s directory.StructuredCardSettings) error {
	f.structuredCardSettings = s
	f.structuredCardFound = true
	return nil
}

func (f *fakeDir) GetMeetingPollSettings() (directory.MeetingPollSettings, bool, error) {
	if err := f.readErrs["GetMeetingPollSettings"]; err != nil {
		return directory.MeetingPollSettings{}, false, err
	}
	if !f.meetingPollFound {
		return directory.DefaultMeetingPollSettings(), false, nil
	}
	return f.meetingPollSettings, true, nil
}

func (f *fakeDir) SetMeetingPollSettings(s directory.MeetingPollSettings) error {
	f.meetingPollSettings = s
	f.meetingPollFound = true
	return nil
}

func (f *fakeDir) AdminListMeetingPolls(organizer, status string, limit int) ([]directory.MeetingPoll, error) {
	var out []directory.MeetingPoll
	for i := range f.meetingPolls {
		p := f.meetingPolls[i]
		if organizer != "" && !strings.EqualFold(p.OrganizerEmail, organizer) {
			continue
		}
		if status != "" && !strings.EqualFold(p.Status, status) {
			continue
		}
		out = append(out, p)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) GetVotingButtonSettings() (directory.VotingButtonSettings, bool, error) {
	if err := f.readErrs["GetVotingButtonSettings"]; err != nil {
		return directory.VotingButtonSettings{}, false, err
	}
	if !f.votingButtonFound {
		return directory.DefaultVotingButtonSettings(), false, nil
	}
	return f.votingButtonSettings, true, nil
}

func (f *fakeDir) SetVotingButtonSettings(s directory.VotingButtonSettings) error {
	f.votingButtonSettings = s
	f.votingButtonFound = true
	return nil
}

func (f *fakeDir) GetContactDedupSettings() (directory.ContactDedupSettings, bool, error) {
	if err := f.readErrs["GetContactDedupSettings"]; err != nil {
		return directory.ContactDedupSettings{}, false, err
	}
	if !f.contactDedupFound {
		return directory.DefaultContactDedupSettings(), false, nil
	}
	return f.contactDedupSettings, true, nil
}

func (f *fakeDir) SetContactDedupSettings(s directory.ContactDedupSettings) error {
	f.contactDedupSettings = s
	f.contactDedupFound = true
	return nil
}

func (f *fakeDir) CreateContactMergeRecord(rec directory.ContactMergeRecord) (int64, error) {
	rec.ID = int64(len(f.contactMergeRecords) + 1)
	f.contactMergeRecords = append(f.contactMergeRecords, rec)
	return rec.ID, nil
}

func (f *fakeDir) ListContactMergeRecords(mailboxEmail string, limit int) ([]directory.ContactMergeRecord, error) {
	out := []directory.ContactMergeRecord{}
	for _, r := range slices.Backward(f.contactMergeRecords) {

		if !strings.EqualFold(r.MailboxEmail, mailboxEmail) {
			continue
		}
		r.SnapshotJSON = ""
		out = append(out, r)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) GetContactMergeRecordForMailbox(id int64, mailboxEmail string) (directory.ContactMergeRecord, bool, error) {
	for i := range f.contactMergeRecords {
		r := f.contactMergeRecords[i]
		if r.ID == id && strings.EqualFold(r.MailboxEmail, mailboxEmail) {
			return r, true, nil
		}
	}
	return directory.ContactMergeRecord{}, false, nil
}

func (f *fakeDir) MarkContactMergeUndone(id int64, mailboxEmail string) (bool, error) {
	for i := range f.contactMergeRecords {
		if f.contactMergeRecords[i].ID == id && strings.EqualFold(f.contactMergeRecords[i].MailboxEmail, mailboxEmail) && !f.contactMergeRecords[i].Undone {
			f.contactMergeRecords[i].Undone = true
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) GetRoomKioskSettings() (directory.RoomKioskSettings, bool, error) {
	if err := f.readErrs["GetRoomKioskSettings"]; err != nil {
		return directory.RoomKioskSettings{}, false, err
	}
	if !f.roomKioskSettingsFound {
		return directory.DefaultRoomKioskSettings(), false, nil
	}
	return f.roomKioskSettings, true, nil
}

func (f *fakeDir) SetRoomKioskSettings(s directory.RoomKioskSettings) error {
	f.roomKioskSettings = s
	f.roomKioskSettingsFound = true
	return nil
}

func (f *fakeDir) GetRoomKioskConfig(roomEmail string) (directory.RoomKioskConfig, bool, error) {
	if f.roomKioskConfigs == nil {
		return directory.RoomKioskConfig{}, false, nil
	}
	c, ok := f.roomKioskConfigs[strings.ToLower(strings.TrimSpace(roomEmail))]
	return c, ok, nil
}

func (f *fakeDir) GetRoomKioskConfigBySlug(slug string) (directory.RoomKioskConfig, bool, error) {
	for _, c := range f.roomKioskConfigs {
		if strings.EqualFold(c.Slug, strings.TrimSpace(slug)) {
			return c, true, nil
		}
	}
	return directory.RoomKioskConfig{}, false, nil
}

func (f *fakeDir) ListRoomKioskConfigs() ([]directory.RoomKioskConfig, error) {
	out := []directory.RoomKioskConfig{}
	for _, c := range f.roomKioskConfigs {
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeDir) UpsertRoomKioskConfig(cfg directory.RoomKioskConfig) (directory.RoomKioskConfig, error) {
	if err := directory.ValidateRoomKioskConfig(cfg); err != nil {
		return directory.RoomKioskConfig{}, err
	}
	if f.roomKioskConfigs == nil {
		f.roomKioskConfigs = map[string]directory.RoomKioskConfig{}
	}
	if cfg.KioskToken == "" {
		if prev, ok := f.roomKioskConfigs[cfg.RoomEmail]; ok && prev.KioskToken != "" {
			cfg.KioskToken = prev.KioskToken
		} else {
			tok, err := directory.GenerateRoomKioskToken()
			if err != nil {
				return directory.RoomKioskConfig{}, err
			}
			cfg.KioskToken = tok
		}
	}
	cfg.HasPIN = cfg.PINHash != ""
	f.roomKioskConfigs[strings.ToLower(cfg.RoomEmail)] = cfg
	return cfg, nil
}

func (f *fakeDir) RotateRoomKioskToken(roomEmail string) (string, bool, error) {
	key := strings.ToLower(strings.TrimSpace(roomEmail))
	cfg, ok := f.roomKioskConfigs[key]
	if !ok {
		return "", false, nil
	}
	tok, err := directory.GenerateRoomKioskToken()
	if err != nil {
		return "", false, err
	}
	cfg.KioskToken = tok
	f.roomKioskConfigs[key] = cfg
	return tok, true, nil
}

func (f *fakeDir) UpsertRoomMeetingCheckin(rec directory.RoomMeetingCheckin) (directory.RoomMeetingCheckin, error) {
	for i := range f.roomCheckins {
		if f.roomCheckins[i].RoomEmail == rec.RoomEmail && f.roomCheckins[i].ICalUID == rec.ICalUID && f.roomCheckins[i].OccurrenceStart == rec.OccurrenceStart {
			f.roomCheckins[i] = rec
			return rec, nil
		}
	}
	rec.ID = int64(len(f.roomCheckins) + 1)
	f.roomCheckins = append(f.roomCheckins, rec)
	return rec, nil
}

func (f *fakeDir) GetRoomMeetingCheckin(roomEmail, icalUID string, occStart int64) (directory.RoomMeetingCheckin, bool, error) {
	for i := range f.roomCheckins {
		r := f.roomCheckins[i]
		if r.RoomEmail == roomEmail && r.ICalUID == icalUID && r.OccurrenceStart == occStart {
			return r, true, nil
		}
	}
	return directory.RoomMeetingCheckin{}, false, nil
}

func (f *fakeDir) ListRoomMeetingCheckins(roomEmail string, _ int) ([]directory.RoomMeetingCheckin, error) {
	out := []directory.RoomMeetingCheckin{}
	for i := range f.roomCheckins {
		if roomEmail == "" || strings.EqualFold(f.roomCheckins[i].RoomEmail, roomEmail) {
			out = append(out, f.roomCheckins[i])
		}
	}
	return out, nil
}

func (f *fakeDir) TryClaimRoomAutoRelease(rec directory.RoomMeetingCheckin) (bool, error) {
	_, ok, err := f.GetRoomMeetingCheckin(rec.RoomEmail, rec.ICalUID, rec.OccurrenceStart)
	if err != nil {
		return false, err
	}
	if ok {
		return false, nil
	}
	rec.Status = directory.RoomCheckinStatusReleased
	f.roomCheckins = append(f.roomCheckins, rec)
	return true, nil
}

func (f *fakeDir) ListCateringCatalogItems(_ int64, activeOnly bool) ([]directory.CateringCatalogItem, error) {
	out := []directory.CateringCatalogItem{}
	for _, it := range f.cateringItems {
		if !activeOnly || it.Active {
			out = append(out, it)
		}
	}
	return out, nil
}

func (f *fakeDir) GetCateringCatalogItem(id int64) (directory.CateringCatalogItem, bool, error) {
	it, ok := f.cateringItems[id]
	return it, ok, nil
}

func (f *fakeDir) CreateCateringCatalogItem(item directory.CateringCatalogItem) (int64, error) {
	if strings.TrimSpace(item.Name) == "" {
		return 0, errors.New("name required")
	}
	if f.cateringItems == nil {
		f.cateringItems = map[int64]directory.CateringCatalogItem{}
	}
	f.nextCateringID++
	item.ID = f.nextCateringID
	f.cateringItems[item.ID] = item
	return item.ID, nil
}

func (f *fakeDir) UpdateCateringCatalogItem(item directory.CateringCatalogItem) (bool, error) {
	if _, ok := f.cateringItems[item.ID]; !ok {
		return false, nil
	}
	f.cateringItems[item.ID] = item
	return true, nil
}

func (f *fakeDir) DeleteCateringCatalogItem(id int64) (bool, error) {
	if _, ok := f.cateringItems[id]; !ok {
		return false, nil
	}
	delete(f.cateringItems, id)
	return true, nil
}

func (f *fakeDir) CreateRoomServiceRequest(req directory.RoomServiceRequest) (int64, error) {
	if f.roomServiceRequests == nil {
		f.roomServiceRequests = map[int64]directory.RoomServiceRequest{}
	}
	f.nextRoomServiceID++
	req.ID = f.nextRoomServiceID
	f.roomServiceRequests[req.ID] = req
	return req.ID, nil
}

func (f *fakeDir) GetRoomServiceRequest(id int64) (directory.RoomServiceRequest, bool, error) {
	r, ok := f.roomServiceRequests[id]
	return r, ok, nil
}

func (f *fakeDir) ListRoomServiceRequests(roomEmail, requesterEmail, status string, _ int) ([]directory.RoomServiceRequest, error) {
	out := []directory.RoomServiceRequest{}
	for _, r := range f.roomServiceRequests {
		if roomEmail != "" && !strings.EqualFold(r.RoomEmail, roomEmail) {
			continue
		}
		if requesterEmail != "" && !strings.EqualFold(r.RequesterEmail, requesterEmail) {
			continue
		}
		if status != "" && r.Status != status {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeDir) UpdateRoomServiceRequestStatus(id int64, status string) (bool, error) {
	if !directory.IsValidRoomServiceStatus(status) {
		return false, errors.New("invalid status")
	}
	r, ok := f.roomServiceRequests[id]
	if !ok {
		return false, nil
	}
	r.Status = status
	f.roomServiceRequests[id] = r
	return true, nil
}

func (f *fakeDir) AutoCancelRoomServiceRequestsForOccurrence(roomEmail, icalUID string, occStart int64) ([]directory.RoomServiceRequest, error) {
	out := []directory.RoomServiceRequest{}
	for id, r := range f.roomServiceRequests {
		if r.RoomEmail == roomEmail && r.ICalUID == icalUID && r.OccurrenceStart == occStart && r.Status == directory.RoomServiceStatusRequested {
			r.Status = directory.RoomServiceStatusAutoCancelled
			f.roomServiceRequests[id] = r
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeDir) AdminListVotingMessages(organizer string, limit int) ([]directory.VotingMessage, error) {
	var out []directory.VotingMessage
	for i := range f.votingMessages {
		m := f.votingMessages[i]
		if organizer != "" && !strings.EqualFold(m.OrganizerEmail, organizer) {
			continue
		}
		out = append(out, m)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) ensureWorkspaces() {
	if f.workspaces == nil {
		f.workspaces = make(map[string]directory.TeamWorkspace)
	}
}

func (f *fakeDir) ListTeamWorkspaces(flt directory.TeamWorkspaceFilter) ([]directory.TeamWorkspace, error) {
	f.ensureWorkspaces()
	var out []directory.TeamWorkspace
	for _, ws := range f.workspaces {
		if !fakeWorkspaceMatch(ws, flt) {
			continue
		}
		out = append(out, ws)
	}
	return out, nil
}

func fakeWorkspaceMatch(ws directory.TeamWorkspace, flt directory.TeamWorkspaceFilter) bool {
	if !flt.All && !slices.Contains(flt.DomainIDs, ws.DomainID) {
		return false
	}
	if flt.Status != "" && ws.Status != flt.Status {
		return false
	}
	if flt.Category != "" && ws.Category != flt.Category {
		return false
	}
	if flt.Query != "" {
		q := strings.ToLower(flt.Query)
		return strings.Contains(strings.ToLower(ws.Name), q) ||
			strings.Contains(strings.ToLower(ws.Address), q) ||
			strings.Contains(strings.ToLower(ws.ClientName), q)
	}
	return true
}

func (f *fakeDir) ListTeamWorkspacesForMember(memberEmail string) ([]directory.TeamWorkspace, error) {
	f.ensureWorkspaces()
	target := strings.ToLower(strings.TrimSpace(memberEmail))
	var out []directory.TeamWorkspace
	for _, ws := range f.workspaces {
		for _, m := range ws.Members {
			if strings.EqualFold(m.Email, target) {
				cp := ws
				cp.CallerRole = m.Role
				out = append(out, cp)
				break
			}
		}
	}
	return out, nil
}

func (f *fakeDir) GetTeamWorkspace(idOrAddr string) (directory.TeamWorkspace, bool, error) {
	f.ensureWorkspaces()
	key := strings.ToLower(strings.TrimSpace(idOrAddr))
	for _, ws := range f.workspaces {
		if strings.EqualFold(ws.ID, key) || strings.EqualFold(ws.Address, key) {
			return ws, true, nil
		}
	}
	return directory.TeamWorkspace{}, false, nil
}

func (f *fakeDir) CreateTeamWorkspaceRecord(ws directory.TeamWorkspace) (directory.TeamWorkspace, error) {
	f.ensureWorkspaces()
	f.nextWorkspaceSeq++
	if ws.ID == "" {
		ws.ID = fmt.Sprintf("ws_%d", f.nextWorkspaceSeq)
	}
	if ws.Address == "" {
		ws.Address = strings.ToLower(ws.Slug + "@" + ws.DomainName)
	}
	if ws.Status == "" {
		ws.Status = directory.WorkspaceStatusActive
	}
	if ws.Category == "" {
		ws.Category = directory.WorkspaceCategoryProject
	}
	if ws.DomainID == 0 {
		for _, d := range f.domains {
			if strings.EqualFold(d.Name, ws.DomainName) {
				ws.DomainID = d.ID
				break
			}
		}
	}
	f.workspaces[ws.ID] = ws
	return ws, nil
}

func (f *fakeDir) UpdateTeamWorkspace(idOrAddr string, u directory.TeamWorkspaceUpdate) (directory.TeamWorkspace, bool, error) {
	ws, found, err := f.GetTeamWorkspace(idOrAddr)
	if err != nil || !found {
		return directory.TeamWorkspace{}, found, err
	}
	if u.Name != nil {
		ws.Name = *u.Name
	}
	if u.Category != nil {
		ws.Category = *u.Category
	}
	if u.ClientName != nil {
		ws.ClientName = *u.ClientName
	}
	if u.Description != nil {
		ws.Description = *u.Description
	}
	if u.CopyToMembers != nil {
		ws.CopyToMembers = *u.CopyToMembers
	}
	if u.MemberSendAs != nil {
		ws.MemberSendAs = *u.MemberSendAs
	}
	if u.AutoSentCopy != nil {
		ws.AutoSentCopy = *u.AutoSentCopy
	}
	f.workspaces[ws.ID] = ws
	return ws, true, nil
}

func (f *fakeDir) SetTeamWorkspaceStatus(idOrAddr, status string) (directory.TeamWorkspace, bool, error) {
	ws, found, err := f.GetTeamWorkspace(idOrAddr)
	if err != nil || !found {
		return directory.TeamWorkspace{}, found, err
	}
	ws.Status = status
	if status == directory.WorkspaceStatusArchived {
		ws.ArchivedAt = time.Now().UTC().Unix()
	} else {
		ws.ArchivedAt = 0
	}
	f.workspaces[ws.ID] = ws
	return ws, true, nil
}

func (f *fakeDir) SetTeamWorkspaceMembers(idOrAddr string, members []directory.TeamWorkspaceMember, actor string) (directory.TeamWorkspace, []string, bool, error) {
	ws, found, err := f.GetTeamWorkspace(idOrAddr)
	if err != nil || !found {
		return directory.TeamWorkspace{}, nil, found, err
	}
	keep := make(map[string]bool, len(members))
	for i := range members {
		members[i].AddedBy = actor
		keep[strings.ToLower(members[i].Email)] = true
	}
	var removed []string
	for i := range ws.Members {
		if !keep[strings.ToLower(ws.Members[i].Email)] {
			removed = append(removed, ws.Members[i].Email)
		}
	}
	ws.Members = append([]directory.TeamWorkspaceMember{}, members...)
	f.workspaces[ws.ID] = ws
	return ws, removed, true, nil
}

func (f *fakeDir) DeleteTeamWorkspaceRecord(idOrAddr string) (directory.TeamWorkspace, bool, error) {
	ws, found, err := f.GetTeamWorkspace(idOrAddr)
	if err != nil || !found {
		return directory.TeamWorkspace{}, found, err
	}
	delete(f.workspaces, ws.ID)
	return ws, true, nil
}

func (f *fakeDir) AdminListRecurringMailRules(userFilter, status string, limit int) ([]directory.RecurringMailRule, error) {
	var out []directory.RecurringMailRule
	for i := range f.recurringMailRules {
		r := f.recurringMailRules[i]
		if userFilter != "" && !strings.EqualFold(r.UserEmail, userFilter) {
			continue
		}
		if status != "" && !strings.EqualFold(r.Status, status) {
			continue
		}
		out = append(out, r)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) GetMaskedEmailSettings() (directory.MaskedEmailSettings, bool, error) {
	if err := f.readErrs["GetMaskedEmailSettings"]; err != nil {
		return directory.MaskedEmailSettings{}, false, err
	}
	return f.maskedEmailSettings, f.maskedEmailSettingsFound, nil
}

func (f *fakeDir) SetMaskedEmailSettings(s directory.MaskedEmailSettings) error {
	f.maskedEmailSettings = s
	f.maskedEmailSettingsFound = true
	return nil
}

func matchesMaskedAdminQuery(m directory.MaskedEmail, domainID int64, state, needle string) bool {
	if domainID > 0 && m.DomainID != domainID {
		return false
	}
	if state != "" && m.State != state {
		return false
	}
	return needle == "" || strings.Contains(strings.ToLower(m.Email+" "+m.Username), needle)
}

func (f *fakeDir) ListMaskedEmails(domainID int64, state, search string, limit int) ([]directory.MaskedEmail, error) {
	if err := f.readErrs["ListMaskedEmails"]; err != nil {
		return nil, err
	}
	out := []directory.MaskedEmail{}
	needle := strings.ToLower(strings.TrimSpace(search))
	for _, m := range f.maskedEmails {
		if matchesMaskedAdminQuery(m, domainID, state, needle) {
			out = append(out, m)
		}
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) GetMaskedEmailByID(publicID string) (directory.MaskedEmail, bool, error) {
	m, ok := f.maskedEmails[publicID]
	return m, ok, nil
}

func (f *fakeDir) AdminSetMaskedEmailState(publicID, state string) (directory.MaskedEmail, error) {
	cur, ok := f.maskedEmails[publicID]
	if !ok {
		return directory.MaskedEmail{}, directory.ErrMaskedEmailNotFound
	}
	if cur.State == directory.MaskedEmailStateDeleted {
		return directory.MaskedEmail{}, directory.ErrMaskedEmailDeleted
	}
	if state != directory.MaskedEmailStatePending && state != directory.MaskedEmailStateEnabled &&
		state != directory.MaskedEmailStateDisabled && state != directory.MaskedEmailStateDeleted {
		return directory.MaskedEmail{}, directory.ErrMaskedEmailInvalidState
	}
	cur.State = state
	if f.maskedEmails == nil {
		f.maskedEmails = map[string]directory.MaskedEmail{}
	}
	f.maskedEmails[publicID] = cur
	return cur, nil
}

func (f *fakeDir) CreateCentralSignatureTemplate(t directory.CentralSignatureTemplate) (int64, error) {
	if f.sigTemplates == nil {
		f.sigTemplates = map[int64]directory.CentralSignatureTemplate{}
	}
	f.nextSigTplID++
	t.ID = f.nextSigTplID
	f.sigTemplates[t.ID] = directory.NormalizeCentralSignatureTemplate(t)
	return t.ID, nil
}

func (f *fakeDir) UpdateCentralSignatureTemplate(t directory.CentralSignatureTemplate) (bool, error) {
	if _, ok := f.sigTemplates[t.ID]; !ok {
		return false, nil
	}
	f.sigTemplates[t.ID] = directory.NormalizeCentralSignatureTemplate(t)
	return true, nil
}

func (f *fakeDir) DeleteCentralSignatureTemplate(id int64) (bool, error) {
	if _, ok := f.sigTemplates[id]; !ok {
		return false, nil
	}
	delete(f.sigTemplates, id)
	return true, nil
}

func (f *fakeDir) GetCentralSignatureTemplate(id int64) (directory.CentralSignatureTemplate, bool, error) {
	t, ok := f.sigTemplates[id]
	return t, ok, nil
}

func (f *fakeDir) ListActiveCentralSignatureTemplates() ([]directory.CentralSignatureTemplate, error) {
	var out []directory.CentralSignatureTemplate
	for _, t := range f.sigTemplates {
		if t.Enabled {
			out = append(out, t)
		}
	}
	return out, nil
}

func (f *fakeDir) ListCentralSignatureTemplatesForScopes(all bool, orgIDs, domIDs []int64) ([]directory.CentralSignatureTemplate, error) {
	if err := f.readErrs["ListCentralSignatureTemplatesForScopes"]; err != nil {
		return nil, err
	}
	var out []directory.CentralSignatureTemplate
	for _, t := range f.sigTemplates {
		if fakeScopeVisible(all, orgIDs, domIDs, t.ScopeType, t.ScopeID) {
			out = append(out, t)
		}
	}
	return out, nil
}

func (f *fakeDir) CreateCampaignBanner(b directory.CampaignBanner) (int64, error) {
	if f.campaignBanners == nil {
		f.campaignBanners = map[int64]directory.CampaignBanner{}
	}
	f.nextBannerID++
	b.ID = f.nextBannerID
	f.campaignBanners[b.ID] = directory.NormalizeCampaignBanner(b)
	return b.ID, nil
}

func (f *fakeDir) UpdateCampaignBanner(b directory.CampaignBanner) (bool, error) {
	if _, ok := f.campaignBanners[b.ID]; !ok {
		return false, nil
	}
	f.campaignBanners[b.ID] = directory.NormalizeCampaignBanner(b)
	return true, nil
}

func (f *fakeDir) DeleteCampaignBanner(id int64) (bool, error) {
	if _, ok := f.campaignBanners[id]; !ok {
		return false, nil
	}
	delete(f.campaignBanners, id)
	return true, nil
}

func (f *fakeDir) GetCampaignBanner(id int64) (directory.CampaignBanner, bool, error) {
	b, ok := f.campaignBanners[id]
	return b, ok, nil
}

func (f *fakeDir) ListActiveCampaignBanners(nowUnix int64) ([]directory.CampaignBanner, error) {
	var out []directory.CampaignBanner
	for _, b := range f.campaignBanners {
		if b.Enabled && (b.StartsAt == 0 || b.StartsAt <= nowUnix) && (b.EndsAt == 0 || b.EndsAt >= nowUnix) {
			out = append(out, b)
		}
	}
	return out, nil
}

func (f *fakeDir) ListCampaignBannersForScopes(all bool, orgIDs, domIDs []int64) ([]directory.CampaignBanner, error) {
	if err := f.readErrs["ListCampaignBannersForScopes"]; err != nil {
		return nil, err
	}
	var out []directory.CampaignBanner
	for _, b := range f.campaignBanners {
		if fakeScopeVisible(all, orgIDs, domIDs, b.ScopeType, b.ScopeID) {
			out = append(out, b)
		}
	}
	return out, nil
}

func fakeScopeVisible(all bool, orgIDs, domIDs []int64, scopeType string, scopeID int64) bool {
	if all {
		return true
	}
	if scopeType == directory.RuleScopeOrg {
		return containsInt64(orgIDs, scopeID)
	}
	if scopeType == directory.RuleScopeDomain {
		return containsInt64(domIDs, scopeID)
	}
	return false
}

func (f *fakeDir) UserGroupAddresses(email string) ([]string, error) {
	return f.userGroups[strings.ToLower(strings.TrimSpace(email))], nil
}

func (f *fakeDir) SenderProfile(email string) (map[string]string, error) {
	out := map[string]string{"email": email, "name": f.userProps[0x3001001F], "title": f.userProps[0x3A17001F], "department": f.userProps[0x3A18001F]}
	if i := strings.LastIndexByte(email, '@'); i >= 0 {
		out["domain"] = email[i+1:]
	}
	return out, nil
}

func (f *fakeDir) GetMailMergeSettings() (directory.MailMergeSettings, bool, error) {
	if err := f.readErrs["GetMailMergeSettings"]; err != nil {
		return directory.MailMergeSettings{}, false, err
	}
	if !f.mailMergeSettingsFound {
		return directory.DefaultMailMergeSettings(), false, nil
	}
	return f.mailMergeSettings, true, nil
}

func (f *fakeDir) SetMailMergeSettings(st directory.MailMergeSettings) error {
	f.mailMergeSettings = st
	f.mailMergeSettingsFound = true
	return nil
}

func (f *fakeDir) AdminListMailMergeJobs(userFilter, status string, limit int) ([]directory.MailMergeJob, error) {
	var out []directory.MailMergeJob
	for i := range f.mailMergeJobs {
		j := f.mailMergeJobs[i]
		if userFilter != "" && !strings.EqualFold(j.UserEmail, userFilter) {
			continue
		}
		if status != "" && status != "all" && j.Status != status {
			continue
		}
		out = append(out, j)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) AdminListCalendarSubscriptions(limit int) ([]directory.CalendarSubscription, error) {
	if err := f.readErrs["AdminListCalendarSubscriptions"]; err != nil {
		return nil, err
	}
	if limit > 0 && len(f.calendarSubscriptions) > limit {
		return f.calendarSubscriptions[:limit], nil
	}
	return f.calendarSubscriptions, nil
}

func (f *fakeDir) DeleteCalendarSubscription(id int64, userEmail string) (bool, error) {
	for i := range f.calendarSubscriptions {
		s := f.calendarSubscriptions[i]
		if s.ID == id && (userEmail == "" || strings.EqualFold(s.UserEmail, userEmail)) {
			f.calendarSubscriptions = append(f.calendarSubscriptions[:i], f.calendarSubscriptions[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) AdminListCalendarPublicLinks(limit int) ([]directory.CalendarPublicLink, error) {
	if err := f.readErrs["AdminListCalendarPublicLinks"]; err != nil {
		return nil, err
	}
	if limit > 0 && len(f.calendarPublicLinks) > limit {
		return f.calendarPublicLinks[:limit], nil
	}
	return f.calendarPublicLinks, nil
}

func (f *fakeDir) DeleteCalendarPublicLink(id int64, userEmail string) (bool, error) {
	for i := range f.calendarPublicLinks {
		l := f.calendarPublicLinks[i]
		if l.ID == id && (userEmail == "" || strings.EqualFold(l.UserEmail, userEmail)) {
			f.calendarPublicLinks = append(f.calendarPublicLinks[:i], f.calendarPublicLinks[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ensureHolidaySeed() {
	if f.holidayPacks != nil {
		return
	}
	f.holidayPacks = holidays.BuiltinPacks()
	f.holidayEvents = map[string][]holidays.Event{}
	for i := range f.holidayPacks {
		code := f.holidayPacks[i].Code
		if evs, ok := holidays.BuiltinEvents(code, holidays.BuiltinStartYear, holidays.BuiltinEndYear); ok {
			f.holidayEvents[code] = evs
		}
	}
	if f.domainHolidays == nil {
		f.domainHolidays = map[int64][]directory.DomainHolidayPack{}
	}
}

func (f *fakeDir) ListHolidayPacks(enabledOnly bool) ([]holidays.Pack, error) {
	if err := f.readErrs["ListHolidayPacks"]; err != nil {
		return nil, err
	}
	f.ensureHolidaySeed()
	out := make([]holidays.Pack, 0, len(f.holidayPacks))
	for i := range f.holidayPacks {
		if !enabledOnly || f.holidayPacks[i].Enabled {
			out = append(out, f.holidayPacks[i])
		}
	}
	return out, nil
}

func (f *fakeDir) GetHolidayPack(code string) (holidays.Pack, bool, error) {
	norm, err := holidays.NormalizeCode(code)
	if err != nil {
		return holidays.Pack{}, false, err
	}
	f.ensureHolidaySeed()
	for i := range f.holidayPacks {
		if f.holidayPacks[i].Code == norm {
			return f.holidayPacks[i], true, nil
		}
	}
	return holidays.Pack{}, false, nil
}

func (f *fakeDir) UpdateHolidayPack(code string, upd directory.HolidayPackUpdate) (holidays.Pack, bool, error) {
	norm, err := holidays.NormalizeCode(code)
	if err != nil {
		return holidays.Pack{}, false, err
	}
	f.ensureHolidaySeed()
	for i := range f.holidayPacks {
		if f.holidayPacks[i].Code != norm {
			continue
		}
		p := &f.holidayPacks[i]
		if s := strings.TrimSpace(upd.Name); s != "" {
			p.Name = s
		}
		if upd.NativeName != "" {
			p.NativeName = strings.TrimSpace(upd.NativeName)
		}
		if s := strings.TrimSpace(upd.Timezone); s != "" {
			p.Timezone = s
		}
		if s := strings.TrimSpace(upd.DefaultColor); s != "" {
			p.DefaultColor = holidays.NormalizeHexColor(s, p.DefaultColor)
		}
		if upd.Enabled != nil {
			p.Enabled = *upd.Enabled
		}
		p.Version++
		return *p, true, nil
	}
	return holidays.Pack{}, false, nil
}

func (f *fakeDir) ImportHolidayPack(meta holidays.Pack, evs []holidays.Event) (holidays.Pack, error) {
	norm, err := holidays.NormalizeCode(meta.Code)
	if err != nil {
		return holidays.Pack{}, err
	}
	if len(evs) == 0 {
		return holidays.Pack{}, holidays.ErrEmptyICS
	}
	f.ensureHolidaySeed()
	tz := strings.TrimSpace(meta.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	color := holidays.NormalizeHexColor(meta.DefaultColor, "#10b981")
	p := holidays.Pack{
		Code: norm, Name: strings.TrimSpace(meta.Name), NativeName: strings.TrimSpace(meta.NativeName),
		Timezone: tz, DefaultColor: color, Source: holidays.SourceCustom, Enabled: true, Version: 1, EventCount: len(evs),
	}
	for i := range f.holidayPacks {
		if f.holidayPacks[i].Code == norm {
			p.Version = f.holidayPacks[i].Version + 1
			p.Enabled = f.holidayPacks[i].Enabled
			f.holidayPacks[i] = p
			f.holidayEvents[norm] = evs
			return p, nil
		}
	}
	f.holidayPacks = append(f.holidayPacks, p)
	f.holidayEvents[norm] = evs
	return p, nil
}

func (f *fakeDir) DeleteHolidayPack(code string) (bool, error) {
	norm, err := holidays.NormalizeCode(code)
	if err != nil {
		return false, err
	}
	f.ensureHolidaySeed()
	for i := range f.holidayPacks {
		if f.holidayPacks[i].Code != norm {
			continue
		}
		if f.holidayPacks[i].Source == holidays.SourceBuiltin {
			return false, directory.ErrHolidayPackBuiltin
		}
		f.holidayPacks = append(f.holidayPacks[:i], f.holidayPacks[i+1:]...)
		delete(f.holidayEvents, norm)
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) ListHolidayPackEvents(code, startDate, endDate string) ([]holidays.Event, error) {
	norm, err := holidays.NormalizeCode(code)
	if err != nil {
		return nil, err
	}
	f.ensureHolidaySeed()
	evs := f.holidayEvents[norm]
	out := make([]holidays.Event, 0, len(evs))
	for i := range evs {
		if startDate != "" && endDate != "" && (evs[i].EndDate <= startDate || evs[i].StartDate >= endDate) {
			continue
		}
		out = append(out, evs[i])
	}
	return out, nil
}

func (f *fakeDir) ListDomainHolidayPacks(domainID int64) ([]directory.DomainHolidayPack, error) {
	if err := f.readErrs["ListDomainHolidayPacks"]; err != nil {
		return nil, err
	}
	f.ensureHolidaySeed()
	items := f.domainHolidays[domainID]
	if items == nil {
		return []directory.DomainHolidayPack{}, nil
	}
	return append([]directory.DomainHolidayPack(nil), items...), nil
}

func (f *fakeDir) SetDomainHolidayPacks(domainID int64, items []directory.DomainHolidayPack) error {
	f.ensureHolidaySeed()
	clean := make([]directory.DomainHolidayPack, 0, len(items))
	for i := range items {
		norm, err := holidays.NormalizeCode(items[i].PackCode)
		if err != nil {
			return err
		}
		if _, found, err := f.GetHolidayPack(norm); err != nil || !found {
			return fmt.Errorf("unknown holiday pack %q", norm)
		}
		clean = append(clean, directory.DomainHolidayPack{DomainID: domainID, PackCode: norm, Color: items[i].Color})
	}
	f.domainHolidays[domainID] = clean
	return nil
}

func (f *fakeDir) GetIRMSettings() (directory.IRMSettings, bool, error) {
	if err := f.readErrs["GetIRMSettings"]; err != nil {
		return directory.IRMSettings{}, false, err
	}
	return f.irmSettings, f.irmSettingsFound, nil
}

func (f *fakeDir) SetIRMSettings(s directory.IRMSettings) error {
	if s.ExternalPolicy == "" {
		s.ExternalPolicy = directory.IRMExternalAllowHeaders
	}
	if s.ExternalPolicy != directory.IRMExternalAllowHeaders && s.ExternalPolicy != directory.IRMExternalBlock {
		return errors.New("directory: invalid irm external_policy")
	}
	if s.WatermarkText == "" {
		s.WatermarkText = directory.DefaultIRMWatermarkText
	}
	if s.WatermarkOpacity == 0 {
		s.WatermarkOpacity = directory.DefaultIRMWatermarkOpacity
	}
	if s.WatermarkOpacity < directory.MinIRMWatermarkOpacity || s.WatermarkOpacity > directory.MaxIRMWatermarkOpacity {
		return errors.New("directory: invalid irm watermark_opacity")
	}
	f.irmSettings = s
	f.irmSettingsFound = true
	return nil
}

func (f *fakeDir) GetItemVersionSettings() (directory.ItemVersionSettings, bool, error) {
	if err := f.readErrs["GetItemVersionSettings"]; err != nil {
		return directory.ItemVersionSettings{}, false, err
	}
	return f.itemVersionSettings, f.itemVersionSettingsSet, nil
}

func (f *fakeDir) SetItemVersionSettings(s directory.ItemVersionSettings) error {
	if s.MaxRevisionsPerItem == 0 {
		s.MaxRevisionsPerItem = directory.DefaultMaxItemRevisions
	}
	if s.MaxRevisionsPerItem < directory.MinMaxItemRevisions || s.MaxRevisionsPerItem > directory.MaxMaxItemRevisions {
		return errors.New("directory: invalid max_revisions_per_item")
	}
	if s.RetentionDays == 0 {
		s.RetentionDays = directory.DefaultItemVersionRetDays
	}
	if s.RetentionDays < directory.MinItemVersionRetDays || s.RetentionDays > directory.MaxItemVersionRetDays {
		return errors.New("directory: invalid retention_days")
	}
	f.itemVersionSettings = s
	f.itemVersionSettingsSet = true
	return nil
}

func (f *fakeDir) GetUserMCPSettings() (directory.UserMCPSettings, bool, error) {
	if err := f.readErrs["GetUserMCPSettings"]; err != nil {
		return directory.UserMCPSettings{}, false, err
	}
	return f.userMCPSettings, f.userMCPSettingsSet, nil
}

func (f *fakeDir) SetUserMCPSettings(s directory.UserMCPSettings) error {
	norm, err := directory.NormalizeAndValidateUserMCPSettings(s)
	if err != nil {
		return err
	}
	f.userMCPSettings = norm
	f.userMCPSettingsSet = true
	return nil
}

func (f *fakeDir) GetMobileConfigSettings() (directory.MobileConfigSettings, bool, error) {
	if err := f.readErrs["GetMobileConfigSettings"]; err != nil {
		return directory.MobileConfigSettings{}, false, err
	}
	return f.mobileConfigSettings, f.mobileConfigSettingsSet, nil
}

func (f *fakeDir) SetMobileConfigSettings(s directory.MobileConfigSettings) error {
	f.mobileConfigSettings = s
	f.mobileConfigSettingsSet = true
	return nil
}

func (f *fakeDir) ListUserMCPTokens(userID int64, all bool) ([]directory.UserMCPTokenInfo, error) {
	if err := f.readErrs["ListUserMCPTokens"]; err != nil {
		return nil, err
	}
	out := make([]directory.UserMCPTokenInfo, 0, len(f.userMCPTokens))
	for _, tok := range f.userMCPTokens {
		if all || tok.UserID == userID {
			out = append(out, tok)
		}
	}
	return out, nil
}

func (f *fakeDir) DeleteUserMCPToken(id, ownerUserID int64, allowAny bool) (bool, error) {
	for i, tok := range f.userMCPTokens {
		if tok.ID == id && (allowAny || tok.UserID == ownerUserID) {
			f.userMCPTokens = append(f.userMCPTokens[:i], f.userMCPTokens[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) GetJITAccessSettings() (directory.JITAccessSettings, bool, error) {
	if err := f.readErrs["GetJITAccessSettings"]; err != nil {
		return directory.JITAccessSettings{}, false, err
	}
	return f.jitSettings, f.jitSettingsSet, nil
}

func (f *fakeDir) SetJITAccessSettings(s directory.JITAccessSettings) error {
	norm, err := directory.NormalizeAndValidateJITSettings(s)
	if err != nil {
		return err
	}
	f.jitSettings = norm
	f.jitSettingsSet = true
	return nil
}

func (f *fakeDir) GetSecurityCenterSettings() (directory.SecurityCenterSettings, bool, error) {
	if err := f.readErrs["GetSecurityCenterSettings"]; err != nil {
		return directory.SecurityCenterSettings{}, false, err
	}
	return f.secCenterSettings, f.secCenterSettingsSet, nil
}

func (f *fakeDir) SetSecurityCenterSettings(s directory.SecurityCenterSettings) error {
	norm, err := directory.NormalizeAndValidateSecurityCenterSettings(s)
	if err != nil {
		return err
	}
	f.secCenterSettings = norm
	f.secCenterSettingsSet = true
	return nil
}

func (f *fakeDir) ListIRMTemplates() ([]directory.IRMTemplate, error) {
	if err := f.readErrs["ListIRMTemplates"]; err != nil {
		return nil, err
	}
	return append([]directory.IRMTemplate(nil), f.irmTemplates...), nil
}

func (f *fakeDir) GetIRMTemplate(id int64) (directory.IRMTemplate, bool, error) {
	for _, tpl := range f.irmTemplates {
		if tpl.ID == id {
			return tpl, true, nil
		}
	}
	return directory.IRMTemplate{}, false, nil
}

func (f *fakeDir) CreateIRMTemplate(t directory.IRMTemplate) (int64, error) {
	if strings.TrimSpace(t.Name) == "" {
		return 0, errors.New("directory: irm template name cannot be empty")
	}
	f.nextIRMID++
	t.ID = f.nextIRMID
	if t.TemplateUUID == "" {
		t.TemplateUUID = fmt.Sprintf("00000000-0000-4000-8000-%012d", t.ID)
	}
	f.irmTemplates = append(f.irmTemplates, t)
	return t.ID, nil
}

func (f *fakeDir) UpdateIRMTemplate(t directory.IRMTemplate) (bool, error) {
	if strings.TrimSpace(t.Name) == "" {
		return false, errors.New("directory: irm template name cannot be empty")
	}
	for i := range f.irmTemplates {
		if f.irmTemplates[i].ID == t.ID {
			if t.TemplateUUID == "" {
				t.TemplateUUID = f.irmTemplates[i].TemplateUUID
			}
			f.irmTemplates[i] = t
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DeleteIRMTemplate(id int64) (bool, error) {
	for i := range f.irmTemplates {
		if f.irmTemplates[i].ID == id {
			if f.irmTemplates[i].IsBuiltin {
				return false, directory.ErrBuiltinIRMTemplate
			}
			f.irmTemplates = append(f.irmTemplates[:i], f.irmTemplates[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) AddBIMIRootCA(label, certPEM string) (directory.BIMIRootCA, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return directory.BIMIRootCA{}, errors.New("directory: BIMI root CA label is required")
	}
	block, extra := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(extra))) > 0 {
		return directory.BIMIRootCA{}, errors.New("directory: invalid BIMI root CA PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		return directory.BIMIRootCA{}, errors.New("directory: BIMI root CA certificate must have IsCA=true")
	}
	sum := sha256.Sum256(cert.Raw)
	fp := hex.EncodeToString(sum[:])
	for idx := range f.bimiRoots {
		if f.bimiRoots[idx].FingerprintSHA256 == fp {
			return directory.BIMIRootCA{}, errors.New("directory: duplicate BIMI root CA")
		}
	}
	f.bimiRootSeq++
	rec := directory.BIMIRootCA{
		ID:                f.bimiRootSeq,
		Label:             label,
		CertPEM:           string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		FingerprintSHA256: fp,
		CreatedAt:         time.Now().UnixMilli(),
	}
	f.bimiRoots = append(f.bimiRoots, rec)
	return rec, nil
}

func (f *fakeDir) ListBIMIRootCAs() ([]directory.BIMIRootCA, error) {
	if err := f.readErrs["ListBIMIRootCAs"]; err != nil {
		return nil, err
	}
	return append([]directory.BIMIRootCA(nil), f.bimiRoots...), nil
}

func (f *fakeDir) DeleteBIMIRootCA(id int64) (bool, error) {
	for idx := range f.bimiRoots {
		if f.bimiRoots[idx].ID == id {
			f.bimiRoots = append(f.bimiRoots[:idx], f.bimiRoots[idx+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ListEgressIPPools() ([]directory.EgressIPPool, error) {
	if err := f.readErrs["ListEgressIPPools"]; err != nil {
		return nil, err
	}
	return append([]directory.EgressIPPool(nil), f.egressPools...), nil
}

func (f *fakeDir) GetEgressIPPool(poolID int64) (directory.EgressIPPoolDetail, bool, error) {
	if err := f.readErrs["GetEgressIPPool"]; err != nil {
		return directory.EgressIPPoolDetail{}, false, err
	}
	now := time.Now().UTC()
	for i := range f.egressPools {
		if f.egressPools[i].ID == poolID {
			var ips []directory.EgressIPWithUsage
			for j := range f.egressIPs {
				if f.egressIPs[j].PoolID == poolID {
					day, dCap, hCap, active := directory.EvaluateWarmupCap(f.egressIPs[j], now)
					ips = append(ips, directory.EgressIPWithUsage{
						EgressIP: f.egressIPs[j], WarmupDay: day, DailyCap: dCap, HourlyCap: hCap, WarmupActive: active,
					})
				}
			}
			return directory.EgressIPPoolDetail{Pool: f.egressPools[i], IPs: ips}, true, nil
		}
	}
	return directory.EgressIPPoolDetail{}, false, nil
}

func (f *fakeDir) CreateEgressIPPool(p directory.EgressIPPool) (int64, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return 0, errors.New("directory: pool name is required")
	}
	if p.OverflowPoolID != nil && !f.hasEgressPoolID(*p.OverflowPoolID) {
		return 0, errors.New("directory: overflow pool not found")
	}
	if p.IsDefault {
		for i := range f.egressPools {
			f.egressPools[i].IsDefault = false
		}
	}
	f.egressPoolSeq++
	p.ID = f.egressPoolSeq
	now := time.Now().Unix()
	p.CreatedAt = now
	p.UpdatedAt = now
	f.egressPools = append(f.egressPools, p)
	return p.ID, nil
}

func (f *fakeDir) UpdateEgressIPPool(p directory.EgressIPPool) (bool, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return false, errors.New("directory: pool name is required")
	}
	if p.OverflowPoolID != nil && (*p.OverflowPoolID == p.ID || !f.hasEgressPoolID(*p.OverflowPoolID)) {
		return false, errors.New("directory: invalid overflow pool")
	}
	for i := range f.egressPools {
		if f.egressPools[i].ID == p.ID {
			if p.IsDefault {
				for j := range f.egressPools {
					f.egressPools[j].IsDefault = false
				}
			}
			p.CreatedAt = f.egressPools[i].CreatedAt
			p.UpdatedAt = time.Now().Unix()
			f.egressPools[i] = p
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DeleteEgressIPPool(poolID int64) (bool, error) {
	for i := range f.egressPools {
		if f.egressPools[i].OverflowPoolID != nil && *f.egressPools[i].OverflowPoolID == poolID {
			f.egressPools[i].OverflowPoolID = nil
		}
	}
	for i := range f.egressPools {
		if f.egressPools[i].ID == poolID {
			f.egressPools = append(f.egressPools[:i], f.egressPools[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) hasEgressPoolID(id int64) bool {
	for i := range f.egressPools {
		if f.egressPools[i].ID == id {
			return true
		}
	}
	return false
}

func (f *fakeDir) AddEgressIP(ip directory.EgressIP) (int64, error) {
	if !f.hasEgressPoolID(ip.PoolID) {
		return 0, errors.New("directory: egress pool not found")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip.IP))
	if err != nil || addr.Unmap().IsUnspecified() {
		return 0, errors.New("directory: invalid egress IP")
	}
	ip.IP = addr.Unmap().String()
	if ip.Weight < 1 || ip.Weight > 10000 {
		return 0, errors.New("directory: invalid weight")
	}
	f.egressIPSeq++
	ip.ID = f.egressIPSeq
	now := time.Now().Unix()
	if ip.WarmupEnabled && ip.WarmupStartedAt <= 0 {
		ip.WarmupStartedAt = now
	}
	ip.CreatedAt = now
	ip.UpdatedAt = now
	f.egressIPs = append(f.egressIPs, ip)
	return ip.ID, nil
}

func (f *fakeDir) GetEgressIP(ipID int64) (directory.EgressIP, bool, error) {
	for i := range f.egressIPs {
		if f.egressIPs[i].ID == ipID {
			return f.egressIPs[i], true, nil
		}
	}
	return directory.EgressIP{}, false, nil
}

func (f *fakeDir) UpdateEgressIP(ip directory.EgressIP) (bool, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip.IP))
	if err != nil || addr.Unmap().IsUnspecified() {
		return false, errors.New("directory: invalid egress IP")
	}
	ip.IP = addr.Unmap().String()
	for i := range f.egressIPs {
		if f.egressIPs[i].ID == ip.ID {
			ip.CreatedAt = f.egressIPs[i].CreatedAt
			ip.UpdatedAt = time.Now().Unix()
			f.egressIPs[i] = ip
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DeleteEgressIP(ipID int64) (bool, error) {
	for i := range f.egressIPs {
		if f.egressIPs[i].ID == ipID {
			f.egressIPs = append(f.egressIPs[:i], f.egressIPs[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) SetEgressIPPaused(ipID int64, paused bool, reason string) (bool, error) {
	for i := range f.egressIPs {
		if f.egressIPs[i].ID == ipID {
			f.egressIPs[i].Paused = paused
			if paused {
				f.egressIPs[i].PauseReason = reason
			} else {
				f.egressIPs[i].PauseReason = ""
			}
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ListAllEgressIPs() ([]directory.EgressIP, error) {
	out := make([]directory.EgressIP, len(f.egressIPs))
	copy(out, f.egressIPs)
	return out, nil
}

func (f *fakeDir) GetDNSBLMonitorSettings() (directory.DNSBLMonitorSettings, error) {
	if f.dnsblSettings == nil {
		return directory.DefaultDNSBLMonitorSettings(), nil
	}
	return *f.dnsblSettings, nil
}

func (f *fakeDir) SetDNSBLMonitorSettings(s directory.DNSBLMonitorSettings) error {
	cp := s
	f.dnsblSettings = &cp
	return nil
}

func (f *fakeDir) UpdateDNSBLMonitorLastSweep(ts int64) error {
	if f.dnsblSettings == nil {
		def := directory.DefaultDNSBLMonitorSettings()
		f.dnsblSettings = &def
	}
	f.dnsblSettings.LastSweepAt = ts
	return nil
}

func (f *fakeDir) ListDNSBLProviders() ([]directory.DNSBLProvider, error) {
	out := make([]directory.DNSBLProvider, len(f.dnsblProviders))
	copy(out, f.dnsblProviders)
	return out, nil
}

func (f *fakeDir) GetDNSBLProvider(id int64) (directory.DNSBLProvider, bool, error) {
	for i := range f.dnsblProviders {
		if f.dnsblProviders[i].ID == id {
			return f.dnsblProviders[i], true, nil
		}
	}
	return directory.DNSBLProvider{}, false, nil
}

func (f *fakeDir) CreateDNSBLProvider(p directory.DNSBLProvider) (int64, error) {
	f.dnsblProvSeq++
	p.ID = f.dnsblProvSeq
	if p.LastHealth == "" {
		p.LastHealth = directory.DNSBLHealthUnknown
	}
	p.HasQueryKey = p.QueryKey != ""
	f.dnsblProviders = append(f.dnsblProviders, p)
	return p.ID, nil
}

func (f *fakeDir) UpdateDNSBLProvider(p directory.DNSBLProvider) (bool, error) {
	for i := range f.dnsblProviders {
		if f.dnsblProviders[i].ID == p.ID {
			p.HasQueryKey = p.QueryKey != ""
			f.dnsblProviders[i] = p
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) DeleteDNSBLProvider(id int64) (bool, error) {
	for i := range f.dnsblProviders {
		if f.dnsblProviders[i].ID == id {
			f.dnsblProviders = append(f.dnsblProviders[:i], f.dnsblProviders[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) UpdateDNSBLProviderHealth(id int64, health, detail string, checkedAt int64) error {
	for i := range f.dnsblProviders {
		if f.dnsblProviders[i].ID == id {
			f.dnsblProviders[i].LastHealth = health
			f.dnsblProviders[i].LastHealthDetail = detail
			f.dnsblProviders[i].LastCheckedAt = checkedAt
			return nil
		}
	}
	return nil
}

func (f *fakeDir) ListDNSBLIPStatuses() ([]directory.DNSBLIPStatus, error) {
	out := make([]directory.DNSBLIPStatus, 0, len(f.dnsblStatuses))
	for _, st := range f.dnsblStatuses {
		out = append(out, st)
	}
	return out, nil
}

func (f *fakeDir) GetDNSBLIPStatus(ip string) (directory.DNSBLIPStatus, bool, error) {
	if f.dnsblStatuses == nil {
		return directory.DNSBLIPStatus{}, false, nil
	}
	st, ok := f.dnsblStatuses[ip]
	return st, ok, nil
}

func (f *fakeDir) UpsertDNSBLIPStatus(st directory.DNSBLIPStatus) error {
	if f.dnsblStatuses == nil {
		f.dnsblStatuses = map[string]directory.DNSBLIPStatus{}
	}
	f.dnsblStatuses[st.IP] = st
	return nil
}

func (f *fakeDir) GetDNSBLMonitorStats() (directory.DNSBLMonitorStats, error) {
	var stats directory.DNSBLMonitorStats
	for _, st := range f.dnsblStatuses {
		stats.TotalIPs++
		if st.Status == directory.DNSBLIPStatusListed {
			stats.ListedIPs++
		}
		if st.AutoPaused {
			stats.AutoPausedIPs++
		}
	}
	for i := range f.dnsblProviders {
		p := f.dnsblProviders[i]
		if p.Enabled && (p.LastHealth == directory.DNSBLHealthUnhealthy || p.LastHealth == directory.DNSBLHealthQueryBlocked) {
			stats.UnhealthyProviders++
		}
	}
	return stats, nil
}

func (f *fakeDir) InsertDNSBLCheckRun(run directory.DNSBLCheckRun) (int64, error) {
	f.dnsblRunSeq++
	run.ID = f.dnsblRunSeq
	f.dnsblRuns = append(f.dnsblRuns, run)
	return run.ID, nil
}

func (f *fakeDir) ListDNSBLCheckRuns(limit int) ([]directory.DNSBLCheckRun, error) {
	var out []directory.DNSBLCheckRun
	for _, v := range slices.Backward(f.dnsblRuns) {
		out = append(out, v)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) GetDNSBLCheckRun(id int64) (directory.DNSBLCheckRun, bool, error) {
	for i := range f.dnsblRuns {
		if f.dnsblRuns[i].ID == id {
			return f.dnsblRuns[i], true, nil
		}
	}
	return directory.DNSBLCheckRun{}, false, nil
}

func (f *fakeDir) PruneDNSBLCheckRuns(beforeUnix int64) (int64, error) {
	var keep []directory.DNSBLCheckRun
	var removed int64
	for i := range f.dnsblRuns {
		if f.dnsblRuns[i].StartedAt < beforeUnix {
			removed++
			continue
		}
		keep = append(keep, f.dnsblRuns[i])
	}
	f.dnsblRuns = keep
	return removed, nil
}

func (f *fakeDir) LoadEgressRuntimeSnapshot() (directory.EgressRuntimeSnapshot, error) {
	domPool := map[string]int64{}
	orgPool := map[int64]int64{}
	for k, pid := range f.egressAssignments {
		if dom, ok := strings.CutPrefix(k, directory.EgressScopeDomain+":"); ok {
			if id, err := strconv.ParseInt(dom, 10, 64); err == nil && f.domainDetail.ID == id {
				domPool[strings.ToLower(f.domainDetail.Name)] = pid
			}
		} else if org, ok := strings.CutPrefix(k, directory.EgressScopeOrg+":"); ok {
			if id, err := strconv.ParseInt(org, 10, 64); err == nil {
				orgPool[id] = pid
			}
		}
	}
	domOrg := map[string]int64{}
	if f.domainDetail.OrgID > 0 {
		domOrg[strings.ToLower(f.domainDetail.Name)] = f.domainDetail.OrgID
	}
	return directory.EgressRuntimeSnapshot{
		Pools:      append([]directory.EgressIPPool(nil), f.egressPools...),
		IPs:        append([]directory.EgressIP(nil), f.egressIPs...),
		DomainPool: domPool,
		OrgPool:    orgPool,
		DomainOrg:  domOrg,
	}, nil
}

func (f *fakeDir) GetDeclarativeBaseline() (directory.DeclarativeConfigBaseline, bool, error) {
	if f.declBaseline == nil {
		return directory.DeclarativeConfigBaseline{}, false, nil
	}
	return *f.declBaseline, true, nil
}

func (f *fakeDir) SetDeclarativeBaseline(b directory.DeclarativeConfigBaseline) error {
	cp := b
	cp.UpdatedAt = time.Now().UTC().Unix()
	f.declBaseline = &cp
	return nil
}

func (f *fakeDir) DeleteDeclarativeBaseline() (bool, error) {
	if f.declBaseline == nil {
		return false, nil
	}
	f.declBaseline = nil
	return true, nil
}

func (f *fakeDir) UpdateDeclarativeBaselineDrift(driftCount int, checkedAt int64) error {
	if f.declBaseline != nil {
		f.declBaseline.LastDriftCount = driftCount
		f.declBaseline.LastCheckedAt = checkedAt
	}
	return nil
}

func (f *fakeDir) InsertDeclarativeConfigRun(run directory.DeclarativeConfigRun) (int64, error) {
	f.declRunSeq++
	run.ID = f.declRunSeq
	f.declRuns = append(f.declRuns, run)
	return run.ID, nil
}

func (f *fakeDir) ListDeclarativeConfigRuns(limit int) ([]directory.DeclarativeConfigRun, error) {
	var out []directory.DeclarativeConfigRun
	for _, v := range slices.Backward(f.declRuns) {
		out = append(out, v)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) GetDeclarativeConfigRun(id int64) (directory.DeclarativeConfigRun, bool, error) {
	for i := range f.declRuns {
		if f.declRuns[i].ID == id {
			return f.declRuns[i], true, nil
		}
	}
	return directory.DeclarativeConfigRun{}, false, nil
}

func (f *fakeDir) PruneDeclarativeConfigRuns(beforeUnix int64) (int64, error) {
	var keep []directory.DeclarativeConfigRun
	var removed int64
	for i := range f.declRuns {
		if f.declRuns[i].StartedAt < beforeUnix {
			removed++
			continue
		}
		keep = append(keep, f.declRuns[i])
	}
	f.declRuns = keep
	return removed, nil
}

func (f *fakeDir) GetDeliverabilityObservatory(filter directory.DeliverabilityFilter) (directory.DeliverabilityObservatoryReport, error) {
	f.obsLastFilter = filter
	if f.obsErr != nil {
		return directory.DeliverabilityObservatoryReport{}, f.obsErr
	}
	return f.obsReport, nil
}

func (f *fakeDir) GetDeclarativeConfigStats() (directory.DeclarativeConfigStats, error) {
	st := directory.DeclarativeConfigStats{TotalRuns: len(f.declRuns)}
	if f.declBaseline != nil {
		st.HasBaseline = true
		st.LastDriftCount = f.declBaseline.LastDriftCount
		st.LastCheckedAt = f.declBaseline.LastCheckedAt
	}
	return st, nil
}

func (f *fakeDir) ResetEgressIPWarmup(ipID int64) (bool, error) {
	for i := range f.egressIPs {
		if f.egressIPs[i].ID == ipID {
			f.egressIPs[i].WarmupStartedAt = time.Now().Unix()
			f.egressIPs[i].Paused = false
			f.egressIPs[i].PauseReason = ""
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) GetEgressPoolAssignment(scopeType string, scopeID int64) (int64, bool, error) {
	if err := f.readErrs["GetEgressPoolAssignment"]; err != nil {
		return 0, false, err
	}
	if f.egressAssignments == nil {
		return 0, false, nil
	}
	pid, ok := f.egressAssignments[fmt.Sprintf("%s:%d", scopeType, scopeID)]
	return pid, ok, nil
}

func (f *fakeDir) SetEgressPoolAssignment(scopeType string, scopeID, poolID int64) error {
	if f.egressAssignments == nil {
		f.egressAssignments = map[string]int64{}
	}
	key := fmt.Sprintf("%s:%d", scopeType, scopeID)
	if poolID == 0 {
		delete(f.egressAssignments, key)
		return nil
	}
	if !f.hasEgressPoolID(poolID) {
		return errors.New("directory: egress pool not found")
	}
	f.egressAssignments[key] = poolID
	return nil
}

func (f *fakeDir) ResolveDomainEgressIPs(domain string) (string, []directory.EgressIP, error) {
	poolID := f.resolveFakeDomainPoolID(domain)
	pool, found := f.findFakeEffectivePool(poolID)
	if !found {
		return "", nil, nil
	}
	var ips []directory.EgressIP
	for i := range f.egressIPs {
		if f.egressIPs[i].PoolID == pool.ID && f.egressIPs[i].Enabled {
			ips = append(ips, f.egressIPs[i])
		}
	}
	return pool.Name, ips, nil
}

func (f *fakeDir) resolveFakeDomainPoolID(domain string) int64 {
	if f.domainDetail.ID <= 0 || !strings.EqualFold(f.domainDetail.Name, domain) || f.egressAssignments == nil {
		return 0
	}
	if pid := f.egressAssignments[fmt.Sprintf("domain:%d", f.domainDetail.ID)]; pid > 0 {
		return pid
	}
	if f.domainDetail.OrgID > 0 {
		return f.egressAssignments[fmt.Sprintf("org:%d", f.domainDetail.OrgID)]
	}
	return 0
}

func (f *fakeDir) findFakeEffectivePool(poolID int64) (directory.EgressIPPool, bool) {
	for i := range f.egressPools {
		p := f.egressPools[i]
		if !p.Enabled {
			continue
		}
		if (poolID > 0 && p.ID == poolID) || (poolID == 0 && p.IsDefault) {
			return p, true
		}
	}
	return directory.EgressIPPool{}, false
}

func (f *fakeDir) GetClusterHASettings() (directory.ClusterHASettings, error) {
	if f.clusterHA != nil {
		return *f.clusterHA, nil
	}
	return directory.DefaultClusterHASettings(), nil
}

func (f *fakeDir) SetClusterHASettings(s directory.ClusterHASettings) error {
	if err := directory.ValidateClusterHASettings(s); err != nil {
		return err
	}
	s.UpdatedAt = time.Now().Unix()
	cp := s
	f.clusterHA = &cp
	return nil
}

func (f *fakeDir) RecordLastRebalanceAt(ts int64) error {
	cur, err := f.GetClusterHASettings()
	if err != nil {
		return err
	}
	cur.LastRebalanceAt = ts
	cur.UpdatedAt = time.Now().Unix()
	f.clusterHA = &cur
	return nil
}

func (f *fakeDir) UpsertClusterNodeHealth(h directory.ClusterNodeHealth) error {
	if f.nodeHealth == nil {
		f.nodeHealth = make(map[int]directory.ClusterNodeHealth)
	}
	h.UpdatedAt = time.Now().Unix()
	f.nodeHealth[h.NodeID] = h
	return nil
}

func (f *fakeDir) ListClusterNodeHealth() ([]directory.ClusterNodeHealth, error) {
	out := make([]directory.ClusterNodeHealth, 0, len(f.nodeHealth))
	for id := 0; id <= 255; id++ {
		if row, ok := f.nodeHealth[id]; ok {
			out = append(out, row)
		}
	}
	return out, nil
}

func (f *fakeDir) ListNodeMailboxAssignments() ([]directory.NodeMailboxUser, error) {
	if f.nodeAssignments != nil {
		return append([]directory.NodeMailboxUser(nil), f.nodeAssignments...), nil
	}
	var out []directory.NodeMailboxUser
	for i := range f.users {
		u := f.users[i]
		out = append(out, directory.NodeMailboxUser{
			Username:   strings.ToLower(u.Username),
			Homeserver: u.Homeserver,
			Maildir:    "/data/" + strings.ToLower(u.Username),
		})
	}
	return out, nil
}

func (f *fakeDir) CountPendingUndoSends() (int, error) {
	return f.pendingUndoCount, nil
}

func (f *fakeDir) SetServerDrainState(nodeID int, state, reason, actor string) error {
	norm := strings.ToLower(strings.TrimSpace(state))
	if !directory.IsValidPodDrainState(norm) {
		return directory.ErrInvalidPodDrainState
	}
	for i := range f.servers {
		if f.servers[i].ID == nodeID {
			f.servers[i].DrainState = norm
			if norm == directory.PodDrainStateActive {
				f.servers[i].DrainReason = ""
				f.servers[i].DrainActor = ""
				f.servers[i].DrainStartedAt = 0
			} else {
				f.servers[i].DrainReason = reason
				f.servers[i].DrainActor = actor
				f.servers[i].DrainStartedAt = time.Now().Unix()
			}
			f.servers[i].DrainUpdatedAt = time.Now().Unix()
			return nil
		}
	}
	return sql.ErrNoRows
}

func (f *fakeDir) GetServerDrainState(nodeID int) (string, string, bool, error) {
	for i := range f.servers {
		if f.servers[i].ID == nodeID {
			return directory.NormalizePodDrainState(f.servers[i].DrainState), f.servers[i].DrainReason, true, nil
		}
	}
	return directory.PodDrainStateActive, "", false, nil
}

func (f *fakeDir) CountServersByDrainState() (draining, maintenance int, err error) {
	for i := range f.servers {
		if !f.servers[i].Enabled {
			continue
		}
		switch directory.NormalizePodDrainState(f.servers[i].DrainState) {
		case directory.PodDrainStateDraining:
			draining++
		case directory.PodDrainStateMaintenance:
			maintenance++
		}
	}
	return draining, maintenance, nil
}

func (f *fakeDir) CountPendingUndoSendsForNode(nodeID int) (int, error) {
	return f.undoByNode[nodeID], nil
}

func (f *fakeDir) CountActiveMigrationsForNode(nodeID int) (int, error) {
	return f.activeMigByNode[nodeID], nil
}

func (f *fakeDir) CountPendingAdminTasks() (int, error) {
	return f.pendingAdminTasks, nil
}

func (f *fakeDir) CreatePodDrainRun(run directory.PodDrainRun) (int64, error) {
	f.nextDrainRunID++
	run.ID = f.nextDrainRunID
	f.drainRuns = append(f.drainRuns, run)
	return run.ID, nil
}

func (f *fakeDir) UpdatePodDrainRun(run directory.PodDrainRun) error {
	for i := range f.drainRuns {
		if f.drainRuns[i].ID == run.ID {
			f.drainRuns[i] = run
			return nil
		}
	}
	return sql.ErrNoRows
}

func (f *fakeDir) GetPodDrainRun(id int64) (directory.PodDrainRun, bool, error) {
	for i := range f.drainRuns {
		if f.drainRuns[i].ID == id {
			return f.drainRuns[i], true, nil
		}
	}
	return directory.PodDrainRun{}, false, nil
}

func (f *fakeDir) ListPodDrainRuns(nodeID *int, limit int) ([]directory.PodDrainRun, error) {
	var out []directory.PodDrainRun
	for _, r := range slices.Backward(f.drainRuns) {

		if nodeID != nil && r.NodeID != *nodeID {
			continue
		}
		out = append(out, r)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) MarkPodDrainRunsResumed(nodeID int, resumedAt int64) error {
	for i := range f.drainRuns {
		r := &f.drainRuns[i]
		if r.NodeID == nodeID && (r.Status == directory.PodDrainStatusDraining || r.Status == directory.PodDrainStatusCompleted) {
			r.Status = directory.PodDrainStatusResumed
			r.ResumedAt = resumedAt
		}
	}
	return nil
}

func (f *fakeDir) ListDAGPolicies() ([]directory.DAGPolicy, error) {
	return append([]directory.DAGPolicy(nil), f.dagPolicies...), nil
}

func (f *fakeDir) GetDAGPolicy(id int64) (directory.DAGPolicy, bool, error) {
	for i := range f.dagPolicies {
		if f.dagPolicies[i].ID == id {
			return f.dagPolicies[i], true, nil
		}
	}
	return directory.DAGPolicy{}, false, nil
}

func (f *fakeDir) UpsertDAGPolicy(p directory.DAGPolicy) (int64, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.ScopeType = strings.ToLower(strings.TrimSpace(p.ScopeType))
	if err := directory.ValidateDAGPolicy(p); err != nil {
		return 0, err
	}
	p.UpdatedAt = time.Now().Unix()
	if p.ID > 0 {
		for i := range f.dagPolicies {
			if f.dagPolicies[i].ID == p.ID {
				f.dagPolicies[i] = p
				return p.ID, nil
			}
		}
	}
	f.nextDAGPolicyID++
	p.ID = f.nextDAGPolicyID
	f.dagPolicies = append(f.dagPolicies, p)
	return p.ID, nil
}

func (f *fakeDir) DeleteDAGPolicy(id int64) (bool, error) {
	for i := range f.dagPolicies {
		if f.dagPolicies[i].ID == id {
			f.dagPolicies = append(f.dagPolicies[:i], f.dagPolicies[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ListDAGCopies(flt directory.DAGCopyFilter) ([]directory.DAGStoreCopy, error) {
	var out []directory.DAGStoreCopy
	for i := range f.dagCopies {
		c := f.dagCopies[i]
		if fakeDAGCopyMatches(c, flt) {
			out = append(out, c)
		}
	}
	return out, nil
}

func fakeDAGCopyMatches(c directory.DAGStoreCopy, flt directory.DAGCopyFilter) bool {
	return fakeDAGCopyKeyMatch(c, flt) && fakeDAGCopyStateMatch(c, flt)
}

func fakeDAGCopyKeyMatch(c directory.DAGStoreCopy, flt directory.DAGCopyFilter) bool {
	if flt.StoreKey != "" && c.StoreKey != flt.StoreKey {
		return false
	}
	if flt.StoreKind != "" && c.StoreKind != flt.StoreKind {
		return false
	}
	return flt.NodeID == nil || c.NodeID == *flt.NodeID
}

func fakeDAGCopyStateMatch(c directory.DAGStoreCopy, flt directory.DAGCopyFilter) bool {
	if flt.Role != "" && c.Role != flt.Role {
		return false
	}
	return flt.Status == "" || c.CopyStatus == flt.Status
}

func (f *fakeDir) GetDAGCopiesForStore(storeKey string) ([]directory.DAGStoreCopy, error) {
	return f.ListDAGCopies(directory.DAGCopyFilter{StoreKey: storeKey})
}

func (f *fakeDir) UpsertDAGCopy(c directory.DAGStoreCopy) error {
	c.UpdatedAt = time.Now().Unix()
	for i := range f.dagCopies {
		if f.dagCopies[i].StoreKey == c.StoreKey && f.dagCopies[i].NodeID == c.NodeID {
			f.dagCopies[i] = c
			return nil
		}
	}
	f.dagCopies = append(f.dagCopies, c)
	return nil
}

func (f *fakeDir) DeleteDAGCopy(storeKey string, nodeID int) (bool, error) {
	for i := range f.dagCopies {
		if f.dagCopies[i].StoreKey == storeKey && f.dagCopies[i].NodeID == nodeID {
			f.dagCopies = append(f.dagCopies[:i], f.dagCopies[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) PromoteDAGCopy(
	storeKey string,
	targetNode int,
	expectedGen uint64,
	action, reason, actor string,
) (directory.DAGFailoverEvent, error) {
	oldAct, tgtIdx, err := f.findFakePromoteTargets(storeKey, targetNode, expectedGen)
	if err != nil {
		return directory.DAGFailoverEvent{}, err
	}
	newGen := oldAct.Generation + 1
	for i := range f.dagCopies {
		if f.dagCopies[i].StoreKey != storeKey {
			continue
		}
		if f.dagCopies[i].NodeID == oldAct.NodeID {
			f.dagCopies[i].Role = directory.DAGRolePassive
			f.dagCopies[i].Generation = newGen
		}
	}
	f.dagCopies[tgtIdx].Role = directory.DAGRoleActive
	f.dagCopies[tgtIdx].CopyStatus = directory.DAGCopyHealthy
	f.dagCopies[tgtIdx].Generation = newGen
	ev := f.appendFakeDAGEvent(oldAct, f.dagCopies[tgtIdx], action, reason, actor, newGen)
	return ev, nil
}

func (f *fakeDir) findFakePromoteTargets(storeKey string, targetNode int, expectedGen uint64) (directory.DAGStoreCopy, int, error) {
	var oldAct directory.DAGStoreCopy
	hasAct := false
	tgtIdx := -1
	for i := range f.dagCopies {
		c := f.dagCopies[i]
		if c.StoreKey != storeKey {
			continue
		}
		if c.Role == directory.DAGRoleActive {
			oldAct = c
			hasAct = true
		}
		if c.NodeID == targetNode {
			tgtIdx = i
		}
	}
	if !hasAct || tgtIdx < 0 {
		return directory.DAGStoreCopy{}, -1, errors.New("directory: dag copy not found")
	}
	if oldAct.Generation != expectedGen {
		return directory.DAGStoreCopy{}, -1, directory.ErrDAGGenerationConflict
	}
	return oldAct, tgtIdx, nil
}

func (f *fakeDir) appendFakeDAGEvent(
	oldAct, target directory.DAGStoreCopy,
	action, reason, actor string,
	newGen uint64,
) directory.DAGFailoverEvent {
	f.nextDAGEventID++
	ev := directory.DAGFailoverEvent{
		ID:            f.nextDAGEventID,
		StoreKey:      oldAct.StoreKey,
		StoreKind:     oldAct.StoreKind,
		OwnerRef:      oldAct.OwnerRef,
		Action:        action,
		FromNode:      oldAct.NodeID,
		ToNode:        target.NodeID,
		OldGeneration: oldAct.Generation,
		NewGeneration: newGen,
		LagSeconds:    target.LagSeconds,
		Reason:        reason,
		Actor:         actor,
		CreatedAt:     time.Now().Unix(),
	}
	f.dagEvents = append([]directory.DAGFailoverEvent{ev}, f.dagEvents...)
	return ev
}

func (f *fakeDir) ListDAGFailoverEvents(storeKey string, limit int) ([]directory.DAGFailoverEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []directory.DAGFailoverEvent
	for i := range f.dagEvents {
		if storeKey != "" && f.dagEvents[i].StoreKey != storeKey {
			continue
		}
		out = append(out, f.dagEvents[i])
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeDir) ListWebhookSubscriptions(all bool, domainIDs []int64) ([]directory.WebhookSubscription, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return nil, f.webhookErr
	}
	var out []directory.WebhookSubscription
	for i := range f.webhookSubs {
		sub := f.webhookSubs[i]
		if fakeWebhookScopeAllowed(all, domainIDs, sub.ScopeType, sub.DomainID) {
			sub.Events = slices.Clone(sub.Events)
			out = append(out, sub)
		}
	}
	return out, nil
}

func fakeWebhookScopeAllowed(all bool, domainIDs []int64, scopeType string, domainID int64) bool {
	if all {
		return true
	}
	return scopeType == directory.WebhookScopeDomain && slices.Contains(domainIDs, domainID)
}

func (f *fakeDir) GetWebhookSubscription(id int64) (directory.WebhookSubscription, bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return directory.WebhookSubscription{}, false, f.webhookErr
	}
	for i := range f.webhookSubs {
		if f.webhookSubs[i].ID == id {
			sub := f.webhookSubs[i]
			sub.Events = slices.Clone(sub.Events)
			return sub, true, nil
		}
	}
	return directory.WebhookSubscription{}, false, nil
}

func (f *fakeDir) CreateWebhookSubscription(s directory.WebhookSubscription) (int64, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return 0, f.webhookErr
	}
	f.webhookNextSubID++
	s.ID = f.webhookNextSubID
	now := time.Now().Unix()
	s.CreatedAt = now
	s.UpdatedAt = now
	s.SecretSet = s.Secret != ""
	s.CustomHeadersSet = strings.TrimSpace(s.CustomHeaders) != ""
	s.Events = slices.Clone(s.Events)
	f.webhookSubs = append(f.webhookSubs, s)
	return s.ID, nil
}

func (f *fakeDir) UpdateWebhookSubscription(s directory.WebhookSubscription) (bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return false, f.webhookErr
	}
	for i := range f.webhookSubs {
		if f.webhookSubs[i].ID != s.ID {
			continue
		}
		cur := f.webhookSubs[i]
		s.Secret = cur.Secret
		s.SecretSet = cur.Secret != ""
		s.PrevSecret = cur.PrevSecret
		s.PrevExpiresAt = cur.PrevExpiresAt
		s.PrevSecretActive = cur.PrevSecretActive
		if !s.CustomHeadersSet && cur.CustomHeaders != "" {
			s.CustomHeaders = cur.CustomHeaders
		}
		s.CustomHeadersSet = strings.TrimSpace(s.CustomHeaders) != ""
		s.Events = slices.Clone(s.Events)
		s.UpdatedAt = time.Now().Unix()
		f.webhookSubs[i] = s
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) DeleteWebhookSubscription(id int64) (bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return false, f.webhookErr
	}
	for i := range f.webhookSubs {
		if f.webhookSubs[i].ID == id {
			f.webhookSubs = slices.Delete(f.webhookSubs, i, i+1)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) RotateWebhookSecret(id int64, newSecret string, prevExpiresAt int64) (bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return false, f.webhookErr
	}
	for i := range f.webhookSubs {
		if f.webhookSubs[i].ID != id {
			continue
		}
		f.webhookSubs[i].PrevSecret = f.webhookSubs[i].Secret
		f.webhookSubs[i].PrevExpiresAt = prevExpiresAt
		f.webhookSubs[i].PrevSecretActive = prevExpiresAt > time.Now().Unix()
		f.webhookSubs[i].Secret = newSecret
		f.webhookSubs[i].SecretSet = newSecret != ""
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) SetWebhookPaused(id int64, paused bool, reason string) (bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return false, f.webhookErr
	}
	for i := range f.webhookSubs {
		if f.webhookSubs[i].ID != id {
			continue
		}
		f.webhookSubs[i].Paused = paused
		f.webhookSubs[i].PausedReason = reason
		if !paused {
			f.webhookSubs[i].ConsecutiveFailures = 0
		}
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) ListInboundRoutes(all bool, domainIDs []int64) ([]directory.InboundRoute, error) {
	if !all && len(domainIDs) == 0 {
		return nil, nil
	}
	var out []directory.InboundRoute
	for i := range f.inboundRoutes {
		r := f.inboundRoutes[i]
		if all || containsInt64(domainIDs, r.DomainID) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeDir) ListActiveInboundRoutesForDomain(domainName string) ([]directory.InboundRoute, error) {
	var out []directory.InboundRoute
	for i := range f.inboundRoutes {
		r := f.inboundRoutes[i]
		if r.DomainName == domainName && r.Enabled && !r.Paused {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeDir) GetInboundRoute(id int64) (directory.InboundRoute, bool, error) {
	for i := range f.inboundRoutes {
		if f.inboundRoutes[i].ID == id {
			return f.inboundRoutes[i], true, nil
		}
	}
	return directory.InboundRoute{}, false, nil
}

func (f *fakeDir) CreateInboundRoute(in directory.InboundRoute) (int64, error) {
	f.nextInboundRouteID++
	in.ID = f.nextInboundRouteID
	in.SecretSet = in.Secret != ""
	in.AuthHeaderSet = in.AuthHeader != ""
	in.CustomHeadersSet = in.CustomHeaders != ""
	if in.DomainName == "" {
		for i := range f.domains {
			if f.domains[i].ID == in.DomainID {
				in.DomainName = f.domains[i].Name
			}
		}
	}
	f.inboundRoutes = append(f.inboundRoutes, in)
	return in.ID, nil
}

func (f *fakeDir) UpdateInboundRoute(in directory.InboundRoute) (bool, error) {
	for i := range f.inboundRoutes {
		if f.inboundRoutes[i].ID != in.ID {
			continue
		}
		cur := f.inboundRoutes[i]
		if in.Secret == "" {
			in.Secret = cur.Secret
		}
		if in.AuthHeader == "" {
			in.AuthHeader = cur.AuthHeader
		}
		if in.CustomHeaders == "" {
			in.CustomHeaders = cur.CustomHeaders
		}
		if in.DomainName == "" {
			in.DomainName = cur.DomainName
		}
		in.SecretSet = in.Secret != ""
		in.AuthHeaderSet = in.AuthHeader != ""
		in.CustomHeadersSet = in.CustomHeaders != ""
		f.inboundRoutes[i] = in
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) RotateInboundRouteSecret(id int64, newSecret string, prevExpiresAt int64) (bool, error) {
	for i := range f.inboundRoutes {
		if f.inboundRoutes[i].ID != id {
			continue
		}
		f.inboundRoutes[i].PrevSecret = f.inboundRoutes[i].Secret
		f.inboundRoutes[i].PrevExpiresAt = prevExpiresAt
		f.inboundRoutes[i].PrevSecretActive = prevExpiresAt > time.Now().Unix()
		f.inboundRoutes[i].Secret = newSecret
		f.inboundRoutes[i].SecretSet = newSecret != ""
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) SetInboundRoutePaused(id int64, paused bool, reason string) (bool, error) {
	for i := range f.inboundRoutes {
		if f.inboundRoutes[i].ID != id {
			continue
		}
		f.inboundRoutes[i].Paused = paused
		f.inboundRoutes[i].PausedReason = reason
		if !paused {
			f.inboundRoutes[i].ConsecutiveFailures = 0
		}
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) DeleteInboundRoute(id int64) (bool, error) {
	for i := range f.inboundRoutes {
		if f.inboundRoutes[i].ID == id {
			f.inboundRoutes = append(f.inboundRoutes[:i], f.inboundRoutes[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) EnqueueInboundRouteDelivery(deliv directory.InboundRouteDelivery) (int64, string, error) {
	f.nextInboundDelivID++
	deliv.ID = f.nextInboundDelivID
	if deliv.DeliveryUID == "" {
		deliv.DeliveryUID = "inb_fake"
	}
	if deliv.Status == "" {
		deliv.Status = directory.WebhookDeliveryPending
	}
	f.inboundDeliveries = append(f.inboundDeliveries, deliv)
	return deliv.ID, deliv.DeliveryUID, nil
}

func (f *fakeDir) ListDueInboundRouteDeliveries(now int64, _ int) ([]directory.InboundRouteDelivery, error) {
	var out []directory.InboundRouteDelivery
	for i := range f.inboundDeliveries {
		d := f.inboundDeliveries[i]
		if (d.Status == directory.WebhookDeliveryPending || d.Status == directory.WebhookDeliveryRetry) && d.NextAttemptAt <= now {
			out = append(out, d)
		}
	}
	return out, nil
}

func (f *fakeDir) MarkInboundRouteDeliverySuccess(deliveryID, routeID int64, statusCode int, preview string, now int64) error {
	for i := range f.inboundDeliveries {
		if f.inboundDeliveries[i].ID == deliveryID {
			f.inboundDeliveries[i].Status = directory.WebhookDeliveryDelivered
			f.inboundDeliveries[i].Attempts++
			f.inboundDeliveries[i].LastStatusCode = statusCode
			f.inboundDeliveries[i].ResponsePreview = preview
			f.inboundDeliveries[i].DeliveredAt = now
		}
	}
	for i := range f.inboundRoutes {
		if f.inboundRoutes[i].ID == routeID {
			f.inboundRoutes[i].ConsecutiveFailures = 0
			f.inboundRoutes[i].LastStatusCode = statusCode
			f.inboundRoutes[i].LastDeliveryAt = now
		}
	}
	return nil
}

func (f *fakeDir) MarkInboundRouteDeliveryRetry(deliveryID, routeID int64, attempts, statusCode int, nextAttemptAt int64, errMsg, preview string, now int64) error {
	for i := range f.inboundDeliveries {
		if f.inboundDeliveries[i].ID == deliveryID {
			f.inboundDeliveries[i].Status = directory.WebhookDeliveryRetry
			f.inboundDeliveries[i].Attempts = attempts
			f.inboundDeliveries[i].NextAttemptAt = nextAttemptAt
			f.inboundDeliveries[i].LastStatusCode = statusCode
			f.inboundDeliveries[i].LastError = errMsg
			f.inboundDeliveries[i].ResponsePreview = preview
		}
	}
	for i := range f.inboundRoutes {
		if f.inboundRoutes[i].ID == routeID {
			f.inboundRoutes[i].ConsecutiveFailures++
			f.inboundRoutes[i].LastStatusCode = statusCode
			f.inboundRoutes[i].LastError = errMsg
			f.inboundRoutes[i].LastDeliveryAt = now
		}
	}
	return nil
}

func (f *fakeDir) MarkInboundRouteDeliveryDeadLetter(deliveryID, routeID int64, attempts, statusCode int, errMsg, preview string, autoPauseThreshold int, forcePauseReason string, now int64) error {
	for i := range f.inboundDeliveries {
		if f.inboundDeliveries[i].ID == deliveryID {
			f.inboundDeliveries[i].Status = directory.WebhookDeliveryDeadLetter
			f.inboundDeliveries[i].Attempts = attempts
			f.inboundDeliveries[i].LastStatusCode = statusCode
			f.inboundDeliveries[i].LastError = errMsg
			f.inboundDeliveries[i].ResponsePreview = preview
		}
	}
	for i := range f.inboundRoutes {
		if f.inboundRoutes[i].ID != routeID {
			continue
		}
		f.inboundRoutes[i].ConsecutiveFailures++
		f.inboundRoutes[i].LastStatusCode = statusCode
		f.inboundRoutes[i].LastError = errMsg
		f.inboundRoutes[i].LastDeliveryAt = now
		if forcePauseReason != "" || (autoPauseThreshold > 0 && f.inboundRoutes[i].ConsecutiveFailures >= autoPauseThreshold) {
			f.inboundRoutes[i].Paused = true
			f.inboundRoutes[i].PausedReason = forcePauseReason
		}
	}
	return nil
}

func (f *fakeDir) ListInboundRouteDeliveries(flt directory.InboundRouteDeliveryFilter) ([]directory.InboundRouteDelivery, error) {
	if !flt.All && len(flt.DomainIDs) == 0 {
		return nil, nil
	}
	var out []directory.InboundRouteDelivery
	for i := range f.inboundDeliveries {
		d := f.inboundDeliveries[i]
		if !flt.All && !containsInt64(flt.DomainIDs, d.DomainID) {
			continue
		}
		if flt.RouteID > 0 && d.RouteID != flt.RouteID {
			continue
		}
		if flt.Status != "" && d.Status != flt.Status {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

func (f *fakeDir) GetInboundRouteDelivery(id int64) (directory.InboundRouteDelivery, bool, error) {
	for i := range f.inboundDeliveries {
		if f.inboundDeliveries[i].ID == id {
			return f.inboundDeliveries[i], true, nil
		}
	}
	return directory.InboundRouteDelivery{}, false, nil
}

func (f *fakeDir) ReplayInboundRouteDelivery(id, now int64) (bool, error) {
	for i := range f.inboundDeliveries {
		if f.inboundDeliveries[i].ID == id {
			f.inboundDeliveries[i].Status = directory.WebhookDeliveryPending
			f.inboundDeliveries[i].Attempts = 0
			f.inboundDeliveries[i].NextAttemptAt = now
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ReplayInboundRouteDeadLetters(routeID, now int64) (int64, error) {
	var count int64
	for i := range f.inboundDeliveries {
		if f.inboundDeliveries[i].RouteID == routeID && f.inboundDeliveries[i].Status == directory.WebhookDeliveryDeadLetter {
			f.inboundDeliveries[i].Status = directory.WebhookDeliveryPending
			f.inboundDeliveries[i].Attempts = 0
			f.inboundDeliveries[i].NextAttemptAt = now
			count++
		}
	}
	return count, nil
}

func (f *fakeDir) PruneInboundRouteDeliveriesBefore(cutoff int64) (int64, error) {
	var kept []directory.InboundRouteDelivery
	var removed int64
	for i := range f.inboundDeliveries {
		d := f.inboundDeliveries[i]
		if (d.Status == directory.WebhookDeliveryDelivered || d.Status == directory.WebhookDeliveryDeadLetter) && d.OccurredAt < cutoff {
			removed++
			continue
		}
		kept = append(kept, d)
	}
	f.inboundDeliveries = kept
	return removed, nil
}

func (f *fakeDir) StoreInboundRouteAttachment(att directory.InboundRouteAttachment) error {
	if f.inboundAttachments == nil {
		f.inboundAttachments = map[string]directory.InboundRouteAttachment{}
	}
	f.inboundAttachments[att.UID] = att
	return nil
}

func (f *fakeDir) GetInboundRouteAttachment(uid string) (directory.InboundRouteAttachment, bool, error) {
	att, ok := f.inboundAttachments[uid]
	return att, ok, nil
}

func (f *fakeDir) PruneExpiredInboundRouteAttachments(now int64) (int64, error) {
	var removed int64
	for uid, att := range f.inboundAttachments {
		if att.ExpiresAt <= now {
			delete(f.inboundAttachments, uid)
			removed++
		}
	}
	return removed, nil
}

func (f *fakeDir) InboundAttachmentSigningKey() ([]byte, bool) {
	return f.inboundSigningKey, len(f.inboundSigningKey) > 0
}

func (f *fakeDir) EnqueueWebhookEvent(ev directory.WebhookEvent) (int, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return 0, f.webhookErr
	}
	now := ev.OccurredAt
	if now <= 0 {
		now = time.Now().Unix()
	}
	count := 0
	for i := range f.webhookSubs {
		sub := f.webhookSubs[i]
		if !fakeWebhookMatchesSub(sub, ev) {
			continue
		}
		f.webhookNextDelivID++
		uid := fmt.Sprintf("msg_fake_%d", f.webhookNextDelivID)
		f.webhookDeliveries = append(f.webhookDeliveries, directory.WebhookDelivery{
			ID:               f.webhookNextDelivID,
			SubscriptionID:   sub.ID,
			SubscriptionName: sub.Name,
			DeliveryUID:      uid,
			EventType:        ev.EventType,
			DomainID:         ev.DomainID,
			DomainName:       ev.DomainName,
			PayloadJSON:      fakeWebhookPayloadJSON(uid, sub.IncludeSubject, ev, now),
			Status:           directory.WebhookDeliveryPending,
			MaxAttempts:      sub.MaxAttempts,
			NextAttemptAt:    now,
			OccurredAt:       now,
			CreatedAt:        now,
			UpdatedAt:        now,
		})
		count++
	}
	return count, nil
}

func fakeWebhookMatchesSub(sub directory.WebhookSubscription, ev directory.WebhookEvent) bool {
	if !sub.Enabled || sub.Paused || !directory.WebhookEventMatches(sub.Events, ev.EventType) {
		return false
	}
	return sub.ScopeType == directory.WebhookScopeGlobal || sub.DomainID == ev.DomainID
}

func fakeWebhookPayloadJSON(uid string, includeSubject bool, ev directory.WebhookEvent, now int64) string {
	data := map[string]any{}
	maps.Copy(data, ev.Data)
	if includeSubject && strings.TrimSpace(ev.Subject) != "" {
		data["subject"] = ev.Subject
	}
	raw, err := json.Marshal(map[string]any{
		"id":          uid,
		"event":       ev.EventType,
		"occurred_at": now,
		"domain_id":   ev.DomainID,
		"domain":      ev.DomainName,
		"actor":       ev.Actor,
		"data":        data,
	})
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func (f *fakeDir) ListDueWebhookDeliveries(now int64, limit int) ([]directory.WebhookDelivery, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return nil, f.webhookErr
	}
	var out []directory.WebhookDelivery
	for i := range f.webhookDeliveries {
		d := f.webhookDeliveries[i]
		if (d.Status == directory.WebhookDeliveryPending || d.Status == directory.WebhookDeliveryRetry) && d.NextAttemptAt <= now {
			out = append(out, d)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeDir) MarkWebhookDeliverySuccess(deliveryID, subID int64, statusCode int, preview string, now int64) error {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return f.webhookErr
	}
	for i := range f.webhookDeliveries {
		if f.webhookDeliveries[i].ID == deliveryID {
			f.webhookDeliveries[i].Status = directory.WebhookDeliveryDelivered
			f.webhookDeliveries[i].Attempts++
			f.webhookDeliveries[i].LastStatusCode = statusCode
			f.webhookDeliveries[i].ResponsePreview = preview
			f.webhookDeliveries[i].DeliveredAt = now
		}
	}
	for i := range f.webhookSubs {
		if f.webhookSubs[i].ID == subID {
			f.webhookSubs[i].ConsecutiveFailures = 0
			f.webhookSubs[i].LastDeliveryAt = now
			f.webhookSubs[i].LastStatusCode = statusCode
			f.webhookSubs[i].LastError = ""
		}
	}
	return nil
}

func (f *fakeDir) MarkWebhookDeliveryRetry(deliveryID, subID int64, attempts, statusCode int, nextAttemptAt int64, errMsg, preview string, now int64) error {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return f.webhookErr
	}
	for i := range f.webhookDeliveries {
		if f.webhookDeliveries[i].ID == deliveryID {
			f.webhookDeliveries[i].Status = directory.WebhookDeliveryRetry
			f.webhookDeliveries[i].Attempts = attempts
			f.webhookDeliveries[i].LastStatusCode = statusCode
			f.webhookDeliveries[i].NextAttemptAt = nextAttemptAt
			f.webhookDeliveries[i].LastError = errMsg
			f.webhookDeliveries[i].ResponsePreview = preview
		}
	}
	for i := range f.webhookSubs {
		if f.webhookSubs[i].ID == subID {
			f.webhookSubs[i].LastDeliveryAt = now
			f.webhookSubs[i].LastStatusCode = statusCode
			f.webhookSubs[i].LastError = errMsg
		}
	}
	return nil
}

func (f *fakeDir) MarkWebhookDeliveryDeadLetter(deliveryID, subID int64, attempts, statusCode int, errMsg, preview string, autoPauseThreshold int, forcePauseReason string, now int64) error {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return f.webhookErr
	}
	for i := range f.webhookDeliveries {
		if f.webhookDeliveries[i].ID == deliveryID {
			f.webhookDeliveries[i].Status = directory.WebhookDeliveryDeadLetter
			f.webhookDeliveries[i].Attempts = attempts
			f.webhookDeliveries[i].LastStatusCode = statusCode
			f.webhookDeliveries[i].LastError = errMsg
			f.webhookDeliveries[i].ResponsePreview = preview
		}
	}
	f.updateFakeSubFailure(subID, statusCode, errMsg, autoPauseThreshold, forcePauseReason, now)
	return nil
}

func (f *fakeDir) updateFakeSubFailure(subID int64, statusCode int, errMsg string, autoPauseThreshold int, forcePauseReason string, now int64) {
	for i := range f.webhookSubs {
		if f.webhookSubs[i].ID != subID {
			continue
		}
		f.webhookSubs[i].ConsecutiveFailures++
		f.webhookSubs[i].LastDeliveryAt = now
		f.webhookSubs[i].LastStatusCode = statusCode
		f.webhookSubs[i].LastError = errMsg
		if forcePauseReason != "" {
			f.webhookSubs[i].Paused = true
			f.webhookSubs[i].PausedReason = forcePauseReason
		} else if autoPauseThreshold > 0 && f.webhookSubs[i].ConsecutiveFailures >= autoPauseThreshold {
			f.webhookSubs[i].Paused = true
			f.webhookSubs[i].PausedReason = "auto-paused after repeated failures"
		}
	}
}

func (f *fakeDir) ListWebhookDeliveries(flt directory.WebhookDeliveryFilter) ([]directory.WebhookDelivery, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return nil, f.webhookErr
	}
	var out []directory.WebhookDelivery
	for _, d := range slices.Backward(f.webhookDeliveries) {
		if fakeWebhookDeliveryMatchesFilter(d, flt, f.fakeSubIsGlobal(d.SubscriptionID)) {
			out = append(out, d)
			if flt.Limit > 0 && len(out) >= flt.Limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeDir) fakeSubIsGlobal(subID int64) bool {
	for i := range f.webhookSubs {
		if f.webhookSubs[i].ID == subID {
			return f.webhookSubs[i].ScopeType == directory.WebhookScopeGlobal
		}
	}
	return false
}

func fakeWebhookDeliveryMatchesFilter(d directory.WebhookDelivery, flt directory.WebhookDeliveryFilter, isGlobal bool) bool {
	if flt.SubscriptionID > 0 && d.SubscriptionID != flt.SubscriptionID {
		return false
	}
	if flt.Status != "" && d.Status != flt.Status {
		return false
	}
	if flt.EventType != "" && d.EventType != flt.EventType {
		return false
	}
	if !flt.All && (isGlobal || !slices.Contains(flt.DomainIDs, d.DomainID)) {
		return false
	}
	return true
}

func (f *fakeDir) GetWebhookDelivery(id int64) (directory.WebhookDelivery, bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return directory.WebhookDelivery{}, false, f.webhookErr
	}
	for i := range f.webhookDeliveries {
		if f.webhookDeliveries[i].ID == id {
			return f.webhookDeliveries[i], true, nil
		}
	}
	return directory.WebhookDelivery{}, false, nil
}

func (f *fakeDir) ReplayWebhookDelivery(id, now int64) (bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return false, f.webhookErr
	}
	for i := range f.webhookDeliveries {
		if f.webhookDeliveries[i].ID == id {
			f.webhookDeliveries[i].Status = directory.WebhookDeliveryPending
			f.webhookDeliveries[i].Attempts = 0
			f.webhookDeliveries[i].NextAttemptAt = now
			f.webhookDeliveries[i].LastError = ""
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ReplaySubscriptionDeadLetters(subID, now int64) (int64, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.webhookErr != nil {
		return 0, f.webhookErr
	}
	var count int64
	for i := range f.webhookDeliveries {
		if f.webhookDeliveries[i].SubscriptionID == subID && f.webhookDeliveries[i].Status == directory.WebhookDeliveryDeadLetter {
			f.webhookDeliveries[i].Status = directory.WebhookDeliveryPending
			f.webhookDeliveries[i].Attempts = 0
			f.webhookDeliveries[i].NextAttemptAt = now
			f.webhookDeliveries[i].LastError = ""
			count++
		}
	}
	return count, nil
}

func (f *fakeDir) PruneWebhookDeliveriesBefore(cutoff int64) (int64, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	var kept []directory.WebhookDelivery
	var removed int64
	for i := range f.webhookDeliveries {
		d := f.webhookDeliveries[i]
		if (d.Status == directory.WebhookDeliveryDelivered || d.Status == directory.WebhookDeliveryDeadLetter) && d.UpdatedAt < cutoff {
			removed++
			continue
		}
		kept = append(kept, d)
	}
	f.webhookDeliveries = kept
	return removed, nil
}

func (f *fakeDir) MaxAuditEventID() (int64, error) {
	f.auditMu.Lock()
	defer f.auditMu.Unlock()
	var maxID int64
	for i := range f.auditEvents {
		if f.auditEvents[i].ID > maxID {
			maxID = f.auditEvents[i].ID
		}
	}
	return maxID, nil
}

func (f *fakeDir) ListSIEMSinks() ([]directory.SIEMSink, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.siemErr != nil {
		return nil, f.siemErr
	}
	out := make([]directory.SIEMSink, len(f.siemSinks))
	copy(out, f.siemSinks)
	return out, nil
}

func (f *fakeDir) ListDueSIEMSinks(now int64) ([]directory.SIEMSink, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.siemErr != nil {
		return nil, f.siemErr
	}
	var out []directory.SIEMSink
	for i := range f.siemSinks {
		s := f.siemSinks[i]
		if s.Enabled && !s.Paused && s.NextAttemptAt <= now {
			out = append(out, s)
		}
	}
	return out, nil
}

func (f *fakeDir) GetSIEMSink(id int64) (directory.SIEMSink, bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.siemErr != nil {
		return directory.SIEMSink{}, false, f.siemErr
	}
	for i := range f.siemSinks {
		if f.siemSinks[i].ID == id {
			return f.siemSinks[i], true, nil
		}
	}
	return directory.SIEMSink{}, false, nil
}

func (f *fakeDir) CreateSIEMSink(s directory.SIEMSink) (int64, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.siemErr != nil {
		return 0, f.siemErr
	}
	f.siemNextID++
	s.ID = f.siemNextID
	s.HECTokenSet = s.HECToken != ""
	s.CACertSet = strings.TrimSpace(s.CACertPEM) != ""
	s.ClientCertSet = strings.TrimSpace(s.ClientCertPEM) != "" && s.ClientKeyPEM != ""
	if s.BatchSize <= 0 {
		s.BatchSize = directory.DefaultSIEMBatchSize
	}
	if s.AppName == "" {
		s.AppName = directory.DefaultSIEMAppName
	}
	if s.Framing == "" {
		s.Framing = directory.SIEMFramingOctetCounting
	}
	if s.Format == "" {
		if s.Kind == directory.SIEMKindSplunkHEC {
			s.Format = directory.SIEMFormatSplunkJSON
		} else {
			s.Format = directory.SIEMFormatRFC5424
		}
	}
	now := time.Now().Unix()
	s.CreatedAt = now
	s.UpdatedAt = now
	f.siemSinks = append(f.siemSinks, s)
	return s.ID, nil
}

func (f *fakeDir) UpdateSIEMSink(s directory.SIEMSink) (bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.siemErr != nil {
		return false, f.siemErr
	}
	for i := range f.siemSinks {
		if f.siemSinks[i].ID != s.ID {
			continue
		}
		if s.HECToken == "" && s.HECTokenSet {
			s.HECToken = f.siemSinks[i].HECToken
		}
		if s.ClientKeyPEM == "" && s.ClientCertSet {
			s.ClientKeyPEM = f.siemSinks[i].ClientKeyPEM
		}
		s.HECTokenSet = s.HECToken != ""
		s.CACertSet = strings.TrimSpace(s.CACertPEM) != ""
		s.ClientCertSet = strings.TrimSpace(s.ClientCertPEM) != "" && s.ClientKeyPEM != ""
		s.UpdatedAt = time.Now().Unix()
		f.siemSinks[i] = s
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) DeleteSIEMSink(id int64) (bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.siemErr != nil {
		return false, f.siemErr
	}
	for i := range f.siemSinks {
		if f.siemSinks[i].ID == id {
			f.siemSinks = slices.Delete(f.siemSinks, i, i+1)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) SetSIEMSinkPaused(id int64, paused bool, reason string) (bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	if f.siemErr != nil {
		return false, f.siemErr
	}
	for i := range f.siemSinks {
		if f.siemSinks[i].ID != id {
			continue
		}
		f.siemSinks[i].Paused = paused
		f.siemSinks[i].PausedReason = reason
		if !paused {
			f.siemSinks[i].ConsecutiveFails = 0
			f.siemSinks[i].NextAttemptAt = 0
			f.siemSinks[i].LastError = ""
		}
		return true, nil
	}
	return false, nil
}

func (f *fakeDir) ListAuditEventsForSIEM(afterID int64, gapIDs []int64, limit int) ([]directory.AuditEvent, error) {
	f.auditMu.Lock()
	defer f.auditMu.Unlock()
	var out []directory.AuditEvent
	for i := range f.auditEvents {
		ev := f.auditEvents[i]
		if ev.ID > afterID || slices.Contains(gapIDs, ev.ID) {
			out = append(out, ev)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeDir) UpdateSIEMSinkSuccess(id, lastAuditID int64, pendingGaps map[int64]int64, sentDelta int64, now int64) error {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	for i := range f.siemSinks {
		if f.siemSinks[i].ID == id {
			f.siemSinks[i].LastSentAuditID = lastAuditID
			f.siemSinks[i].PendingGaps = maps.Clone(pendingGaps)
			f.siemSinks[i].ConsecutiveFails = 0
			f.siemSinks[i].NextAttemptAt = 0
			f.siemSinks[i].LastError = ""
			f.siemSinks[i].EventsSent += sentDelta
			f.siemSinks[i].LastSentAt = now
		}
	}
	return nil
}

func (f *fakeDir) UpdateSIEMSinkFailure(id int64, errMsg string, nextAttemptAt int64, autoPauseThreshold int, now int64) (bool, error) {
	f.webhookMu.Lock()
	defer f.webhookMu.Unlock()
	for i := range f.siemSinks {
		if f.siemSinks[i].ID != id {
			continue
		}
		f.siemSinks[i].ConsecutiveFails++
		f.siemSinks[i].NextAttemptAt = nextAttemptAt
		f.siemSinks[i].LastError = errMsg
		f.siemSinks[i].UpdatedAt = now
		if autoPauseThreshold > 0 && f.siemSinks[i].ConsecutiveFails >= autoPauseThreshold {
			f.siemSinks[i].Paused = true
			f.siemSinks[i].PausedReason = "auto-paused after repeated failures"
			return true, nil
		}
	}
	return false, nil
}

func mobilePushKey(scope string, domainID int64) string {
	return scope + ":" + strconv.FormatInt(domainID, 10)
}

func (f *fakeDir) GetMobilePushConfig(scopeType string, domainID int64) (directory.MobilePushConfig, bool, error) {
	if f.mobilePushCfgs == nil {
		return directory.DefaultMobilePushConfig(scopeType, domainID), false, nil
	}
	cfg, ok := f.mobilePushCfgs[mobilePushKey(scopeType, domainID)]
	if !ok {
		return directory.DefaultMobilePushConfig(scopeType, domainID), false, nil
	}
	return cfg, true, nil
}

func (f *fakeDir) ResolveEffectiveMobilePushConfig(domainID int64) (directory.MobilePushConfig, error) {
	if domainID > 0 {
		if cfg, ok, err := f.GetMobilePushConfig(directory.MobilePushScopeDomain, domainID); err == nil && ok {
			return cfg, nil
		}
	}
	cfg, _, err := f.GetMobilePushConfig(directory.MobilePushScopeGlobal, 0)
	return cfg, err
}

func (f *fakeDir) UpsertMobilePushConfig(cfg directory.MobilePushConfig) (directory.MobilePushConfig, error) {
	if f.mobilePushCfgs == nil {
		f.mobilePushCfgs = map[string]directory.MobilePushConfig{}
	}
	cfg = directory.NormalizeMobilePushConfig(cfg)
	f.mobilePushCfgs[mobilePushKey(cfg.ScopeType, cfg.DomainID)] = cfg
	return cfg, nil
}

func (f *fakeDir) DeleteMobilePushConfig(domainID int64) (bool, error) {
	if f.mobilePushCfgs == nil {
		return false, nil
	}
	k := mobilePushKey(directory.MobilePushScopeDomain, domainID)
	_, ok := f.mobilePushCfgs[k]
	delete(f.mobilePushCfgs, k)
	return ok, nil
}

func (f *fakeDir) GetMobilePushDevice(id int64) (directory.MobilePushDevice, bool, error) {
	dev, ok := f.mobilePushDevs[id]
	return dev, ok, nil
}

func (f *fakeDir) ListMobilePushDevices(fl directory.MobilePushDeviceFilter) ([]directory.MobilePushDevice, error) {
	var out []directory.MobilePushDevice
	for _, dev := range f.mobilePushDevs {
		if fl.DomainID > 0 && dev.DomainID != fl.DomainID {
			continue
		}
		out = append(out, dev)
	}
	return out, nil
}

func (f *fakeDir) DeleteMobilePushDevice(id int64) (bool, error) {
	_, ok := f.mobilePushDevs[id]
	delete(f.mobilePushDevs, id)
	return ok, nil
}

func (f *fakeDir) PruneInvalidMobilePushDevices(domainID int64) (int64, error) {
	var n int64
	for id, dev := range f.mobilePushDevs {
		if dev.Status == directory.MobilePushDeviceInvalid && (domainID == 0 || dev.DomainID == domainID) {
			delete(f.mobilePushDevs, id)
			n++
		}
	}
	return n, nil
}

func (f *fakeDir) ListDueMobilePushDeliveries(now int64, limit int) ([]directory.MobilePushDelivery, error) {
	return nil, nil
}

func (f *fakeDir) ListMobilePushDeliveries(fl directory.MobilePushDeliveryFilter) ([]directory.MobilePushDelivery, error) {
	return f.mobilePushDelivs, nil
}

func (f *fakeDir) MarkMobilePushDelivered(deliveryID, deviceID int64, httpStatus int, preview string, now int64) error {
	return nil
}

func (f *fakeDir) MarkMobilePushRetry(deliveryID, deviceID int64, attempts, httpStatus int, nextAttempt int64, errMsg, preview string, now int64) error {
	return nil
}

func (f *fakeDir) MarkMobilePushFailed(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error {
	return nil
}

func (f *fakeDir) MarkMobilePushDeadToken(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error {
	return nil
}

func (f *fakeDir) RecordMobilePushTestDelivery(dev directory.MobilePushDevice, status string, httpStatus int, preview, errMsg string, now int64) error {
	f.mobilePushDelivs = append(f.mobilePushDelivs, directory.MobilePushDelivery{
		DeviceID: dev.ID, DomainID: dev.DomainID, Username: dev.Username, Provider: dev.Provider,
		EventType: directory.MobilePushEventTest, Status: status, HTTPStatus: httpStatus, LastError: errMsg,
	})
	return nil
}

func (f *fakeDir) PruneMobilePushDeliveries(beforeCreatedAt int64) (int64, error) {
	return 0, nil
}

func (f *fakeDir) GetMobilePushSummary(domainID int64, since int64) (directory.MobilePushSummary, error) {
	var sum directory.MobilePushSummary
	for _, dev := range f.mobilePushDevs {
		if domainID > 0 && dev.DomainID != domainID {
			continue
		}
		if dev.Active {
			sum.ActiveDevices++
		} else {
			sum.InvalidDevices++
		}
	}
	return sum, nil
}

func (f *fakeDir) GetSpamTrapSettings() (directory.SpamTrapSettings, error) {
	return directory.DefaultSpamTrapSettings(), nil
}
func (f *fakeDir) SetSpamTrapSettings(directory.SpamTrapSettings) error { return nil }
func (f *fakeDir) ListSpamTraps(bool, []int64) ([]directory.SpamTrap, error) {
	return []directory.SpamTrap{}, nil
}
func (f *fakeDir) GetSpamTrap(int64) (directory.SpamTrap, bool, error) {
	return directory.SpamTrap{}, false, nil
}
func (f *fakeDir) LookupActiveSpamTrap(string) (directory.SpamTrap, bool, error) {
	return directory.SpamTrap{}, false, nil
}
func (f *fakeDir) CreateSpamTrap(in directory.SpamTrap) (directory.SpamTrap, error) { return in, nil }
func (f *fakeDir) UpdateSpamTrap(in directory.SpamTrap) (directory.SpamTrap, bool, error) {
	return in, true, nil
}
func (f *fakeDir) DeleteSpamTrap(int64) (bool, error) { return false, nil }
func (f *fakeDir) ListSpamTrapHits(directory.SpamTrapHitFilter) ([]directory.SpamTrapHit, error) {
	return []directory.SpamTrapHit{}, nil
}
func (f *fakeDir) IsSpamTrapIPBlocked(string, int64) (directory.SpamTrapBlockedIP, bool, error) {
	return directory.SpamTrapBlockedIP{}, false, nil
}
func (f *fakeDir) UpsertSpamTrapBlockedIP(directory.SpamTrapBlockedIP) error { return nil }
func (f *fakeDir) ListSpamTrapBlockedIPs(bool, int64) ([]directory.SpamTrapBlockedIP, error) {
	return []directory.SpamTrapBlockedIP{}, nil
}
func (f *fakeDir) DeleteSpamTrapBlockedIP(string) (bool, error) { return false, nil }
func (f *fakeDir) PruneSpamTrapData(int64, int64) (int64, int64, error) {
	return 0, 0, nil
}
func (f *fakeDir) GetSpamTrapStats(bool, []int64, int64) (directory.SpamTrapStats, error) {
	return directory.SpamTrapStats{}, nil
}
func (f *fakeDir) ListRecipientRoutingRules(bool, []int64) ([]directory.RecipientRoutingRule, error) {
	return []directory.RecipientRoutingRule{}, nil
}
func (f *fakeDir) ListActiveRecipientRoutingRulesForDomain(string) ([]directory.RecipientRoutingRule, error) {
	return []directory.RecipientRoutingRule{}, nil
}
func (f *fakeDir) HasWildcardRoutingForDomain(string) (bool, error) { return false, nil }
func (f *fakeDir) GetRecipientRoutingRule(int64) (directory.RecipientRoutingRule, bool, error) {
	return directory.RecipientRoutingRule{}, false, nil
}
func (f *fakeDir) CreateRecipientRoutingRule(in directory.RecipientRoutingRule) (directory.RecipientRoutingRule, error) {
	return in, nil
}
func (f *fakeDir) UpdateRecipientRoutingRule(in directory.RecipientRoutingRule) (directory.RecipientRoutingRule, bool, error) {
	return in, false, nil
}
func (f *fakeDir) DeleteRecipientRoutingRule(int64) (bool, error) { return false, nil }
func (f *fakeDir) ListRecipientRoutingHits(directory.RecipientRoutingHitFilter) ([]directory.RecipientRoutingHit, error) {
	return []directory.RecipientRoutingHit{}, nil
}
func (f *fakeDir) PruneRecipientRoutingHits(int64) (int64, error) { return 0, nil }
func (f *fakeDir) GetRecipientRoutingStats(bool, []int64, int64) (directory.RecipientRoutingStats, error) {
	return directory.RecipientRoutingStats{}, nil
}
