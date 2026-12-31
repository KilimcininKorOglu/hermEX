package admin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"time"

	"hermex/internal/authlimit"
	"hermex/internal/backup"
	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/easpolicy"
	"hermex/internal/expgrants"
	"hermex/internal/holidays"
	"hermex/internal/ipdefense"
	"hermex/internal/ldapauth"
	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/quarantine"
	"hermex/internal/reload"
	"hermex/internal/serve"
	"hermex/internal/sso"
)

// Directory is what the admin server needs from the account directory: password
// authentication, login-to-id resolution, and a user's admin roles.
type Directory interface {
	Authenticate(user, password string) (mailboxPath string, ok bool)
	UserID(login string) (id int64, ok bool, err error)
	AdminRoles(userID int64) ([]directory.AdminRole, error)
	EffectivePermissions(userID int64) ([]directory.Permission, error)
	GrantAdminRole(userID int64, role string, scopeID int64) error
	RevokeAdminRole(userID int64, role string, scopeID int64) error
	ListRoles() ([]directory.RoleInfo, error)
	GetRole(id int64) (directory.RoleDetail, bool, error)
	CreateRole(name, description string, perms []directory.Permission, userIDs []int64) (int64, error)
	UpdateRole(id int64, name, description string, perms []directory.Permission, userIDs []int64) (bool, error)
	DeleteRole(id int64) (bool, error)
	ListDomains() ([]directory.DomainInfo, error)
	ListUsers() ([]directory.UserInfo, error)
	ListUsersInDomain(domainID int64) ([]directory.UserInfo, error)
	Maildirs() ([]string, error)
	ListAliases() ([]directory.AliasInfo, error)
	CreateDomain(domainname, homedir string) (int64, error)
	GetDomain(id int64) (directory.DomainDetail, bool, error)
	UpdateDomain(id int64, u directory.DomainUpdate) (bool, error)
	PurgeDomain(domainID int64, deleteFiles bool) (bool, error)
	GetDomainAVScan(domain string) (inbound, outbound bool, err error)
	GetDomainCatchAll(domain string) (address string, found bool, err error)
	SetDomainCatchAll(domain, address string) error
	Resolve(address string) (mailboxPath string, ok bool)
	SetDomainAVScan(domain string, inbound, outbound bool) error
	GetDomainAVUserPolicy(domain string) (string, error)
	SetDomainAVUserPolicy(domain, policy string) error
	SplitRelayHost(domain string) (string, error)
	SetSplitRelayHost(domain, host string) error
	ListQuarantine(domainIDs []int64, all bool, limit int) ([]directory.QuarantineRecord, error)
	ListQuarantineFiltered(f directory.AVQuarantineFilter) ([]directory.QuarantineRecord, error)
	GetQuarantine(id int64) (directory.QuarantineRecord, bool, error)
	DeleteQuarantine(id int64) error
	DenyAVQuarantineReleaseRequest(id int64, actor, reason string, when int64) (bool, error)
	PruneExpiredAVQuarantine(now int64) (int64, error)
	GetAVQuarantineSettings() (directory.AVQuarantineSettings, error)
	SetAVQuarantineSettings(s directory.AVQuarantineSettings) error
	GetArchivePolicySettings() (directory.ArchivePolicySettings, error)
	SetArchivePolicySettings(s directory.ArchivePolicySettings) error
	GetDomainArchivePolicy(domainID int64) (directory.ArchivePolicySettings, bool, error)
	SetDomainArchivePolicy(domainID int64, s directory.ArchivePolicySettings) error
	DeleteDomainArchivePolicy(domainID int64) (bool, error)
	ListPhishingReports(f directory.PhishingReportFilter) ([]directory.PhishingReport, error)
	GetPhishingReport(id int64) (directory.PhishingReport, bool, error)
	GetPhishingReportRaw(id int64) ([]byte, bool, error)
	DecidePhishingReport(id int64, status, actor, note string, when int64) (bool, error)
	DeletePhishingReport(id int64) (bool, error)
	ListDMARCReports(f directory.ReportFilter) ([]directory.ReportListing, error)
	ListTLSReports(f directory.ReportFilter) ([]directory.ReportListing, error)
	ListDMARCFailures(f directory.ReportFilter) ([]directory.DMARCFailure, error)
	GetDMARCReport(id int64) (directory.DMARCReport, bool, error)
	GetTLSReport(id int64) (directory.TLSReport, bool, error)
	GetDMARCFailure(id int64) (directory.DMARCFailure, bool, error)
	DMARCSummary(f directory.ReportFilter) ([]directory.DMARCSourceSummary, error)
	TLSSummary(f directory.ReportFilter) ([]directory.TLSPolicySummary, error)
	GetMailReportSettings() (directory.MailReportSettings, bool, error)
	SetMailReportSettings(directory.MailReportSettings) error
	GetDMARCReportSettings() (directory.DMARCReportSettings, bool, error)
	SetDMARCReportSettings(directory.DMARCReportSettings) error
	GetTLSRPTReportSettings() (directory.TLSRPTReportSettings, bool, error)
	SetTLSRPTReportSettings(directory.TLSRPTReportSettings) error
	CreateUser(username, password, maildir string) (int64, error)
	SetPassword(username, password string) (bool, error)
	RequirePasswordChange(username string, required bool) (bool, error)
	GetUser(username string) (directory.UserDetail, bool, error)
	UpdateUser(username string, u directory.UserUpdate) (bool, error)
	DeleteUser(username string, deleteFiles bool) (bool, error)
	ListAltnames(username string) ([]string, error)
	SetAltnames(username string, altnames []string) (bool, error)
	ListAliasesFor(username string) ([]string, error)
	SetAliasesFor(username string, aliases []string) (bool, error)
	GetForward(address string) (directory.ForwardInfo, bool, error)
	SetForward(username string, forwardType int, destination string) (bool, error)
	GetUserProperties(username string) (map[uint32]string, error)
	SetUserProperties(username string, props map[uint32]string) (bool, error)
	CreateAlias(aliasname, mainname string) error
	ListMLists() ([]directory.MListInfo, error)
	ListMListsInDomain(domainID int64) ([]directory.MListInfo, error)
	CreateMList(listname string, listType, listPriv int) (int64, error)
	DeleteMList(listname string) (bool, error)
	ListMembers(listname string) ([]string, error)
	SetMembers(listname string, members []string) (bool, error)
	ListSpecifieds(listname string) ([]string, error)
	SetSpecifieds(listname string, senders []string) (bool, error)
	SetMListOwner(listname, owner string) (bool, error)
	SetMListMailTip(listname, tip string) (bool, error)
	SetMListModeration(listname string, enabled bool, moderators []string) (bool, error)
	ListContacts() ([]directory.ContactInfo, error)
	ListContactsInDomain(domainID int64) ([]directory.ContactInfo, error)
	CreateContact(email, displayName, domain string) (int64, error)
	UpdateContact(email, displayName string) (bool, error)
	DeleteContact(email string) (bool, error)
	ListAllRooms() ([]directory.GALEntry, error)
	ListHealthTargets() ([]directory.HealthTarget, error)
	AddHealthTarget(t directory.HealthTarget) (int64, error)
	DeleteHealthTarget(id int64) (bool, error)
	CreateRoom(email, displayName, maildir string, capacity int, equipment bool) (int64, error)
	ListOrgs() ([]directory.OrgInfo, error)
	GetOrg(id int64) (directory.OrgInfo, bool, error)
	CreateOrg(name, description string) (int64, error)
	UpdateOrg(id int64, name, description string) (bool, error)
	DeleteOrg(id int64) (bool, error)
	AssignDomainToOrg(domainID, orgID int64) (bool, error)
	GetOrgQuotas(orgID int64) (directory.OrgQuotas, bool, error)
	SetOrgQuotas(orgID int64, q directory.OrgQuotas) (bool, error)
	GetOrgUsage(orgID int64, now time.Time) (directory.OrgUsage, error)
	GetOrgQuotaStatus(orgID int64, now time.Time) (directory.OrgQuotaStatus, bool, error)
	CheckOrgStorageQuotaForNewUser(email string, initialStorageKB int64) error
	SetUserAllocatedQuotaKB(username string, storageKB int64) error
	SetUserAllocatedQuotaKBByMaildir(maildir string, storageKB int64) error
	GetDomainOnboardingSettings() (directory.DomainOnboardingSettings, bool, error)
	SetDomainOnboardingSettings(directory.DomainOnboardingSettings) error
	CreateDomainOnboardingRequest(directory.DomainOnboardingCreateInput) (directory.DomainOnboardingRequest, string, error)
	GetDomainOnboardingRequest(id int64) (directory.DomainOnboardingRequest, bool, error)
	GetDomainOnboardingRequestByStatusToken(statusToken string) (directory.DomainOnboardingRequest, bool, error)
	ListDomainOnboardingRequests(directory.DomainOnboardingFilter) ([]directory.DomainOnboardingRequest, error)
	ListPendingDomainOnboardingDue(nowMs int64, intervalMin, limit int) ([]directory.DomainOnboardingRequest, error)
	ExpireStaleDomainOnboardingRequests(nowMs int64) (int64, error)
	RecordDomainOnboardingCheck(id, checkedAtMs int64, lastErr string) error
	CancelDomainOnboardingRequest(id int64) (bool, error)
	UpdateDomainOnboardingProvisioning(id int64, p directory.DomainOnboardingProvisioning) error
	MarkDomainOnboardingActivationFailed(id, verifiedAtMs int64, msg string) error
	ActivateDomainOnboardingRequest(id int64, homedir string, maildirFor func(email string) string) (directory.DomainOnboardingRequest, error)
	GetStatusPageSettings() (directory.StatusPageSettings, bool, error)
	SetStatusPageSettings(directory.StatusPageSettings) error
	ListStatusComponents() ([]directory.StatusComponent, error)
	UpdateStatusComponentSnapshot(slug, autoStatus string, consecutiveDown int, checkedAtMs int64) error
	CreateStatusIncident(directory.StatusIncidentInput) (directory.StatusIncident, error)
	GetStatusIncident(id int64) (directory.StatusIncident, bool, error)
	ListStatusIncidents(directory.StatusIncidentFilter) ([]directory.StatusIncident, error)
	AddStatusIncidentUpdate(incidentID int64, status, message, actor string) (directory.StatusIncident, bool, error)
	UpdateStatusIncident(id int64, in directory.StatusIncidentInput) (directory.StatusIncident, bool, error)
	DeleteStatusIncident(id int64) (bool, error)
	FindOpenAutoIncident(slug string) (directory.StatusIncident, bool, error)
	PruneOldStatusIncidents(cutoffMs int64) (int64, error)
	BuildPublicStatusSnapshot(nowMs int64) (directory.StatusPublicSnapshot, error)
	ListLDAPBindings(connectionID int64) ([]directory.LDAPBinding, error)
	LDAPConfigForBinding(bindingID int64) (directory.LDAPConfig, bool, error)
	CreateLDAPConnection(c directory.LDAPConnection) (int64, error)
	UpdateLDAPConnection(c directory.LDAPConnection) (bool, error)
	GetLDAPConnection(id int64) (directory.LDAPConnection, bool, error)
	ListLDAPConnections() ([]directory.LDAPConnection, error)
	DeleteLDAPConnection(id int64) (bool, error)
	CreateLDAPBinding(b directory.LDAPBinding) (int64, error)
	UpdateLDAPBinding(b directory.LDAPBinding) (bool, error)
	GetLDAPBinding(id int64) (directory.LDAPBinding, bool, error)
	DeleteLDAPBinding(id int64) (bool, error)
	RecordLDAPBindingSynced(bindingID, syncedAt int64) error
	ScheduleDueLDAPSyncs(now int64) (int, error)
	UpsertLDAPUser(username string, externid []byte, maildir string) (created bool, err error)
	SetLDAPUserHidden(username string, hidden bool) (changed bool, err error)
	ApplyLDAPProfile(username string, values map[string]string) (bool, error)
	SyncAliasesFor(username string, aliases []string) (skipped []string, found bool, err error)
	UpsertLDAPGroup(listname string, externid []byte, owner string, members []string) (created bool, err error)
	UpsertLDAPContact(email string, externid []byte, displayName, domain string) (created bool, err error)
	DeleteLDAPContact(email string) (bool, error)
	GetDefaultSyncPolicy() (easpolicy.Policy, error)
	SetDefaultSyncPolicy(p easpolicy.Policy) error
	GetDomainSyncPolicy(domain string) (easpolicy.Policy, error)
	SetDomainSyncPolicy(domain string, p easpolicy.Policy) (bool, error)
	GetCreateDefaults(scopeID int64) (directory.CreateDefaults, bool, error)
	SetCreateDefaults(scopeID int64, cd directory.CreateDefaults) error
	DeleteCreateDefaults(scopeID int64) (bool, error)
	EffectiveUserDefaults(domainID int64) (directory.ResolvedUserDefaults, error)
	ListActiveSessions(now int64) ([]directory.SessionRecord, error)
	ListFetchmail(mailbox string) ([]directory.FetchmailEntry, error)
	CreateFetchmail(e directory.FetchmailEntry) (int64, error)
	DeleteFetchmail(id int64) (bool, error)
	CreateTask(taskType, params, createdBy string) (int64, error)
	ListTasks(limit int) ([]directory.TaskInfo, error)
	GetTask(id int64) (directory.TaskInfo, bool, error)
	ClaimNextTask() (directory.TaskInfo, bool, error)
	FinishTask(id int64, status, message string) error
	RecentSpamVerdicts(limit int) ([]directory.SpamVerdict, error)
	GetSpamHistorySettings() (directory.SpamHistorySettings, bool, error)
	SetSpamHistorySettings(directory.SpamHistorySettings) error
	GetAntispamSettings() (directory.AntispamSettings, bool, error)
	SetAntispamSettings(directory.AntispamSettings) error
	ListSenderRules() ([]directory.SenderRule, error)
	SetSenderRule(pattern, action string) error
	DeleteSenderRule(pattern string) (bool, error)
	GetGreylistEnabled() (bool, error)
	SetGreylistEnabled(on bool) error
	GetGreylistTimings() (directory.GreylistTimings, bool, error)
	SetGreylistTimings(directory.GreylistTimings) error
	GetRateLimitSettings() (directory.RateLimitSettings, bool, error)
	SetRateLimitSettings(directory.RateLimitSettings) error
	GetMessageSizeSettings() (directory.MessageSizeSettings, bool, error)
	SetMessageSizeSettings(directory.MessageSizeSettings) error
	GetSizeLimits() (directory.SizeLimits, bool, error)
	SetSizeLimits(directory.SizeLimits) error
	GetSieveSettings() (directory.SieveSettings, bool, error)
	SetSieveSettings(directory.SieveSettings) error
	ListSieveGlobalScripts(domainID *int64) ([]directory.SieveGlobalScript, error)
	GetSieveGlobalScript(domainID int64, name string) (directory.SieveGlobalScript, bool, error)
	UpsertSieveGlobalScript(domainID int64, name, script string) error
	DeleteSieveGlobalScript(domainID int64, name string) (bool, error)
	ListSieveExtLists(domainID *int64) ([]directory.SieveExtList, error)
	GetSieveExtList(domainID int64, name string) (directory.SieveExtList, bool, error)
	UpsertSieveExtList(domainID int64, name, description string, enabled bool) (directory.SieveExtList, error)
	SetSieveExtListMembers(domainID int64, name string, members []string) (int, error)
	DeleteSieveExtList(domainID int64, name string) (bool, error)
	GetLDAPServerSettings() (directory.LDAPServerSettings, bool, error)
	SetLDAPServerSettings(directory.LDAPServerSettings) error
	GetLMTPSettings() (directory.LMTPSettings, bool, error)
	SetLMTPSettings(directory.LMTPSettings) error
	GetMilterServerSettings() (directory.MilterServerSettings, bool, error)
	SetMilterServerSettings(directory.MilterServerSettings) error
	ListMilterFilters() ([]directory.MilterFilter, error)
	GetMilterFilter(id int64) (directory.MilterFilter, bool, error)
	CreateMilterFilter(in directory.MilterFilterInput) (directory.MilterFilter, error)
	UpdateMilterFilter(id int64, in directory.MilterFilterInput) (directory.MilterFilter, bool, error)
	DeleteMilterFilter(id int64) (bool, error)
	ListLDAPServiceBinds(orgID, domainID *int64) ([]directory.LDAPServiceBind, error)
	GetLDAPServiceBind(id int64) (directory.LDAPServiceBind, bool, error)
	CreateLDAPServiceBind(directory.LDAPServiceBindInput) (directory.LDAPServiceBind, string, error)
	UpdateLDAPServiceBind(id int64, in directory.LDAPServiceBindInput) (directory.LDAPServiceBind, bool, error)
	RotateLDAPServiceBindPassword(id int64, newPassword string) (string, bool, error)
	DeleteLDAPServiceBind(id int64) (bool, error)
	GetJMAPSettings() (directory.JMAPSettings, bool, error)
	SetJMAPSettings(directory.JMAPSettings) error
	GetHTTPRateLimitSettings() (directory.HTTPRateLimitSettings, bool, error)
	SetHTTPRateLimitSettings(directory.HTTPRateLimitSettings) error
	GetConnLimitSettings() (directory.ConnLimitSettings, bool, error)
	SetConnLimitSettings(directory.ConnLimitSettings) error
	GetLoginLockoutSettings() (directory.LoginLockoutSettings, bool, error)
	SetLoginLockoutSettings(directory.LoginLockoutSettings) error
	GetMinPasswordLength() (int, bool, error)
	SetMinPasswordLength(int) error
	GetFetchSettings() (directory.FetchSettings, bool, error)
	SetFetchSettings(directory.FetchSettings) error
	GetMigrationSettings() (directory.MigrationSettings, bool, error)
	SetMigrationSettings(directory.MigrationSettings) error
	GetCalendarSharingSettings() (directory.CalendarSharingSettings, bool, error)
	SetCalendarSharingSettings(directory.CalendarSharingSettings) error
	GetUnsubscribeSettings() (directory.UnsubscribeSettings, bool, error)
	SetUnsubscribeSettings(directory.UnsubscribeSettings) error
	GetRSSSettings() (directory.RSSSettings, bool, error)
	SetRSSSettings(directory.RSSSettings) error
	GetTeamOOOSettings() (directory.TeamOOOSettings, bool, error)
	SetTeamOOOSettings(directory.TeamOOOSettings) error
	GetKanbanSettings() (directory.KanbanSettings, bool, error)
	SetKanbanSettings(directory.KanbanSettings) error
	GetLeaveRequest(id int64) (directory.LeaveRequest, bool, error)
	ListLeaveRequests(f directory.LeaveRequestFilter) ([]directory.LeaveRequest, error)
	DecideLeaveRequest(id int64, nextStatus, decidedBy, note string) (directory.LeaveRequest, bool, error)
	SetLeaveCalendarEventID(id, eventID int64) error
	GetPrivacyProxySettings() (directory.PrivacyProxySettings, bool, error)
	SetPrivacyProxySettings(directory.PrivacyProxySettings) error
	GetDocumentPreviewSettings() (directory.DocumentPreviewSettings, bool, error)
	SetDocumentPreviewSettings(directory.DocumentPreviewSettings) error
	GetRecurringMailSettings() (directory.RecurringMailSettings, bool, error)
	SetRecurringMailSettings(directory.RecurringMailSettings) error
	GetStructuredCardSettings() (directory.StructuredCardSettings, bool, error)
	SetStructuredCardSettings(directory.StructuredCardSettings) error
	GetMeetingPollSettings() (directory.MeetingPollSettings, bool, error)
	SetMeetingPollSettings(directory.MeetingPollSettings) error
	AdminListMeetingPolls(organizer, status string, limit int) ([]directory.MeetingPoll, error)
	GetVotingButtonSettings() (directory.VotingButtonSettings, bool, error)
	SetVotingButtonSettings(directory.VotingButtonSettings) error
	GetContactDedupSettings() (directory.ContactDedupSettings, bool, error)
	SetContactDedupSettings(directory.ContactDedupSettings) error
	CreateContactMergeRecord(directory.ContactMergeRecord) (int64, error)
	ListContactMergeRecords(mailboxEmail string, limit int) ([]directory.ContactMergeRecord, error)
	GetContactMergeRecordForMailbox(id int64, mailboxEmail string) (directory.ContactMergeRecord, bool, error)
	MarkContactMergeUndone(id int64, mailboxEmail string) (bool, error)
	GetRoomKioskSettings() (directory.RoomKioskSettings, bool, error)
	SetRoomKioskSettings(directory.RoomKioskSettings) error
	GetRoomKioskConfig(roomEmail string) (directory.RoomKioskConfig, bool, error)
	GetRoomKioskConfigBySlug(slug string) (directory.RoomKioskConfig, bool, error)
	ListRoomKioskConfigs() ([]directory.RoomKioskConfig, error)
	UpsertRoomKioskConfig(directory.RoomKioskConfig) (directory.RoomKioskConfig, error)
	RotateRoomKioskToken(roomEmail string) (string, bool, error)
	UpsertRoomMeetingCheckin(directory.RoomMeetingCheckin) (directory.RoomMeetingCheckin, error)
	GetRoomMeetingCheckin(roomEmail, icalUID string, occStart int64) (directory.RoomMeetingCheckin, bool, error)
	ListRoomMeetingCheckins(roomEmail string, limit int) ([]directory.RoomMeetingCheckin, error)
	TryClaimRoomAutoRelease(directory.RoomMeetingCheckin) (bool, error)
	ListCateringCatalogItems(domainID int64, activeOnly bool) ([]directory.CateringCatalogItem, error)
	GetCateringCatalogItem(id int64) (directory.CateringCatalogItem, bool, error)
	CreateCateringCatalogItem(directory.CateringCatalogItem) (int64, error)
	UpdateCateringCatalogItem(directory.CateringCatalogItem) (bool, error)
	DeleteCateringCatalogItem(id int64) (bool, error)
	CreateRoomServiceRequest(directory.RoomServiceRequest) (int64, error)
	GetRoomServiceRequest(id int64) (directory.RoomServiceRequest, bool, error)
	ListRoomServiceRequests(roomEmail, requesterEmail, status string, limit int) ([]directory.RoomServiceRequest, error)
	UpdateRoomServiceRequestStatus(id int64, status string) (bool, error)
	AutoCancelRoomServiceRequestsForOccurrence(roomEmail, icalUID string, occStart int64) ([]directory.RoomServiceRequest, error)
	AdminListVotingMessages(organizer string, limit int) ([]directory.VotingMessage, error)
	ListTeamWorkspaces(f directory.TeamWorkspaceFilter) ([]directory.TeamWorkspace, error)
	ListTeamWorkspacesForMember(memberEmail string) ([]directory.TeamWorkspace, error)
	GetTeamWorkspace(idOrAddr string) (directory.TeamWorkspace, bool, error)
	CreateTeamWorkspaceRecord(ws directory.TeamWorkspace) (directory.TeamWorkspace, error)
	UpdateTeamWorkspace(idOrAddr string, u directory.TeamWorkspaceUpdate) (directory.TeamWorkspace, bool, error)
	SetTeamWorkspaceStatus(idOrAddr, status string) (directory.TeamWorkspace, bool, error)
	SetTeamWorkspaceMembers(idOrAddr string, members []directory.TeamWorkspaceMember, actor string) (directory.TeamWorkspace, []string, bool, error)
	DeleteTeamWorkspaceRecord(idOrAddr string) (directory.TeamWorkspace, bool, error)
	AdminListRecurringMailRules(userFilter, status string, limit int) ([]directory.RecurringMailRule, error)
	GetMaskedEmailSettings() (directory.MaskedEmailSettings, bool, error)
	SetMaskedEmailSettings(directory.MaskedEmailSettings) error
	ListMaskedEmails(domainID int64, state, search string, limit int) ([]directory.MaskedEmail, error)
	GetMaskedEmailByID(publicID string) (directory.MaskedEmail, bool, error)
	AdminSetMaskedEmailState(publicID, state string) (directory.MaskedEmail, error)
	CreateCentralSignatureTemplate(directory.CentralSignatureTemplate) (int64, error)
	UpdateCentralSignatureTemplate(directory.CentralSignatureTemplate) (bool, error)
	DeleteCentralSignatureTemplate(id int64) (bool, error)
	GetCentralSignatureTemplate(id int64) (directory.CentralSignatureTemplate, bool, error)
	ListActiveCentralSignatureTemplates() ([]directory.CentralSignatureTemplate, error)
	ListCentralSignatureTemplatesForScopes(all bool, orgIDs, domIDs []int64) ([]directory.CentralSignatureTemplate, error)
	CreateCampaignBanner(directory.CampaignBanner) (int64, error)
	UpdateCampaignBanner(directory.CampaignBanner) (bool, error)
	DeleteCampaignBanner(id int64) (bool, error)
	GetCampaignBanner(id int64) (directory.CampaignBanner, bool, error)
	ListActiveCampaignBanners(nowUnix int64) ([]directory.CampaignBanner, error)
	ListCampaignBannersForScopes(all bool, orgIDs, domIDs []int64) ([]directory.CampaignBanner, error)
	UserGroupAddresses(email string) ([]string, error)
	SenderProfile(email string) (map[string]string, error)
	GetMailMergeSettings() (directory.MailMergeSettings, bool, error)
	SetMailMergeSettings(directory.MailMergeSettings) error
	AdminListMailMergeJobs(userFilter, status string, limit int) ([]directory.MailMergeJob, error)
	AdminListCalendarSubscriptions(limit int) ([]directory.CalendarSubscription, error)
	DeleteCalendarSubscription(id int64, userEmail string) (bool, error)
	AdminListCalendarPublicLinks(limit int) ([]directory.CalendarPublicLink, error)
	DeleteCalendarPublicLink(id int64, userEmail string) (bool, error)
	ListHolidayPacks(enabledOnly bool) ([]holidays.Pack, error)
	GetHolidayPack(code string) (holidays.Pack, bool, error)
	UpdateHolidayPack(code string, upd directory.HolidayPackUpdate) (holidays.Pack, bool, error)
	ImportHolidayPack(meta holidays.Pack, evs []holidays.Event) (holidays.Pack, error)
	DeleteHolidayPack(code string) (bool, error)
	ListHolidayPackEvents(code, startDate, endDate string) ([]holidays.Event, error)
	ListDomainHolidayPacks(domainID int64) ([]directory.DomainHolidayPack, error)
	SetDomainHolidayPacks(domainID int64, items []directory.DomainHolidayPack) error
	CreateMigrationJob(directory.MigrationJob) (int64, error)
	GetMigrationJob(id int64) (directory.MigrationJob, bool, error)
	ListMigrationJobs(domainIDs []int64, all bool, limit int) ([]directory.MigrationJob, error)
	CancelMigrationJob(id int64) (wasRunning bool, found bool, err error)
	ResumeMigrationJob(id int64, newPass string) (bool, error)
	HasActivePodMove(email string) (bool, error)
	CreateMigrationEndpoint(directory.MigrationEndpoint) (int64, error)
	UpdateMigrationEndpoint(directory.MigrationEndpoint) (bool, error)
	GetMigrationEndpoint(id int64) (directory.MigrationEndpoint, bool, error)
	GetMigrationEndpointWithSecrets(id int64) (directory.MigrationEndpoint, bool, error)
	ListMigrationEndpoints(domainIDs []int64, all bool) ([]directory.MigrationEndpoint, error)
	DeleteMigrationEndpoint(id int64) (bool, error)
	CreateMigrationBatch(directory.MigrationBatch, []directory.MigrationBatchMapping) (int64, error)
	GetMigrationBatch(id int64) (directory.MigrationBatchDetail, bool, error)
	ListMigrationBatches(domainIDs []int64, all bool) ([]directory.MigrationBatch, error)
	ListMigrationJobsByBatch(batchID int64) ([]directory.MigrationJob, error)
	TriggerMigrationDelta(id int64) (bool, error)
	TriggerMigrationCutover(id int64, cutoverAt int64) (bool, error)
	TriggerMigrationBatchDelta(batchID int64) (int64, error)
	TriggerMigrationBatchCutover(batchID int64, cutoverAt int64) (int64, error)
	PauseMigrationBatch(batchID int64) (bool, error)
	ResumeMigrationBatch(batchID int64) (bool, error)
	CancelMigrationBatch(batchID int64) (bool, error)
	DeleteMigrationBatch(batchID int64) (bool, error)
	RecomputeMigrationBatchStatus(batchID int64) error
	CreateMigrationVerification(directory.MigrationVerification) (int64, error)
	GetMigrationVerification(id int64) (directory.MigrationVerification, bool, error)
	ListMigrationVerifications(directory.MigrationVerificationFilter) ([]directory.MigrationVerification, error)
	DeleteMigrationVerification(id int64) (bool, error)
	GetSQLiteMaintenanceSettings() (directory.SQLiteMaintenanceSettings, bool, error)
	SetSQLiteMaintenanceSettings(directory.SQLiteMaintenanceSettings) error
	CreateSQLiteMaintenanceRun(directory.SQLiteMaintenanceRun) (int64, error)
	GetSQLiteMaintenanceRun(id int64) (directory.SQLiteMaintenanceRun, bool, error)
	ListSQLiteMaintenanceRuns(directory.SQLiteMaintenanceRunFilter) ([]directory.SQLiteMaintenanceRun, error)
	DeleteSQLiteMaintenanceRun(id int64) (bool, error)
	PruneSQLiteMaintenanceRuns(cutoffMs int64) (int64, error)
	GetSecurityTxtPolicy(domainID int64) (directory.SecurityTxtPolicy, bool, error)
	ListSecurityTxtOverrides() ([]directory.SecurityTxtPolicy, error)
	SetSecurityTxtPolicy(directory.SecurityTxtPolicy) error
	DeleteSecurityTxtPolicy(domainID int64) (bool, error)
	SetSecurityTxtKey(domainID int64, pubArmor, privArmor, passphrase, fingerprint, keyID, algo string, expiresAt int64) error
	GetSecurityTxtSigningSecrets(domainID int64) (directory.SecurityTxtSigningSecrets, bool, error)
	DeleteSecurityTxtKey(domainID int64) (bool, error)
	GetSettingsEpoch() (directory.SettingsEpoch, error)
	BumpSettingsEpoch(reason, updatedBy string) (directory.SettingsEpoch, error)
	CreateBenchRun(directory.BenchRun) (int64, error)
	GetBenchRun(id int64) (directory.BenchRun, bool, error)
	ListBenchRuns(limit int) ([]directory.BenchRun, error)
	DeleteBenchRun(id int64) (bool, error)
	GetLogRetentionDays() (int, bool, error)
	SetLogRetentionDays(int) error
	GetLogSpillLimitMB() (int, error)
	SetLogSpillLimitMB(int) error
	GetRecoverableSettings() (directory.RecoverableSettings, bool, error)
	SetRecoverableSettings(directory.RecoverableSettings) error
	GetOutboundSettings() (directory.OutboundSettings, bool, error)
	SetOutboundSettings(directory.OutboundSettings) error
	GetAutoReplySettings() (directory.AutoReplySettings, bool, error)
	SetAutoReplySettings(directory.AutoReplySettings) error
	GetSMTPGateway(domain string) (directory.SMTPGateway, bool, error)
	SetSMTPGateway(domain string, g directory.SMTPGateway) error
	DeleteSMTPGateway(domain string) (bool, error)
	GetRelaySettings() (directory.RelaySettings, bool, error)
	SetRelaySettings(directory.RelaySettings) error
	GetDigestSettings() (directory.DigestSettings, bool, error)
	SetDigestSettings(directory.DigestSettings) error
	SetDKIMKey(domain, selector string, privPEM []byte, publicTXT string) error
	SetDKIMEnabled(domain string, enabled bool) error
	SetActiveDKIMKey(domain, selector string) error
	GetDKIMKeyInfo(domain string) (directory.DKIMKeyInfo, bool, error)
	ListDKIMKeys(domain string) ([]directory.DKIMKeyInfo, error)
	GetDKIMSigningMode(domain string) (string, error)
	SetDKIMSigningMode(domain, mode string) error
	DeleteDKIMKey(domain string) error
	DeleteDKIMKeySelector(domain, selector string) error
	GetDKIMRotationDefaults() (directory.DKIMRotationDefaults, bool, error)
	SetDKIMRotationDefaults(directory.DKIMRotationDefaults) error
	GetDKIMRotationPolicy(domain string) (directory.DKIMRotationPolicy, bool, error)
	SetDKIMRotationPolicy(directory.DKIMRotationPolicy) error
	DeleteDKIMRotationPolicy(domain string) (bool, error)
	EffectiveDKIMRotationPolicy(domain string) (directory.EffectiveDKIMRotationPolicy, error)
	ListDKIMRotationPolicies() ([]directory.DKIMRotationPolicy, error)
	StageDKIMKey(domain, selector, keyType string, privPEM []byte, publicTXT string) error
	MarkDKIMKeyDNSPublished(domain, selector string) error
	MarkDKIMKeyDNSVerified(domain, selector string, verifiedAtMs int64) error
	PromoteDKIMKey(domain, selector string, graceDays int, nowMs int64) error
	RetireDKIMKey(domain, selector string, nowMs int64) error
	UpdateDKIMRotationState(domain string, lastRotatedAtMs, lastCheckedAtMs int64, lastError string) error
	SetTLSCert(name, certPEM, keyPEM string, notAfter int64) error
	ListTLSCerts() ([]directory.TLSCertInfo, error)
	DeleteTLSCert(name string) error
	GetTLSSettings() (directory.TLSSettings, bool, error)
	SetTLSSettings(directory.TLSSettings) error
	GetTransportSecuritySettings() (directory.TransportSecuritySettings, bool, error)
	SetTransportSecuritySettings(directory.TransportSecuritySettings) error
	ListECHKeys() ([]directory.ECHKeySummary, error)
	ListActiveECHKeys() ([]directory.ECHKey, error)
	RotateECHKey(directory.ECHKey) (int64, error)
	DeleteECHKey(id int64) (bool, error)
	RecordBrowserSecurityReport(directory.BrowserSecurityReport) error
	ListBrowserSecurityReports(directory.BrowserSecurityReportFilter) ([]directory.BrowserSecurityReport, error)
	PruneBrowserSecurityReports(cutoffMs int64) (int64, error)
	SummarizeBrowserSecurityReports(sinceMs int64) (directory.BrowserSecurityReportSummary, error)
	TriggerACMEReconcile() (int64, error)
	ListACMEDNSProviders() ([]directory.ACMEDNSProvider, error)
	GetACMEDNSProvider(id int64) (directory.ACMEDNSProvider, bool, error)
	GetACMEDNSProviderByName(name string) (directory.ACMEDNSProvider, bool, error)
	CreateACMEDNSProvider(p directory.ACMEDNSProvider) (int64, error)
	UpdateACMEDNSProvider(p directory.ACMEDNSProvider, clearCredentials bool) (bool, error)
	DeleteACMEDNSProvider(id int64) (bool, error)
	RecordACMEDNSProviderTest(id int64, ok bool, testErr string) error
	SetDomainACMEDNS(domainID int64, providerID *int64, wildcard *bool) (bool, error)
	ResolveACMEDNSProviderForName(name string) (directory.ACMEDNSProvider, bool, error)
	GetMTASTSSettings() (directory.MTASTSSettings, bool, error)
	SetMTASTSSettings(directory.MTASTSSettings) error
	GetUserSpamThreshold(username string) (*int, error)
	SetUserSpamThreshold(username string, threshold *int) error
	GetDomainSpamThreshold(domain string) (*int, error)
	SetDomainSpamThreshold(domain string, threshold *int) error
	GetDomainBranding(domain string) (directory.DomainBranding, bool, error)
	SetDomainBranding(domain string, b directory.DomainBranding) error
	GetDomainBrandingState(domain string) (directory.BrandingThemeState, error)
	SetDomainBrandingDraft(domain string, b directory.DomainBranding) error
	DiscardDomainBrandingDraft(domain string) error
	PublishDomainBranding(domain string) error
	RollbackDomainBranding(domain string) (bool, error)
	GetOrgBranding(orgID int64) (directory.DomainBranding, bool, error)
	SetOrgBranding(orgID int64, b directory.DomainBranding) (bool, error)
	GetOrgBrandingState(orgID int64) (directory.BrandingThemeState, error)
	SetOrgBrandingDraft(orgID int64, b directory.DomainBranding) (bool, error)
	DiscardOrgBrandingDraft(orgID int64) (bool, error)
	PublishOrgBranding(orgID int64) (bool, error)
	RollbackOrgBranding(orgID int64) (bool, error)
	GetEffectiveDomainBranding(domain string) (directory.DomainBranding, bool, error)
	UpsertBrandingAsset(scopeType string, scopeID int64, kind string, data []byte) (directory.BrandingAsset, error)
	GetBrandingAsset(scopeType string, scopeID int64, kind string) (directory.BrandingAsset, bool, error)
	ListBrandingAssets(scopeType string, scopeID int64) ([]directory.BrandingAsset, error)
	DeleteBrandingAsset(scopeType string, scopeID int64, kind string) (bool, error)
	UpsertSystemEmailTemplate(tpl directory.SystemEmailTemplate) (directory.SystemEmailTemplate, error)
	GetSystemEmailTemplate(scopeType string, scopeID int64, kind, lang string) (directory.SystemEmailTemplate, bool, error)
	ListSystemEmailTemplates(scopeType string, scopeID int64, kind, lang string) ([]directory.SystemEmailTemplate, error)
	DeleteSystemEmailTemplate(scopeType string, scopeID int64, kind, lang string) (bool, error)
	ResolveSystemEmailTemplate(domain, kind, lang string) (directory.SystemEmailTemplate, bool, error)
	GetSystemEmailSettings() (directory.SystemEmailSettings, bool, error)
	SetSystemEmailSettings(s directory.SystemEmailSettings) error
	UpsertQuotaWarningPolicy(p directory.QuotaWarningPolicy) (directory.QuotaWarningPolicy, error)
	GetQuotaWarningPolicy(scopeType string, scopeID int64) (directory.QuotaWarningPolicy, bool, error)
	ListQuotaWarningPolicies(scopeType string, scopeID int64) ([]directory.QuotaWarningPolicy, error)
	DeleteQuotaWarningPolicy(scopeType string, scopeID int64) (bool, error)
	ResolveQuotaWarningPolicy(domain string) (directory.EffectiveQuotaWarningPolicy, error)
	GetQuotaWarningState(userEmail string) (directory.QuotaWarningState, bool, error)
	RecordQuotaWarningTierSent(userEmail, domainName string, usedBytes, limitBytes int64, pct, thresholdPct int, adminNotified bool, at time.Time) error
	ClearQuotaWarningState(userEmail string) error
	ListQuotaWarningStates(domainFilter string, minThreshold, limit int) ([]directory.QuotaWarningState, error)
	GetQuotaWarningStats() (directory.QuotaWarningStats, error)
	GetDomainNameTemplates(domain string) (internal, external string, err error)
	SetDomainNameTemplates(domain, internal, external string) error
	ListTransportRules() ([]directory.TransportRule, error)
	ListTransportRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]directory.TransportRule, error)
	GetTransportRule(id int64) (directory.TransportRule, bool, error)
	CreateTransportRule(r directory.TransportRule) (int64, error)
	UpdateTransportRule(r directory.TransportRule) (bool, error)
	DeleteTransportRule(id int64) (bool, error)
	OrgDomainIDs(orgID int64) ([]int64, error)
	ListModeration(status string, all bool, orgIDs, domainIDs []int64, limit int) ([]directory.ModerationRecord, error)
	GetModeration(id int64) (directory.ModerationRecord, bool, error)
	GetModerationSettings() (directory.ModerationSettings, bool, error)
	SetModerationSettings(directory.ModerationSettings) error
	ListJournalRules() ([]directory.JournalRule, error)
	ListJournalRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]directory.JournalRule, error)
	GetJournalRule(id int64) (directory.JournalRule, bool, error)
	CreateJournalRule(r directory.JournalRule) (int64, error)
	UpdateJournalRule(r directory.JournalRule) (bool, error)
	DeleteJournalRule(id int64) (bool, error)
	ListLitigationHolds() ([]directory.LitigationHold, error)
	ListLitigationHoldsForScopes(all bool, orgIDs, domainIDs []int64) ([]directory.LitigationHold, error)
	GetLitigationHold(id int64) (directory.LitigationHold, bool, error)
	GetLitigationHoldByTarget(targetType string, targetID int64) (directory.LitigationHold, bool, error)
	CreateLitigationHold(h directory.LitigationHold) (int64, error)
	UpdateLitigationHold(h directory.LitigationHold) (bool, error)
	DeleteLitigationHold(id int64) (bool, error)
	IsMailboxUnderLitigationHold(addressOrUsername string, now time.Time) (bool, error)
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
	ListDLPRules() ([]directory.DLPRule, error)
	ListDLPRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]directory.DLPRule, error)
	GetDLPRule(id int64) (directory.DLPRule, bool, error)
	CreateDLPRule(r directory.DLPRule) (int64, error)
	UpdateDLPRule(r directory.DLPRule) (bool, error)
	DeleteDLPRule(id int64) (bool, error)
	RecordDLPIncident(inc directory.DLPIncident) (int64, error)
	GetDLPIncident(id int64) (directory.DLPIncident, bool, error)
	ListDLPIncidents(action string, all bool, orgIDs, domainIDs []int64, limit int) ([]directory.DLPIncident, error)
	PurgeDLPIncidents(beforeUnix int64) (int64, error)
	GetOABSettings() (directory.OABSettings, bool, error)
	SetOABSettings(directory.OABSettings) error
	ListOABTenantScopes() ([]directory.OABTenantScope, error)
	ResolveUserOABScope(user string) (scopeType string, scopeID int64, ok bool, err error)
	EnsureOABTenant(scopeType string, scopeID int64) (directory.OABTenantState, error)
	GetOABTenantByGUID(guid string) (directory.OABTenantState, bool, error)
	GetOABTenantByScope(scopeType string, scopeID int64) (directory.OABTenantState, bool, error)
	ListOABTenants() ([]directory.OABTenantState, error)
	UpdateOABTenantBuild(oabGUID string, builtAt int64, lastErr string) error
	EnsureOABOAL(oabGUID, listKey string) (directory.OABOALState, error)
	SaveOABOAL(st directory.OABOALState) error
	ListOABRecordsForScope(scopeType string, scopeID int64) ([]directory.OABRecord, error)
	ListDomainCannedResponses(domainID int64) ([]directory.CannedResponse, error)
	GetCannedResponse(domainID, id int64) (directory.CannedResponse, bool, error)
	CreateDomainCannedResponse(cr directory.CannedResponse) (int64, error)
	UpdateDomainCannedResponse(cr directory.CannedResponse) (bool, error)
	DeleteDomainCannedResponse(domainID, id int64) (bool, error)
	AddCannedResponseAttachment(domainID, cannedID int64, filename string, data []byte) (directory.CannedResponseAttachment, error)
	GetCannedResponseAttachment(domainID, cannedID, attID int64) (directory.CannedResponseAttachment, bool, error)
	DeleteCannedResponseAttachment(domainID, cannedID, attID int64) (bool, error)
	ListWebAuthnCredentials(user string) ([]directory.WebAuthnCredential, error)
	DeleteWebAuthnCredential(user string, id int64) (bool, error)
	ClearUserSecondFactor(user string) error
	RecordAuditEvent(ev directory.AuditEvent) (int64, error)
	ListAuditEvents(f directory.AuditFilter) ([]directory.AuditEvent, int, error)
	GetAuditEvent(id int64) (directory.AuditEvent, bool, error)
	VerifyAuditChain() (directory.AuditVerifyResult, error)
	GetAuditSettings() (directory.AuditSettings, bool, error)
	SetAuditRetentionDays(days int) error
	ListServers() ([]directory.Server, error)
	GetServer(id int) (directory.Server, bool, error)
	UpsertServer(s directory.Server) error
	DeleteServer(id int) (bool, error)
	CreateOAuthProvider(p directory.OAuthProvider) (int64, error)
	UpdateOAuthProvider(p directory.OAuthProvider) (bool, error)
	GetOAuthProvider(id int64) (directory.OAuthProvider, bool, error)
	ListOAuthProviders() ([]directory.OAuthProvider, error)
	DeleteOAuthProvider(id int64) (bool, error)
	BindOAuthDomain(b directory.OAuthDomainBinding) (int64, error)
	UpdateOAuthDomainBinding(b directory.OAuthDomainBinding) (bool, error)
	GetOAuthDomainBinding(id int64) (directory.OAuthDomainBinding, bool, error)
	ListOAuthDomainBindings(domainID int64) ([]directory.OAuthDomainBinding, error)
	DeleteOAuthDomainBinding(id int64) (bool, error)
	CreateOAuthClient(c directory.OAuthClient) (int64, error)
	UpdateOAuthClient(c directory.OAuthClient) (bool, error)
	GetOAuthClient(id int64) (directory.OAuthClient, bool, error)
	ListOAuthClients() ([]directory.OAuthClient, error)
	DeleteOAuthClient(id int64) (bool, error)
	ListOAuthGrants(user string) ([]directory.OAuthGrant, error)
	RevokeOAuthGrantByID(user string, id int64) (bool, error)
	CreateSSOProvider(p directory.SSOProvider) (int64, error)
	UpdateSSOProvider(p directory.SSOProvider) (bool, error)
	GetSSOProvider(id int64) (directory.SSOProvider, bool, error)
	GetSSOProviderBySlug(slug string) (directory.SSOProvider, bool, error)
	ListSSOProviders() ([]directory.SSOProvider, error)
	ListEnabledSSOProviders(target string) ([]directory.SSOProvider, error)
	DeleteSSOProvider(id int64) (bool, error)
	BindSSODomain(b directory.SSODomainBinding) (int64, error)
	UpdateSSODomainBinding(b directory.SSODomainBinding) (bool, error)
	GetSSODomainBinding(id int64) (directory.SSODomainBinding, bool, error)
	ListSSODomainBindings(domainID int64) ([]directory.SSODomainBinding, error)
	DeleteSSODomainBinding(id int64) (bool, error)
	IsPasswordLoginDisabledForPortal(target, email string) (bool, error)
	ResolveActiveUserForSSO(address string) (directory.SSOUserResolution, bool, error)
	CreateSSOAuthState(st directory.SSOAuthState) error
	ConsumeSSOAuthState(stateHash string, providerID int64, target string, now int64) (directory.SSOAuthState, bool, error)
	RecordSAMLAssertionReplay(replayKey string, expiresAt int64) (bool, error)
	SaveSSOSession(sess directory.SSOSession) error
	GetSSOSession(sessionJTI string) (directory.SSOSession, bool, error)
	DeleteSSOSession(sessionJTI string) error
	TerminateSAMLSSOSessions(providerID int64, nameID, sessionIndex string) (int64, error)
	GetObservabilitySettings() (directory.ObservabilitySettings, error)
	SetObservabilitySettings(s directory.ObservabilitySettings) error
	SetMetricsBearerTokenHash(hash, prefix string) error
	ClearMetricsBearerToken() error
	ListAlertTargets() ([]directory.AlertTarget, error)
	GetAlertTarget(id int64) (directory.AlertTarget, bool, error)
	CreateAlertTarget(t directory.AlertTarget) (int64, error)
	UpdateAlertTarget(t directory.AlertTarget) (bool, error)
	DeleteAlertTarget(id int64) (bool, error)
	ListAlertRules() ([]directory.AlertRule, error)
	GetAlertRule(id int64) (directory.AlertRule, bool, error)
	CreateAlertRule(r directory.AlertRule) (int64, error)
	UpdateAlertRule(r directory.AlertRule) (bool, error)
	DeleteAlertRule(id int64) (bool, error)
	UpdateAlertRuleState(id int64, state string, lastValue float64, summary string, evalAt, firingSince, lastNotified int64) error
	InsertAlertEvent(ev directory.AlertEvent) (int64, error)
	ListAlertEvents(f directory.AlertEventFilter) ([]directory.AlertEvent, error)
	PruneAlertEventsBefore(cutoffUnix int64) (int64, error)
	CountRecentLogEvents(ctx context.Context, events []string, sinceUnixNano int64) (int64, error)
	ListBackupTargets() ([]directory.BackupTarget, error)
	GetBackupTarget(id int64) (directory.BackupTarget, bool, error)
	CreateBackupTarget(t directory.BackupTarget) (int64, error)
	UpdateBackupTarget(t directory.BackupTarget) (bool, error)
	UpdateBackupTargetTestStatus(id int64, ok bool, errMsg string, testedAt int64) error
	DeleteBackupTarget(id int64) (bool, error)
	ListBackupPolicies() ([]directory.BackupPolicy, error)
	GetBackupPolicy(id int64) (directory.BackupPolicy, bool, error)
	CreateBackupPolicy(p directory.BackupPolicy) (int64, error)
	UpdateBackupPolicy(p directory.BackupPolicy) (bool, error)
	UpdateBackupPolicyScheduleState(id, nextRunAt, lastRunAt int64, status, errMsg string) error
	UpdateBackupPolicyDrillState(id, nextRunAt, lastRunAt int64, status, errMsg string) error
	DeleteBackupPolicy(id int64) (bool, error)
	InsertBackupRun(r directory.BackupRun) (int64, error)
	FinishBackupRun(r directory.BackupRun) error
	MarkBackupRunVerified(id, verifiedAt int64, ok bool, errMsg string) error
	MarkBackupRunsPruned(ids []int64, prunedAt int64) error
	ListBackupRuns(f directory.BackupRunFilter) ([]directory.BackupRun, error)
	GetBackupRun(id int64) (directory.BackupRun, bool, error)
	CountFailedBackupRunsSince(sinceUnix int64) (int64, error)
	InsertBackupRestoreDrill(dr directory.BackupRestoreDrill) (int64, error)
	FinishBackupRestoreDrill(dr directory.BackupRestoreDrill) error
	ListBackupRestoreDrills(f directory.BackupDrillFilter) ([]directory.BackupRestoreDrill, error)
	GetBackupRestoreDrill(id int64) (directory.BackupRestoreDrill, bool, error)
	CountFailedBackupDrillsSince(sinceUnix int64) (int64, error)
	InsertBackupItemRestore(rec directory.BackupItemRestore) (int64, error)
	ListBackupItemRestores(f directory.BackupItemRestoreFilter) ([]directory.BackupItemRestore, error)
	GetBackupStats() (directory.BackupStats, error)
	GetDNSSyncSettings() (directory.DNSSyncSettings, bool, error)
	SetDNSSyncSettings(st directory.DNSSyncSettings) error
	GetDomainDNSSyncPolicy(domainID int64) (directory.DomainDNSSyncPolicy, bool, error)
	ListDomainDNSSyncPolicies() ([]directory.DomainDNSSyncPolicy, error)
	SetDomainDNSSyncPolicy(p directory.DomainDNSSyncPolicy) (bool, error)
	UpdateDomainDNSSyncState(domainID int64, status string, driftCount int, lastErr string, checkedAt, syncedAt int64) error
	InsertDNSSyncRun(run directory.DNSSyncRun) (int64, error)
	ListDNSSyncRuns(filter directory.DNSSyncRunFilter) ([]directory.DNSSyncRun, error)
	GetDNSSyncRun(id int64) (directory.DNSSyncRun, bool, error)
	PruneDNSSyncRuns(cutoffUnixMs int64) (int64, error)
	GetDNSSyncStats() (directory.DNSSyncStats, error)
	CountFailedDNSSyncRunsSince(sinceUnixMs int64) (int64, error)
	ListRetentionTags() ([]directory.RetentionTag, error)
	GetRetentionTag(id int64) (directory.RetentionTag, bool, error)
	CreateRetentionTag(t directory.RetentionTag) (int64, error)
	UpdateRetentionTag(t directory.RetentionTag) (bool, error)
	DeleteRetentionTag(id int64) (bool, error)
	ListRetentionPolicies() ([]directory.RetentionPolicy, error)
	GetRetentionPolicy(id int64) (directory.RetentionPolicy, bool, error)
	CreateRetentionPolicy(p directory.RetentionPolicy) (int64, error)
	UpdateRetentionPolicy(p directory.RetentionPolicy) (bool, error)
	DeleteRetentionPolicy(id int64) (bool, error)
	SetDomainDefaultRetentionPolicy(domainID int64, policyID *int64) (bool, error)
	SetUserRetention(username string, policyID *int64, hold bool, comment string) (bool, error)
	GetUserRetentionState(username string) (directory.UserRetentionState, bool, error)
	GetEffectiveUserRetention(user string) (*directory.EffectiveRetentionPolicy, bool, error)
	GetMRMSettings() (directory.MRMSettings, bool, error)
	SetMRMSettings(s directory.MRMSettings) error
	ListMRMRuns(limit int) ([]directory.MRMRun, error)
	CreateMRMRun(run directory.MRMRun) (int64, error)
	FinishMRMRun(run directory.MRMRun) error
	ListMRMTargetMailboxesForHomeserver(nodeID int) ([]directory.MRMTargetMailbox, error)
	EnableUserArchive(username, archiveMaildir, displayName string, quotaKB *int64) (directory.ArchiveStatus, error)
	DisableUserArchive(username string) (bool, error)
	UpdateUserArchive(username, displayName string, quotaKB *int64) (bool, error)
	PurgeUserArchive(username string) (bool, error)
	GetUserArchiveStatus(username string) (directory.ArchiveStatus, bool, error)
	ListEDiscoveryCases() ([]directory.EDiscoveryCase, error)
	GetEDiscoveryCase(id int64) (directory.EDiscoveryCase, bool, error)
	CreateEDiscoveryCase(c directory.EDiscoveryCase) (int64, error)
	UpdateEDiscoveryCase(c directory.EDiscoveryCase) (bool, error)
	SetEDiscoveryCaseStatus(id int64, status, actor string) (bool, error)
	DeleteEDiscoveryCase(id int64) (bool, error)
	ListEDiscoveryCustodians(caseID int64) ([]directory.EDiscoveryCustodian, error)
	AddEDiscoveryCustodian(c directory.EDiscoveryCustodian) (int64, error)
	RemoveEDiscoveryCustodian(caseID, custodianID int64) (bool, error)
	ListEDiscoveryHolds(caseID int64) ([]directory.EDiscoveryHold, error)
	GetEDiscoveryHold(id int64) (directory.EDiscoveryHold, bool, error)
	GetEDiscoveryHoldByGUID(guid string) (directory.EDiscoveryHold, bool, error)
	CreateEDiscoveryHold(h directory.EDiscoveryHold) (int64, error)
	UpdateEDiscoveryHold(h directory.EDiscoveryHold) (bool, error)
	DeleteEDiscoveryHold(id int64) (bool, error)
	ListEDiscoverySearches(caseID int64) ([]directory.EDiscoverySearch, error)
	GetEDiscoverySearch(id int64) (directory.EDiscoverySearch, bool, error)
	CreateEDiscoverySearch(s directory.EDiscoverySearch) (int64, error)
	RequeueEDiscoverySearch(id int64) (bool, error)
	CancelEDiscoverySearch(id int64) (bool, error)
	DeleteEDiscoverySearch(id int64) (bool, error)
	SaveEDiscoverySearchResults(s directory.EDiscoverySearch) error
	ClaimNextEDiscoverySearch(nodeID int) (directory.EDiscoverySearch, bool, error)
	ListEDiscoveryExports(caseID int64) ([]directory.EDiscoveryExport, error)
	GetEDiscoveryExport(id int64) (directory.EDiscoveryExport, bool, error)
	CreateEDiscoveryExport(e directory.EDiscoveryExport) (int64, error)
	DeleteEDiscoveryExport(id int64) (bool, error)
	UpdateEDiscoveryExportProgress(id, total, exported, bytesWritten int64) error
	SaveEDiscoveryExportResult(e directory.EDiscoveryExport) error
	ClaimNextEDiscoveryExport(nodeID int) (directory.EDiscoveryExport, bool, error)
	ListExpiredEDiscoveryExports(nodeID int, now time.Time) ([]directory.EDiscoveryExport, error)
	MarkEDiscoveryExportExpired(id int64) error
	ResetStaleRunningEDiscoveryJobs(nodeID int) (int64, error)
	GetEDiscoverySettings() (directory.EDiscoverySettings, error)
	SetEDiscoverySettings(s directory.EDiscoverySettings) error
	ListSearchableMailboxes(filter string, includeGroups bool) ([]directory.SearchableMailbox, error)
	GetIRMSettings() (directory.IRMSettings, bool, error)
	SetIRMSettings(s directory.IRMSettings) error
	GetItemVersionSettings() (directory.ItemVersionSettings, bool, error)
	SetItemVersionSettings(s directory.ItemVersionSettings) error
	GetUserMCPSettings() (directory.UserMCPSettings, bool, error)
	SetUserMCPSettings(s directory.UserMCPSettings) error
	GetMobileConfigSettings() (directory.MobileConfigSettings, bool, error)
	SetMobileConfigSettings(s directory.MobileConfigSettings) error
	GetJITAccessSettings() (directory.JITAccessSettings, bool, error)
	SetJITAccessSettings(s directory.JITAccessSettings) error
	GetSecurityCenterSettings() (directory.SecurityCenterSettings, bool, error)
	SetSecurityCenterSettings(s directory.SecurityCenterSettings) error
	ListUserMCPTokens(userID int64, all bool) ([]directory.UserMCPTokenInfo, error)
	DeleteUserMCPToken(id, ownerUserID int64, allowAny bool) (bool, error)
	ListIRMTemplates() ([]directory.IRMTemplate, error)
	GetIRMTemplate(id int64) (directory.IRMTemplate, bool, error)
	CreateIRMTemplate(t directory.IRMTemplate) (int64, error)
	UpdateIRMTemplate(t directory.IRMTemplate) (bool, error)
	DeleteIRMTemplate(id int64) (bool, error)
	AddBIMIRootCA(label, certPEM string) (directory.BIMIRootCA, error)
	ListBIMIRootCAs() ([]directory.BIMIRootCA, error)
	DeleteBIMIRootCA(id int64) (bool, error)
	ListEgressIPPools() ([]directory.EgressIPPool, error)
	GetEgressIPPool(poolID int64) (directory.EgressIPPoolDetail, bool, error)
	CreateEgressIPPool(p directory.EgressIPPool) (int64, error)
	UpdateEgressIPPool(p directory.EgressIPPool) (bool, error)
	DeleteEgressIPPool(poolID int64) (bool, error)
	AddEgressIP(ip directory.EgressIP) (int64, error)
	ListAllEgressIPs() ([]directory.EgressIP, error)
	GetEgressIP(ipID int64) (directory.EgressIP, bool, error)
	UpdateEgressIP(ip directory.EgressIP) (bool, error)
	DeleteEgressIP(ipID int64) (bool, error)
	SetEgressIPPaused(ipID int64, paused bool, reason string) (bool, error)
	ResetEgressIPWarmup(ipID int64) (bool, error)
	GetEgressPoolAssignment(scopeType string, scopeID int64) (int64, bool, error)
	SetEgressPoolAssignment(scopeType string, scopeID, poolID int64) error
	ResolveDomainEgressIPs(domain string) (string, []directory.EgressIP, error)
	LoadEgressRuntimeSnapshot() (directory.EgressRuntimeSnapshot, error)
	GetDeclarativeBaseline() (directory.DeclarativeConfigBaseline, bool, error)
	SetDeclarativeBaseline(b directory.DeclarativeConfigBaseline) error
	DeleteDeclarativeBaseline() (bool, error)
	UpdateDeclarativeBaselineDrift(driftCount int, checkedAt int64) error
	InsertDeclarativeConfigRun(run directory.DeclarativeConfigRun) (int64, error)
	ListDeclarativeConfigRuns(limit int) ([]directory.DeclarativeConfigRun, error)
	GetDeclarativeConfigRun(id int64) (directory.DeclarativeConfigRun, bool, error)
	PruneDeclarativeConfigRuns(beforeUnix int64) (int64, error)
	GetDeclarativeConfigStats() (directory.DeclarativeConfigStats, error)
	GetDNSBLMonitorSettings() (directory.DNSBLMonitorSettings, error)
	SetDNSBLMonitorSettings(s directory.DNSBLMonitorSettings) error
	UpdateDNSBLMonitorLastSweep(ts int64) error
	ListDNSBLProviders() ([]directory.DNSBLProvider, error)
	GetDNSBLProvider(id int64) (directory.DNSBLProvider, bool, error)
	CreateDNSBLProvider(p directory.DNSBLProvider) (int64, error)
	UpdateDNSBLProvider(p directory.DNSBLProvider) (bool, error)
	DeleteDNSBLProvider(id int64) (bool, error)
	UpdateDNSBLProviderHealth(id int64, health, detail string, checkedAt int64) error
	ListDNSBLIPStatuses() ([]directory.DNSBLIPStatus, error)
	GetDNSBLIPStatus(ip string) (directory.DNSBLIPStatus, bool, error)
	UpsertDNSBLIPStatus(st directory.DNSBLIPStatus) error
	GetDNSBLMonitorStats() (directory.DNSBLMonitorStats, error)
	InsertDNSBLCheckRun(run directory.DNSBLCheckRun) (int64, error)
	ListDNSBLCheckRuns(limit int) ([]directory.DNSBLCheckRun, error)
	GetDNSBLCheckRun(id int64) (directory.DNSBLCheckRun, bool, error)
	PruneDNSBLCheckRuns(beforeUnix int64) (int64, error)
	GetClusterHASettings() (directory.ClusterHASettings, error)
	SetClusterHASettings(s directory.ClusterHASettings) error
	RecordLastRebalanceAt(ts int64) error
	UpsertClusterNodeHealth(h directory.ClusterNodeHealth) error
	ListClusterNodeHealth() ([]directory.ClusterNodeHealth, error)
	ListNodeMailboxAssignments() ([]directory.NodeMailboxUser, error)
	CountPendingUndoSends() (int, error)
	SetServerDrainState(nodeID int, state, reason, actor string) error
	GetServerDrainState(nodeID int) (state, reason string, found bool, err error)
	CountServersByDrainState() (draining, maintenance int, err error)
	CountPendingUndoSendsForNode(nodeID int) (int, error)
	CountActiveMigrationsForNode(nodeID int) (int, error)
	CountPendingAdminTasks() (int, error)
	CreatePodDrainRun(run directory.PodDrainRun) (int64, error)
	UpdatePodDrainRun(run directory.PodDrainRun) error
	GetPodDrainRun(id int64) (directory.PodDrainRun, bool, error)
	ListPodDrainRuns(nodeID *int, limit int) ([]directory.PodDrainRun, error)
	MarkPodDrainRunsResumed(nodeID int, resumedAt int64) error
	ListDAGPolicies() ([]directory.DAGPolicy, error)
	GetDAGPolicy(id int64) (directory.DAGPolicy, bool, error)
	UpsertDAGPolicy(p directory.DAGPolicy) (int64, error)
	DeleteDAGPolicy(id int64) (bool, error)
	ListDAGCopies(f directory.DAGCopyFilter) ([]directory.DAGStoreCopy, error)
	GetDAGCopiesForStore(storeKey string) ([]directory.DAGStoreCopy, error)
	UpsertDAGCopy(c directory.DAGStoreCopy) error
	DeleteDAGCopy(storeKey string, nodeID int) (bool, error)
	PromoteDAGCopy(storeKey string, targetNode int, expectedGen uint64, action, reason, actor string) (directory.DAGFailoverEvent, error)
	ListDAGFailoverEvents(storeKey string, limit int) ([]directory.DAGFailoverEvent, error)
	ListWebhookSubscriptions(all bool, domainIDs []int64) ([]directory.WebhookSubscription, error)
	GetWebhookSubscription(id int64) (directory.WebhookSubscription, bool, error)
	CreateWebhookSubscription(s directory.WebhookSubscription) (int64, error)
	UpdateWebhookSubscription(s directory.WebhookSubscription) (bool, error)
	DeleteWebhookSubscription(id int64) (bool, error)
	RotateWebhookSecret(id int64, newSecret string, prevExpiresAt int64) (bool, error)
	SetWebhookPaused(id int64, paused bool, reason string) (bool, error)
	EnqueueWebhookEvent(ev directory.WebhookEvent) (int, error)
	ListDueWebhookDeliveries(now int64, limit int) ([]directory.WebhookDelivery, error)
	MarkWebhookDeliverySuccess(deliveryID, subID int64, statusCode int, preview string, now int64) error
	MarkWebhookDeliveryRetry(deliveryID, subID int64, attempts, statusCode int, nextAttemptAt int64, errMsg, preview string, now int64) error
	MarkWebhookDeliveryDeadLetter(deliveryID, subID int64, attempts, statusCode int, errMsg, preview string, autoPauseThreshold int, forcePauseReason string, now int64) error
	ListWebhookDeliveries(f directory.WebhookDeliveryFilter) ([]directory.WebhookDelivery, error)
	GetWebhookDelivery(id int64) (directory.WebhookDelivery, bool, error)
	ReplayWebhookDelivery(id, now int64) (bool, error)
	ReplaySubscriptionDeadLetters(subID, now int64) (int64, error)
	PruneWebhookDeliveriesBefore(cutoff int64) (int64, error)
	ListInboundRoutes(all bool, domainIDs []int64) ([]directory.InboundRoute, error)
	ListActiveInboundRoutesForDomain(domainName string) ([]directory.InboundRoute, error)
	GetInboundRoute(id int64) (directory.InboundRoute, bool, error)
	CreateInboundRoute(in directory.InboundRoute) (int64, error)
	UpdateInboundRoute(in directory.InboundRoute) (bool, error)
	RotateInboundRouteSecret(id int64, newSecret string, prevExpiresAt int64) (bool, error)
	SetInboundRoutePaused(id int64, paused bool, reason string) (bool, error)
	DeleteInboundRoute(id int64) (bool, error)
	EnqueueInboundRouteDelivery(deliv directory.InboundRouteDelivery) (int64, string, error)
	ListDueInboundRouteDeliveries(now int64, limit int) ([]directory.InboundRouteDelivery, error)
	MarkInboundRouteDeliverySuccess(deliveryID, routeID int64, statusCode int, preview string, now int64) error
	MarkInboundRouteDeliveryRetry(deliveryID, routeID int64, attempts, statusCode int, nextAttemptAt int64, errMsg, preview string, now int64) error
	MarkInboundRouteDeliveryDeadLetter(deliveryID, routeID int64, attempts, statusCode int, errMsg, preview string, autoPauseThreshold int, forcePauseReason string, now int64) error
	ListInboundRouteDeliveries(f directory.InboundRouteDeliveryFilter) ([]directory.InboundRouteDelivery, error)
	GetInboundRouteDelivery(id int64) (directory.InboundRouteDelivery, bool, error)
	ReplayInboundRouteDelivery(id, now int64) (bool, error)
	ReplayInboundRouteDeadLetters(routeID, now int64) (int64, error)
	PruneInboundRouteDeliveriesBefore(cutoff int64) (int64, error)
	StoreInboundRouteAttachment(att directory.InboundRouteAttachment) error
	GetInboundRouteAttachment(uid string) (directory.InboundRouteAttachment, bool, error)
	PruneExpiredInboundRouteAttachments(now int64) (int64, error)
	InboundAttachmentSigningKey() ([]byte, bool)
	MaxAuditEventID() (int64, error)
	ListSIEMSinks() ([]directory.SIEMSink, error)
	ListDueSIEMSinks(now int64) ([]directory.SIEMSink, error)
	GetSIEMSink(id int64) (directory.SIEMSink, bool, error)
	CreateSIEMSink(s directory.SIEMSink) (int64, error)
	UpdateSIEMSink(s directory.SIEMSink) (bool, error)
	DeleteSIEMSink(id int64) (bool, error)
	SetSIEMSinkPaused(id int64, paused bool, reason string) (bool, error)
	ListAuditEventsForSIEM(afterID int64, gapIDs []int64, limit int) ([]directory.AuditEvent, error)
	UpdateSIEMSinkSuccess(id, lastAuditID int64, pendingGaps map[int64]int64, sentDelta int64, now int64) error
	UpdateSIEMSinkFailure(id int64, errMsg string, nextAttemptAt int64, autoPauseThreshold int, now int64) (bool, error)
	GetMobilePushConfig(scopeType string, domainID int64) (directory.MobilePushConfig, bool, error)
	ResolveEffectiveMobilePushConfig(domainID int64) (directory.MobilePushConfig, error)
	UpsertMobilePushConfig(cfg directory.MobilePushConfig) (directory.MobilePushConfig, error)
	DeleteMobilePushConfig(domainID int64) (bool, error)
	GetMobilePushDevice(id int64) (directory.MobilePushDevice, bool, error)
	ListMobilePushDevices(f directory.MobilePushDeviceFilter) ([]directory.MobilePushDevice, error)
	DeleteMobilePushDevice(id int64) (bool, error)
	PruneInvalidMobilePushDevices(domainID int64) (int64, error)
	ListDueMobilePushDeliveries(now int64, limit int) ([]directory.MobilePushDelivery, error)
	ListMobilePushDeliveries(f directory.MobilePushDeliveryFilter) ([]directory.MobilePushDelivery, error)
	MarkMobilePushDelivered(deliveryID, deviceID int64, httpStatus int, preview string, now int64) error
	MarkMobilePushRetry(deliveryID, deviceID int64, attempts, httpStatus int, nextAttempt int64, errMsg, preview string, now int64) error
	MarkMobilePushFailed(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error
	MarkMobilePushDeadToken(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error
	RecordMobilePushTestDelivery(dev directory.MobilePushDevice, status string, httpStatus int, preview, errMsg string, now int64) error
	PruneMobilePushDeliveries(beforeCreatedAt int64) (int64, error)
	GetMobilePushSummary(domainID int64, since int64) (directory.MobilePushSummary, error)
	GetStorageAnalyticsSettings() (directory.StorageAnalyticsSettings, bool, error)
	SetStorageAnalyticsSettings(s directory.StorageAnalyticsSettings) error
	UpsertChargebackRatePlan(p directory.ChargebackRatePlan) error
	GetChargebackRatePlan(orgID int64) (directory.ChargebackRatePlan, bool, error)
	ListChargebackRatePlans() ([]directory.ChargebackRatePlan, error)
	DeleteChargebackRatePlan(orgID int64) (bool, error)
	UpsertStorageUsageSnapshot(s directory.StorageUsageSnapshot) error
	ReplaceStorageAttachmentStats(snapshotDate string, userID, domainID, orgID int64, items []directory.StorageAttachmentStat) error
	ListStorageUsageSnapshots(sinceDate, untilDate string, orgID, domainID int64) ([]directory.StorageUsageSnapshot, error)
	ListStorageAttachmentStats(snapshotDate string, orgID, domainID int64) ([]directory.StorageAttachmentStat, error)
	PruneStorageAnalytics(cutoffDate string) (int64, error)
	ListStorageUserActivity() ([]directory.StorageUserActivity, error)
	ListDomainMailVolume(startUnix, endUnix int64) ([]directory.DomainMailVolume, error)
	TryLock(ctx context.Context, name string) (func(), bool, error)
	GetDeliverabilityObservatory(f directory.DeliverabilityFilter) (directory.DeliverabilityObservatoryReport, error)
	CreateSMIMEIssuerProfile(p directory.SMIMEIssuerProfile) (directory.SMIMEIssuerProfile, error)
	UpdateSMIMEIssuerProfile(p directory.SMIMEIssuerProfile) (directory.SMIMEIssuerProfile, bool, error)
	GetSMIMEIssuerProfile(id int64) (directory.SMIMEIssuerProfile, bool, error)
	ListSMIMEIssuerProfiles(domainID int64) ([]directory.SMIMEIssuerProfile, error)
	ResolveEffectiveSMIMEIssuer(domainID int64) (directory.SMIMEIssuerProfile, bool, error)
	DeleteSMIMEIssuerProfile(id int64) (bool, error)
	UpsertSMIMEUserCert(c directory.SMIMEUserCert) (directory.SMIMEUserCert, error)
	GetSMIMEUserCertByUsername(username string) (directory.SMIMEUserCert, bool, error)
	ListSMIMEUserCerts(domainID int64, status string, limit int) ([]directory.SMIMEUserCert, error)
	FindPendingACMEChallenge(username, challengeFrom string) (directory.SMIMEUserCert, bool, error)
	ListDueSMIMERenewals(now int64, limit int) ([]directory.SMIMEUserCert, error)
	CreateGatewayEncryptionRule(r directory.GatewayEncryptionRule) (directory.GatewayEncryptionRule, error)
	UpdateGatewayEncryptionRule(r directory.GatewayEncryptionRule) (directory.GatewayEncryptionRule, bool, error)
	GetGatewayEncryptionRule(id int64) (directory.GatewayEncryptionRule, bool, error)
	ListGatewayEncryptionRules(domainID int64) ([]directory.GatewayEncryptionRule, error)
	MatchGatewayEncryptionRule(senderDomainID int64, recipient string) (directory.GatewayEncryptionRule, bool, error)
	DeleteGatewayEncryptionRule(id int64) (bool, error)
	UpsertGatewayPartnerKey(k directory.GatewayPartnerKey) (directory.GatewayPartnerKey, error)
	GetGatewayPartnerKey(id int64) (directory.GatewayPartnerKey, bool, error)
	ListGatewayPartnerKeys(domainID int64, kind string) ([]directory.GatewayPartnerKey, error)
	ResolveGatewayPartnerKeys(senderDomainID int64, recipient, kind string) ([]directory.GatewayPartnerKey, error)
	DeleteGatewayPartnerKey(id int64) (bool, error)
	RecordGatewayEncryptionEvent(ev directory.GatewayEncryptionEvent) error
	ListGatewayEncryptionEvents(domainID int64, limit int) ([]directory.GatewayEncryptionEvent, error)
	GetSpamTrapSettings() (directory.SpamTrapSettings, error)
	SetSpamTrapSettings(in directory.SpamTrapSettings) error
	ListSpamTraps(all bool, domainIDs []int64) ([]directory.SpamTrap, error)
	GetSpamTrap(id int64) (directory.SpamTrap, bool, error)
	LookupActiveSpamTrap(address string) (directory.SpamTrap, bool, error)
	CreateSpamTrap(in directory.SpamTrap) (directory.SpamTrap, error)
	UpdateSpamTrap(in directory.SpamTrap) (directory.SpamTrap, bool, error)
	DeleteSpamTrap(id int64) (bool, error)
	ListSpamTrapHits(f directory.SpamTrapHitFilter) ([]directory.SpamTrapHit, error)
	IsSpamTrapIPBlocked(ip string, nowUnix int64) (directory.SpamTrapBlockedIP, bool, error)
	UpsertSpamTrapBlockedIP(in directory.SpamTrapBlockedIP) error
	ListSpamTrapBlockedIPs(includeExpired bool, nowUnix int64) ([]directory.SpamTrapBlockedIP, error)
	DeleteSpamTrapBlockedIP(ip string) (bool, error)
	PruneSpamTrapData(nowUnix, hitCutoffUnix int64) (expiredIPs, prunedHits int64, err error)
	GetSpamTrapStats(all bool, domainIDs []int64, sinceUnix int64) (directory.SpamTrapStats, error)
	ListRecipientRoutingRules(all bool, domainIDs []int64) ([]directory.RecipientRoutingRule, error)
	ListActiveRecipientRoutingRulesForDomain(domainName string) ([]directory.RecipientRoutingRule, error)
	HasWildcardRoutingForDomain(domainName string) (bool, error)
	GetRecipientRoutingRule(id int64) (directory.RecipientRoutingRule, bool, error)
	CreateRecipientRoutingRule(in directory.RecipientRoutingRule) (directory.RecipientRoutingRule, error)
	UpdateRecipientRoutingRule(in directory.RecipientRoutingRule) (directory.RecipientRoutingRule, bool, error)
	DeleteRecipientRoutingRule(id int64) (bool, error)
	ListRecipientRoutingHits(f directory.RecipientRoutingHitFilter) ([]directory.RecipientRoutingHit, error)
	PruneRecipientRoutingHits(cutoffUnix int64) (int64, error)
	GetRecipientRoutingStats(all bool, domainIDs []int64, sinceUnix int64) (directory.RecipientRoutingStats, error)
}

// ModerationExecutor executes moderation approve/reject/preview operations
// backed by MTA delivery helpers wired by cmd/admin.
type ModerationExecutor interface {
	Approve(id int64, actor, reason string) error
	Reject(id int64, actor, reason string) error
	Preview(id int64) (string, error)
}

// LDAPSyncer downsyncs an organization's directory accounts. It is optional,
// the Directory Sync page reports sync as unavailable when none is set. The
// concrete *ldapauth.Verifier satisfies it.
type LDAPSyncer interface {
	Sync(cfg directory.LDAPConfig) ([]ldapauth.SyncedUser, error)
	SyncGroups(cfg directory.LDAPConfig) ([]ldapauth.SyncedGroup, error)
	SyncContacts(cfg directory.LDAPConfig) ([]ldapauth.SyncedContact, error)
}

// Paths derives a new domain's homedir and a new user's maildir from the
// configured data root, and reports the server's public mail hostname (the MX
// and autodiscover/autoconfig target the DNS-records prescription points at);
// *config.Config satisfies it.
type Paths interface {
	HomedirFor(domain string) string
	MaildirFor(address string) string
	RelaySpoolPath() string
	RelayDSN() string
	AntispamModelPath() string
	AntispamRulesPath() string
	ModerationPath(id int64) string
	OABDir() string
	EDiscoveryDir() string
	ServerHostname() string
}

// LogReader queries the central log store for the log viewer. It is optional,
// the viewer reports logging as unconfigured when none is set.
type LogReader interface {
	Recent(ctx context.Context, subsystem string, limit int64) ([]logging.LogEntry, error)
	RecentByEvent(ctx context.Context, event string, limit int64) ([]logging.LogEntry, error)
}

const (
	sessionCookie = "hermex_admin"
	csrfCookie    = "hermex_admin_csrf"
	csrfHeader    = "X-CSRF-Token"
	sessionTTL    = 8 * time.Hour
)

// ctxKey is the context key the auth middleware stores the session claims under.
type ctxKey struct{}

// Server answers the admin API. Build one with NewServer.
type Server struct {
	dir          Directory
	paths        Paths
	secret       []byte
	logs         LogReader
	syncer       LDAPSyncer
	store        MailboxStore
	limiter      *authlimit.Limiter // failed-login throttle keyed by admin login
	pub          *publicfolder.Service
	mailq        MailQueue
	safetyNet    SafetyNetStore
	snReplayer   SafetyNetReplayer
	resolver     dnsResolver
	geoipNodeID  int
	geoipDataDir string

	// digestSigning records whether a digest signing secret is configured. The
	// quarantine digest cannot send a single summary without one, so the panel has
	// to know, or it reports a feature active that can never fire. It is the fact
	// and not the key: the panel never needs the secret itself.
	digestSigning bool

	// logger records the internal error behind a sanitized client response. A nil
	// logger drops the event (Logger.Emit is nil-safe), so the panel still serves
	// without one; only the diagnosis is lost.
	logger             *logging.Logger
	nodeID             int
	bridge             *podbridge.Client
	clusterHandler     http.Handler
	apiMux             http.Handler
	ops                OperatorHooks
	modExec            ModerationExecutor
	migrationMgr       MigrationController
	ssoMgr             *sso.Manager
	alertMail          observability.MailSendFunc
	backupExec         BackupExecutor
	ediscMgr           EDiscoveryController
	zapMgr             ZAPController
	avExec             AVQuarantineExecutor
	lastAVPrune        int64
	clusterRouter      *cluster.Router
	replEngine         ReplicationController
	drainPollInterval  time.Duration
	execBriefSender    ExecutiveBriefMailFunc
	phishSimDeliver    PhishingSimDeliverFunc
	expGrantSender     expgrants.MailFunc
	expGrantFrom       string
	smimeWebmailSecret []byte
	reloader           *reload.Coordinator
}

// ReplicationController manages DAG replication reconciliation, manual sync, switchover, failover, and reseed.
type ReplicationController interface {
	ReconcileCopies(ctx context.Context) error
	SyncStoreCopies(ctx context.Context, storeKey string, targetNode int, forceSeed bool) (uint64, uint64, error)
	Switchover(ctx context.Context, storeKey string, targetNode int, actor string) (directory.DAGFailoverEvent, error)
	Failover(ctx context.Context, storeKey string, targetNode int, force bool, reason, actor string) (directory.DAGFailoverEvent, error)
	Reseed(ctx context.Context, storeKey string, targetNode int, actor string) (uint64, error)
}

// SetClusterRouter attaches the active cluster router used for live pod health probes and circuit resets.
func (s *Server) SetClusterRouter(r *cluster.Router) { s.clusterRouter = r }

// SetReplicationEngine attaches the application-level DAG replication engine.
func (s *Server) SetReplicationEngine(r ReplicationController) { s.replEngine = r }

// AVQuarantineExecutor inspects, loads raw MIME bytes, and releases held
// antivirus quarantine messages across single or clustered pods.
type AVQuarantineExecutor interface {
	Preview(id int64) (quarantine.Preview, error)
	LoadRaw(id int64) ([]byte, error)
	Release(id int64, recipients []string, actor, reason string) (directory.QuarantineRecord, []string, error)
}

// SetAVQuarantineExecutor attaches the MTA-backed antivirus quarantine executor.
func (s *Server) SetAVQuarantineExecutor(exec AVQuarantineExecutor) { s.avExec = exec }

// EDiscoveryController wakes or cancels background eDiscovery search/export workers.
type EDiscoveryController interface {
	Wake()
	CancelSearch(id int64)
	CancelExport(id int64)
}

// BackupItemRestoreRequest defines an API/UI/MCP granular item or folder restore operation.
type BackupItemRestoreRequest struct {
	SourceMailbox     string  `json:"source_mailbox"`
	TargetMailbox     string  `json:"target_mailbox,omitempty"`
	Mode              string  `json:"mode"`
	FolderID          int64   `json:"folder_id,omitempty"`
	IncludeSubfolders bool    `json:"include_subfolders,omitempty"`
	MessageIDs        []int64 `json:"message_ids,omitempty"`
	DestinationMode   string  `json:"destination_mode,omitempty"`
	DestinationFolder string  `json:"destination_folder,omitempty"`
	SkipDuplicates    *bool   `json:"skip_duplicates,omitempty"`
}

// BackupExecutor runs scheduled backup policies, isolated restore drills, and item-level restores.
type BackupExecutor interface {
	RunPolicy(ctx context.Context, policyID int64, triggerKind string) (directory.BackupRun, error)
	VerifyRun(ctx context.Context, runID int64) (bool, string, error)
	RunRestoreDrill(ctx context.Context, runID int64, triggerKind string) (directory.BackupRestoreDrill, error)
	InspectRunMailboxes(ctx context.Context, runID int64) ([]backup.BackupMailboxEntry, error)
	BrowseRunMailbox(ctx context.Context, runID int64, mailbox string, folderID int64, kind, query string, limit int) (backup.BackupBrowseResult, error)
	RestoreRunItems(ctx context.Context, runID int64, actor string, req BackupItemRestoreRequest) (directory.BackupItemRestore, error)
}

// SetBackupExecutor attaches the backup runner implementation used for run-now and verify actions.
func (s *Server) SetBackupExecutor(exec BackupExecutor) { s.backupExec = exec }

// MigrationController triggers and cancels background migration worker runs.
type MigrationController interface {
	Wake()
	Cancel(jobID int64)
}

// SetLogger attaches the central logger, so a failing request records its real
// error server-side while the client is answered with a generic message.
func (s *Server) SetLogger(l *logging.Logger) { s.logger = l }

// SetNodeID sets the local backend node ID for node-scoped operations like Bayes retrain.
func (s *Server) SetNodeID(id int) { s.nodeID = id }

// SetBridge attaches the cross-pod bridge client for admin store, public folder, and maintenance routing.
func (s *Server) SetBridge(b *podbridge.Client) {
	s.bridge = b
	if b == nil {
		return
	}
	if _, wrapped := s.store.(*ClusterMailboxStore); !wrapped {
		s.store = NewClusterMailboxStore(s.store, b, s.dir)
	}
	s.pub.SetBridge(podbridge.NewPublicFolderBridge(b))
}

// SetClusterHandler attaches the signed internal pod-bridge HTTP handler mounted at podbridge.Prefix.
func (s *Server) SetClusterHandler(h http.Handler) { s.clusterHandler = h }

// SetAlertMailSender attaches an optional outbound email sender used by email alert targets.
func (s *Server) SetAlertMailSender(fn observability.MailSendFunc) { s.alertMail = fn }

func (s *Server) remoteUserNode(email string) (int, bool) {
	if s.bridge == nil {
		return 0, false
	}
	return s.bridge.ResolveUserRemote(email)
}

// SetDigestSigning tells the panel whether a digest signing secret is configured,
// so it can say plainly that the quarantine digest cannot send without one rather
// than rendering it as on. A daemon calls this once at startup.
func (s *Server) SetDigestSigning(configured bool) { s.digestSigning = configured }

// NewServer builds an admin server backed by the directory, deriving new
// resources' on-disk paths with paths and signing sessions with secret. The
// mailbox store opens each user's object store on demand for the store-backed
// tabs (out-of-office).
func NewServer(dir Directory, paths Paths, secret []byte) *Server {
	s := &Server{
		dir: dir, paths: paths, secret: secret,
		store: mailboxStore{}, pub: publicfolder.New(paths),
		mailq: relaySpool{target: paths.RelayDSN()}, safetyNet: relaySafetyNetStore{target: paths.RelayDSN()}, resolver: net.DefaultResolver,
		limiter: authlimit.New(0, 0, 0),
	}
	if dir != nil {
		s.ssoMgr = sso.NewManager(dir)
	}
	return s
}

// SetSSOManager overrides the Web SSO protocol manager (for example in tests).
func (s *Server) SetSSOManager(m *sso.Manager) { s.ssoMgr = m }

// Limiter exposes the panel's own failed-login limiter so the daemon can apply the
// stored tuning to it, the same tuning this panel edits.
func (s *Server) Limiter() *authlimit.Limiter { return s.limiter }

// SetLogReader attaches a log store reader, enabling the log viewer.
func (s *Server) SetLogReader(r LogReader) { s.logs = r }

// SetLDAPSyncer attaches a directory syncer, enabling the Directory Sync trigger.
func (s *Server) SetLDAPSyncer(syncer LDAPSyncer) { s.syncer = syncer }

// SetOperatorHooks attaches store/maintenance callbacks used by operator MCP tools.
func (s *Server) SetOperatorHooks(h OperatorHooks) { s.ops = h }

// SetModerationExecutor attaches the moderation decision executor used by the
// admin panel, API, and MCP tools.
func (s *Server) SetModerationExecutor(m ModerationExecutor) { s.modExec = m }

// SetMigrationWorker attaches the background IMAP migration worker manager.
func (s *Server) SetMigrationWorker(m MigrationController) { s.migrationMgr = m }

// SetEDiscoveryManager attaches the background eDiscovery search/export worker manager.
func (s *Server) SetEDiscoveryManager(m EDiscoveryController) { s.ediscMgr = m }

// SetZAPManager attaches the Zero-Hour Auto Purge coordinator.
func (s *Server) SetZAPManager(m ZAPController) { s.zapMgr = m }

// Handler returns the admin HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/login", s.handleLogin)
	// Outside protect() on purpose: a pending session is exactly what protect
	// refuses, and this is the one call that clears it.
	mux.HandleFunc("POST /admin/2fa/verify", s.handleSecondFactorVerify)
	mux.HandleFunc("POST /admin/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	mux.HandleFunc("POST /admin/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	mux.HandleFunc("POST /admin/webauthn/2fa/begin", s.handleWebAuthn2FABegin)
	mux.HandleFunc("POST /admin/webauthn/2fa/finish", s.handleWebAuthn2FAFinish)
	mux.Handle("GET /admin/webauthn/credentials", s.protect(http.HandlerFunc(s.handleSelfWebAuthnList)))
	mux.Handle("POST /admin/webauthn/register/begin", s.protect(http.HandlerFunc(s.handleWebAuthnRegisterBegin)))
	mux.Handle("POST /admin/webauthn/register/finish", s.protect(http.HandlerFunc(s.handleWebAuthnRegisterFinish)))
	mux.Handle("PATCH /admin/webauthn/credentials/{id}", s.protect(http.HandlerFunc(s.handleSelfWebAuthnRename)))
	mux.Handle("DELETE /admin/webauthn/credentials/{id}", s.protect(http.HandlerFunc(s.handleSelfWebAuthnDelete)))
	mux.Handle("POST /admin/webauthn/recovery-codes", s.protect(http.HandlerFunc(s.handleSelfRegenerateRecoveryCodes)))
	mux.Handle("POST /admin/logout", s.protect(http.HandlerFunc(s.handleLogout)))
	mux.Handle("GET /admin/whoami", s.protect(http.HandlerFunc(s.handleWhoami)))
	// Domain list/create: list is scope-filtered in the handler; creating a new
	// domain is a system-level operation, not a domain admin's.
	mux.Handle("GET /admin/domains", s.protect(http.HandlerFunc(s.handleListDomains)))
	mux.Handle("POST /admin/domains", s.protect(s.requireSystem(s.handleCreateDomain)))
	mux.Handle("GET /admin/domains/{domainID}", s.protect(http.HandlerFunc(s.handleGetDomain)))
	mux.Handle("PUT /admin/domains/{domainID}", s.protect(s.requireSystem(s.handleUpdateDomain)))
	mux.Handle("DELETE /admin/domains/{domainID}", s.protect(s.requirePurge(s.handleDeleteDomain)))
	// User list/create: list is scope-filtered, create checks the new user's
	// domain scope, both in the handler since the target is not a path value.
	mux.Handle("GET /admin/users", s.protect(http.HandlerFunc(s.handleListUsers)))
	mux.Handle("POST /admin/users", s.protect(http.HandlerFunc(s.handleCreateUser)))
	// Per-user management routes are domain-scoped (requireUserScope): a domain
	// admin may manage users in its domain. The role-assignment routes below are
	// the exception, they stay full-system-admin-only.
	mux.Handle("GET /admin/users/{email}", s.protect(s.requireUserScope(s.handleGetUser)))
	mux.Handle("PUT /admin/users/{email}", s.protect(s.requireUserScope(s.handleUpdateUser)))
	mux.Handle("DELETE /admin/users/{email}", s.protect(s.requireUserScope(s.handleDeleteUser)))
	mux.Handle("GET /admin/users/{email}/altnames", s.protect(s.requireUserScope(s.handleListAltnames)))
	mux.Handle("PUT /admin/users/{email}/altnames", s.protect(s.requireUserScope(s.handleSetAltnames)))
	mux.Handle("GET /admin/users/{email}/aliases", s.protect(s.requireUserScope(s.handleListUserAliases)))
	mux.Handle("PUT /admin/users/{email}/aliases", s.protect(s.requireUserScope(s.handleSetUserAliases)))
	mux.Handle("GET /admin/users/{email}/forward", s.protect(s.requireUserScope(s.handleGetUserForward)))
	mux.Handle("PUT /admin/users/{email}/forward", s.protect(s.requireUserScope(s.handleSetUserForward)))
	mux.Handle("POST /admin/users/{email}/rules/to-sieve", s.protect(s.requireUserScope(s.handleUserRulesToSieve)))
	mux.Handle("POST /admin/users/{email}/sieve/to-rules", s.protect(s.requireUserScope(s.handleUserSieveToRules)))
	mux.Handle("GET /admin/users/{email}/folders", s.protect(s.requireUserScope(s.handleListUserFolders)))
	mux.Handle("GET /admin/users/{email}/folders/{fid}/permissions", s.protect(s.requireUserScope(s.handleListFolderPermissions)))
	mux.Handle("PUT /admin/users/{email}/folders/{fid}/permissions", s.protect(s.requireUserScope(s.handleSetFolderPermission)))
	mux.Handle("DELETE /admin/users/{email}/folders/{fid}/permissions", s.protect(s.requireUserScope(s.handleRemoveFolderPermission)))
	mux.Handle("GET /admin/users/{email}/sendas", s.protect(s.requireUserScope(s.handleGetUserSendAs)))
	mux.Handle("PUT /admin/users/{email}/sendas", s.protect(s.requireUserScope(s.handleSetUserSendAs)))
	mux.Handle("GET /admin/users/{email}/sendonbehalf", s.protect(s.requireUserScope(s.handleGetUserSendOnBehalf)))
	mux.Handle("PUT /admin/users/{email}/sendonbehalf", s.protect(s.requireUserScope(s.handleSetUserSendOnBehalf)))
	mux.Handle("GET /admin/users/{email}/sentcopy", s.protect(s.requireUserScope(s.handleGetUserSentCopy)))
	mux.Handle("PUT /admin/users/{email}/sentcopy", s.protect(s.requireUserScope(s.handleSetUserSentCopy)))
	mux.Handle("GET /admin/users/{email}/meeting", s.protect(s.requireUserScope(s.handleGetUserMeeting)))
	mux.Handle("PUT /admin/users/{email}/meeting", s.protect(s.requireUserScope(s.handleSetUserMeeting)))
	mux.Handle("GET /admin/users/{email}/storeowners", s.protect(s.requireUserScope(s.handleGetUserStoreOwners)))
	mux.Handle("PUT /admin/users/{email}/storeowners", s.protect(s.requireUserScope(s.handleSetUserStoreOwners)))
	mux.Handle("GET /admin/users/{email}/delegate-settings", s.protect(s.requireUserScope(s.handleGetUserDelegateSettings)))
	mux.Handle("PUT /admin/users/{email}/delegate-settings", s.protect(s.requireUserScope(s.handleSetUserDelegateSettings)))
	mux.Handle("GET /admin/users/{email}/syncpolicy", s.protect(s.requireUserScope(s.handleGetUserSyncPolicy)))
	mux.Handle("PUT /admin/users/{email}/syncpolicy", s.protect(s.requireUserScope(s.handleSetUserSyncPolicy)))
	mux.Handle("GET /admin/syncpolicy", s.protect(s.requireSystem(s.handleGetDefaultSyncPolicy)))
	mux.Handle("PUT /admin/syncpolicy", s.protect(s.requireSystem(s.handleSetDefaultSyncPolicy)))
	mux.Handle("GET /admin/domains/{domainID}/syncpolicy", s.protect(s.requireSystem(s.handleGetDomainSyncPolicy)))
	mux.Handle("PUT /admin/domains/{domainID}/syncpolicy", s.protect(s.requireSystem(s.handleSetDomainSyncPolicy)))
	mux.Handle("GET /admin/domains/{domainID}/dnscheck", s.protect(s.requireSystem(s.handleGetDomainDNS)))
	mux.Handle("GET /admin/domains/{domainID}/createdefaults", s.protect(s.requireSystem(s.handleGetDomainDefaults)))
	mux.Handle("PUT /admin/domains/{domainID}/createdefaults", s.protect(s.requireSystem(s.handleSetDomainDefaults)))
	mux.Handle("GET /admin/domains/{domainID}/canned-responses", s.protect(http.HandlerFunc(s.handleListDomainCannedResponses)))
	mux.Handle("POST /admin/domains/{domainID}/canned-responses", s.protect(http.HandlerFunc(s.handleCreateDomainCannedResponse)))
	mux.Handle("PUT /admin/domains/{domainID}/canned-responses/{id}", s.protect(http.HandlerFunc(s.handleUpdateDomainCannedResponse)))
	mux.Handle("DELETE /admin/domains/{domainID}/canned-responses/{id}", s.protect(http.HandlerFunc(s.handleDeleteDomainCannedResponse)))
	mux.Handle("POST /admin/domains/{domainID}/canned-responses/{id}/attachments", s.protect(http.HandlerFunc(s.handleAddDomainCannedAttachment)))
	mux.Handle("GET /admin/domains/{domainID}/canned-responses/{id}/attachments/{attID}", s.protect(http.HandlerFunc(s.handleDownloadDomainCannedAttachment)))
	mux.Handle("DELETE /admin/domains/{domainID}/canned-responses/{id}/attachments/{attID}", s.protect(http.HandlerFunc(s.handleDeleteDomainCannedAttachment)))
	mux.Handle("GET /admin/defaults", s.protect(s.requireSystem(s.handleGetDefaults)))
	mux.Handle("PUT /admin/defaults", s.protect(s.requireSystem(s.handleSetDefaults)))
	mux.Handle("GET /admin/mailq", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleGetMailq)))
	mux.Handle("GET /admin/mailq/summary", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleGetMailqSummary)))
	mux.Handle("POST /admin/mailq/{id}/retry", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleRetryMailq)))
	mux.Handle("POST /admin/mailq/{id}/priority", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleReprioritizeMailq)))
	mux.Handle("DELETE /admin/mailq/{id}", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleDeleteMailq)))
	mux.Handle("GET /admin/safety-net", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleListSafetyNet)))
	mux.Handle("GET /admin/safety-net/stats", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleSafetyNetStats)))
	mux.Handle("GET /admin/safety-net/{id}", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleShowSafetyNet)))
	mux.Handle("GET /admin/safety-net/{id}/download", s.protect(s.requireSystem(s.handleDownloadSafetyNet)))
	mux.Handle("POST /admin/safety-net/replay", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleReplaySafetyNet)))
	mux.Handle("DELETE /admin/safety-net/{id}", s.protect(s.requireSystem(s.handleDeleteSafetyNet)))
	mux.Handle("POST /admin/safety-net/purge", s.protect(s.requireSystem(s.handlePurgeSafetyNet)))
	mux.Handle("GET /admin/egress-pools", s.protect(s.requireMethodCap(s.canReadQueue, s.isSystemAdmin, s.handleListEgressPools)))
	mux.Handle("POST /admin/egress-pools", s.protect(s.requireSystem(s.handleCreateEgressPool)))
	mux.Handle("GET /admin/egress-pools/{poolID}", s.protect(s.requireMethodCap(s.canReadQueue, s.isSystemAdmin, s.handleGetEgressPool)))
	mux.Handle("PUT /admin/egress-pools/{poolID}", s.protect(s.requireSystem(s.handleUpdateEgressPool)))
	mux.Handle("DELETE /admin/egress-pools/{poolID}", s.protect(s.requireSystem(s.handleDeleteEgressPool)))
	mux.Handle("POST /admin/egress-pools/{poolID}/ips", s.protect(s.requireSystem(s.handleAddEgressIP)))
	mux.Handle("PUT /admin/egress-ips/{ipID}", s.protect(s.requireSystem(s.handleUpdateEgressIP)))
	mux.Handle("DELETE /admin/egress-ips/{ipID}", s.protect(s.requireSystem(s.handleDeleteEgressIP)))
	mux.Handle("POST /admin/egress-ips/{ipID}/pause", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handlePauseEgressIP)))
	mux.Handle("POST /admin/egress-ips/{ipID}/resume", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleResumeEgressIP)))
	mux.Handle("POST /admin/egress-ips/{ipID}/warmup/reset", s.protect(s.requireSystem(s.handleResetEgressWarmup)))
	mux.Handle("GET /admin/egress-ips/{ipID}/check-fcrdns", s.protect(s.requireMethodCap(s.canReadQueue, s.canReadQueue, s.handleCheckEgressFCrDNS)))
	mux.Handle("PUT /admin/domains/{domainID}/egress-pool", s.protect(s.requireSystem(s.handleSetDomainEgressPool)))
	mux.Handle("PUT /admin/orgs/{orgID}/egress-pool", s.protect(s.requireSystem(s.handleSetOrgEgressPool)))
	mux.Handle("GET /admin/status", s.protect(s.requireSystem(s.handleGetStatus)))
	mux.Handle("GET /admin/config/epoch", s.protect(s.requireSystem(s.handleGetConfigEpoch)))
	mux.Handle("POST /admin/config/epoch/bump", s.protect(s.requireSystem(s.handleBumpConfigEpoch)))
	mux.Handle("POST /admin/config/reload", s.protect(s.requireSystem(s.handleReloadConfig)))
	mux.Handle("GET /admin/config/read-replica", s.protect(s.requireSystem(s.handleGetReadReplica)))
	mux.Handle("GET /admin/doctor", s.protect(s.requireSystem(s.handleGetDoctor)))
	mux.HandleFunc("POST /admin/ui/status/doctor", s.handleUIRunDoctor)
	mux.HandleFunc("POST /admin/ui/status/reload", s.handleUIReloadConfig)
	mux.HandleFunc("POST /admin/ui/status/epoch/bump", s.handleUIBumpConfigEpoch)
	mux.Handle("GET /admin/bench/runs", s.protect(s.requireSystem(s.handleListBenchRuns)))
	mux.Handle("GET /admin/bench/runs/{id}", s.protect(s.requireSystem(s.handleGetBenchRun)))
	mux.Handle("POST /admin/bench/run", s.protect(s.requireSystem(s.handleRunBench)))
	mux.Handle("DELETE /admin/bench/runs/{id}", s.protect(s.requireSystem(s.handleDeleteBenchRun)))
	mux.HandleFunc("POST /admin/ui/status/bench", s.handleUIRunBench)
	mux.HandleFunc("POST /admin/ui/status/bench/runs/{id}/delete", s.handleUIDeleteBenchRun)
	mux.Handle("POST /admin/search-index/backfill", s.protect(s.requireSystem(s.handleBackfillSearch)))
	mux.Handle("GET /admin/tasq/status", s.protect(s.requireMethodCap(s.canReadQueue, s.canOperateQueue, s.handleGetTaskqStatus)))
	mux.Handle("GET /admin/mobile-devices", s.protect(s.requireSystem(s.handleGetMobileDevices)))
	mux.Handle("GET /admin/mobile-devices/inventory", s.protect(http.HandlerFunc(s.handleGetDeviceInventory)))
	mux.Handle("GET /admin/mobile-devices/export", s.protect(http.HandlerFunc(s.handleExportDeviceInventory)))
	mux.Handle("GET /admin/public-folders", s.protect(s.requireSystem(s.handleGetPublicFolders)))
	mux.Handle("POST /admin/public-folders", s.protect(s.requireSystem(s.handleCreatePublicFolderREST)))
	mux.Handle("PATCH /admin/public-folders/{fid}", s.protect(s.requireSystem(s.handleRenamePublicFolderREST)))
	mux.Handle("DELETE /admin/public-folders/{fid}", s.protect(s.requireSystem(s.handleDeletePublicFolderREST)))
	mux.Handle("POST /admin/public-folders/{fid}/grants", s.protect(s.requireSystem(s.handleGrantPublicFolderREST)))
	mux.Handle("DELETE /admin/public-folders/{fid}/grants/{grantee}", s.protect(s.requireSystem(s.handleRevokePublicFolderREST)))
	mux.Handle("GET /admin/public-folders/{fid}/mail", s.protect(s.requireSystem(s.handleGetPublicFolderMailREST)))
	mux.Handle("PUT /admin/public-folders/{fid}/mail", s.protect(s.requireSystem(s.handleSetPublicFolderMailREST)))
	mux.Handle("DELETE /admin/public-folders/{fid}/mail", s.protect(s.requireSystem(s.handleDeletePublicFolderMailREST)))
	mux.Handle("GET /admin/users/{email}/fetchmail", s.protect(s.requireUserScope(s.handleListUserFetchmail)))
	mux.Handle("POST /admin/users/{email}/fetchmail", s.protect(s.requireUserScope(s.handleCreateUserFetchmail)))
	mux.Handle("DELETE /admin/users/{email}/fetchmail/{id}", s.protect(s.requireUserScope(s.handleDeleteUserFetchmail)))
	mux.Handle("GET /admin/users/{email}/contact", s.protect(s.requireUserScope(s.handleGetContact)))
	mux.Handle("PUT /admin/users/{email}/contact", s.protect(s.requireUserScope(s.handleSetContact)))
	mux.Handle("GET /admin/users/{email}/oof", s.protect(s.requireUserScope(s.handleGetUserOOF)))
	mux.Handle("PUT /admin/users/{email}/oof", s.protect(s.requireUserScope(s.handleSetUserOOF)))
	mux.Handle("GET /admin/users/{email}/devices", s.protect(s.requireUserScope(s.handleGetUserDevices)))
	mux.Handle("POST /admin/users/{email}/devices/action", s.protect(s.requireUserScope(s.handleUserDeviceAction)))
	mux.Handle("GET /admin/users/{email}/quota", s.protect(s.requireUserScope(s.handleGetUserQuota)))
	mux.Handle("PUT /admin/users/{email}/quota", s.protect(s.requireUserScope(s.handleSetUserQuota)))
	mux.Handle("GET /admin/users/{email}/search-folders", s.protect(s.requireUserOutlookSyncScope(s.handleListUserSearchFolders)))
	mux.Handle("POST /admin/users/{email}/search-folders", s.protect(s.requireUserOutlookSyncScope(s.handleCreateUserSearchFolder)))
	mux.Handle("PUT /admin/users/{email}/search-folders/{id}", s.protect(s.requireUserOutlookSyncScope(s.handleUpdateUserSearchFolder)))
	mux.Handle("DELETE /admin/users/{email}/search-folders/{id}", s.protect(s.requireUserOutlookSyncScope(s.handleDeleteUserSearchFolder)))
	mux.Handle("GET /admin/users/{email}/quick-steps", s.protect(s.requireUserOutlookSyncScope(s.handleListUserQuickSteps)))
	mux.Handle("POST /admin/users/{email}/quick-steps", s.protect(s.requireUserOutlookSyncScope(s.handleCreateUserQuickStep)))
	mux.Handle("PUT /admin/users/{email}/quick-steps/{id}", s.protect(s.requireUserOutlookSyncScope(s.handleUpdateUserQuickStep)))
	mux.Handle("DELETE /admin/users/{email}/quick-steps/{id}", s.protect(s.requireUserOutlookSyncScope(s.handleDeleteUserQuickStep)))
	mux.Handle("GET /admin/users/{email}/categories", s.protect(s.requireUserOutlookSyncScope(s.handleGetUserCategories)))
	mux.Handle("PUT /admin/users/{email}/categories", s.protect(s.requireUserOutlookSyncScope(s.handleSetUserCategories)))
	mux.Handle("GET /admin/users/{email}/openpgp", s.protect(s.requireUserScope(s.handleGetUserOpenPGP)))
	mux.Handle("DELETE /admin/users/{email}/openpgp", s.protect(s.requireUserScope(s.handleClearUserOpenPGP)))
	mux.Handle("GET /admin/users/{email}/webauthn", s.protect(s.requireUserScope(s.handleGetUserWebAuthn)))
	mux.Handle("DELETE /admin/users/{email}/webauthn/{id}", s.protect(s.requireUserScope(s.handleDeleteUserWebAuthn)))
	mux.Handle("DELETE /admin/users/{email}/2fa", s.protect(s.requireUserScope(s.handleClearUserSecondFactor)))
	mux.Handle("POST /admin/users/{email}/password", s.protect(s.requirePasswordScope(s.handleSetPassword)))
	mux.Handle("PUT /admin/passwd", s.protect(http.HandlerFunc(s.handleChangeOwnPassword)))
	mux.Handle("GET /admin/users/{email}/roles", s.protect(s.requireSystem(s.handleListRoles)))
	mux.Handle("POST /admin/users/{email}/roles", s.protect(s.requireSystem(s.handleGrantRole)))
	mux.Handle("DELETE /admin/users/{email}/roles", s.protect(s.requireSystem(s.handleRevokeRole)))
	mux.Handle("GET /admin/aliases", s.protect(s.requireSystem(s.handleListAliases)))
	mux.Handle("POST /admin/aliases", s.protect(s.requireSystem(s.handleCreateAlias)))
	mux.Handle("GET /admin/orgs", s.protect(s.requireSystem(s.handleListOrgs)))
	mux.Handle("POST /admin/orgs", s.protect(s.requireSystem(s.handleCreateOrg)))
	mux.Handle("GET /admin/orgs/{orgID}", s.protect(s.requireSystem(s.handleGetOrg)))
	mux.Handle("PUT /admin/orgs/{orgID}", s.protect(s.requireSystem(s.handleUpdateOrg)))
	mux.Handle("GET /admin/orgs/{orgID}/quotas", s.protect(s.requireSystem(s.handleGetOrgQuotas)))
	mux.Handle("PUT /admin/orgs/{orgID}/quotas", s.protect(s.requireSystem(s.handleSetOrgQuotas)))
	mux.Handle("DELETE /admin/orgs/{orgID}", s.protect(s.requireSystem(s.handleDeleteOrg)))
	mux.Handle("PUT /admin/orgs/{orgID}/domains/{domainID}", s.protect(s.requireSystem(s.handleAssignOrgDomain)))
	mux.Handle("DELETE /admin/orgs/{orgID}/domains/{domainID}", s.protect(s.requireSystem(s.handleUnassignOrgDomain)))
	// Directory sync: connections are system-level (the service account can read
	// sensitive attributes); a binding is authorized per domain in its handler.
	mux.Handle("GET /admin/ldap/connections", s.protect(s.requireSystem(s.handleListLDAPConnections)))
	mux.Handle("POST /admin/ldap/connections", s.protect(s.requireSystem(s.handleCreateLDAPConnection)))
	mux.Handle("GET /admin/ldap/connections/{id}", s.protect(s.requireSystem(s.handleGetLDAPConnection)))
	mux.Handle("PUT /admin/ldap/connections/{id}", s.protect(s.requireSystem(s.handleUpdateLDAPConnection)))
	mux.Handle("DELETE /admin/ldap/connections/{id}", s.protect(s.requireSystem(s.handleDeleteLDAPConnection)))
	mux.Handle("GET /admin/ldap/bindings", s.protect(http.HandlerFunc(s.handleListLDAPBindings)))
	mux.Handle("POST /admin/ldap/bindings", s.protect(s.requireSystem(s.handleCreateLDAPBinding)))
	mux.Handle("GET /admin/ldap/bindings/{id}", s.protect(http.HandlerFunc(s.handleGetLDAPBinding)))
	mux.Handle("PUT /admin/ldap/bindings/{id}", s.protect(http.HandlerFunc(s.handlePutLDAPBinding)))
	mux.Handle("DELETE /admin/ldap/bindings/{id}", s.protect(s.requireSystem(s.handleDeleteLDAPBinding)))
	mux.Handle("POST /admin/ldap/bindings/{id}/reset", s.protect(http.HandlerFunc(s.handleResetLDAPBinding)))
	mux.Handle("POST /admin/ldap/bindings/{id}/sync", s.protect(http.HandlerFunc(s.handleSyncLDAPBinding)))
	mux.Handle("GET /admin/ldap-server/settings", s.protect(s.requireSystem(s.handleGetLDAPServerSettings)))
	mux.Handle("PUT /admin/ldap-server/settings", s.protect(s.requireSystem(s.handlePutLDAPServerSettings)))
	mux.Handle("GET /admin/lmtp/settings", s.protect(s.requireSystem(s.handleGetLMTPSettings)))
	mux.Handle("PUT /admin/lmtp/settings", s.protect(s.requireSystem(s.handlePutLMTPSettings)))
	mux.Handle("GET /admin/ldap-server/binds", s.protect(http.HandlerFunc(s.handleListLDAPServiceBinds)))
	mux.Handle("POST /admin/ldap-server/binds", s.protect(http.HandlerFunc(s.handleCreateLDAPServiceBind)))
	mux.Handle("PUT /admin/ldap-server/binds/{id}", s.protect(http.HandlerFunc(s.handleUpdateLDAPServiceBind)))
	mux.Handle("POST /admin/ldap-server/binds/{id}/rotate", s.protect(http.HandlerFunc(s.handleRotateLDAPServiceBind)))
	mux.Handle("DELETE /admin/ldap-server/binds/{id}", s.protect(http.HandlerFunc(s.handleDeleteLDAPServiceBind)))
	mux.Handle("GET /admin/oauth/providers", s.protect(s.requireSystem(s.handleListOAuthProviders)))
	mux.Handle("POST /admin/oauth/providers", s.protect(s.requireSystem(s.handleCreateOAuthProvider)))
	mux.Handle("GET /admin/oauth/providers/{id}", s.protect(s.requireSystem(s.handleGetOAuthProvider)))
	mux.Handle("PUT /admin/oauth/providers/{id}", s.protect(s.requireSystem(s.handleUpdateOAuthProvider)))
	mux.Handle("DELETE /admin/oauth/providers/{id}", s.protect(s.requireSystem(s.handleDeleteOAuthProvider)))
	mux.Handle("GET /admin/oauth/bindings", s.protect(http.HandlerFunc(s.handleListOAuthBindings)))
	mux.Handle("POST /admin/oauth/bindings", s.protect(http.HandlerFunc(s.handleCreateOAuthBinding)))
	mux.Handle("GET /admin/oauth/bindings/{id}", s.protect(http.HandlerFunc(s.handleGetOAuthBinding)))
	mux.Handle("PUT /admin/oauth/bindings/{id}", s.protect(http.HandlerFunc(s.handleUpdateOAuthBinding)))
	mux.Handle("DELETE /admin/oauth/bindings/{id}", s.protect(http.HandlerFunc(s.handleDeleteOAuthBinding)))
	mux.Handle("GET /admin/oauth/clients", s.protect(s.requireSystem(s.handleListOAuthClients)))
	mux.Handle("POST /admin/oauth/clients", s.protect(s.requireSystem(s.handleCreateOAuthClient)))
	mux.Handle("GET /admin/oauth/clients/{id}", s.protect(s.requireSystem(s.handleGetOAuthClient)))
	mux.Handle("PUT /admin/oauth/clients/{id}", s.protect(s.requireSystem(s.handleUpdateOAuthClient)))
	mux.Handle("DELETE /admin/oauth/clients/{id}", s.protect(s.requireSystem(s.handleDeleteOAuthClient)))
	mux.Handle("GET /admin/oauth/grants/{email}", s.protect(s.requireUserScope(s.handleListOAuthGrants)))
	mux.Handle("DELETE /admin/oauth/grants/{email}/{id}", s.protect(s.requireUserScope(s.handleRevokeOAuthGrant)))
	mux.HandleFunc("GET /admin/sso/auth/{slug}/login", s.handleAdminSSOLogin)
	mux.HandleFunc("GET /admin/sso/auth/{slug}/callback", s.handleAdminSSOCallback)
	mux.HandleFunc("POST /admin/sso/auth/{slug}/acs", s.handleAdminSSOACS)
	mux.HandleFunc("GET /admin/sso/auth/{slug}/metadata", s.handleAdminSSOMetadata)
	mux.HandleFunc("GET /admin/sso/auth/{slug}/slo", s.handleAdminSSOSLO)
	mux.HandleFunc("POST /admin/sso/auth/{slug}/slo", s.handleAdminSSOSLO)
	mux.Handle("GET /admin/sso/providers", s.protect(s.requireSystem(s.handleListSSOProviders)))
	mux.Handle("POST /admin/sso/providers", s.protect(s.requireSystem(s.handleCreateSSOProvider)))
	mux.Handle("GET /admin/sso/providers/{id}", s.protect(s.requireSystem(s.handleGetSSOProvider)))
	mux.Handle("PUT /admin/sso/providers/{id}", s.protect(s.requireSystem(s.handleUpdateSSOProvider)))
	mux.Handle("DELETE /admin/sso/providers/{id}", s.protect(s.requireSystem(s.handleDeleteSSOProvider)))
	mux.Handle("POST /admin/sso/providers/{id}/import-metadata", s.protect(s.requireSystem(s.handleImportSSOMetadata)))
	mux.Handle("POST /admin/sso/providers/{id}/rotate-sp-key", s.protect(s.requireSystem(s.handleRotateSSOSPKey)))
	mux.Handle("GET /admin/sso/bindings", s.protect(http.HandlerFunc(s.handleListSSOBindings)))
	mux.Handle("POST /admin/sso/bindings", s.protect(http.HandlerFunc(s.handleCreateSSOBinding)))
	mux.Handle("GET /admin/sso/bindings/{id}", s.protect(http.HandlerFunc(s.handleGetSSOBinding)))
	mux.Handle("PUT /admin/sso/bindings/{id}", s.protect(http.HandlerFunc(s.handleUpdateSSOBinding)))
	mux.Handle("DELETE /admin/sso/bindings/{id}", s.protect(http.HandlerFunc(s.handleDeleteSSOBinding)))
	mux.Handle("GET /admin/roles", s.protect(s.requireSystem(s.handleRolesList)))
	mux.Handle("POST /admin/roles", s.protect(s.requireSystem(s.handleRoleCreate)))
	mux.Handle("GET /admin/roles/permissions", s.protect(s.requireSystem(s.handleRolePermissions)))
	mux.Handle("GET /admin/roles/{roleID}", s.protect(s.requireSystem(s.handleRoleGet)))
	mux.Handle("PUT /admin/roles/{roleID}", s.protect(s.requireSystem(s.handleRoleUpdate)))
	mux.Handle("DELETE /admin/roles/{roleID}", s.protect(s.requireSystem(s.handleRoleDelete)))

	// Web UI (server-rendered HTML) and its assets.
	mux.Handle("GET /admin/static/", staticHandler())
	mux.HandleFunc("GET /admin/ui/login", s.handleUILoginPage)
	mux.HandleFunc("POST /admin/ui/login", s.handleUILoginSubmit)
	mux.HandleFunc("PUT /admin/ui/prefs", s.handleUISavePrefs)
	mux.HandleFunc("GET /admin/ui/second-factor", s.handleUISecondFactorPage)
	mux.HandleFunc("POST /admin/ui/second-factor", s.handleUISecondFactorSubmit)
	mux.HandleFunc("POST /admin/ui/logout", s.handleUILogout)
	mux.HandleFunc("GET /admin/ui/change-password", s.handleUIChangePassword)
	mux.HandleFunc("PUT /admin/ui/change-password", s.handleUIChangePasswordSubmit)
	mux.HandleFunc("GET /admin/ui/account/webauthn/panel", s.handleUIAccountWebAuthnPanel)
	mux.HandleFunc("PUT /admin/ui/account/timezone", s.handleUISaveTimezone)
	mux.HandleFunc("GET /admin/ui/users", s.handleUIUsers)
	mux.HandleFunc("POST /admin/ui/users", s.handleUICreateUser)
	mux.HandleFunc("GET /admin/ui/user-create-fields", s.handleUICreateUserDefaults)
	mux.HandleFunc("GET /admin/ui/users/{email}", s.handleUIUserDetail)
	mux.HandleFunc("PUT /admin/ui/users/{email}", s.handleUIUserEdit)
	mux.HandleFunc("POST /admin/ui/users/{email}/delete", s.handleUIUserDelete)
	mux.HandleFunc("PUT /admin/ui/users/{email}/altnames", s.handleUIUserAltnames)
	mux.HandleFunc("PUT /admin/ui/users/{email}/aliases", s.handleUIUserAliases)
	mux.HandleFunc("PUT /admin/ui/users/{email}/forward", s.handleUIUserForward)
	mux.HandleFunc("POST /admin/ui/users/{email}/rules/to-sieve", s.handleUIUserRulesToSieve)
	mux.HandleFunc("POST /admin/ui/users/{email}/sieve/to-rules", s.handleUIUserSieveToRules)
	mux.HandleFunc("GET /admin/ui/users/{email}/folder-perms", s.handleUIFolderPerms)
	mux.HandleFunc("POST /admin/ui/users/{email}/folder-perms/set", s.handleUISetFolderPerm)
	mux.HandleFunc("POST /admin/ui/users/{email}/folder-perms/remove", s.handleUIRemoveFolderPerm)
	mux.HandleFunc("GET /admin/ui/users/{email}/quarantine", s.handleUIQuarantine)
	mux.HandleFunc("POST /admin/ui/users/{email}/quarantine/release", s.handleUIQuarantineRelease)
	mux.HandleFunc("POST /admin/ui/users/{email}/quarantine/delete", s.handleUIQuarantineDelete)
	mux.HandleFunc("PUT /admin/ui/users/{email}/delegates", s.handleUIUserDelegates)
	mux.HandleFunc("PUT /admin/ui/users/{email}/delegate-access", s.handleUIUserDelegateAccess)
	mux.HandleFunc("PUT /admin/ui/users/{email}/delegate-settings", s.handleUIUserDelegateSettings)
	mux.HandleFunc("GET /admin/ui/users/{email}/photo", s.handleUIUserPhoto)
	mux.HandleFunc("POST /admin/ui/users/{email}/photo", s.handleUIUserPhotoUpload)
	mux.HandleFunc("DELETE /admin/ui/users/{email}/photo", s.handleUIUserPhotoDelete)
	mux.HandleFunc("PUT /admin/ui/users/{email}/sendas", s.handleUIUserSendAs)
	mux.HandleFunc("PUT /admin/ui/users/{email}/sendonbehalf", s.handleUIUserSendOnBehalf)
	mux.HandleFunc("PUT /admin/ui/users/{email}/sentcopy", s.handleUIUserSentCopy)
	mux.HandleFunc("PUT /admin/ui/users/{email}/meeting", s.handleUIUserMeeting)
	mux.HandleFunc("PUT /admin/ui/users/{email}/storeowners", s.handleUIUserStoreOwners)
	mux.HandleFunc("PUT /admin/ui/users/{email}/syncpolicy", s.handleUIUserSyncPolicy)
	mux.HandleFunc("POST /admin/ui/users/{email}/fetchmail", s.handleUIUserAddFetchmail)
	mux.HandleFunc("POST /admin/ui/users/{email}/fetchmail/{id}/delete", s.handleUIUserDeleteFetchmail)
	mux.HandleFunc("PUT /admin/ui/users/{email}/contact", s.handleUIUserContact)
	mux.HandleFunc("PUT /admin/ui/users/{email}/oof", s.handleUIUserOOF)
	mux.HandleFunc("POST /admin/ui/users/{email}/devices/action", s.handleUIUserDevices)
	mux.HandleFunc("PUT /admin/ui/users/{email}/quota", s.handleUIUserQuota)
	mux.HandleFunc("GET /admin/ui/users/{email}/outlook-sync", s.handleUIUserOutlookSync)
	mux.HandleFunc("POST /admin/ui/users/{email}/search-folders", s.handleUIUserCreateSearchFolder)
	mux.HandleFunc("POST /admin/ui/users/{email}/search-folders/{id}/update", s.handleUIUserUpdateSearchFolder)
	mux.HandleFunc("POST /admin/ui/users/{email}/search-folders/{id}/delete", s.handleUIUserDeleteSearchFolder)
	mux.HandleFunc("POST /admin/ui/users/{email}/quick-steps", s.handleUIUserCreateQuickStep)
	mux.HandleFunc("POST /admin/ui/users/{email}/quick-steps/{id}/update", s.handleUIUserUpdateQuickStep)
	mux.HandleFunc("POST /admin/ui/users/{email}/quick-steps/{id}/delete", s.handleUIUserDeleteQuickStep)
	mux.HandleFunc("POST /admin/ui/users/{email}/categories", s.handleUIUserSetCategories)
	mux.HandleFunc("POST /admin/ui/users/{email}/openpgp/clear", s.handleUIUserClearOpenPGP)
	mux.HandleFunc("POST /admin/ui/users/{email}/webauthn/{id}/delete", s.handleUIUserDeleteWebAuthn)
	mux.HandleFunc("POST /admin/ui/users/{email}/2fa/clear", s.handleUIUserClearSecondFactor)
	mux.HandleFunc("PUT /admin/ui/users/{email}/spam-threshold", s.handleUIUserSpamThreshold)
	mux.HandleFunc("PUT /admin/ui/users/{email}/hide", s.handleUIUserHide)
	mux.HandleFunc("POST /admin/ui/users/{email}/roles/grant", s.handleUIUserGrantRole)
	mux.HandleFunc("POST /admin/ui/users/{email}/roles/revoke", s.handleUIUserRevokeRole)
	mux.HandleFunc("GET /admin/ui/syncpolicy", s.handleUISyncPolicy)
	mux.HandleFunc("PUT /admin/ui/syncpolicy", s.handleUISaveSyncPolicy)
	mux.HandleFunc("GET /admin/ui/defaults", s.handleUIDefaults)
	mux.HandleFunc("PUT /admin/ui/defaults", s.handleUISaveDefaults)
	mux.HandleFunc("GET /admin/ui/mobile-devices", s.handleUIMobileDevices)
	mux.HandleFunc("GET /admin/ui/mobile-devices/panel", s.handleUIMobileDevicesPanel)
	mux.HandleFunc("GET /admin/ui/mobile-devices/inventory", s.handleUIDeviceInventory)
	mux.HandleFunc("GET /admin/ui/mailq", s.handleUIMailq)
	mux.HandleFunc("GET /admin/ui/mailq/panel", s.handleUIMailqPanel)
	mux.HandleFunc("POST /admin/ui/mailq/retry", s.handleUIMailqRetry)
	mux.HandleFunc("POST /admin/ui/mailq/priority", s.handleUIMailqPriority)
	mux.HandleFunc("POST /admin/ui/mailq/delete", s.handleUIMailqDelete)
	mux.HandleFunc("GET /admin/ui/safety-net", s.handleUISafetyNet)
	mux.HandleFunc("GET /admin/ui/safety-net/panel", s.handleUISafetyNetPanel)
	mux.HandleFunc("POST /admin/ui/safety-net/replay", s.handleUISafetyNetReplay)
	mux.HandleFunc("POST /admin/ui/safety-net/purge", s.handleUISafetyNetPurge)
	mux.HandleFunc("POST /admin/ui/safety-net/delete", s.handleUISafetyNetDelete)
	mux.HandleFunc("GET /admin/ui/egress-pools", s.handleUIEgressPools)
	mux.HandleFunc("POST /admin/ui/egress-pools", s.handleUICreateEgressPool)
	mux.HandleFunc("POST /admin/ui/egress-pools/{poolID}", s.handleUIUpdateEgressPool)
	mux.HandleFunc("POST /admin/ui/egress-pools/{poolID}/delete", s.handleUIDeleteEgressPool)
	mux.HandleFunc("POST /admin/ui/egress-pools/{poolID}/ips", s.handleUIAddEgressIP)
	mux.HandleFunc("POST /admin/ui/egress-ips/{ipID}", s.handleUIUpdateEgressIP)
	mux.HandleFunc("POST /admin/ui/egress-ips/{ipID}/delete", s.handleUIDeleteEgressIP)
	mux.HandleFunc("POST /admin/ui/egress-ips/{ipID}/pause", s.handleUIPauseEgressIP)
	mux.HandleFunc("POST /admin/ui/egress-ips/{ipID}/resume", s.handleUIResumeEgressIP)
	mux.HandleFunc("POST /admin/ui/egress-ips/{ipID}/warmup/reset", s.handleUIResetEgressWarmup)
	mux.HandleFunc("GET /admin/ui/egress-ips/{ipID}/check-fcrdns", s.handleUICheckEgressFCrDNS)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/egress-pool", s.handleUISetDomainEgressPool)
	mux.HandleFunc("POST /admin/ui/orgs/{orgID}/egress-pool", s.handleUISetOrgEgressPool)
	mux.HandleFunc("GET /admin/ui/avquarantine", s.handleUIAVQuarantine)
	mux.HandleFunc("POST /admin/ui/avquarantine/settings", s.handleUISaveAVQuarantineSettings)
	mux.HandleFunc("POST /admin/ui/avquarantine/archive-policy", s.handleUISaveArchivePolicySettings)
	mux.HandleFunc("GET /admin/ui/avquarantine/{id}/inspect", s.handleUIInspectAVQuarantine)
	mux.HandleFunc("GET /admin/ui/avquarantine/{id}/download", s.handleUIDownloadAVQuarantine)
	mux.HandleFunc("POST /admin/ui/avquarantine/{id}/release", s.handleUIReleaseAVQuarantine)
	mux.HandleFunc("POST /admin/ui/avquarantine/{id}/deny-request", s.handleUIDenyAVQuarantineRequest)
	mux.HandleFunc("POST /admin/ui/avquarantine/{id}/delete", s.handleUIDeleteAVQuarantine)
	mux.HandleFunc("GET /admin/ui/phishing-reports", s.handleUIPhishingReports)
	mux.HandleFunc("GET /admin/ui/phishing-reports/{id}", s.handleUIInspectPhishingReport)
	mux.HandleFunc("GET /admin/ui/phishing-reports/{id}/download", s.handleUIDownloadPhishingReport)
	mux.HandleFunc("POST /admin/ui/phishing-reports/{id}/decide", s.handleUIDecidePhishingReport)
	mux.HandleFunc("POST /admin/ui/phishing-reports/{id}/delete", s.handleUIDeletePhishingReport)
	mux.Handle("GET /admin/av-quarantine", s.protect(http.HandlerFunc(s.handleListAVQuarantineREST)))
	mux.Handle("GET /admin/av-quarantine/settings", s.protect(s.requireMethodCap(s.canReadQuarantine, s.isSystemAdmin, s.handleGetAVQuarantineSettings)))
	mux.Handle("PUT /admin/av-quarantine/settings", s.protect(s.requireSystem(s.handleSetAVQuarantineSettings)))
	mux.Handle("GET /admin/av-quarantine/archive-policy", s.protect(s.requireMethodCap(s.canReadQuarantine, s.isSystemAdmin, s.handleGetArchivePolicyREST)))
	mux.Handle("PUT /admin/av-quarantine/archive-policy", s.protect(s.requireSystem(s.handleSetArchivePolicyREST)))
	mux.Handle("GET /admin/av-quarantine/{id}", s.protect(s.requireMethodCap(s.canOperateQuarantine, s.canOperateQuarantine, s.handleInspectAVQuarantineREST)))
	mux.Handle("GET /admin/av-quarantine/{id}/download", s.protect(s.requireMethodCap(s.canOperateQuarantine, s.canOperateQuarantine, s.handleDownloadAVQuarantineREST)))
	mux.Handle("POST /admin/av-quarantine/{id}/release", s.protect(s.requireMethodCap(s.canOperateQuarantine, s.canOperateQuarantine, s.handleReleaseAVQuarantineREST)))
	mux.Handle("POST /admin/av-quarantine/{id}/deny-request", s.protect(s.requireMethodCap(s.canOperateQuarantine, s.canOperateQuarantine, s.handleDenyAVQuarantineRequestREST)))
	mux.Handle("DELETE /admin/av-quarantine/{id}", s.protect(s.requireMethodCap(s.canOperateQuarantine, s.canOperateQuarantine, s.handleDeleteAVQuarantineREST)))
	mux.Handle("PUT /admin/domains/{domainID}/av-policy", s.protect(s.requireSystem(s.handleSetDomainAVPolicyREST)))
	mux.Handle("GET /admin/domains/{domainID}/archive-policy", s.protect(http.HandlerFunc(s.handleGetDomainArchivePolicyREST)))
	mux.Handle("PUT /admin/domains/{domainID}/archive-policy", s.protect(s.requireSystem(s.handleSetDomainArchivePolicyREST)))
	mux.Handle("DELETE /admin/domains/{domainID}/archive-policy", s.protect(s.requireSystem(s.handleDeleteDomainArchivePolicyREST)))
	mux.Handle("GET /admin/phishing-reports", s.protect(http.HandlerFunc(s.handleListPhishingReportsREST)))
	mux.Handle("GET /admin/phishing-reports/{id}", s.protect(s.requireMethodCap(s.canOperateQuarantine, s.canOperateQuarantine, s.handleInspectPhishingReportREST)))
	mux.Handle("GET /admin/phishing-reports/{id}/download", s.protect(s.requireMethodCap(s.canOperateQuarantine, s.canOperateQuarantine, s.handleDownloadPhishingReportREST)))
	mux.Handle("POST /admin/phishing-reports/{id}/decide", s.protect(s.requireMethodCap(s.canOperateQuarantine, s.canOperateQuarantine, s.handleDecidePhishingReportREST)))
	mux.Handle("DELETE /admin/phishing-reports/{id}", s.protect(s.requireMethodCap(s.canOperateQuarantine, s.canOperateQuarantine, s.handleDeletePhishingReportREST)))
	mux.Handle("GET /admin/users/{email}/quarantine", s.protect(http.HandlerFunc(s.handleListUserQuarantineREST)))
	mux.Handle("POST /admin/users/{email}/quarantine/{uid}/release", s.protect(http.HandlerFunc(s.handleReleaseUserQuarantineREST)))
	mux.Handle("POST /admin/users/{email}/quarantine/{uid}/delete", s.protect(http.HandlerFunc(s.handleDeleteUserQuarantineREST)))
	mux.HandleFunc("GET /admin/ui/reports", s.handleUIReports)
	mux.HandleFunc("GET /admin/ui/reports/dmarc/{id}", s.handleUIDMARCReport)
	mux.HandleFunc("GET /admin/ui/reports/tlsrpt/{id}", s.handleUITLSReport)
	mux.HandleFunc("GET /admin/ui/reports/failure/{id}", s.handleUIDMARCFailure)
	mux.HandleFunc("POST /admin/ui/reports/retention", s.handleUISaveMailReportRetention)
	mux.HandleFunc("POST /admin/ui/reports/dmarc-sending", s.handleUISaveDMARCSending)
	mux.HandleFunc("POST /admin/ui/reports/tlsrpt-sending", s.handleUISaveTLSRPTSending)
	mux.HandleFunc("GET /admin/ui/status", s.handleUIStatus)
	mux.HandleFunc("GET /admin/ui/status/panel", s.handleUIStatusPanel)
	mux.HandleFunc("POST /admin/ui/status/targets", s.handleUIAddHealthTarget)
	mux.HandleFunc("POST /admin/ui/status/targets/{id}/delete", s.handleUIDeleteHealthTarget)
	mux.HandleFunc("POST /admin/ui/search-index/backfill", s.handleUIBackfillSearch)
	mux.HandleFunc("GET /admin/ui/taskq", s.handleUITaskq)
	mux.HandleFunc("GET /admin/ui/taskq/panel", s.handleUITaskqPanel)
	mux.HandleFunc("GET /admin/ui/antispam", s.handleUIAntispam)
	mux.HandleFunc("POST /admin/ui/antispam/retrain", s.handleUIRetrainBayes)
	mux.HandleFunc("POST /admin/ui/antispam/settings", s.handleUISaveAntispamSettings)
	mux.HandleFunc("POST /admin/ui/antispam/greylist", s.handleUIToggleGreylist)
	mux.HandleFunc("POST /admin/ui/antispam/greylist-timings", s.handleUISaveGreylistTimings)
	mux.HandleFunc("POST /admin/ui/antispam/ratelimit", s.handleUISaveRateLimit)
	mux.HandleFunc("POST /admin/ui/antispam/message-size", s.handleUISaveMessageSize)
	mux.HandleFunc("POST /admin/ui/antispam/outbound", s.handleUISaveOutbound)
	mux.HandleFunc("POST /admin/ui/antispam/autoreply", s.handleUISaveAutoReply)
	mux.HandleFunc("POST /admin/ui/antispam/relay", s.handleUISaveRelay)
	mux.HandleFunc("POST /admin/ui/antispam/gateway", s.handleUISaveGateway)
	mux.HandleFunc("POST /admin/ui/antispam/gateway/delete", s.handleUIDeleteGateway)
	mux.HandleFunc("POST /admin/ui/antispam/digest", s.handleUISaveDigest)
	mux.HandleFunc("GET /admin/ui/spam-history", s.handleUISpamHistory)
	mux.HandleFunc("POST /admin/ui/spam-history/retention", s.handleUISaveSpamRetention)
	mux.HandleFunc("POST /admin/ui/log-retention", s.handleUISaveLogRetention)
	mux.HandleFunc("POST /admin/ui/log-spill", s.handleUISaveLogSpill)
	mux.HandleFunc("POST /admin/ui/recoverable-retention", s.handleUISaveRecoverableRetention)
	mux.HandleFunc("GET /admin/ui/limits", s.handleUILimits)
	mux.HandleFunc("POST /admin/ui/limits", s.handleUISaveLimits)
	mux.HandleFunc("POST /admin/ui/limits/sieve", s.handleUISaveSieveSettings)
	mux.HandleFunc("POST /admin/ui/limits/jmap", s.handleUISaveJMAPSettings)
	mux.HandleFunc("POST /admin/ui/limits/requestrate", s.handleUISaveHTTPRateLimit)
	mux.HandleFunc("POST /admin/ui/limits/connections", s.handleUISaveConnLimit)
	mux.HandleFunc("POST /admin/ui/limits/loginlockout", s.handleUISaveLoginLockout)
	mux.HandleFunc("POST /admin/ui/limits/passwordpolicy", s.handleUISavePasswordPolicy)
	mux.HandleFunc("POST /admin/ui/limits/fetchpolicy", s.handleUISaveFetchPolicy)
	mux.HandleFunc("POST /admin/ui/limits/migration", s.handleUISaveMigrationSettings)
	mux.HandleFunc("POST /admin/ui/limits/calendar-sharing", s.handleUISaveCalendarSharing)
	mux.HandleFunc("POST /admin/ui/limits/unsubscribe", s.handleUISaveUnsubscribeSettings)
	mux.Handle("GET /admin/unsubscribe-settings", s.protect(s.requireSystem(s.handleGetUnsubscribeSettings)))
	mux.Handle("PUT /admin/unsubscribe-settings", s.protect(s.requireSystem(s.handleSetUnsubscribeSettings)))
	mux.HandleFunc("POST /admin/ui/limits/rss", s.handleUISaveRSSSettings)
	mux.Handle("GET /admin/rss-settings", s.protect(s.requireSystem(s.handleGetRSSSettings)))
	mux.Handle("PUT /admin/rss-settings", s.protect(s.requireSystem(s.handleSetRSSSettings)))
	mux.HandleFunc("POST /admin/ui/limits/team-ooo", s.handleUISaveTeamOOOSettings)
	mux.HandleFunc("POST /admin/ui/limits/leave-requests/{id}/decide", s.handleUIDecideLeaveRequest)
	mux.Handle("GET /admin/team-ooo-settings", s.protect(s.requireSystem(s.handleGetTeamOOOSettings)))
	mux.Handle("PUT /admin/team-ooo-settings", s.protect(s.requireSystem(s.handleSetTeamOOOSettings)))
	mux.Handle("GET /admin/leave-requests", s.protect(http.HandlerFunc(s.handleListLeaveRequests)))
	mux.Handle("POST /admin/leave-requests/{id}/decide", s.protect(http.HandlerFunc(s.handleDecideLeaveRequest)))
	mux.HandleFunc("POST /admin/ui/limits/kanban", s.handleUISaveKanbanSettings)
	mux.Handle("GET /admin/kanban-settings", s.protect(s.requireSystem(s.handleGetKanbanSettings)))
	mux.Handle("PUT /admin/kanban-settings", s.protect(s.requireSystem(s.handleSetKanbanSettings)))
	mux.HandleFunc("POST /admin/ui/limits/privacy-proxy", s.handleUISavePrivacyProxySettings)
	mux.Handle("GET /admin/privacy-proxy-settings", s.protect(s.requireSystem(s.handleGetPrivacyProxySettings)))
	mux.Handle("PUT /admin/privacy-proxy-settings", s.protect(s.requireSystem(s.handleSetPrivacyProxySettings)))
	mux.HandleFunc("POST /admin/ui/limits/document-preview", s.handleUISaveDocumentPreviewSettings)
	mux.Handle("GET /admin/document-preview-settings", s.protect(s.requireSystem(s.handleGetDocumentPreviewSettings)))
	mux.Handle("PUT /admin/document-preview-settings", s.protect(s.requireSystem(s.handleSetDocumentPreviewSettings)))
	mux.HandleFunc("POST /admin/ui/limits/recurring-mail", s.handleUISaveRecurringMailSettings)
	mux.Handle("GET /admin/recurring-mail-settings", s.protect(s.requireSystem(s.handleGetRecurringMailSettings)))
	mux.Handle("PUT /admin/recurring-mail-settings", s.protect(s.requireSystem(s.handleSetRecurringMailSettings)))
	mux.HandleFunc("POST /admin/ui/limits/structured-cards", s.handleUISaveStructuredCardSettings)
	mux.Handle("GET /admin/structured-card-settings", s.protect(s.requireSystem(s.handleGetStructuredCardSettings)))
	mux.Handle("PUT /admin/structured-card-settings", s.protect(s.requireSystem(s.handleSetStructuredCardSettings)))
	mux.HandleFunc("POST /admin/ui/limits/meeting-polls", s.handleUISaveMeetingPollSettings)
	mux.Handle("GET /admin/meeting-poll-settings", s.protect(s.requireSystem(s.handleGetMeetingPollSettings)))
	mux.Handle("PUT /admin/meeting-poll-settings", s.protect(s.requireSystem(s.handleSetMeetingPollSettings)))
	mux.Handle("GET /admin/meeting-polls", s.protect(s.requireSystem(s.handleAdminListMeetingPolls)))
	mux.HandleFunc("POST /admin/ui/limits/voting-buttons", s.handleUISaveVotingButtonSettings)
	mux.Handle("GET /admin/voting-button-settings", s.protect(s.requireSystem(s.handleGetVotingButtonSettings)))
	mux.Handle("PUT /admin/voting-button-settings", s.protect(s.requireSystem(s.handleSetVotingButtonSettings)))
	mux.HandleFunc("POST /admin/ui/limits/contact-dedup", s.handleUISaveContactDedupSettings)
	mux.HandleFunc("POST /admin/ui/limits/room-kiosk", s.handleUISaveRoomKioskSettings)
	mux.Handle("GET /admin/room-kiosk-settings", s.protect(s.requireSystem(s.handleGetRoomKioskSettings)))
	mux.Handle("PUT /admin/room-kiosk-settings", s.protect(s.requireSystem(s.handleSetRoomKioskSettings)))
	mux.Handle("GET /admin/room-kiosks", s.protect(s.requireSystem(s.handleListRoomKiosks)))
	mux.Handle("GET /admin/room-kiosks/{email}", s.protect(s.requireSystem(s.handleGetRoomKiosk)))
	mux.Handle("PUT /admin/room-kiosks/{email}", s.protect(s.requireSystem(s.handlePutRoomKiosk)))
	mux.Handle("POST /admin/room-kiosks/{email}/rotate-token", s.protect(s.requireSystem(s.handleRotateRoomKioskToken)))
	mux.Handle("GET /admin/catering-items", s.protect(s.requireSystem(s.handleListCateringItemsAdmin)))
	mux.Handle("POST /admin/catering-items", s.protect(s.requireSystem(s.handleCreateCateringItemAdmin)))
	mux.Handle("PUT /admin/catering-items/{id}", s.protect(s.requireSystem(s.handleUpdateCateringItemAdmin)))
	mux.Handle("DELETE /admin/catering-items/{id}", s.protect(s.requireSystem(s.handleDeleteCateringItemAdmin)))
	mux.Handle("GET /admin/room-service-requests", s.protect(s.requireSystem(s.handleListRoomServiceRequestsAdmin)))
	mux.Handle("PUT /admin/room-service-requests/{id}/status", s.protect(s.requireSystem(s.handleSetRoomServiceRequestStatusAdmin)))
	mux.Handle("GET /admin/room-checkins", s.protect(s.requireSystem(s.handleListRoomCheckinsAdmin)))
	mux.Handle("GET /admin/contact-dedup-settings", s.protect(s.requireSystem(s.handleGetContactDedupSettings)))
	mux.Handle("PUT /admin/contact-dedup-settings", s.protect(s.requireSystem(s.handleSetContactDedupSettings)))
	mux.Handle("POST /admin/contact-dedup/scan", s.protect(http.HandlerFunc(s.handleAdminScanContactDuplicates)))
	mux.Handle("POST /admin/contact-dedup/merge", s.protect(http.HandlerFunc(s.handleAdminMergeContactDuplicates)))
	mux.Handle("POST /admin/contact-dedup/batch-merge", s.protect(http.HandlerFunc(s.handleAdminBatchMergeContactDuplicates)))
	mux.Handle("GET /admin/contact-dedup/history", s.protect(http.HandlerFunc(s.handleAdminListContactMergeHistory)))
	mux.Handle("POST /admin/contact-dedup/undo", s.protect(http.HandlerFunc(s.handleAdminUndoContactMerge)))
	mux.Handle("POST /admin/contact-dedup/enrich/scan", s.protect(http.HandlerFunc(s.handleAdminScanContactEnrichment)))
	mux.Handle("POST /admin/contact-dedup/enrich/apply", s.protect(http.HandlerFunc(s.handleAdminApplyContactEnrichment)))
	mux.HandleFunc("GET /admin/ui/contact-dedup", s.handleUIContactDedup)
	mux.HandleFunc("POST /admin/ui/contact-dedup/scan", s.handleUIContactDedupScan)
	mux.HandleFunc("POST /admin/ui/contact-dedup/batch-merge", s.handleUIContactDedupBatchMerge)
	mux.HandleFunc("POST /admin/ui/contact-dedup/undo", s.handleUIContactDedupUndo)
	mux.HandleFunc("POST /admin/ui/contact-dedup/enrich-scan", s.handleUIContactDedupEnrichScan)
	mux.Handle("GET /admin/voting-messages", s.protect(s.requireSystem(s.handleAdminListVotingMessages)))
	mux.Handle("GET /admin/workspaces", s.protect(http.HandlerFunc(s.handleListWorkspaces)))
	mux.Handle("POST /admin/workspaces", s.protect(http.HandlerFunc(s.handleCreateWorkspace)))
	mux.Handle("GET /admin/workspaces/{id}", s.protect(http.HandlerFunc(s.handleGetWorkspace)))
	mux.Handle("PUT /admin/workspaces/{id}", s.protect(http.HandlerFunc(s.handleUpdateWorkspace)))
	mux.Handle("PUT /admin/workspaces/{id}/members", s.protect(http.HandlerFunc(s.handleSetWorkspaceMembers)))
	mux.Handle("POST /admin/workspaces/{id}/members", s.protect(http.HandlerFunc(s.handleAddWorkspaceMember)))
	mux.Handle("DELETE /admin/workspaces/{id}/members/{email}", s.protect(http.HandlerFunc(s.handleRemoveWorkspaceMember)))
	mux.Handle("POST /admin/workspaces/{id}/archive", s.protect(http.HandlerFunc(s.handleArchiveWorkspace)))
	mux.Handle("POST /admin/workspaces/{id}/unarchive", s.protect(http.HandlerFunc(s.handleUnarchiveWorkspace)))
	mux.Handle("POST /admin/workspaces/{id}/resync", s.protect(http.HandlerFunc(s.handleResyncWorkspace)))
	mux.Handle("DELETE /admin/workspaces/{id}", s.protect(http.HandlerFunc(s.handleDeleteWorkspace)))
	mux.Handle("GET /admin/recurring-mail/rules", s.protect(s.requireSystem(s.handleAdminListRecurringMailRules)))
	mux.HandleFunc("POST /admin/ui/limits/masked-email", s.handleUISaveMaskedEmailSettings)
	mux.Handle("GET /admin/masked-email-settings", s.protect(s.requireSystem(s.handleGetMaskedEmailSettings)))
	mux.Handle("PUT /admin/masked-email-settings", s.protect(s.requireSystem(s.handleSetMaskedEmailSettings)))
	mux.Handle("GET /admin/masked-emails", s.protect(http.HandlerFunc(s.handleListMaskedEmails)))
	mux.Handle("PUT /admin/masked-emails/{id}/state", s.protect(http.HandlerFunc(s.handleSetMaskedEmailState)))
	mux.HandleFunc("POST /admin/ui/limits/calendar-subscriptions/{id}/delete", s.handleUIDeleteCalendarSubscription)
	mux.HandleFunc("POST /admin/ui/limits/calendar-public-links/{id}/delete", s.handleUIDeleteCalendarPublicLink)
	mux.Handle("GET /admin/calendar-sharing", s.protect(s.requireSystem(s.handleGetCalendarSharingSettings)))
	mux.Handle("PUT /admin/calendar-sharing", s.protect(s.requireSystem(s.handleSetCalendarSharingSettings)))
	mux.Handle("GET /admin/calendar/subscriptions", s.protect(s.requireSystem(s.handleAdminListCalendarSubscriptions)))
	mux.Handle("DELETE /admin/calendar/subscriptions/{id}", s.protect(s.requireSystem(s.handleAdminDeleteCalendarSubscription)))
	mux.Handle("GET /admin/calendar/public-links", s.protect(s.requireSystem(s.handleAdminListCalendarPublicLinks)))
	mux.Handle("DELETE /admin/calendar/public-links/{id}", s.protect(s.requireSystem(s.handleAdminDeleteCalendarPublicLink)))
	mux.Handle("GET /admin/migration-settings", s.protect(s.requireSystem(s.handleGetMigrationSettings)))
	mux.Handle("PUT /admin/migration-settings", s.protect(s.requireSystem(s.handleSetMigrationSettings)))
	mux.Handle("GET /admin/migrations", s.protect(http.HandlerFunc(s.handleListMigrations)))
	mux.Handle("POST /admin/migrations/imap", s.protect(http.HandlerFunc(s.handleStartIMAPMigration)))
	mux.Handle("POST /admin/migrations/cloud", s.protect(http.HandlerFunc(s.handleStartCloudMigration)))
	mux.Handle("POST /admin/migrations/pod-move", s.protect(s.requireSystem(s.handleStartPodMove)))
	mux.Handle("GET /admin/migrations/{id}", s.protect(http.HandlerFunc(s.handleGetMigration)))
	mux.Handle("POST /admin/migrations/{id}/cancel", s.protect(http.HandlerFunc(s.handleCancelMigration)))
	mux.Handle("POST /admin/migrations/{id}/resume", s.protect(http.HandlerFunc(s.handleResumeMigration)))
	mux.Handle("POST /admin/migrations/{id}/delta", s.protect(http.HandlerFunc(s.handleTriggerMigrationDelta)))
	mux.Handle("POST /admin/migrations/{id}/cutover", s.protect(http.HandlerFunc(s.handleTriggerMigrationCutover)))
	mux.Handle("GET /admin/migration-endpoints", s.protect(http.HandlerFunc(s.handleListMigrationEndpoints)))
	mux.Handle("POST /admin/migration-endpoints", s.protect(http.HandlerFunc(s.handleCreateMigrationEndpoint)))
	mux.Handle("GET /admin/migration-endpoints/{id}", s.protect(http.HandlerFunc(s.handleGetMigrationEndpoint)))
	mux.Handle("PUT /admin/migration-endpoints/{id}", s.protect(http.HandlerFunc(s.handleUpdateMigrationEndpoint)))
	mux.Handle("DELETE /admin/migration-endpoints/{id}", s.protect(http.HandlerFunc(s.handleDeleteMigrationEndpoint)))
	mux.Handle("POST /admin/migration-endpoints/{id}/test", s.protect(http.HandlerFunc(s.handleTestMigrationEndpoint)))
	mux.Handle("GET /admin/migration-batches", s.protect(http.HandlerFunc(s.handleListMigrationBatches)))
	mux.Handle("POST /admin/migration-batches", s.protect(http.HandlerFunc(s.handleCreateMigrationBatch)))
	mux.Handle("GET /admin/migration-batches/{id}", s.protect(http.HandlerFunc(s.handleGetMigrationBatch)))
	mux.Handle("DELETE /admin/migration-batches/{id}", s.protect(http.HandlerFunc(s.handleDeleteMigrationBatch)))
	mux.Handle("POST /admin/migration-batches/{id}/delta", s.protect(http.HandlerFunc(s.handleTriggerMigrationBatchDelta)))
	mux.Handle("POST /admin/migration-batches/{id}/cutover", s.protect(http.HandlerFunc(s.handleTriggerMigrationBatchCutover)))
	mux.Handle("POST /admin/migration-batches/{id}/pause", s.protect(http.HandlerFunc(s.handlePauseMigrationBatch)))
	mux.Handle("POST /admin/migration-batches/{id}/resume", s.protect(http.HandlerFunc(s.handleResumeMigrationBatch)))
	mux.Handle("POST /admin/migration-batches/{id}/cancel", s.protect(http.HandlerFunc(s.handleCancelMigrationBatch)))
	mux.Handle("POST /admin/migrations/verify", s.protect(http.HandlerFunc(s.handleVerifyMigration)))
	mux.Handle("GET /admin/migrations/verifications", s.protect(http.HandlerFunc(s.handleListMigrationVerifications)))
	mux.Handle("GET /admin/migrations/verifications/{id}", s.protect(http.HandlerFunc(s.handleGetMigrationVerification)))
	mux.Handle("DELETE /admin/migrations/verifications/{id}", s.protect(http.HandlerFunc(s.handleDeleteMigrationVerification)))
	mux.Handle("GET /admin/users/{email}/export-mbox", s.protect(s.requireUserScope(s.handleExportUserMBOX)))
	mux.Handle("GET /admin/users/{email}/export-pst", s.protect(s.requireUserScope(s.handleExportUserPST)))
	mux.Handle("GET /admin/users/{email}/export-msg", s.protect(s.requireUserScope(s.handleExportUserMSG)))
	mux.Handle("GET /admin/users/{email}/export-contacts", s.protect(s.requireUserScope(s.handleExportUserContacts)))
	mux.Handle("POST /admin/migrations/import-mbox", s.protect(http.HandlerFunc(s.handleImportMBOX)))
	mux.Handle("POST /admin/migrations/import-pst", s.protect(http.HandlerFunc(s.handleImportPST)))
	mux.Handle("POST /admin/migrations/import-msg", s.protect(http.HandlerFunc(s.handleImportMSG)))
	mux.Handle("POST /admin/migrations/import-contacts", s.protect(http.HandlerFunc(s.handleImportContacts)))
	mux.Handle("POST /admin/bulk/users", s.protect(http.HandlerFunc(s.handleBulkCreateUsers)))
	mux.Handle("POST /admin/bulk/aliases", s.protect(http.HandlerFunc(s.handleBulkCreateAliases)))
	mux.HandleFunc("GET /admin/ui/migration", s.handleUIMigration)
	mux.HandleFunc("GET /admin/ui/migration/panel", s.handleUIMigrationPanel)
	mux.HandleFunc("POST /admin/ui/migration/imap", s.handleUIStartIMAPMigration)
	mux.HandleFunc("POST /admin/ui/migration/pod-move", s.handleUIStartPodMove)
	mux.HandleFunc("POST /admin/ui/migration/{id}/cancel", s.handleUICancelMigration)
	mux.HandleFunc("POST /admin/ui/migration/{id}/resume", s.handleUIResumeMigration)
	mux.HandleFunc("POST /admin/ui/migration/{id}/delta", s.handleUITriggerMigrationDelta)
	mux.HandleFunc("POST /admin/ui/migration/{id}/cutover", s.handleUITriggerMigrationCutover)
	mux.HandleFunc("POST /admin/ui/migration/endpoints", s.handleUICreateMigrationEndpoint)
	mux.HandleFunc("POST /admin/ui/migration/endpoints/{id}/test", s.handleUITestMigrationEndpoint)
	mux.HandleFunc("POST /admin/ui/migration/endpoints/{id}/delete", s.handleUIDeleteMigrationEndpoint)
	mux.HandleFunc("POST /admin/ui/migration/batches", s.handleUICreateMigrationBatch)
	mux.HandleFunc("POST /admin/ui/migration/batches/{id}/delta", s.handleUITriggerMigrationBatchDelta)
	mux.HandleFunc("POST /admin/ui/migration/batches/{id}/cutover", s.handleUITriggerMigrationBatchCutover)
	mux.HandleFunc("POST /admin/ui/migration/batches/{id}/pause", s.handleUIPauseMigrationBatch)
	mux.HandleFunc("POST /admin/ui/migration/batches/{id}/resume", s.handleUIResumeMigrationBatch)
	mux.HandleFunc("POST /admin/ui/migration/batches/{id}/cancel", s.handleUICancelMigrationBatch)
	mux.HandleFunc("POST /admin/ui/migration/batches/{id}/delete", s.handleUIDeleteMigrationBatch)
	mux.HandleFunc("POST /admin/ui/migration/verify", s.handleUIVerifyMigration)
	mux.HandleFunc("POST /admin/ui/migration/verifications/{id}/delete", s.handleUIDeleteMigrationVerification)
	mux.HandleFunc("GET /admin/ui/migration/export", s.handleUIMigrationExport)
	mux.HandleFunc("GET /admin/ui/migration/export-contacts", s.handleUIMigrationExportContacts)
	mux.HandleFunc("POST /admin/ui/migration/import-mbox", s.handleUIImportMBOX)
	mux.HandleFunc("POST /admin/ui/migration/import-pst", s.handleUIImportPST)
	mux.HandleFunc("POST /admin/ui/migration/import-msg", s.handleUIImportMSG)
	mux.HandleFunc("POST /admin/ui/migration/import-contacts", s.handleUIImportContacts)
	mux.HandleFunc("POST /admin/ui/migration/bulk-users", s.handleUIBulkUsers)
	mux.HandleFunc("POST /admin/ui/migration/bulk-aliases", s.handleUIBulkAliases)
	mux.Handle("GET /admin/sieve-settings", s.protect(s.requireSystem(s.handleGetSieveSettings)))
	mux.Handle("PUT /admin/sieve-settings", s.protect(s.requireSystem(s.handleSetSieveSettings)))
	mux.Handle("GET /admin/sieve-global-scripts", s.protect(http.HandlerFunc(s.handleListSieveGlobalScripts)))
	mux.Handle("PUT /admin/sieve-global-scripts", s.protect(http.HandlerFunc(s.handlePutSieveGlobalScript)))
	mux.Handle("DELETE /admin/sieve-global-scripts", s.protect(http.HandlerFunc(s.handleDeleteSieveGlobalScript)))
	mux.HandleFunc("POST /admin/ui/limits/sieve-global", s.handleUISaveSieveGlobalScript)
	mux.HandleFunc("POST /admin/ui/limits/sieve-global/delete", s.handleUIDeleteSieveGlobalScript)
	mux.Handle("GET /admin/sieve-ext-lists", s.protect(http.HandlerFunc(s.handleListSieveExtLists)))
	mux.Handle("GET /admin/sieve-ext-lists/detail", s.protect(http.HandlerFunc(s.handleGetSieveExtList)))
	mux.Handle("PUT /admin/sieve-ext-lists", s.protect(http.HandlerFunc(s.handlePutSieveExtList)))
	mux.Handle("PUT /admin/sieve-ext-lists/members", s.protect(http.HandlerFunc(s.handleSetSieveExtListMembers)))
	mux.Handle("DELETE /admin/sieve-ext-lists", s.protect(http.HandlerFunc(s.handleDeleteSieveExtList)))
	mux.HandleFunc("POST /admin/ui/limits/sieve-ext-lists", s.handleUISaveSieveExtList)
	mux.HandleFunc("POST /admin/ui/limits/sieve-ext-lists/delete", s.handleUIDeleteSieveExtList)
	mux.Handle("GET /admin/jmap-settings", s.protect(s.requireSystem(s.handleGetJMAPSettings)))
	mux.Handle("PUT /admin/jmap-settings", s.protect(s.requireSystem(s.handleSetJMAPSettings)))
	mux.Handle("GET /admin/irm-settings", s.protect(s.requireSystem(s.handleGetIRMSettings)))
	mux.Handle("PUT /admin/irm-settings", s.protect(s.requireSystem(s.handleSetIRMSettings)))
	mux.Handle("GET /admin/irm-templates", s.protect(s.requireSystem(s.handleListIRMTemplates)))
	mux.Handle("POST /admin/irm-templates", s.protect(s.requireSystem(s.handleCreateIRMTemplate)))
	mux.Handle("GET /admin/irm-templates/{id}", s.protect(s.requireSystem(s.handleGetIRMTemplate)))
	mux.Handle("PUT /admin/irm-templates/{id}", s.protect(s.requireSystem(s.handleUpdateIRMTemplate)))
	mux.Handle("DELETE /admin/irm-templates/{id}", s.protect(s.requireSystem(s.handleDeleteIRMTemplate)))
	mux.HandleFunc("POST /admin/ui/irm/settings", s.handleUISaveIRMSettings)
	mux.HandleFunc("POST /admin/ui/irm/templates", s.handleUICreateIRMTemplate)
	mux.HandleFunc("POST /admin/ui/irm/templates/{id}", s.handleUIUpdateIRMTemplate)
	mux.HandleFunc("POST /admin/ui/irm/templates/{id}/delete", s.handleUIDeleteIRMTemplate)
	mux.HandleFunc("DELETE /admin/ui/irm/templates/{id}", s.handleUIDeleteIRMTemplate)
	mux.Handle("GET /admin/item-version-settings", s.protect(s.requireSystem(s.handleGetItemVersionSettings)))
	mux.Handle("PUT /admin/item-version-settings", s.protect(s.requireSystem(s.handleSetItemVersionSettings)))
	mux.Handle("GET /admin/item-versions/revisions", s.protect(s.requireSystem(s.handleListAdminItemRevisions)))
	mux.Handle("POST /admin/item-versions/prune", s.protect(s.requireSystem(s.handlePruneItemRevisions)))
	mux.HandleFunc("POST /admin/ui/item-versioning/settings", s.handleUISaveItemVersionSettings)
	mux.HandleFunc("POST /admin/ui/item-versioning/prune", s.handleUIPruneItemRevisions)
	mux.Handle("GET /admin/user-mcp-settings", s.protect(s.requireSystem(s.handleGetUserMCPSettings)))
	mux.Handle("PUT /admin/user-mcp-settings", s.protect(s.requireSystem(s.handleSetUserMCPSettings)))
	mux.Handle("GET /admin/user-mcp-tokens", s.protect(s.requireSystem(s.handleAdminListUserMCPTokens)))
	mux.Handle("DELETE /admin/user-mcp-tokens/{id}", s.protect(s.requireSystem(s.handleAdminRevokeUserMCPToken)))
	mux.HandleFunc("POST /admin/ui/user-mcp/settings", s.handleUISaveUserMCPSettings)
	mux.HandleFunc("POST /admin/ui/user-mcp/tokens/{id}/revoke", s.handleUIRevokeUserMCPToken)
	mux.HandleFunc("POST /admin/ui/settings/lmtp", s.handleUISaveLMTPSettings)
	mux.HandleFunc("GET /admin/ui/settings", s.handleUISettings)
	mux.HandleFunc("GET /admin/ui/tls", s.handleUITLSCerts)
	mux.HandleFunc("POST /admin/ui/tls/upload", s.handleUITLSCertUpload)
	mux.HandleFunc("POST /admin/ui/tls/delete", s.handleUITLSCertDelete)
	mux.HandleFunc("POST /admin/ui/tls/mode", s.handleUITLSSettings)
	s.registerTransportSecurityRoutes(mux)
	s.registerACMEDNSRoutes(mux)
	s.registerDKIMRotationRoutes(mux)
	mux.HandleFunc("POST /admin/ui/tls/bimi-roots", s.handleUIAddBIMIRootCA)
	mux.HandleFunc("POST /admin/ui/tls/bimi-roots/{id}/delete", s.handleUIDeleteBIMIRootCA)
	mux.Handle("GET /admin/bimi-roots", s.protect(s.requireSystem(s.handleListBIMIRootCAs)))
	mux.Handle("POST /admin/bimi-roots", s.protect(s.requireSystem(s.handleAddBIMIRootCA)))
	mux.Handle("DELETE /admin/bimi-roots/{id}", s.protect(s.requireSystem(s.handleDeleteBIMIRootCA)))
	mux.HandleFunc("POST /admin/ui/mtasts", s.handleUIMTASTSSettings)
	mux.HandleFunc("GET /admin/ui/sender-access", s.handleUISenderAccess)
	mux.HandleFunc("POST /admin/ui/sender-access", s.handleUISaveSenderRule)
	mux.HandleFunc("POST /admin/ui/sender-access/delete", s.handleUIDeleteSenderRule)
	mux.Handle("GET /admin/transport-rules", s.protect(http.HandlerFunc(s.handleListTransportRules)))
	mux.Handle("POST /admin/transport-rules", s.protect(http.HandlerFunc(s.handleCreateTransportRule)))
	mux.Handle("GET /admin/transport-rules/{id}", s.protect(http.HandlerFunc(s.handleGetTransportRule)))
	mux.Handle("PUT /admin/transport-rules/{id}", s.protect(http.HandlerFunc(s.handleUpdateTransportRule)))
	mux.Handle("DELETE /admin/transport-rules/{id}", s.protect(http.HandlerFunc(s.handleDeleteTransportRule)))
	mux.Handle("GET /admin/moderation", s.protect(http.HandlerFunc(s.handleListModeration)))
	mux.Handle("GET /admin/moderation/settings", s.protect(s.requireMethodCap(s.canReadComplianceSystem, s.canWriteComplianceSystem, s.handleGetModerationSettings)))
	mux.Handle("PUT /admin/moderation/settings", s.protect(s.requireMethodCap(s.canReadComplianceSystem, s.canWriteComplianceSystem, s.handleSetModerationSettings)))
	mux.Handle("GET /admin/moderation/{id}", s.protect(http.HandlerFunc(s.handleGetModeration)))
	mux.Handle("POST /admin/moderation/{id}/approve", s.protect(http.HandlerFunc(s.handleApproveModeration)))
	mux.Handle("POST /admin/moderation/{id}/reject", s.protect(http.HandlerFunc(s.handleRejectModeration)))
	mux.HandleFunc("GET /admin/ui/transport-rules", s.handleUITransportRules)
	mux.HandleFunc("POST /admin/ui/transport-rules", s.handleUICreateTransportRule)
	mux.HandleFunc("POST /admin/ui/transport-rules/{id}/toggle", s.handleUIToggleTransportRule)
	mux.HandleFunc("POST /admin/ui/transport-rules/{id}/delete", s.handleUIDeleteTransportRule)
	mux.HandleFunc("GET /admin/ui/moderation", s.handleUIModeration)
	mux.HandleFunc("GET /admin/ui/moderation/{id}", s.handleUIModerationDetail)
	mux.HandleFunc("POST /admin/ui/moderation/{id}/approve", s.handleUIApproveModeration)
	mux.HandleFunc("POST /admin/ui/moderation/{id}/reject", s.handleUIRejectModeration)
	mux.HandleFunc("POST /admin/ui/moderation/settings", s.handleUISaveModerationSettings)
	mux.Handle("GET /admin/journal-rules", s.protect(http.HandlerFunc(s.handleListJournalRules)))
	mux.Handle("POST /admin/journal-rules", s.protect(http.HandlerFunc(s.handleCreateJournalRule)))
	mux.Handle("GET /admin/journal-rules/{id}", s.protect(http.HandlerFunc(s.handleGetJournalRule)))
	mux.Handle("PUT /admin/journal-rules/{id}", s.protect(http.HandlerFunc(s.handleUpdateJournalRule)))
	mux.Handle("DELETE /admin/journal-rules/{id}", s.protect(http.HandlerFunc(s.handleDeleteJournalRule)))
	mux.HandleFunc("GET /admin/ui/journaling", s.handleUIJournaling)
	mux.HandleFunc("POST /admin/ui/journaling", s.handleUICreateJournalRule)
	mux.HandleFunc("POST /admin/ui/journaling/{id}/toggle", s.handleUIToggleJournalRule)
	mux.HandleFunc("POST /admin/ui/journaling/{id}/delete", s.handleUIDeleteJournalRule)
	mux.Handle("GET /admin/litigation-holds", s.protect(http.HandlerFunc(s.handleListLitigationHolds)))
	mux.Handle("POST /admin/litigation-holds", s.protect(http.HandlerFunc(s.handleCreateLitigationHold)))
	mux.Handle("GET /admin/litigation-holds/check", s.protect(http.HandlerFunc(s.handleCheckLitigationHold)))
	mux.Handle("GET /admin/litigation-holds/{id}", s.protect(http.HandlerFunc(s.handleGetLitigationHold)))
	mux.Handle("PUT /admin/litigation-holds/{id}", s.protect(http.HandlerFunc(s.handleUpdateLitigationHold)))
	mux.Handle("DELETE /admin/litigation-holds/{id}", s.protect(http.HandlerFunc(s.handleDeleteLitigationHold)))
	mux.Handle("GET /admin/ediscovery/{email}/items/{mid}/export", s.protect(http.HandlerFunc(s.handleExportHeldItem)))
	mux.HandleFunc("GET /admin/ui/litigation-holds", s.handleUILitigationHolds)
	mux.HandleFunc("POST /admin/ui/litigation-holds", s.handleUICreateLitigationHold)
	mux.HandleFunc("POST /admin/ui/litigation-holds/{id}/toggle", s.handleUIToggleLitigationHold)
	mux.HandleFunc("POST /admin/ui/litigation-holds/{id}/delete", s.handleUIDeleteLitigationHold)
	mux.HandleFunc("GET /admin/ui/litigation-holds/ediscovery", s.handleUIEDiscoveryItems)
	mux.HandleFunc("GET /admin/ui/litigation-holds/ediscovery/export", s.handleUIEDiscoveryExport)
	mux.Handle("GET /admin/dlp-rules", s.protect(http.HandlerFunc(s.handleListDLPRules)))
	mux.Handle("POST /admin/dlp-rules", s.protect(http.HandlerFunc(s.handleCreateDLPRule)))
	mux.Handle("POST /admin/dlp-rules/test", s.protect(http.HandlerFunc(s.handleTestDLPRules)))
	mux.Handle("GET /admin/servers", s.protect(s.requireSystem(s.handleListServers)))
	mux.Handle("POST /admin/servers", s.protect(s.requireSystem(s.handleCreateServer)))
	mux.Handle("GET /admin/servers/{serverID}", s.protect(s.requireSystem(s.handleGetServer)))
	mux.Handle("PUT /admin/servers/{serverID}", s.protect(s.requireSystem(s.handleUpdateServer)))
	mux.Handle("DELETE /admin/servers/{serverID}", s.protect(s.requireSystem(s.handleDeleteServer)))
	mux.Handle("GET /admin/cluster/ha-settings", s.protect(s.requireSystem(s.handleGetClusterHASettings)))
	mux.Handle("PUT /admin/cluster/ha-settings", s.protect(s.requireSystem(s.handleSetClusterHASettings)))
	mux.Handle("GET /admin/cluster/health", s.protect(s.requireSystem(s.handleListClusterHealth)))
	mux.Handle("POST /admin/cluster/health/probe", s.protect(s.requireSystem(s.handleProbeClusterHealth)))
	mux.Handle("POST /admin/cluster/nodes/{id}/reset-circuit", s.protect(s.requireSystem(s.handleResetNodeCircuit)))
	mux.Handle("GET /admin/cluster/rebalance/plan", s.protect(s.requireSystem(s.handlePlanClusterRebalance)))
	mux.Handle("POST /admin/cluster/rebalance/execute", s.protect(s.requireSystem(s.handleExecuteClusterRebalance)))
	s.registerPodDrainRoutes(mux)
	mux.Handle("GET /admin/dag/policies", s.protect(s.requireSystem(s.handleListDAGPolicies)))
	mux.Handle("POST /admin/dag/policies", s.protect(s.requireSystem(s.handleUpsertDAGPolicy)))
	mux.Handle("DELETE /admin/dag/policies/{id}", s.protect(s.requireSystem(s.handleDeleteDAGPolicy)))
	mux.Handle("GET /admin/dag/copies", s.protect(s.requireSystem(s.handleListDAGCopies)))
	mux.Handle("POST /admin/dag/copies/sync", s.protect(s.requireSystem(s.handleSyncDAGCopy)))
	mux.Handle("POST /admin/dag/copies/switchover", s.protect(s.requireSystem(s.handleSwitchoverDAGCopy)))
	mux.Handle("POST /admin/dag/copies/failover", s.protect(s.requireSystem(s.handleFailoverDAGCopy)))
	mux.Handle("POST /admin/dag/copies/reseed", s.protect(s.requireSystem(s.handleReseedDAGCopy)))
	mux.Handle("GET /admin/dag/events", s.protect(s.requireSystem(s.handleListDAGEvents)))
	mux.HandleFunc("GET /admin/ui/servers", s.handleUIServers)
	mux.HandleFunc("POST /admin/ui/servers", s.handleUICreateServer)
	mux.HandleFunc("PUT /admin/ui/servers/{serverID}", s.handleUIUpdateServer)
	mux.HandleFunc("POST /admin/ui/servers/{serverID}/delete", s.handleUIDeleteServer)
	mux.HandleFunc("DELETE /admin/ui/servers/{serverID}", s.handleUIDeleteServer)
	mux.HandleFunc("POST /admin/ui/cluster/ha-settings", s.handleUISaveClusterHASettings)
	mux.HandleFunc("POST /admin/ui/cluster/probe", s.handleUIProbeClusterHealth)
	mux.HandleFunc("POST /admin/ui/cluster/nodes/{id}/reset-circuit", s.handleUIResetNodeCircuit)
	mux.HandleFunc("POST /admin/ui/cluster/rebalance/execute", s.handleUIExecuteClusterRebalance)
	mux.HandleFunc("POST /admin/ui/dag/policies", s.handleUIUpsertDAGPolicy)
	mux.HandleFunc("POST /admin/ui/dag/policies/{id}/delete", s.handleUIDeleteDAGPolicy)
	mux.HandleFunc("POST /admin/ui/dag/copies/sync", s.handleUISyncDAGCopy)
	mux.HandleFunc("POST /admin/ui/dag/copies/switchover", s.handleUISwitchoverDAGCopy)
	mux.HandleFunc("POST /admin/ui/dag/copies/failover", s.handleUIFailoverDAGCopy)
	mux.HandleFunc("POST /admin/ui/dag/copies/reseed", s.handleUIReseedDAGCopy)
	mux.Handle("GET /admin/dlp-rules/{id}", s.protect(http.HandlerFunc(s.handleGetDLPRule)))
	mux.Handle("PUT /admin/dlp-rules/{id}", s.protect(http.HandlerFunc(s.handleUpdateDLPRule)))
	mux.Handle("DELETE /admin/dlp-rules/{id}", s.protect(http.HandlerFunc(s.handleDeleteDLPRule)))
	mux.Handle("GET /admin/dlp-incidents", s.protect(http.HandlerFunc(s.handleListDLPIncidents)))
	mux.Handle("DELETE /admin/dlp-incidents", s.protect(s.requireMethodCap(s.canReadComplianceSystem, s.canWriteComplianceSystem, s.handlePurgeDLPIncidents)))
	mux.Handle("GET /admin/dlp-incidents/{id}", s.protect(http.HandlerFunc(s.handleGetDLPIncident)))
	mux.HandleFunc("GET /admin/ui/dlp", s.handleUIDLP)
	mux.HandleFunc("POST /admin/ui/dlp/rules", s.handleUICreateDLPRule)
	mux.HandleFunc("POST /admin/ui/dlp/rules/{id}/toggle", s.handleUIToggleDLPRule)
	mux.HandleFunc("POST /admin/ui/dlp/rules/{id}/delete", s.handleUIDeleteDLPRule)
	mux.Handle("GET /admin/oab/settings", s.protect(s.requireSystem(s.handleGetOABSettings)))
	mux.Handle("PUT /admin/oab/settings", s.protect(s.requireSystem(s.handleSetOABSettings)))
	mux.Handle("GET /admin/oab/status", s.protect(http.HandlerFunc(s.handleGetOABStatus)))
	mux.Handle("POST /admin/oab/rebuild", s.protect(s.requireSystem(s.handleRebuildOAB)))
	mux.HandleFunc("GET /admin/ui/oab", s.handleUIOABPage)
	mux.HandleFunc("POST /admin/ui/oab/settings", s.handleUIOABSettings)
	mux.HandleFunc("POST /admin/ui/oab/rebuild", s.handleUIOABRebuild)
	mux.HandleFunc("GET /admin/ui/public-folders", s.handleUIPublicFolders)
	mux.HandleFunc("GET /admin/ui/public-folders/panel", s.handleUIPublicFoldersPanel)
	mux.HandleFunc("POST /admin/ui/public-folders/folder", s.handleUICreatePublicFolder)
	mux.HandleFunc("POST /admin/ui/public-folders/folder/rename", s.handleUIRenamePublicFolder)
	mux.HandleFunc("POST /admin/ui/public-folders/folder/delete", s.handleUIDeletePublicFolder)
	mux.HandleFunc("POST /admin/ui/public-folders/grant", s.handleUISetPublicGrant)
	mux.HandleFunc("POST /admin/ui/public-folders/grant/remove", s.handleUIRemovePublicGrant)
	mux.HandleFunc("POST /admin/ui/public-folders/mail", s.handleUISetPublicFolderMail)
	mux.HandleFunc("POST /admin/ui/public-folders/mail/delete", s.handleUIDeletePublicFolderMail)
	mux.HandleFunc("GET /admin/ui/orgs", s.handleUIOrgs)
	mux.HandleFunc("POST /admin/ui/orgs", s.handleUICreateOrg)
	mux.HandleFunc("GET /admin/ui/orgs/{orgID}", s.handleUIOrgDetail)
	mux.HandleFunc("PUT /admin/ui/orgs/{orgID}", s.handleUIUpdateOrg)
	mux.HandleFunc("POST /admin/ui/orgs/{orgID}/quotas", s.handleUIOrgQuotas)
	mux.HandleFunc("POST /admin/ui/orgs/{orgID}/delete", s.handleUIDeleteOrg)
	mux.HandleFunc("POST /admin/ui/orgs/{orgID}/domains", s.handleUIOrgAttachDomain)
	mux.HandleFunc("POST /admin/ui/orgs/{orgID}/domains/{domainID}/delete", s.handleUIOrgDetachDomain)
	mux.HandleFunc("GET /admin/ui/roles", s.handleUIRoles)
	mux.HandleFunc("POST /admin/ui/roles", s.handleUICreateRole)
	mux.HandleFunc("GET /admin/ui/roles/{roleID}", s.handleUIRoleDetail)
	mux.HandleFunc("PUT /admin/ui/roles/{roleID}", s.handleUIUpdateRole)
	mux.HandleFunc("POST /admin/ui/roles/{roleID}/delete", s.handleUIDeleteRole)
	mux.HandleFunc("GET /admin/ui/domains", s.handleUIDomains)
	mux.HandleFunc("POST /admin/ui/domains", s.handleUICreateDomain)
	mux.HandleFunc("GET /admin/ui/domains/{domainID}", s.handleUIDomainDetail)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}", s.handleUISaveDomain)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/syncpolicy", s.handleUISaveDomainSyncPolicy)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/spam-threshold", s.handleUIDomainSpamThreshold)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/branding", s.handleUISaveDomainBranding)
	mux.Handle("GET /admin/orgs/{orgID}/branding", s.protect(s.requireSystem(http.HandlerFunc(s.handleGetOrgBranding))))
	mux.Handle("PUT /admin/orgs/{orgID}/branding", s.protect(s.requireSystem(http.HandlerFunc(s.handleSetOrgBranding))))
	mux.HandleFunc("PUT /admin/ui/orgs/{orgID}/branding", s.handleUISaveOrgBranding)
	mux.HandleFunc("GET /admin/ui/branding/editor", s.handleUIBrandingEditor)
	mux.HandleFunc("PUT /admin/ui/branding/editor/{scope}/{id}/draft", s.handleUISaveBrandingDraft)
	mux.HandleFunc("POST /admin/ui/branding/editor/{scope}/{id}/publish", s.handleUIPublishBranding)
	mux.HandleFunc("POST /admin/ui/branding/editor/{scope}/{id}/discard", s.handleUIDiscardBrandingDraft)
	mux.HandleFunc("POST /admin/ui/branding/editor/{scope}/{id}/rollback", s.handleUIRollbackBranding)
	mux.Handle("GET /admin/branding/editor/{scope}/{id}", s.protect(http.HandlerFunc(s.handleGetBrandingThemeAPI)))
	mux.Handle("PUT /admin/branding/editor/{scope}/{id}/draft", s.protect(http.HandlerFunc(s.handleSetBrandingDraftAPI)))
	mux.Handle("POST /admin/branding/editor/{scope}/{id}/publish", s.protect(http.HandlerFunc(s.handlePublishBrandingAPI)))
	mux.Handle("POST /admin/branding/editor/{scope}/{id}/discard", s.protect(http.HandlerFunc(s.handleDiscardBrandingDraftAPI)))
	mux.Handle("POST /admin/branding/editor/{scope}/{id}/rollback", s.protect(http.HandlerFunc(s.handleRollbackBrandingAPI)))
	mux.Handle("POST /admin/branding/assets/{scope}/{id}/{kind}", s.protect(http.HandlerFunc(s.handleUploadBrandingAsset)))
	mux.Handle("DELETE /admin/branding/assets/{scope}/{id}/{kind}", s.protect(http.HandlerFunc(s.handleDeleteBrandingAsset)))
	mux.HandleFunc("POST /admin/ui/branding/assets/{scope}/{id}", s.handleUIUploadBrandingAsset)
	mux.Handle("GET /admin/email-templates/settings", s.protect(s.requireSystem(http.HandlerFunc(s.handleGetSystemEmailSettings))))
	mux.Handle("PUT /admin/email-templates/settings", s.protect(s.requireSystem(http.HandlerFunc(s.handleSetSystemEmailSettings))))
	mux.Handle("GET /admin/email-templates", s.protect(s.requireSystem(http.HandlerFunc(s.handleListSystemEmailTemplates))))
	mux.Handle("PUT /admin/email-templates", s.protect(s.requireSystem(http.HandlerFunc(s.handleUpsertSystemEmailTemplate))))
	mux.Handle("DELETE /admin/email-templates/{scope}/{id}/{kind}", s.protect(s.requireSystem(http.HandlerFunc(s.handleDeleteSystemEmailTemplate))))
	mux.Handle("POST /admin/email-templates/preview", s.protect(s.requireSystem(http.HandlerFunc(s.handlePreviewSystemEmailTemplate))))
	mux.HandleFunc("GET /admin/ui/email-templates", s.handleUIEmailTemplates)
	mux.HandleFunc("POST /admin/ui/email-templates/settings", s.handleUISaveSystemEmailSettings)
	mux.HandleFunc("POST /admin/ui/email-templates", s.handleUISaveSystemEmailTemplate)
	mux.HandleFunc("POST /admin/ui/email-templates/{scope}/{id}/{kind}/delete", s.handleUIDeleteSystemEmailTemplate)
	mux.HandleFunc("POST /admin/ui/email-templates/preview", s.handleUIPreviewSystemEmailTemplate)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/sendername", s.handleUISaveDomainSenderName)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/avscan", s.handleUISaveDomainAVScan)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/archive-policy", s.handleUISaveDomainArchivePolicy)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/split", s.handleUISaveDomainSplit)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/createdefaults", s.handleUISaveDomainDefaults)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/generate", s.handleUIDKIMGenerate)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/dkim/enable", s.handleUIDKIMEnable)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/mode", s.handleUIDKIMSigningMode)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/delete", s.handleUIDKIMDelete)
	mux.Handle("GET /admin/domains/{domainID}/dkim/mode", s.protect(http.HandlerFunc(s.handleGetDomainDKIMMode)))
	mux.Handle("PUT /admin/domains/{domainID}/dkim/mode", s.protect(http.HandlerFunc(s.handleSetDomainDKIMMode)))
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/{selector}/activate", s.handleUIDKIMActivate)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/dkim/{selector}/delete", s.handleUIDKIMDeleteSelector)
	mux.HandleFunc("GET /admin/ui/domains/{domainID}/dkim/output", s.handleUIDKIMOutput)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/catchall", s.handleUISaveDomainCatchAll)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/gateway", s.handleUISaveDomainGateway)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/gateway/delete", s.handleUIDeleteDomainGateway)
	mux.HandleFunc("GET /admin/ui/domains/{domainID}/dnscheck", s.handleUIDomainDNS)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/canned-responses", s.handleUICreateDomainCannedResponse)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/canned-responses/{id}/delete", s.handleUIDeleteDomainCannedResponse)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/canned-responses/{id}/attachments", s.handleUIAddDomainCannedAttachment)
	mux.HandleFunc("GET /admin/ui/domains/{domainID}/canned-responses/{id}/attachments/{attID}", s.handleUIDownloadDomainCannedAttachment)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/canned-responses/{id}/attachments/{attID}/delete", s.handleUIDeleteDomainCannedAttachment)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/purge", s.handleUIPurgeDomain)
	mux.HandleFunc("GET /admin/ui/aliases", s.handleUIAliases)
	mux.HandleFunc("POST /admin/ui/aliases", s.handleUICreateAlias)
	mux.HandleFunc("GET /admin/ui/mlists", s.handleUIMLists)
	mux.HandleFunc("POST /admin/ui/mlists", s.handleUICreateMList)
	mux.HandleFunc("GET /admin/ui/mlists/{addr}", s.handleUIMListDetail)
	mux.HandleFunc("PUT /admin/ui/mlists/{addr}/members", s.handleUIMListMembers)
	mux.HandleFunc("PUT /admin/ui/mlists/{addr}/specifieds", s.handleUIMListSpecifieds)
	mux.HandleFunc("PUT /admin/ui/mlists/{addr}/owner", s.handleUIMListOwner)
	mux.HandleFunc("PUT /admin/ui/mlists/{addr}/mailtip", s.handleUIMListMailTip)
	mux.HandleFunc("PUT /admin/ui/mlists/{addr}/moderation", s.handleUIMListModeration)
	mux.HandleFunc("POST /admin/ui/mlists/{addr}/delete", s.handleUIDeleteMList)
	mux.Handle("PUT /admin/mlists/{addr}/mailtip", s.protect(http.HandlerFunc(s.handleSetMListMailTipREST)))
	mux.Handle("PUT /admin/mlists/{addr}/moderation", s.protect(http.HandlerFunc(s.handleSetMListModerationREST)))
	mux.HandleFunc("GET /admin/ui/contacts", s.handleUIContacts)
	mux.HandleFunc("POST /admin/ui/contacts", s.handleUICreateContact)
	mux.HandleFunc("PUT /admin/ui/contacts/{email}", s.handleUIUpdateContact)
	mux.HandleFunc("POST /admin/ui/contacts/{email}/delete", s.handleUIDeleteContact)
	mux.HandleFunc("GET /admin/ui/rooms", s.handleUIRooms)
	mux.HandleFunc("POST /admin/ui/rooms", s.handleUICreateRoom)
	mux.HandleFunc("POST /admin/ui/rooms/catering-items", s.handleUICreateCateringItem)
	mux.HandleFunc("POST /admin/ui/rooms/catering-items/{id}/delete", s.handleUIDeleteCateringItem)
	mux.HandleFunc("POST /admin/ui/rooms/service-requests/{id}/status", s.handleUIUpdateRoomRequestStatus)
	mux.HandleFunc("GET /admin/ui/rooms/{email}/kiosk", s.handleUIRoomKioskDetail)
	mux.HandleFunc("POST /admin/ui/rooms/{email}/kiosk", s.handleUISaveRoomKioskDetail)
	mux.HandleFunc("POST /admin/ui/rooms/{email}/kiosk/rotate-token", s.handleUIRotateRoomKioskToken)
	mux.HandleFunc("POST /admin/ui/rooms/{email}/delete", s.handleUIDeleteRoom)
	mux.HandleFunc("GET /admin/ui/workspaces", s.handleUIWorkspaces)
	mux.HandleFunc("POST /admin/ui/workspaces", s.handleUICreateWorkspace)
	mux.HandleFunc("GET /admin/ui/workspaces/{id}", s.handleUIWorkspaceDetail)
	mux.HandleFunc("POST /admin/ui/workspaces/{id}/update", s.handleUIUpdateWorkspace)
	mux.HandleFunc("POST /admin/ui/workspaces/{id}/members", s.handleUISetWorkspaceMembers)
	mux.HandleFunc("POST /admin/ui/workspaces/{id}/archive", s.handleUIArchiveWorkspace)
	mux.HandleFunc("POST /admin/ui/workspaces/{id}/unarchive", s.handleUIUnarchiveWorkspace)
	mux.HandleFunc("POST /admin/ui/workspaces/{id}/resync", s.handleUIResyncWorkspace)
	mux.HandleFunc("POST /admin/ui/workspaces/{id}/delete", s.handleUIDeleteWorkspace)
	mux.HandleFunc("GET /admin/ui/logs", s.handleUILogs)
	mux.HandleFunc("GET /admin/ui/audit", s.handleUIAudit)
	mux.HandleFunc("POST /admin/ui/audit/verify", s.handleUIVerifyAudit)
	mux.HandleFunc("POST /admin/ui/audit-retention", s.handleUISaveAuditRetention)
	mux.Handle("GET /admin/audit", s.protect(http.HandlerFunc(s.handleListAudit)))
	mux.Handle("GET /admin/audit/export", s.protect(http.HandlerFunc(s.handleExportAudit)))
	mux.Handle("GET /admin/audit/verify", s.protect(s.requireMethodCap(s.canVerifyAudit, s.isSystemAdmin, s.handleVerifyAudit)))
	mux.Handle("GET /admin/audit/settings", s.protect(s.requireSystem(s.handleGetAuditSettings)))
	mux.Handle("PUT /admin/audit/settings", s.protect(s.requireSystem(s.handleSetAuditSettings)))
	mux.Handle("GET /admin/audit/{id}", s.protect(http.HandlerFunc(s.handleGetAudit)))
	mux.HandleFunc("GET /admin/ui/mailbox-failures", s.handleUIMailboxFailures)
	mux.Handle("GET /admin/sqlite-maintenance/settings", s.protect(s.requireSystem(s.handleGetSQLiteMaintSettings)))
	mux.Handle("PUT /admin/sqlite-maintenance/settings", s.protect(s.requireSystem(s.handleSetSQLiteMaintSettings)))
	mux.Handle("POST /admin/sqlite-maintenance/run", s.protect(s.requireSystem(s.handleRunSQLiteMaintenance)))
	mux.Handle("GET /admin/sqlite-maintenance/runs", s.protect(s.requireSystem(s.handleListSQLiteMaintRuns)))
	mux.Handle("GET /admin/sqlite-maintenance/runs/{id}", s.protect(s.requireSystem(s.handleGetSQLiteMaintRun)))
	mux.Handle("DELETE /admin/sqlite-maintenance/runs/{id}", s.protect(s.requireSystem(s.handleDeleteSQLiteMaintRun)))
	mux.HandleFunc("POST /admin/ui/sqlite-maintenance/settings", s.handleUISaveSQLiteMaintSettings)
	mux.HandleFunc("POST /admin/ui/sqlite-maintenance/run", s.handleUIRunSQLiteMaintenance)
	mux.HandleFunc("POST /admin/ui/sqlite-maintenance/runs/{id}/delete", s.handleUIDeleteSQLiteMaintRun)
	mux.HandleFunc("GET /admin/ui/ldap", s.handleUILDAP)
	mux.HandleFunc("POST /admin/ui/ldap/connections", s.handleUICreateLDAPConnection)
	mux.HandleFunc("GET /admin/ui/ldap/connections/{id}", s.handleUILDAPConnection)
	mux.HandleFunc("PUT /admin/ui/ldap/connections/{id}", s.handleUISaveLDAPConnection)
	mux.HandleFunc("POST /admin/ui/ldap/connections/{id}/delete", s.handleUIDeleteLDAPConnection)
	mux.HandleFunc("POST /admin/ui/ldap/connections/{id}/bindings", s.handleUIBindLDAPDomain)
	mux.HandleFunc("GET /admin/ui/ldap/bindings/{id}", s.handleUILDAPBinding)
	mux.HandleFunc("PUT /admin/ui/ldap/bindings/{id}", s.handleUISaveLDAPBinding)
	mux.HandleFunc("POST /admin/ui/ldap/bindings/{id}/reset", s.handleUIResetLDAPBinding)
	mux.HandleFunc("POST /admin/ui/ldap/bindings/{id}/sync", s.handleUISyncLDAPBinding)
	mux.HandleFunc("POST /admin/ui/ldap/bindings/{id}/delete", s.handleUIUnbindLDAPDomain)
	mux.HandleFunc("POST /admin/ui/ldap-server/settings", s.handleUISaveLDAPServerSettings)
	mux.HandleFunc("POST /admin/ui/ldap-server/binds", s.handleUICreateLDAPServiceBind)
	mux.HandleFunc("POST /admin/ui/ldap-server/binds/{id}/delete", s.handleUIDeleteLDAPServiceBind)
	mux.HandleFunc("GET /admin/ui/oauth", s.handleUIOAuth)
	mux.HandleFunc("POST /admin/ui/oauth/providers", s.handleUICreateOAuthProvider)
	mux.HandleFunc("GET /admin/ui/oauth/providers/{id}", s.handleUIOAuthProvider)
	mux.HandleFunc("PUT /admin/ui/oauth/providers/{id}", s.handleUISaveOAuthProvider)
	mux.HandleFunc("POST /admin/ui/oauth/providers/{id}/delete", s.handleUIDeleteOAuthProvider)
	mux.HandleFunc("POST /admin/ui/oauth/bindings", s.handleUIBindOAuthDomain)
	mux.HandleFunc("PUT /admin/ui/oauth/bindings/{id}", s.handleUISaveOAuthBinding)
	mux.HandleFunc("POST /admin/ui/oauth/bindings/{id}/delete", s.handleUIDeleteOAuthBinding)
	mux.HandleFunc("POST /admin/ui/oauth/clients", s.handleUICreateOAuthClient)
	mux.HandleFunc("GET /admin/ui/oauth/clients/{id}", s.handleUIOAuthClient)
	mux.HandleFunc("PUT /admin/ui/oauth/clients/{id}", s.handleUISaveOAuthClient)
	mux.HandleFunc("POST /admin/ui/oauth/clients/{id}/delete", s.handleUIDeleteOAuthClient)
	mux.HandleFunc("GET /admin/ui/sso", s.handleUISSO)
	mux.HandleFunc("POST /admin/ui/sso/providers", s.handleUICreateSSOProvider)
	mux.HandleFunc("GET /admin/ui/sso/providers/{id}", s.handleUISSOProvider)
	mux.HandleFunc("PUT /admin/ui/sso/providers/{id}", s.handleUISaveSSOProvider)
	mux.HandleFunc("POST /admin/ui/sso/providers/{id}/import-metadata", s.handleUIImportSSOMetadata)
	mux.HandleFunc("POST /admin/ui/sso/providers/{id}/rotate-sp-key", s.handleUIRotateSSOSPKey)
	mux.HandleFunc("POST /admin/ui/sso/providers/{id}/delete", s.handleUIDeleteSSOProvider)
	mux.HandleFunc("POST /admin/ui/sso/bindings", s.handleUIBindSSODomain)
	mux.HandleFunc("PUT /admin/ui/sso/bindings/{id}", s.handleUISaveSSOBinding)
	mux.HandleFunc("POST /admin/ui/sso/bindings/{id}/delete", s.handleUIDeleteSSOBinding)
	s.registerObservabilityRoutes(mux)
	s.registerWebhookRoutes(mux)
	s.registerInboundRouteRoutes(mux)
	s.registerSIEMRoutes(mux)
	s.registerBackupRoutes(mux)
	s.registerDNSSyncRoutes(mux)
	s.registerDNSBLRoutes(mux)
	s.registerDeclarativeConfigRoutes(mux)
	s.registerDeliverabilityRoutes(mux)
	s.registerMobilePushRoutes(mux)
	s.registerSMIMEGatewayRoutes(mux)
	s.registerQuotaWarningRoutes(mux)
	s.registerMRMRoutes(mux)
	s.registerEDiscoveryRoutes(mux)
	s.registerSCIMRoutes(mux)
	s.registerMessageTraceRoutes(mux)
	s.registerMailFlowSimulatorRoutes(mux)
	s.registerCentralSignatureRoutes(mux)
	s.registerExecutiveBriefRoutes(mux)
	s.registerStorageAnalyticsRoutes(mux)
	s.registerPhishingSimRoutes(mux)
	s.registerWORMRoutes(mux)
	s.registerExpiringGrantRoutes(mux)
	s.registerJITAccessRoutes(mux)
	s.registerSecurityCenterRoutes(mux)
	s.registerOffboardingRoutes(mux)
	s.registerMailboxAuditRoutes(mux)
	s.registerIPDefenseRoutes(mux)
	s.registerSensitivityLabelRoutes(mux)
	s.registerVERPBounceRoutes(mux)
	s.registerTransactionalRoutes(mux)
	s.registerConditionalAccessRoutes(mux)
	s.registerApprovalRoutes(mux)
	s.registerAliasRequestRoutes(mux)
	s.registerSMTPConnectorRoutes(mux)
	s.registerMilterRoutes(mux)
	s.registerDMARCSPFRoutes(mux)
	s.registerZAPRoutes(mux)
	s.registerAntiBECRoutes(mux)
	s.registerSpamTrapRoutes(mux)
	s.registerRoutingMatrixRoutes(mux)
	s.registerDynamicGroupRoutes(mux)
	s.registerDomainAliasRoutes(mux)
	s.registerHolidayRoutes(mux)
	s.registerFederationRoutes(mux)
	s.registerABPHABRoutes(mux)
	s.registerDomainOnboardingRoutes(mux)
	s.registerStatusPageRoutes(mux)
	s.registerMobileConfigRoutes(mux)
	mux.Handle("GET /admin/mcp-tokens", s.protect(http.HandlerFunc(s.handleListMCPTokens)))
	mux.Handle("POST /admin/mcp-tokens", s.protect(http.HandlerFunc(s.handleCreateMCPToken)))
	mux.Handle("DELETE /admin/mcp-tokens/{id}", s.protect(http.HandlerFunc(s.handleDeleteMCPToken)))
	mcpHandler := s.handleMCP()
	mux.Handle("POST /admin/mcp", mcpHandler)
	mux.Handle("GET /admin/mcp", mcpHandler)
	mux.Handle("DELETE /admin/mcp", mcpHandler)
	mux.HandleFunc("GET /admin/ui/mcp-tokens", s.handleUIMCPTokensPage)
	mux.HandleFunc("POST /admin/ui/mcp-tokens", s.handleUICreateMCPToken)
	mux.HandleFunc("POST /admin/ui/mcp-tokens/{id}/delete", s.handleUIDeleteMCPToken)
	mux.HandleFunc("GET /admin/ui/", s.handleUIDashboard)
	// The panel's own host name (admin_hostname) is opened at its root, so the
	// root and the bare /admin prefix lead to the UI instead of a 404.
	toUI := http.RedirectHandler("/admin/ui/", http.StatusFound)
	mux.Handle("GET /{$}", toUI)
	mux.Handle("GET /admin", toUI)
	mux.Handle("GET /admin/{$}", toUI)
	s.apiMux = s.withAuditMiddleware(mux)
	api := noStoreAdmin(s.syncPrefs(boundBody(s.apiMux)))
	if s.clusterHandler == nil {
		return api
	}
	// Mount signed pod-bridge RPCs outside session auth and request size caps.
	root := http.NewServeMux()
	root.Handle(podbridge.Prefix, s.clusterHandler)
	root.Handle("/", api)
	return root
}

// handleLogin authenticates an administrator and, on success, sets the session
// and CSRF cookies. Authentication requires valid credentials AND at least one
// admin role; both wrong credentials and a valid non-admin yield 401, never
// revealing that the credentials were correct. The login must be the account's
// primary address; an alias is not resolved here.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Login    string `json:"login"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	// A login carries no session yet, so a failed sign-in would otherwise be logged
	// with no account at all. Reported from the claimed login, before it is verified.
	serve.SetUser(r, req.Login)
	setAuditActorHint(r, req.Login, 0)
	// Throttled on both axes: the login blunts guessing against one operator, the
	// address blunts one host working through many operator logins.
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, req.Login) {
		http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
		return
	}
	uid, roles, ok, err := s.authAdmin(req.Login, req.Password)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		s.recordAdminLogin(r, req.Login, "password", directory.LoginOutcomeFailure)
		s.limiter.Fail(addr, req.Login)
		s.noteAdminUserEnum(addr, req.Login)
		ipdefense.Tarpit("admin", directory.IPDefenseKindAuthFail, addr)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	s.limiter.Succeed(addr, req.Login)
	caDec := directory.CheckConditionalAccess(s.dir, directory.ConditionalAccessInput{
		User: req.Login, Protocol: "admin", AuthMethod: "password", ClientIP: addr, Stage: "password_precheck",
	})
	if !caDec.Allowed {
		s.recordAdminLogin(r, req.Login, "password", directory.LoginOutcomeFailure)
		http.Error(w, "access denied by conditional access policy", http.StatusForbidden)
		return
	}
	// An operator who carries a second factor has proved only their password. The
	// cookie they receive reaches the code prompt and nothing else.
	required, err := s.secondFactorRequired(req.Login)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	setAuditActorHint(r, req.Login, uid)
	if required || caDec.RequireStepUp != "" {
		session, csrf := s.issuePendingSession(req.Login, uid)
		setSessionCookies(w, session, csrf)
		s.recordLoginAudit(r, req.Login, uid, "password", session, "auth.login_pending_2fa", directory.AuditOutcomeSuccess, map[string]any{"pending_2fa": true})
		writeJSON(w, map[string]any{"login": req.Login, "secondFactorRequired": true, "csrfToken": csrf})
		return
	}
	session, csrf := s.issueSession(req.Login, uid)
	setSessionCookies(w, session, csrf)
	s.recordAdminLogin(r, req.Login, "password", directory.LoginOutcomeSuccess)
	s.recordLoginAudit(r, req.Login, uid, "password", session, "auth.login", directory.AuditOutcomeSuccess, map[string]any{"roles": len(roles)})
	writeJSON(w, map[string]any{"login": req.Login, "roles": roles, "csrfToken": csrf})
}

// authAdmin authenticates a login and returns the user id and admin roles when
// the credentials are valid AND the user holds administrative authority. Whether
// the user is an admin is decided through the single permission path (named roles
// or a bridged tier grant), so an admin granted authority only by a named role
// can sign in; the returned roles remain the legacy tier grants for the response.
// ok is false alike for wrong credentials, an unknown user, and a non-admin; err
// is set only for an infrastructure failure.
func (s *Server) noteAdminUserEnum(addr, login string) {
	if _, found, uErr := s.dir.UserID(login); uErr == nil && !found {
		ipdefense.RecordFailure(directory.IPDefenseKindWebUserEnum, "admin", addr, login)
	}
}

func (s *Server) authAdmin(login, password string) (uid int64, roles []directory.AdminRole, ok bool, err error) {
	if _, authed := s.dir.Authenticate(login, password); !authed {
		return 0, nil, false, nil
	}
	id, found, err := s.dir.UserID(login)
	if err != nil {
		return 0, nil, false, err
	}
	if !found {
		return 0, nil, false, nil
	}
	perms, err := s.dir.EffectivePermissions(id)
	if err != nil {
		return 0, nil, false, err
	}
	if !slices.ContainsFunc(perms, isPanelPermission) && !s.hasJITEligibility(id) {
		return 0, nil, false, nil
	}
	r, err := s.dir.AdminRoles(id)
	if err != nil {
		return 0, nil, false, err
	}
	return id, r, true, nil
}

// issueSession mints the session and CSRF tokens for an authenticated admin.
func (s *Server) issueSession(login string, uid int64) (session, csrf string) {
	expiry := time.Now().Add(sessionTTL)
	jti := newSessionID()
	// The row is what makes the session revokable, so a store that refuses to record
	// it must not yield a token that outlives every attempt to end it. Mint without a
	// jti instead: the session still works, and reads as unrevokable rather than
	// silently pretending to be revokable.
	if store, ok := s.dir.(adminSessionStore); ok {
		if err := store.CreateAdminSession(directory.AdminSession{
			Jti: jti, Login: login, CreatedAt: time.Now().Unix(), ExpiresAt: expiry.Unix(),
		}); err != nil {
			s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.Admin,
				Name: "session.record.fail", User: login, Err: err.Error()})
			jti = ""
		}
	}
	session = signToken(s.secret, claims{
		Login:  login,
		UserID: uid,
		Expiry: expiry.Unix(),
		Jti:    jti,
	})
	return session, newCSRFToken()
}

// adminSessionStore is the optional directory capability that makes a panel
// session revokable. SQLDirectory implements it; a directory without it (a test
// double, a static deployment) keeps the previous stateless behavior.
type adminSessionStore interface {
	CreateAdminSession(directory.AdminSession) error
	AdminSessionActive(jti string, now int64) (bool, error)
	DeleteAdminSession(login, jti string) error
	DeleteAdminSessionsFor(login string) error
}

// webmailSessionStore is the optional directory capability that makes a user's
// webmail sessions revokable from here. It is separate from the panel's own store
// because the two surfaces keep separate session tables; a password reset has to
// reach both. SQLDirectory implements it.
type webmailSessionStore interface {
	DeleteOtherWebmailSessions(email, keepJti string) (int64, error)
}

// newSessionID mints the random identifier that keys a session's revocation row.
func newSessionID() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// sessionActive reports whether a verified token's session is still live. A token
// with no jti, or a directory that keeps no sessions, is treated as live: those are
// the deployments that never had revocation, and failing closed there would lock
// every operator out. A store error is also treated as live, so a database blip
// does not sign the whole panel out.
func (s *Server) sessionActive(cl claims) bool {
	if cl.Jti == "" {
		return true
	}
	store, ok := s.dir.(adminSessionStore)
	if !ok {
		return true
	}
	active, err := store.AdminSessionActive(cl.Jti, time.Now().Unix())
	if err != nil {
		return true
	}
	return active
}

// revokeSession ends one signed-in session (sign-out).
func (s *Server) revokeSession(cl claims) {
	if cl.Jti == "" {
		return
	}
	if store, ok := s.dir.(adminSessionStore); ok {
		if err := store.DeleteAdminSession(cl.Login, cl.Jti); err != nil {
			s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.Admin,
				Name: "session.revoke.fail", User: cl.Login, Err: err.Error()})
		}
	}
}

// revokeAllSessions ends every session an account holds. A changed password must
// not leave a browser signed in on the old one, wherever that browser is.
//
// Both stores are reached, and the webmail one is the point: an operator resets a
// password because an account is compromised, and the account being reset is
// usually an ordinary mailbox user with no panel session at all. Ending only the
// panel's sessions would leave a stolen webmail cookie working for the rest of
// its lifetime, which reads as remediation while changing nothing for the
// attacker.
func (s *Server) revokeAllSessions(login string) {
	if store, ok := s.dir.(adminSessionStore); ok {
		if err := store.DeleteAdminSessionsFor(login); err != nil {
			s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.Admin,
				Name: "session.revoke.fail", User: login, Err: err.Error()})
		}
	}
	if store, ok := s.dir.(webmailSessionStore); ok {
		// An empty keep-jti matches no real session, so this ends all of them.
		n, err := store.DeleteOtherWebmailSessions(login, "")
		if err != nil {
			s.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.Admin,
				Name: "session.revoke.fail", User: login, Err: err.Error()})
			return
		}
		if n > 0 {
			s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Admin,
				Name: "session.revoked", User: login, Fields: logging.Fields{"webmail_sessions": n}})
		}
	}
}

// setSessionCookies writes the session and CSRF cookies. The session cookie is
// HttpOnly; the CSRF cookie is readable so the client echoes it back (the
// double-submit token).
func setSessionCookies(w http.ResponseWriter, session, csrf string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: session, Path: "/admin",
		MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	// #nosec G124 -- the CSRF cookie is the double-submit token and must stay readable to the page; it is Secure and SameSite=Strict
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookie, Value: csrf, Path: "/admin",
		MaxAge: int(sessionTTL.Seconds()), Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

// handleLogout clears the session cookie.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	// Clearing the cookie only asks the browser to forget the token; anyone who
	// captured it keeps a working session until it expires. Revoke the row too.
	s.revokeSession(claimsOf(r))
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Path: "/admin", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleWhoami reports the authenticated admin's identity and current roles.
func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request) {
	cl := r.Context().Value(ctxKey{}).(claims)
	roles, err := s.dir.AdminRoles(cl.UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"login": cl.Login, "roles": roles})
}

// protect wraps a handler so it runs only with a valid session cookie, and, for
// a state-changing method, a matching CSRF token (double-submit: the
// X-CSRF-Token header must equal the CSRF cookie). It stashes the claims in the
// request context.
func (s *Server) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ic, ok := r.Context().Value(mcpInternalKey{}).(mcpInternalCall); ok {
			if ic.readOnly && !isReadMethod(r.Method) {
				http.Error(w, "forbidden: read-only mcp token", http.StatusForbidden)
				return
			}
			serve.SetUser(r, ic.claims.Login)
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, ic.claims)))
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			http.Error(w, "no session", http.StatusUnauthorized)
			return
		}
		cl, err := verifyToken(s.secret, c.Value)
		if err != nil {
			http.Error(w, "invalid session", http.StatusUnauthorized)
			return
		}
		// A pending session has not finished logging in. It reaches the code
		// endpoint, which sits outside this gate, and nothing else.
		if cl.Pending {
			http.Error(w, "second factor required", http.StatusForbidden)
			return
		}
		if !s.sessionActive(cl) {
			http.Error(w, "session revoked", http.StatusUnauthorized)
			return
		}
		if isUnsafeMethod(r.Method) && !validCSRF(r) {
			http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
			return
		}
		// The panel authenticates with a cookie, so the access log has no Basic
		// header to read; report the operator here, the one gate every API route
		// passes through.
		serve.SetUser(r, cl.Login)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, cl)))
	})
}

// newCSRFToken mints a random double-submit CSRF token.
func newCSRFToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// isUnsafeMethod reports whether an HTTP method changes state and so needs CSRF
// protection.
func isUnsafeMethod(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// validCSRF reports whether the request carries a CSRF header equal to its CSRF
// cookie (compared in constant time).
func validCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookie)
	if err != nil || cookie.Value == "" {
		return false
	}
	header := r.Header.Get(csrfHeader)
	return header != "" && hmac.Equal([]byte(cookie.Value), []byte(header))
}

// writeJSON encodes v as a 200 JSON response body.
func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

// writeJSONStatus writes status and encodes v as the JSON response body. The
// content type must be set before the status, so callers go through here rather
// than calling WriteHeader directly.
func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(normalizeNilSlice(v))
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		return
	}
}
