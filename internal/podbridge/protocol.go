// Package podbridge implements the signed internal HTTP bridge between multi-node
// backend pods for cross-mailbox, domain public-folder, and distributed admin ops.
package podbridge

import (
	"time"

	"hermex/internal/antispam"
	"hermex/internal/easpolicy"
	"hermex/internal/health"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/publicfolder"
	"hermex/internal/ruleconv"
)

const (
	// Prefix is the gateway-proxied route prefix handled by podbridge.Handler.
	Prefix = "/_internal/cluster/pod/"
	// NonceHeader carries a single-use CSPRNG nonce enforced against replay attacks.
	NonceHeader = "X-Hermex-Pod-Nonce"

	// PathProvision provisions a remote mailbox directory without creating orphans locally.
	PathProvision = "/_internal/cluster/pod/provision"
	// PathRemoveDir removes a remote mailbox or domain directory after directory deletion.
	PathRemoveDir = "/_internal/cluster/pod/remove-dir"
	// PathSendAsGrant queries remote PrAbSendAs / PrAbSendOnBehalf grants.
	PathSendAsGrant = "/_internal/cluster/pod/sendas-grant"
	// PathSentCopy files a represented Sent Items copy on the mailbox owner's pod.
	PathSentCopy = "/_internal/cluster/pod/sentcopy"
	// PathFreeBusy queries remote calendar free/busy visibility for an attendee.
	PathFreeBusy = "/_internal/cluster/pod/freebusy"
	// PathPublicCalendar queries filtered public calendar events for a guest share token.
	PathPublicCalendar = "/_internal/cluster/pod/public-calendar"
	// PathMailTips queries remote OOF MailTips for a recipient.
	PathMailTips = "/_internal/cluster/pod/mailtips"
	// PathPhoto fetches a remote user's PrUserPhoto bytes.
	PathPhoto = "/_internal/cluster/pod/photo"
	// PathSetPhoto writes or clears a remote user's PrUserPhoto bytes.
	PathSetPhoto = "/_internal/cluster/pod/set-photo"
	// PathSmimeCert fetches a remote user's published S/MIME certificate DER bytes.
	PathSmimeCert = "/_internal/cluster/pod/smime-cert"
	// PathOpenPGPKey fetches a remote user's published OpenPGP ASCII armor key.
	PathOpenPGPKey = "/_internal/cluster/pod/openpgp-key"
	// PathRecall removes an unread message from a remote recipient's Inbox.
	PathRecall = "/_internal/cluster/pod/recall"
	// PathQuarantineRelease releases a Junk item to Inbox by mailbox address and UID.
	PathQuarantineRelease = "/_internal/cluster/pod/quarantine-release"
	// PathSharedProbe checks whether caller may open or owns a remote shared mailbox.
	PathSharedProbe = "/_internal/cluster/pod/shared-probe"
	// PathDelegates reads or writes a remote user's delegate list.
	PathDelegates = "/_internal/cluster/pod/delegates"
	// PathPublicFolder handles cross-pod domain public-folder read/write operations.
	PathPublicFolder = "/_internal/cluster/pod/publicfolder"
	// PathAdminStore handles remote Admin/CLI/MCP MailboxStore operations.
	PathAdminStore = "/_internal/cluster/pod/admin/store"
	// PathAdminQuarantine handles remote user Junk quarantine listing/release/delete.
	PathAdminQuarantine = "/_internal/cluster/pod/admin/quarantine"
	// PathAdminExport streams mbox/pst exports directly from a remote mailbox pod.
	PathAdminExport = "/_internal/cluster/pod/admin/export"
	// PathAdminImport streams mbox/pst archives directly into a remote mailbox pod.
	PathAdminImport = "/_internal/cluster/pod/admin/import"
	// PathAdminOps runs remote mailbox maintenance checks, repairs, moves, or moderation delivery.
	PathAdminOps = "/_internal/cluster/pod/admin/ops"
	// PathAdminBackupStream streams tar.gz backups of a pod's local mailbox and public stores.
	PathAdminBackupStream = "/_internal/cluster/pod/admin/backup-stream"
	// PathAdminBayesCollect exports raw token counts from a pod's local mailboxes.
	PathAdminBayesCollect = "/_internal/cluster/pod/admin/bayes-collect"
	// PathAdminHealth queries a pod's local daemon /healthz endpoints.
	PathAdminHealth = "/_internal/cluster/pod/admin/health"
	// PathAdminReload triggers config.json reload and DB refresh on a target pod's admin daemon.
	PathAdminReload = "/_internal/cluster/pod/admin/reload"
	// PathAdminDrainStatus queries a pod's local relay spool and drain readiness counters.
	PathAdminDrainStatus = "/_internal/cluster/pod/admin/drain-status"
	// PathAdminDrainFlush asks a pod to trigger immediate retry of pending relay queue entries.
	PathAdminDrainFlush = "/_internal/cluster/pod/admin/drain-flush"
	// PathAdminMetrics scrapes a pod's local daemon /metrics endpoints.
	PathAdminMetrics = "/_internal/cluster/pod/admin/metrics"
	// PathAdminMoveStage streams a mailbox tar.gz archive into a target staging directory.
	PathAdminMoveStage = "/_internal/cluster/pod/admin/mailbox-move-stage"
	// PathAdminMoveCommit verifies a staged mailbox and swaps it atomically into place.
	PathAdminMoveCommit = "/_internal/cluster/pod/admin/mailbox-move-commit"
	// PathAdminMoveAbort removes a temporary staging directory for an aborted move.
	PathAdminMoveAbort = "/_internal/cluster/pod/admin/mailbox-move-abort"
	// PathAdminEDiscoverySearch runs an eDiscovery KQL search against a remote mailbox or public store.
	PathAdminEDiscoverySearch = "/_internal/cluster/pod/admin/ediscovery-search"
	// PathAdminEDiscoveryItem exports RFC 5322 bytes and state metadata for one remote item.
	PathAdminEDiscoveryItem = "/_internal/cluster/pod/admin/ediscovery-item"
	// PathAdminEDiscoveryArtifact streams a finished eDiscovery export ZIP bundle from a worker pod.
	PathAdminEDiscoveryArtifact = "/_internal/cluster/pod/admin/ediscovery-artifact"
	// PathDAGManifest inspects a remote replica store's watermark and cid/ inventory.
	PathDAGManifest = "/_internal/cluster/pod/dag/manifest"
	// PathDAGSyncStream streams incremental db snapshots and missing cid/ files to a replica pod.
	PathDAGSyncStream = "/_internal/cluster/pod/dag/sync-stream"
	// PathDAGFence marks a recovered stale primary copy as fenced on its host pod.
	PathDAGFence = "/_internal/cluster/pod/dag/fence"
	// PathDAGPull instructs a healthy remote active pod to flush a final sync to TargetNode before switchover.
	PathDAGPull = "/_internal/cluster/pod/dag/pull"
	// PathAdminZAPScan scans and optionally remediates one mailbox store for Zero-Hour Auto Purge.
	PathAdminZAPScan = "/_internal/cluster/pod/admin/zap-scan"
	// PathAdminZAPRollback reverses one previously remediated ZAP message on its host pod.
	PathAdminZAPRollback = "/_internal/cluster/pod/admin/zap-rollback"
	// PathAdminContactDedup executes contact deduplication, merge, undo, and enrichment actions on a mailbox pod.
	PathAdminContactDedup = "/_internal/cluster/pod/admin/contact-dedup"
	// PathAdminMigrationSnapshot returns a read-only Shadow Parity snapshot for a remote mailbox.
	PathAdminMigrationSnapshot = "/_internal/cluster/pod/admin/migration-snapshot"
	// PathRoomKiosk executes room-kiosk state, quick-book, early-end, and release actions on a room's host pod.
	PathRoomKiosk = "/_internal/cluster/pod/room-kiosk"
)

// PathReq targets a filesystem directory under configured data roots.
type PathReq struct {
	Path string `json:"path"`
}

// SendAsGrantReq queries send-as or send-on-behalf grants held on Target.
type SendAsGrantReq struct {
	Target    string   `json:"target"`
	CallerIDs []string `json:"caller_ids"`
}

// SendAsGrantResp reports "none", "send-as", or "on-behalf".
type SendAsGrantResp struct {
	Grant string `json:"grant"`
}

// SentCopyReq requests filing a represented Sent Items copy on the target pod.
type SentCopyReq struct {
	From         string `json:"from"`
	EnvelopeFrom string `json:"envelope_from"`
	SentUnix     int64  `json:"sent_unix"`
	RawB64       string `json:"raw_b64"`
}

// SentCopyResp reports whether Exclusive sent-copy suppression succeeded.
type SentCopyResp struct {
	Only bool `json:"only"`
}

// FreeBusyReq queries calendar busy blocks for Target on behalf of Caller.
type FreeBusyReq struct {
	Caller    string    `json:"caller"`
	Target    string    `json:"target"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Detailed  bool      `json:"detailed"`
	SkipPerms bool      `json:"skip_perms,omitempty"`
}

// FreeBusyDetails carries optional appointment details when detailed permissions apply.
type FreeBusyDetails struct {
	Subject       string `json:"subject,omitempty"`
	Location      string `json:"location,omitempty"`
	IsMeeting     bool   `json:"is_meeting"`
	IsRecurring   bool   `json:"is_recurring"`
	IsException   bool   `json:"is_exception"`
	IsReminderSet bool   `json:"is_reminder_set"`
	IsPrivate     bool   `json:"is_private"`
}

// FreeBusyEvent mirrors ews.CalendarEvent across pod RPC without package cycles.
type FreeBusyEvent struct {
	StartTime string           `json:"start_time"`
	EndTime   string           `json:"end_time"`
	BusyType  string           `json:"busy_type"`
	Status    int32            `json:"status"`
	Details   *FreeBusyDetails `json:"details,omitempty"`
}

// FreeBusyWorkHours carries a mailbox's configured working hours and time zone.
type FreeBusyWorkHours struct {
	Timezone    string `json:"timezone"`
	StartMinute int    `json:"start_minute"`
	EndMinute   int    `json:"end_minute"`
	WorkDays    []int  `json:"work_days"`
}

// FreeBusyResp returns calendar events, working hours, or access error ("denied", "not_found", etc.).
type FreeBusyResp struct {
	Allowed      bool               `json:"allowed"`
	Error        string             `json:"error,omitempty"`
	Events       []FreeBusyEvent    `json:"events,omitempty"`
	WorkingHours *FreeBusyWorkHours `json:"working_hours,omitempty"`
}

// PublicCalendarReq requests a user's filtered public calendar items across pods.
type PublicCalendarReq struct {
	User        string    `json:"user"`
	CalendarID  string    `json:"calendar_id"`
	DetailLevel string    `json:"detail_level"`
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
}

// PublicCalendarEvent represents one anonymized or detailed event returned to a guest viewer.
type PublicCalendarEvent struct {
	UID         string `json:"uid,omitempty"`
	Subject     string `json:"subject,omitempty"`
	Location    string `json:"location,omitempty"`
	Description string `json:"description,omitempty"`
	Start       string `json:"start"`
	End         string `json:"end"`
	AllDay      bool   `json:"all_day"`
	BusyStatus  string `json:"busy_status"`
	IsPrivate   bool   `json:"is_private,omitempty"`
	IsRecurring bool   `json:"is_recurring,omitempty"`
}

// PublicCalendarResp carries rendered guest calendar items and optional raw iCalendar feed.
type PublicCalendarResp struct {
	CalendarName string                `json:"calendar_name"`
	Timezone     string                `json:"timezone"`
	Events       []PublicCalendarEvent `json:"events"`
	RawICS       []byte                `json:"raw_ics,omitempty"`
}

// MailTipsReq queries active OOF tip for Target at NowUnix.
type MailTipsReq struct {
	Target  string `json:"target"`
	NowUnix int64  `json:"now_unix"`
}

// MailTipsResp carries active OOF details and receive-quota fullness for a remote mailbox.
type MailTipsResp struct {
	ActiveOOF   string `json:"active_oof,omitempty"`
	OOFStart    int64  `json:"oof_start,omitempty"`
	OOFEnd      int64  `json:"oof_end,omitempty"`
	MailboxFull bool   `json:"mailbox_full,omitempty"`
}

// TargetEmailReq addresses a single user mailbox by primary/alias email.
type TargetEmailReq struct {
	Target string `json:"target"`
}

// PhotoResp carries base64 thumbnail photo bytes.
type PhotoResp struct {
	PhotoB64 string `json:"photo_b64,omitempty"`
}

// SetPhotoReq updates or clears a remote user's portrait bytes.
type SetPhotoReq struct {
	Target   string `json:"target"`
	PhotoB64 string `json:"photo_b64,omitempty"`
}

// CertResp carries base64 DER S/MIME certificate bytes.
type CertResp struct {
	CertB64 string `json:"cert_b64,omitempty"`
}

// OpenPGPKeyResp carries a published ASCII-armored OpenPGP public key.
type OpenPGPKeyResp struct {
	PublicKey string `json:"public_key,omitempty"`
}

// RecallReq asks the recipient pod to remove an unread message matching MessageID/Sender.
type RecallReq struct {
	Target    string `json:"target"`
	MessageID string `json:"message_id"`
	Sender    string `json:"sender"`
}

// RecallResp reports recall outcome ("deleted", "already_read", "not_found", "unavailable").
type RecallResp struct {
	Status string `json:"status"`
}

// QuarantineReleaseReq moves UID from Junk to Inbox for Mailbox.
type QuarantineReleaseReq struct {
	Mailbox string `json:"mailbox"`
	UID     uint32 `json:"uid"`
}

// QuarantineReleaseResp reports whether release succeeded or failed.
type QuarantineReleaseResp struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// SharedProbeReq checks whether Caller can open or owns Target's shared mailbox.
type SharedProbeReq struct {
	Caller string `json:"caller"`
	Target string `json:"target"`
}

// SharedProbeResp reports shared mailbox authorization flags.
type SharedProbeResp struct {
	CanOpen    bool `json:"can_open"`
	IsOwner    bool `json:"is_owner"`
	IsDelegate bool `json:"is_delegate,omitempty"`
	AutoMap    bool `json:"auto_map,omitempty"`
}

// DelegatesReq reads or updates Target's PrAbDelegates/PrAbSendOnBehalf lists.
type DelegatesReq struct {
	Target           string   `json:"target"`
	Op               string   `json:"op"` // "get" | "set"
	Delegates        []string `json:"delegates,omitempty"`
	SyncSendOnBehalf bool     `json:"sync_send_on_behalf,omitempty"`
}

// DelegatesResp returns the stored delegate addresses.
type DelegatesResp struct {
	Delegates []string `json:"delegates,omitempty"`
}

// PublicFolderReq executes a domain public-folder read or write on the domain's homeserver.
type PublicFolderReq struct {
	Op           string                        `json:"op"`
	Domain       string                        `json:"domain,omitempty"`
	Caller       string                        `json:"caller,omitempty"`
	FID          int64                         `json:"fid,omitempty"`
	ParentFID    *int64                        `json:"parent_fid,omitempty"`
	DestFID      int64                         `json:"dest_fid,omitempty"`
	UID          uint32                        `json:"uid,omitempty"`
	Name         string                        `json:"name,omitempty"`
	Creator      string                        `json:"creator,omitempty"`
	ConvTopic    string                        `json:"conv_topic,omitempty"`
	ConvIndexB64 string                        `json:"conv_index_b64,omitempty"`
	Recursive    bool                          `json:"recursive,omitempty"`
	Change       *objectstore.PermissionChange `json:"change,omitempty"`
	Folder       *int64                        `json:"folder,omitempty"`
	Flags        uint32                        `json:"flags,omitempty"`
	FlagSet      *bool                         `json:"flag_set,omitempty"`
	RawB64       string                        `json:"raw_b64,omitempty"`
	ExpectedCN   uint64                        `json:"expected_cn,omitempty"`
	HasExpected  bool                          `json:"has_expected,omitempty"`
	RevisionID   int64                         `json:"revision_id,omitempty"`
	Limit        int                           `json:"limit,omitempty"`
}

// PublicFolderMsg carries summarized message metadata for remote IMAP/webmail public folder reads.
type PublicFolderMsg struct {
	UID            uint32    `json:"uid"`
	MessageID      int64     `json:"message_id"`
	Flags          uint32    `json:"flags"`
	ModSeq         int64     `json:"mod_seq"`
	InternalDate   time.Time `json:"internal_date"`
	Size           int64     `json:"size"`
	Sender         string    `json:"sender"`
	Subject        string    `json:"subject"`
	Preview        string    `json:"preview,omitempty"`
	HasAttachments bool      `json:"has_attachments,omitempty"`
	Creator        string    `json:"creator,omitempty"`
	MessageClass   string    `json:"message_class,omitempty"`
	ChangeNumber   uint64    `json:"change_number,omitempty"`
	ETag           string    `json:"etag,omitempty"`
}

// PublicFolderResp carries typed responses for PublicFolderReq operations.
type PublicFolderResp struct {
	ID            int64                           `json:"id,omitempty"`
	MessageID     int64                           `json:"message_id,omitempty"`
	Rights        uint32                          `json:"rights,omitempty"`
	UIDValidity   uint32                          `json:"uid_validity,omitempty"`
	UIDNext       uint32                          `json:"uid_next,omitempty"`
	HighestMod    uint64                          `json:"highest_mod,omitempty"`
	IsOwner       bool                            `json:"is_owner,omitempty"`
	Exists        bool                            `json:"exists,omitempty"`
	UID           uint32                          `json:"uid,omitempty"`
	RawB64        string                          `json:"raw_b64,omitempty"`
	Creator       string                          `json:"creator,omitempty"`
	MessageClass  string                          `json:"message_class,omitempty"`
	ChangeNumber  uint64                          `json:"change_number,omitempty"`
	ETag          string                          `json:"etag,omitempty"`
	ConvTopic     string                          `json:"conv_topic,omitempty"`
	ConvIndexB64  string                          `json:"conv_index_b64,omitempty"`
	InternetMsgID string                          `json:"internet_msg_id,omitempty"`
	References    string                          `json:"references,omitempty"`
	Folders       []publicfolder.Folder           `json:"folders,omitempty"`
	AdminList     []publicfolder.FolderWithGrants `json:"admin_list,omitempty"`
	Perms         []objectstore.PermissionEntry   `json:"perms,omitempty"`
	Messages      []PublicFolderMsg               `json:"messages,omitempty"`
	Expunged      []uint32                        `json:"expunged,omitempty"`
	Conflict      bool                            `json:"conflict,omitempty"`
	RequireLock   bool                            `json:"require_lock,omitempty"`
	CurrentCN     uint64                          `json:"current_cn,omitempty"`
	CurrentETag   string                          `json:"current_etag,omitempty"`
	Revisions     []objectstore.ItemRevisionMeta  `json:"revisions,omitempty"`
	Revision      *objectstore.ItemRevision       `json:"revision,omitempty"`
}

// DeviceInfo mirrors activesync.DeviceInfo without creating a package cycle.
type DeviceInfo struct {
	DeviceID            string `json:"deviceId"`
	DeviceUser          string `json:"deviceUser"`
	DeviceType          string `json:"deviceType"`
	UserAgent           string `json:"userAgent"`
	ASVersion           string `json:"asVersion"`
	Model               string `json:"model,omitempty"`
	IMEI                string `json:"imei,omitempty"`
	FriendlyName        string `json:"friendlyName,omitempty"`
	OS                  string `json:"os,omitempty"`
	OSLanguage          string `json:"osLanguage,omitempty"`
	PhoneNumber         string `json:"phoneNumber,omitempty"`
	EnableOutboundSMS   string `json:"enableOutboundSMS,omitempty"`
	MobileOperator      string `json:"mobileOperator,omitempty"`
	HasRecoveryPassword bool   `json:"hasRecoveryPassword,omitempty"`
	FirstSync           int64  `json:"firstSync"`
	LastSync            int64  `json:"lastSync"`
	FoldersSynced       int    `json:"foldersSynced"`
	WipeStatus          int    `json:"wipeStatus"`
	AckedPolicyKey      string `json:"ackedPolicyKey,omitempty"`
	PolicyStatus        string `json:"policyStatus,omitempty"`
	PolicyUpdatedAt     int64  `json:"policyUpdatedAt,omitempty"`
}

// AdminStoreReq invokes one MailboxStore method on a remote pod.
type AdminStoreReq struct {
	Op               string                           `json:"op"`
	Maildir          string                           `json:"maildir"`
	OOF              *objectstore.OOFSettings         `json:"oof,omitempty"`
	DeviceID         string                           `json:"device_id,omitempty"`
	AccountOnly      bool                             `json:"account_only,omitempty"`
	Quota            *objectstore.QuotaLimits         `json:"quota,omitempty"`
	List             []string                         `json:"list,omitempty"`
	Grantee          string                           `json:"grantee,omitempty"`
	DelegateAcc      objectstore.DelegateAccess       `json:"delegate_access,omitempty"`
	DelegateSettings *objectstore.DelegateSettings    `json:"delegate_settings,omitempty"`
	SentCopy         *objectstore.SentCopyConfig      `json:"sent_copy,omitempty"`
	Meeting          *objectstore.MeetingConfig       `json:"meeting,omitempty"`
	SyncPolicy       *easpolicy.Policy                `json:"sync_policy,omitempty"`
	FolderID         int64                            `json:"folder_id,omitempty"`
	Username         string                           `json:"username,omitempty"`
	Rights           uint32                           `json:"rights,omitempty"`
	MemberID         int64                            `json:"member_id,omitempty"`
	Limit            int                              `json:"limit,omitempty"`
	MessageID        int64                            `json:"message_id,omitempty"`
	RawB64           string                           `json:"raw_b64,omitempty"`
	RulesToSieveReq  *ruleconv.MailboxRulesToSieveReq `json:"rules_to_sieve_req,omitempty"`
	SieveToRulesReq  *ruleconv.MailboxSieveToRulesReq `json:"sieve_to_rules_req,omitempty"`
	RestoreBundle    *objectstore.ItemRestoreBundle   `json:"restore_bundle,omitempty"`
	RestoreOpts      *objectstore.ItemRestoreOptions  `json:"restore_opts,omitempty"`
	SearchFolderID   int64                            `json:"search_folder_id,omitempty"`
	SearchFolder     *objectstore.SearchFolderInput   `json:"search_folder,omitempty"`
	QuickStepID      int64                            `json:"quick_step_id,omitempty"`
	QuickStep        *oxcfg.QuickStep                 `json:"quick_step,omitempty"`
	CategoryList     *oxcfg.List                      `json:"category_list,omitempty"`
}

// AdminStoreResp returns typed outputs for any MailboxStore method.
type AdminStoreResp struct {
	OOF              *objectstore.OOFSettings              `json:"oof,omitempty"`
	Devices          []DeviceInfo                          `json:"devices,omitempty"`
	Quota            *objectstore.QuotaLimits              `json:"quota,omitempty"`
	UsedBytes        int64                                 `json:"used_bytes,omitempty"`
	List             []string                              `json:"list,omitempty"`
	DelegateAccess   map[string]objectstore.DelegateAccess `json:"delegate_access,omitempty"`
	DelegateSettings *objectstore.DelegateSettings         `json:"delegate_settings,omitempty"`
	SentCopy         *objectstore.SentCopyConfig           `json:"sent_copy,omitempty"`
	Meeting          *objectstore.MeetingConfig            `json:"meeting,omitempty"`
	SyncPolicy       *easpolicy.Policy                     `json:"sync_policy,omitempty"`
	Folders          []objectstore.FolderInfo              `json:"folders,omitempty"`
	Perms            []objectstore.PermissionEntry         `json:"perms,omitempty"`
	HeldItems        []objectstore.HeldItem                `json:"held_items,omitempty"`
	RawB64           string                                `json:"raw_b64,omitempty"`
	OpenPGP          *objectstore.OpenPGPIdentity          `json:"openpgp,omitempty"`
	Rights           uint32                                `json:"rights,omitempty"`
	SyncMax          uint64                                `json:"sync_max,omitempty"`
	Found            bool                                  `json:"found,omitempty"`
	RulesToSieveResp *ruleconv.MailboxRulesToSieveResp     `json:"rules_to_sieve_resp,omitempty"`
	SieveToRulesResp *ruleconv.MailboxSieveToRulesResp     `json:"sieve_to_rules_resp,omitempty"`
	ConvErrCode      string                                `json:"conv_err_code,omitempty"`
	StorageAnalytics *objectstore.StoreStorageAnalytics    `json:"storage_analytics,omitempty"`
	RestoreOutcome   *objectstore.ItemRestoreOutcome       `json:"restore_outcome,omitempty"`
	ConvErrMsg       string                                `json:"conv_err_msg,omitempty"`
	SearchFolders    []objectstore.SearchFolderSummary     `json:"search_folders,omitempty"`
	SearchFolderOut  *objectstore.SearchFolderSummary      `json:"search_folder_out,omitempty"`
	QuickSteps       []oxcfg.QuickStep                     `json:"quick_steps,omitempty"`
	QuickStepOut     *oxcfg.QuickStep                      `json:"quick_step_out,omitempty"`
	CategoryList     *oxcfg.List                           `json:"category_list,omitempty"`
}

// AdminQuarantineReq inspects or mutates a user's Junk folder remotely (or
// reads raw RFC 5322 bytes for security reporting).
type AdminQuarantineReq struct {
	Op       string `json:"op"` // "list" | "release" | "delete" | "raw"
	Maildir  string `json:"maildir"`
	FolderID int64  `json:"folder_id,omitempty"`
	UID      uint32 `json:"uid,omitempty"`
}

// QuarantineItem carries Junk message summary fields across pods.
type QuarantineItem struct {
	UID          uint32    `json:"uid"`
	InternalDate time.Time `json:"internal_date"`
	Sender       string    `json:"sender"`
	Subject      string    `json:"subject"`
	Size         int64     `json:"size"`
}

// AdminQuarantineResp returns Junk quarantine messages or raw message bytes.
type AdminQuarantineResp struct {
	Items  []QuarantineItem `json:"items,omitempty"`
	RawB64 string           `json:"raw_b64,omitempty"`
}

// ArchiveImportStats summarizes remote mbox or pst import execution.
type ArchiveImportStats struct {
	Folders   int    `json:"folders,omitempty"`
	Total     int    `json:"total"`
	Copied    int    `json:"copied"`
	Skipped   int    `json:"skipped"`
	Failed    int    `json:"failed"`
	LastError string `json:"last_error,omitempty"`
}

// AdminOpsReq dispatches remote maintenance operations on the hosting pod.
type AdminOpsReq struct {
	Op          string             `json:"op"` // "provision_all"|"check"|"sweep"|"prune_eml"|"backfill"|"backfill_search"|"move_mail"|"moderation_deliver"|"sqlite_maintenance"
	Email       string             `json:"email,omitempty"`
	Maildir     string             `json:"maildir,omitempty"`
	Repair      bool               `json:"repair,omitempty"`
	Rebuild     bool               `json:"rebuild,omitempty"`
	AgeDays     int                `json:"age_days,omitempty"`
	SrcFolder   int64              `json:"src_folder,omitempty"`
	DstFolder   int64              `json:"dst_folder,omitempty"`
	UID         uint32             `json:"uid,omitempty"`
	UIDs        []uint32           `json:"uids,omitempty"`
	CopyOnly    bool               `json:"copy_only,omitempty"`
	UnreadOnly  bool               `json:"unread_only,omitempty"`
	FlaggedOnly bool               `json:"flagged_only,omitempty"`
	RawB64      string             `json:"raw_b64,omitempty"`
	From        string             `json:"from,omitempty"`
	ModID       int64              `json:"mod_id,omitempty"`
	SQLiteMaint *SQLiteMaintParams `json:"sqlite_maint,omitempty"`
}

// SQLiteMaintParams configures a remote pod SQLite integrity and WAL maintenance pass.
type SQLiteMaintParams struct {
	CheckFTS          bool   `json:"check_fts"`
	CheckContent      bool   `json:"check_content"`
	WALCheckpointMode string `json:"wal_checkpoint_mode"`
	AutoRepair        bool   `json:"auto_repair"`
	AutoRebuildFTS    bool   `json:"auto_rebuild_fts"`
	FTSOptimize       bool   `json:"fts_optimize"`
}

// SQLiteMaintFinding describes one problem recorded during a remote SQLite maintenance run.
type SQLiteMaintFinding struct {
	Maildir string `json:"maildir"`
	Kind    string `json:"kind"`
	File    string `json:"file"`
	Count   int    `json:"count"`
	Detail  string `json:"detail"`
}

// SQLiteMaintSummary aggregates a pod's SQLite maintenance pass across its targeted mailboxes.
type SQLiteMaintSummary struct {
	NodeID              int                  `json:"node_id"`
	MailboxesChecked    int                  `json:"mailboxes_checked"`
	MailboxesHealthy    int                  `json:"mailboxes_healthy"`
	MailboxesWithIssues int                  `json:"mailboxes_with_issues"`
	MailboxesBusy       int                  `json:"mailboxes_busy"`
	MailboxesRepaired   int                  `json:"mailboxes_repaired"`
	FTSChecked          int                  `json:"fts_checked"`
	FTSCorrupt          int                  `json:"fts_corrupt"`
	FTSRebuilt          int                  `json:"fts_rebuilt"`
	WALCheckpoints      int                  `json:"wal_checkpoints"`
	WALBytesBefore      int64                `json:"wal_bytes_before"`
	WALBytesAfter       int64                `json:"wal_bytes_after"`
	Findings            []SQLiteMaintFinding `json:"findings"`
	Errors              []string             `json:"errors"`
}

// CheckMailboxResult mirrors per-mailbox check/repair findings on a remote pod.
type CheckMailboxResult struct {
	Maildir  string   `json:"maildir"`
	Findings []string `json:"findings,omitempty"`
	Repaired bool     `json:"repaired,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// AdminOpsResp summarizes the outcome of a remote AdminOpsReq.
type AdminOpsResp struct {
	Checked       int                  `json:"checked,omitempty"`
	Provisioned   int                  `json:"provisioned,omitempty"`
	Skipped       int                  `json:"skipped,omitempty"`
	Removed       int                  `json:"removed,omitempty"`
	Reclaimed     int64                `json:"reclaimed,omitempty"`
	Updated       int                  `json:"updated,omitempty"`
	Moved         int                  `json:"moved,omitempty"`
	Clean         int                  `json:"clean,omitempty"`
	Issues        int                  `json:"issues,omitempty"`
	Results       []CheckMailboxResult `json:"results,omitempty"`
	ErrorMessages []string             `json:"error_messages,omitempty"`
	SQLiteMaint   *SQLiteMaintSummary  `json:"sqlite_maint,omitempty"`
}

// BackupStreamReq asks a pod to stream a tar.gz snapshot of local mailbox/public stores.
type BackupStreamReq struct {
	NodeID        int      `json:"node_id"`
	TargetMaildir string   `json:"target_maildir,omitempty"`
	IncludePublic bool     `json:"include_public,omitempty"`
	Domains       []string `json:"domains,omitempty"`
}

// BayesCollectReq asks a pod to collect spam/ham token counts across its local mailboxes.
type BayesCollectReq struct {
	NodeID int `json:"node_id"`
}

// BayesCollectResp returns raw token counts and trained mailbox count for cluster merging.
type BayesCollectResp struct {
	Model     *antispam.BayesModel `json:"model"`
	Mailboxes int                  `json:"mailboxes"`
}

// HealthProbeItem carries one daemon /healthz result reported by a pod.
type HealthProbeItem struct {
	Name       string             `json:"name"`
	URL        string             `json:"url"`
	Status     string             `json:"status"`
	DrainState string             `json:"drain_state,omitempty"`
	Reload     *health.ReloadInfo `json:"reload,omitempty"`
	LatencyMS  int64              `json:"latency_ms"`
	Version    string             `json:"version"`
	Uptime     int64              `json:"uptime"`
	Err        string             `json:"err,omitempty"`
}

// ReloadReq asks a remote pod to reload its local config.json and refresh DB settings.
type ReloadReq struct {
	Reason string `json:"reason,omitempty"`
}

// ReloadResp reports the outcome of a pod-level config reload.
type ReloadResp struct {
	NodeID             int      `json:"node_id"`
	Epoch              uint64   `json:"epoch"`
	LogLevel           string   `json:"log_level,omitempty"`
	ReadReplicaEnabled bool     `json:"read_replica_enabled"`
	ChangedSafe        []string `json:"changed_safe,omitempty"`
	RestartRequired    []string `json:"restart_required,omitempty"`
	LastReloadAt       int64    `json:"last_reload_at,omitempty"`
	LastError          string   `json:"last_error,omitempty"`
}

// HealthResp returns all local daemon health probes for one backend pod.
type HealthResp struct {
	NodeID  int               `json:"node_id"`
	Results []HealthProbeItem `json:"results,omitempty"`
}

// DrainStatusResp reports a pod's local relay spool counts during controlled drain.
type DrainStatusResp struct {
	NodeID        int `json:"node_id"`
	RelayTotal    int `json:"relay_total"`
	RelayPending  int `json:"relay_pending"`
	RelayDeferred int `json:"relay_deferred"`
}

// DrainFlushResp reports how many queued relay items were nudged for immediate retry.
type DrainFlushResp struct {
	NodeID  int `json:"node_id"`
	Flushed int `json:"flushed"`
}

// NamedMetricStream carries one local daemon's /metrics exposition payload.
type NamedMetricStream struct {
	Service string `json:"service"`
	Body    string `json:"body"`
}

// MetricsResp returns scraped local daemon Prometheus exposition payloads for one pod.
type MetricsResp struct {
	NodeID  int                 `json:"node_id"`
	Streams []NamedMetricStream `json:"streams,omitempty"`
}

// MoveCommitReq finalizes or aborts a staged mailbox move on the target pod.
type MoveCommitReq struct {
	Maildir string `json:"maildir"`
	Token   string `json:"token"`
}

// MoveCommitResp reports verified target store counts after swap.
type MoveCommitResp struct {
	Folders  int   `json:"folders"`
	Messages int64 `json:"messages"`
}

// EDiscoverySearchReq runs an eDiscovery search against a store directory on a pod.
type EDiscoverySearchReq struct {
	StorePath          string `json:"store_path"`
	Query              string `json:"query"`
	IncludeRecoverable bool   `json:"include_recoverable,omitempty"`
	IncludeVersions    bool   `json:"include_versions,omitempty"`
	Limit              int    `json:"limit,omitempty"`
}

// EDiscoverySearchResp wraps the single-store search result from a remote pod.
type EDiscoverySearchResp struct {
	Result objectstore.EDiscoveryStoreResult `json:"result"`
}

// EDiscoveryItemReq requests raw RFC 5322 bytes and state metadata for one item.
type EDiscoveryItemReq struct {
	StorePath string `json:"store_path"`
	MessageID int64  `json:"message_id"`
}

// EDiscoveryItemResp returns the base64 raw message and folder/state metadata.
type EDiscoveryItemResp struct {
	RawB64   string `json:"raw_b64"`
	FolderID int64  `json:"folder_id"`
	State    int    `json:"state"`
}

// EDiscoveryArtifactReq identifies a finished eDiscovery export ZIP by GUID.
type EDiscoveryArtifactReq struct {
	ExportGUID string `json:"export_guid"`
}

// DAGManifestReq asks a pod for the replication watermark and cid/ sizes of StorePath.
type DAGManifestReq struct {
	StorePath string `json:"store_path"`
	StoreKey  string `json:"store_key"`
}

// DAGManifestResp describes an existing or absent passive replica directory on a pod.
type DAGManifestResp struct {
	Exists    bool                             `json:"exists"`
	Watermark objectstore.ReplicationWatermark `json:"watermark"`
	CIDFiles  map[string]int64                 `json:"cid_files,omitempty"`
}

// DAGSyncResp reports the committed replica state after applying a streamed snapshot/delta.
type DAGSyncResp struct {
	OK        bool                             `json:"ok"`
	CIDAdded  int                              `json:"cid_added"`
	Watermark objectstore.ReplicationWatermark `json:"watermark"`
}

// DAGFenceReq notifies an old active pod that StoreKey was promoted at Generation elsewhere.
type DAGFenceReq struct {
	StoreKey   string `json:"store_key"`
	StorePath  string `json:"store_path"`
	Generation uint64 `json:"generation"`
	NewActive  int    `json:"new_active"`
}

// DAGPullReq requests an active pod to immediately push a sync pass to TargetNode.
type DAGPullReq struct {
	StoreKey   string `json:"store_key"`
	TargetNode int    `json:"target_node"`
	ForceSeed  bool   `json:"force_seed,omitempty"`
}

// DAGPullResp reports the final synced change number and byte volume transferred.
type DAGPullResp struct {
	SyncedCN         uint64 `json:"synced_cn"`
	BytesTransferred uint64 `json:"bytes_transferred"`
}

// ZAPScanReq asks a mailbox's host pod to run Zero-Hour Auto Purge on StorePath.
type ZAPScanReq struct {
	StorePath      string   `json:"store_path"`
	Action         string   `json:"action"`
	DryRun         bool     `json:"dry_run"`
	MessageIDs     []string `json:"message_ids,omitempty"`
	Senders        []string `json:"senders,omitempty"`
	URLs           []string `json:"urls,omitempty"`
	AttachmentSHA  []string `json:"attachment_sha256,omitempty"`
	MessageSHA256  []string `json:"message_sha256,omitempty"`
	UseClamAV      bool     `json:"use_clamav,omitempty"`
	LookbackUnix   int64    `json:"lookback_unix,omitempty"`
	IncludeDeleted bool     `json:"include_deleted,omitempty"`
}

// ZAPScanItemDTO carries one matched/remediated message back to the ZAP coordinator.
type ZAPScanItemDTO struct {
	OrigFolderID   int64  `json:"orig_folder_id"`
	OrigFolderPath string `json:"orig_folder_path"`
	MessageID      int64  `json:"message_id"`
	NewMessageID   int64  `json:"new_message_id,omitempty"`
	InternetMsgID  string `json:"internet_msg_id,omitempty"`
	Sender         string `json:"sender"`
	Subject        string `json:"subject"`
	MatchReason    string `json:"match_reason"`
	ActionTaken    string `json:"action_taken"`
	RawEMLB64      string `json:"raw_eml_b64,omitempty"`
	SizeBytes      int64  `json:"size_bytes"`
	ErrText        string `json:"err_text,omitempty"`
}

// ZAPScanResp returns per-store scan counters and matched item payloads.
type ZAPScanResp struct {
	MessagesScanned int              `json:"messages_scanned"`
	MessagesMatched int              `json:"messages_matched"`
	MessagesPurged  int              `json:"messages_purged"`
	MessagesFailed  int              `json:"messages_failed"`
	Items           []ZAPScanItemDTO `json:"items,omitempty"`
}

// ZAPRollbackReq reverses one ZAP remediation item on its mailbox host pod.
type ZAPRollbackReq struct {
	StorePath    string `json:"store_path"`
	OrigFolderID int64  `json:"orig_folder_id"`
	MessageID    int64  `json:"message_id"`
	NewMessageID int64  `json:"new_message_id,omitempty"`
	Action       string `json:"action"`
}

// ZAPRollbackResp confirms rollback outcome on the target pod.
type ZAPRollbackResp struct {
	OK bool `json:"ok"`
}
