package admin

import (
	"context"
	"encoding/base64"
	"strings"

	"hermex/internal/activesync"
	"hermex/internal/easpolicy"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/podbridge"
	"hermex/internal/ruleconv"
)

type homeserverByMaildirLister interface {
	HomeserverForMaildir(maildir string) (int, bool, error)
}

// ClusterMailboxStore routes MailboxStore calls locally when the owning mailbox
// belongs to this pod and over signed podbridge RPC when it belongs to another pod.
type ClusterMailboxStore struct {
	local  MailboxStore
	bridge *podbridge.Client
	dir    Directory
}

// NewClusterMailboxStore wraps local with cross-pod routing via bridge and dir.
func NewClusterMailboxStore(local MailboxStore, bridge *podbridge.Client, dir Directory) MailboxStore {
	if bridge == nil {
		return local
	}
	return &ClusterMailboxStore{local: local, bridge: bridge, dir: dir}
}

func resolveRemoteMaildirNode(dir Directory, bridge *podbridge.Client, maildir string) (int, bool) {
	if bridge == nil || strings.TrimSpace(maildir) == "" || dir == nil {
		return 0, false
	}
	if lister, ok := dir.(homeserverByMaildirLister); ok {
		hs, found, err := lister.HomeserverForMaildir(maildir)
		if err == nil && found {
			return hs, !bridge.IsLocalNode(hs)
		}
	}
	hs, ok := resolveRemoteMaildirFromUsers(dir, maildir)
	if !ok {
		return 0, false
	}
	return hs, !bridge.IsLocalNode(hs)
}

func resolveRemoteMaildirFromUsers(dir Directory, maildir string) (int, bool) {
	users, err := dir.ListUsers()
	if err != nil {
		return 0, false
	}
	for _, u := range users {
		detail, found, uErr := dir.GetUser(u.Username)
		if uErr == nil && found && (detail.Maildir == maildir || detail.ArchiveMaildir == maildir) {
			return detail.Homeserver, true
		}
	}
	return 0, false
}

func (c *ClusterMailboxStore) remoteCall(maildir string, req podbridge.AdminStoreReq) (podbridge.AdminStoreResp, bool, error) {
	nodeID, remote := resolveRemoteMaildirNode(c.dir, c.bridge, maildir)
	if !remote {
		return podbridge.AdminStoreResp{}, false, nil
	}
	req.Maildir = maildir
	resp, err := c.bridge.AdminStore(context.Background(), nodeID, req)
	return resp, true, err
}

func (c *ClusterMailboxStore) remoteMutate(maildir string, req podbridge.AdminStoreReq) (bool, error) {
	_, remote, err := c.remoteCall(maildir, req)
	return remote, err
}

// GetOOFSettings reads out-of-office configuration from local or remote storage.
func (c *ClusterMailboxStore) GetOOFSettings(maildir string) (objectstore.OOFSettings, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_oof"}); remote {
		if err != nil || resp.OOF == nil {
			return objectstore.OOFSettings{}, err
		}
		return *resp.OOF, nil
	}
	return c.local.GetOOFSettings(maildir)
}

// SetOOFSettings updates out-of-office configuration on local or remote storage.
func (c *ClusterMailboxStore) SetOOFSettings(maildir string, cfg objectstore.OOFSettings) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_oof", OOF: &cfg}); remote {
		return err
	}
	return c.local.SetOOFSettings(maildir, cfg)
}

func mapPodDevices(in []podbridge.DeviceInfo) []activesync.DeviceInfo {
	out := make([]activesync.DeviceInfo, len(in))
	for i, d := range in {
		out[i] = activesync.DeviceInfo{
			DeviceID: d.DeviceID, DeviceUser: d.DeviceUser, DeviceType: d.DeviceType,
			UserAgent: d.UserAgent, ASVersion: d.ASVersion, Model: d.Model, IMEI: d.IMEI,
			FriendlyName: d.FriendlyName, OS: d.OS, OSLanguage: d.OSLanguage,
			PhoneNumber: d.PhoneNumber, EnableOutboundSMS: d.EnableOutboundSMS,
			MobileOperator: d.MobileOperator, HasRecoveryPassword: d.HasRecoveryPassword,
			FirstSync: d.FirstSync, LastSync: d.LastSync, FoldersSynced: d.FoldersSynced, WipeStatus: d.WipeStatus,
			AckedPolicyKey: d.AckedPolicyKey, PolicyStatus: d.PolicyStatus, PolicyUpdatedAt: d.PolicyUpdatedAt,
		}
	}
	return out
}

// ListDevices lists ActiveSync mobile devices for a mailbox on its owning pod.
func (c *ClusterMailboxStore) ListDevices(maildir string) ([]activesync.DeviceInfo, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "list_devices"}); remote {
		if err != nil {
			return nil, err
		}
		return mapPodDevices(resp.Devices), nil
	}
	return c.local.ListDevices(maildir)
}

// ResyncDevice resets sync state for a mobile device on its owning pod.
func (c *ClusterMailboxStore) ResyncDevice(maildir, deviceID string) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "resync_device", DeviceID: deviceID}); remote {
		return err
	}
	return c.local.ResyncDevice(maildir, deviceID)
}

// DeleteDevice removes a mobile device entry on its owning pod.
func (c *ClusterMailboxStore) DeleteDevice(maildir, deviceID string) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "delete_device", DeviceID: deviceID}); remote {
		return err
	}
	return c.local.DeleteDevice(maildir, deviceID)
}

// WipeDevice triggers remote device wipe state on its owning pod.
func (c *ClusterMailboxStore) WipeDevice(maildir, deviceID string, accountOnly bool) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "wipe_device", DeviceID: deviceID, AccountOnly: accountOnly}); remote {
		return err
	}
	return c.local.WipeDevice(maildir, deviceID, accountOnly)
}

// CancelDeviceWipe clears a pending device wipe on its owning pod.
func (c *ClusterMailboxStore) CancelDeviceWipe(maildir, deviceID string) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "cancel_device_wipe", DeviceID: deviceID}); remote {
		return err
	}
	return c.local.CancelDeviceWipe(maildir, deviceID)
}

// GetQuota returns quota limits and current usage from the owning pod.
func (c *ClusterMailboxStore) GetQuota(maildir string) (objectstore.QuotaLimits, int64, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_quota"}); remote {
		if err != nil || resp.Quota == nil {
			return objectstore.QuotaLimits{}, resp.UsedBytes, err
		}
		return *resp.Quota, resp.UsedBytes, nil
	}
	return c.local.GetQuota(maildir)
}

// SetQuota updates mailbox quota limits on the owning pod.
func (c *ClusterMailboxStore) SetQuota(maildir string, q objectstore.QuotaLimits) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_quota", Quota: &q}); remote {
		return err
	}
	return c.local.SetQuota(maildir, q)
}

// GetDelegates reads delegate addresses from the owning pod.
func (c *ClusterMailboxStore) GetDelegates(maildir string) ([]string, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_delegates"}); remote {
		return resp.List, err
	}
	return c.local.GetDelegates(maildir)
}

// SetDelegates persists delegate addresses on the owning pod.
func (c *ClusterMailboxStore) SetDelegates(maildir string, list []string) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_delegates", List: list}); remote {
		return err
	}
	return c.local.SetDelegates(maildir, list)
}

// GetDelegateAccess reads per-grantee folder access on the owning pod.
func (c *ClusterMailboxStore) GetDelegateAccess(maildir string, grantees []string) (map[string]objectstore.DelegateAccess, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_delegate_access", List: grantees}); remote {
		if err != nil {
			return nil, err
		}
		if resp.DelegateAccess == nil {
			return map[string]objectstore.DelegateAccess{}, nil
		}
		return resp.DelegateAccess, nil
	}
	return c.local.GetDelegateAccess(maildir, grantees)
}

// SetDelegateAccess updates one grantee's folder access on the owning pod.
func (c *ClusterMailboxStore) SetDelegateAccess(maildir, grantee string, access objectstore.DelegateAccess) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_delegate_access", Grantee: grantee, DelegateAcc: access}); remote {
		return err
	}
	return c.local.SetDelegateAccess(maildir, grantee, access)
}

// GetDelegateSettings reads delegate routing and per-delegate flags from the owning pod.
func (c *ClusterMailboxStore) GetDelegateSettings(maildir string) (objectstore.DelegateSettings, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_delegate_settings"}); remote {
		if err != nil || resp.DelegateSettings == nil {
			return objectstore.DelegateSettings{DeliverMeetingRequests: objectstore.DeliverDelegatesAndMe, Flags: map[string]objectstore.DelegateFlags{}}, err
		}
		return *resp.DelegateSettings, nil
	}
	return c.local.GetDelegateSettings(maildir)
}

// SetDelegateSettings persists delegate routing and per-delegate flags on the owning pod.
func (c *ClusterMailboxStore) SetDelegateSettings(maildir string, cfg objectstore.DelegateSettings) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_delegate_settings", DelegateSettings: &cfg}); remote {
		return err
	}
	return c.local.SetDelegateSettings(maildir, cfg)
}

// GetUserPhoto reads the portrait bytes from the owning pod.
func (c *ClusterMailboxStore) GetUserPhoto(maildir string) ([]byte, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_user_photo"}); remote {
		if err != nil || resp.RawB64 == "" {
			return nil, err
		}
		return base64.StdEncoding.DecodeString(resp.RawB64)
	}
	return c.local.GetUserPhoto(maildir)
}

// SetUserPhoto updates or clears the portrait bytes on the owning pod.
func (c *ClusterMailboxStore) SetUserPhoto(maildir string, photo []byte) error {
	var b64 string
	if len(photo) > 0 {
		b64 = base64.StdEncoding.EncodeToString(photo)
	}
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_user_photo", RawB64: b64}); remote {
		return err
	}
	return c.local.SetUserPhoto(maildir, photo)
}

// GetSendAs reads send-as grants from the owning pod.
func (c *ClusterMailboxStore) GetSendAs(maildir string) ([]string, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_send_as"}); remote {
		return resp.List, err
	}
	return c.local.GetSendAs(maildir)
}

// SetSendAs writes send-as grants on the owning pod.
func (c *ClusterMailboxStore) SetSendAs(maildir string, list []string) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_send_as", List: list}); remote {
		return err
	}
	return c.local.SetSendAs(maildir, list)
}

// GetSendOnBehalf reads send-on-behalf grants from the owning pod.
func (c *ClusterMailboxStore) GetSendOnBehalf(maildir string) ([]string, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_send_on_behalf"}); remote {
		return resp.List, err
	}
	return c.local.GetSendOnBehalf(maildir)
}

// SetSendOnBehalf writes send-on-behalf grants on the owning pod.
func (c *ClusterMailboxStore) SetSendOnBehalf(maildir string, list []string) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_send_on_behalf", List: list}); remote {
		return err
	}
	return c.local.SetSendOnBehalf(maildir, list)
}

// GetSentCopyConfig reads sent-copy policy from the owning pod.
func (c *ClusterMailboxStore) GetSentCopyConfig(maildir string) (objectstore.SentCopyConfig, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_sent_copy"}); remote {
		if err != nil || resp.SentCopy == nil {
			return objectstore.SentCopyConfig{}, err
		}
		return *resp.SentCopy, nil
	}
	return c.local.GetSentCopyConfig(maildir)
}

// SetSentCopyConfig updates sent-copy policy on the owning pod.
func (c *ClusterMailboxStore) SetSentCopyConfig(maildir string, cfg objectstore.SentCopyConfig) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_sent_copy", SentCopy: &cfg}); remote {
		return err
	}
	return c.local.SetSentCopyConfig(maildir, cfg)
}

// GetMeetingConfig reads automated meeting processing config from the owning pod.
func (c *ClusterMailboxStore) GetMeetingConfig(maildir string) (objectstore.MeetingConfig, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_meeting"}); remote {
		if err != nil || resp.Meeting == nil {
			return objectstore.MeetingConfig{}, err
		}
		return *resp.Meeting, nil
	}
	return c.local.GetMeetingConfig(maildir)
}

// SetMeetingConfig updates automated meeting processing config on the owning pod.
func (c *ClusterMailboxStore) SetMeetingConfig(maildir string, cfg objectstore.MeetingConfig) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_meeting", Meeting: &cfg}); remote {
		return err
	}
	return c.local.SetMeetingConfig(maildir, cfg)
}

// GetStoreOwners reads shared mailbox owners from the owning pod.
func (c *ClusterMailboxStore) GetStoreOwners(maildir string) ([]string, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_store_owners"}); remote {
		return resp.List, err
	}
	return c.local.GetStoreOwners(maildir)
}

// SetStoreOwners updates shared mailbox owners on the owning pod.
func (c *ClusterMailboxStore) SetStoreOwners(maildir string, list []string) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_store_owners", List: list}); remote {
		return err
	}
	return c.local.SetStoreOwners(maildir, list)
}

// GetSyncPolicy reads ActiveSync policy override from the owning pod.
func (c *ClusterMailboxStore) GetSyncPolicy(maildir string) (easpolicy.Policy, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_sync_policy"}); remote {
		if err != nil || resp.SyncPolicy == nil {
			return easpolicy.Policy{}, err
		}
		return *resp.SyncPolicy, nil
	}
	return c.local.GetSyncPolicy(maildir)
}

// SetSyncPolicy updates ActiveSync policy override on the owning pod.
func (c *ClusterMailboxStore) SetSyncPolicy(maildir string, p easpolicy.Policy) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_sync_policy", SyncPolicy: &p}); remote {
		return err
	}
	return c.local.SetSyncPolicy(maildir, p)
}

// ListFolders lists mailbox folders on the owning pod.
func (c *ClusterMailboxStore) ListFolders(maildir string) ([]objectstore.FolderInfo, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "list_folders"}); remote {
		return resp.Folders, err
	}
	return c.local.ListFolders(maildir)
}

// ListFolderPermissions lists folder permissions on the owning pod.
func (c *ClusterMailboxStore) ListFolderPermissions(maildir string, folderID int64) ([]objectstore.PermissionEntry, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "list_folder_perms", FolderID: folderID}); remote {
		return resp.Perms, err
	}
	return c.local.ListFolderPermissions(maildir, folderID)
}

// SetFolderPermission updates a folder permission entry on the owning pod.
func (c *ClusterMailboxStore) SetFolderPermission(maildir string, folderID int64, username string, rights uint32) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "set_folder_perm", FolderID: folderID, Username: username, Rights: rights}); remote {
		return err
	}
	return c.local.SetFolderPermission(maildir, folderID, username, rights)
}

// RemoveFolderPermission deletes a folder permission member on the owning pod.
func (c *ClusterMailboxStore) RemoveFolderPermission(maildir string, folderID, memberID int64) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "remove_folder_perm", FolderID: folderID, MemberID: memberID}); remote {
		return err
	}
	return c.local.RemoveFolderPermission(maildir, folderID, memberID)
}

// ListHeldItems lists litigation-held items from the owning pod.
func (c *ClusterMailboxStore) ListHeldItems(maildir string, limit int) ([]objectstore.HeldItem, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "list_held", Limit: limit}); remote {
		return resp.HeldItems, err
	}
	return c.local.ListHeldItems(maildir, limit)
}

// ExportHeldItem exports raw bytes of a held message from the owning pod.
func (c *ClusterMailboxStore) ExportHeldItem(maildir string, messageID int64) ([]byte, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "export_held", MessageID: messageID}); remote {
		if err != nil {
			return nil, err
		}
		return base64.StdEncoding.DecodeString(resp.RawB64)
	}
	return c.local.ExportHeldItem(maildir, messageID)
}

// GetOpenPGPIdentity fetches stored OpenPGP metadata from the owning pod.
func (c *ClusterMailboxStore) GetOpenPGPIdentity(maildir string) (objectstore.OpenPGPIdentity, bool, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_openpgp"}); remote {
		if err != nil || !resp.Found || resp.OpenPGP == nil {
			return objectstore.OpenPGPIdentity{}, false, err
		}
		return *resp.OpenPGP, true, nil
	}
	return c.local.GetOpenPGPIdentity(maildir)
}

// ClearOpenPGPIdentity deletes stored OpenPGP keys on the owning pod.
func (c *ClusterMailboxStore) ClearOpenPGPIdentity(maildir string) error {
	if remote, err := c.remoteMutate(maildir, podbridge.AdminStoreReq{Op: "clear_openpgp"}); remote {
		return err
	}
	return c.local.ClearOpenPGPIdentity(maildir)
}

// ConvertRulesToSieve converts the owning pod's Inbox Rules to a Sieve script.
func (c *ClusterMailboxStore) ConvertRulesToSieve(maildir string, req ruleconv.MailboxRulesToSieveReq) (ruleconv.MailboxRulesToSieveResp, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "convert_rules_to_sieve", RulesToSieveReq: &req}); remote {
		if err != nil {
			return ruleconv.MailboxRulesToSieveResp{}, err
		}
		var out ruleconv.MailboxRulesToSieveResp
		if resp.RulesToSieveResp != nil {
			out = *resp.RulesToSieveResp
		}
		if resp.ConvErrCode != "" {
			return out, ruleconv.ErrorFromCode(resp.ConvErrCode, resp.ConvErrMsg)
		}
		return out, nil
	}
	return c.local.ConvertRulesToSieve(maildir, req)
}

// ConvertSieveToRules converts a Sieve script to Exchange Inbox Rules on the owning pod.
func (c *ClusterMailboxStore) ConvertSieveToRules(maildir string, req ruleconv.MailboxSieveToRulesReq) (ruleconv.MailboxSieveToRulesResp, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "convert_sieve_to_rules", SieveToRulesReq: &req}); remote {
		if err != nil {
			return ruleconv.MailboxSieveToRulesResp{}, err
		}
		var out ruleconv.MailboxSieveToRulesResp
		if resp.SieveToRulesResp != nil {
			out = *resp.SieveToRulesResp
		}
		if resp.ConvErrCode != "" {
			return out, ruleconv.ErrorFromCode(resp.ConvErrCode, resp.ConvErrMsg)
		}
		return out, nil
	}
	return c.local.ConvertSieveToRules(maildir, req)
}

// GetStorageAnalytics reads storage usage and attachment breakdown from the owning pod.
func (c *ClusterMailboxStore) GetStorageAnalytics(maildir string) (objectstore.StoreStorageAnalytics, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "storage_analytics"}); remote {
		if err != nil || resp.StorageAnalytics == nil {
			return objectstore.StoreStorageAnalytics{}, err
		}
		return *resp.StorageAnalytics, nil
	}
	return c.local.GetStorageAnalytics(maildir)
}

// ImportRestoreBundle imports an item or folder restore bundle onto the target mailbox's owning pod.
func (c *ClusterMailboxStore) ImportRestoreBundle(maildir string, bundle objectstore.ItemRestoreBundle, opts objectstore.ItemRestoreOptions) (objectstore.ItemRestoreOutcome, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{
		Op:            "import_restore_bundle",
		RestoreBundle: &bundle,
		RestoreOpts:   &opts,
	}); remote {
		if err != nil || resp.RestoreOutcome == nil {
			return objectstore.ItemRestoreOutcome{}, err
		}
		return *resp.RestoreOutcome, nil
	}
	return c.local.ImportRestoreBundle(maildir, bundle, opts)
}

func mapStoreErrCode(code string) error {
	switch code {
	case "not_found":
		return objectstore.ErrNotFound
	case "conflict":
		return objectstore.ErrFolderExists
	case "not_search_folder":
		return objectstore.ErrNotSearchFolder
	case "invalid_input":
		return objectstore.ErrInvalidInput
	case "not_provisioned":
		return objectstore.ErrNotProvisioned
	default:
		return nil
	}
}

// ListSearchFolders lists search folders for a mailbox on its owning pod.
func (c *ClusterMailboxStore) ListSearchFolders(maildir string) ([]objectstore.SearchFolderSummary, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "list_search_folders"}); remote {
		if err != nil {
			return nil, err
		}
		return resp.SearchFolders, nil
	}
	return c.local.ListSearchFolders(maildir)
}

// CreateSearchFolder creates a search folder on the owning pod.
func (c *ClusterMailboxStore) CreateSearchFolder(maildir string, in objectstore.SearchFolderInput) (objectstore.SearchFolderSummary, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "create_search_folder", SearchFolder: &in}); remote {
		if err != nil {
			return objectstore.SearchFolderSummary{}, err
		}
		if mErr := mapStoreErrCode(resp.ConvErrCode); mErr != nil {
			return objectstore.SearchFolderSummary{}, mErr
		}
		if resp.SearchFolderOut == nil {
			return objectstore.SearchFolderSummary{}, nil
		}
		return *resp.SearchFolderOut, nil
	}
	return c.local.CreateSearchFolder(maildir, in)
}

// UpdateSearchFolder updates a search folder on the owning pod.
func (c *ClusterMailboxStore) UpdateSearchFolder(maildir string, fid int64, in objectstore.SearchFolderInput) (objectstore.SearchFolderSummary, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "update_search_folder", SearchFolderID: fid, SearchFolder: &in}); remote {
		if err != nil {
			return objectstore.SearchFolderSummary{}, err
		}
		if mErr := mapStoreErrCode(resp.ConvErrCode); mErr != nil {
			return objectstore.SearchFolderSummary{}, mErr
		}
		if resp.SearchFolderOut == nil {
			return objectstore.SearchFolderSummary{}, nil
		}
		return *resp.SearchFolderOut, nil
	}
	return c.local.UpdateSearchFolder(maildir, fid, in)
}

// DeleteSearchFolder removes a search folder on the owning pod.
func (c *ClusterMailboxStore) DeleteSearchFolder(maildir string, fid int64) error {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "delete_search_folder", SearchFolderID: fid}); remote {
		if err != nil {
			return err
		}
		return mapStoreErrCode(resp.ConvErrCode)
	}
	return c.local.DeleteSearchFolder(maildir, fid)
}

// ListQuickSteps lists Quick Steps for a mailbox on its owning pod.
func (c *ClusterMailboxStore) ListQuickSteps(maildir string) ([]oxcfg.QuickStep, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "list_quick_steps"}); remote {
		if err != nil {
			return nil, err
		}
		return resp.QuickSteps, nil
	}
	return c.local.ListQuickSteps(maildir)
}

// CreateQuickStep creates a Quick Step on the owning pod.
func (c *ClusterMailboxStore) CreateQuickStep(maildir string, qs oxcfg.QuickStep) (oxcfg.QuickStep, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "create_quick_step", QuickStep: &qs}); remote {
		if err != nil {
			return oxcfg.QuickStep{}, err
		}
		if mErr := mapStoreErrCode(resp.ConvErrCode); mErr != nil {
			return oxcfg.QuickStep{}, mErr
		}
		if resp.QuickStepOut == nil {
			return oxcfg.QuickStep{}, nil
		}
		return *resp.QuickStepOut, nil
	}
	return c.local.CreateQuickStep(maildir, qs)
}

// UpdateQuickStep updates a Quick Step on the owning pod.
func (c *ClusterMailboxStore) UpdateQuickStep(maildir string, id int64, qs oxcfg.QuickStep) (oxcfg.QuickStep, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "update_quick_step", QuickStepID: id, QuickStep: &qs}); remote {
		if err != nil {
			return oxcfg.QuickStep{}, err
		}
		if mErr := mapStoreErrCode(resp.ConvErrCode); mErr != nil {
			return oxcfg.QuickStep{}, mErr
		}
		if resp.QuickStepOut == nil {
			return oxcfg.QuickStep{}, nil
		}
		return *resp.QuickStepOut, nil
	}
	return c.local.UpdateQuickStep(maildir, id, qs)
}

// DeleteQuickStep deletes a Quick Step on the owning pod.
func (c *ClusterMailboxStore) DeleteQuickStep(maildir string, id int64) error {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "delete_quick_step", QuickStepID: id}); remote {
		if err != nil {
			return err
		}
		return mapStoreErrCode(resp.ConvErrCode)
	}
	return c.local.DeleteQuickStep(maildir, id)
}

// GetCategoryList reads the master category list from the owning pod.
func (c *ClusterMailboxStore) GetCategoryList(maildir string) (oxcfg.List, bool, error) {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "get_category_list"}); remote {
		if err != nil {
			return oxcfg.List{}, false, err
		}
		if resp.CategoryList == nil {
			return oxcfg.List{}, false, nil
		}
		return *resp.CategoryList, resp.Found, nil
	}
	return c.local.GetCategoryList(maildir)
}

// SetCategoryList replaces the master category list on the owning pod.
func (c *ClusterMailboxStore) SetCategoryList(maildir string, l oxcfg.List) error {
	if resp, remote, err := c.remoteCall(maildir, podbridge.AdminStoreReq{Op: "set_category_list", CategoryList: &l}); remote {
		if err != nil {
			return err
		}
		return mapStoreErrCode(resp.ConvErrCode)
	}
	return c.local.SetCategoryList(maildir, l)
}
