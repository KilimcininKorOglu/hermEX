package admin

import (
	"errors"

	"hermex/internal/activesync"
	"hermex/internal/easpolicy"
	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/ruleconv"
)

// MailboxStore reads and writes a mailbox's store-root settings addressed by
// maildir. It backs the admin tabs whose data lives in the per-mailbox object
// store rather than the directory (out-of-office, ActiveSync devices). The
// concrete mailboxStore satisfies it; the server tests substitute a fake. The
// settings are exchanged as the canonical objectstore/activesync types so the
// admin UI shares one representation with webmail and the protocol handlers,
// never a second encoding of the same format.
type MailboxStore interface {
	GetOOFSettings(maildir string) (objectstore.OOFSettings, error)
	SetOOFSettings(maildir string, cfg objectstore.OOFSettings) error
	ListDevices(maildir string) ([]activesync.DeviceInfo, error)
	ResyncDevice(maildir, deviceID string) error
	DeleteDevice(maildir, deviceID string) error
	WipeDevice(maildir, deviceID string, accountOnly bool) error
	CancelDeviceWipe(maildir, deviceID string) error
	GetQuota(maildir string) (objectstore.QuotaLimits, int64, error)
	SetQuota(maildir string, q objectstore.QuotaLimits) error
	GetDelegates(maildir string) ([]string, error)
	SetDelegates(maildir string, list []string) error
	GetDelegateAccess(maildir string, grantees []string) (map[string]objectstore.DelegateAccess, error)
	SetDelegateAccess(maildir, grantee string, access objectstore.DelegateAccess) error
	GetDelegateSettings(maildir string) (objectstore.DelegateSettings, error)
	SetDelegateSettings(maildir string, cfg objectstore.DelegateSettings) error
	GetUserPhoto(maildir string) ([]byte, error)
	SetUserPhoto(maildir string, photo []byte) error
	GetSendAs(maildir string) ([]string, error)
	SetSendAs(maildir string, list []string) error
	GetSendOnBehalf(maildir string) ([]string, error)
	SetSendOnBehalf(maildir string, list []string) error
	GetSentCopyConfig(maildir string) (objectstore.SentCopyConfig, error)
	SetSentCopyConfig(maildir string, cfg objectstore.SentCopyConfig) error
	GetMeetingConfig(maildir string) (objectstore.MeetingConfig, error)
	SetMeetingConfig(maildir string, cfg objectstore.MeetingConfig) error
	GetStoreOwners(maildir string) ([]string, error)
	SetStoreOwners(maildir string, list []string) error
	GetSyncPolicy(maildir string) (easpolicy.Policy, error)
	SetSyncPolicy(maildir string, p easpolicy.Policy) error
	ListFolders(maildir string) ([]objectstore.FolderInfo, error)
	ListFolderPermissions(maildir string, folderID int64) ([]objectstore.PermissionEntry, error)
	SetFolderPermission(maildir string, folderID int64, username string, rights uint32) error
	RemoveFolderPermission(maildir string, folderID, memberID int64) error
	ListHeldItems(maildir string, limit int) ([]objectstore.HeldItem, error)
	ExportHeldItem(maildir string, messageID int64) ([]byte, error)
	GetOpenPGPIdentity(maildir string) (objectstore.OpenPGPIdentity, bool, error)
	ClearOpenPGPIdentity(maildir string) error
	ConvertRulesToSieve(maildir string, req ruleconv.MailboxRulesToSieveReq) (ruleconv.MailboxRulesToSieveResp, error)
	ConvertSieveToRules(maildir string, req ruleconv.MailboxSieveToRulesReq) (ruleconv.MailboxSieveToRulesResp, error)
	GetStorageAnalytics(maildir string) (objectstore.StoreStorageAnalytics, error)
	ImportRestoreBundle(maildir string, bundle objectstore.ItemRestoreBundle, opts objectstore.ItemRestoreOptions) (objectstore.ItemRestoreOutcome, error)
	ListSearchFolders(maildir string) ([]objectstore.SearchFolderSummary, error)
	CreateSearchFolder(maildir string, in objectstore.SearchFolderInput) (objectstore.SearchFolderSummary, error)
	UpdateSearchFolder(maildir string, fid int64, in objectstore.SearchFolderInput) (objectstore.SearchFolderSummary, error)
	DeleteSearchFolder(maildir string, fid int64) error
	ListQuickSteps(maildir string) ([]oxcfg.QuickStep, error)
	CreateQuickStep(maildir string, qs oxcfg.QuickStep) (oxcfg.QuickStep, error)
	UpdateQuickStep(maildir string, id int64, qs oxcfg.QuickStep) (oxcfg.QuickStep, error)
	DeleteQuickStep(maildir string, id int64) error
	GetCategoryList(maildir string) (oxcfg.List, bool, error)
	SetCategoryList(maildir string, l oxcfg.List) error
}

// mailboxStore is the production MailboxStore: it opens the object store at the
// given maildir for each call and closes it before returning, matching how the
// mail daemons access per-mailbox stores (SQLite WAL handles cross-process
// concurrency). It holds no state.
type mailboxStore struct{}

// NewMailboxStore returns the production MailboxStore accessing per-mailbox stores.
func NewMailboxStore() MailboxStore {
	return mailboxStore{}
}

func (mailboxStore) GetOOFSettings(maildir string) (cfg objectstore.OOFSettings, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		cfg, e = st.GetOOFSettings()
		return e
	})
	return cfg, err
}

func (mailboxStore) SetOOFSettings(maildir string, cfg objectstore.OOFSettings) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetOOFSettings(cfg) })
}

func (mailboxStore) ListDevices(maildir string) (devs []activesync.DeviceInfo, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		devs, e = activesync.Devices(st)
		return e
	})
	return devs, err
}

func (mailboxStore) ResyncDevice(maildir, deviceID string) error {
	return withExistingStore(maildir, func(st *objectstore.Store) error { return activesync.ResyncDevice(st, deviceID) })
}

func (mailboxStore) DeleteDevice(maildir, deviceID string) error {
	return withExistingStore(maildir, func(st *objectstore.Store) error { return activesync.DeleteDevice(st, deviceID) })
}

func (mailboxStore) WipeDevice(maildir, deviceID string, accountOnly bool) error {
	return withExistingStore(maildir, func(st *objectstore.Store) error { return activesync.RequestWipe(st, deviceID, accountOnly) })
}

func (mailboxStore) CancelDeviceWipe(maildir, deviceID string) error {
	return withExistingStore(maildir, func(st *objectstore.Store) error { return activesync.CancelWipe(st, deviceID) })
}

func (mailboxStore) GetQuota(maildir string) (q objectstore.QuotaLimits, used int64, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		if q, e = st.GetQuota(); e != nil {
			return e
		}
		used, e = st.MailboxSize()
		return e
	})
	return q, used, err
}

func (mailboxStore) SetQuota(maildir string, q objectstore.QuotaLimits) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetQuota(q) })
}

func (mailboxStore) GetDelegates(maildir string) (list []string, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		list, e = st.GetDelegates()
		return e
	})
	return list, err
}

func (mailboxStore) SetDelegates(maildir string, list []string) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetDelegates(list) })
}

// GetDelegateAccess reads the folder access each grantee holds on the delegate
// folders, whichever surface granted it, so the panel shows the same level
// webmail, Outlook and EWS set.
func (mailboxStore) GetDelegateAccess(maildir string, grantees []string) (map[string]objectstore.DelegateAccess, error) {
	out := make(map[string]objectstore.DelegateAccess, len(grantees))
	err := readStore(maildir, func(st *objectstore.Store) error {
		for _, g := range grantees {
			byFolder, err := st.DelegateFolderRights(g)
			if err != nil {
				return err
			}
			out[g] = objectstore.DelegateAccessOf(byFolder)
		}
		return nil
	})
	return out, err
}

// SetDelegateAccess sets one grantee's access on every delegate folder, the
// rights that open them to CalDAV, CardDAV, EWS and webmail.
func (mailboxStore) SetDelegateAccess(maildir, grantee string, access objectstore.DelegateAccess) error {
	return withStore(maildir, func(st *objectstore.Store) error {
		return st.SetDelegateFolderRights(grantee, access.Rights())
	})
}

func (mailboxStore) GetDelegateSettings(maildir string) (ds objectstore.DelegateSettings, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		ds, e = st.GetDelegateSettings()
		return e
	})
	return ds, err
}

func (mailboxStore) SetDelegateSettings(maildir string, ds objectstore.DelegateSettings) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetDelegateSettings(ds) })
}

func (mailboxStore) GetUserPhoto(maildir string) (photo []byte, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		photo, e = st.UserPhoto()
		if errors.Is(e, objectstore.ErrNotFound) {
			return nil
		}
		return e
	})
	return photo, err
}

func (mailboxStore) SetUserPhoto(maildir string, photo []byte) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetUserPhoto(photo) })
}

func (mailboxStore) GetSendAs(maildir string) (list []string, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		list, e = st.GetSendAs()
		return e
	})
	return list, err
}

func (mailboxStore) SetSendAs(maildir string, list []string) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetSendAs(list) })
}

func (mailboxStore) GetSendOnBehalf(maildir string) (list []string, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		list, e = st.GetSendOnBehalf()
		return e
	})
	return list, err
}

func (mailboxStore) SetSendOnBehalf(maildir string, list []string) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetSendOnBehalf(list) })
}

func (mailboxStore) GetSentCopyConfig(maildir string) (cfg objectstore.SentCopyConfig, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		cfg, e = st.GetSentCopyConfig()
		return e
	})
	return cfg, err
}

func (mailboxStore) SetSentCopyConfig(maildir string, cfg objectstore.SentCopyConfig) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetSentCopyConfig(cfg) })
}

func (mailboxStore) GetMeetingConfig(maildir string) (cfg objectstore.MeetingConfig, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		cfg, e = st.GetMeetingConfig()
		return e
	})
	return cfg, err
}

func (mailboxStore) SetMeetingConfig(maildir string, cfg objectstore.MeetingConfig) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetMeetingConfig(cfg) })
}

func (mailboxStore) GetStoreOwners(maildir string) (list []string, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		list, e = st.GetStoreOwners()
		return e
	})
	return list, err
}

func (mailboxStore) SetStoreOwners(maildir string, list []string) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetStoreOwners(list) })
}

func (mailboxStore) GetSyncPolicy(maildir string) (p easpolicy.Policy, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		p, e = st.GetSyncPolicy()
		return e
	})
	return p, err
}

func (mailboxStore) SetSyncPolicy(maildir string, p easpolicy.Policy) error {
	return withStore(maildir, func(st *objectstore.Store) error { return st.SetSyncPolicy(p) })
}

func (mailboxStore) ListFolders(maildir string) (list []objectstore.FolderInfo, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		list, e = st.ListFolders()
		return e
	})
	return list, err
}

func (mailboxStore) ListFolderPermissions(maildir string, folderID int64) (list []objectstore.PermissionEntry, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		list, e = st.ListPermissions(folderID)
		return e
	})
	return list, err
}

// SetFolderPermission grants or updates one member's rights on a folder. PermAdd
// upserts the member's row (replace=false leaves every other member, including the
// seeded default/anonymous free-busy rows, untouched). The rights value is a
// canonical level (mapi.Rights*), so it is persisted as the protocol layer would.
func (mailboxStore) SetFolderPermission(maildir string, folderID int64, username string, rights uint32) error {
	return withStore(maildir, func(st *objectstore.Store) error {
		return st.ModifyPermissions(folderID, false, []objectstore.PermissionChange{
			{Op: objectstore.PermAdd, Username: username, Rights: rights},
		})
	})
}

// RemoveFolderPermission drops one member's row from a folder, addressed by its wire
// member id (0=default, -1=anonymous, else the row id).
func (mailboxStore) RemoveFolderPermission(maildir string, folderID, memberID int64) error {
	return withStore(maildir, func(st *objectstore.Store) error {
		return st.ModifyPermissions(folderID, false, []objectstore.PermissionChange{
			{Op: objectstore.PermRemove, MemberID: memberID},
		})
	})
}

func (mailboxStore) ListHeldItems(maildir string, limit int) (items []objectstore.HeldItem, err error) {
	err = readStore(maildir, func(st *objectstore.Store) (e error) {
		items, e = st.ListHeldItems(limit)
		return e
	})
	return items, err
}

func (mailboxStore) ExportHeldItem(maildir string, messageID int64) (raw []byte, err error) {
	err = withExistingStore(maildir, func(st *objectstore.Store) (e error) {
		raw, e = st.ExportHeldItem(messageID)
		return e
	})
	return raw, err
}

func (mailboxStore) GetOpenPGPIdentity(maildir string) (id objectstore.OpenPGPIdentity, found bool, err error) {
	err = readStore(maildir, func(st *objectstore.Store) error {
		id, found, err = st.GetOpenPGPIdentity()
		return err
	})
	return id, found, err
}

func (mailboxStore) ClearOpenPGPIdentity(maildir string) error {
	return withExistingStore(maildir, func(st *objectstore.Store) error {
		return st.ClearOpenPGPIdentity()
	})
}

func (mailboxStore) ConvertRulesToSieve(maildir string, req ruleconv.MailboxRulesToSieveReq) (res ruleconv.MailboxRulesToSieveResp, err error) {
	err = withExistingStore(maildir, func(st *objectstore.Store) error {
		r, cerr := ruleconv.ConvertMailboxRulesToSieve(st, req)
		res = r
		return cerr
	})
	return res, err
}

func (mailboxStore) ConvertSieveToRules(maildir string, req ruleconv.MailboxSieveToRulesReq) (res ruleconv.MailboxSieveToRulesResp, err error) {
	err = withExistingStore(maildir, func(st *objectstore.Store) error {
		r, cerr := ruleconv.ConvertMailboxSieveToRules(st, req)
		res = r
		return cerr
	})
	return res, err
}

func (mailboxStore) GetStorageAnalytics(maildir string) (res objectstore.StoreStorageAnalytics, err error) {
	err = readStore(maildir, func(st *objectstore.Store) error {
		r, sErr := st.StorageAnalytics()
		res = r
		return sErr
	})
	return res, err
}

func (mailboxStore) ImportRestoreBundle(maildir string, bundle objectstore.ItemRestoreBundle, opts objectstore.ItemRestoreOptions) (res objectstore.ItemRestoreOutcome, err error) {
	err = withStore(maildir, func(st *objectstore.Store) error {
		r, iErr := st.ImportRestoreBundle(bundle, opts)
		res = r
		return iErr
	})
	return res, err
}

func (mailboxStore) ListSearchFolders(maildir string) (out []objectstore.SearchFolderSummary, err error) {
	err = readStore(maildir, func(st *objectstore.Store) error {
		items, sErr := st.ListSearchFoldersReadOnly()
		out = items
		return sErr
	})
	return out, err
}

func (mailboxStore) CreateSearchFolder(maildir string, in objectstore.SearchFolderInput) (out objectstore.SearchFolderSummary, err error) {
	err = withExistingStore(maildir, func(st *objectstore.Store) error {
		created, cErr := st.CreateSearchFolderSimple(in)
		out = created
		return cErr
	})
	return out, err
}

func (mailboxStore) UpdateSearchFolder(maildir string, fid int64, in objectstore.SearchFolderInput) (out objectstore.SearchFolderSummary, err error) {
	err = withExistingStore(maildir, func(st *objectstore.Store) error {
		updated, uErr := st.UpdateSearchFolderSimple(fid, in)
		out = updated
		return uErr
	})
	return out, err
}

func (mailboxStore) DeleteSearchFolder(maildir string, fid int64) error {
	return withExistingStore(maildir, func(st *objectstore.Store) error {
		return st.DeleteSearchFolderByID(fid)
	})
}

func (mailboxStore) ListQuickSteps(maildir string) (out []oxcfg.QuickStep, err error) {
	err = readStore(maildir, func(st *objectstore.Store) error {
		items, qErr := st.ListQuickStepsReadOnly()
		out = items
		return qErr
	})
	return out, err
}

func (mailboxStore) CreateQuickStep(maildir string, qs oxcfg.QuickStep) (out oxcfg.QuickStep, err error) {
	err = withExistingStore(maildir, func(st *objectstore.Store) error {
		created, cErr := st.CreateQuickStep(qs, st.ResolveFolderSlug)
		out = created
		return cErr
	})
	return out, err
}

func (mailboxStore) UpdateQuickStep(maildir string, id int64, qs oxcfg.QuickStep) (out oxcfg.QuickStep, err error) {
	err = withExistingStore(maildir, func(st *objectstore.Store) error {
		updated, uErr := st.UpdateQuickStep(id, qs, st.ResolveFolderSlug)
		out = updated
		return uErr
	})
	return out, err
}

func (mailboxStore) DeleteQuickStep(maildir string, id int64) error {
	return withExistingStore(maildir, func(st *objectstore.Store) error {
		return st.DeleteQuickStep(id)
	})
}

func (mailboxStore) GetCategoryList(maildir string) (out oxcfg.List, found bool, err error) {
	err = readStore(maildir, func(st *objectstore.Store) error {
		l, ok, cErr := st.GetCategoryList()
		out, found = l, ok
		return cErr
	})
	return out, found, err
}

func (mailboxStore) SetCategoryList(maildir string, l oxcfg.List) error {
	return withExistingStore(maildir, func(st *objectstore.Store) error {
		norm, err := objectstore.ValidateAndNormalizeCategoryList(l)
		if err != nil {
			return err
		}
		return st.SetCategoryList(norm)
	})
}

// readStore runs fn against the existing store at maildir. A mailbox that was
// never provisioned holds no settings, so fn does not run and the caller keeps
// its zero values; the store is never created by a read.
func readStore(maildir string, fn func(*objectstore.Store) error) error {
	err := withExistingStore(maildir, fn)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil
	}
	return err
}

// withExistingStore runs fn against the existing store at maildir and answers
// objectstore.ErrNotProvisioned for a mailbox that was never provisioned. A device
// action uses it: an unprovisioned mailbox has no device to act on.
func withExistingStore(maildir string, fn func(*objectstore.Store) error) error {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return err
	}
	err = fn(st)
	if cerr := st.Close(); err == nil {
		err = cerr
	}
	return err
}

// withStore runs a settings write against the existing store at maildir. A
// mailbox is made when its account is created, so a missing one answers
// objectstore.ErrNotProvisioned instead of being replaced by an empty mailbox.
func withStore(maildir string, fn func(*objectstore.Store) error) error {
	return withExistingStore(maildir, fn)
}
