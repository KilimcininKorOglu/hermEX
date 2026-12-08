package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/objectstore"
)

// ArchiveStatus summarizes a user's In-Place Online Archive configuration and live usage.
type ArchiveStatus struct {
	Username     string `json:"username"`
	Enabled      bool   `json:"enabled"`
	Provisioned  bool   `json:"provisioned"`
	GUID         string `json:"guid"`
	Maildir      string `json:"maildir"`
	DisplayName  string `json:"display_name"`
	QuotaKB      int64  `json:"quota_kb"`
	UsedBytes    int64  `json:"used_bytes"`
	MessageCount int64  `json:"message_count"`
}

func defaultArchiveDisplayName(username string) string {
	return "Online Archive - " + strings.ToLower(strings.TrimSpace(username))
}

func normalizeArchiveDisplayName(name, username string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if containsControlBreak(trimmed) || len(trimmed) > 255 {
		return "", errors.New("directory: archive display name must be <= 255 bytes without control characters")
	}
	if trimmed == "" {
		return defaultArchiveDisplayName(username), nil
	}
	return trimmed, nil
}

// EnableUserArchive enables and provisions the user's secondary Online Archive
// mailbox. If a previously disabled archive exists on disk, it re-enables and
// rebinds to that existing archive_guid and archive_maildir.
func (d *SQLDirectory) EnableUserArchive(username, archiveMaildir, displayName string, quotaKB *int64) (ArchiveStatus, error) {
	u, found, err := d.GetUser(username)
	if err != nil {
		return ArchiveStatus{}, err
	}
	if !found {
		return ArchiveStatus{}, fmt.Errorf("directory: user %q not found", username)
	}
	if u.Maildir == "" {
		return ArchiveStatus{}, errors.New("directory: user has no primary mailbox")
	}
	name, quota, guid, targetDir, err := resolveArchiveEnableParams(u, archiveMaildir, displayName, quotaKB)
	if err != nil {
		return ArchiveStatus{}, err
	}
	if err := d.provisionForNode(u.Homeserver, targetDir); err != nil {
		return ArchiveStatus{}, err
	}
	if _, err := d.db.Exec(
		`UPDATE users
		    SET archive_enabled = 1, archive_guid = ?, archive_maildir = ?, archive_name = ?, archive_quota_kb = ?
		  WHERE username = ?`,
		guid, targetDir, name, quota, u.Username); err != nil {
		return ArchiveStatus{}, err
	}
	status, _, err := d.GetUserArchiveStatus(u.Username)
	return status, err
}

func resolveArchiveEnableParams(u UserDetail, archiveMaildir, displayName string, quotaKB *int64) (name string, quota int64, guid, targetDir string, err error) {
	name, err = normalizeArchiveDisplayName(displayName, u.Username)
	if err != nil {
		return "", 0, "", "", err
	}
	quota = u.ArchiveQuotaKB
	if quota <= 0 {
		quota = DefaultArchiveQuotaKB
	}
	if quotaKB != nil {
		if *quotaKB < 0 {
			return "", 0, "", "", errors.New("directory: archive_quota_kb cannot be negative")
		}
		quota = *quotaKB
	}
	guid = u.ArchiveGUID
	if guid == "" {
		rawUUID, uErr := newOABUUID()
		if uErr != nil {
			return "", 0, "", "", uErr
		}
		guid = strings.ToUpper(rawUUID)
	}
	targetDir = u.ArchiveMaildir
	if targetDir == "" {
		targetDir = strings.TrimSpace(archiveMaildir)
	}
	if targetDir == "" {
		return "", 0, "", "", errors.New("directory: archive_maildir path is required")
	}
	return name, quota, guid, targetDir, nil
}

// DisableUserArchive soft-disables the user's Online Archive while preserving its
// data on disk for future re-enablement or compliance inspection.
func (d *SQLDirectory) DisableUserArchive(username string) (bool, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	res, err := d.db.Exec(`UPDATE users SET archive_enabled = 0 WHERE username = ?`, username)
	if err != nil {
		return false, err
	}
	return d.updateFound(res, userExistsQuery, username)
}

// UpdateUserArchive updates the Online Archive display name and/or quota limit.
func (d *SQLDirectory) UpdateUserArchive(username, displayName string, quotaKB *int64) (bool, error) {
	u, found, err := d.GetUser(username)
	if err != nil || !found {
		return false, err
	}
	name := u.ArchiveName
	if strings.TrimSpace(displayName) != "" {
		var nErr error
		name, nErr = normalizeArchiveDisplayName(displayName, u.Username)
		if nErr != nil {
			return false, nErr
		}
	}
	quota := u.ArchiveQuotaKB
	if quotaKB != nil {
		if *quotaKB < 0 {
			return false, errors.New("directory: archive_quota_kb cannot be negative")
		}
		quota = *quotaKB
	}
	_, err = d.db.Exec(`UPDATE users SET archive_name = ?, archive_quota_kb = ? WHERE username = ?`,
		name, quota, u.Username)
	return err == nil, err
}

// PurgeUserArchive permanently deletes the user's Online Archive store from disk
// and clears its metadata. It refuses with ErrLitigationHoldActive if protected.
func (d *SQLDirectory) PurgeUserArchive(username string) (bool, error) {
	u, found, err := d.GetUser(username)
	if err != nil || !found {
		return false, err
	}
	held, err := d.IsMailboxUnderLitigationHold(u.Username, time.Now())
	if err != nil {
		return false, err
	}
	if held {
		return false, fmt.Errorf("%w: cannot purge online archive for %s", ErrLitigationHoldActive, u.Username)
	}
	if u.ArchiveMaildir != "" {
		if err := d.removeMaildirForNode(u.Homeserver, u.ArchiveMaildir); err != nil {
			return false, err
		}
	}
	_, err = d.db.Exec(
		`UPDATE users SET archive_enabled = 0, archive_guid = '', archive_maildir = '', archive_name = '' WHERE username = ?`,
		u.Username)
	return err == nil, err
}

// GetArchiveInfo implements ArchiveResolver: resolves the user's Online Archive
// configuration by primary username (or alias/altname when needed by protocols).
func (d *SQLDirectory) GetArchiveInfo(user string) (ArchiveInfo, bool, error) {
	addr := strings.ToLower(strings.TrimSpace(user))
	var info ArchiveInfo
	var enabled int
	err := d.db.QueryRow(
		`SELECT u.username, u.archive_enabled, u.archive_guid, u.archive_maildir,
		        u.archive_name, u.archive_quota_kb, u.homeserver
		   FROM users u
		  WHERE u.username = ?`, addr).
		Scan(&info.Username, &enabled, &info.GUID, &info.Maildir, &info.DisplayName, &info.QuotaKB, &info.Homeserver)
	if errors.Is(err, sql.ErrNoRows) {
		return ArchiveInfo{}, false, nil
	}
	if err != nil {
		return ArchiveInfo{}, false, err
	}
	info.Enabled = enabled != 0
	if info.DisplayName == "" {
		info.DisplayName = defaultArchiveDisplayName(info.Username)
	}
	return info, true, nil
}

// ResolveArchiveByGUID implements ArchiveResolver: looks up an enabled Online
// Archive by its assigned archive GUID.
func (d *SQLDirectory) ResolveArchiveByGUID(guid string) (ArchiveInfo, bool, error) {
	clean := strings.ToUpper(strings.TrimSpace(guid))
	if clean == "" {
		return ArchiveInfo{}, false, nil
	}
	var info ArchiveInfo
	var enabled int
	err := d.db.QueryRow(
		`SELECT username, archive_enabled, archive_guid, archive_maildir,
		        archive_name, archive_quota_kb, homeserver
		   FROM users WHERE archive_guid = ?`, clean).
		Scan(&info.Username, &enabled, &info.GUID, &info.Maildir, &info.DisplayName, &info.QuotaKB, &info.Homeserver)
	if errors.Is(err, sql.ErrNoRows) {
		return ArchiveInfo{}, false, nil
	}
	if err != nil {
		return ArchiveInfo{}, false, err
	}
	info.Enabled = enabled != 0
	if info.DisplayName == "" {
		info.DisplayName = defaultArchiveDisplayName(info.Username)
	}
	return info, true, nil
}

// GetUserArchiveStatus returns archive configuration plus live store usage counts.
func (d *SQLDirectory) GetUserArchiveStatus(username string) (ArchiveStatus, bool, error) {
	info, found, err := d.GetArchiveInfo(username)
	if err != nil || !found {
		return ArchiveStatus{}, false, err
	}
	st := ArchiveStatus{
		Username:    info.Username,
		Enabled:     info.Enabled,
		GUID:        info.GUID,
		Maildir:     info.Maildir,
		DisplayName: info.DisplayName,
		QuotaKB:     info.QuotaKB,
	}
	if info.Maildir != "" {
		d.populateArchiveStoreMetrics(info.Maildir, &st)
	}
	return st, true, nil
}

func (d *SQLDirectory) populateArchiveStoreMetrics(maildir string, st *ArchiveStatus) {
	store, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return
	}
	defer func() {
		if cErr := store.Close(); cErr != nil {
			d.warn("archive.store_close", cErr, nil)
		}
	}()
	st.Provisioned = true
	if used, sizeErr := store.MailboxSize(); sizeErr == nil {
		st.UsedBytes = used
	}
	if cnt, cntErr := store.CountAllMessages(); cntErr == nil {
		st.MessageCount = cnt
	}
}
