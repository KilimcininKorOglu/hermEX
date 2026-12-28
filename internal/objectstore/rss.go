package objectstore

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/mapi"
)

// RSSRootFolderName is the top-level container folder holding read-only RSS/Atom feeds.
const RSSRootFolderName = "RSS Feeds"

// ErrReadOnlyFolder reports an attempt to append, copy, move into, or remove a
// protected read-only RSS folder through an ordinary mail operation.
var ErrReadOnlyFolder = errors.New("objectstore: folder is read-only")

// RSSFeed holds metadata for one per-mailbox RSS/Atom subscription.
type RSSFeed struct {
	ID                 int64  `json:"id"`
	FolderID           int64  `json:"folder_id"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	ETag               string `json:"etag,omitempty"`
	LastModified       string `json:"last_modified,omitempty"`
	RefreshIntervalSec int    `json:"refresh_interval_sec"`
	LastSyncAt         int64  `json:"last_sync_at"`
	NextSyncAt         int64  `json:"next_sync_at"`
	LastStatus         string `json:"last_status"`
	LastError          string `json:"last_error,omitempty"`
	ItemCount          int    `json:"item_count"`
	CreatedAt          int64  `json:"created_at"`
}

// RSSFeedSyncUpdate carries the post-fetch state written back after a feed sync.
type RSSFeedSyncUpdate struct {
	ETag         string
	LastModified string
	LastSyncAt   int64
	NextSyncAt   int64
	LastStatus   string
	LastError    string
	ItemCount    int
}

// IsRSSFolder reports whether folderID is the RSS Feeds container or any
// subscribed feed folder. Built-in folders never hold RSS feeds.
func (s *Store) IsRSSFolder(folderID int64) (bool, error) {
	if folderID < int64(mapi.PrivateFIDUnassignedStart) {
		return false, nil
	}
	var hit int
	err := s.objdb.QueryRow(
		`SELECT 1 WHERE EXISTS (SELECT 1 FROM rss_meta WHERE key = 'root_folder_id' AND val_int = ?)
		    OR EXISTS (SELECT 1 FROM rss_feeds WHERE folder_id = ?)`,
		folderID, folderID,
	).Scan(&hit)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return hit == 1, nil
}

// IsRSSRootFolder reports whether folderID is the top-level RSS Feeds container.
func (s *Store) IsRSSRootFolder(folderID int64) (bool, error) {
	if folderID < int64(mapi.PrivateFIDUnassignedStart) {
		return false, nil
	}
	var rootID int64
	err := s.objdb.QueryRow(`SELECT val_int FROM rss_meta WHERE key = 'root_folder_id'`).Scan(&rootID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return rootID == folderID, nil
}

// EnsureRSSRootFolder returns the top-level "RSS Feeds" container folder ID,
// creating it when absent or deleted.
func (s *Store) EnsureRSSRootFolder() (int64, error) {
	var rootID int64
	err := s.objdb.QueryRow(`SELECT val_int FROM rss_meta WHERE key = 'root_folder_id'`).Scan(&rootID)
	if err == nil && rootID > 0 {
		if _, exists, fErr := s.FolderInfoByID(rootID); fErr == nil && exists {
			return rootID, nil
		}
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	fid, err := s.findOrCreateRSSRoot()
	if err != nil {
		return 0, err
	}
	if _, err := s.objdb.Exec(
		`INSERT INTO rss_meta (key, val_int) VALUES ('root_folder_id', ?)
		 ON CONFLICT(key) DO UPDATE SET val_int = excluded.val_int`, fid,
	); err != nil {
		return 0, err
	}
	return fid, nil
}

func (s *Store) findOrCreateRSSRoot() (int64, error) {
	folders, err := s.ListFolders()
	if err != nil {
		return 0, err
	}
	for i := range folders {
		if folders[i].ParentID == nil && strings.EqualFold(folders[i].DisplayName, RSSRootFolderName) {
			return folders[i].ID, nil
		}
	}
	return s.CreateFolder(nil, RSSRootFolderName)
}

// RSSFolderIDs returns the set of all RSS folder IDs (root + feeds) for fast
// listing annotation.
func (s *Store) RSSFolderIDs() (rootID int64, feedIDs map[int64]bool, err error) {
	feedIDs = make(map[int64]bool)
	scanErr := s.objdb.QueryRow(`SELECT val_int FROM rss_meta WHERE key = 'root_folder_id'`).Scan(&rootID)
	if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return 0, feedIDs, scanErr
	}
	rows, err := s.objdb.Query(`SELECT folder_id FROM rss_feeds`)
	if err != nil {
		return 0, feedIDs, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var fid int64
		if err := rows.Scan(&fid); err != nil {
			return 0, feedIDs, err
		}
		feedIDs[fid] = true
	}
	return rootID, feedIDs, rows.Err()
}

// ListRSSFeeds returns all RSS/Atom feeds in the mailbox ordered by name.
func (s *Store) ListRSSFeeds() (out []RSSFeed, err error) {
	rows, err := s.objdb.Query(
		`SELECT id, folder_id, name, url, etag, last_modified, refresh_interval_sec,
		        last_sync_at, next_sync_at, last_status, last_error, item_count, created_at
		   FROM rss_feeds
		  ORDER BY lower(name), id`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = make([]RSSFeed, 0)
	for rows.Next() {
		f, err := scanRSSFeed(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// GetRSSFeed returns one RSS feed subscription by ID.
func (s *Store) GetRSSFeed(id int64) (RSSFeed, bool, error) {
	row := s.objdb.QueryRow(
		`SELECT id, folder_id, name, url, etag, last_modified, refresh_interval_sec,
		        last_sync_at, next_sync_at, last_status, last_error, item_count, created_at
		   FROM rss_feeds WHERE id = ?`, id,
	)
	f, err := scanRSSFeed(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RSSFeed{}, false, nil
	}
	if err != nil {
		return RSSFeed{}, false, err
	}
	return f, true, nil
}

func scanRSSFeed(rs rowScanner) (RSSFeed, error) {
	var f RSSFeed
	err := rs.Scan(
		&f.ID, &f.FolderID, &f.Name, &f.URL, &f.ETag, &f.LastModified,
		&f.RefreshIntervalSec, &f.LastSyncAt, &f.NextSyncAt, &f.LastStatus,
		&f.LastError, &f.ItemCount, &f.CreatedAt,
	)
	return f, err
}

// CreateRSSFeed creates a read-only subfolder under "RSS Feeds" and stores
// the feed subscription row.
func (s *Store) CreateRSSFeed(name, feedURL string, refreshIntervalSec int, now int64) (RSSFeed, error) {
	rootID, err := s.EnsureRSSRootFolder()
	if err != nil {
		return RSSFeed{}, err
	}
	folderName, err := s.uniqueRSSChildName(rootID, strings.TrimSpace(name))
	if err != nil {
		return RSSFeed{}, err
	}
	folderID, err := s.CreateFolder(&rootID, folderName)
	if err != nil {
		return RSSFeed{}, err
	}
	res, err := s.objdb.Exec(
		`INSERT INTO rss_feeds (folder_id, name, url, refresh_interval_sec, next_sync_at, last_status, created_at)
		 VALUES (?, ?, ?, ?, ?, 'pending', ?)`,
		folderID, folderName, strings.TrimSpace(feedURL), refreshIntervalSec, now, now,
	)
	if err != nil {
		if delErr := s.deleteRSSFolderInternal(folderID); delErr != nil {
			s.logStoreError("rss.rollback_folder", delErr)
		}
		return RSSFeed{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return RSSFeed{}, err
	}
	return RSSFeed{
		ID:                 id,
		FolderID:           folderID,
		Name:               folderName,
		URL:                strings.TrimSpace(feedURL),
		RefreshIntervalSec: refreshIntervalSec,
		NextSyncAt:         now,
		LastStatus:         "pending",
		CreatedAt:          now,
	}, nil
}

func (s *Store) uniqueRSSChildName(rootID int64, base string) (string, error) {
	if base == "" {
		base = "Feed"
	}
	folders, err := s.ListFolders()
	if err != nil {
		return "", err
	}
	taken := make(map[string]bool)
	for i := range folders {
		if folders[i].ParentID != nil && *folders[i].ParentID == rootID {
			taken[strings.ToLower(folders[i].DisplayName)] = true
		}
	}
	if !taken[strings.ToLower(base)] {
		return base, nil
	}
	for n := 2; n < 200; n++ {
		cand := fmt.Sprintf("%s (%d)", base, n)
		if !taken[strings.ToLower(cand)] {
			return cand, nil
		}
	}
	return "", errors.New("objectstore: could not allocate unique feed folder name")
}

// UpdateRSSFeed updates a feed's display name (and folder name) and refresh interval.
func (s *Store) UpdateRSSFeed(id int64, name string, refreshIntervalSec int) (RSSFeed, bool, error) {
	cur, found, err := s.GetRSSFeed(id)
	if err != nil || !found {
		return RSSFeed{}, found, err
	}
	nextName := strings.TrimSpace(name)
	if nextName == "" {
		nextName = cur.Name
	}
	if nextName != cur.Name {
		if err := s.SetFolderName(cur.FolderID, nextName); err != nil {
			return RSSFeed{}, true, err
		}
	}
	if _, err := s.objdb.Exec(
		`UPDATE rss_feeds SET name = ?, refresh_interval_sec = ? WHERE id = ?`,
		nextName, refreshIntervalSec, id,
	); err != nil {
		return RSSFeed{}, true, err
	}
	cur.Name = nextName
	cur.RefreshIntervalSec = refreshIntervalSec
	return cur, true, nil
}

// UpdateRSSFeedSync persists sync metadata after a fetch attempt.
func (s *Store) UpdateRSSFeedSync(id int64, u RSSFeedSyncUpdate) error {
	if len(u.LastError) > 500 {
		u.LastError = u.LastError[:500]
	}
	_, err := s.objdb.Exec(
		`UPDATE rss_feeds
		    SET etag = ?, last_modified = ?, last_sync_at = ?, next_sync_at = ?,
		        last_status = ?, last_error = ?, item_count = ?
		  WHERE id = ?`,
		u.ETag, u.LastModified, u.LastSyncAt, u.NextSyncAt, u.LastStatus, u.LastError, u.ItemCount, id,
	)
	return err
}

// DeleteRSSFeed deletes a subscription and permanently removes its read-only folder.
func (s *Store) DeleteRSSFeed(id int64) (bool, error) {
	cur, found, err := s.GetRSSFeed(id)
	if err != nil || !found {
		return false, err
	}
	if _, err := s.objdb.Exec(`DELETE FROM rss_feeds WHERE id = ?`, id); err != nil {
		return false, err
	}
	if err := s.deleteRSSFolderInternal(cur.FolderID); err != nil && !errors.Is(err, ErrNotFound) {
		return true, err
	}
	return true, nil
}

func (s *Store) deleteRSSFolderInternal(folderID int64) error {
	subtree, err := s.folderSubtreeIDs(folderID)
	if err != nil {
		return err
	}
	if len(subtree) == 0 {
		return ErrNotFound
	}
	if err := s.deleteFolderRow(folderID); err != nil {
		return err
	}
	for _, fid := range subtree {
		if _, err := s.objdb.Exec(`DELETE FROM imap_metadata WHERE folder_id=?`, fid); err != nil {
			return err
		}
		if err := s.dropIndexFolder(fid); err != nil {
			return err
		}
	}
	s.publishChange("folder", 0, "")
	return nil
}

// HasRSSFeedItem reports whether entryKey was already ingested for feedID.
func (s *Store) HasRSSFeedItem(feedID int64, entryKey string) (bool, error) {
	var hit int
	err := s.objdb.QueryRow(
		`SELECT 1 FROM rss_feed_items WHERE feed_id = ? AND entry_key = ?`, feedID, entryKey,
	).Scan(&hit)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return hit == 1, nil
}

// RecordRSSFeedItem marks an ingested RSS entry as seen.
func (s *Store) RecordRSSFeedItem(feedID int64, entryKey string, messageID, publishedAt int64) error {
	_, err := s.objdb.Exec(
		`INSERT OR IGNORE INTO rss_feed_items (feed_id, entry_key, message_id, published_at)
		 VALUES (?, ?, ?, ?)`,
		feedID, entryKey, messageID, publishedAt,
	)
	return err
}

// CountRSSFeedItems returns the tracked entry count for feedID.
func (s *Store) CountRSSFeedItems(feedID int64) (int, error) {
	var n int
	err := s.objdb.QueryRow(`SELECT COUNT(*) FROM rss_feed_items WHERE feed_id = ?`, feedID).Scan(&n)
	return n, err
}

// PruneRSSFeedItems removes oldest entries beyond maxItems and deletes their messages.
func (s *Store) PruneRSSFeedItems(feedID, folderID int64, maxItems int) error {
	if maxItems <= 0 {
		return nil
	}
	rows, err := s.objdb.Query(
		`SELECT entry_key, message_id FROM rss_feed_items
		  WHERE feed_id = ?
		  ORDER BY published_at DESC, rowid DESC
		  LIMIT -1 OFFSET ?`, feedID, maxItems,
	)
	if err != nil {
		return err
	}
	type victim struct {
		key string
		mid int64
	}
	var victims []victim
	for rows.Next() {
		var v victim
		if err := rows.Scan(&v.key, &v.mid); err != nil {
			closeRows(rows, &err)
			return err
		}
		victims = append(victims, v)
	}
	var closeErr error
	closeRows(rows, &closeErr)
	if err := errors.Join(rows.Err(), closeErr); err != nil {
		return err
	}
	for i := range victims {
		s.deleteRSSVictim(feedID, folderID, victims[i].key, victims[i].mid)
	}
	return nil
}

func (s *Store) deleteRSSVictim(feedID, folderID int64, entryKey string, messageID int64) {
	if info, err := s.MessageByID(folderID, messageID); err == nil {
		if delErr := s.deleteMessageWithEvent(folderID, info.UID, false); delErr != nil {
			s.logStoreError("rss.prune_msg", delErr)
		}
	}
	if _, err := s.objdb.Exec(
		`DELETE FROM rss_feed_items WHERE feed_id = ? AND entry_key = ?`, feedID, entryKey,
	); err != nil {
		s.logStoreError("rss.prune_row", err)
	}
}

// AppendRSSMessage stores an ingested RSS/Atom entry directly into a read-only
// RSS feed folder, bypassing ErrReadOnlyFolder.
func (s *Store) AppendRSSMessage(folderID int64, raw []byte, internalDate time.Time) (MessageInfo, error) {
	return s.appendWithOverlay(folderID, raw, internalDate, 0, nil)
}

// MessageByID looks up index metadata for messageID inside folderID.
func (s *Store) MessageByID(folderID, messageID int64) (MessageInfo, error) {
	msgs, err := s.ListMessages(folderID)
	if err != nil {
		return MessageInfo{}, err
	}
	for i := range msgs {
		if msgs[i].ID == messageID {
			return msgs[i], nil
		}
	}
	return MessageInfo{}, ErrNotFound
}
