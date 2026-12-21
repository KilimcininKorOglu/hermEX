package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"hermex/internal/objectstore"
)

// Item versioning bounds and defaults.
const (
	DefaultMaxItemRevisions   = 50
	MinMaxItemRevisions       = 1
	MaxMaxItemRevisions       = 500
	DefaultItemVersionRetDays = 90
	MinItemVersionRetDays     = 1
	MaxItemVersionRetDays     = 3650
)

// ItemVersionSettings holds operator-tunable optimistic locking and edit
// history versioning settings for contacts, calendar events, tasks, and public
// folder posts.
type ItemVersionSettings struct {
	Enabled             bool  `json:"enabled"`
	IncludePersonal     bool  `json:"include_personal"`
	RequireLock         bool  `json:"require_lock"`
	MaxRevisionsPerItem int   `json:"max_revisions_per_item"`
	RetentionDays       int   `json:"retention_days"`
	UpdatedAt           int64 `json:"updated_at"`
}

// DefaultItemVersionSettings returns the default item versioning policy:
// enabled for shared mailboxes and public folders, optional locks, 50 revisions,
// and 90-day retention.
func DefaultItemVersionSettings() ItemVersionSettings {
	return ItemVersionSettings{
		Enabled:             true,
		IncludePersonal:     false,
		RequireLock:         false,
		MaxRevisionsPerItem: DefaultMaxItemRevisions,
		RetentionDays:       DefaultItemVersionRetDays,
	}
}

// GetItemVersionSettings reads the singleton system item_version_settings row.
func (d *SQLDirectory) GetItemVersionSettings() (ItemVersionSettings, bool, error) {
	var s ItemVersionSettings
	var enabled, includePersonal, requireLock int
	err := d.db.QueryRow(
		`SELECT enabled, include_personal, require_lock,
		        max_revisions_per_item, retention_days, updated_at
		   FROM item_version_settings WHERE id = 1`,
	).Scan(&enabled, &includePersonal, &requireLock, &s.MaxRevisionsPerItem, &s.RetentionDays, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultItemVersionSettings(), false, nil
	}
	if err != nil {
		return ItemVersionSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.IncludePersonal = includePersonal != 0
	s.RequireLock = requireLock != 0
	if s.MaxRevisionsPerItem < MinMaxItemRevisions || s.MaxRevisionsPerItem > MaxMaxItemRevisions {
		s.MaxRevisionsPerItem = DefaultMaxItemRevisions
	}
	if s.RetentionDays < MinItemVersionRetDays || s.RetentionDays > MaxItemVersionRetDays {
		s.RetentionDays = DefaultItemVersionRetDays
	}
	return s, true, nil
}

// SetItemVersionSettings validates and persists the singleton
// item_version_settings row.
func (d *SQLDirectory) SetItemVersionSettings(s ItemVersionSettings) error {
	norm, err := normalizeItemVersionSettings(s)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`INSERT INTO item_version_settings
		   (id, enabled, include_personal, require_lock, max_revisions_per_item, retention_days, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   include_personal = VALUES(include_personal),
		   require_lock = VALUES(require_lock),
		   max_revisions_per_item = VALUES(max_revisions_per_item),
		   retention_days = VALUES(retention_days),
		   updated_at = VALUES(updated_at)`,
		boolToInt(norm.Enabled),
		boolToInt(norm.IncludePersonal),
		boolToInt(norm.RequireLock),
		norm.MaxRevisionsPerItem,
		norm.RetentionDays,
		now,
	)
	return err
}

func normalizeItemVersionSettings(s ItemVersionSettings) (ItemVersionSettings, error) {
	if s.MaxRevisionsPerItem == 0 {
		s.MaxRevisionsPerItem = DefaultMaxItemRevisions
	}
	if s.MaxRevisionsPerItem < MinMaxItemRevisions || s.MaxRevisionsPerItem > MaxMaxItemRevisions {
		return ItemVersionSettings{}, fmt.Errorf("directory: max_revisions_per_item must be between %d and %d", MinMaxItemRevisions, MaxMaxItemRevisions)
	}
	if s.RetentionDays == 0 {
		s.RetentionDays = DefaultItemVersionRetDays
	}
	if s.RetentionDays < MinItemVersionRetDays || s.RetentionDays > MaxItemVersionRetDays {
		return ItemVersionSettings{}, fmt.Errorf("directory: retention_days must be between %d and %d", MinItemVersionRetDays, MaxItemVersionRetDays)
	}
	return s, nil
}

// IsSharedMaildir reports whether maildir belongs to a shared mailbox (status 4).
func (d *SQLDirectory) IsSharedMaildir(maildir string) (bool, error) {
	if maildir == "" {
		return false, nil
	}
	var status int
	err := d.db.QueryRow(`SELECT status FROM users WHERE maildir = ? LIMIT 1`, maildir).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return status == 4, nil
}

// CachedItemVersionResolver caches item version policy and per-maildir shared
// status for ttl so every protocol daemon reacts dynamically without restarts.
type CachedItemVersionResolver struct {
	dir          *SQLDirectory
	ttl          time.Duration
	mu           sync.RWMutex
	policy       objectstore.ItemVersionPolicy
	policyExpiry time.Time
	sharedCache  map[string]cachedSharedFlag
}

type cachedSharedFlag struct {
	shared    bool
	expiresAt time.Time
}

// NewCachedItemVersionResolver constructs a short-TTL resolver backed by dir.
func NewCachedItemVersionResolver(dir *SQLDirectory, ttl time.Duration) *CachedItemVersionResolver {
	if ttl < 0 {
		ttl = 5 * time.Second
	}
	return &CachedItemVersionResolver{
		dir:         dir,
		ttl:         ttl,
		sharedCache: make(map[string]cachedSharedFlag),
	}
}

// Resolve returns the effective ItemVersionPolicy for storeDir.
func (r *CachedItemVersionResolver) Resolve(storeDir string) objectstore.ItemVersionPolicy {
	if r == nil || r.dir == nil {
		return objectstore.DefaultItemVersionPolicy()
	}
	now := time.Now().UTC()
	pol := r.loadPolicy(now)
	if storeDir != "" && r.isShared(storeDir, now) {
		pol.IsSharedMailbox = true
	}
	return pol
}

func (r *CachedItemVersionResolver) loadPolicy(now time.Time) objectstore.ItemVersionPolicy {
	if r.ttl > 0 {
		r.mu.RLock()
		cached := r.policy
		exp := r.policyExpiry
		r.mu.RUnlock()
		if now.Before(exp) {
			return cached
		}
	}
	s, found, err := r.dir.GetItemVersionSettings()
	if err != nil || !found {
		s = DefaultItemVersionSettings()
	}
	pol := objectstore.ItemVersionPolicy{
		Enabled:             s.Enabled,
		IncludePersonal:     s.IncludePersonal,
		RequireLock:         s.RequireLock,
		MaxRevisionsPerItem: s.MaxRevisionsPerItem,
		RetentionDays:       s.RetentionDays,
	}
	if r.ttl > 0 {
		r.mu.Lock()
		r.policy = pol
		r.policyExpiry = now.Add(r.ttl)
		r.mu.Unlock()
	}
	return pol
}

func (r *CachedItemVersionResolver) isShared(storeDir string, now time.Time) bool {
	if r.ttl > 0 {
		r.mu.RLock()
		ent, ok := r.sharedCache[storeDir]
		r.mu.RUnlock()
		if ok && now.Before(ent.expiresAt) {
			return ent.shared
		}
	}
	shared, err := r.dir.IsSharedMaildir(storeDir)
	if err != nil {
		return false
	}
	if r.ttl > 0 {
		r.mu.Lock()
		r.sharedCache[storeDir] = cachedSharedFlag{shared: shared, expiresAt: now.Add(r.ttl)}
		r.mu.Unlock()
	}
	return shared
}

// RegisterItemVersionResolver wires a 5s cached item-versioning policy resolver
// into objectstore for process-wide optimistic locking and revision tracking.
func RegisterItemVersionResolver(dir *SQLDirectory) {
	if dir == nil {
		return
	}
	res := NewCachedItemVersionResolver(dir, 5*time.Second)
	objectstore.RegisterItemVersionResolver(res.Resolve)
}
