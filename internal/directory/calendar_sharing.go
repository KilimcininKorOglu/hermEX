package directory

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"
)

// Public calendar detail levels ([MS-OXOCAL] / Exchange calendar publishing).
const (
	CalendarDetailAvailability = "availability"
	CalendarDetailLimited      = "limited"
	CalendarDetailFull         = "full"
)

// Default bounds for calendar sharing and external subscriptions.
const (
	DefaultSubMinRefreshSec     = 300
	DefaultSubDefaultRefreshSec = 3600
	DefaultSubMaxBytes          = 5 * 1024 * 1024
	DefaultSubMaxPerUser        = 10
	DefaultPublicMaxLinks       = 10
	MaxSubRefreshSec            = 7 * 24 * 3600
	MaxSubBytes                 = 50 * 1024 * 1024
)

// CalendarSharingSettings governs operator policy for webcal subscriptions
// and unauthenticated public calendar sharing links.
type CalendarSharingSettings struct {
	SubscriptionsEnabled       bool   `json:"subscriptions_enabled"`
	SubscriptionMinRefreshSec  int    `json:"subscription_min_refresh_sec"`
	SubscriptionDefaultRefresh int    `json:"subscription_default_refresh_sec"`
	SubscriptionMaxBytes       int    `json:"subscription_max_bytes"`
	SubscriptionMaxPerUser     int    `json:"subscription_max_per_user"`
	SubscriptionAllowInternal  bool   `json:"subscription_allow_internal"`
	PublicSharingEnabled       bool   `json:"public_sharing_enabled"`
	PublicMaxDetailLevel       string `json:"public_max_detail_level"`
	PublicMaxLinksPerUser      int    `json:"public_max_links_per_user"`
	UpdatedAt                  int64  `json:"updated_at"`
}

// DefaultCalendarSharingSettings returns safe out-of-the-box policy values.
func DefaultCalendarSharingSettings() CalendarSharingSettings {
	return CalendarSharingSettings{
		SubscriptionsEnabled:       true,
		SubscriptionMinRefreshSec:  DefaultSubMinRefreshSec,
		SubscriptionDefaultRefresh: DefaultSubDefaultRefreshSec,
		SubscriptionMaxBytes:       DefaultSubMaxBytes,
		SubscriptionMaxPerUser:     DefaultSubMaxPerUser,
		SubscriptionAllowInternal:  false,
		PublicSharingEnabled:       true,
		PublicMaxDetailLevel:       CalendarDetailFull,
		PublicMaxLinksPerUser:      DefaultPublicMaxLinks,
	}
}

// ValidCalendarDetailLevel reports whether level is one of availability, limited, or full.
func ValidCalendarDetailLevel(level string) bool {
	switch level {
	case CalendarDetailAvailability, CalendarDetailLimited, CalendarDetailFull:
		return true
	default:
		return false
	}
}

// DetailLevelRank maps detail levels to an ordered privilege rank (0..2).
func DetailLevelRank(level string) int {
	switch level {
	case CalendarDetailAvailability:
		return 0
	case CalendarDetailLimited:
		return 1
	case CalendarDetailFull:
		return 2
	default:
		return -1
	}
}

// CalendarSubscription stores an external webcal/ICS subscription and cached payload.
type CalendarSubscription struct {
	ID                 int64  `json:"id"`
	UserID             int64  `json:"user_id"`
	UserEmail          string `json:"user_email"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	Color              string `json:"color"`
	Enabled            bool   `json:"enabled"`
	RefreshIntervalSec int    `json:"refresh_interval_sec"`
	ETag               string `json:"etag"`
	LastModified       string `json:"last_modified"`
	LastSyncAt         int64  `json:"last_sync_at"`
	NextSyncAt         int64  `json:"next_sync_at"`
	LastStatus         string `json:"last_status"`
	LastError          string `json:"last_error"`
	EventCount         int    `json:"event_count"`
	CachedICS          []byte `json:"-"`
	CreatedAt          int64  `json:"created_at"`
	UpdatedAt          int64  `json:"updated_at"`
}

// CalendarSubscriptionSyncUpdate records the result of an HTTP fetch attempt.
type CalendarSubscriptionSyncUpdate struct {
	ETag         string
	LastModified string
	LastSyncAt   int64
	NextSyncAt   int64
	LastStatus   string
	LastError    string
	EventCount   int
	CachedICS    []byte
	KeepCache    bool
}

// CalendarPublicLink stores a token-gated shareable web/ICS calendar link.
type CalendarPublicLink struct {
	ID             int64  `json:"id"`
	UserID         int64  `json:"user_id"`
	UserEmail      string `json:"user_email"`
	CalendarID     string `json:"calendar_id"`
	Label          string `json:"label"`
	Token          string `json:"token,omitempty"`
	TokenPrefix    string `json:"token_prefix"`
	DetailLevel    string `json:"detail_level"`
	Enabled        bool   `json:"enabled"`
	ExpiresAt      int64  `json:"expires_at"`
	LastAccessedAt int64  `json:"last_accessed_at"`
	AccessCount    int64  `json:"access_count"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

// GetCalendarSharingSettings reads the global policy row, returning defaults if unset.
func (d *SQLDirectory) GetCalendarSharingSettings() (CalendarSharingSettings, bool, error) {
	var s CalendarSharingSettings
	var subEn, allowInt, pubEn bool
	err := d.db.QueryRow(
		`SELECT subscriptions_enabled, subscription_min_refresh_sec,
		        subscription_default_refresh_sec, subscription_max_bytes,
		        subscription_max_per_user, subscription_allow_internal,
		        public_sharing_enabled, public_max_detail_level,
		        public_max_links_per_user, updated_at
		   FROM calendar_sharing_settings WHERE id = 1`,
	).Scan(
		&subEn, &s.SubscriptionMinRefreshSec,
		&s.SubscriptionDefaultRefresh, &s.SubscriptionMaxBytes,
		&s.SubscriptionMaxPerUser, &allowInt,
		&pubEn, &s.PublicMaxDetailLevel,
		&s.PublicMaxLinksPerUser, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultCalendarSharingSettings(), false, nil
	}
	if err != nil {
		return DefaultCalendarSharingSettings(), false, err
	}
	s.SubscriptionsEnabled = subEn
	s.SubscriptionAllowInternal = allowInt
	s.PublicSharingEnabled = pubEn
	if !ValidCalendarDetailLevel(s.PublicMaxDetailLevel) {
		s.PublicMaxDetailLevel = CalendarDetailFull
	}
	return s, true, nil
}

// SetCalendarSharingSettings validates and stores the global calendar sharing policy.
func (d *SQLDirectory) SetCalendarSharingSettings(s CalendarSharingSettings) error {
	clean, err := validateCalendarSharingSettings(s)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`INSERT INTO calendar_sharing_settings (
		   id, subscriptions_enabled, subscription_min_refresh_sec,
		   subscription_default_refresh_sec, subscription_max_bytes,
		   subscription_max_per_user, subscription_allow_internal,
		   public_sharing_enabled, public_max_detail_level,
		   public_max_links_per_user, updated_at
		 ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   subscriptions_enabled = VALUES(subscriptions_enabled),
		   subscription_min_refresh_sec = VALUES(subscription_min_refresh_sec),
		   subscription_default_refresh_sec = VALUES(subscription_default_refresh_sec),
		   subscription_max_bytes = VALUES(subscription_max_bytes),
		   subscription_max_per_user = VALUES(subscription_max_per_user),
		   subscription_allow_internal = VALUES(subscription_allow_internal),
		   public_sharing_enabled = VALUES(public_sharing_enabled),
		   public_max_detail_level = VALUES(public_max_detail_level),
		   public_max_links_per_user = VALUES(public_max_links_per_user),
		   updated_at = VALUES(updated_at)`,
		clean.SubscriptionsEnabled, clean.SubscriptionMinRefreshSec,
		clean.SubscriptionDefaultRefresh, clean.SubscriptionMaxBytes,
		clean.SubscriptionMaxPerUser, clean.SubscriptionAllowInternal,
		clean.PublicSharingEnabled, clean.PublicMaxDetailLevel,
		clean.PublicMaxLinksPerUser, time.Now().Unix(),
	)
	return err
}

func validateCalendarSharingSettings(s CalendarSharingSettings) (CalendarSharingSettings, error) {
	level := strings.ToLower(strings.TrimSpace(s.PublicMaxDetailLevel))
	if level == "" {
		level = CalendarDetailFull
	}
	if !ValidCalendarDetailLevel(level) {
		return CalendarSharingSettings{}, fmt.Errorf("directory: invalid calendar detail level %q", s.PublicMaxDetailLevel)
	}
	s.PublicMaxDetailLevel = level
	bounds := []struct {
		name     string
		val      int
		min, max int
	}{
		{"subscription_min_refresh_sec", s.SubscriptionMinRefreshSec, 60, MaxSubRefreshSec},
		{"subscription_default_refresh_sec", s.SubscriptionDefaultRefresh, s.SubscriptionMinRefreshSec, MaxSubRefreshSec},
		{"subscription_max_bytes", s.SubscriptionMaxBytes, 4096, MaxSubBytes},
		{"subscription_max_per_user", s.SubscriptionMaxPerUser, 0, 200},
		{"public_max_links_per_user", s.PublicMaxLinksPerUser, 0, 200},
	}
	for i := range bounds {
		b := bounds[i]
		if b.val < b.min || b.val > b.max {
			return CalendarSharingSettings{}, fmt.Errorf("directory: %s must be %d..%d", b.name, b.min, b.max)
		}
	}
	return s, nil
}

// CreateCalendarSubscription inserts a webcal subscription for an existing user.
func (d *SQLDirectory) CreateCalendarSubscription(sub CalendarSubscription) (int64, error) {
	uid, err := d.requireUserID(sub.UserEmail)
	if err != nil {
		return 0, err
	}
	clean, err := prepareSubscription(sub)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO calendar_subscriptions (
		   user_id, name, url, color, enabled, refresh_interval_sec,
		   last_sync_at, next_sync_at, last_status, last_error, event_count,
		   created_at, updated_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		uid, clean.Name, clean.URL, clean.Color, clean.Enabled, clean.RefreshIntervalSec,
		clean.LastSyncAt, clean.NextSyncAt, clean.LastStatus, clean.LastError, clean.EventCount,
		now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func prepareSubscription(sub CalendarSubscription) (CalendarSubscription, error) {
	cleanURL, err := NormalizeSubscriptionURL(sub.URL)
	if err != nil {
		return CalendarSubscription{}, err
	}
	name := strings.TrimSpace(sub.Name)
	if name == "" || len(name) > 255 {
		return CalendarSubscription{}, fmt.Errorf("directory: invalid subscription name")
	}
	sub.Name = name
	sub.URL = cleanURL
	sub.Color = normalizeHexColor(sub.Color, "#3b82f6")
	if sub.RefreshIntervalSec <= 0 {
		sub.RefreshIntervalSec = DefaultSubDefaultRefreshSec
	}
	if strings.TrimSpace(sub.LastStatus) == "" {
		sub.LastStatus = "pending"
	} else {
		sub.LastStatus = strings.TrimSpace(sub.LastStatus)
	}
	return sub, nil
}

// ListCalendarSubscriptions returns a user's subscriptions, optionally including cached_ics.
func (d *SQLDirectory) ListCalendarSubscriptions(userEmail string, includeCache bool) ([]CalendarSubscription, error) {
	cols := subscriptionSelectCols(includeCache)
	rows, err := d.db.Query(
		cols+` WHERE LOWER(u.username) = ? ORDER BY s.id ASC`,
		strings.ToLower(strings.TrimSpace(userEmail)),
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close subscription rows: %v", cerr)
		}
	}()
	return scanCalendarSubscriptions(rows, includeCache)
}

// AdminListCalendarSubscriptions lists all users' subscriptions for administrative review.
func (d *SQLDirectory) AdminListCalendarSubscriptions(limit int) ([]CalendarSubscription, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := d.db.Query(
		subscriptionSelectCols(false)+` ORDER BY s.id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close admin subscription rows: %v", cerr)
		}
	}()
	return scanCalendarSubscriptions(rows, false)
}

// GetCalendarSubscription fetches one subscription owned by userEmail (or any user when empty).
func (d *SQLDirectory) GetCalendarSubscription(id int64, userEmail string) (CalendarSubscription, bool, error) {
	// #nosec G202 -- subscriptionSelectCols returns static column list; id is parameterized
	query := subscriptionSelectCols(true) + ` WHERE s.id = ?`
	args := []any{id}
	if strings.TrimSpace(userEmail) != "" {
		query += ` AND LOWER(u.username) = ?`
		args = append(args, strings.ToLower(strings.TrimSpace(userEmail)))
	}
	row := d.db.QueryRow(query, args...)
	sub, err := scanCalendarSubscriptionRow(row, true)
	if errors.Is(err, sql.ErrNoRows) {
		return CalendarSubscription{}, false, nil
	}
	if err != nil {
		return CalendarSubscription{}, false, err
	}
	return sub, true, nil
}

// UpdateCalendarSubscriptionConfig edits mutable user-configurable fields.
func (d *SQLDirectory) UpdateCalendarSubscriptionConfig(id int64, userEmail, name, color string, enabled bool, refreshSec int) (bool, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 255 {
		return false, fmt.Errorf("directory: invalid subscription name")
	}
	if refreshSec <= 0 {
		refreshSec = DefaultSubDefaultRefreshSec
	}
	color = normalizeHexColor(color, "#3b82f6")
	query := `UPDATE calendar_subscriptions s
	            JOIN users u ON u.id = s.user_id
	             SET s.name = ?, s.color = ?, s.enabled = ?,
	                 s.refresh_interval_sec = ?, s.updated_at = ?
	           WHERE s.id = ?`
	args := []any{name, color, enabled, refreshSec, time.Now().Unix(), id}
	if strings.TrimSpace(userEmail) != "" {
		query += ` AND LOWER(u.username) = ?`
		args = append(args, strings.ToLower(strings.TrimSpace(userEmail)))
	}
	res, err := d.db.Exec(query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpdateCalendarSubscriptionSync saves HTTP headers, next poll schedule, and optional feed bytes.
func (d *SQLDirectory) UpdateCalendarSubscriptionSync(id int64, u CalendarSubscriptionSyncUpdate) error {
	now := time.Now().Unix()
	if u.KeepCache {
		_, err := d.db.Exec(
			`UPDATE calendar_subscriptions
			    SET etag = ?, last_modified = ?, last_sync_at = ?, next_sync_at = ?,
			        last_status = ?, last_error = ?, updated_at = ?
			  WHERE id = ?`,
			u.ETag, u.LastModified, u.LastSyncAt, u.NextSyncAt,
			u.LastStatus, u.LastError, now, id,
		)
		return err
	}
	_, err := d.db.Exec(
		`UPDATE calendar_subscriptions
		    SET etag = ?, last_modified = ?, last_sync_at = ?, next_sync_at = ?,
		        last_status = ?, last_error = ?, event_count = ?, cached_ics = ?, updated_at = ?
		  WHERE id = ?`,
		u.ETag, u.LastModified, u.LastSyncAt, u.NextSyncAt,
		u.LastStatus, u.LastError, u.EventCount, u.CachedICS, now, id,
	)
	return err
}

// DeleteCalendarSubscription deletes a subscription scoped to userEmail (or any user when empty).
func (d *SQLDirectory) DeleteCalendarSubscription(id int64, userEmail string) (bool, error) {
	query := `DELETE s FROM calendar_subscriptions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`
	args := []any{id}
	if strings.TrimSpace(userEmail) != "" {
		query += ` AND LOWER(u.username) = ?`
		args = append(args, strings.ToLower(strings.TrimSpace(userEmail)))
	}
	res, err := d.db.Exec(query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListDueCalendarSubscriptions returns enabled subscriptions whose next_sync_at <= nowUnix.
func (d *SQLDirectory) ListDueCalendarSubscriptions(nowUnix int64, limit int) ([]CalendarSubscription, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := d.db.Query(
		subscriptionSelectCols(false)+` WHERE s.enabled = 1 AND s.next_sync_at <= ? ORDER BY s.next_sync_at ASC, s.id ASC LIMIT ?`,
		nowUnix, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close due subscription rows: %v", cerr)
		}
	}()
	return scanCalendarSubscriptions(rows, false)
}

// CreateCalendarPublicLink mints a 256-bit random share token for a user's calendar.
func (d *SQLDirectory) CreateCalendarPublicLink(link CalendarPublicLink) (CalendarPublicLink, error) {
	uid, err := d.requireUserID(link.UserEmail)
	if err != nil {
		return CalendarPublicLink{}, err
	}
	level, err := resolvePublicDetailLevel(link.DetailLevel)
	if err != nil {
		return CalendarPublicLink{}, err
	}
	token, err := generateCalendarShareToken()
	if err != nil {
		return CalendarPublicLink{}, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO calendar_public_links (
		   user_id, calendar_id, label, token, detail_level,
		   enabled, expires_at, created_at, updated_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		uid, strings.TrimSpace(link.CalendarID), strings.TrimSpace(link.Label),
		token, level, link.Enabled, link.ExpiresAt, now, now,
	)
	if err != nil {
		return CalendarPublicLink{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return CalendarPublicLink{}, err
	}
	out, found, err := d.GetCalendarPublicLinkByID(id, link.UserEmail)
	if err != nil || !found {
		return CalendarPublicLink{}, err
	}
	return out, nil
}

func (d *SQLDirectory) requireUserID(email string) (int64, error) {
	uid, found, err := d.lookupUserID(email)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, fmt.Errorf("directory: unknown user %q", email)
	}
	return uid, nil
}

func resolvePublicDetailLevel(raw string) (string, error) {
	level := strings.ToLower(strings.TrimSpace(raw))
	if level == "" {
		return CalendarDetailLimited, nil
	}
	if !ValidCalendarDetailLevel(level) {
		return "", fmt.Errorf("directory: invalid detail level %q", raw)
	}
	return level, nil
}

// GetCalendarPublicLinkByID retrieves one public link by id and optional owner email.
func (d *SQLDirectory) GetCalendarPublicLinkByID(id int64, userEmail string) (CalendarPublicLink, bool, error) {
	// #nosec G202 -- publicLinkSelectCols returns static column list; id is parameterized
	query := publicLinkSelectCols(true) + ` WHERE p.id = ?`
	args := []any{id}
	if strings.TrimSpace(userEmail) != "" {
		query += ` AND LOWER(u.username) = ?`
		args = append(args, strings.ToLower(strings.TrimSpace(userEmail)))
	}
	link, err := scanPublicLinkRow(d.db.QueryRow(query, args...), true)
	if errors.Is(err, sql.ErrNoRows) {
		return CalendarPublicLink{}, false, nil
	}
	if err != nil {
		return CalendarPublicLink{}, false, err
	}
	return link, true, nil
}

// GetCalendarPublicLinkByToken resolves a bearer share token.
func (d *SQLDirectory) GetCalendarPublicLinkByToken(token string) (CalendarPublicLink, bool, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return CalendarPublicLink{}, false, nil
	}
	link, err := scanPublicLinkRow(
		d.db.QueryRow(publicLinkSelectCols(true)+` WHERE p.token = ?`, token),
		true,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return CalendarPublicLink{}, false, nil
	}
	if err != nil {
		return CalendarPublicLink{}, false, err
	}
	return link, true, nil
}

// ListCalendarPublicLinks lists all share links created by userEmail.
func (d *SQLDirectory) ListCalendarPublicLinks(userEmail string) ([]CalendarPublicLink, error) {
	rows, err := d.db.Query(
		publicLinkSelectCols(true)+` WHERE LOWER(u.username) = ? ORDER BY p.id ASC`,
		strings.ToLower(strings.TrimSpace(userEmail)),
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close public link rows: %v", cerr)
		}
	}()
	return scanPublicLinkRows(rows, true)
}

// AdminListCalendarPublicLinks lists public calendar links without exposing full secret tokens.
func (d *SQLDirectory) AdminListCalendarPublicLinks(limit int) ([]CalendarPublicLink, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := d.db.Query(
		publicLinkSelectCols(false)+` ORDER BY p.id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close admin public link rows: %v", cerr)
		}
	}()
	return scanPublicLinkRows(rows, false)
}

// UpdateCalendarPublicLink updates label, detail_level, enabled, and expires_at.
func (d *SQLDirectory) UpdateCalendarPublicLink(id int64, userEmail, label, detailLevel string, enabled bool, expiresAt int64) (bool, error) {
	level := strings.ToLower(strings.TrimSpace(detailLevel))
	if !ValidCalendarDetailLevel(level) {
		return false, fmt.Errorf("directory: invalid detail level %q", detailLevel)
	}
	res, err := d.db.Exec(
		`UPDATE calendar_public_links p
		   JOIN users u ON u.id = p.user_id
		    SET p.label = ?, p.detail_level = ?, p.enabled = ?, p.expires_at = ?, p.updated_at = ?
		  WHERE p.id = ? AND LOWER(u.username) = ?`,
		strings.TrimSpace(label), level, enabled, expiresAt, time.Now().Unix(),
		id, strings.ToLower(strings.TrimSpace(userEmail)),
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RotateCalendarPublicLinkToken replaces the secret token so the previous URL stops working.
func (d *SQLDirectory) RotateCalendarPublicLinkToken(id int64, userEmail string) (CalendarPublicLink, bool, error) {
	token, err := generateCalendarShareToken()
	if err != nil {
		return CalendarPublicLink{}, false, err
	}
	res, err := d.db.Exec(
		`UPDATE calendar_public_links p
		   JOIN users u ON u.id = p.user_id
		    SET p.token = ?, p.updated_at = ?
		  WHERE p.id = ? AND LOWER(u.username) = ?`,
		token, time.Now().Unix(), id, strings.ToLower(strings.TrimSpace(userEmail)),
	)
	if err != nil {
		return CalendarPublicLink{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return CalendarPublicLink{}, false, err
	}
	return d.GetCalendarPublicLinkByID(id, userEmail)
}

// TouchCalendarPublicLink increments access_count and sets last_accessed_at.
func (d *SQLDirectory) TouchCalendarPublicLink(id int64, atUnix int64) error {
	_, err := d.db.Exec(
		`UPDATE calendar_public_links SET last_accessed_at = ?, access_count = access_count + 1 WHERE id = ?`,
		atUnix, id,
	)
	return err
}

// DeleteCalendarPublicLink removes a public share link (owner-scoped when userEmail is non-empty).
func (d *SQLDirectory) DeleteCalendarPublicLink(id int64, userEmail string) (bool, error) {
	query := `DELETE p FROM calendar_public_links p JOIN users u ON u.id = p.user_id WHERE p.id = ?`
	args := []any{id}
	if strings.TrimSpace(userEmail) != "" {
		query += ` AND LOWER(u.username) = ?`
		args = append(args, strings.ToLower(strings.TrimSpace(userEmail)))
	}
	res, err := d.db.Exec(query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// NormalizeSubscriptionURL converts webcal:// and webcals:// schemes to https:// and validates length.
func NormalizeSubscriptionURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 2048 {
		return "", fmt.Errorf("directory: invalid subscription URL length")
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "webcal://"):
		s = "https://" + s[len("webcal://"):]
	case strings.HasPrefix(lower, "webcals://"):
		s = "https://" + s[len("webcals://"):]
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("directory: subscription URL must be http, https, or webcal")
	}
	return u.String(), nil
}

func (d *SQLDirectory) lookupUserID(email string) (int64, bool, error) {
	var id int64
	err := d.db.QueryRow(
		`SELECT id FROM users WHERE LOWER(username) = ?`,
		strings.ToLower(strings.TrimSpace(email)),
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

func generateCalendarShareToken() (string, error) {
	buf := make([]byte, 32)
	n, err := rand.Read(buf)
	if err != nil {
		return "", err
	}
	if n != len(buf) {
		return "", fmt.Errorf("directory: short random read %d", n)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func normalizeHexColor(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 7 && s[0] == '#' {
		return strings.ToLower(s)
	}
	return fallback
}

func subscriptionSelectCols(includeCache bool) string {
	cacheCol := `NULL`
	if includeCache {
		cacheCol = `s.cached_ics`
	}
	return `SELECT s.id, s.user_id, u.username, s.name, s.url, s.color, s.enabled,
	               s.refresh_interval_sec, s.etag, s.last_modified,
	               s.last_sync_at, s.next_sync_at, s.last_status, s.last_error,
	               s.event_count, ` + cacheCol + `, s.created_at, s.updated_at
	          FROM calendar_subscriptions s
	          JOIN users u ON u.id = s.user_id`
}

func scanCalendarSubscriptions(rows *sql.Rows, includeCache bool) ([]CalendarSubscription, error) {
	var out []CalendarSubscription
	for rows.Next() {
		sub, err := scanCalendarSubscriptionRow(rows, includeCache)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

func scanCalendarSubscriptionRow(row rowScanner, includeCache bool) (CalendarSubscription, error) {
	var s CalendarSubscription
	var cache []byte
	err := row.Scan(
		&s.ID, &s.UserID, &s.UserEmail, &s.Name, &s.URL, &s.Color, &s.Enabled,
		&s.RefreshIntervalSec, &s.ETag, &s.LastModified,
		&s.LastSyncAt, &s.NextSyncAt, &s.LastStatus, &s.LastError,
		&s.EventCount, &cache, &s.CreatedAt, &s.UpdatedAt,
	)
	if err != nil {
		return CalendarSubscription{}, err
	}
	if includeCache && len(cache) > 0 {
		s.CachedICS = append([]byte(nil), cache...)
	}
	return s, nil
}

func publicLinkSelectCols(includeToken bool) string {
	tokenExpr := `''`
	if includeToken {
		tokenExpr = `p.token`
	}
	return `SELECT p.id, p.user_id, u.username, p.calendar_id, p.label, ` + tokenExpr + `,
	               LEFT(p.token, 8), p.detail_level, p.enabled, p.expires_at,
	               p.last_accessed_at, p.access_count, p.created_at, p.updated_at
	          FROM calendar_public_links p
	          JOIN users u ON u.id = p.user_id`
}

func scanPublicLinkRows(rows *sql.Rows, includeToken bool) ([]CalendarPublicLink, error) {
	var out []CalendarPublicLink
	for rows.Next() {
		link, err := scanPublicLinkRow(rows, includeToken)
		if err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	return out, rows.Err()
}

func scanPublicLinkRow(row rowScanner, includeToken bool) (CalendarPublicLink, error) {
	var p CalendarPublicLink
	err := row.Scan(
		&p.ID, &p.UserID, &p.UserEmail, &p.CalendarID, &p.Label, &p.Token,
		&p.TokenPrefix, &p.DetailLevel, &p.Enabled, &p.ExpiresAt,
		&p.LastAccessedAt, &p.AccessCount, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return CalendarPublicLink{}, err
	}
	if !includeToken {
		p.Token = ""
	}
	return p, nil
}
