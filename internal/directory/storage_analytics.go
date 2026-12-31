package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var currencyCodeRe = regexp.MustCompile(`^[A-Z]{3}$`)

// StorageAnalyticsSettings stores global schedule and retention settings for snapshots.
type StorageAnalyticsSettings struct {
	Enabled             bool  `json:"enabled"`
	SnapshotHourUTC     int   `json:"snapshot_hour_utc"`
	InactiveDaysDefault int   `json:"inactive_days_default"`
	RetentionDays       int   `json:"retention_days"`
	UpdatedAt           int64 `json:"updated_at"`
}

// ChargebackRatePlan defines pricing for org_id (0 = global default).
type ChargebackRatePlan struct {
	OrgID                  int64   `json:"org_id"`
	Currency               string  `json:"currency"`
	PricePerMailboxCents   int64   `json:"price_per_mailbox_cents"`
	PricePerSharedCents    int64   `json:"price_per_shared_cents"`
	IncludedGiBPerMailbox  float64 `json:"included_gib_per_mailbox"`
	PricePerGiBCents       int64   `json:"price_per_gib_cents"`
	PricePer1KOutboundCent int64   `json:"price_per_1k_outbound_cents"`
	UpdatedAt              int64   `json:"updated_at"`
}

// StorageUsageSnapshot captures one mailbox's usage on a UTC snapshot date.
type StorageUsageSnapshot struct {
	SnapshotDate    string `json:"snapshot_date"`
	UserID          int64  `json:"user_id"`
	UserEmail       string `json:"user_email"`
	DomainID        int64  `json:"domain_id"`
	OrgID           int64  `json:"org_id"`
	AccountKind     string `json:"account_kind"`
	UsedBytes       int64  `json:"used_bytes"`
	QuotaBytes      int64  `json:"quota_bytes"`
	MessageCount    int64  `json:"message_count"`
	AttachmentBytes int64  `json:"attachment_bytes"`
	AttachmentCount int64  `json:"attachment_count"`
	LastMessageAt   int64  `json:"last_message_at"`
	LastLoginAt     int64  `json:"last_login_at"`
	CreatedAt       int64  `json:"created_at"`
}

// StorageAttachmentStat captures attachment bytes/count for one file type.
type StorageAttachmentStat struct {
	SnapshotDate string `json:"snapshot_date"`
	UserID       int64  `json:"user_id"`
	DomainID     int64  `json:"domain_id"`
	OrgID        int64  `json:"org_id"`
	FileType     string `json:"file_type"`
	MimeType     string `json:"mime_type"`
	TotalBytes   int64  `json:"total_bytes"`
	ItemCount    int64  `json:"item_count"`
}

// StorageUserActivity joins directory account metadata with recent session timestamps.
type StorageUserActivity struct {
	UserID      int64  `json:"user_id"`
	UserEmail   string `json:"user_email"`
	DomainID    int64  `json:"domain_id"`
	DomainName  string `json:"domain_name"`
	OrgID       int64  `json:"org_id"`
	Maildir     string `json:"maildir"`
	Homeserver  int    `json:"homeserver"`
	Status      int    `json:"status"`
	DisplayType int    `json:"display_type"`
	AccountKind string `json:"account_kind"`
	LastLoginAt int64  `json:"last_login_at"`
}

// DomainMailVolume holds outbound and inbound message counts and byte totals.
type DomainMailVolume struct {
	DomainID      int64 `json:"domain_id"`
	OrgID         int64 `json:"org_id"`
	SentCount     int64 `json:"sent_count"`
	SentBytes     int64 `json:"sent_bytes"`
	ReceivedCount int64 `json:"received_count"`
	ReceivedBytes int64 `json:"received_bytes"`
}

// DefaultStorageAnalyticsSettings returns safe default analytics configuration.
func DefaultStorageAnalyticsSettings() StorageAnalyticsSettings {
	return StorageAnalyticsSettings{
		Enabled:             true,
		SnapshotHourUTC:     2,
		InactiveDaysDefault: 90,
		RetentionDays:       365,
	}
}

// ValidateStorageAnalyticsSettings enforces bounds for schedule and retention fields.
func ValidateStorageAnalyticsSettings(s StorageAnalyticsSettings) error {
	if s.SnapshotHourUTC < 0 || s.SnapshotHourUTC > 23 {
		return errors.New("directory: snapshot_hour_utc must be 0..23")
	}
	if s.InactiveDaysDefault < 1 || s.InactiveDaysDefault > 3650 {
		return errors.New("directory: inactive_days_default must be 1..3650")
	}
	if s.RetentionDays < 7 || s.RetentionDays > 3650 {
		return errors.New("directory: retention_days must be 7..3650")
	}
	return nil
}

// ValidateChargebackRatePlan validates currency code and non-negative unit rates.
func ValidateChargebackRatePlan(p ChargebackRatePlan) error {
	if p.OrgID < 0 {
		return errors.New("directory: org_id must be >= 0")
	}
	cur := strings.ToUpper(strings.TrimSpace(p.Currency))
	if !currencyCodeRe.MatchString(cur) {
		return errors.New("directory: currency must be a 3-letter ISO code")
	}
	if p.PricePerMailboxCents < 0 || p.PricePerSharedCents < 0 || p.PricePerGiBCents < 0 || p.PricePer1KOutboundCent < 0 {
		return errors.New("directory: rate prices must be >= 0")
	}
	if p.IncludedGiBPerMailbox < 0 || p.IncludedGiBPerMailbox > 100000 {
		return errors.New("directory: included_gib_per_mailbox out of range")
	}
	return nil
}

// GetStorageAnalyticsSettings returns persisted settings or defaults.
func (d *SQLDirectory) GetStorageAnalyticsSettings() (StorageAnalyticsSettings, bool, error) {
	var s StorageAnalyticsSettings
	var enabled int
	err := d.db.QueryRow(
		`SELECT enabled, snapshot_hour_utc, inactive_days_default, retention_days, updated_at
		   FROM storage_analytics_settings WHERE id = 1`,
	).Scan(&enabled, &s.SnapshotHourUTC, &s.InactiveDaysDefault, &s.RetentionDays, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultStorageAnalyticsSettings(), false, nil
	}
	if err != nil {
		return StorageAnalyticsSettings{}, false, err
	}
	s.Enabled = enabled != 0
	return s, true, nil
}

// SetStorageAnalyticsSettings validates and saves global analytics settings.
func (d *SQLDirectory) SetStorageAnalyticsSettings(s StorageAnalyticsSettings) error {
	if err := ValidateStorageAnalyticsSettings(s); err != nil {
		return err
	}
	en := 0
	if s.Enabled {
		en = 1
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`INSERT INTO storage_analytics_settings (id, enabled, snapshot_hour_utc, inactive_days_default, retention_days, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   snapshot_hour_utc = VALUES(snapshot_hour_utc),
		   inactive_days_default = VALUES(inactive_days_default),
		   retention_days = VALUES(retention_days),
		   updated_at = VALUES(updated_at)`,
		en, s.SnapshotHourUTC, s.InactiveDaysDefault, s.RetentionDays, now,
	)
	return err
}

// UpsertChargebackRatePlan validates and saves a global or org-scoped rate plan.
func (d *SQLDirectory) UpsertChargebackRatePlan(p ChargebackRatePlan) error {
	p.Currency = strings.ToUpper(strings.TrimSpace(p.Currency))
	if err := ValidateChargebackRatePlan(p); err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`INSERT INTO chargeback_rate_plans
		   (org_id, currency, price_per_mailbox_cents, price_per_shared_cents, included_gib_per_mailbox, price_per_gib_cents, price_per_1k_outbound_cents, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   currency = VALUES(currency),
		   price_per_mailbox_cents = VALUES(price_per_mailbox_cents),
		   price_per_shared_cents = VALUES(price_per_shared_cents),
		   included_gib_per_mailbox = VALUES(included_gib_per_mailbox),
		   price_per_gib_cents = VALUES(price_per_gib_cents),
		   price_per_1k_outbound_cents = VALUES(price_per_1k_outbound_cents),
		   updated_at = VALUES(updated_at)`,
		p.OrgID, p.Currency, p.PricePerMailboxCents, p.PricePerSharedCents, p.IncludedGiBPerMailbox, p.PricePerGiBCents, p.PricePer1KOutboundCent, now,
	)
	return err
}

// GetChargebackRatePlan loads a rate plan for orgID (0 for global default).
func (d *SQLDirectory) GetChargebackRatePlan(orgID int64) (ChargebackRatePlan, bool, error) {
	var p ChargebackRatePlan
	err := d.db.QueryRow(
		`SELECT org_id, currency, price_per_mailbox_cents, price_per_shared_cents, included_gib_per_mailbox, price_per_gib_cents, price_per_1k_outbound_cents, updated_at
		   FROM chargeback_rate_plans WHERE org_id = ?`, orgID,
	).Scan(&p.OrgID, &p.Currency, &p.PricePerMailboxCents, &p.PricePerSharedCents, &p.IncludedGiBPerMailbox, &p.PricePerGiBCents, &p.PricePer1KOutboundCent, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ChargebackRatePlan{}, false, nil
	}
	if err != nil {
		return ChargebackRatePlan{}, false, err
	}
	return p, true, nil
}

// ListChargebackRatePlans returns all rate plans ordered by org_id.
func (d *SQLDirectory) ListChargebackRatePlans() (out []ChargebackRatePlan, err error) {
	rows, err := d.db.Query(
		`SELECT org_id, currency, price_per_mailbox_cents, price_per_shared_cents, included_gib_per_mailbox, price_per_gib_cents, price_per_1k_outbound_cents, updated_at
		   FROM chargeback_rate_plans ORDER BY org_id`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var p ChargebackRatePlan
		if err := rows.Scan(&p.OrgID, &p.Currency, &p.PricePerMailboxCents, &p.PricePerSharedCents, &p.IncludedGiBPerMailbox, &p.PricePerGiBCents, &p.PricePer1KOutboundCent, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteChargebackRatePlan deletes an org-specific rate plan override.
func (d *SQLDirectory) DeleteChargebackRatePlan(orgID int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM chargeback_rate_plans WHERE org_id = ?`, orgID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpsertStorageUsageSnapshot writes or replaces a mailbox's snapshot for snapshot_date.
func (d *SQLDirectory) UpsertStorageUsageSnapshot(s StorageUsageSnapshot) error {
	now := s.CreatedAt
	if now == 0 {
		now = time.Now().Unix()
	}
	_, err := d.db.Exec(
		`INSERT INTO storage_usage_snapshots
		   (snapshot_date, user_id, user_email, domain_id, org_id, account_kind, used_bytes, quota_bytes, message_count, attachment_bytes, attachment_count, last_message_at, last_login_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   user_email = VALUES(user_email),
		   domain_id = VALUES(domain_id),
		   org_id = VALUES(org_id),
		   account_kind = VALUES(account_kind),
		   used_bytes = VALUES(used_bytes),
		   quota_bytes = VALUES(quota_bytes),
		   message_count = VALUES(message_count),
		   attachment_bytes = VALUES(attachment_bytes),
		   attachment_count = VALUES(attachment_count),
		   last_message_at = VALUES(last_message_at),
		   last_login_at = VALUES(last_login_at),
		   created_at = VALUES(created_at)`,
		s.SnapshotDate, s.UserID, strings.ToLower(strings.TrimSpace(s.UserEmail)), s.DomainID, s.OrgID, s.AccountKind,
		s.UsedBytes, s.QuotaBytes, s.MessageCount, s.AttachmentBytes, s.AttachmentCount, s.LastMessageAt, s.LastLoginAt, now,
	)
	return err
}

// ReplaceStorageAttachmentStats replaces a mailbox's attachment breakdown for snapshotDate.
func (d *SQLDirectory) ReplaceStorageAttachmentStats(snapshotDate string, userID, domainID, orgID int64, items []StorageAttachmentStat) (err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if _, err = tx.Exec(`DELETE FROM storage_attachment_stats WHERE snapshot_date = ? AND user_id = ?`, snapshotDate, userID); err != nil {
		return err
	}
	for i := range items {
		it := items[i]
		ft := strings.ToLower(strings.TrimSpace(it.FileType))
		if ft == "" {
			ft = "unknown"
		}
		if _, err = tx.Exec(
			`INSERT INTO storage_attachment_stats (snapshot_date, user_id, domain_id, org_id, file_type, mime_type, total_bytes, item_count)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			snapshotDate, userID, domainID, orgID, ft, it.MimeType, it.TotalBytes, it.ItemCount,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListStorageUsageSnapshots returns usage snapshots filtered by date window and optional org/domain.
func (d *SQLDirectory) ListStorageUsageSnapshots(sinceDate, untilDate string, orgID, domainID int64) (out []StorageUsageSnapshot, err error) {
	clauses := []string{"snapshot_date >= ?", "snapshot_date <= ?"}
	args := []any{sinceDate, untilDate}
	if orgID > 0 {
		clauses = append(clauses, "org_id = ?")
		args = append(args, orgID)
	}
	if domainID > 0 {
		clauses = append(clauses, "domain_id = ?")
		args = append(args, domainID)
	}
	rows, err := d.readQuery(
		// #nosec G202 -- static SQL clause assembly; values are parameterized
		`SELECT snapshot_date, user_id, user_email, domain_id, org_id, account_kind, used_bytes, quota_bytes, message_count, attachment_bytes, attachment_count, last_message_at, last_login_at, created_at
		   FROM storage_usage_snapshots
		  WHERE `+strings.Join(clauses, " AND ")+`
		  ORDER BY snapshot_date, org_id, domain_id, user_email`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var s StorageUsageSnapshot
		if err := rows.Scan(&s.SnapshotDate, &s.UserID, &s.UserEmail, &s.DomainID, &s.OrgID, &s.AccountKind, &s.UsedBytes, &s.QuotaBytes, &s.MessageCount, &s.AttachmentBytes, &s.AttachmentCount, &s.LastMessageAt, &s.LastLoginAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListStorageAttachmentStats returns attachment stats for a snapshot date and optional org/domain.
func (d *SQLDirectory) ListStorageAttachmentStats(snapshotDate string, orgID, domainID int64) (out []StorageAttachmentStat, err error) {
	clauses := []string{"snapshot_date = ?"}
	args := []any{snapshotDate}
	if orgID > 0 {
		clauses = append(clauses, "org_id = ?")
		args = append(args, orgID)
	}
	if domainID > 0 {
		clauses = append(clauses, "domain_id = ?")
		args = append(args, domainID)
	}
	rows, err := d.readQuery(
		// #nosec G202 -- static SQL clause assembly; values are parameterized
		`SELECT snapshot_date, user_id, domain_id, org_id, file_type, mime_type, total_bytes, item_count
		   FROM storage_attachment_stats
		  WHERE `+strings.Join(clauses, " AND ")+`
		  ORDER BY total_bytes DESC`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var a StorageAttachmentStat
		if err := rows.Scan(&a.SnapshotDate, &a.UserID, &a.DomainID, &a.OrgID, &a.FileType, &a.MimeType, &a.TotalBytes, &a.ItemCount); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// PruneStorageAnalytics deletes snapshot and attachment rows older than cutoffDate.
func (d *SQLDirectory) PruneStorageAnalytics(cutoffDate string) (int64, error) {
	res1, err := d.db.Exec(`DELETE FROM storage_usage_snapshots WHERE snapshot_date < ?`, cutoffDate)
	if err != nil {
		return 0, err
	}
	n1, err := res1.RowsAffected()
	if err != nil {
		return 0, err
	}
	res2, err := d.db.Exec(`DELETE FROM storage_attachment_stats WHERE snapshot_date < ?`, cutoffDate)
	if err != nil {
		return n1, err
	}
	n2, err := res2.RowsAffected()
	return n1 + n2, err
}

// ListStorageUserActivity returns all mailbox accounts with account classification
// and latest authentication timestamp across last_login_at, webmail_sessions, and oauth_grants.
func (d *SQLDirectory) ListStorageUserActivity() (out []StorageUserActivity, err error) {
	rows, err := d.readQuery(
		`SELECT u.id, u.username, u.domain_id, dm.domainname, dm.org_id, u.maildir, u.homeserver, u.address_status, u.display_type,
		        GREATEST(
		            COALESCE(u.last_login_at, 0),
		            COALESCE((SELECT MAX(GREATEST(ws.created_at, ws.last_active)) FROM webmail_sessions ws WHERE ws.email = u.username), 0),
		            COALESCE((SELECT MAX(og.last_used_at) FROM oauth_grants og WHERE og.user_id = u.id), 0)
		        ) AS last_seen
		   FROM users u
		   JOIN domains dm ON dm.id = u.domain_id
		  WHERE u.maildir <> '' AND u.display_type <> ?
		  ORDER BY dm.org_id, dm.domainname, u.username`,
		dtDistlist,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var r StorageUserActivity
		if err := rows.Scan(&r.UserID, &r.UserEmail, &r.DomainID, &r.DomainName, &r.OrgID, &r.Maildir, &r.Homeserver, &r.Status, &r.DisplayType, &r.LastLoginAt); err != nil {
			return nil, err
		}
		r.Maildir = d.storePath(r.Maildir)
		r.AccountKind = classifyAccountKind(r.Status, r.DisplayType)
		out = append(out, r)
	}
	return out, rows.Err()
}

func classifyAccountKind(status, displayType int) string {
	switch {
	case displayType == dtRoom:
		return "room"
	case displayType == dtEquipment:
		return "equipment"
	case status == UserStatusShared:
		return "shared"
	default:
		return "user"
	}
}

// ListDomainMailVolume aggregates sent and received volume from message_traces over [startUnix, endUnix].
func (d *SQLDirectory) ListDomainMailVolume(startUnix, endUnix int64) ([]DomainMailVolume, error) {
	byDom := map[int64]*DomainMailVolume{}
	domOrgs, err := d.domainOrgMap()
	if err != nil {
		return nil, err
	}
	if err := d.scanVolumeDirection(startUnix, endUnix, "sender_domain_id", domOrgs, byDom, true); err != nil {
		return nil, err
	}
	if err := d.scanVolumeDirection(startUnix, endUnix, "recipient_domain_id", domOrgs, byDom, false); err != nil {
		return nil, err
	}
	out := make([]DomainMailVolume, 0, len(byDom))
	for _, v := range byDom {
		out = append(out, *v)
	}
	return out, nil
}

func (d *SQLDirectory) domainOrgMap() (out map[int64]int64, err error) {
	out = map[int64]int64{}
	rows, err := d.readQuery(`SELECT id, org_id FROM domains`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var id, orgID int64
		if err := rows.Scan(&id, &orgID); err != nil {
			return nil, err
		}
		out[id] = orgID
	}
	return out, rows.Err()
}

func (d *SQLDirectory) scanVolumeDirection(startUnix, endUnix int64, domCol string, domOrgs map[int64]int64, byDom map[int64]*DomainMailVolume, outbound bool) (err error) {
	if domCol != "sender_domain_id" && domCol != "recipient_domain_id" {
		return fmt.Errorf("directory: invalid volume column %q", domCol)
	}
	rows, err := d.readQuery(
		// #nosec G202 -- domCol is restricted to two static literals above
		`SELECT `+domCol+`, COUNT(*), COALESCE(SUM(size_bytes), 0)
		   FROM message_traces
		  WHERE started_at >= ? AND started_at <= ? AND `+domCol+` > 0
		  GROUP BY `+domCol,
		startUnix, endUnix,
	)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var domID, cnt, total int64
		if err := rows.Scan(&domID, &cnt, &total); err != nil {
			return err
		}
		entry := byDom[domID]
		if entry == nil {
			entry = &DomainMailVolume{DomainID: domID, OrgID: domOrgs[domID]}
			byDom[domID] = entry
		}
		if outbound {
			entry.SentCount += cnt
			entry.SentBytes += total
		} else {
			entry.ReceivedCount += cnt
			entry.ReceivedBytes += total
		}
	}
	return rows.Err()
}
