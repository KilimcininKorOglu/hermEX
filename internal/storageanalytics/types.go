package storageanalytics

import "hermex/internal/directory"

// Directory is the narrow directory interface needed by the analytics engine.
type Directory interface {
	ListOrgs() ([]directory.OrgInfo, error)
	ListDomains() ([]directory.DomainInfo, error)
	GetStorageAnalyticsSettings() (directory.StorageAnalyticsSettings, bool, error)
	ListStorageUserActivity() ([]directory.StorageUserActivity, error)
	UpsertStorageUsageSnapshot(s directory.StorageUsageSnapshot) error
	ReplaceStorageAttachmentStats(snapshotDate string, userID, domainID, orgID int64, items []directory.StorageAttachmentStat) error
	ListStorageUsageSnapshots(sinceDate, untilDate string, orgID, domainID int64) ([]directory.StorageUsageSnapshot, error)
	ListStorageAttachmentStats(snapshotDate string, orgID, domainID int64) ([]directory.StorageAttachmentStat, error)
	PruneStorageAnalytics(cutoffDate string) (int64, error)
	ListDomainMailVolume(startUnix, endUnix int64) ([]directory.DomainMailVolume, error)
	ListChargebackRatePlans() ([]directory.ChargebackRatePlan, error)
}

// GrowthPoint represents daily aggregate storage consumption.
type GrowthPoint struct {
	Date       string `json:"date"`
	UsedBytes  int64  `json:"used_bytes"`
	QuotaBytes int64  `json:"quota_bytes"`
	Mailboxes  int    `json:"mailboxes"`
}

// GrowthTrend summarizes storage expansion across the requested window.
type GrowthTrend struct {
	Points             []GrowthPoint `json:"points"`
	StartBytes         int64         `json:"start_bytes"`
	EndBytes           int64         `json:"end_bytes"`
	DeltaBytes         int64         `json:"delta_bytes"`
	BytesPerDay        int64         `json:"bytes_per_day"`
	GrowthPct          float64       `json:"growth_pct"`
	ProjectedDaysToFul int           `json:"projected_days_to_full"`
}

// AttachmentSummary aggregates storage used by one file type.
type AttachmentSummary struct {
	FileType   string `json:"file_type"`
	MimeType   string `json:"mime_type"`
	TotalBytes int64  `json:"total_bytes"`
	ItemCount  int64  `json:"item_count"`
}

// InactiveMailbox describes a mailbox with no recent login or message activity.
type InactiveMailbox struct {
	UserEmail     string `json:"user_email"`
	DomainName    string `json:"domain_name"`
	OrgID         int64  `json:"org_id"`
	AccountKind   string `json:"account_kind"`
	UsedBytes     int64  `json:"used_bytes"`
	QuotaBytes    int64  `json:"quota_bytes"`
	LastLoginAt   int64  `json:"last_login_at"`
	LastMessageAt int64  `json:"last_message_at"`
	InactiveDays  int    `json:"inactive_days"`
}

// VolumeSummary aggregates inbound/outbound mail volume for one scope.
type VolumeSummary struct {
	OrgID         int64  `json:"org_id"`
	OrgName       string `json:"org_name"`
	SentCount     int64  `json:"sent_count"`
	SentBytes     int64  `json:"sent_bytes"`
	ReceivedCount int64  `json:"received_count"`
	ReceivedBytes int64  `json:"received_bytes"`
}

// OverviewReport combines growth trend, attachment breakdown, inactive accounts, and volume.
type OverviewReport struct {
	SnapshotDate      string              `json:"snapshot_date"`
	Live              bool                `json:"live"`
	OrgID             int64               `json:"org_id"`
	DomainID          int64               `json:"domain_id"`
	Days              int                 `json:"days"`
	InactiveDaysLimit int                 `json:"inactive_days_limit"`
	TotalUsedBytes    int64               `json:"total_used_bytes"`
	TotalQuotaBytes   int64               `json:"total_quota_bytes"`
	TotalMailboxes    int                 `json:"total_mailboxes"`
	Growth            GrowthTrend         `json:"growth"`
	TopAttachments    []AttachmentSummary `json:"top_attachments"`
	InactiveMailboxes []InactiveMailbox   `json:"inactive_mailboxes"`
	Volume            []VolumeSummary     `json:"volume"`
}

// ChargebackRow holds calculated monthly billing metrics for one organization.
type ChargebackRow struct {
	OrgID                 int64   `json:"org_id"`
	OrgName               string  `json:"org_name"`
	Currency              string  `json:"currency"`
	UserMailboxes         int     `json:"user_mailboxes"`
	SharedMailboxes       int     `json:"shared_mailboxes"`
	ResourceMailboxes     int     `json:"resource_mailboxes"`
	UsedBytes             int64   `json:"used_bytes"`
	UsedGiB               float64 `json:"used_gib"`
	IncludedGiB           float64 `json:"included_gib"`
	OverageGiB            float64 `json:"overage_gib"`
	OutboundCount         int64   `json:"outbound_count"`
	InboundCount          int64   `json:"inbound_count"`
	MailboxChargeCents    int64   `json:"mailbox_charge_cents"`
	SharedChargeCents     int64   `json:"shared_charge_cents"`
	StorageChargeCents    int64   `json:"storage_charge_cents"`
	OutboundChargeCents   int64   `json:"outbound_charge_cents"`
	TotalChargeCents      int64   `json:"total_charge_cents"`
	RateSource            string  `json:"rate_source"`
	PricePerMailboxCents  int64   `json:"price_per_mailbox_cents"`
	PricePerSharedCents   int64   `json:"price_per_shared_cents"`
	PricePerGiBCents      int64   `json:"price_per_gib_cents"`
	PricePer1KOutboundCnt int64   `json:"price_per_1k_outbound_cents"`
}

// ChargebackReport wraps per-organization billing rows for one period.
type ChargebackReport struct {
	SnapshotDate string          `json:"snapshot_date"`
	Days         int             `json:"days"`
	SinceDate    string          `json:"since_date"`
	UntilDate    string          `json:"until_date"`
	Rows         []ChargebackRow `json:"rows"`
}
