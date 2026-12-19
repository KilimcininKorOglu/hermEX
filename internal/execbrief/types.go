// Package execbrief builds Automated Executive Security & Delivery Brief reports
// and renders them as JSON, XSS-safe HTML, plain text, pure-Go PDF 1.4, and RFC 5322 email.
package execbrief

import (
	"context"
	"net"
	"time"

	"hermex/internal/directory"
)

// DNSLookup defines the read-only TXT lookup surface used for live SPF/DKIM/DMARC/BIMI checks.
type DNSLookup interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// MailboxQuota describes one mailbox's storage usage and limit in bytes.
type MailboxQuota struct {
	Username   string
	DomainID   int64
	UsedBytes  int64
	QuotaBytes int64
}

// Directory declares the read/snapshot directory operations consumed by Build.
// *directory.SQLDirectory implements this interface directly.
type Directory interface {
	ListDomains() ([]directory.DomainInfo, error)
	OrgDomainIDs(orgID int64) ([]int64, error)
	ListUsers() ([]directory.UserInfo, error)
	GetUser(username string) (directory.UserDetail, bool, error)
	QueryExecutiveBriefMetrics(domainIDs []int64, startUnix, endUnix int64) (directory.BriefMetrics, error)
	UpsertExecutiveQuotaSnapshot(snap directory.ExecutiveQuotaSnapshot) error
	ListExecutiveQuotaSnapshots(domainIDs []int64, sinceDate string) ([]directory.ExecutiveQuotaSnapshot, error)
}

// QuotaFunc reads storage usage and limit in bytes for one mailbox maildir.
type QuotaFunc func(maildir string) (usedBytes int64, limitBytes int64, err error)

// Deps bundles dependencies for building one executive security brief.
type Deps struct {
	Dir      Directory
	Quota    QuotaFunc
	Resolver DNSLookup
	Now      func() time.Time
}

// BuildOptions controls scope, lookback period, DNS probing, and snapshot persistence.
type BuildOptions struct {
	ScopeType     string
	ScopeID       int64
	LookbackDays  int
	LiveDNSChecks bool
	SaveSnapshot  bool
	PolicyName    string
}

// ThreatSummary aggregates blocked threats and week-over-week deltas.
type ThreatSummary struct {
	TotalMessages     int `json:"total_messages"`
	DeliveredMessages int `json:"delivered_messages"`
	BounceCount       int `json:"bounce_count"`
	SpamBlocked       int `json:"spam_blocked"`
	AVQuarantined     int `json:"av_quarantined"`
	AntiBECEvents     int `json:"antibec_events"`
	ZAPRemediated     int `json:"zap_remediated"`
	PhishingReports   int `json:"phishing_reports"`
	TotalBlocked      int `json:"total_blocked"`
	PrevTotalBlocked  int `json:"prev_total_blocked"`
	BlockedDeltaPct   int `json:"blocked_delta_pct"`
	DeliveryRatePct   int `json:"delivery_rate_pct"`
}

// DLPSummary summarizes Data Loss Prevention incidents by enforcement action.
type DLPSummary struct {
	Total      int                         `json:"total"`
	PrevTotal  int                         `json:"prev_total"`
	DeltaPct   int                         `json:"delta_pct"`
	Block      int                         `json:"block"`
	Quarantine int                         `json:"quarantine"`
	Warn       int                         `json:"warn"`
	Allow      int                         `json:"allow"`
	TopRules   []directory.BriefNamedCount `json:"top_rules"`
}

// DomainCompliance details the hybrid 0-100 authentication posture score for one domain.
type DomainCompliance struct {
	Domain        string   `json:"domain"`
	Score         int      `json:"score"`
	Grade         string   `json:"grade"`
	PostureScore  int      `json:"posture_score"`
	TrafficScore  int      `json:"traffic_score"`
	TrafficUsed   bool     `json:"traffic_used"`
	DNSChecked    bool     `json:"dns_checked"`
	SPFRecordOK   bool     `json:"spf_record_ok"`
	DKIMActive    bool     `json:"dkim_active"`
	DKIMSelector  string   `json:"dkim_selector,omitempty"`
	DKIMRecordOK  bool     `json:"dkim_record_ok"`
	DMARCPolicy   string   `json:"dmarc_policy"`
	BIMIRecordOK  bool     `json:"bimi_record_ok"`
	DMARCMessages int64    `json:"dmarc_messages"`
	SPFPassPct    float64  `json:"spf_pass_pct"`
	DKIMPassPct   float64  `json:"dkim_pass_pct"`
	DMARCPassPct  float64  `json:"dmarc_pass_pct"`
	TLSPassPct    float64  `json:"tls_pass_pct"`
	TLSSessions   int64    `json:"tls_sessions"`
	Notes         []string `json:"notes,omitempty"`
}

// ComplianceSummary aggregates authentication posture across all domains in scope.
type ComplianceSummary struct {
	AverageScore int                `json:"average_score"`
	Grade        string             `json:"grade"`
	Domains      []DomainCompliance `json:"domains"`
}

// QuotaTrendPoint represents one daily storage usage sample.
type QuotaTrendPoint struct {
	Date           string `json:"date"`
	UsedBytes      int64  `json:"used_bytes"`
	QuotaBytes     int64  `json:"quota_bytes"`
	UsagePct       int    `json:"usage_pct"`
	MailboxCount   int    `json:"mailbox_count"`
	Over80PctCount int    `json:"over_80pct_count"`
}

// MailboxQuotaAlert flags one mailbox nearing or exceeding its storage quota.
type MailboxQuotaAlert struct {
	Username   string `json:"username"`
	UsedBytes  int64  `json:"used_bytes"`
	QuotaBytes int64  `json:"quota_bytes"`
	UsagePct   int    `json:"usage_pct"`
}

// QuotaSummary reports aggregate mailbox utilization, trend points, and high-usage alerts.
type QuotaSummary struct {
	TotalUsedBytes  int64               `json:"total_used_bytes"`
	TotalQuotaBytes int64               `json:"total_quota_bytes"`
	UsagePct        int                 `json:"usage_pct"`
	MailboxCount    int                 `json:"mailbox_count"`
	Over80PctCount  int                 `json:"over_80pct_count"`
	GrowthPct       int                 `json:"growth_pct"`
	Trend           []QuotaTrendPoint   `json:"trend"`
	TopMailboxes    []MailboxQuotaAlert `json:"top_mailboxes"`
}

// Report is the complete structured payload rendered into JSON, HTML, plain text, and PDF.
type Report struct {
	Title       string                      `json:"title"`
	ScopeType   string                      `json:"scope_type"`
	ScopeID     int64                       `json:"scope_id"`
	ScopeLabel  string                      `json:"scope_label"`
	DomainCount int                         `json:"domain_count"`
	PeriodStart int64                       `json:"period_start"`
	PeriodEnd   int64                       `json:"period_end"`
	GeneratedAt int64                       `json:"generated_at"`
	Threats     ThreatSummary               `json:"threats"`
	TopTargets  []directory.BriefTargetStat `json:"top_targets"`
	TopViruses  []directory.BriefNamedCount `json:"top_viruses"`
	DLP         DLPSummary                  `json:"dlp"`
	Compliance  ComplianceSummary           `json:"compliance"`
	Quota       QuotaSummary                `json:"quota"`
	Notes       []string                    `json:"notes,omitempty"`
}

func defaultResolver(r DNSLookup) DNSLookup {
	if r != nil {
		return r
	}
	return net.DefaultResolver
}
