package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpStorageOverviewIn struct {
	OrgID        int64  `json:"org_id,omitempty"`
	DomainID     int64  `json:"domain_id,omitempty"`
	Days         int    `json:"days,omitempty"`
	InactiveDays int    `json:"inactive_days,omitempty"`
	AccountKind  string `json:"account_kind,omitempty"`
	Top          int    `json:"top,omitempty"`
	Live         bool   `json:"live,omitempty"`
}

type mcpStorageChargebackIn struct {
	OrgID  int64  `json:"org_id,omitempty"`
	Days   int    `json:"days,omitempty"`
	Format string `json:"format,omitempty"`
}

type mcpChargebackRateIn struct {
	OrgID                  int64   `json:"org_id"`
	Currency               string  `json:"currency"`
	PricePerMailboxCents   int64   `json:"price_per_mailbox_cents"`
	PricePerSharedCents    int64   `json:"price_per_shared_cents"`
	IncludedGiBPerMailbox  float64 `json:"included_gib_per_mailbox"`
	PricePerGiBCents       int64   `json:"price_per_gib_cents"`
	PricePer1KOutboundCent int64   `json:"price_per_1k_outbound_cents"`
}

type mcpChargebackOrgIDIn struct {
	OrgID int64 `json:"org_id"`
}

type mcpStorageSettingsIn struct {
	Enabled             bool `json:"enabled"`
	SnapshotHourUTC     int  `json:"snapshot_hour_utc"`
	InactiveDaysDefault int  `json:"inactive_days_default"`
	RetentionDays       int  `json:"retention_days"`
}

func (s *Server) registerStorageAnalyticsMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerStorageAnalyticsReadMCPTools(srv, sess)
	s.registerStorageAnalyticsWriteMCPTools(srv, sess)
}

func (s *Server) registerStorageAnalyticsReadMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceRead, false, "storage_analytics_overview",
		"Get storage quota growth trends, top attachment types, inactive mailboxes, and mail volume",
		func(in mcpStorageOverviewIn) (string, string, any, error) {
			return http.MethodGet, buildStorageOverviewPath(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceRead, false, "storage_analytics_chargeback",
		"Generate an organization chargeback report in JSON or CSV format",
		func(in mcpStorageChargebackIn) (string, string, any, error) {
			q := url.Values{}
			if in.OrgID > 0 {
				q.Set("org_id", strconv.FormatInt(in.OrgID, 10))
			}
			if in.Days > 0 {
				q.Set("days", strconv.Itoa(in.Days))
			}
			if in.Format != "" {
				q.Set("format", in.Format)
			}
			return http.MethodGet, withQuery("/admin/storage-analytics/chargeback", q), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_chargeback_rates",
		"List global and organization-specific chargeback rate plans",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/storage-analytics/rates", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_storage_analytics_settings",
		"Show storage analytics snapshot schedule, inactivity threshold, and retention settings",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/storage-analytics/settings", nil, nil
		})
}

func (s *Server) registerStorageAnalyticsWriteMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_storage_snapshot",
		"Trigger an immediate storage usage and attachment snapshot across all mailboxes",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/storage-analytics/snapshot", map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_chargeback_rate",
		"Create or update a chargeback rate plan (org_id=0 sets the global default)",
		func(in mcpChargebackRateIn) (string, string, any, error) {
			if in.OrgID < 0 {
				return "", "", nil, fmt.Errorf("org_id must be >= 0")
			}
			body := directory.ChargebackRatePlan{
				OrgID: in.OrgID, Currency: in.Currency,
				PricePerMailboxCents: in.PricePerMailboxCents, PricePerSharedCents: in.PricePerSharedCents,
				IncludedGiBPerMailbox: in.IncludedGiBPerMailbox, PricePerGiBCents: in.PricePerGiBCents,
				PricePer1KOutboundCent: in.PricePer1KOutboundCent,
			}
			return http.MethodPut, fmt.Sprintf("/admin/storage-analytics/rates/%d", in.OrgID), body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_chargeback_rate",
		"Delete a chargeback rate plan by org_id",
		func(in mcpChargebackOrgIDIn) (string, string, any, error) {
			if in.OrgID < 0 {
				return "", "", nil, fmt.Errorf("org_id must be >= 0")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/storage-analytics/rates/%d", in.OrgID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_storage_analytics_settings",
		"Update storage analytics daily snapshot schedule, inactivity threshold, and retention days",
		func(in mcpStorageSettingsIn) (string, string, any, error) {
			body := directory.StorageAnalyticsSettings{
				Enabled: in.Enabled, SnapshotHourUTC: in.SnapshotHourUTC,
				InactiveDaysDefault: in.InactiveDaysDefault, RetentionDays: in.RetentionDays,
			}
			return http.MethodPut, "/admin/storage-analytics/settings", body, nil
		})
}

func buildStorageOverviewPath(in mcpStorageOverviewIn) string {
	q := url.Values{}
	if in.OrgID > 0 {
		q.Set("org_id", strconv.FormatInt(in.OrgID, 10))
	}
	if in.DomainID > 0 {
		q.Set("domain_id", strconv.FormatInt(in.DomainID, 10))
	}
	if in.Days > 0 {
		q.Set("days", strconv.Itoa(in.Days))
	}
	if in.InactiveDays > 0 {
		q.Set("inactive_days", strconv.Itoa(in.InactiveDays))
	}
	if in.AccountKind != "" {
		q.Set("account_kind", in.AccountKind)
	}
	if in.Top > 0 {
		q.Set("top", strconv.Itoa(in.Top))
	}
	if in.Live {
		q.Set("live", "1")
	}
	return withQuery("/admin/storage-analytics/overview", q)
}

func withQuery(path string, q url.Values) string {
	if enc := q.Encode(); enc != "" {
		return path + "?" + enc
	}
	return path
}
