# Organization Storage Analytics, Usage Metering, and Chargeback

This guide describes how hermEX collects daily mailbox storage and attachment statistics across single-node and clustered pods, detects inactive accounts, aggregates mail volume, and exports organization-level chargeback reports.

## Data Collection and Schema

Migration `0134_storage_analytics_chargeback.sql` adds:

- `users.last_login_at`: updated on successful authentication (`Authenticate`, app passwords, and OAuth2/XOAUTH2) with a 15-minute write throttle.
- `storage_usage_snapshots`: one row per mailbox per UTC snapshot date with `used_bytes`, `quota_bytes`, `message_count`, `attachment_bytes`, `attachment_count`, `last_message_at`, `last_login_at`, and `account_kind` (`user`, `shared`, `room`, `equipment`).
- `storage_attachment_stats`: per-mailbox daily breakdown by normalized file extension and MIME type.
- `chargeback_rate_plans`: global default pricing (`org_id = 0`) and per-organization overrides (`currency`, `price_per_mailbox_cents`, `price_per_shared_cents`, `included_gib_per_mailbox`, `price_per_gib_cents`, `price_per_1k_outbound_cents`).
- `storage_analytics_settings`: global schedule (`enabled`, `snapshot_hour_utc`), default inactivity threshold (`inactive_days_default`), and retention (`retention_days`).

In `cmd/admin`, a background scheduler polls every 10 minutes and runs one daily UTC snapshot under `directory.LockStorageAnalytics`. For mailboxes hosted on remote cluster nodes, `ClusterMailboxStore.GetStorageAnalytics` fetches stats over the signed read-only `storage_analytics` pod-bridge RPC.

## Analytics and Chargeback Semantics

- **Growth trend**: aggregates daily used bytes, quota bytes, mailbox count, net delta, bytes per day, growth percentage, and projected days to full.
- **Top attachments**: sums bytes and item counts across the latest snapshot date in scope, sorted descending by total bytes.
- **Inactive mailboxes**: compares `max(last_login_at, webmail_sessions.created_at, oauth_grants.last_used_at, last_message_at)` against `inactive_days` (default `90`), filterable by `account_kind`.
- **Mail volume**: aggregates sent and received counts and byte totals from `message_traces` over the selected lookback window.
- **Chargeback calculation**: resolves the organization override rate plan or falls back to `org_id = 0`. Rooms and equipment are reported separately (`resource_mailboxes`) and excluded from paid mailbox/shared charges. CSV exports neutralize leading spreadsheet formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`).

## Admin Panel, REST API, CLI, and MCP

- **Admin UI**: `/admin/ui/storage-analytics` (read-only system auditors and scoped org/domain admins can view reports; only system admins can trigger snapshots or edit rates and settings).
- **REST API**:
  - `GET /admin/storage-analytics/overview` (`org_id`, `domain_id`, `days`, `inactive_days`, `account_kind`, `top`, `live=1`)
  - `GET /admin/storage-analytics/chargeback` (`org_id`, `days`, `format=json|csv`)
  - `POST /admin/storage-analytics/snapshot`
  - `GET /admin/storage-analytics/rates`, `PUT /admin/storage-analytics/rates/{orgID}`, `DELETE /admin/storage-analytics/rates/{orgID}`
  - `GET /admin/storage-analytics/settings`, `PUT /admin/storage-analytics/settings`
- **CLI**: `storage-analytics-overview`, `storage-analytics-chargeback`, `run-storage-snapshot`, `list-chargeback-rates`, `set-chargeback-rate`, `delete-chargeback-rate`, `show-storage-analytics-settings`, `set-storage-analytics-settings`.
- **MCP**: `storage_analytics_overview`, `storage_analytics_chargeback`, `run_storage_snapshot`, `list_chargeback_rates`, `set_chargeback_rate`, `delete_chargeback_rate`, `show_storage_analytics_settings`, `set_storage_analytics_settings`.
