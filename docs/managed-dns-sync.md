---
title: Managed DNS Sync
description: Automate DNS record synchronization and drift remediation across shared DNS providers.
---

# Managed DNS Sync

Managed DNS Sync extends the shared DNS provider registry (`acme_dns_providers`) used by ACME DNS-01 and scheduled DKIM rotation so hermEX can synchronize prescribed mail DNS records and detect or repair drift automatically.

## Supported Providers

| Provider                   | Record Read              | Record Write (`MX`, `TXT`, `CNAME`, `SRV`, `A`, `AAAA`) | `TLSA` / `HTTPS` | Notes                                                                            |
|----------------------------|--------------------------|---------------------------------------------------------|------------------|----------------------------------------------------------------------------------|
| `cloudflare`               | Paginated zone listing   | Yes (`proxied: false` forced for mail hosts)            | Yes              | Uses `data` objects for `SRV`, `TLSA`, and `HTTPS` (`priority`/`target`/`value`) |
| `route53`                  | Paginated RRset listing  | Yes (XML `UPSERT`)                                      | Yes              | Splits TXT values above 255 bytes per RFC 1035                                   |
| `hetzner` (Cloud / Legacy) | Full zone read           | Yes                                                     | Cloud only       | Supports both `api.hetzner.cloud/v1` and legacy API; legacy rejects `HTTPS`      |
| `powerdns`                 | Full zone RRsets         | Yes (`PATCH` `REPLACE`)                                 | Yes              | Splits TXT values above 255 bytes                                                |
| `digitalocean`             | Paginated domain records | Yes                                                     | No               | Rejects `TLSA` and `HTTPS` writes with an explicit error                         |
| `rfc2136`                  | AXFR + targeted lookup   | Yes (TSIG supported)                                    | Yes              | Uses authoritative lookup when AXFR is disabled                                  |
| `webhook`                  | `action: "list"`         | Yes (`action: "set"`)                                   | Yes              | Signed with `X-Hermex-Signature-256` HMAC-SHA256                                 |
| `acmedns`                  | No                       | No                                                      | No               | Rejected explicitly because `acme-dns` only manages `_acme-challenge` TXT        |

## Safety Guarantees

- **Per-domain policy modes**: `disabled`, `detect_only`, and `auto_repair`.
- **Selectable record groups**: `mx`, `spf`, `dkim`, `dmarc`, `bimi`, `mtasts`, `autodiscover`, `wkd`, `dane`, `acme`, and `egress`. `bimi`, `dane`, and `egress` remain opt-in.
- **Non-destructive TXT merging**: On the zone apex (`@`), only `v=spf1*` TXT values are replaced; unrelated verification records (for example `google-site-verification=...`) are preserved verbatim.
- **Conflict protection**: If a prescribed `CNAME` host already carries an `A` or `AAAA` record, the sync reports `conflict` and leaves the existing host record untouched.
- **Placeholder and cross-zone safety**: Uninitialized DKIM/TLSA placeholders and out-of-zone targets (for example `_25._tcp.mail.otherzone.com`) are skipped without erroring unrelated records.

## Admin Panel, API, CLI, and MCP

- **Admin Panel**: Manage global scheduling and run history at `/admin/ui/dns-sync`, and run one-click dry-run previews or applies in the Domain Detail DNS tab.
- **REST API** (system admin only):
  - `GET/PUT /admin/dns-sync/settings`
  - `GET /admin/dns-sync/policies`
  - `GET/PUT /admin/dns-sync/domains/{domainID}`
  - `POST /admin/dns-sync/domains/{domainID}/plan` and `/apply`
  - `POST /admin/dns-sync/sweep`
  - `GET /admin/dns-sync/runs` and `/admin/dns-sync/runs/{id}`
- **CLI** (`hermex-admin`): `show-dns-sync-settings`, `set-dns-sync-settings`, `list-dns-sync-policies`, `show-domain-dns-sync`, `set-domain-dns-sync`, `plan-domain-dns-sync`, `apply-domain-dns-sync`, `run-dns-sync-sweep`, `list-dns-sync-runs`, `show-dns-sync-run`.
- **MCP**: `show_dns_sync_settings`, `set_dns_sync_settings`, `list_dns_sync_policies`, `show_domain_dns_sync`, `set_domain_dns_sync`, `plan_domain_dns_sync`, `apply_domain_dns_sync`, `run_dns_sync_sweep`, `list_dns_sync_runs`, `show_dns_sync_run`.

## Observability and Webhooks

- Prometheus metrics: `hermex_dns_sync_runs_total{trigger,status}`, `hermex_dns_sync_drift_domains`, and `hermex_dns_sync_drift_records`.
- Alert rule metrics: `dns_drift_domains` and `dns_sync_failures_recent`.
- Webhook events: `dns.sync.drift`, `dns.sync.repaired`, and `dns.sync.failed` (wildcard `dns.*`, `dns.sync.*`).
- Multi-node coordination: The scheduled loop uses MariaDB advisory lock `hermex_dns_sync`.
