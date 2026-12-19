---
title: Automated Executive Security Brief
sidebar_label: Executive Security Brief
description: Scheduled weekly HTML and PDF security, DLP, authentication compliance, and mailbox quota trend reports for organization and domain administrators.
---

# Automated Executive Security Brief

hermEX delivers automated weekly security and delivery summary emails in HTML, plain text, and optional PDF 1.4 attachment format. Administrators configure policies at global, organization, or domain scope through the Admin Panel, REST API, CLI (`hermex-admin`), and MCP (`/admin/mcp`).

## Report Sections and Scoring

Each brief compares the selected lookback window (default `7` days, range `1..90`) against the immediately preceding window of the same length:

1. **Threat Summary**: Total messages, delivered count and rate, bounces/failures, spam blocked, antivirus quarantine events, Anti-BEC hits, Zero-Hour Auto Purge (ZAP) remediations, phishing reports, and week-over-week delta percentage.
2. **Top Targeted Users**: Ranked recipients across spam blocks, Anti-BEC events, and ZAP remediations.
3. **Top Malware Signatures**: Most frequent ClamAV detections inside the scope and period.
4. **DLP Incident Breakdown**: Counts grouped by `block`, `quarantine`, `warn`, and `allow`, plus top triggered rules.
5. **Hybrid SPF / DKIM / DMARC / BIMI Compliance Score (`0..100`)**:
   - **DNS Posture (`60` points max)**: SPF `v=spf1` (`15`), active DKIM signing key and resolved TXT (`15`), DMARC policy (`p=reject`: `20`, `p=quarantine`: `15`, `p=none`: `8`), and BIMI `v=BIMI1` (`10`).
   - **Observed Traffic (`40` points max)**: DMARC aggregate pass rate (`25`) and TLS-RPT session success rate (`15`). When no aggregate or TLS-RPT reports arrive in the period, the posture score scales proportionally to `0..100` with an explanatory note.
   - Live DNS checks can be toggled per policy (`live_dns_checks`, `5s` timeout per domain).
6. **Quota Utilization and Trend**: Live storage consumption across single or clustered pods, mailboxes at or above `80%` utilization, and daily snapshot trends stored in `executive_quota_snapshots` (up to `56` days).

## Scheduling, Recipients, and Delivery

- **Policies**: Configure `global`, `org`, or `domain` policies with UTC `day_of_week` (`0=Sunday..6=Saturday`), `hour_utc`, `minute_utc`, language (`en` or `tr`), `lookback_days`, `include_pdf`, and `live_dns_checks`.
- **Automatic Recipient Resolution**: When `auto_include_admins` is enabled, hermEX resolves active administrators for the scope (`SystemAdmin`/`ComplianceAdmin` for global, `OrgAdmin` for organizations, `DomainAdmin`/`OrgAdmin` for domains) and merges deduplicated `extra_recipients` (up to `50`).
- **Delivery Pipeline**: The background scheduler in `cmd/admin` acquires the cluster advisory lock `hermex_executive_brief`, captures one daily quota snapshot per active domain, and dispatches due policies through `mta.DeliverAndRelay`.
- **Pure-Go PDF 1.4 Output**: PDF reports render without external binaries or CGO dependencies and include custom `/Differences` and `/ToUnicode` mappings for Turkish characters (`Ğ`, `ğ`, `İ`, `ı`, `Ş`, `ş`, `Ç`, `ç`, `Ö`, `ö`, `Ü`, `ü`).

## RBAC and Scope Isolation

- `SystemAdmin` and `ComplianceAdmin` can read, preview, create, update, delete, and send briefs for any scope.
- `SystemAdminRO` can list policies, view run artifacts, and run previews, but cannot modify policies or trigger sends (`403 Forbidden`).
- `OrgAdmin` and `DomainAdmin` are restricted to their authorized organizations and domains. Global scopes and foreign domains return `403 Forbidden`.
- Roles without compliance read permissions (such as `Helpdesk`) receive `403 Forbidden`.

## Admin Panel and REST API

- **Admin UI**: Open `/admin/ui/executive-brief` (under `Mail flow` directly below `Reports`). Create/delete policies, trigger manual sends, run on-demand previews, and open stored HTML or PDF artifacts.
- **REST endpoints**:
  - `GET /admin/executive-brief/policies`
  - `POST /admin/executive-brief/policies`
  - `GET /admin/executive-brief/policies/{id}`
  - `PUT /admin/executive-brief/policies/{id}`
  - `DELETE /admin/executive-brief/policies/{id}`
  - `POST /admin/executive-brief/policies/{id}/send`
  - `POST /admin/executive-brief/preview`
  - `POST /admin/executive-brief/send`
  - `GET /admin/executive-brief/runs`
  - `GET /admin/executive-brief/runs/{id}`
  - `GET /admin/executive-brief/runs/{id}/html` (served with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`)
  - `GET /admin/executive-brief/runs/{id}/pdf` (`Content-Type: application/pdf`)

## CLI Commands

```bash
hermex-admin -config /etc/hermex/config.json create-executive-brief \
  --name="Weekly HermesDNS Brief" \
  --scope=domain --scope-id=1 \
  --day=1 --hour=8 --minute=0 \
  --lang=tr --days=7 \
  --extra=ciso@hermesdns.com --json

hermex-admin -config /etc/hermex/config.json preview-executive-brief \
  --scope=domain --scope-id=1 --lang=tr --live-dns \
  --html=/tmp/brief.html --pdf=/tmp/brief.pdf

hermex-admin -config /etc/hermex/config.json list-executive-briefs
hermex-admin -config /etc/hermex/config.json send-executive-brief 1 --json
hermex-admin -config /etc/hermex/config.json list-executive-brief-runs --policy-id=1 --limit=20
hermex-admin -config /etc/hermex/config.json update-executive-brief 1 --enabled=off
hermex-admin -config /etc/hermex/config.json delete-executive-brief 1
```

## MCP Tools

- **Read-only (`tierComplianceRead`, usable with `read` MCP tokens)**: `list_executive_briefs`, `show_executive_brief`, `preview_executive_brief`, `list_executive_brief_runs`, `show_executive_brief_run`.
- **Write (`tierComplianceWrite`)**: `create_executive_brief`, `update_executive_brief`, `delete_executive_brief`, `send_executive_brief`.
