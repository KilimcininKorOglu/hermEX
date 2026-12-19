---
title: Zero-Hour Auto Purge (ZAP)
description: Retroactively quarantine, soft-delete, or move delivered phishing and malware messages across mailboxes, integrate with phishing triage, and automate ClamAV signature-update sweeps.
---

# Zero-Hour Auto Purge (ZAP)

hermEX Zero-Hour Auto Purge (ZAP) remediates threats discovered after delivery across local and clustered mailbox pods. Administrators can match delivered messages by `Message-ID`, sender address or domain, URL or domain, attachment SHA-256, raw message SHA-256, or on-demand ClamAV scans, with full rollback support.

## Actions & Scope

ZAP supports three reversible remediation actions:

- `quarantine` (default): Copies the raw RFC 5322 message into the central `av_quarantine` store with `direction='zap'` and `virus_name='ZAP:<reason>'`, then soft-deletes the mailbox copy. Compatible with quarantine inspection, download, release, and ZAP rollback.
- `soft_delete`: Moves the matched item to Recoverable Items (`is_deleted=1`).
- `move_to_junk`: Moves the matched item to the user's Junk folder (`PrivateFIDJunk`) and records the original folder ID for rollback.

Jobs can target `all`, `org`, `domain`, or `mailbox` scopes. Scans cover both read and unread `IPM.Note*` items across mailboxes (excluding Sent, Drafts, Outbox, and non-mail PIM folders). Deleted Items can be included via `include_deleted`. Each remediated message appends a `zap` event to its `message_traces` timeline and emits `security.zap.completed` or `security.zap.rolled_back` webhook events.

## ClamAV Signature-Update Sweeps

`hermex-admin` polls `clamd` with `zVERSION` at `poll_interval_seconds` (default `300`, range `30` to `86400`) under the cluster advisory lock `hermex_zap_clamav_poll`.

- On the first observation (empty `last_clamav_version`), hermEX records the baseline version without starting a mass scan.
- Whenever the ClamAV signature revision advances and both `enabled` and `auto_clamav_enabled` are true, hermEX runs a cluster-wide sweep covering `lookback_hours` (default `48`, range `1` to `720`) using `default_action`.
- Remote pods execute scans and rollbacks over signed internal pod-bridge routes (`/_internal/cluster/pod/zap/scan` and `/_internal/cluster/pod/zap/rollback`).

## Phishing Reports Integration

Unverified end-user phishing reports never trigger ZAP automatically. During security triage, operators can either:

- Check **Purge matching copies with ZAP** (`trigger_zap=true`, CLI `--zap`, MCP `trigger_zap: true`) when deciding a report.
- Click **Open in ZAP** (`/admin/ui/zap?from_report=<id>`) to prefill `Message-ID`, sender, and attachment SHA-256 digests before running a dry-run.

## Access Control (RBAC)

| Role / Permission | View Jobs & Settings | Run & Rollback | ClamAV Manual Sweep | Update Global Settings |
|---|---|---|---|---|
| `SystemAdmin` | All scopes | All scopes | Yes | Yes |
| `QuarantineOperator` | All scopes | All scopes | Yes | No (`403`) |
| `OrgAdmin`, `DomainAdmin` | Own scope | Own scope (domain/org/mailbox) | No (`403`) | No (`403`) |
| `SystemAdminRO`, `ComplianceAdmin`, `AuditReader` | All scopes | No (`403`) | No (`403`) | No (`403`) |
| `DomainAdminRO` | Own scope | No (`403`) | No (`403`) | No (`403`) |
| Other roles (for example `ResetPasswd` / Helpdesk) | No (`403`) | No (`403`) | No (`403`) | No (`403`) |

## Admin Panel, REST API, CLI & MCP

- **Admin Panel:** Open **Mail flow -> Zero-Hour Auto Purge** (`/admin/ui/zap`). Click **Open** on any job to inspect matched items and trigger full-job or single-item rollback.
- **REST API:**
  - `GET /admin/zap/jobs` (filters: `status`, `limit`, `offset`)
  - `POST /admin/zap/jobs`
  - `GET /admin/zap/jobs/{id}`
  - `POST /admin/zap/jobs/{id}/rollback` (optional `{"item_id": N}`)
  - `GET /admin/zap/settings`
  - `PUT /admin/zap/settings`
  - `POST /admin/zap/clamav-scan` (`{"lookback_hours": 48, "dry_run": true}`)
- **CLI:**
  ```sh
  hermex-admin -config /etc/hermex/config.json zap-run --action=quarantine --scope=domain --domain-id=1 --url=bad.example --dry-run
  hermex-admin -config /etc/hermex/config.json zap-jobs --limit=20
  hermex-admin -config /etc/hermex/config.json show-zap-job <id> --json
  hermex-admin -config /etc/hermex/config.json zap-rollback <job-id> [--item-id=<id>]
  hermex-admin -config /etc/hermex/config.json zap-settings
  hermex-admin -config /etc/hermex/config.json set-zap-settings --enabled=true --auto-clamav=true --default-action=quarantine --lookback-hours=48 --poll-interval-seconds=300
  hermex-admin -config /etc/hermex/config.json zap-clamav-scan --lookback-hours=24 --dry-run
  hermex-admin -config /etc/hermex/config.json decide-phishing-report <id> confirmed_phishing --zap --zap-action=quarantine --zap-scope=domain
  ```
- **MCP:** `run_zap`, `list_zap_jobs`, `show_zap_job`, `rollback_zap_job`, `show_zap_settings`, `set_zap_settings`, and `trigger_zap_clamav_scan` (plus `trigger_zap`, `zap_action`, and `zap_scope` on `decide_phishing_report`).
