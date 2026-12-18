---
title: Message Trace & Delivery Timeline
description: Track every message end to end across SMTP intake, client submission, security scanning, policy decisions, local delivery, outbound relay, TLS, and DSN/bounce events.
---

# Message Trace & Delivery Timeline

hermEX records a structured trace for every message recipient across both SMTP intake and authenticated client submission paths. Administrators can inspect the full chronological delivery timeline from the Admin Panel, REST API, CLI, and MCP tools.

## Architecture & Storage

Message traces are stored in the primary MariaDB directory database (`message_traces`, `message_trace_events`, and `message_trace_settings`):

- `message_traces` holds one summary row per recipient (`trace_id`, `message_id`, `direction`, `source`, `sender`, `sender_domain_id`, `recipient`, `recipient_domain_id`, RFC 2047 decoded `subject` capped at 256 characters, `size_bytes`, `remote_ip`, `tls_version`, `tls_cipher`, `spam_score`, `spam_verdict`, `av_verdict`, `status`, `status_detail`, `started_at`, `updated_at`).
- `message_trace_events` stores ordered timeline events referencing `trace_id` with `ON DELETE CASCADE` (`seq`, `stage`, `status`, `node_id`, `remote_host`, `remote_ip`, `egress_ip`, `tls_version`, `tls_cipher`, `tls_policy`, `smtp_code`, `summary`, `details_json`, `occurred_at`).
- `message_trace_settings` holds the live-editable `enabled` toggle (default `true`) and `retention_days` window (default `30`, valid range `1` to `3650`). Daemons refresh settings every 30 seconds without restart.
- `hermex-mta` runs an hourly cleanup loop under a cluster advisory lock (`hermex_message_trace_prune`) to remove traces older than `retention_days`.

## Tracked Sources & Stages

The trace recorder is active in `hermex-mta` (inbound SMTP, submission, and asynchronous outbound relay worker) and in all client send daemons (`webmail`, `ews`, `activesync`, `mapi`, `jmap`, `dav`, `fetchmail`, `admin`).

| Stage | Description |
|---|---|
| `receive` | Message accepted via SMTP `DATA` or client submission |
| `antispam` | Spam score, SPF/DKIM/DMARC verdicts, and DMARC rejection |
| `antivirus` | ClamAV scan result (`clean`, `infected` quarantined, or `error`) |
| `dlp` | Matched DLP rule names and decision (`allow`, `warn`, `moderate`, `block`) |
| `transport_rule` | Transport rule block or drop actions |
| `moderation` | Hold, approve, reject, and expire decisions |
| `delivery` | Local mailbox delivery (`Inbox` or `Junk`) or deferral |
| `relay_queue` | Enqueue for outbound SMTP relay or forwarding |
| `relay_delivered` | Remote MX accepted the message (`250`), with host, remote/egress IP, TLS version/cipher, and MTA-STS/DANE policy |
| `relay_deferred` | Temporary remote or connection failure (`4xx`) |
| `bounce` / `dsn` | Permanent rejection (`5xx`) or emitted DSN notification |

## Access Control (RBAC)

| Role / Permission | List, Detail & Export | Read Settings | Update Settings |
|---|---|---|---|
| `SystemAdmin` | All domains | Yes | Yes |
| `SystemAdminRO`, `QueueOperator`, `ComplianceAdmin`, `AuditReader` | All domains | Yes | No (`403`) |
| `OrgAdmin`, `DomainAdmin`, `DomainAdminRO` | Sender or recipient domain in caller scope | No (`403`) | No (`403`) |
| Other roles (for example `ResetPasswd` / Helpdesk) | No (`403`) | No (`403`) | No (`403`) |

All export (`message_trace.export`) and settings update (`message_trace_settings.update`) operations write an audit trail event.

## Admin Panel, REST API, CLI & MCP

- **Admin Panel:** Navigate to **Mail Flow -> Message trace** (`/admin/ui/message-trace`). Click **Timeline** on any row to view `/admin/ui/message-trace/{traceID}`. System administrators can toggle capture and update retention from the same page.
- **REST API:**
  - `GET /admin/message-trace` (filters: `sender`, `recipient`, `message_id`, `status`, `direction`, `source`, `q`, `since`/`from`, `until`/`to`, `limit`, `offset`)
  - `GET /admin/message-trace/{traceID}`
  - `GET /admin/message-trace/export?format=csv|json` (accepts the same filters)
  - `GET /admin/message-trace/settings`
  - `PUT /admin/message-trace/settings` (`{"enabled": true, "retention_days": 30}`)
- **CLI:**
  ```sh
  hermex-admin -config /etc/hermex/config.json message-trace --sender=alice@ --limit=20
  hermex-admin -config /etc/hermex/config.json message-trace --message-id='<id@example.com>' --json
  hermex-admin -config /etc/hermex/config.json show-message-trace <trace-id>
  hermex-admin -config /etc/hermex/config.json message-trace-settings
  hermex-admin -config /etc/hermex/config.json set-message-trace-settings --enabled=true --retention-days=30
  hermex-admin -config /etc/hermex/config.json prune-message-trace --older-than-days=30
  ```
- **MCP:** `search_message_traces`, `show_message_trace`, `show_message_trace_settings`, and `set_message_trace_settings`.
