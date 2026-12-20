---
id: priority-relay-lanes
title: Priority Relay Lanes (MT-PRIORITY)
sidebar_label: Priority Relay Lanes
description: Separate outbound relay queue lanes using RFC 6710 MT-PRIORITY, transport rules, domain defaults, weighted dequeue quotas, and per-lane retry backoffs.
keywords: [MT-PRIORITY, RFC 6710, relay queue, priority lanes, SMTP, mailq]
---

# Priority Relay Lanes (MT-PRIORITY)

hermEX implements RFC 6710 `MT-PRIORITY` priority handling across SMTP intake, transport rules, domain defaults, and the outbound relay spool so transactional messages (password resets, 2FA/OTP codes, security alerts) do not wait behind bulk newsletters.

## Lane Model & Weighted Quotas

Each queued recipient stores its raw RFC 6710 `mt_priority` (`-9` to `9`) and its derived `priority_lane`:

| Lane     | `MT-PRIORITY` Range | Default Weight | Default Retry Backoff             |
|----------|---------------------|----------------|-----------------------------------|
| `high`   | `4` to `9`          | `60%`          | `60s`                             |
| `normal` | `-3` to `3`         | `30%`          | global `backoff_seconds` (`300s`) |
| `bulk`   | `-9` to `-4`        | `10%`          | `900s`                            |

Each worker batch divides its claim budget across `high`, `normal`, and `bulk` according to the configured weights so bulk traffic never starves. Unused slots from empty lanes roll over immediately to non-empty lanes.

## Precedence & Authorization (RFC 6710 §4.1)

When an outbound message enters the relay spool, hermEX computes its priority in strict order:

1. **Transport Rule (`set_mt_priority`)**: Overrides all lower sources (`-9` to `9`).
2. **Domain Default (`default_relay_priority`)**: Applies when configured on the sender's domain.
3. **Client `MT-PRIORITY` Parameter**: Accepted on `MAIL FROM` (`-9` to `9`). Duplicate, non-integer, or out-of-range values are rejected with `501 5.5.2`. Unauthenticated clients cannot raise priority above `0`; negative values are preserved.
4. **Automatic Header Mapping**: `Precedence: bulk` or `Precedence: list` maps to `-5`; `Importance: high` maps to `4`. Mail Merge messages carry `Precedence: bulk` automatically when no `Precedence` header is present.
5. **Default**: `0` (`normal` lane).

Received messages carrying `MT-PRIORITY` record the RFC 6710 §7 `PRIORITY <n>` clause in the `Received:` trace header. When relaying onward to a remote MTA that advertises `MT-PRIORITY`, hermEX emits `MT-PRIORITY=<n>` on `MAIL FROM` (RFC 6710 §4.2). Non-conforming remote MTAs receive no `MT-PRIORITY` parameter (RFC 6710 §4.3).

## Administration (UI, API, CLI, MCP)

- **Admin UI**: Open **Mail queue** to inspect lane totals (`High`, `Normal`, `Bulk`, `Total`), filter by lane, and reprioritize queued items live. Configure lane weights and per-lane retry backoffs under **Antispam & Relay -> Outbound delivery retry**. Set per-domain defaults on **Domain detail** and rule overrides under **Transport rules**.
- **REST API**:
  - `GET /admin/mailq?lane=high|normal|bulk|all`
  - `GET /admin/mailq/summary`
  - `POST /admin/mailq/{id}/priority` with `{"priority": 6}` (`-9..9`)
- **CLI (`hermex-admin`)**:
  - `hermex-admin mailq [--lane=high|normal|bulk|all]`
  - `hermex-admin reprioritize-queue-item <recipient-id> <priority>`
  - `hermex-admin set-relay-settings --high-weight=60 --normal-weight=30 --bulk-weight=10 --high-backoff=60 --bulk-backoff=900`
  - `hermex-admin update-domain <domain> --default-relay-priority=<n|inherit>`
- **MCP Tools**: `mailq` (optional `lane`), `mailq_summary`, `reprioritize_queue_item`, `set_relay_settings`, `update_domain` (`default_relay_priority`, `clear_default_relay_priority`).

## Observability

Prometheus exports:

- `hermex_relay_lane_deliveries_total{lane,result}`
- `hermex_relay_lane_queue_depth{lane}`
