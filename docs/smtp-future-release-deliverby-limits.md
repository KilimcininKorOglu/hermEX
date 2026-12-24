---
title: SMTP FUTURERELEASE, DELIVERBY, and LIMITS
---

# SMTP FUTURERELEASE, DELIVERBY, and LIMITS

hermEX implements three ESMTP protocol extensions in `internal/smtp`, `internal/relay`, and `internal/mta` with live-polled operator settings stored in MariaDB (`relay_settings`).

## FUTURERELEASE (RFC 4865)

- Advertised **only** on submission listeners (port `587`), never on inbound MX port `25`.
- EHLO format: `250-FUTURERELEASE <max-interval-seconds> <max-utc-rfc3339>`.
- `MAIL FROM` accepts either `HOLDFOR=<1..max>` (no leading zeros) or `HOLDUNTIL=<UTC RFC3339 ending in Z>`. Rejects duplicates, both parameters, non-submission use, out-of-range values, and `release_at > deliver_by_at` (RFC 4865 §5.2.2) with `501 5.5.4`.
- Both local and external recipients are stored in the durable relay queue with `next_attempt = release_at`; local recipients are delivered via `DeliverLocal` when the release time arrives.
- Per-user and system queue quotas return `552 5.7.16` and `552 5.7.17` respectively.
- DSNs generated for held messages include `Arrival-Date` and `Future-Release-Request: for;<n>` or `until;<utc>`.

## DELIVERBY (RFC 2852)

- EHLO format: `250-DELIVERBY <min-by-seconds>`.
- `MAIL FROM` accepts `BY=<by-time>;<N|R>[T]`:
  - Mode `R` with `by-time <= 0` returns `501 5.5.4`; `0 < by-time < min-by-seconds` returns `555 5.5.4`.
  - Mode `N` permits zero and negative `by-time` values to preserve past deadlines.
  - Optional `T` requests a `"relayed"` DSN on hop transfer (unless `NOTIFY=NEVER`).
- Expiry enforcement in `internal/relay`:
  - Mode `R` stops retries immediately and emits a failed DSN with status `5.4.7` and `Deliver-by-date`.
  - Mode `N` emits one delayed DSN with status `4.4.7` and `Deliver-by-date`, then continues retrying.
- Outbound relay forwarding:
  - Sends remaining `BY=<remaining>;<mode>[T]` when the remote MTA advertises `DELIVERBY`.
  - Mode `R` refuses remote MTAs without `DELIVERBY` or with `min-by-time > remaining`.
  - Mode `N` relays to non-`DELIVERBY` MTAs, appends `DELAY` to `NOTIFY` when supported (unless `NEVER`), and emits a `"relayed"` DSN.

## LIMITS (RFC 9422)

- EHLO format: `250-LIMITS RCPTMAX=<n> MAILMAX=<n> RCPTDOMAINMAX=<n>` (each value in `1..999999`).
- `MAILMAX` counts every `MAIL FROM` command in a session (success or failure) and rejects excess with `452 4.5.3`.
- `RCPTMAX` counts every `RCPT TO` command in a transaction (success or failure) and rejects excess with `452 4.5.3`.
- `RCPTDOMAINMAX` limits distinct recipient domains per session and rejects excess with `452 4.5.3`.
- Re-issuing `EHLO` (such as after `STARTTLS`) returns current polled limits and resets session state per RFC 3207.

## Configuration Defaults (`relay_settings`)

| Setting                       | Default  | CLI Flag (`set-relay-settings`)     |
|-------------------------------|----------|-------------------------------------|
| `future_release_enabled`      | `true`   | `--future-release=on|off`           |
| `future_release_max_seconds`  | `604800` | `--future-release-max=<sec>`        |
| `future_release_user_quota`   | `50`     | `--future-release-user-quota=<n>`   |
| `future_release_system_quota` | `1000`   | `--future-release-system-quota=<n>` |
| `deliverby_enabled`           | `true`   | `--deliverby=on|off`                |
| `deliverby_min_seconds`       | `60`     | `--deliverby-min=<sec>`             |
| `smtp_mail_max`               | `100`    | `--smtp-mail-max=<n>`               |
| `smtp_rcpt_max`               | `1000`   | `--smtp-rcpt-max=<n>`               |
| `smtp_rcpt_domain_max`        | `100`    | `--smtp-rcpt-domain-max=<n>`        |

## Administration and Verification

- **Admin Panel**: **Antispam & Relay -> Relay** panel (`/admin/ui/antispam`).
- **CLI**: `hermex-admin set-relay-settings` with the flags above.
- **MCP**: `set_relay_settings` accepts all JSON fields above.
- **Live E2E**: `scripts/e2e/smtp_extensions_test.py`.
