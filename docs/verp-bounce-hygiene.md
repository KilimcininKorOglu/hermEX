---
title: VERP Bounce Hygiene
---

# VERP Bounce Hygiene

hermEX tracks per-recipient bounces for distribution lists (`mlist`) and bulk mail-merge sends (`mail_merge`) using compact, domain-bound, HMAC-SHA256 signed VERP return addresses.

## Envelope Format and Backscatter Protection

Outbound list and mail-merge deliveries use the return address format:

```text
vrp=<envelope-id>=<unix-ts-base36>=<mac16hex>@<domain>
```

- Always fits within RFC 5321's 64-byte local-part limit regardless of recipient length.
- Never exposes the recipient's email address in the SMTP envelope.
- Requires the null sender (`MAIL FROM:<>`) on inbound SMTP bounce acceptance, rejecting non-null senders with `550 5.7.1`.
- Verifies the constant-time HMAC-SHA256 signature, matching domain, envelope existence, and token expiration (`token_ttl_days`, default `14`).
- Distinguishes permanent `5xx` RFC 3464 (`message/delivery-status`) hard bounces from transient `4xx` delays or unstructured auto-replies.

## Automated Hygiene Actions

Defaults are stored in MariaDB (`verp_bounce_settings`) and evaluated dynamically across `mta`, submission daemons, and `webmail`:

| Setting                 | Default | Description                                                                              |
|-------------------------|---------|------------------------------------------------------------------------------------------|
| `enabled`               | `true`  | Enables VERP envelope minting and `ExpandMList` mute filtering                           |
| `hard_bounce_threshold` | `3`     | Permanent `5xx` failures required within `window_days`                                   |
| `window_days`           | `30`    | Rolling lookback window for hard bounces                                                 |
| `token_ttl_days`        | `14`    | Maximum lifetime of signed VERP return addresses                                         |
| `default_action`        | `mute`  | `mute` (suppress in `ExpandMList`), `remove` (delete from normal list), or `report_only` |
| `notify_list_owner`     | `true`  | Sends one null-sender summary email to the list owner or mail-merge sender               |
| `suppress_mail_merge`   | `true`  | Skips muted recipients before queueing mail-merge sends                                  |
| `event_retention_days`  | `90`    | Retention for `verp_bounce_events` before pruning                                        |

Muted list members remain visible in `BrowseMListMembers` so administrators and owners can restore them in one click.

## Administration

- **Web UI**: `/admin/ui/verp-bounce`
- **REST API**: `GET/PUT /admin/verp-bounce/settings`, `GET /admin/verp-bounce/events`, `GET /admin/verp-bounce/members`, `POST /admin/verp-bounce/members/mute`, `POST /admin/verp-bounce/members/reset`, `POST /admin/verp-bounce/prune`
- **CLI**: `show-verp-settings`, `set-verp-settings`, `list-verp-events`, `list-verp-members`, `mute-verp-member`, `reset-verp-member`, `prune-verp`
- **MCP**: `show_verp_settings`, `set_verp_settings`, `list_verp_events`, `list_verp_members`, `mute_verp_member`, `reset_verp_member`, `prune_verp`
