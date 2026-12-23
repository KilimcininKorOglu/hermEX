# Automatic IP Blocking & Dynamic SMTP/Auth Tarpitting

hermEX includes a built-in fail2ban-style defense layer shared across `IMAP`, `POP3`, `SMTP` (inbound and submission), `EAS`, `EWS`, `JMAP`, `DAV`, `MAPI/HTTP`, `ManageSieve`, `Webmail`, `Admin`, and the `Gateway` front door.

## Architecture

- **Shared MariaDB State**: Policy settings, active bans, allowlist prefixes, shared failure window counters, and event logs live in `ip_defense_settings`, `ip_defense_bans`, `ip_defense_allowlist`, `ip_defense_counters`, and `ip_defense_events`.
- **Lock-Free Hot Path**: Every client-facing daemon keeps a 5-second atomic snapshot of settings, allowlist entries, and active bans. Blocked HTTP requests receive `403 Forbidden`; blocked TCP connections receive protocol-appropriate disconnects (`* BYE` for IMAP, `-ERR` for POP3, `BYE` for ManageSieve, and `421` for SMTP).
- **Asynchronous Recording**: Failure and block events are written on a bounded background queue so normal traffic pays zero database latency.
- **Health and Cluster Safety**: `/healthz`, `/metrics`, and signed inter-pod `/_internal/cluster/` routes bypass HTTP IP blocking. Loopback addresses (`127.0.0.0/8`, `::1/128`) are exempt by default and cannot be banned manually.

## Detection & Progressive Escalation

- **Client Keying**: IPv4 addresses are tracked per `/32`; IPv6 addresses are tracked per `/64` prefix (RFC 6177). Manual bans and allowlist entries accept single IPs or arbitrary CIDR prefixes.
- **Event Kinds**:
  - `auth_fail`: Repeated failed logins across all 11 authenticated protocols.
  - `smtp_rcpt_enum`: Repeated unknown-recipient or relay-denied `RCPT TO` probes.
  - `smtp_enum`: `VRFY` and `EXPN` enumeration commands.
  - `web_user_enum`: Repeated failed Webmail or Admin logins targeting nonexistent accounts.
- **Progressive Ban Steps**: Defaults are 15 minutes (`900s`), 1 hour (`3600s`), and 24 hours (`86400s`) inside a 24-hour escalation window. Repeat offenders escalate automatically without overwriting permanent bans.
- **Allowlist Precedence**: Allowlist entries and enabled loopback/private exemptions always take precedence over automatic bans, manual bans, and tarpitting.

## Dynamic SMTP & Auth Tarpit

When enabled, failed authentication attempts, unknown `RCPT TO` rejections, and `VRFY`/`EXPN` commands incur an exponential delay starting at `tarpit_base_ms` (default `500ms`) up to `tarpit_max_ms` (default `5000ms`). Concurrent tarpit sleeps are capped by `tarpit_max_concurrent` (default `64`) and cancel immediately on daemon shutdown to prevent self-inflicted exhaustion.

## Management Surfaces

- **Admin UI**: `/admin/ui/ip-defense` (policy settings, active bans, allowlist, recent events, prune).
- **Admin REST API**: `/admin/ip-defense/{settings,stats,bans,allowlist,events,prune,test}`.
- **CLI (`hermex-admin`)**: `show-ip-defense-settings`, `set-ip-defense-settings`, `ip-defense-stats`, `list-ip-bans`, `ban-ip`, `unban-ip`, `list-ip-allowlist`, `add-ip-allowlist`, `delete-ip-allowlist`, `list-ip-defense-events`, `prune-ip-defense`, `test-ip-defense`.
- **MCP Tools**: `show_ip_defense_settings`, `set_ip_defense_settings`, `get_ip_defense_stats`, `list_ip_bans`, `ban_ip`, `unban_ip`, `list_ip_allowlist`, `add_ip_allowlist`, `delete_ip_allowlist`, `list_ip_defense_events`, `prune_ip_defense`, `test_ip_defense`.
- **Metrics & Webhooks**: Exposes `hermex_ip_defense_failures_total`, `hermex_ip_defense_bans_total`, `hermex_ip_defense_blocks_total`, `hermex_ip_defense_tarpits_total`, and `hermex_ip_defense_active_bans`, and emits `security.ip.banned` / `security.ip.unbanned` webhook events.
