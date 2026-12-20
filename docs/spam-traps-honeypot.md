---
title: SMTP Honeypot & Spam Traps
---

# SMTP Honeypot & Spam Traps

hermEX lets operators designate unused (**pristine**) or retired (**recycled**) addresses on hosted domains as SMTP spam traps. Messages delivered to an active trap are never filed to a mailbox and take precedence over catch-all routes.

## How It Works

1. **MAIL FROM IP block check**: Unauthenticated SMTP sessions from client IPs recorded in `spam_trap_blocked_ips` are rejected with `550 5.7.1`. Authenticated submission (`587`/`465`), loopback addresses, and configured `exempt_ips` (IP or CIDR) are never blocked.
2. **RCPT TO interception**: `routeRecipient` matches active spam traps after active accounts/aliases and before catch-all routes. Creating an account, alias, mailing list, or masked email over an existing trap address is rejected, and creating a trap over an existing address is rejected.
3. **DATA disposition**:
   - **Pure trap transactions**: `sink` (default) accepts with `250 OK` without delivery or bounce; `reject` returns `550 5.7.1`.
   - **Mixed recipient transactions**: when `drop_mixed_recipients` is enabled, all recipients are dropped/rejected; otherwise the message is forced to Junk for real recipients.
4. **Automatic Bayes training (with poisoning guards)**:
   - Skips messages shorter than 20 characters and caps input text at 256 KiB.
   - Deduplicates by raw message SHA-256 over `bayes_dedup_hours` (default `24`).
   - Acquires the distributed advisory lock `hermex_bayes_update`, trains the shared MariaDB `bayes_model` artifact `bayes_weight` times (1..5), saves it for multi-pod propagation, and reloads the local scorer immediately.
5. **Automatic IP and sender/domain blocking**:
   - Blocks the client IP in `spam_trap_blocked_ips` for `block_ip_ttl_hours` once recent hits reach `block_ip_threshold`.
   - Blocks the sender domain (or only the full sender address when `protect_free_providers` is enabled and the sender uses a consumer provider such as Gmail or Outlook) via `sender_access` once recent hits reach `block_domain_threshold`. Local hosted domains and `exempt_domains` are never blocked.
6. **SIEM alarms, alerts, webhooks, and metrics**:
   - Every hit writes a hash-chained `audit_events` row (`action: security.spam_trap.hit`), which streams automatically to all configured SIEM sinks. Blocks emit `security.spam_trap.sender_blocked`.
   - Webhooks emit `security.spam_trap.hit` and `security.spam_trap.blocked`.
   - Optional `alert_target_ids` receive high-severity alert dispatches.
   - Prometheus exposes `hermex_spam_trap_hits_total`, `hermex_spam_trap_bayes_trained_total`, and `hermex_spam_trap_blocks_total`.

## Management Surfaces

- **Admin Panel**: Navigate to **Mail flow -> Spam traps & honeypot** (`/admin/ui/spam-traps`).
- **REST API**: `/admin/spam-traps/settings`, `/admin/spam-traps`, `/admin/spam-traps/hits`, `/admin/spam-traps/stats`, `/admin/spam-traps/blocked-ips`, `/admin/spam-traps/prune`, `/admin/spam-traps/test`.
- **CLI (`hermex-admin`)**: `show-spam-trap-settings`, `set-spam-trap-settings`, `list-spam-traps`, `create-spam-trap`, `update-spam-trap`, `delete-spam-trap`, `list-spam-trap-hits`, `spam-trap-stats`, `list-spam-trap-blocked-ips`, `block-spam-trap-ip`, `unblock-spam-trap-ip`, `prune-spam-traps`, `test-spam-trap`.
- **MCP**: Matching `show_spam_trap_settings`, `set_spam_trap_settings`, `list_spam_traps`, `create_spam_trap`, `update_spam_trap`, `delete_spam_trap`, `list_spam_trap_hits`, `spam_trap_stats`, `list_spam_trap_blocked_ips`, `block_spam_trap_ip`, `unblock_spam_trap_ip`, `prune_spam_traps`, and `test_spam_trap` tools.
- **Mail Flow Simulator**: Evaluates spam trap IP blocks and recipient trap matches in dry-run mode under stage `spam_trap`.
