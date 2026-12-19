---
id: expiring-forwards-and-delegates
title: Expiring Forwards & Temporary Grants
sidebar_label: Expiring Forwards & Delegates
description: Configure automatic expiration, pre-expiry reminders, revocation notices, and policy guardrails for mail forwards, delegates, send-as, and send-on-behalf permissions.
keywords: [expiring forwards, temporary delegates, send-as expiry, send-on-behalf, mail forwarding policy, hermEX]
---

# Expiring Forwards & Temporary Grants

hermEX lets administrators and mailbox owners attach an automatic expiration timestamp (`expires_at`) to four temporary access rules:

- **Mail Forwarding (`forward`)**: internal or external `CC` (keep local copy) and `Redirect` directives.
- **Mailbox Delegates (`delegate`)**: public delegate membership (`PrAbDelegates`), delegate folder permissions, and per-delegate meeting/private flags.
- **Send As (`send_as`)**: temporary identity grants allowing another mailbox to send as the owner.
- **Send On Behalf (`send_on_behalf`)**: temporary on-behalf-of sending grants.

## Expiration Policy & Guardrails

Global guardrails are stored in MariaDB (`expiring_grant_settings`) and enforced dynamically across Admin API/UI, CLI, MCP, and Webmail:

| Field                             | Default | Purpose                                                                        |
|-----------------------------------|---------|--------------------------------------------------------------------------------|
| `notifications_enabled`           | `true`  | Send pre-expiry warning and revocation emails.                                 |
| `pre_expiry_warning_hours`        | `24`    | Hours before `expires_at` to deliver reminder notices (`0` disables warnings). |
| `max_forward_days`                | `0`     | Maximum allowed duration for forwards (`0` = unlimited).                       |
| `max_delegate_days`               | `0`     | Maximum allowed duration for delegate/send grants (`0` = unlimited).           |
| `require_expiry_external_forward` | `false` | Require `expires_at` when forwarding to non-local domains.                     |
| `allow_user_self_forward`         | `true`  | Allow users to manage their own forwarding in Webmail.                         |
| `allow_user_external_forward`     | `false` | Allow Webmail users to configure external forwarding destinations.             |

## Enforcement & Notifications

1. **Zero-delay cutoff**: `GetForward`, MTA routing, and `sendas.Resolve` deny expired grants immediately once `now >= expires_at`, even before the background sweep runs.
2. **Background sweeper**: `hermex-admin` runs a 60-second loop guarded by the `hermex_expiring_grants` advisory lock. It clears expired rows using match-safe deletion (never removing a newer replacement forward), clears delegate lists, folder rights, and delegate flags, and updates grant status.
3. **Notification recipients**: Multipart (`text/plain` + `text/html`) reminders and revocation notices go to the mailbox owner, any internal target/grantee, and the creating administrator (deduplicated). External forward targets never receive internal security notices.
4. **Audit & webhooks**: Sweeper events emit `expiring_grant.pre_notified` / `expiring_grant.expired` audit records and `directory.grant.expiring` / `directory.grant.expired` webhook events.

## Management Surfaces

- **Admin Panel**: Navigate to **Mail flow -> Expiring forwards & delegates** (`/admin/ui/expiring-grants`) or set optional expiry and reason directly on a user's **Forward** card.
- **Webmail**: Users manage expiring delegates under **Settings -> Delegates** and self-service expiring forwarding under **Settings -> Auto-Forwarding** (subject to global policy).
- **REST API**: `/admin/expiring-grants`, `/admin/expiring-grants/settings`, `/admin/expiring-grants/sweep`, `/admin/expiring-grants/{id}/{extend,revoke}`, `/api/v1/settings/forward`, and `/api/v1/delegations`.
- **CLI**: `list-expiring-grants`, `create-expiring-grant`, `extend-expiring-grant`, `revoke-expiring-grant`, `run-expiring-grants-sweep`, `show-expiring-grant-settings`, `set-expiring-grant-settings`, and `set-forward --expires-at=<rfc3339|unix|dur> --note=<text>`.
- **MCP**: `list_expiring_grants`, `show_expiring_grant`, `show_expiring_grant_settings`, `create_expiring_grant`, `extend_expiring_grant`, `revoke_expiring_grant`, `run_expiring_grants_sweep`, `set_expiring_grant_settings`, and `set_forward`.
