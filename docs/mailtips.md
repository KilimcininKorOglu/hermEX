---
id: mailtips
title: MailTips (MS-OXWMT) & Webmail Compose Hints
sidebar_label: MailTips
description: Full MS-OXWMT GetMailTips support across EWS SOAP, cross-pod cluster RPC, distribution list moderation, and real-time Webmail Compose warnings.
keywords: [MailTips, GetMailTips, MS-OXWMT, EWS, Webmail, CustomMailTip, IsModerated, MailboxFull]
---

# MailTips (MS-OXWMT) & Webmail Compose Hints

hermEX implements the full `[MS-OXWMT]` `GetMailTips` specification across EWS SOAP (`/EWS/Exchange.asmx`) and Webmail (`POST /api/v1/mail/mailtips`) using one shared evaluation engine (`internal/mailtips`).

## Supported MailTips

- **OutOfOffice (`OutOfOfficeMessage`)**: Active internal auto-reply text and optional RFC 3339 schedule window (`Duration`).
- **MailboxFull (`MailboxFullStatus`)**: Evaluates receive quota fullness (`PR_PROHIBIT_RECEIVE_QUOTA`) both locally and across cluster pods via `podbridge`.
- **CustomMailTip (`CustomMailTip`)**: Configurable per mailbox, shared mailbox, room, equipment, or distribution list via `users.custom_mail_tip` (up to 1,750 Unicode characters).
- **Member Counts (`TotalMemberCount`, `ExternalMemberCount`)**: Recursive, cycle-safe unique leaf counts for distribution lists (and `1`/`0` or `1`/`1` for individual internal/external addresses).
- **MaxMessageSize (`MaxMessageSize`)**: Live global `message_size_settings` limit (omitted when explicitly set to `0` unlimited).
- **DeliveryRestricted (`DeliveryRestriction`)**: Detects suspended accounts, distribution list posting restrictions, address-only `TransportRule` block/drop matches, and recipient routing matrix reject/drop matches.
- **IsModerated (`ModerationStatus`)**: Detects distribution list `moderation_enabled` (bypassed for explicit moderators or the list owner when no explicit moderators are set) and address-only `TransportRule` moderation rules.
- **InvalidRecipient (`InvalidRecipient`)**: Flags empty/invalid domains, unknown `EX` recipients, and unknown addresses inside the caller's own tenant scope without leaking cross-tenant domains.
- **Scope (`Scope`)**: Reports `2` (internal) or `4` (external), enforcing tenant isolation across organizations.
- **PendingMailTips**: Marks tips that could not be evaluated because a remote pod or store was temporarily unreachable.

## Distribution List Moderation

Enabling `moderation_enabled` on a distribution list holds incoming SMTP and submission messages in the existing moderation queue (`moderation_queue`) until approved by a moderator. Messages sent by an explicit moderator (or the list owner if no explicit moderators are configured) bypass moderation.

## Admin Panel, CLI & MCP

- **Admin Panel**: Edit `Custom MailTip` on `/admin/ui/users/{email}` and both `Custom MailTip` and `Moderation` on `/admin/ui/mlists/{addr}` (REST: `PUT /admin/mlists/{addr}/mailtip`, `PUT /admin/mlists/{addr}/moderation`).
- **CLI (`hermex-admin`)**:
  - `update-user <email> --custom-mail-tip="<text>"`
  - `set-mlist-mailtip <email> <text|none>`
  - `set-mlist-moderation <email> <on|off> [moderators...]`
- **MCP**:
  - `update_user` (`custom_mail_tip`)
  - `set_mlist_mailtip`
  - `set_mlist_moderation`
  - `show_mlist` returns `custom_mail_tip`, `moderation_enabled`, and `moderators`.

## Webmail Compose Banner

While composing a message, Webmail calls `POST /api/v1/mail/mailtips` with a 300ms debounce whenever recipients or sender identity change. Warnings render in a dismissible banner beneath the recipient rows without blocking the Send button.
