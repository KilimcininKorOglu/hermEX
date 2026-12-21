---
id: autodiscover-automapping
title: Autodiscover Auto-Mapping for Delegated and Shared Mailboxes
sidebar_label: Autodiscover Auto-Mapping
description: Automatic Outlook attachment for delegated and shared mailboxes using MS-OXDSCLI AlternativeMailbox, MS-OXWSADISC AlternateMailboxes, and per-grantee Auto-Mapping opt-out controls.
keywords: [Autodiscover, auto-mapping, delegated mailbox, shared mailbox, MS-OXDSCLI, MS-OXWSADISC, Outlook]
---

# Autodiscover Auto-Mapping for Delegated and Shared Mailboxes

hermEX advertises authorized delegated and shared mailboxes directly in Outlook Autodiscover responses so Outlook attaches them automatically alongside the user's primary mailbox and Online Archive.

## Eligibility and Scope

- **Included grants**: Mailboxes where the signed-in user is listed as an additional store owner (`PrAbStoreOwners`) or as a public delegate (`PrAbDelegates`), scoped to the caller's organization.
- **Excluded grants**: Single-folder ACL grants alone do not trigger mailbox-level auto-mapping. Mailboxes from other organizations are never exposed.
- **Default behavior**: Auto-mapping is enabled by default for eligible grants. Existing delegate and store-owner records with no explicit `auto_map` value remain auto-mapped.

## Wire Formats

- **POX Autodiscover (`/autodiscover/autodiscover.xml`, `[MS-OXDSCLI]` §2.2.4.1.1.2.5)**:
  - Emits `<AlternativeMailbox>` entries with `<Type>Delegate</Type>` and `<DisplayName>` (resolved from `PR_DISPLAY_NAME`, falling back to the SMTP address).
  - For MAPI/HTTP requests (`X-MapiHttpCapability` header), emits `<SmtpAddress>` only and omits `<LegacyDN>` and `<Server>`.
  - For RPC/HTTP requests, emits `<LegacyDN>` (`/o=hermex/ou=hermex/cn=Recipients/cn=<email>`) and `<Server>`, and omits `<SmtpAddress>`.
- **SOAP Autodiscover (`/autodiscover/autodiscover.svc`, `[MS-OXWSADISC]` §3.1.4.4.3.22)**:
  - When `AlternateMailboxes` is requested, emits `AlternateMailboxCollectionSetting` containing Archive (when enabled) and every eligible Delegate entry in sequence: `Type`, `DisplayName`, `LegacyDN`, `Server`, and `SmtpAddress`.
- **Secondary target lookup**:
  - When an authenticated client sends an explicit `<EMailAddress>` (POX) or `<Mailbox>` (SOAP) for a delegated or shared mailbox the caller holds a store-owner or delegate grant on, Autodiscover returns that target's `DisplayName`, `AutoDiscoverSMTPAddress`, and `MailboxId=<target>` without chaining nested `AlternativeMailbox` / `AlternateMailboxes` entries.
  - IMAP, POP3, and SMTP `LoginName` values always remain the authenticated caller's address.
  - Unauthorized, unknown, or cross-organization targets fall back to the authenticated caller's own identity.
- **Multi-pod clusters**: Remote pods are queried through the signed internal `shared-probe` endpoint so `IsOwner`, `IsDelegate`, and `AutoMap` flags stay consistent across pods.

## Opt-Out Management

| Surface              | Control                                                                                                                                  |
|----------------------|------------------------------------------------------------------------------------------------------------------------------------------|
| Admin Panel UI       | **Users -> `<owner>` -> Delegates / Store Owners**: toggle **Auto-map in Outlook** per grantee.                                          |
| Admin REST API       | `GET /admin/users/{email}/delegate-settings` and `PUT /admin/users/{email}/delegate-settings` with `{"grantee":"...","auto_map":false}`. |
| CLI (`hermex-admin`) | `set-delegate-settings <owner> --delegate=<grantee> --auto-mapping=on\|off` and `list-delegates <owner>`.                                |
| MCP                  | `set_delegate_settings` (`auto_map` boolean) and `list_delegates` (includes `store_owners` and `flags`).                                 |
| Webmail              | **Settings -> Delegates**: toggle **Auto-map in Outlook** when adding or editing a delegate.                                             |
