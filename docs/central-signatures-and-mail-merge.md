---
id: central-signatures-and-mail-merge
title: Central Signatures, Campaign Banners & Mail Merge
sidebar_label: Signatures & Mail Merge
description: Manage server-side HTML signature templates with dynamic GAL variables and CID photos, scheduled campaign banners, and Webmail Mail Merge batch sending.
---

# Central Signatures, Campaign Banners & Mail Merge

hermEX provides centralized server-side signature injection with dynamic Global Address List (GAL) variables, date-windowed campaign banners, and queued Mail Merge sending inside Webmail.

## How Central Injection Works

All authenticated outgoing messages from SMTP Submission (`587`/`465`), Webmail, EWS, ActiveSync, MAPI/HTTP, and JMAP pass through the shared `internal/signature` engine before Transport Rule disclaimers and DKIM signing. Unauthenticated inbound SMTP messages are never modified.

### Matching and Ordering Rules

- **Signature template:** The single highest-priority matching enabled template (lowest `priority`, then lowest `id`) applies per sender and direction (`internal`, `external`, or `all`).
- **Campaign banners:** Every enabled banner whose schedule window (`starts_at <= now` and `ends_at == 0 || ends_at >= now`) matches the sender, scope (`global`, `org`, `domain`), direction, department, and static/dynamic group membership applies.
- **Reply deduplication:** Sender-scoped HTML markers (`data-hermex-signature="<id>:<hash>"` and `data-hermex-banner="<id>:<hash>"`) prevent duplicate insertion on the same sender's subsequent replies while still signing replies from other users.
- **Protected messages:** S/MIME and `multipart/encrypted` OpenPGP messages respect the strictest `fallback_action` (`reject` > `wrap` > `ignore`; default `ignore`).
- **System mail:** Null senders, `multipart/report` DSN/MDN messages, and `Auto-Submitted` auto-replies are skipped.

### Supported GAL Placeholders

`{name}`, `{givenname}`, `{surname}`, `{title}`, `{company}`, `{department}`, `{office}`, `{phone}` (`office_phone` falling back to `mobile_phone`), `{office_phone}`, `{mobile_phone}`, `{email}`, `{domain}`, and `{photo}`.

When `{photo}` is present and the sender has a portrait (`PrUserPhoto`), outgoing MIME messages wrap the HTML entity in `multipart/related` (RFC 2387) with an inline `Content-ID` attachment (RFC 2392). Previews in Admin Panel and Webmail use `data:` URIs.

## Webmail Mail Merge

Webmail users can send personalized batch emails from:

- Uploaded or pasted RFC 4180 CSV files (`email`/`e-mail`/`mail`/`eposta`/`e-posta` column auto-detected, deduplicated, header-injection safe).
- Personal Contact Groups (`IPM.DistList`).
- Owned static or dynamic distribution lists.

Each recipient becomes a queued row in MariaDB (`mail_merge_jobs` and `mail_merge_recipients`), processed safely across multiple pods via `FOR UPDATE SKIP LOCKED` with operator-configured limits (`mail_merge_settings`: `enabled`, `max_recipients_per_job`, `max_jobs_per_day`, `send_delay_ms`, `allow_external`). Users can preview rendered messages, toggle `save_sent_copy`, monitor live progress, and cancel pending rows.

## Management Surfaces

- **Admin Panel:** `/admin/ui/signatures` for templates, banners, and live previews; `/admin/ui/limits` (`mail-merge` panel) for operator quotas; REST routes under `/admin/signature-templates`, `/admin/campaign-banners`, `/admin/signatures/preview`, `/admin/mail-merge-settings`, and `/admin/mail-merge/jobs`.
- **CLI (`hermex-admin`):** `list/show/create/update/delete-signature-template`, `list/show/create/update/delete-campaign-banner`, `preview-signature`, `mail-merge-settings`, `list-mail-merge-jobs`, and `show-system-settings`.
- **MCP:** `list_signature_templates`, `show_signature_template`, `create_signature_template`, `update_signature_template`, `delete_signature_template`, `list_campaign_banners`, `show_campaign_banner`, `create_campaign_banner`, `update_campaign_banner`, `delete_campaign_banner`, `preview_central_signature`, `show_mail_merge_settings`, `set_mail_merge_settings`, and `list_mail_merge_jobs`.
- **Webmail:** Compose live preview (`GET /api/v1/signatures/central-preview`) with automatic personal signature suppression when `suppress_personal` is enabled, and the `/mail-merge` page.
