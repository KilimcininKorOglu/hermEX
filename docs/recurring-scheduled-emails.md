---
id: recurring-scheduled-emails
title: Recurring Scheduled Emails
sidebar_label: Recurring Emails
description: Automate periodic emails such as weekly status reports, monthly invoice reminders, and team announcements with calendar presets, 5-field cron expressions, date placeholders, and fail-closed draft approval.
---

# Recurring Scheduled Emails

hermEX supports recurring scheduled emails backed by MariaDB, evaluated safely across multi-pod deployments with `FOR UPDATE SKIP LOCKED`, and optionally gated by fail-closed draft approval before delivery.

## Schedule Rules & Dynamic Placeholders

Each rule belongs to one user and supports:

- **Calendar presets and custom cron:** `daily`, `weekdays` (Mon-Fri), `weekly`, `monthly`, `yearly`, or a POSIX 5-field `cron` expression (`minute hour dom month dow`) bound to any IANA timezone (defaults to `UTC`).
- **Bounds:** Optional `starts_at`, `ends_at`, and `max_occurrences` limits automatically transition finished rules to `completed`.
- **Minimum interval policy:** Operators enforce `min_interval_minutes` to reject excessively frequent schedules (for example `*/1 * * * *`).
- **Dynamic date variables:** `{date}` (`YYYY-MM-DD`), `{week}` (`YYYY-Www`), `{month}` (`YYYY-MM`), `{year}` (`YYYY`), and `{run_number}`. Subject newlines are stripped to block header injection, and HTML bodies escape substituted values.

## Fail-Closed Draft Approval

When `require_approval` is enabled on a rule:

1. The background worker triggers `approval_lead_minutes` before `next_run_at`, renders the subject and body, saves a draft into the owner's `Drafts` folder, and records a run with status `awaiting_approval` and `approval_expires_at`.
2. **No email is ever sent automatically.** The user must open the **Recurring** tab on `/scheduled` and choose **Approve & send**, **Edit draft**, or **Skip**.
3. If the approval window expires without user action, the maintenance sweep marks the run `expired` and leaves the message unsent.
4. When approved, the API reads the latest edited draft from `Drafts`, re-validates sender authorization (`From` / `send-as` / `send-on-behalf`) and `allow_external`, delivers through the standard outbound pipeline (applying Central Signatures, Campaign Banners, DLP, Transport Rules, AV, Journaling, DKIM, and Message Trace), files a `Sent` copy if enabled, and removes the consumed draft.

## Management Surfaces

- **Webmail:** `/scheduled` hosts both **One-time** and **Recurring** tabs with pending approval actions, rule management, run history, and a live next-5-runs preview dialog. The Compose schedule picker includes a **Save as recurring rule** shortcut.
- **Webmail API:** `GET /api/v1/recurring-mail/settings`, `POST /api/v1/recurring-mail/preview`, CRUD under `/api/v1/recurring-mail/rules`, `POST /api/v1/recurring-mail/rules/{id}/{pause,resume,run-now}`, `GET /api/v1/recurring-mail/runs`, and `POST /api/v1/recurring-mail/runs/{id}/{approve,skip}`.
- **Admin Panel:** Limits and Settings pages (`Recurring scheduled emails` card); REST endpoints `GET/PUT /admin/recurring-mail-settings` and `GET /admin/recurring-mail/rules` (System Admin only).
- **CLI (`hermex-admin`):** `recurring-mail-settings` (`--enabled`, `--allow-external`, `--max-rules`, `--min-interval-min`, `--max-recipients`, `--approval-timeout-min`) and `list-recurring-mail-rules`. Included in `show-system-settings`.
- **MCP:** `show_recurring_mail_settings`, `set_recurring_mail_settings`, `list_recurring_mail_rules`, and `show_system_settings`.
