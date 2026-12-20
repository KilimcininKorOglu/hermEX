---
id: quota-warnings-and-storage-assistant
title: Automatic Quota Warnings & Storage Assistant
sidebar_label: Quota Warnings & Storage
description: Multi-threshold mailbox quota warnings (80%/90%/95%) with org/domain overrides, admin escalation, and the self-service Webmail Storage Assistant.
keywords: [quota warning, storage assistant, strip attachments, online archive, JMAP RFC 9425]
---

# Automatic Quota Warnings & Storage Assistant

hermEX monitors mailbox storage usage against configurable multi-threshold percentages (default `80,90,95`), escalates immediately when a mailbox crosses a higher tier, optionally notifies administrators at critical levels, and provides a self-service Storage Assistant inside Webmail so users can reclaim quota without administrator intervention.

## Multi-Threshold Policies & Escalation

- **Global defaults:** Configured under **Admin Panel > System Email Templates** (`system_email_settings`), defaulting to `80,90,95` thresholds, `24h` cooldown, `60m` check interval, and optional admin alerts (`notify_admin: false`, `admin_threshold_pct: 95`).
- **Scoped overrides:** Organizations and domains can override thresholds, cooldown, enablement, and admin recipients (`domain alias -> canonical domain -> organization -> global`).
- **Immediate escalation:** Crossing from a lower tier (for example `80%`) to a higher tier (for example `90%` or `95%`) sends a new warning immediately without waiting for the cooldown timer.
- **Automatic clear:** Once usage drops below the lowest configured threshold, the stored warning state is cleared and `mailbox.quota.cleared` is emitted.
- **Webhooks & Metrics:** Emits `mailbox.quota.warning` and `mailbox.quota.cleared` webhook events, Prometheus metrics (`hermex_quota_warnings_sent_total`, `hermex_quota_warning_mailboxes`, `hermex_quota_critical_mailboxes`), and alert metrics (`quota_warning_mailboxes`, `quota_critical_mailboxes`).
- **JMAP RFC 9425 parity:** `Quota/get` exposes `warnLimit` (`PR_STORAGE_QUOTA_LIMIT`), `softLimit` (`PR_PROHIBIT_SEND_QUOTA` when below receive limit), and `hardLimit` (`PR_PROHIBIT_RECEIVE_QUOTA`).

## Webmail Self-Service Storage Assistant

- **Dedicated `/storage` page:** Displays live usage, color-coded threshold badges (`%80`, `%90`, `%95`), folder breakdown, and three cleanup tabs: **Largest messages**, **Largest attachments**, and **Oldest conversations**.
- **Sidebar quota meter & dismissible banner:** Shows live quota usage above Settings and surfaces a top warning banner when a threshold is crossed (stored only in component state, never `localStorage`).
- **One-click cleanup actions:**
  - **Archive:** Moves items into the user's Online Archive (or local Archive folder when Online Archive is disabled), immediately freeing primary quota.
  - **Trash / Delete permanently:** Moves to Trash or soft-deletes directly to Recoverable Items (immediately reclaiming quota while respecting Litigation Hold).
  - **Empty Trash / Spam:** Empties Trash, Spam, or both directly to Recoverable Items.
  - **Remove attachment (keep mail):** Strips oversized attachments from non-S/MIME messages (`PrSmimeOriginal` protected items are preserved and marked accordingly), recording a copy-on-write snapshot when Litigation Hold is active.
- **Direct link from warning emails:** Default quota warning templates link straight to `<webmail_base>/storage`.

## Admin REST API, CLI & MCP Parity

| Operation                               | REST API                                             | CLI (`hermex-admin`)                                  | MCP Tool                      |
|-----------------------------------------|------------------------------------------------------|-------------------------------------------------------|-------------------------------|
| Update global thresholds & admin alerts | `PUT /admin/email-templates/settings`                | `set-system-email-settings --thresholds=80,90,95 ...` | `set_system_email_settings`   |
| List scoped overrides                   | `GET /admin/quota-warnings/policies`                 | `list-quota-warning-policies`                         | `list_quota_warning_policies` |
| Save org/domain override                | `PUT /admin/quota-warnings/policies`                 | `set-quota-warning-policy <org\|domain> <id> ...`     | `set_quota_warning_policy`    |
| Delete override                         | `DELETE /admin/quota-warnings/policies/{scope}/{id}` | `delete-quota-warning-policy <org\|domain> <id>`      | `delete_quota_warning_policy` |
| List active warning states              | `GET /admin/quota-warnings/states`                   | `list-quota-warning-states`                           | `list_quota_warning_states`   |
| Trigger immediate scan                  | `POST /admin/quota-warnings/sweep`                   | `run-quota-warning-sweep`                             | `run_quota_warning_sweep`     |
| Reset user warning state                | `POST /admin/quota-warnings/reset/{email}`           | `reset-quota-warning-state <email>`                   | `reset_quota_warning_state`   |
