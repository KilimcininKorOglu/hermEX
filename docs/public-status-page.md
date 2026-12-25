---
title: Public Status Page and Maintenance Announcements
description: Publish an unauthenticated /status page with sanitized component health, incident history, scheduled maintenance windows, and Webmail status banners.
---

# Public Status Page and Maintenance Announcements

The public status page exposes sanitized service health for customers and end users at `/status` (both on the mail hostname via gateway and on the admin hostname) and JSON at `/status/json`. No authentication is required.

## Cached Health Sampling

Visitors never trigger live daemon health probes. A background worker guarded by `LockStatusPage` samples existing `health_targets` (including remote pods via `podbridge`) at `refresh_seconds` (default 60 seconds) and stores sanitized statuses in `status_components`:

- `SMTP` (`mta`)
- `IMAP` (`imap`)
- `POP3` (`pop3`)
- `Webmail` (`webmail`, `webmail2`)
- `EAS / EWS` (`activesync`, `ews`)
- `CalDAV / CardDAV` (`dav`)
- `JMAP` (`jmap`)
- `MAPI / HTTP` (`mapi`)
- `ManageSieve` (`sieve`)

Internal URLs, software versions, hostnames, raw probe errors, and operator identities are never exposed on `/status`, `/status/json`, or `/api/v1/status/banner`.

## Incidents, Scheduled Maintenance, and Webmail Banner

Operators manage incidents (`investigating`, `identified`, `monitoring`, `resolved`) and maintenance windows (`scheduled`, `in_progress`, `completed`) through the Admin UI (`/admin/ui/status-page`), REST API, CLI, or MCP:

- Active incidents and `in_progress` maintenance windows override affected component statuses automatically (highest severity wins).
- When `auto_incident_enabled` is enabled (default `false`), consecutive `major_outage` or `partial_outage` checks meeting `auto_incident_threshold` (default `3`) open an automated incident and resolve it automatically once the component returns to `operational`.
- Webmail polls `GET /api/v1/status/banner` and displays a dismissible banner whenever an active incident or maintenance announcement exists, linking directly to `/status`.

## Settings

Stored in `status_page_settings`:

| Field                     | Default          | Description                                                                                            |
|---------------------------|------------------|--------------------------------------------------------------------------------------------------------|
| `enabled`                 | `true`           | Publishes `/status`, `/status/json`, and the Webmail banner. Returns `404` on `/status` when disabled. |
| `title`                   | `Service Status` | Heading displayed on the public page.                                                                  |
| `description`             | Default summary  | Subtitle displayed under the title.                                                                    |
| `refresh_seconds`         | `60`             | Background sampling and browser auto-refresh interval (15 to 3600 seconds).                            |
| `auto_incident_enabled`   | `false`          | Enables automatic incident creation/resolution on consecutive failures.                                |
| `auto_incident_threshold` | `3`              | Consecutive failed polls before opening an auto-incident (1 to 20).                                    |
| `incident_history_days`   | `30`             | Retention window for resolved incidents and completed maintenance (1 to 365 days).                     |

## Admin UI, REST API, CLI, and MCP

- **Admin UI**: `/admin/ui/status-page`
- **Public endpoints**: `GET /status`, `GET /status/json`, `GET /api/v1/status/banner`
- **Admin REST API**:
  - `GET / PUT /admin/status-page/settings`
  - `GET /admin/status-page/snapshot`
  - `POST /admin/status-page/refresh`
  - `GET / POST /admin/status-page/incidents`
  - `GET / PUT / DELETE /admin/status-page/incidents/{id}`
  - `POST /admin/status-page/incidents/{id}/updates`
- **CLI (`hermex-admin`)**: `status-page-settings`, `set-status-page-settings`, `show-public-status`, `refresh-public-status`, `list-status-incidents`, `show-status-incident`, `create-status-incident`, `update-status-incident`, `add-status-incident-update`, `delete-status-incident`.
- **MCP tools**: `show_status_page_settings`, `set_status_page_settings`, `show_public_status`, `refresh_public_status`, `list_status_incidents`, `show_status_incident`, `create_status_incident`, `update_status_incident`, `add_status_incident_update`, `delete_status_incident`.
