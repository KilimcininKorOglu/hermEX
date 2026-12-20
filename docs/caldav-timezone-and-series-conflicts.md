---
id: caldav-timezone-and-series-conflicts
title: CalDAV Timezone Normalization and Series Partial Conflicts
sidebar_label: Timezones & Series Conflicts
description: Canonical IANA VTIMEZONE normalization, RFC 4791/7809 timezone properties, multi-timezone DST shift preview, and recurring room/equipment partial conflict reporting.
keywords: [CalDAV, VTIMEZONE, RFC 7809, RFC 4791, DST, recurring meeting, partial conflict, EXDATE, room booking]
---

# CalDAV Timezone Normalization and Series Partial Conflicts

hermEX normalizes incoming iCalendar timezones to canonical IANA definitions and evaluates recurring room or equipment invitations occurrence by occurrence so organizers receive exact conflicting dates instead of opaque rejections.

## Canonical `VTIMEZONE` Normalization

- Incoming `TZID` values from Windows names (such as `W. Europe Standard Time`), client prefixes (`/mozilla.org/.../`, `/freeassociation.sourceforge.net/Tzfile/...`, `/citadel.org/.../`), and legacy IANA aliases (`US/Eastern`, `Europe/Kiev`, `Asia/Calcutta`, `Europe/Constantinople`) are rewritten to canonical IANA identifiers.
- Known `VTIMEZONE` components are regenerated from `tzdata` across the object's year span with `X-LIC-LOCATION`, `TZNAME`, `TZOFFSETFROM`, `TZOFFSETTO`, and `RRULE` (or explicit transitions when rules change between years).
- Unknown custom `TZID` identifiers and their embedded `VTIMEZONE` definitions are preserved untouched and remain reported in unresolved-zone logs.
- `EXDATE` and `RDATE` lists backed by inline `VTIMEZONE` definitions evaluate each entry's own wall-clock offset so exclusions spanning a DST switch remain exact.

## RFC 4791 and RFC 7809 CalDAV Support

- Calendar collections support `PROPFIND` and `PROPPATCH` on `CALDAV:calendar-timezone` (RFC 4791 §5.2.2) and `CALDAV:calendar-timezone-id` (RFC 7809 §5.2).
- Invalid payloads are rejected with `403 Forbidden` and `valid-calendar-data` or `valid-timezone` precondition XML.
- `GET` and `REPORT` responses honor `CalDAV-Timezones: F` (RFC 7809 §7.1) by omitting standard IANA `VTIMEZONE` components while keeping unknown custom definitions, and set `Vary: CalDAV-Timezones`.
- `calendar-query` `REPORT` honors `<C:timezone>` and `<C:timezone-id>` when matching floating date-times and expands recurring `VEVENT` items across `time-range` filters.

## Recurring Series Partial Conflict Reporting

Room and equipment mailboxes support four additional settings inside `MeetingConfig`:

| Setting                   | Admin REST / MCP                                           | CLI Flag (`set-meeting-config`)  | Default      | Purpose                                                                |
|---------------------------|------------------------------------------------------------|----------------------------------|--------------|------------------------------------------------------------------------|
| Partial series accept     | `allowPartialSeriesAccept` / `allow_partial_series_accept` | `--allow-partial-series=on\|off` | `false`      | Accept conflict-free dates and exclude conflicting dates via `EXDATE`. |
| Max conflicting instances | `maxConflictInstances` / `max_conflict_instances`          | `--max-conflict-instances=N`     | `0`          | Decline whole series when conflicts exceed `N` (`0` = unlimited).      |
| Max conflict percent      | `maxConflictPercent` / `max_conflict_percent`              | `--max-conflict-percent=N`       | `0`          | Decline whole series when conflict share exceeds `N%` (`0-100`).       |
| Conflict scan horizon     | `conflictHorizonDays` / `conflict_horizon_days`            | `--conflict-horizon-days=N`      | `0` (`180`d) | Days ahead to scan recurring invitations (max `730`).                  |

- When partial acceptance is disabled (default) or a threshold is exceeded, the mailbox declines the whole series and lists **only** the conflicting dates in the iTIP `REPLY` body and `COMMENT` property.
- When partial acceptance is enabled and within thresholds, free occurrences are booked on the resource calendar, conflicting dates are excluded with zoned `EXDATE` entries, and the organizer receives an `ACCEPTED` reply listing accepted and declined dates.

## Webmail Controls

- The event dialog includes an explicit IANA timezone selector for timed events.
- `POST /api/v1/calendar/series-conflicts` reports exact conflicting dates per selected room/attendee (enforcing `MayReach` and `freeBusyPerms` fail-closed) and lets organizers exclude conflicting dates in one click via `exDates`.
- `POST /api/v1/calendar/timezone-preview` expands the event across attendee timezones and warns about local wall-clock shifts during mismatched DST transition weeks.
