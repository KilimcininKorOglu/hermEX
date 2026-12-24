---
title: CalDAV Calendar Proxy and RSCALE
---

# CalDAV Calendar Proxy and Non-Gregorian Recurrence (RSCALE)

hermEX implements Apple Calendar and iOS compatible `calendar-proxy-read` / `calendar-proxy-write` principal discovery alongside RFC 7529 `RSCALE` non-Gregorian recurrence rules across CalDAV, JMAP, and Webmail.

## Calendar Proxy Discovery

Each user principal exposes two virtual proxy group resources:

- `/dav/principals/<email>/calendar-proxy-read/` (`FrightsReadAny | FrightsFreeBusySimple | FrightsFreeBusyDetailed`)
- `/dav/principals/<email>/calendar-proxy-write/` (read rights plus `FrightsCreate | FrightsEditOwned | FrightsEditAny | FrightsDeleteOwned | FrightsDeleteAny`)

Clients discover shared calendars and delegate access via `PROPFIND` on `calendar-proxy-read-for`, `calendar-proxy-write-for`, and `group-member-set`, and modify delegate membership via `PROPPATCH` on `group-member-set` (enforcing owner authorization).

## Non-Gregorian Recurrence (`RSCALE`, RFC 7529)

`CALDAV:supported-rscale-set` advertises the supported CLDR calendar identifiers (`internal/oxcical`):

- `GREGORIAN`
- `ISLAMIC-CIVIL` (alias `ISLAMICC`)
- `ISLAMIC-TBLA`
- `HEBREW`
- `ETHIOPIC`
- `COPTIC`
- `PERSIAN`

Recurring `RRULE` entries accept `RSCALE=<scale>` and optional `SKIP=OMIT|BACKWARD|FORWARD`. Invalid `RSCALE` tokens or unsupported calendar systems are rejected consistently across CalDAV, JMAP (`jscalendar`), and Webmail calendar series APIs.

## Verification

- Live E2E: `scripts/e2e/caldav_proxy_rscale_test.py` verifies proxy discovery, membership updates, cleanup, `supported-rscale-set`, and `RSCALE` recurrence round-trips.
