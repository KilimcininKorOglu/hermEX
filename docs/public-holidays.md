# Public Holiday Packs

hermEX serves read-only, country-based public holiday calendars in Webmail and CalDAV. Holiday packs are independent from the Team OOO board and from mailbox storage: events are stored in MariaDB and served dynamically without copying items into user mailboxes.

## Built-in Catalog

Twenty country packs are seeded idempotently for years `2024` through `2035` on schema initialization:

`TR`, `US`, `GB`, `DE`, `FR`, `NL`, `ES`, `IT`, `AT`, `CH`, `BE`, `PL`, `SE`, `NO`, `DK`, `CA`, `AU`, `JP`, `AE`, `SA`.

- All built-in events are all-day RFC 5545 `VEVENT` entries with `TRANSP:TRANSPARENT` and `CLASS:PUBLIC`, so they do not block Free/Busy queries.
- `TR` includes national holidays, half-day observances (`28 Ekim`, religious eve days), and Diyanet-scheduled Ramazan and Kurban Bayramı dates through 2035 (including both 2033 Ramazan Bayramı periods).
- Lunar-based future dates for `AE` and `SA` use astronomical Hijri estimates and can be replaced anytime via custom `.ics` import if local moon-sighting shifts a date.
- Built-in packs can be disabled by a system administrator, never deleted. Disabling a pack preserves operator preferences across restarts.

## Domain Defaults and User Overrides

1. **System catalog (`holiday_packs`)**: Administrators toggle packs on/off or import custom `.ics` packs (including regional codes such as `DE-BY` or `US-CA`).
2. **Domain defaults (`domain_holiday_packs`)**: Domain administrators select which enabled packs appear by default for users in a domain.
3. **User overrides (`user_holiday_subscriptions`)**: Individual users can hide a domain default, enable additional country packs, or customize display colors in Webmail without affecting other users.

## CalDAV Access

Active packs appear automatically inside the authenticated user's calendar home set (`/dav/calendars/<user>/`) as virtual read-only collections:

```text
/dav/calendars/<user>/holidays-<code>/
/dav/calendars/<user>/holidays-<code>/<uid>.ics
```

- Supported methods: `OPTIONS`, `PROPFIND` (`Depth: 0` / `1`), `GET`, `HEAD`, and `REPORT` (`calendar-query`, `calendar-multiget`, `sync-collection`, `free-busy-query`).
- `DAV:current-user-privilege-set` advertises `DAV:read`, `DAV:read-current-user-privilege-set`, and `CALDAV:read-free-busy` only.
- Mutating requests (`PUT`, `DELETE`, `PROPPATCH`, `MKCALENDAR`, `MKCOL`, `COPY`, `MOVE`, `POST`, `ACL`) return `403 Forbidden` with `DAV:need-privileges`, including attempts to create collections with a `holidays-*` prefix.
- `sync-collection` uses `hermex:holiday:<version>` tokens tied to the pack's version counter, which increments on metadata updates or custom `.ics` imports.
- Cross-user requests to another account's `holidays-<code>` path return `403 Forbidden`.

## Webmail

Open **Calendar** and click **Holidays** to toggle country packs, adjust colors, download `.ics` files, or copy the CalDAV collection URL.

- `GET /api/v1/calendar/holidays/packs`
- `PUT /api/v1/calendar/holidays/subscriptions` (`{"code":"TR","enabled":true,"color":"#e11d48"}`)
- `GET /api/v1/calendar/holidays/packs/{code}/ics`

Holiday events returned by `GET /api/v1/calendar/events` carry `calendarId: "holiday:<code>"`, `holidayCode`, `readOnly: true`, and `busyStatus: 0`.

## Admin UI, REST API, CLI, and MCP

- **Admin UI**: System catalog and custom `.ics` import live under **Limits > Public holiday packs** (`/admin/ui/limits`). Domain defaults live under **Domains > [Domain] > Policy > Default public holidays**.
- **REST API**:
  - `GET /admin/holiday-packs` (`?enabled=1` optional; domain admins receive enabled packs only)
  - `PUT /admin/holiday-packs/{code}` (system admin)
  - `POST /admin/holiday-packs/import` (system admin; JSON `{code, name, native_name, timezone, default_color, ics}`, max 5 MiB / 2000 events)
  - `GET /admin/holiday-packs/{code}/ics`
  - `DELETE /admin/holiday-packs/{code}` (system admin; custom packs only)
  - `GET /admin/domains/{domainID}/holiday-packs`
  - `PUT /admin/domains/{domainID}/holiday-packs` (`{"codes":["TR","US"]}` or `{"packs":[{"pack_code":"TR","color":"#e11d48"}]}`)
- **CLI (`hermex-admin`)**:
  - `holiday-packs list`
  - `holiday-packs enable <code>` / `holiday-packs disable <code>`
  - `holiday-packs export <code>`
  - `holiday-packs import --code=<code> --name=<name> --file=<path> [--native-name=] [--timezone=] [--color=]`
  - `holiday-packs delete <code>`
  - `domain-holiday-packs <domain-or-id> [--codes=TR,US]`
- **MCP**:
  - `list_holiday_packs`, `set_holiday_pack_status`, `import_holiday_pack`, `export_holiday_pack_ics`, `delete_holiday_pack`, `show_domain_holiday_packs`, `set_domain_holiday_packs`.

## DNS

No DNS records are required for public holiday packs.
