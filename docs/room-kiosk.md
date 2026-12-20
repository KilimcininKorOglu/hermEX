# Meeting Room Kiosk Display & Catering/Equipment Services

hermEX provides a full-screen door-tablet view at `/rooms/<slug>/display`, automatic check-in and no-show release, instant ad-hoc booking ("Book Now"), privacy masking for confidential meetings, linked `DT_EQUIPMENT` resource booking, and an administrator-managed catering catalog.

## Tablet Pairing and Security

Each room configured under **Rooms & Equipment** gets a URL slug and a 64-hex pairing token (`kiosk_token`). Open the pairing link once on the door tablet:

```text
https://mail.example.com/rooms/<slug>/display?token=<kiosk_token>
```

The SPA exchanges the token via `POST /api/v1/public/rooms/<slug>/session`, sets an `HttpOnly`, `Secure` (when TLS is enabled), `SameSite=Lax` HMAC-signed `hermex_kiosk` cookie, and clears the token from the address bar with `history.replaceState`. Rotating the token immediately invalidates all previously paired tablet cookies.

An optional numeric PIN (4 to 12 digits) can be configured per room. When set, every mutating action (`book-now`, `check-in`, `end-early`, `service-requests`) requires the PIN and is rate-limited by the daemon's brute-force limiter.

## Check-in and No-Show Auto-Release

- Default policy (editable live under **Limits & Policies**): check-in opens **10 minutes** before start and auto-releases **15 minutes** after start. Setting a room value to `0` inherits the global default.
- The background worker in `hermex-webmail` runs every 30 seconds on locally hosted rooms only.
- When a meeting misses its check-in deadline, the worker atomically claims the occurrence in `room_meeting_checkins`, frees the room calendar slot (single event marked free/cancelled; recurring series cancels only that occurrence via `RECURRENCE-ID` + `STATUS:CANCELLED`), sends an iTIP `METHOD:REPLY` (`PARTSTAT=DECLINED`) email to the organizer when enabled, and auto-cancels linked active catering/equipment requests with notifications.

## Quick Booking ("Book Now") and Privacy

- Available durations are chosen from 15, 30, and 60 minutes, dynamically capped to the start of the next busy meeting (if only 5 to 14 minutes remain, that exact gap is offered).
- Quick bookings are written directly as standard `IPM.Appointment` items in the room's calendar so EWS, CalDAV, ActiveSync, MAPI/HTTP, and Webmail immediately reflect the reservation.
- Meetings marked private or confidential (`PR_SENSITIVITY >= 2` or iCalendar `CLASS:PRIVATE`/`CONFIDENTIAL`) hide their title and organizer on the door tablet while still supporting check-in and auto-release.

## Linked Equipment & Catering Catalog

Administrators define catering items (beverage, food, unit, default notify email) and link shareable `DT_EQUIPMENT` resource mailboxes to each room. Users can attach equipment and catering requests both during calendar meeting creation and directly from the door tablet.

## Admin CLI & MCP

CLI subcommands in `hermex-admin`:
- `room-kiosk-settings`, `show-room-kiosk`, `set-room-kiosk`, `rotate-room-kiosk-token`
- `list-catering-items`, `create-catering-item`, `delete-catering-item`
- `list-room-requests`, `set-room-request-status`, `list-room-checkins`

Corresponding MCP tools: `show_room_kiosk_settings`, `set_room_kiosk_settings`, `list_room_kiosks`, `show_room_kiosk`, `set_room_kiosk`, `rotate_room_kiosk_token`, `list_catering_items`, `create_catering_item`, `delete_catering_item`, `list_room_service_requests`, `set_room_service_request_status`, `list_room_checkins`.
