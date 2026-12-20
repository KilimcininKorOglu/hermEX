#!/usr/bin/env python3
"""Live E2E verification for CalDAV timezone normalization and series conflicts."""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request
import uuid


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )
    return opener, jar


def basic_auth_header(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def req_raw(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, hdrs, exc.read().decode("utf-8", errors="replace")


def verify_caldav_timezones(base_url: str, user: str, password: str, insecure: bool) -> None:
    opener, _ = make_opener(insecure)
    auth = basic_auth_header(user, password)
    uid = f"e2e-tz-{uuid.uuid4().hex[:10]}"
    ev_url = f"{base_url}/dav/calendars/{user}/calendar/{uid}.ics"
    cal_url = f"{base_url}/dav/calendars/{user}/calendar/"
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//hermEX-E2E//Test//EN\r\n"
        "BEGIN:VTIMEZONE\r\n"
        "TZID:/mozilla.org/20050126_1/Europe/Berlin\r\n"
        "BEGIN:STANDARD\r\n"
        "DTSTART:19701025T030000\r\n"
        "TZOFFSETFROM:+0200\r\n"
        "TZOFFSETTO:+0100\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        "DTSTAMP:20260301T080000Z\r\n"
        "DTSTART;TZID=/mozilla.org/20050126_1/Europe/Berlin:20260316T090000\r\n"
        "DTEND;TZID=/mozilla.org/20050126_1/Europe/Berlin:20260316T100000\r\n"
        "RRULE:FREQ=WEEKLY;COUNT=4\r\n"
        "SUMMARY:E2E TZ Normalization\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    ).encode("utf-8")

    try:
        code, _, body = req_raw(
            opener, "PUT", ev_url, ics,
            {"Authorization": auth, "Content-Type": "text/calendar; charset=utf-8"},
        )
        if code not in (200, 201, 204):
            raise RuntimeError(f"CalDAV PUT failed: HTTP {code} {body}")

        code, hdrs, body = req_raw(opener, "GET", ev_url, None, {"Authorization": auth})
        if code != 200 or "TZID:Europe/Berlin" not in body or "/mozilla.org/" in body:
            raise RuntimeError(f"CalDAV GET not normalized: HTTP {code} body={body[:400]}")
        if "caldav-timezones" not in hdrs.get("vary", "").lower():
            raise RuntimeError(f"missing Vary: CalDAV-Timezones header: {hdrs}")

        code, _, stripped = req_raw(
            opener, "GET", ev_url, None,
            {"Authorization": auth, "CalDAV-Timezones": "F"},
        )
        if code != 200 or "BEGIN:VTIMEZONE" in stripped:
            raise RuntimeError(f"CalDAV-Timezones: F did not strip VTIMEZONE: HTTP {code}")

        patch_xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            '<D:set><D:prop><C:calendar-timezone-id>W. Europe Standard Time</C:calendar-timezone-id></D:prop></D:set>'
            '</D:propertyupdate>'
        ).encode("utf-8")
        code, _, body = req_raw(
            opener, "PROPPATCH", cal_url, patch_xml,
            {"Authorization": auth, "Content-Type": "application/xml"},
        )
        if code != 207:
            raise RuntimeError(f"PROPPATCH calendar-timezone-id failed: HTTP {code} {body}")

        bad_xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            '<D:set><D:prop><C:calendar-timezone-id>Mars/Olympus</C:calendar-timezone-id></D:prop></D:set>'
            '</D:propertyupdate>'
        ).encode("utf-8")
        code, _, body = req_raw(
            opener, "PROPPATCH", cal_url, bad_xml,
            {"Authorization": auth, "Content-Type": "application/xml"},
        )
        if code != 403 or "valid-timezone" not in body:
            raise RuntimeError(f"invalid calendar-timezone-id not rejected: HTTP {code} {body}")
    finally:
        req_raw(opener, "DELETE", ev_url, None, {"Authorization": auth})


def verify_webmail_endpoints(base_url: str, user: str, password: str, insecure: bool) -> None:
    opener, _ = make_opener(insecure)
    login_body = json.dumps({"email": user, "password": password}).encode("utf-8")
    code, _, body = req_raw(
        opener, "POST", f"{base_url}/api/v1/auth/login", login_body,
        {"Content-Type": "application/json"},
    )
    if code != 200:
        raise RuntimeError(f"webmail login failed: HTTP {code} {body}")

    preview_body = json.dumps({
        "start": "2026-03-02T14:00:00Z",
        "end": "2026-03-02T15:00:00Z",
        "recurrence": "FREQ=WEEKLY;COUNT=5",
        "timezone": "Europe/Berlin",
        "participants": ["Europe/Berlin", "America/New_York", "Europe/Istanbul"],
    }).encode("utf-8")
    code, _, body = req_raw(
        opener, "POST", f"{base_url}/api/v1/calendar/timezone-preview", preview_body,
        {"Content-Type": "application/json"},
    )
    if code != 200 or '"hasDstShift":true' not in body or '"shiftMinutes":60' not in body:
        raise RuntimeError(f"timezone-preview failed: HTTP {code} {body}")

    conflict_body = json.dumps({
        "start": "2026-03-16T08:00:00Z",
        "end": "2026-03-16T09:00:00Z",
        "recurrence": "FREQ=WEEKLY;COUNT=4",
        "timezone": "Europe/Berlin",
        "targets": [user],
    }).encode("utf-8")
    code, _, body = req_raw(
        opener, "POST", f"{base_url}/api/v1/calendar/series-conflicts", conflict_body,
        {"Content-Type": "application/json"},
    )
    if code != 200 or '"totalChecked":4' not in body:
        raise RuntimeError(f"series-conflicts failed: HTTP {code} {body}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E for CalDAV timezone normalization and series conflicts")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    verify_caldav_timezones(args.base_url.rstrip("/"), args.user, args.password, args.insecure)
    verify_webmail_endpoints(args.base_url.rstrip("/"), args.user, args.password, args.insecure)
    print("CALDAV_TZ_SERIES_CONFLICTS_E2E: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
