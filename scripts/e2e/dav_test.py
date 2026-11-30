#!/usr/bin/env python3
"""Comprehensive live CalDAV / CardDAV / WebDAV E2E test suite."""

from __future__ import annotations

import argparse
import base64
import ssl
import sys
import urllib.error
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def dav_req(
    base_url: str,
    path: str,
    method: str,
    user: str | None = None,
    password: str | None = None,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    insecure: bool = False,
    follow_redirects: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, data=body, method=method)
    if user is not None and password is not None:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)

    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow_redirects:
        handlers.append(NoRedirect())
    opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def run_tests(args: argparse.Namespace) -> int:
    base_url = args.base_url.rstrip("/")
    user = args.user
    password = args.password
    ins = args.insecure

    # 1. Unauthenticated 401
    st, hdrs, _ = dav_req(base_url, "/dav/", "PROPFIND", headers={"Depth": "0"}, insecure=ins)
    record("unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    # 2. .well-known redirects
    st_cal, hdrs_cal, _ = dav_req(base_url, "/.well-known/caldav", "PROPFIND", user, password, headers={"Depth": "0"}, insecure=ins)
    record("well_known_caldav", st_cal in (301, 302, 307, 308, 207), f"status={st_cal} loc={hdrs_cal.get('location', '')}")

    st_card, hdrs_card, _ = dav_req(base_url, "/.well-known/carddav", "PROPFIND", user, password, headers={"Depth": "0"}, insecure=ins)
    record("well_known_carddav", st_card in (301, 302, 307, 308, 207), f"status={st_card} loc={hdrs_card.get('location', '')}")

    # 3. OPTIONS /dav/
    st, hdrs, _ = dav_req(base_url, "/dav/", "OPTIONS", user, password, insecure=ins)
    dav_hdr = hdrs.get("dav", "")
    record(
        "OPTIONS_dav",
        st in (200, 204) and "calendar-access" in dav_hdr and "addressbook" in dav_hdr,
        f"DAV={dav_hdr}",
    )

    # 4. PROPFIND principal & homes
    st, _, body = dav_req(base_url, "/dav/", "PROPFIND", user, password, headers={"Depth": "0"}, insecure=ins)
    record("PROPFIND_root", st == 207 and b"current-user-principal" in body, f"status={st}")

    st, _, body = dav_req(base_url, f"/dav/principals/{user}/", "PROPFIND", user, password, headers={"Depth": "0"}, insecure=ins)
    record("PROPFIND_principal", st == 207 and b"calendar-home-set" in body, f"status={st}")

    st, _, body = dav_req(base_url, f"/dav/calendars/{user}/", "PROPFIND", user, password, headers={"Depth": "1"}, insecure=ins)
    record("PROPFIND_calendar_home", st == 207, f"status={st} len={len(body)}")

    st, _, body = dav_req(base_url, f"/dav/addressbooks/{user}/", "PROPFIND", user, password, headers={"Depth": "1"}, insecure=ins)
    record("PROPFIND_addressbook_home", st == 207, f"status={st} len={len(body)}")

    # 5. MKCALENDAR, PROPPATCH, CalDAV PUT / GET / HEAD / REPORT / COPY / MOVE / DELETE
    cal_name = f"e2e-cal-{uuid.uuid4().hex[:8]}"
    cal_path = f"/dav/calendars/{user}/{cal_name}/"
    st, _, _ = dav_req(base_url, cal_path, "MKCALENDAR", user, password, insecure=ins)
    record("MKCALENDAR", st == 201, f"status={st}")

    proppatch_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
        b"<D:displayname>E2E Test Calendar</D:displayname>"
        b"</D:prop></D:set></D:propertyupdate>"
    )
    st, _, _ = dav_req(
        base_url, cal_path, "PROPPATCH", user, password, body=proppatch_xml,
        headers={"Content-Type": "application/xml"}, insecure=ins
    )
    record("PROPPATCH_calendar", st == 207, f"status={st}")

    ev_uid = str(uuid.uuid4())
    ev_path = f"{cal_path}{ev_uid}.ics"
    ev_ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//hermEX//E2E//EN\r\n"
        "BEGIN:VEVENT\r\n"
        f"UID:{ev_uid}\r\n"
        "DTSTAMP:20261130T100000Z\r\n"
        "DTSTART:20261201T100000Z\r\n"
        "DTEND:20261201T110000Z\r\n"
        "SUMMARY:hermEX E2E Event\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    ).encode("utf-8")

    st, hdrs, _ = dav_req(
        base_url, ev_path, "PUT", user, password, body=ev_ics,
        headers={"Content-Type": "text/calendar; charset=utf-8", "If-None-Match": "*"}, insecure=ins
    )
    etag = hdrs.get("etag", "")
    record("CalDAV_PUT_create", st in (201, 204), f"status={st} etag={etag}")

    st, _, body = dav_req(base_url, ev_path, "GET", user, password, insecure=ins)
    record("CalDAV_GET", st == 200 and ev_uid.encode() in body, f"status={st}")

    st, _, _ = dav_req(base_url, ev_path, "HEAD", user, password, insecure=ins)
    record("CalDAV_HEAD", st == 200, f"status={st}")

    # REPORT calendar-query
    cal_query = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/><C:calendar-data/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        b'<C:time-range start="20261130T000000Z" end="20261202T000000Z"/>'
        b"</C:comp-filter></C:comp-filter></C:filter>"
        b"</C:calendar-query>"
    )
    st, _, body = dav_req(
        base_url, cal_path, "REPORT", user, password, body=cal_query,
        headers={"Depth": "1", "Content-Type": "application/xml"}, insecure=ins
    )
    record("REPORT_calendar_query", st == 207 and ev_uid.encode() in body, f"status={st}")

    # REPORT calendar-multiget
    cal_multiget = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop><D:getetag/><C:calendar-data/></D:prop>"
        f"<D:href>{ev_path}</D:href>"
        f"</C:calendar-multiget>"
    ).encode("utf-8")
    st, _, body = dav_req(
        base_url, cal_path, "REPORT", user, password, body=cal_multiget,
        headers={"Depth": "1", "Content-Type": "application/xml"}, insecure=ins
    )
    record("REPORT_calendar_multiget", st == 207 and ev_uid.encode() in body, f"status={st}")

    # REPORT sync-collection
    sync_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:sync-collection xmlns:D="DAV:">'
        b"<D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
        b"</D:sync-collection>"
    )
    st, _, body = dav_req(
        base_url, cal_path, "REPORT", user, password, body=sync_xml,
        headers={"Content-Type": "application/xml"}, insecure=ins
    )
    record("REPORT_sync_collection", st == 207 and b"sync-token" in body, f"status={st}")

    # REPORT free-busy-query
    fb_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<C:time-range start="20261130T000000Z" end="20261202T000000Z"/>'
        b"</C:free-busy-query>"
    )
    st, _, body = dav_req(
        base_url, cal_path, "REPORT", user, password, body=fb_xml,
        headers={"Content-Type": "application/xml"}, insecure=ins
    )
    record("REPORT_free_busy_query", st == 200 and b"VFREEBUSY" in body, f"status={st}")

    # PUT update with If-Match
    if etag:
        ev_ics_upd = ev_ics.replace(b"hermEX E2E Event", b"hermEX E2E Event Updated")
        st, _, _ = dav_req(
            base_url, ev_path, "PUT", user, password, body=ev_ics_upd,
            headers={"Content-Type": "text/calendar; charset=utf-8", "If-Match": etag}, insecure=ins
        )
        record("CalDAV_PUT_IfMatch_update", st in (200, 204), f"status={st}")

    # Scheduling Outbox POST (free-busy)
    outbox_fb = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//hermEX//E2E//EN\r\n"
        "METHOD:REQUEST\r\n"
        "BEGIN:VFREEBUSY\r\n"
        f"UID:{uuid.uuid4()}\r\n"
        "DTSTAMP:20261130T100000Z\r\n"
        "DTSTART:20261201T090000Z\r\n"
        "DTEND:20261201T170000Z\r\n"
        f"ORGANIZER:mailto:{user}\r\n"
        f"ATTENDEE:mailto:{user}\r\n"
        "END:VFREEBUSY\r\n"
        "END:VCALENDAR\r\n"
    ).encode("utf-8")
    st, _, _ = dav_req(
        base_url, f"/dav/calendars/{user}/outbox/", "POST", user, password, body=outbox_fb,
        headers={"Content-Type": "text/calendar; charset=utf-8"}, insecure=ins
    )
    record("CalDAV_Outbox_POST_freebusy", st in (200, 204), f"status={st}")

    # COPY & MOVE
    ev_copy_path = f"{cal_path}{ev_uid}-copy.ics"
    ev_move_path = f"{cal_path}{ev_uid}-moved.ics"
    st, _, _ = dav_req(
        base_url, ev_path, "COPY", user, password,
        headers={"Destination": base_url + ev_copy_path, "Overwrite": "T"}, insecure=ins
    )
    record("CalDAV_COPY", st in (201, 204), f"status={st}")

    st, _, _ = dav_req(
        base_url, ev_copy_path, "MOVE", user, password,
        headers={"Destination": base_url + ev_move_path, "Overwrite": "T"}, insecure=ins
    )
    record("CalDAV_MOVE", st in (201, 204), f"status={st}")

    st, _, _ = dav_req(base_url, ev_move_path, "DELETE", user, password, insecure=ins)
    record("CalDAV_DELETE_event", st in (200, 204), f"status={st}")

    st, _, _ = dav_req(base_url, cal_path, "DELETE", user, password, insecure=ins)
    record("CalDAV_DELETE_calendar", st in (200, 204, 405), f"status={st}")

    # 6. CardDAV: MKCOL, PUT, GET, REPORT addressbook-query & multiget, DELETE
    ab_name = f"e2e-ab-{uuid.uuid4().hex[:8]}"
    ab_path = f"/dav/addressbooks/{user}/{ab_name}/"
    mkcol_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">'
        b"<D:set><D:prop><D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>"
        b"<D:displayname>E2E Contacts</D:displayname></D:prop></D:set></D:mkcol>"
    )
    st, _, _ = dav_req(
        base_url, ab_path, "MKCOL", user, password, body=mkcol_xml,
        headers={"Content-Type": "application/xml"}, insecure=ins
    )
    record("CardDAV_MKCOL", st == 201, f"status={st}")

    vc_uid = str(uuid.uuid4())
    vc_path = f"{ab_path}{vc_uid}.vcf"
    vc_data = (
        "BEGIN:VCARD\r\n"
        "VERSION:3.0\r\n"
        f"UID:{vc_uid}\r\n"
        "FN:Hermex E2E Contact\r\n"
        "N:Contact;Hermex;;;\r\n"
        "EMAIL:e2e-contact@hermesdns.com\r\n"
        "END:VCARD\r\n"
    ).encode("utf-8")

    st, _, _ = dav_req(
        base_url, vc_path, "PUT", user, password, body=vc_data,
        headers={"Content-Type": "text/vcard; charset=utf-8"}, insecure=ins
    )
    record("CardDAV_PUT", st in (201, 204), f"status={st}")

    st, _, body = dav_req(base_url, vc_path, "GET", user, password, insecure=ins)
    record("CardDAV_GET", st == 200 and vc_uid.encode() in body, f"status={st}")

    ab_query = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">'
        b"<D:prop><D:getetag/><C:address-data/></D:prop>"
        b'<C:filter><C:prop-filter name="FN"><C:text-match>Hermex</C:text-match></C:prop-filter></C:filter>'
        b"</C:addressbook-query>"
    )
    st, _, body = dav_req(
        base_url, ab_path, "REPORT", user, password, body=ab_query,
        headers={"Depth": "1", "Content-Type": "application/xml"}, insecure=ins
    )
    record("REPORT_addressbook_query", st == 207 and vc_uid.encode() in body, f"status={st}")

    ab_multiget = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<C:addressbook-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">'
        f"<D:prop><D:getetag/><C:address-data/></D:prop>"
        f"<D:href>{vc_path}</D:href>"
        f"</C:addressbook-multiget>"
    ).encode("utf-8")
    st, _, body = dav_req(
        base_url, ab_path, "REPORT", user, password, body=ab_multiget,
        headers={"Depth": "1", "Content-Type": "application/xml"}, insecure=ins
    )
    record("REPORT_addressbook_multiget", st == 207 and vc_uid.encode() in body, f"status={st}")

    st, _, _ = dav_req(base_url, vc_path, "DELETE", user, password, insecure=ins)
    record("CardDAV_DELETE_contact", st in (200, 204), f"status={st}")

    st, _, _ = dav_req(base_url, ab_path, "DELETE", user, password, insecure=ins)
    record("CardDAV_DELETE_addressbook", st in (200, 204, 405), f"status={st}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live CalDAV / CardDAV / WebDAV E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
