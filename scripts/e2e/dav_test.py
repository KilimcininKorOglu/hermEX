#!/usr/bin/env python3
"""Comprehensive live CalDAV / CardDAV / WebDAV E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ssl
import sys
import urllib.error
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class DAVConfig:
    base_url: str
    user: str
    password: str
    insecure: bool


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _build_dav_request(
    base_url: str,
    path: str,
    method: str,
    user: str | None,
    password: str | None,
    body: bytes | None,
    headers: dict[str, str] | None,
) -> urllib.request.Request:
    req = urllib.request.Request(base_url.rstrip("/") + path, data=body, method=method)
    if user is not None and password is not None:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    return req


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
    req = _build_dav_request(base_url, path, method, user, password, body, headers)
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


def test_discovery(cfg: DAVConfig) -> None:
    st, hdrs, _ = dav_req(cfg.base_url, "/dav/", "PROPFIND", headers={"Depth": "0"}, insecure=cfg.insecure)
    record("unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    st_cal, hdrs_cal, _ = dav_req(
        cfg.base_url, "/.well-known/caldav", "PROPFIND", cfg.user, cfg.password, headers={"Depth": "0"}, insecure=cfg.insecure
    )
    record("well_known_caldav", st_cal in (301, 302, 307, 308, 207), f"status={st_cal} loc={hdrs_cal.get('location', '')}")

    st_card, hdrs_card, _ = dav_req(
        cfg.base_url, "/.well-known/carddav", "PROPFIND", cfg.user, cfg.password, headers={"Depth": "0"}, insecure=cfg.insecure
    )
    record("well_known_carddav", st_card in (301, 302, 307, 308, 207), f"status={st_card} loc={hdrs_card.get('location', '')}")

    st, hdrs, _ = dav_req(cfg.base_url, "/dav/", "OPTIONS", cfg.user, cfg.password, insecure=cfg.insecure)
    dav_hdr = hdrs.get("dav", "")
    record("OPTIONS_dav", st in (200, 204) and "calendar-access" in dav_hdr and "addressbook" in dav_hdr, f"DAV={dav_hdr}")

    st, _, body = dav_req(cfg.base_url, "/dav/", "PROPFIND", cfg.user, cfg.password, headers={"Depth": "0"}, insecure=cfg.insecure)
    record("PROPFIND_root", st == 207 and b"current-user-principal" in body, f"status={st}")

    st, _, body = dav_req(cfg.base_url, f"/dav/principals/{cfg.user}/", "PROPFIND", cfg.user, cfg.password, headers={"Depth": "0"}, insecure=cfg.insecure)
    record("PROPFIND_principal", st == 207 and b"calendar-home-set" in body, f"status={st}")

    st, _, body = dav_req(cfg.base_url, f"/dav/calendars/{cfg.user}/", "PROPFIND", cfg.user, cfg.password, headers={"Depth": "1"}, insecure=cfg.insecure)
    record("PROPFIND_calendar_home", st == 207, f"status={st} len={len(body)}")

    st, _, body = dav_req(cfg.base_url, f"/dav/addressbooks/{cfg.user}/", "PROPFIND", cfg.user, cfg.password, headers={"Depth": "1"}, insecure=cfg.insecure)
    record("PROPFIND_addressbook_home", st == 207, f"status={st} len={len(body)}")


    st_opt, hdrs_opt, _ = dav_req(
        cfg.base_url, f"/dav/calendars/{cfg.user}/", "OPTIONS", cfg.user, cfg.password, insecure=cfg.insecure
    )
    dav_hdr = hdrs_opt.get("dav", "")
    record(
        "OPTIONS_ACL_Availability_ManagedAttach",
        st_opt == 200
        and all(t in dav_hdr for t in ("access-control", "calendar-availability", "calendar-managed-attachments")),
        f"status={st_opt} dav={dav_hdr}",
    )


def test_caldav_reports(cfg: DAVConfig, cal_path: str, ev_path: str, ev_uid: str, day_start: str, day_end: str) -> None:
    cal_query = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop><D:getetag/><C:calendar-data/></D:prop>"
        f'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        f'<C:time-range start="{day_start}" end="{day_end}"/>'
        f"</C:comp-filter></C:comp-filter></C:filter>"
        f"</C:calendar-query>"
    ).encode("utf-8")
    st, _, body = dav_req(
        cfg.base_url, cal_path, "REPORT", cfg.user, cfg.password, body=cal_query,
        headers={"Depth": "1", "Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    record("REPORT_calendar_query", st == 207 and ev_uid.encode() in body, f"status={st}")

    cal_multiget = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop><D:getetag/><C:calendar-data/></D:prop>"
        f"<D:href>{ev_path}</D:href>"
        f"</C:calendar-multiget>"
    ).encode("utf-8")
    st, _, body = dav_req(
        cfg.base_url, cal_path, "REPORT", cfg.user, cfg.password, body=cal_multiget,
        headers={"Depth": "1", "Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    record("REPORT_calendar_multiget", st == 207 and ev_uid.encode() in body, f"status={st}")

    sync_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:sync-collection xmlns:D="DAV:">'
        b"<D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
        b"</D:sync-collection>"
    )
    st, _, body = dav_req(
        cfg.base_url, cal_path, "REPORT", cfg.user, cfg.password, body=sync_xml,
        headers={"Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    record("REPORT_sync_collection", st == 207 and b"sync-token" in body, f"status={st}")

    fb_xml = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f'<C:time-range start="{day_start}" end="{day_end}"/>'
        f"</C:free-busy-query>"
    ).encode("utf-8")
    st, _, body = dav_req(
        cfg.base_url, cal_path, "REPORT", cfg.user, cfg.password, body=fb_xml,
        headers={"Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    record("REPORT_free_busy_query", st == 200 and b"VFREEBUSY" in body, f"status={st}")


def test_caldav(cfg: DAVConfig) -> None:
    now = datetime.now(timezone.utc)
    dt_stamp = now.strftime("%Y%m%dT%H%M%SZ")
    dt_start = (now + timedelta(hours=1)).strftime("%Y%m%dT%H%M%SZ")
    dt_end = (now + timedelta(hours=2)).strftime("%Y%m%dT%H%M%SZ")
    day_start = (now - timedelta(days=1)).strftime("%Y%m%dT000000Z")
    day_end = (now + timedelta(days=2)).strftime("%Y%m%dT000000Z")

    cal_name = f"e2e-cal-{uuid.uuid4().hex[:8]}"
    cal_path = f"/dav/calendars/{cfg.user}/{cal_name}/"
    st, _, _ = dav_req(cfg.base_url, cal_path, "MKCALENDAR", cfg.user, cfg.password, insecure=cfg.insecure)
    record("MKCALENDAR", st == 201, f"status={st}")

    proppatch_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
        b"<D:displayname>E2E Test Calendar</D:displayname>"
        b"</D:prop></D:set></D:propertyupdate>"
    )
    st, _, _ = dav_req(
        cfg.base_url, cal_path, "PROPPATCH", cfg.user, cfg.password, body=proppatch_xml,
        headers={"Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    record("PROPPATCH_calendar", st == 207, f"status={st}")

    ev_uid = str(uuid.uuid4())
    ev_path = f"{cal_path}{ev_uid}.ics"
    ev_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//E2E//EN\r\nBEGIN:VEVENT\r\n"
        f"UID:{ev_uid}\r\nDTSTAMP:{dt_stamp}\r\nDTSTART:{dt_start}\r\nDTEND:{dt_end}\r\n"
        "SUMMARY:hermEX E2E Event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode("utf-8")

    st, hdrs, _ = dav_req(
        cfg.base_url, ev_path, "PUT", cfg.user, cfg.password, body=ev_ics,
        headers={"Content-Type": "text/calendar; charset=utf-8", "If-None-Match": "*"}, insecure=cfg.insecure,
    )
    etag = hdrs.get("etag", "")
    record("CalDAV_PUT_create", st in (201, 204), f"status={st} etag={etag}")

    st, _, body = dav_req(cfg.base_url, ev_path, "GET", cfg.user, cfg.password, insecure=cfg.insecure)
    record("CalDAV_GET", st == 200 and ev_uid.encode() in body, f"status={st}")

    st, _, _ = dav_req(cfg.base_url, ev_path, "HEAD", cfg.user, cfg.password, insecure=cfg.insecure)
    record("CalDAV_HEAD", st == 200, f"status={st}")

    test_caldav_reports(cfg, cal_path, ev_path, ev_uid, day_start, day_end)

    if etag:
        ev_upd = ev_ics.replace(b"hermEX E2E Event", b"hermEX E2E Event Updated")
        st, _, _ = dav_req(
            cfg.base_url, ev_path, "PUT", cfg.user, cfg.password, body=ev_upd,
            headers={"Content-Type": "text/calendar; charset=utf-8", "If-Match": etag}, insecure=cfg.insecure,
        )
        record("CalDAV_PUT_IfMatch_update", st in (200, 204), f"status={st}")

    outbox_fb = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//E2E//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\n"
        f"UID:{uuid.uuid4()}\r\nDTSTAMP:{dt_stamp}\r\nDTSTART:{dt_start}\r\nDTEND:{dt_end}\r\n"
        f"ORGANIZER:mailto:{cfg.user}\r\nATTENDEE:mailto:{cfg.user}\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    ).encode("utf-8")
    st, _, _ = dav_req(
        cfg.base_url, f"/dav/calendars/{cfg.user}/outbox/", "POST", cfg.user, cfg.password, body=outbox_fb,
        headers={"Content-Type": "text/calendar; charset=utf-8"}, insecure=cfg.insecure,
    )
    record("CalDAV_Outbox_POST_freebusy", st in (200, 204), f"status={st}")

    ev_copy_path = f"{cal_path}{ev_uid}-copy.ics"
    ev_move_path = f"{cal_path}{ev_uid}-moved.ics"
    st, _, _ = dav_req(
        cfg.base_url, ev_path, "COPY", cfg.user, cfg.password,
        headers={"Destination": cfg.base_url + ev_copy_path, "Overwrite": "T"}, insecure=cfg.insecure,
    )
    record("CalDAV_COPY", st in (201, 204), f"status={st}")

    # RFC 3744 WebDAV ACL grant and cleanup
    acl_grant = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:authenticated/></D:principal>'
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
    )
    st_acl, _, _ = dav_req(
        cfg.base_url, cal_path, "ACL", cfg.user, cfg.password, body=acl_grant,
        headers={"Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    pf_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>'
    )
    st_pf, _, acl_body = dav_req(
        cfg.base_url, cal_path, "PROPFIND", cfg.user, cfg.password, body=pf_acl,
        headers={"Depth": "0", "Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    record("WebDAV_ACL_write_and_read", st_acl == 200 and st_pf == 207 and b"authenticated" in acl_body, f"acl={st_acl} pf={st_pf}")
    dav_req(
        cfg.base_url, cal_path, "ACL", cfg.user, cfg.password,
        body=b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:"/>',
        headers={"Content-Type": "application/xml"}, insecure=cfg.insecure,
    )

    # RFC 8607 Managed Attachments add / get / update / remove
    st_add, add_hdrs, _ = dav_req(
        cfg.base_url, ev_path + "?action=attachment-add&filename=e2e-agenda.pdf", "POST",
        cfg.user, cfg.password, body=b"%PDF-1.4\n%e2e\n",
        headers={"Content-Type": "application/pdf"}, insecure=cfg.insecure,
    )
    mid = add_hdrs.get("cal-managed-id", "")
    loc = add_hdrs.get("content-location", "")
    st_dl, dl_hdrs, dl_body = (0, {}, b"")
    if loc:
        st_dl, dl_hdrs, dl_body = dav_req(cfg.base_url, loc, "GET", cfg.user, cfg.password, insecure=cfg.insecure)
    record(
        "ManagedAttach_add_and_get",
        st_add == 201 and bool(mid) and st_dl == 200 and dl_hdrs.get("x-content-type-options") == "nosniff" and b"%e2e" in dl_body,
        f"add={st_add} mid={mid} dl={st_dl}",
    )
    if mid:
        st_upd, upd_hdrs, _ = dav_req(
            cfg.base_url, f"{ev_path}?action=attachment-update&managed-id={mid}&filename=e2e-v2.pdf", "POST",
            cfg.user, cfg.password, body=b"%PDF-1.4\n%v2\n",
            headers={"Content-Type": "application/pdf"}, insecure=cfg.insecure,
        )
        new_mid = upd_hdrs.get("cal-managed-id", "")
        rm_mid = new_mid or mid
        st_rm, _, _ = dav_req(
            cfg.base_url, f"{ev_path}?action=attachment-remove&managed-id={rm_mid}", "POST",
            cfg.user, cfg.password, insecure=cfg.insecure,
        )
        new_loc = upd_hdrs.get("content-location", loc)
        st_gone, _, _ = dav_req(cfg.base_url, new_loc, "GET", cfg.user, cfg.password, insecure=cfg.insecure)
        record(
            "ManagedAttach_update_remove",
            st_upd in (200, 204) and bool(new_mid) and new_mid != mid and st_rm in (200, 204) and st_gone == 404,
            f"upd={st_upd} rotated={bool(new_mid and new_mid != mid)} rm={st_rm} gone={st_gone}",
        )

    # RFC 7953 calendar-availability PROPPATCH / PROPFIND on home set, then restore
    home_path = f"/dav/calendars/{cfg.user}/"
    avail_pf = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-availability/></D:prop></D:propfind>'
    )
    avail_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//E2E//EN\r\n"
        "BEGIN:VAVAILABILITY\r\nUID:e2e-avail\r\nDTSTAMP:20260101T000000Z\r\n"
        "BEGIN:AVAILABLE\r\nUID:e2e-avail-1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T090000\r\nDTEND:20260101T170000\r\nEND:AVAILABLE\r\n"
        "END:VAVAILABILITY\r\nEND:VCALENDAR"
    )
    avail_patch = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop>'
        f"<C:calendar-availability>{avail_ics}</C:calendar-availability>"
        f"</D:prop></D:set></D:propertyupdate>"
    ).encode("utf-8")
    st_ap, _, _ = dav_req(
        cfg.base_url, home_path, "PROPPATCH", cfg.user, cfg.password, body=avail_patch,
        headers={"Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    st_af, _, abody = dav_req(
        cfg.base_url, home_path, "PROPFIND", cfg.user, cfg.password, body=avail_pf,
        headers={"Depth": "0", "Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    record("CalDAV_calendar_availability", st_ap == 207 and st_af == 207 and b"VAVAILABILITY" in abody, f"patch={st_ap} pf={st_af}")
    dav_req(
        cfg.base_url, home_path, "PROPPATCH", cfg.user, cfg.password,
        body=b'<?xml version="1.0" encoding="utf-8"?><D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:remove><D:prop><C:calendar-availability/></D:prop></D:remove></D:propertyupdate>',
        headers={"Content-Type": "application/xml"}, insecure=cfg.insecure,
    )

    st, _, _ = dav_req(
        cfg.base_url, ev_copy_path, "MOVE", cfg.user, cfg.password,
        headers={"Destination": cfg.base_url + ev_move_path, "Overwrite": "T"}, insecure=cfg.insecure,
    )
    record("CalDAV_MOVE", st in (201, 204), f"status={st}")

    st1, _, _ = dav_req(cfg.base_url, ev_move_path, "DELETE", cfg.user, cfg.password, insecure=cfg.insecure)
    st2, _, _ = dav_req(cfg.base_url, ev_path, "DELETE", cfg.user, cfg.password, insecure=cfg.insecure)
    record("CalDAV_DELETE_events", st1 in (200, 204) and st2 in (200, 204), f"moved={st1} orig={st2}")

    st, _, _ = dav_req(cfg.base_url, cal_path, "DELETE", cfg.user, cfg.password, insecure=cfg.insecure)
    record("CalDAV_DELETE_collection_405", st == 405, f"status={st}")


def test_carddav(cfg: DAVConfig) -> None:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "localhost"
    ab_name = f"e2e-ab-{uuid.uuid4().hex[:8]}"
    ab_path = f"/dav/addressbooks/{cfg.user}/{ab_name}/"
    mkcol_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">'
        b"<D:set><D:prop><D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>"
        b"<D:displayname>E2E Contacts</D:displayname></D:prop></D:set></D:mkcol>"
    )
    st, _, _ = dav_req(
        cfg.base_url, ab_path, "MKCOL", cfg.user, cfg.password, body=mkcol_xml,
        headers={"Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    record("CardDAV_MKCOL", st == 201, f"status={st}")

    vc_uid = str(uuid.uuid4())
    vc_path = f"{ab_path}{vc_uid}.vcf"
    vc_data = (
        f"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{vc_uid}\r\nFN:Hermex E2E Contact\r\n"
        f"N:Contact;Hermex;;;\r\nEMAIL:e2e-contact@{domain}\r\nEND:VCARD\r\n"
    ).encode("utf-8")

    st, _, _ = dav_req(
        cfg.base_url, vc_path, "PUT", cfg.user, cfg.password, body=vc_data,
        headers={"Content-Type": "text/vcard; charset=utf-8"}, insecure=cfg.insecure,
    )
    record("CardDAV_PUT", st in (201, 204), f"status={st}")

    st, _, body = dav_req(cfg.base_url, vc_path, "GET", cfg.user, cfg.password, insecure=cfg.insecure)
    record("CardDAV_GET", st == 200 and vc_uid.encode() in body, f"status={st}")

    ab_query = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">'
        b"<D:prop><D:getetag/><C:address-data/></D:prop>"
        b'<C:filter><C:prop-filter name="FN"><C:text-match>Hermex</C:text-match></C:prop-filter></C:filter>'
        b"</C:addressbook-query>"
    )
    st, _, body = dav_req(
        cfg.base_url, ab_path, "REPORT", cfg.user, cfg.password, body=ab_query,
        headers={"Depth": "1", "Content-Type": "application/xml"}, insecure=cfg.insecure,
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
        cfg.base_url, ab_path, "REPORT", cfg.user, cfg.password, body=ab_multiget,
        headers={"Depth": "1", "Content-Type": "application/xml"}, insecure=cfg.insecure,
    )
    record("REPORT_addressbook_multiget", st == 207 and vc_uid.encode() in body, f"status={st}")

    st, _, _ = dav_req(cfg.base_url, vc_path, "DELETE", cfg.user, cfg.password, insecure=cfg.insecure)
    record("CardDAV_DELETE_contact", st in (200, 204), f"status={st}")

    st, _, _ = dav_req(cfg.base_url, ab_path, "DELETE", cfg.user, cfg.password, insecure=cfg.insecure)
    record("CardDAV_DELETE_collection_405", st == 405, f"status={st}")


def run_tests(args: argparse.Namespace) -> int:
    cfg = DAVConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        insecure=args.insecure,
    )
    test_discovery(cfg)
    test_caldav(cfg)
    test_carddav(cfg)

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
