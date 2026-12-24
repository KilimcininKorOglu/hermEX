#!/usr/bin/env python3
"""Live E2E verification for CalDAV calendar-proxy and RFC 7529 RSCALE support."""
from __future__ import annotations

import argparse
import base64
import re
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any


def make_opener(insecure: bool) -> urllib.request.OpenerDirector:
    handlers: list[Any] = []
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def dav_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    user: str,
    password: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    hdrs = {"Authorization": f"Basic {token}"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode("utf-8", "replace")


def main() -> int:
    parser = argparse.ArgumentParser(description="CalDAV calendar-proxy and RFC 7529 RSCALE live E2E")
    parser.add_argument("--base-url", default="https://mail.hermesdns.com")
    parser.add_argument("--alice", default="alice@hermesdns.com")
    parser.add_argument("--alice-pass", required=True)
    parser.add_argument("--bob", default="bob@hermesdns.com")
    parser.add_argument("--bob-pass", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    op = make_opener(args.insecure)
    base = args.base_url.rstrip("/")
    alice_p = f"{base}/dav/principals/{args.alice}/"
    bob_p = f"{base}/dav/principals/{args.bob}/"
    read_grp = f"{alice_p}calendar-proxy-read/"
    write_grp = f"{alice_p}calendar-proxy-write/"
    cal_url = f"{base}/dav/calendars/{args.alice}/calendar/"
    ev_url = f"{cal_url}rscale-e2e-hebrew.ics"

    orig_read_xml = ""
    orig_write_xml = ""
    ev_created = False
    try:
        # 1. OPTIONS advertises calendar-proxy.
        code, hdrs, _ = dav_req(op, "OPTIONS", f"{base}/dav/", args.alice, args.alice_pass)
        assert code == 200 and "calendar-proxy" in hdrs.get("dav", ""), f"OPTIONS failed: {code} {hdrs}"
        print("[PASS] 1. OPTIONS advertises calendar-proxy")

        # 2. Principal resourcetype includes collection + principal; Depth:1 lists proxy groups.
        code, _, body = dav_req(op, "PROPFIND", alice_p, args.alice, args.alice_pass, headers={"Depth": "1"})
        assert code == 207 and "collection" in body and "calendar-proxy-read" in body and "calendar-proxy-write" in body, f"principal Depth:1 failed: {code} {body[:400]}"
        print("[PASS] 2. Principal Depth:1 exposes calendar-proxy-read and calendar-proxy-write")

        # Snapshot existing group members for clean restore.
        _, _, orig_read_xml = dav_req(op, "PROPFIND", read_grp, args.alice, args.alice_pass, headers={"Depth": "0"})
        _, _, orig_write_xml = dav_req(op, "PROPFIND", write_grp, args.alice, args.alice_pass, headers={"Depth": "0"})

        # 3. Non-owner cannot read or modify Alice's proxy group (403).
        code, _, _ = dav_req(op, "PROPFIND", read_grp, args.bob, args.bob_pass, headers={"Depth": "0"})
        assert code == 403, f"expected 403 for non-owner proxy PROPFIND, got {code}"
        print("[PASS] 3. Non-owner refused on proxy group (403)")

        # 4. PROPPATCH adds Bob to calendar-proxy-read; Bob discovers Alice via calendar-proxy-read-for.
        patch_bob = (
            f'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:group-member-set>'
            f'<D:href>/dav/principals/{args.bob}/</D:href>'
            f'</D:group-member-set></D:prop></D:set></D:propertyupdate>'
        ).encode("utf-8")
        code, _, body = dav_req(op, "PROPPATCH", read_grp, args.alice, args.alice_pass, body=patch_bob, headers={"Content-Type": "application/xml"})
        assert code == 207 and "200 OK" in body, f"PROPPATCH proxy-read failed: {code} {body}"

        pf_for = (
            '<D:propfind xmlns:D="DAV:" xmlns:CS="http://calendarserver.org/ns/">'
            '<D:prop><CS:calendar-proxy-read-for/></D:prop></D:propfind>'
        ).encode("utf-8")
        code, _, body = dav_req(op, "PROPFIND", bob_p, args.bob, args.bob_pass, body=pf_for, headers={"Depth": "0", "Content-Type": "application/xml"})
        assert code == 207 and f"/dav/principals/{args.alice}/" in body, f"calendar-proxy-read-for missing Alice: {code} {body}"
        print("[PASS] 4. PROPPATCH calendar-proxy-read reflected in calendar-proxy-read-for")

        # 5. expand-property returns nested displayname for calendar-proxy-read-for.
        exp_body = (
            '<D:expand-property xmlns:D="DAV:">'
            '<D:property name="calendar-proxy-read-for"><D:property name="displayname"/></D:property>'
            '</D:expand-property>'
        ).encode("utf-8")
        code, _, body = dav_req(op, "REPORT", bob_p, args.bob, args.bob_pass, body=exp_body, headers={"Content-Type": "application/xml"})
        assert code == 207 and args.alice in body, f"expand-property failed: {code} {body}"
        print("[PASS] 5. expand-property expands calendar-proxy-read-for")

        # 6. supported-rscale-set omitted from allprop, returned when explicitly requested.
        _, _, allprop_body = dav_req(op, "PROPFIND", cal_url, args.alice, args.alice_pass, headers={"Depth": "0"})
        assert "supported-rscale-set" not in allprop_body, "supported-rscale-set must not appear in allprop"
        pf_rs = (
            '<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            '<D:prop><C:supported-rscale-set/></D:prop></D:propfind>'
        ).encode("utf-8")
        code, _, rs_body = dav_req(op, "PROPFIND", cal_url, args.alice, args.alice_pass, body=pf_rs, headers={"Depth": "0", "Content-Type": "application/xml"})
        assert code == 207 and "HEBREW" in rs_body and "ISLAMIC-CIVIL" in rs_body and "PERSIAN" in rs_body, f"supported-rscale-set missing scales: {code} {rs_body}"
        print("[PASS] 6. supported-rscale-set omitted from allprop and returned explicitly")

        # 7. Unsupported RSCALE=CHINESE rejected with 403 <C:supported-rscale/>.
        chinese_ics = (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//E2E//EN\r\n"
            "BEGIN:VEVENT\r\nUID:rscale-e2e-chinese\r\nDTSTAMP:20240101T000000Z\r\n"
            "DTSTART;VALUE=DATE:20130210\r\nRRULE:RSCALE=CHINESE;FREQ=YEARLY\r\n"
            "SUMMARY:Chinese New Year\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        ).encode("utf-8")
        code, _, body = dav_req(op, "PUT", f"{cal_url}rscale-e2e-chinese.ics", args.alice, args.alice_pass, body=chinese_ics, headers={"Content-Type": "text/calendar"})
        assert code == 403 and "supported-rscale" in body, f"expected 403 supported-rscale, got {code} {body}"
        print("[PASS] 7. Unsupported RSCALE=CHINESE rejected with 403 supported-rscale")

        # 8. RFC 7529 §4.3.3 Hebrew 5L SKIP=FORWARD PUT + expand REPORT.
        hebrew_ics = (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//E2E//EN\r\n"
            "BEGIN:VEVENT\r\nUID:rscale-e2e-hebrew\r\nDTSTAMP:20140208T000000Z\r\n"
            "DTSTART;VALUE=DATE:20140208\r\nDTEND;VALUE=DATE:20140209\r\n"
            "RRULE:RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8;SKIP=FORWARD\r\n"
            "SUMMARY:Hebrew Anniversary\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        ).encode("utf-8")
        code, _, _ = dav_req(op, "PUT", ev_url, args.alice, args.alice_pass, body=hebrew_ics, headers={"Content-Type": "text/calendar"})
        assert code in (201, 204), f"Hebrew PUT failed: {code}"
        ev_created = True
        exp_cal = (
            '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            '<D:prop><C:calendar-data><C:expand start="20140101T000000Z" end="20181231T000000Z"/></C:calendar-data></D:prop>'
            f'<D:href>/dav/calendars/{args.alice}/calendar/rscale-e2e-hebrew.ics</D:href></C:calendar-multiget>'
        ).encode("utf-8")
        code, _, exp_out = dav_req(op, "REPORT", cal_url, args.alice, args.alice_pass, body=exp_cal, headers={"Content-Type": "application/xml"})
        for want_dt in ("20140208", "20150227", "20160217", "20170306", "20180223"):
            assert code == 207 and want_dt in exp_out, f"Hebrew expand missing {want_dt}: {code} {exp_out[:500]}"
        print("[PASS] 8. RFC 7529 §4.3.3 Hebrew 5L recurrence expanded identically")
        print("[PASS] 9. All CalDAV calendar-proxy and RSCALE E2E checks passed")
        return 0
    finally:
        if ev_created:
            dav_req(op, "DELETE", ev_url, args.alice, args.alice_pass)
        # Restore original proxy group sets cleanly.
        for grp_url, orig_xml in ((read_grp, orig_read_xml), (write_grp, orig_write_xml)):
            if not orig_xml:
                continue
            gms = re.search(r"<group-member-set[^>]*>(.*?)</group-member-set>", orig_xml, re.DOTALL)
            hrefs = re.findall(r"<href[^>]*>([^<]+)</href>", gms.group(1)) if gms else []
            members = "".join(f"<D:href>{h}</D:href>" for h in hrefs if "/dav/principals/" in h and "calendar-proxy-" not in h)
            restore = f'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:group-member-set>{members}</D:group-member-set></D:prop></D:set></D:propertyupdate>'.encode("utf-8")
            dav_req(op, "PROPPATCH", grp_url, args.alice, args.alice_pass, body=restore, headers={"Content-Type": "application/xml"})


if __name__ == "__main__":
    sys.exit(main())
