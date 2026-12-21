#!/usr/bin/env python3
"""Live E2E verification for cross-org Free/Busy federation."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class Result:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, name: str, cond: bool, detail: str = "") -> None:
        if cond:
            self.passed += 1
            print(f"[PASS] {name}")
        else:
            self.failed += 1
            print(f"[FAIL] {name}: {detail}")


def make_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def basic_header(user: str, password: str) -> str:
    raw = f"{user}:{password}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def admin_login(opener: urllib.request.OpenerDirector, base: str, user: str, password: str) -> str:
    data = json.dumps({"login": user, "password": password}).encode("utf-8")
    code, raw = http_req(
        opener,
        "POST",
        f"{base}/admin/login",
        body=data,
        headers={"Content-Type": "application/json"},
    )
    if code not in (200, 204):
        raise RuntimeError(f"admin login failed: {code} {raw.decode('utf-8', 'replace')}")
    if raw:
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, dict) and parsed.get("csrf"):
                return str(parsed["csrf"])
        except json.JSONDecodeError:
            pass
    for handler in opener.handlers:
        if isinstance(handler, urllib.request.HTTPCookieProcessor):
            for cookie in handler.cookiejar:
                if "csrf" in cookie.name.lower():
                    return cookie.value
    return ""


def admin_json(
    opener: urllib.request.OpenerDirector,
    base: str,
    csrf_token: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers: dict[str, str] = {}
    if csrf_token and method.upper() not in ("GET", "HEAD"):
        headers["X-CSRF-Token"] = csrf_token
    if body is not None:
        headers["Content-Type"] = "application/json"
    code, raw = http_req(opener, method, f"{base}{path}", body=body, headers=headers)
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else None
    except json.JSONDecodeError:
        parsed = raw.decode("utf-8", "replace")
    return code, parsed


def webmail_login(opener: urllib.request.OpenerDirector, base: str, user: str, password: str) -> None:
    data = json.dumps({"email": user, "password": password}).encode("utf-8")
    code, raw = http_req(
        opener,
        "POST",
        f"{base}/api/v1/auth/login",
        body=data,
        headers={"Content-Type": "application/json"},
    )
    if code != 200:
        raise RuntimeError(f"webmail login failed: {code} {raw.decode('utf-8', 'replace')}")


def ews_availability(mail_base: str, user: str, password: str, target: str, start: str, end: str) -> tuple[int, str]:
    soap = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
        'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
        '<soap:Body><m:GetUserAvailabilityRequest>'
        '<t:TimeZone><t:Bias>0</t:Bias>'
        '<t:StandardTime><t:Bias>0</t:Bias><t:Time>00:00:00</t:Time><t:DayOrder>1</t:DayOrder><t:Month>1</t:Month><t:DayOfWeek>Sunday</t:DayOfWeek></t:StandardTime>'
        '<t:DaylightTime><t:Bias>0</t:Bias><t:Time>00:00:00</t:Time><t:DayOrder>1</t:DayOrder><t:Month>1</t:Month><t:DayOfWeek>Sunday</t:DayOfWeek></t:DaylightTime>'
        '</t:TimeZone>'
        f'<m:MailboxDataArray><t:MailboxData><t:Email><t:Address>{target}</t:Address></t:Email>'
        '<t:AttendeeType>Required</t:AttendeeType><t:ExcludeConflicts>false</t:ExcludeConflicts>'
        '</t:MailboxData></m:MailboxDataArray>'
        f'<t:FreeBusyViewOptions><t:TimeWindow><t:StartTime>{start}</t:StartTime><t:EndTime>{end}</t:EndTime></t:TimeWindow>'
        '<t:MergedFreeBusyIntervalInMinutes>30</t:MergedFreeBusyIntervalInMinutes>'
        '<t:RequestedView>Detailed</t:RequestedView></t:FreeBusyViewOptions>'
        '</m:GetUserAvailabilityRequest></soap:Body></soap:Envelope>'
    )
    code, raw = http_req(
        make_opener(),
        "POST",
        f"{mail_base}/EWS/Exchange.asmx",
        body=soap.encode("utf-8"),
        headers={
            "Content-Type": "text/xml; charset=utf-8",
            "Authorization": basic_header(user, password),
        },
    )
    return code, raw.decode("utf-8", "replace")


def caldav_freebusy(mail_base: str, user: str, password: str, target: str, start_z: str, end_z: str) -> tuple[int, str]:
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//hermEX//E2E//EN\r\n"
        "METHOD:REQUEST\r\n"
        "BEGIN:VFREEBUSY\r\n"
        f"DTSTAMP:{start_z}\r\n"
        f"DTSTART:{start_z}\r\n"
        f"DTEND:{end_z}\r\n"
        f"ORGANIZER:mailto:{user}\r\n"
        f"ATTENDEE:mailto:{target}\r\n"
        "UID:e2e-fed-fb-1\r\n"
        "END:VFREEBUSY\r\n"
        "END:VCALENDAR\r\n"
    )
    code, raw = http_req(
        make_opener(),
        "POST",
        f"{mail_base}/dav/calendars/{urllib.parse.quote(user)}/outbox/",
        body=ics.encode("utf-8"),
        headers={
            "Content-Type": "text/calendar; charset=utf-8",
            "Authorization": basic_header(user, password),
        },
    )
    return code, raw.decode("utf-8", "replace")


def run_suite(args: argparse.Namespace) -> int:
    res = Result()
    admin_op = make_opener()
    token = admin_login(admin_op, args.admin_url, args.admin_user, args.admin_pass)

    now = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0)
    win_start = now + dt.timedelta(days=1)
    win_end = win_start + dt.timedelta(hours=4)
    iso_s = win_start.strftime("%Y-%m-%dT%H:%M:%SZ")
    iso_e = win_end.strftime("%Y-%m-%dT%H:%M:%SZ")
    ews_s = win_start.strftime("%Y-%m-%dT%H:%M:%S")
    ews_e = win_end.strftime("%Y-%m-%dT%H:%M:%S")
    dav_s = win_start.strftime("%Y%m%dT%H%M%SZ")
    dav_e = win_end.strftime("%Y%m%dT%H%M%SZ")

    orig_code, orig_settings = admin_json(admin_op, args.admin_url, token, "GET", "/admin/federation/settings")
    res.check("admin GET federation settings", orig_code == 200 and isinstance(orig_settings, dict), f"code={orig_code}")

    created_ids: list[int] = []
    wm_alice = make_opener()
    webmail_login(wm_alice, args.mail_url, args.alice_user, args.alice_pass)

    try:
        # 1. Discovery endpoint reachable and exposes public endpoint metadata.
        d_code, d_raw = http_req(make_opener(), "GET", f"{args.mail_url}/.well-known/hermex-federation")
        d_json = json.loads(d_raw.decode("utf-8")) if d_code == 200 else {}
        res.check("discovery endpoint 200", d_code == 200 and d_json.get("endpoint") == "/ews/federation/freebusy", f"code={d_code}")

        # 2. Rotate Ed25519 key and enable federation.
        rk_code, rk_body = admin_json(admin_op, args.admin_url, token, "POST", "/admin/federation/rotate-key")
        res.check("rotate Ed25519 key", rk_code == 200 and bool(rk_body.get("has_signing_key")), f"code={rk_code}")

        set_code, _ = admin_json(
            admin_op,
            args.admin_url,
            token,
            "PUT",
            "/admin/federation/settings",
            {
                "enabled": True,
                "token_ttl_seconds": 120,
                "clock_skew_seconds": 60,
                "max_window_days": 42,
                "allow_internal": False,
            },
        )
        res.check("enable federation settings", set_code == 200, f"code={set_code}")

        # 3. Inbound endpoint rejects unauthenticated and forged JWTs.
        u_code, _ = http_req(make_opener(), "POST", f"{args.mail_url}/ews/federation/freebusy", body=b"{}", headers={"Content-Type": "application/json"})
        res.check("inbound unauth rejected", u_code in (401, 403), f"code={u_code}")
        f_code, _ = http_req(
            make_opener(),
            "POST",
            f"{args.mail_url}/ews/federation/freebusy",
            body=b"{}",
            headers={"Content-Type": "application/json", "Authorization": "Bearer aaa.bbb.ccc"},
        )
        res.check("inbound forged JWT rejected", f_code in (401, 403), f"code={f_code}")

        # 4. Baseline cross-org query denied before mutual relationships exist.
        q_url = f"{args.mail_url}/api/v1/calendar/freebusy?users={urllib.parse.quote(args.target_user)}&start={urllib.parse.quote(iso_s)}&end={urllib.parse.quote(iso_e)}"
        base_code, base_raw = http_req(wm_alice, "GET", q_url)
        base_item = json.loads(base_raw.decode("utf-8"))["freeBusy"][0] if base_code == 200 else {}
        res.check("baseline cross-org denied in webmail", base_code == 200 and base_item.get("status") == "denied", f"item={base_item}")

        # 5. Create one-sided outbound relationship only -> still denied until mutual approval.
        src_dom = args.alice_user.split("@", 1)[1]
        dst_dom = args.target_user.split("@", 1)[1]
        c1_code, c1_body = admin_json(
            admin_op,
            args.admin_url,
            token,
            "POST",
            "/admin/federation/relationships",
            {
                "name": "E2E Outbound",
                "source_domain": src_dom,
                "partner_domain": dst_dom,
                "enabled": True,
                "target_type": "local",
                "auth_mode": "hmac",
                "outbound_detail": "limited_details",
                "inbound_detail": "availability_only",
            },
        )
        res.check("create outbound relationship", c1_code == 201, f"code={c1_code} body={c1_body}")
        if c1_code == 201:
            created_ids.append(int(c1_body["id"]))

        one_code, one_raw = http_req(wm_alice, "GET", q_url)
        one_item = json.loads(one_raw.decode("utf-8"))["freeBusy"][0] if one_code == 200 else {}
        res.check("one-sided trust denied", one_code == 200 and one_item.get("status") == "denied", f"item={one_item}")

        # 6. Add reciprocal trust relationship -> mutual local federation active (ACL-gated).
        c2_code, c2_body = admin_json(
            admin_op,
            args.admin_url,
            token,
            "POST",
            "/admin/federation/relationships",
            {
                "name": "E2E Inbound",
                "source_domain": dst_dom,
                "partner_domain": src_dom,
                "enabled": True,
                "target_type": "local",
                "auth_mode": "hmac",
                "outbound_detail": "availability_only",
                "inbound_detail": "availability_only",
            },
        )
        res.check("create reciprocal relationship", c2_code == 201, f"code={c2_code} body={c2_body}")
        if c2_code == 201:
            created_ids.append(int(c2_body["id"]))

        # Verify test endpoint + logs API.
        if created_ids:
            t_code, t_body = admin_json(admin_op, args.admin_url, token, "POST", f"/admin/federation/relationships/{created_ids[0]}/test")
            res.check("relationship test endpoint 200", t_code == 200 and isinstance(t_body, dict), f"code={t_code}")

        l_code, l_body = admin_json(admin_op, args.admin_url, token, "GET", "/admin/federation/logs?limit=20")
        res.check("audit logs recorded", l_code == 200 and isinstance(l_body, list) and len(l_body) > 0, f"code={l_code}")

        # Check EWS, CalDAV, and Webmail return allowed federated availability.
        ew_code, ew_xml = ews_availability(args.mail_url, args.alice_user, args.alice_pass, args.target_user, ews_s, ews_e)
        res.check(
            "EWS GetUserAvailability federated success",
            ew_code == 200 and 'ResponseClass="Success"' in ew_xml,
            f"code={ew_code} xml={ew_xml[:300]}",
        )
        cd_code, cd_xml = caldav_freebusy(args.mail_url, args.alice_user, args.alice_pass, args.target_user, dav_s, dav_e)
        res.check(
            "CalDAV VFREEBUSY outbox federated success",
            cd_code in (200, 207) and "2.0;Success" in cd_xml,
            f"code={cd_code} xml={cd_xml[:300]}",
        )
        wm_code, wm_raw = http_req(wm_alice, "GET", q_url)
        wm_item = json.loads(wm_raw.decode("utf-8"))["freeBusy"][0] if wm_code == 200 else {}
        res.check(
            "webmail freebusy federated ok",
            wm_code == 200 and wm_item.get("status") == "ok" and wm_item.get("federated") is True,
            f"item={wm_item}",
        )
    finally:
        for rid in created_ids:
            admin_json(admin_op, args.admin_url, token, "DELETE", f"/admin/federation/relationships/{rid}")
        if isinstance(orig_settings, dict):
            admin_json(
                admin_op,
                args.admin_url,
                token,
                "PUT",
                "/admin/federation/settings",
                {
                    "enabled": bool(orig_settings.get("enabled", False)),
                    "token_ttl_seconds": int(orig_settings.get("token_ttl_seconds", 120)),
                    "clock_skew_seconds": int(orig_settings.get("clock_skew_seconds", 60)),
                    "max_window_days": int(orig_settings.get("max_window_days", 42)),
                    "allow_internal": bool(orig_settings.get("allow_internal", False)),
                },
            )

    print(f"\nSummary: {res.passed} passed, {res.failed} failed")
    return 0 if res.failed == 0 else 1


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--alice-user", default="alice@hermesdns.com")
    parser.add_argument("--alice-pass", required=True)
    parser.add_argument("--target-user", default="elif@sanalofis.com.tr")
    args = parser.parse_args()
    sys.exit(run_suite(args))


if __name__ == "__main__":
    main()
