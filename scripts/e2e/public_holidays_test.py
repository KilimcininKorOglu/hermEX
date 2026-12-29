#!/usr/bin/env python3
"""Live E2E suite for country public holiday packs across Admin, Webmail, and CalDAV."""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any

RESULTS: list[tuple[str, bool, str]] = []

SAMPLE_ICS = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//hermEX E2E//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:e2e-custom-holiday-2026@hermex.test\r\n"
    "DTSTART;VALUE=DATE:20260707\r\n"
    "DTEND;VALUE=DATE:20260708\r\n"
    "SUMMARY:E2E Custom Holiday\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    label = "PASS" if ok else "FAIL"
    print(f"[{label}] {name}" + (f" -> {detail}" if detail else ""))


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )
    return opener, cj


def http_call(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=data, headers=dict(headers or {}), method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def basic_auth_header(user: str, password: str) -> str:
    raw = f"{user}:{password}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def resolve_user_domain_id(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    user: str,
) -> int:
    domain_name = user.split("@", 1)[1].lower()
    st, body = http_call(opener, "GET", f"{admin_url}/admin/domains")
    if st != 200:
        return 0
    raw: Any = json.loads(body)
    items = raw if isinstance(raw, list) else raw.get("domains", [])
    for item in items:
        name = str(item.get("Name") or item.get("name") or "").lower()
        dom_id = int(item.get("ID") or item.get("id") or 0)
        if name == domain_name and dom_id > 0:
            return dom_id
    return 0


def check_caldav(base_url: str, user: str, password: str, insecure: bool) -> None:
    opener, _cj = build_opener(insecure)
    hdrs = {"Authorization": basic_auth_header(user, password), "Depth": "1"}
    st_home, home_xml = http_call(opener, "PROPFIND", f"{base_url}/dav/calendars/{user}/", headers=hdrs)
    record("caldav_home_lists_tr", st_home == 207 and "holidays-tr" in home_xml.lower(), f"status={st_home}")

    st_coll, coll_ics = http_call(opener, "GET", f"{base_url}/dav/calendars/{user}/holidays-tr/", headers=hdrs)
    record(
        "caldav_get_ics",
        st_coll == 200 and "BEGIN:VCALENDAR" in coll_ics and "TRANSP:TRANSPARENT" in coll_ics,
        f"status={st_coll}",
    )

    query_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        '<D:prop><D:getetag/><C:calendar-data/></D:prop>'
        '<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        '<C:time-range start="20260401T000000Z" end="20260501T000000Z"/>'
        '</C:comp-filter></C:comp-filter></C:filter>'
        '</C:calendar-query>'
    ).encode("utf-8")
    st_q, q_body = http_call(
        opener, "REPORT", f"{base_url}/dav/calendars/{user}/holidays-tr/",
        headers={"Authorization": basic_auth_header(user, password), "Content-Type": "application/xml"},
        data=query_xml,
    )
    record("caldav_report_query_tr", st_q == 207 and "20260423" in q_body, f"status={st_q}")

    st_put, _body = http_call(
        opener, "PUT", f"{base_url}/dav/calendars/{user}/holidays-tr/evil.ics",
        headers={"Authorization": basic_auth_header(user, password), "Content-Type": "text/calendar"},
        data=SAMPLE_ICS.encode("utf-8"),
    )
    record("caldav_put_forbidden", st_put == 403, f"status={st_put}")

    st_mk, _mk_body = http_call(
        opener, "MKCALENDAR", f"{base_url}/dav/calendars/{user}/holidays-zz/",
        headers={"Authorization": basic_auth_header(user, password)},
    )
    record("caldav_mkcalendar_prefix_forbidden", st_mk == 403, f"status={st_mk}")


def check_webmail(base_url: str, user: str, password: str, insecure: bool) -> None:
    opener, cj = build_opener(insecure)
    login_body = json.dumps({"email": user, "password": password}).encode("utf-8")
    st_login, _body = http_call(
        opener, "POST", f"{base_url}/api/v1/auth/login",
        headers={"Content-Type": "application/json"}, data=login_body,
    )
    csrf = cookie_val(cj, "hermex_csrf")
    if st_login not in (200, 204):
        record("webmail_login", False, f"status={st_login}")
        return
    record("webmail_login", True, f"status={st_login}")

    st_packs, packs_body = http_call(opener, "GET", f"{base_url}/api/v1/calendar/holidays/packs")
    packs = json.loads(packs_body).get("packs", []) if st_packs == 200 else []
    tr = next((p for p in packs if p.get("code") == "TR"), {})
    record("webmail_lists_tr_default", st_packs == 200 and bool(tr.get("isDefault")) and bool(tr.get("subscribed")), f"status={st_packs}")

    hdrs = {"Content-Type": "application/json"}
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    st_off, _off_body = http_call(
        opener, "PUT", f"{base_url}/api/v1/calendar/holidays/subscriptions",
        headers=hdrs, data=json.dumps({"code": "TR", "enabled": False}).encode("utf-8"),
    )
    record("webmail_user_hide_default", st_off == 200, f"status={st_off}")

    st_on, _on_body = http_call(
        opener, "PUT", f"{base_url}/api/v1/calendar/holidays/subscriptions",
        headers=hdrs, data=json.dumps({"code": "TR", "enabled": True, "color": "#e11d48"}).encode("utf-8"),
    )
    record("webmail_user_enable_tr", st_on == 200, f"status={st_on}")

    st_evs, evs_body = http_call(
        opener, "GET", f"{base_url}/api/v1/calendar/events?start=2026-04-01T00:00:00Z&end=2026-05-01T00:00:00Z",
    )
    evs = json.loads(evs_body).get("events", []) if st_evs == 200 else []
    has_tr = any(e.get("holidayCode") == "TR" and e.get("readOnly") is True for e in evs)
    record("webmail_events_include_tr", st_evs == 200 and has_tr, f"status={st_evs} count={len(evs)}")

    st_ics, ics_body = http_call(opener, "GET", f"{base_url}/api/v1/calendar/holidays/packs/TR/ics")
    record("webmail_ics_download", st_ics == 200 and "TRANSP:TRANSPARENT" in ics_body, f"status={st_ics}")


def main() -> int:
    parser = argparse.ArgumentParser(description="E2E test for country public holiday packs")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    opener, cj = build_opener(args.insecure)
    st, _body = http_call(
        opener, "POST", f"{admin_url}/admin/login",
        headers={"Content-Type": "application/json"},
        data=json.dumps({"login": args.admin_user, "password": args.admin_password}).encode("utf-8"),
    )
    csrf = cookie_val(cj, "hermex_admin_csrf")
    if st not in (200, 204) or not csrf:
        record("admin_login", False, f"status={st}")
        return 1
    record("admin_login", True, f"status={st}")

    st_ui, ui_html = http_call(opener, "GET", f"{admin_url}/admin/ui/limits")
    record("admin_ui_panel", st_ui == 200 and 'id="holiday-packs-panel"' in ui_html, f"status={st_ui}")

    st_list, list_body = http_call(opener, "GET", f"{admin_url}/admin/holiday-packs")
    packs = json.loads(list_body).get("packs", []) if st_list == 200 else []
    record("admin_builtin_20_packs", st_list == 200 and len(packs) >= 20, f"status={st_list} count={len(packs)}")

    api_hdrs = {"Content-Type": "application/json", "X-CSRF-Token": csrf}
    custom_code = "XX-E2E"
    dom_id = resolve_user_domain_id(opener, admin_url, args.user)
    if dom_id <= 0:
        record("resolve_user_domain", False, f"user={args.user}")
        return 1

    st_orig, orig_body = http_call(opener, "GET", f"{admin_url}/admin/domains/{dom_id}/holiday-packs")
    orig_codes = [p.get("pack_code") for p in (json.loads(orig_body).get("packs", []) if st_orig == 200 else [])]
    try:
        st_imp, _imp_body = http_call(
            opener, "POST", f"{admin_url}/admin/holiday-packs/import",
            headers=api_hdrs,
            data=json.dumps({"code": custom_code, "name": "E2E Custom Pack", "ics": SAMPLE_ICS}).encode("utf-8"),
        )
        record("admin_import_custom", st_imp == 200, f"status={st_imp}")

        st_del_bi, _bi_body = http_call(opener, "DELETE", f"{admin_url}/admin/holiday-packs/TR", headers=api_hdrs)
        record("admin_refuse_delete_builtin", st_del_bi == 400, f"status={st_del_bi}")

        st_set, _set_body = http_call(
            opener, "PUT", f"{admin_url}/admin/domains/{dom_id}/holiday-packs",
            headers=api_hdrs, data=json.dumps({"codes": ["TR"]}).encode("utf-8"),
        )
        record("admin_set_domain_default", st_set == 200, f"status={st_set}")

        check_webmail(base_url, args.user, args.password, args.insecure)
        check_caldav(base_url, args.user, args.password, args.insecure)
    finally:
        http_call(
            opener, "PUT", f"{admin_url}/admin/domains/{dom_id}/holiday-packs",
            headers=api_hdrs, data=json.dumps({"codes": orig_codes}).encode("utf-8"),
        )
        http_call(opener, "DELETE", f"{admin_url}/admin/holiday-packs/{custom_code}", headers=api_hdrs)

    passed = sum(1 for _n, ok, _d in RESULTS if ok)
    print(f"SUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
