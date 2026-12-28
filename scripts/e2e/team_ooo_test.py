#!/usr/bin/env python3
"""Live E2E suite for Team OOO Overlay Board, leave approvals, and admin policy parity."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    body: bytes


@dataclass
class AdminSession:
    opener: urllib.request.OpenerDirector
    csrf: str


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


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
) -> HTTPResp:
    data: bytes | None = None
    hdrs = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=25) as resp:
            return HTTPResp(resp.status, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, err.read())


def parse_obj(resp: HTTPResp) -> dict[str, object]:
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> AdminSession:
    opener, cj = build_opener(insecure)
    resp = req_json(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    return AdminSession(opener, cookie_val(cj, "hermex_admin_csrf"))


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _cj = build_opener(insecure)
    resp = req_json(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed: HTTP {resp.status}")
    return opener


def adm_hdrs(sess: AdminSession) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def run_admin_policy_checks(adm: AdminSession, admin_url: str) -> None:
    r_get = req_json(adm.opener, "GET", f"{admin_url}/admin/team-ooo-settings")
    orig = parse_obj(r_get)
    record("admin_team_ooo_settings_get", r_get.status == 200 and "max_window_days" in orig, f"status={r_get.status}")
    if r_get.status != 200 or not orig:
        return
    try:
        next_win = 45 if orig.get("max_window_days") != 45 else 46
        r_put = req_json(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/team-ooo-settings",
            headers=adm_hdrs(adm),
            payload={"max_window_days": next_win},
        )
        updated = parse_obj(r_put)
        record(
            "admin_team_ooo_settings_roundtrip",
            r_put.status == 200 and updated.get("max_window_days") == next_win,
            f"status={r_put.status} got={updated.get('max_window_days')}",
        )
        r_bad = req_json(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/team-ooo-settings",
            headers=adm_hdrs(adm),
            payload={"max_window_days": 2},
        )
        record("admin_team_ooo_settings_reject_invalid", r_bad.status == 400, f"status={r_bad.status}")
    finally:
        patch_keys = (
            "enabled",
            "require_manager_approval",
            "auto_create_calendar_event",
            "auto_enable_oof",
            "show_working_elsewhere",
            "max_window_days",
            "max_members",
            "max_leave_days",
        )
        restore = {k: orig[k] for k in patch_keys if k in orig}
        r_res = req_json(adm.opener, "PUT", f"{admin_url}/admin/team-ooo-settings", headers=adm_hdrs(adm), payload=restore)
        res_obj = parse_obj(r_res)
        record(
            "admin_team_ooo_settings_restored",
            r_res.status == 200 and res_obj.get("max_window_days") == orig.get("max_window_days"),
            f"status={r_res.status} got={res_obj.get('max_window_days')}",
        )


def run_webmail_and_approval_checks(adm: AdminSession, admin_url: str, base_url: str, user: str, password: str, insecure: bool) -> None:
    unauth, _cj = build_opener(insecure)
    r_u = req_json(unauth, "GET", f"{base_url}/api/v1/team-ooo/sources")
    record("webmail_team_ooo_unauth_401", r_u.status == 401, f"status={r_u.status}")

    wm = webmail_login(base_url, user, password, insecure)
    r_src = req_json(wm, "GET", f"{base_url}/api/v1/team-ooo/sources")
    src_obj = parse_obj(r_src)
    record("webmail_team_ooo_sources_200", r_src.status == 200 and isinstance(src_obj.get("departments"), list), f"status={r_src.status}")

    depts = src_obj.get("departments") if isinstance(src_obj.get("departments"), list) else []
    if depts and isinstance(depts[0], dict):
        dept_id = urllib.parse.quote(str(depts[0].get("id", "")))
        r_b = req_json(wm, "GET", f"{base_url}/api/v1/team-ooo/board?sourceType=department&sourceId={dept_id}&start=2026-12-20&end=2027-01-02")
        b_obj = parse_obj(r_b)
        record("webmail_team_ooo_board_200", r_b.status == 200 and isinstance(b_obj.get("members"), list), f"status={r_b.status}")

    r_create = req_json(
        wm,
        "POST",
        f"{base_url}/api/v1/team-ooo/requests",
        payload={"leaveType": "vacation", "startDate": "2027-05-10", "endDate": "2027-05-12", "reason": "E2E leave"},
    )
    created = parse_obj(r_create)
    req_id = created.get("id")
    record("webmail_leave_create_201", r_create.status == 201 and isinstance(req_id, int), f"status={r_create.status}")
    if not isinstance(req_id, int):
        return
    try:
        r_self = req_json(wm, "POST", f"{base_url}/api/v1/team-ooo/requests/{req_id}/decide", payload={"decision": "approved"})
        record("webmail_leave_self_approve_403", r_self.status == 403, f"status={r_self.status}")

        r_app = req_json(
            adm.opener,
            "POST",
            f"{admin_url}/admin/leave-requests/{req_id}/decide",
            headers=adm_hdrs(adm),
            payload={"decision": "approved", "note": "E2E approve"},
        )
        app_obj = parse_obj(r_app)
        record(
            "admin_leave_approve_sync_cal",
            r_app.status == 200 and app_obj.get("status") == "approved" and int(app_obj.get("calendar_event_id") or 0) > 0,
            f"status={r_app.status} cal={app_obj.get('calendar_event_id')}",
        )
    finally:
        r_can = req_json(wm, "POST", f"{base_url}/api/v1/team-ooo/requests/{req_id}/cancel", payload={})
        record("webmail_leave_cancel_cleanup", r_can.status == 200, f"status={r_can.status}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Team OOO Overlay Board live E2E test")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    adm = admin_login(args.admin_url.rstrip("/"), args.admin_user, args.admin_password, args.insecure)
    run_admin_policy_checks(adm, args.admin_url.rstrip("/"))
    run_webmail_and_approval_checks(adm, args.admin_url.rstrip("/"), args.base_url.rstrip("/"), args.user, args.password, args.insecure)
    failed = [item for item in RESULTS if not item[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
