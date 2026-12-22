#!/usr/bin/env python3
"""Live E2E verification for the Employee Offboarding Wizard."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

RESULTS: list[tuple[str, bool, str]] = []


@dataclass
class HttpResp:
    status: int
    body: str


@dataclass
class AdminSess:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPCookieProcessor(jar)]
    if insecure:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers), jar


def http_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
) -> HttpResp:
    hdrs: dict[str, str] = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=25) as resp:
            return HttpResp(resp.status, resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return HttpResp(exc.code, exc.read().decode("utf-8", errors="replace"))


def http_form(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    fields: dict[str, str],
    headers: dict[str, str] | None = None,
) -> HttpResp:
    hdrs: dict[str, str] = {"Content-Type": "application/x-www-form-urlencoded"}
    if headers:
        hdrs.update(headers)
    data = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=25) as resp:
            return HttpResp(resp.status, resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return HttpResp(exc.code, exc.read().decode("utf-8", errors="replace"))


def parse_obj(resp: HttpResp) -> dict[str, object]:
    if not resp.body:
        return {}
    try:
        obj = json.loads(resp.body)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def cookie_val(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    return ""


def login_admin(base: str, user: str, password: str, insecure: bool) -> AdminSess:
    op, jar = make_opener(insecure)
    resp = http_json(op, "POST", f"{base}/admin/login", payload={"login": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"admin login failed for {user}: {resp.status} {resp.body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError(f"missing admin csrf cookie for {user}")
    return AdminSess(op, csrf)


def find_hold_id(adm: AdminSess, base: str, target_email: str) -> int:
    resp = http_json(adm.opener, "GET", f"{base}/admin/litigation-holds")
    if resp.status != 200:
        return 0
    try:
        items = json.loads(resp.body)
    except ValueError:
        return 0
    if not isinstance(items, list):
        return 0
    for item in items:
        if isinstance(item, dict) and item.get("target_type") == "user" and str(item.get("target_label", "")).lower() == target_email.lower():
            raw_id = item.get("id")
            if isinstance(raw_id, int):
                return raw_id
    return 0


def run_checks(args: argparse.Namespace) -> int:
    base = args.admin_url.rstrip("/")
    wbase = args.webmail_url.rstrip("/")
    anon_op, _ = make_opener(args.insecure)
    r_unauth = http_json(anon_op, "POST", f"{base}/admin/users/nonexistent@hermesdns.com/offboard", payload={"dry_run": True})
    record("offboard-unauth-401", r_unauth.status == 401, f"status={r_unauth.status}")

    adm = login_admin(base, args.admin_user, args.admin_pass, args.insecure)
    hdrs = {"X-CSRF-Token": adm.csrf}
    r_ui = http_json(adm.opener, "GET", f"{base}/admin/ui/offboarding")
    record("offboard-ui-200", r_ui.status == 200 and "offboarding-panel" in r_ui.body, f"status={r_ui.status}")

    r_self = http_json(adm.opener, "POST", f"{base}/admin/users/{args.admin_user}/offboard", headers=hdrs, payload={"dry_run": True})
    record("offboard-self-400", r_self.status == 400, f"status={r_self.status}")

    tag = f"{int(time.time())}-{secrets.token_hex(3)}"
    emp = f"offb-emp-{tag}@hermesdns.com"
    emp_pw = "TempOffb!Pass123"
    mlist = f"offb-lst-{tag}@hermesdns.com"
    mgr = args.manager
    hold_id = 0
    try:
        r_cu = http_json(adm.opener, "POST", f"{base}/admin/users", headers=hdrs, payload={"email": emp, "password": emp_pw, "displayname": "Temp Offboard"})
        record("offboard-seed-user", r_cu.status == 201, f"status={r_cu.status}")
        if r_cu.status != 201:
            return 1

        wm_op, _ = make_opener(args.insecure)
        r_wm_login = http_json(wm_op, "POST", f"{wbase}/api/v1/auth/login", payload={"email": emp, "password": emp_pw})
        record("offboard-seed-webmail-login", r_wm_login.status == 200, f"status={r_wm_login.status}")

        r_ml = http_form(adm.opener, "POST", f"{base}/admin/ui/mlists", {"listname": mlist, "type": "0", "privilege": "0"}, headers=hdrs)
        record("offboard-seed-mlist", r_ml.status == 200 and mlist in r_ml.body, f"status={r_ml.status}")
        http_form(adm.opener, "PUT", f"{base}/admin/ui/mlists/{mlist}/members", {"members": f"{emp}\n{mgr}"}, headers=hdrs)
        http_form(adm.opener, "PUT", f"{base}/admin/ui/mlists/{mlist}/owner", {"owner": emp}, headers=hdrs)

        payload: dict[str, object] = {
            "manager": mgr,
            "dry_run": True,
            "oof_enabled": True,
            "oof_internal": "Account offboarded",
            "forward_to": mgr,
            "forward_type": "redirect",
            "hold_reason": f"E2E offboarding {tag}",
            "enable_archive": False,
        }
        r_dry = http_json(adm.opener, "POST", f"{base}/admin/users/{emp}/offboard", headers=hdrs, payload=payload)
        dry_obj = parse_obj(r_dry)
        record("offboard-dry-run-200", r_dry.status == 200 and dry_obj.get("dry_run") is True, f"status={r_dry.status} summary={dry_obj.get('summary')}")

        payload["dry_run"] = False
        r_exec = http_json(adm.opener, "POST", f"{base}/admin/users/{emp}/offboard", headers=hdrs, payload=payload)
        exec_obj = parse_obj(r_exec)
        summary = exec_obj.get("summary") if isinstance(exec_obj.get("summary"), dict) else {}
        record("offboard-execute-200", r_exec.status == 200 and summary.get("failed") == 0, f"status={r_exec.status} summary={summary}")

        r_user = http_json(adm.opener, "GET", f"{base}/admin/users/{emp}")
        uobj = parse_obj(r_user)
        record("offboard-user-shared-disabled", r_user.status == 200 and uobj.get("Status") == 4 and uobj.get("POP3IMAP") is False and uobj.get("Web") is False, f"status={uobj.get('Status')} web={uobj.get('Web')}")

        r_relogin = http_json(wm_op, "POST", f"{wbase}/api/v1/auth/login", payload={"email": emp, "password": emp_pw})
        record("offboard-old-password-denied", r_relogin.status in (401, 403), f"status={r_relogin.status}")

        r_mem = http_json(adm.opener, "GET", f"{base}/admin/ui/mlists/{mlist}")
        record("offboard-mlist-member-removed", r_mem.status == 200 and emp not in r_mem.body and mgr in r_mem.body, f"status={r_mem.status} has_emp={emp in r_mem.body} has_mgr={mgr in r_mem.body}")

        hold_id = find_hold_id(adm, base, emp)
        record("offboard-hold-created", hold_id > 0, f"hold_id={hold_id}")

        r_rerun = http_json(adm.opener, "POST", f"{base}/admin/users/{emp}/offboard", headers=hdrs, payload=payload)
        rr_obj = parse_obj(r_rerun)
        rr_sum = rr_obj.get("summary") if isinstance(rr_obj.get("summary"), dict) else {}
        record("offboard-idempotent-rerun", r_rerun.status == 200 and rr_sum.get("failed") == 0, f"status={r_rerun.status} summary={rr_sum}")
    finally:
        if hold_id > 0:
            r_dh = http_json(adm.opener, "DELETE", f"{base}/admin/litigation-holds/{hold_id}", headers=hdrs)
            record("offboard-cleanup-hold", r_dh.status in (200, 204, 404), f"status={r_dh.status}")
        r_dm = http_form(adm.opener, "POST", f"{base}/admin/ui/mlists/{mlist}/delete", {}, headers=hdrs)
        record("offboard-cleanup-mlist", r_dm.status in (200, 204, 303), f"status={r_dm.status}")
        r_du = http_json(adm.opener, "DELETE", f"{base}/admin/users/{emp}?deleteFiles=true", headers=hdrs)
        record("offboard-cleanup-user", r_du.status in (200, 204, 404), f"status={r_du.status}")

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--webmail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--manager", default="alice@hermesdns.com")
    parser.add_argument("--insecure", action="store_true")
    return run_checks(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
