#!/usr/bin/env python3
"""Live E2E verification for the Self-Service Security Center and Login History."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

RESULTS: list[tuple[str, bool, str]] = []


@dataclass
class HttpResp:
    status: int
    body: str
    headers: dict[str, str]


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
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResp(resp.status, resp.read().decode("utf-8", errors="replace"), resp_hdrs)
    except urllib.error.HTTPError as exc:
        resp_hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return HttpResp(exc.code, exc.read().decode("utf-8", errors="replace"), resp_hdrs)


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


def login_webmail(base: str, email: str, password: str, ua: str, insecure: bool) -> urllib.request.OpenerDirector:
    op, _jar = make_opener(insecure)
    resp = http_json(op, "POST", f"{base}/api/v1/auth/login", headers={"User-Agent": ua}, payload={"email": email, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed for {email}: {resp.status} {resp.body}")
    return op


def verify_admin_surface(admin_url: str, raw_op: urllib.request.OpenerDirector, sys_adm: AdminSess, dom_adm: AdminSess | None) -> dict[str, object]:
    unauth = http_json(raw_op, "GET", f"{admin_url}/admin/security-center/settings")
    record("admin-unauth-denied", unauth.status == 401, f"status={unauth.status}")

    cur = http_json(sys_adm.opener, "GET", f"{admin_url}/admin/security-center/settings", headers={"X-CSRF-Token": sys_adm.csrf})
    orig = parse_obj(cur)
    record("admin-settings-read", cur.status == 200 and orig.get("enabled") is True, f"status={cur.status}")

    if dom_adm is not None:
        dg = http_json(dom_adm.opener, "GET", f"{admin_url}/admin/security-center/settings", headers={"X-CSRF-Token": dom_adm.csrf})
        record("admin-domain-admin-denied", dg.status == 403, f"status={dg.status}")

    ui = http_json(sys_adm.opener, "GET", f"{admin_url}/admin/ui/security-center", headers={"Accept": "text/html"})
    record("admin-ui-renders", ui.status == 200 and "/admin/ui/security-center/settings" in ui.body, f"status={ui.status}")

    hist = http_json(sys_adm.opener, "GET", f"{admin_url}/admin/security-center/login-history?limit=10", headers={"X-CSRF-Token": sys_adm.csrf})
    record("admin-login-history-read", hist.status == 200 and "events" in hist.body, f"status={hist.status}")

    sw = http_json(sys_adm.opener, "POST", f"{admin_url}/admin/security-center/sweep", headers={"X-CSRF-Token": sys_adm.csrf}, payload={})
    record("admin-sweep", sw.status == 200 and "notified" in sw.body, f"status={sw.status}")
    return orig


def verify_webmail_surface(mail_url: str, raw_op: urllib.request.OpenerDirector, alice_email: str, alice_pass: str, insecure: bool) -> None:
    unauth = http_json(raw_op, "GET", f"{mail_url}/api/v1/account/security")
    record("webmail-unauth-denied", unauth.status == 401, f"status={unauth.status}")

    op1 = login_webmail(mail_url, alice_email, alice_pass, "Mozilla/5.0 Chrome/130 Mac OS X", insecure)
    op2 = login_webmail(mail_url, alice_email, alice_pass, "Mozilla/5.0 Firefox/131 Linux", insecure)

    sec = http_json(op2, "GET", f"{mail_url}/api/v1/account/security")
    sobj = parse_obj(sec)
    counts = sobj.get("counts")
    wm_count = int(counts["webmail_sessions"]) if isinstance(counts, dict) and isinstance(counts.get("webmail_sessions"), (int, float)) else 0
    record(
        "webmail-security-read",
        sec.status == 200 and "login_history" in sobj and wm_count >= 2,
        f"status={sec.status} webmail_sessions={wm_count}",
    )

    pref_off = http_json(op2, "PUT", f"{mail_url}/api/v1/account/security/prefs", payload={"email_alerts": False})
    pref_on = http_json(op2, "PUT", f"{mail_url}/api/v1/account/security/prefs", payload={"email_alerts": True})
    record("webmail-prefs-toggle", pref_off.status == 200 and pref_on.status == 200, f"off={pref_off.status} on={pref_on.status}")

    hist = http_json(op2, "GET", f"{mail_url}/api/v1/account/login-history?protocol=webmail&limit=5")
    record("webmail-login-history-filtered", hist.status == 200 and "webmail" in hist.body, f"status={hist.status}")

    dis = http_json(op2, "POST", f"{mail_url}/api/v1/account/security/alerts/dismiss", payload={"id": 0})
    record("webmail-dismiss-alerts", dis.status == 200, f"status={dis.status}")

    rev = http_json(op2, "POST", f"{mail_url}/api/v1/account/security/revoke-all", payload={"keep_current": True})
    rev_obj = parse_obj(rev)
    record("webmail-revoke-all-keep-current", rev.status == 200 and rev_obj.get("ok") is True, f"status={rev.status}")

    other_check = http_json(op1, "GET", f"{mail_url}/api/v1/account/security")
    record("webmail-other-session-revoked", other_check.status == 401, f"status={other_check.status}")

    cur_check = http_json(op2, "GET", f"{mail_url}/api/v1/account/security")
    record("webmail-current-session-alive", cur_check.status == 200, f"status={cur_check.status}")

    http_json(op2, "POST", f"{mail_url}/api/v1/auth/logout", payload={})


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--mail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--dom-admin-user", default="admin@sanalofis.com.tr")
    parser.add_argument("--dom-admin-pass", default="")
    parser.add_argument("--alice-email", default="alice@hermesdns.com")
    parser.add_argument("--alice-pass", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    mail_url = args.mail_url.rstrip("/")
    sys_adm = login_admin(admin_url, args.admin_user, args.admin_pass, args.insecure)
    dom_adm = login_admin(admin_url, args.dom_admin_user, args.dom_admin_pass, args.insecure) if args.dom_admin_pass else None
    raw_op, _jar = make_opener(args.insecure)

    verify_admin_surface(admin_url, raw_op, sys_adm, dom_adm)
    verify_webmail_surface(mail_url, raw_op, args.alice_email, args.alice_pass, args.insecure)

    failed = sum(1 for _n, ok, _d in RESULTS if not ok)
    passed = len(RESULTS) - failed
    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
