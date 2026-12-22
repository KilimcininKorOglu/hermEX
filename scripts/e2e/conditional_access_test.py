#!/usr/bin/env python3
"""Live E2E verification for Conditional Access policies across protocols."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import time
import urllib.error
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


def http_json(opener: urllib.request.OpenerDirector, method: str, url: str, headers: dict[str, str] | None = None, payload: object | None = None) -> HttpResp:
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


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--mail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--dom-admin-user", default="admin@sanalofis.com.tr")
    parser.add_argument("--dom-admin-pass", default="")
    parser.add_argument("--domain-id", type=int, default=1)
    parser.add_argument("--test-user", default="alice@hermesdns.com")
    parser.add_argument("--test-pass", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    mail_url = args.mail_url.rstrip("/")
    sys_adm = login_admin(admin_url, args.admin_user, args.admin_pass, args.insecure)
    raw_op, _jar = make_opener(args.insecure)

    unauth = http_json(raw_op, "GET", f"{admin_url}/admin/conditional-access")
    record("ca-admin-unauth-denied", unauth.status == 401, f"status={unauth.status}")

    ui = http_json(sys_adm.opener, "GET", f"{admin_url}/admin/ui/conditional-access", headers={"Accept": "text/html"})
    record("ca-admin-ui-renders", ui.status == 200 and "/admin/ui/conditional-access/policies" in ui.body, f"status={ui.status}")

    if args.dom_admin_pass:
        dom_adm = login_admin(admin_url, args.dom_admin_user, args.dom_admin_pass, args.insecure)
        bad = http_json(
            dom_adm.opener,
            "POST",
            f"{admin_url}/admin/conditional-access",
            headers={"X-CSRF-Token": dom_adm.csrf},
            payload={"name": "cross-dom", "scope_type": "domain", "scope_id": args.domain_id, "enabled": True},
        )
        record("ca-cross-domain-denied", bad.status == 403, f"status={bad.status}")

    # Create a scoped policy blocking only alice's webmail login from non-TEST-NET IP (leaves admin/mail protocols untouched).
    created = http_json(
        sys_adm.opener,
        "POST",
        f"{admin_url}/admin/conditional-access",
        headers={"X-CSRF-Token": sys_adm.csrf},
        payload={
            "name": f"e2e-ca-{int(time.time())}",
            "scope_type": "domain",
            "scope_id": args.domain_id,
            "enabled": True,
            "protocols": ["webmail"],
            "allowed_cidrs": ["192.0.2.0/24"],
            "block_basic_protocols": ["imap"],
        },
    )
    cobj = parse_obj(created)
    pid = int(cobj["id"]) if isinstance(cobj.get("id"), (int, float)) else 0
    record("ca-policy-create", created.status == 201 and pid > 0, f"status={created.status} id={pid}")
    if pid <= 0:
        return 1

    try:
        ev = http_json(
            sys_adm.opener,
            "POST",
            f"{admin_url}/admin/conditional-access/evaluate",
            headers={"X-CSRF-Token": sys_adm.csrf},
            payload={"user": args.test_user, "protocol": "webmail", "auth_method": "password", "client_ip": "198.51.100.10"},
        )
        eobj = parse_obj(ev)
        record("ca-eval-dry-run-deny", ev.status == 200 and eobj.get("allowed") is False and eobj.get("reason") == "ip_not_allowed", f"status={ev.status} body={ev.body}")

        # Real live webmail login must be denied with 403.
        wm_op, _wjar = make_opener(args.insecure)
        blocked = http_json(wm_op, "POST", f"{mail_url}/api/v1/auth/login", payload={"email": args.test_user, "password": args.test_pass})
        record("ca-live-webmail-blocked", blocked.status == 403 and "ip_not_allowed" in blocked.body, f"status={blocked.status} body={blocked.body}")

        # Disable policy -> live webmail login succeeds immediately without restart.
        tog = http_json(sys_adm.opener, "POST", f"{admin_url}/admin/conditional-access/{pid}/toggle", headers={"X-CSRF-Token": sys_adm.csrf}, payload={"enabled": False})
        record("ca-policy-toggle-off", tog.status == 200, f"status={tog.status}")

        wm_op2, _wjar2 = make_opener(args.insecure)
        ok_login = http_json(wm_op2, "POST", f"{mail_url}/api/v1/auth/login", payload={"email": args.test_user, "password": args.test_pass})
        record("ca-live-webmail-restored", ok_login.status == 200, f"status={ok_login.status}")
        http_json(wm_op2, "POST", f"{mail_url}/api/v1/auth/logout", payload={})
    finally:
        deleted = http_json(sys_adm.opener, "DELETE", f"{admin_url}/admin/conditional-access/{pid}", headers={"X-CSRF-Token": sys_adm.csrf})
        record("ca-policy-cleanup-delete", deleted.status == 204, f"status={deleted.status}")

    failed = sum(1 for _n, ok, _d in RESULTS if not ok)
    print(f"\nSUMMARY: {len(RESULTS) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
