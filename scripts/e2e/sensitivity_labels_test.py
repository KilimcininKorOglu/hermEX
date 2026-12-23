#!/usr/bin/env python3
"""Live E2E verification for Enterprise Sensitivity Labels."""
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
BUILTIN_PUBLIC = "11111111-1111-4111-8111-000000000001"


@dataclass
class HttpResp:
    status: int
    body: str


@dataclass
class Session:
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


def login_admin(base: str, user: str, password: str, insecure: bool) -> Session:
    op, jar = make_opener(insecure)
    resp = http_json(op, "POST", f"{base}/admin/login", payload={"login": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"admin login failed: {resp.status} {resp.body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError("missing admin csrf cookie")
    return Session(op, csrf)


def verify_admin_crud(base: str, adm: Session) -> None:
    hdrs = {"X-CSRF-Token": adm.csrf}
    r_list = http_json(adm.opener, "GET", f"{base}/admin/sensitivity-labels")
    labels = parse_obj(r_list).get("labels")
    label_list = labels if isinstance(labels, list) else []
    record("sens-list-builtins", r_list.status == 200 and len(label_list) >= 4, f"count={len(label_list)}")

    builtin_id = None
    for item in label_list:
        if isinstance(item, dict) and item.get("label_uuid") == BUILTIN_PUBLIC:
            builtin_id = item.get("id")
            break
    if isinstance(builtin_id, int):
        r_del_b = http_json(adm.opener, "DELETE", f"{base}/admin/sensitivity-labels/{builtin_id}", headers=hdrs)
        record("sens-builtin-delete-409", r_del_b.status == 409, f"status={r_del_b.status}")

    r_create = http_json(adm.opener, "POST", f"{base}/admin/sensitivity-labels", headers=hdrs, payload={
        "name": "E2E Restricted",
        "level": 4,
        "color": "#7c3aed",
        "mapi_sensitivity": 3,
        "auto_encrypt_mode": "preferred",
        "external_policy": "warn",
        "enabled": False,
    })
    created = parse_obj(r_create)
    cid = created.get("id")
    record("sens-create-disabled-201", r_create.status == 201 and created.get("enabled") is False, f"status={r_create.status} id={cid}")

    if isinstance(cid, int):
        r_upd = http_json(adm.opener, "PUT", f"{base}/admin/sensitivity-labels/{cid}", headers=hdrs, payload={"enabled": True, "level": 5})
        record("sens-update-200", r_upd.status == 200 and parse_obj(r_upd).get("enabled") is True, f"status={r_upd.status}")
        r_del = http_json(adm.opener, "DELETE", f"{base}/admin/sensitivity-labels/{cid}", headers=hdrs)
        record("sens-delete-200", r_del.status == 200, f"status={r_del.status}")


def verify_webmail(webmail_url: str, user: str, password: str, insecure: bool) -> None:
    op, _ = make_opener(insecure)
    r_login = http_json(op, "POST", f"{webmail_url}/api/v1/auth/login", payload={"email": user, "password": password})
    record("sens-webmail-login", r_login.status == 200, f"status={r_login.status}")
    r_sens = http_json(op, "GET", f"{webmail_url}/api/v1/sensitivity-labels")
    obj = parse_obj(r_sens)
    labels = obj.get("labels")
    count = len(labels) if isinstance(labels, list) else 0
    record("sens-webmail-list", r_sens.status == 200 and obj.get("enabled") is True and count >= 4, f"status={r_sens.status} count={count}")


def run_checks(args: argparse.Namespace) -> int:
    admin_base = args.admin_url.rstrip("/")
    webmail_base = args.webmail_url.rstrip("/")
    anon_op, _ = make_opener(args.insecure)
    r_unauth = http_json(anon_op, "GET", f"{admin_base}/admin/sensitivity-labels/settings")
    record("sens-unauth-401", r_unauth.status == 401, f"status={r_unauth.status}")

    adm = login_admin(admin_base, args.admin_user, args.admin_pass, args.insecure)
    r_ui = http_json(adm.opener, "GET", f"{admin_base}/admin/ui/sensitivity-labels")
    record("sens-ui-200", r_ui.status == 200 and "sensitivity-settings-panel" in r_ui.body, f"status={r_ui.status}")
    verify_admin_crud(admin_base, adm)
    if args.webmail_user and args.webmail_pass:
        verify_webmail(webmail_base, args.webmail_user, args.webmail_pass, args.insecure)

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
    parser.add_argument("--webmail-user", default="")
    parser.add_argument("--webmail-pass", default="")
    parser.add_argument("--insecure", action="store_true")
    return run_checks(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
