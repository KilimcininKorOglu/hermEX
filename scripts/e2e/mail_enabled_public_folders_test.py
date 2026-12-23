#!/usr/bin/env python3
"""Live E2E verification for Mail-Enabled Public Folders."""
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
        raise RuntimeError(f"admin login failed: {resp.status} {resp.body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError("missing admin csrf cookie")
    return AdminSess(op, csrf)


def run_checks(args: argparse.Namespace) -> int:
    admin_base = args.admin_url.rstrip("/")
    webmail_base = args.webmail_url.rstrip("/")
    domain = args.domain
    anon_op, _ = make_opener(args.insecure)
    r_unauth = http_json(anon_op, "GET", f"{admin_base}/admin/public-folders/256/mail?domain={domain}")
    record("pfmail-unauth-401", r_unauth.status == 401, f"status={r_unauth.status}")

    adm = login_admin(admin_base, args.admin_user, args.admin_pass, args.insecure)
    hdrs = {"X-CSRF-Token": adm.csrf}
    r_create = http_json(adm.opener, "POST", f"{admin_base}/admin/public-folders", headers=hdrs, payload={"domain": domain, "name": "E2E-MailPF"})
    fid = parse_obj(r_create).get("id")
    record("pfmail-create-folder", r_create.status == 201 and isinstance(fid, int), f"status={r_create.status} fid={fid}")
    if not isinstance(fid, int):
        return 1

    try:
        primary = f"e2e-pf-{fid}@{domain}"
        alias = f"e2e-pf-alias-{fid}@{domain}"
        r_set = http_json(adm.opener, "PUT", f"{admin_base}/admin/public-folders/{fid}/mail", headers=hdrs, payload={
            "domain": domain,
            "primary_email": primary,
            "aliases": [alias],
            "send_as_users": [args.webmail_user] if args.webmail_user else [],
        })
        cfg = parse_obj(r_set)
        record("pfmail-set-200", r_set.status == 200 and cfg.get("require_auth") is True, f"status={r_set.status}")

        r_ui = http_json(adm.opener, "GET", f"{admin_base}/admin/ui/public-folders?domain={domain}")
        record("pfmail-ui-200", r_ui.status == 200 and primary in r_ui.body, f"status={r_ui.status}")

        if args.webmail_user and args.webmail_pass:
            wop, _ = make_opener(args.insecure)
            r_login = http_json(wop, "POST", f"{webmail_base}/api/v1/auth/login", payload={"email": args.webmail_user, "password": args.webmail_pass})
            record("pfmail-webmail-login", r_login.status == 200, f"status={r_login.status}")
            r_id = http_json(wop, "GET", f"{webmail_base}/api/v1/identities")
            record("pfmail-webmail-sendas-identity", r_id.status == 200 and primary in r_id.body, f"status={r_id.status}")
    finally:
        r_del_f = http_json(adm.opener, "DELETE", f"{admin_base}/admin/public-folders/{fid}?domain={domain}", headers=hdrs)
        record("pfmail-delete-folder-200", r_del_f.status == 200, f"status={r_del_f.status}")
        r_gone = http_json(adm.opener, "GET", f"{admin_base}/admin/public-folders/{fid}/mail?domain={domain}")
        record("pfmail-cleanup-404", r_gone.status == 404, f"status={r_gone.status}")

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--webmail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--domain", default="hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--webmail-user", default="")
    parser.add_argument("--webmail-pass", default="")
    parser.add_argument("--insecure", action="store_true")
    return run_checks(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
