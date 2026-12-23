#!/usr/bin/env python3
"""Live E2E verification for built-in IP Defense (fail2ban) & SMTP/Auth tarpit."""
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


def verify_ban_and_allowlist(base: str, adm: AdminSess, hdrs: dict[str, str]) -> None:
    test_cidr = "203.0.113.0/24"
    probe_ip = "203.0.113.77"
    r_loop = http_json(adm.opener, "POST", f"{base}/admin/ip-defense/bans", headers=hdrs, payload={"target": "127.0.0.1"})
    record("ipdef-loopback-refused", r_loop.status == 400, f"status={r_loop.status}")

    r_ban = http_json(adm.opener, "POST", f"{base}/admin/ip-defense/bans", headers=hdrs, payload={"target": test_cidr, "ttl_seconds": 300, "reason": "e2e"})
    ban_id = parse_obj(r_ban).get("id")
    record("ipdef-ban-cidr-201", r_ban.status == 201 and isinstance(ban_id, int), f"status={r_ban.status} id={ban_id}")

    r_test1 = http_json(adm.opener, "POST", f"{base}/admin/ip-defense/test", headers=hdrs, payload={"ip": probe_ip})
    record("ipdef-dryrun-blocked", r_test1.status == 200 and parse_obj(r_test1).get("blocked") is True, f"body={r_test1.body}")

    r_allow = http_json(adm.opener, "POST", f"{base}/admin/ip-defense/allowlist", headers=hdrs, payload={"target": probe_ip, "note": "e2e"})
    allow_id = parse_obj(r_allow).get("id")
    record("ipdef-allow-201", r_allow.status == 201 and isinstance(allow_id, int), f"status={r_allow.status} id={allow_id}")

    r_test2 = http_json(adm.opener, "POST", f"{base}/admin/ip-defense/test", headers=hdrs, payload={"ip": probe_ip})
    record("ipdef-allow-overrides-ban", r_test2.status == 200 and parse_obj(r_test2).get("exempt") is True, f"body={r_test2.body}")

    if isinstance(allow_id, int):
        r_da = http_json(adm.opener, "DELETE", f"{base}/admin/ip-defense/allowlist/{allow_id}", headers=hdrs)
        record("ipdef-allow-delete-200", r_da.status == 200, f"status={r_da.status}")
    if isinstance(ban_id, int):
        r_db = http_json(adm.opener, "DELETE", f"{base}/admin/ip-defense/bans/{ban_id}", headers=hdrs)
        record("ipdef-ban-delete-200", r_db.status == 200, f"status={r_db.status}")


def run_checks(args: argparse.Namespace) -> int:
    base = args.admin_url.rstrip("/")
    anon_op, _ = make_opener(args.insecure)
    r_unauth = http_json(anon_op, "GET", f"{base}/admin/ip-defense/settings")
    record("ipdef-unauth-401", r_unauth.status == 401, f"status={r_unauth.status}")

    adm = login_admin(base, args.admin_user, args.admin_pass, args.insecure)
    hdrs = {"X-CSRF-Token": adm.csrf}
    r_ui = http_json(adm.opener, "GET", f"{base}/admin/ui/ip-defense")
    record("ipdef-ui-200", r_ui.status == 200 and "ip-defense-settings-panel" in r_ui.body, f"status={r_ui.status}")

    r_cfg = http_json(adm.opener, "GET", f"{base}/admin/ip-defense/settings")
    cfg = parse_obj(r_cfg)
    record("ipdef-settings-defaults", r_cfg.status == 200 and cfg.get("enabled") is True and cfg.get("tarpit_enabled") is True, f"cfg={cfg}")

    r_stats = http_json(adm.opener, "GET", f"{base}/admin/ip-defense/stats")
    record("ipdef-stats-200", r_stats.status == 200 and "active_bans" in r_stats.body, f"body={r_stats.body}")

    verify_ban_and_allowlist(base, adm, hdrs)

    r_events = http_json(adm.opener, "GET", f"{base}/admin/ip-defense/events?limit=10")
    record("ipdef-events-200", r_events.status == 200 and "events" in r_events.body, f"status={r_events.status}")

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--insecure", action="store_true")
    return run_checks(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
