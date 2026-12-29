#!/usr/bin/env python3
"""Live E2E suite for system diagnostics (GET /admin/doctor and UI HTMX panel)."""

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


def req_raw(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: bytes | None = None,
) -> HTTPResp:
    req = urllib.request.Request(url, data=payload, headers=dict(headers or {}), method=method)
    try:
        with opener.open(req, timeout=30) as resp:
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
    data = json.dumps({"login": user, "password": password}).encode("utf-8")
    resp = req_raw(opener, "POST", f"{admin_url}/admin/login", {"Content-Type": "application/json"}, data)
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    return AdminSession(opener, cookie_val(cj, "hermex_admin_csrf"))


def check_names_of(rep: dict[str, object]) -> set[str]:
    checks = rep.get("checks")
    if not isinstance(checks, list):
        return set()
    return {str(c.get("name")) for c in checks if isinstance(c, dict) and "name" in c}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-url", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--domain", default="hermesdns.com")
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    unauth, _cj = build_opener(args.insecure)
    r_unauth = req_raw(unauth, "GET", f"{args.admin_url}/admin/doctor")
    record("admin_doctor_unauth_401", r_unauth.status == 401, f"status={r_unauth.status}")

    adm = admin_login(args.admin_url, args.user, args.password, args.insecure)
    r_bad = req_raw(adm.opener, "GET", f"{args.admin_url}/admin/doctor?timeout=abc")
    record("admin_doctor_invalid_timeout_400", r_bad.status == 400, f"status={r_bad.status}")

    qs = urllib.parse.urlencode({"skip_dns": "1", "skip_ntp": "1", "timeout": "5"})
    r_json = req_raw(adm.opener, "GET", f"{args.admin_url}/admin/doctor?{qs}")
    rep = parse_obj(r_json)
    names = check_names_of(rep)
    required = {"config.permissions", "mariadb.ping", "mariadb.schema", "mariadb.locks", "clamav.ping", "ntp.offset"}
    record(
        "admin_doctor_json_checks",
        r_json.status == 200 and isinstance(rep.get("summary"), dict) and required.issubset(names),
        f"status={r_json.status} missing={sorted(required - names)}",
    )

    qs_dns = urllib.parse.urlencode({"domain": args.domain, "skip_ntp": "1", "timeout": "5"})
    r_dns = req_raw(adm.opener, "GET", f"{args.admin_url}/admin/doctor?{qs_dns}")
    dns_names = check_names_of(parse_obj(r_dns))
    has_dom = any(n.startswith(f"dns:{args.domain}:") for n in dns_names)
    record("admin_doctor_domain_dns", r_dns.status == 200 and has_dom, f"status={r_dns.status} has_dom={has_dom}")

    hdrs = {"HX-Request": "true", "Content-Type": "application/x-www-form-urlencoded"}
    if adm.csrf:
        hdrs["X-CSRF-Token"] = adm.csrf
    form = urllib.parse.urlencode({"skip_dns": "1", "skip_ntp": "1"}).encode("utf-8")
    r_ui = req_raw(adm.opener, "POST", f"{args.admin_url}/admin/ui/status/doctor", hdrs, form)
    body = r_ui.body.decode("utf-8", errors="replace")
    record("admin_ui_doctor_panel", r_ui.status == 200 and "status-doctor" in body, f"status={r_ui.status}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"Summary: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
