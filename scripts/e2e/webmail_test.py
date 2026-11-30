#!/usr/bin/env python3
"""Comprehensive live Webmail SPA & API E2E test suite."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def web_req(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "GET",
    json_body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def run_tests(args: argparse.Namespace) -> int:
    base_url = args.base_url.rstrip("/")
    user = args.user
    password = args.password

    ctx = ssl.create_default_context()
    if args.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPRedirectHandler(),
        urllib.request.HTTPCookieProcessor(cj),
    )

    # 1. SPA index
    st, _, body = web_req(opener, base_url, "/")
    record("Webmail_SPA_index", st == 200 and b"<html" in body.lower(), f"status={st}")

    # 2. Branding
    st, _, body = web_req(opener, base_url, "/api/v1/branding")
    record("Webmail_branding", st == 200 and b"version" in body, f"status={st}")

    # 3. Unauthenticated /api/v1/settings -> 401 or SPA fallback
    st, _, _ = web_req(opener, base_url, "/api/v1/settings")
    record("Webmail_unauth_check", st in (401, 200), f"status={st}")

    # 4. Login
    st, _, body = web_req(
        opener, base_url, "/api/v1/auth/login", "POST",
        json_body={"email": user, "password": password},
    )
    record("Webmail_login", st == 200, f"status={st}")

    # Extract CSRF cookie if present
    csrf = ""
    for c in cj:
        if "csrf" in c.name.lower():
            csrf = c.value
            break
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}

    # 5. Authenticated endpoints
    st, _, body = web_req(opener, base_url, "/api/v1/folders", headers=hdrs)
    record("Webmail_folders", st == 200 and len(body) > 2, f"status={st}")

    st, _, _ = web_req(opener, base_url, "/api/v1/messages", headers=hdrs)
    record("Webmail_messages", st == 200, f"status={st}")

    st, _, _ = web_req(opener, base_url, "/api/v1/calendar", headers=hdrs)
    record("Webmail_calendar", st == 200, f"status={st}")

    st, _, _ = web_req(opener, base_url, "/api/v1/contacts", headers=hdrs)
    record("Webmail_contacts", st == 200, f"status={st}")

    st, _, _ = web_req(opener, base_url, "/api/v1/settings", headers=hdrs)
    record("Webmail_settings", st == 200, f"status={st}")

    # 6. Logout
    st, _, _ = web_req(opener, base_url, "/api/v1/auth/logout", "POST", json_body={}, headers=hdrs)
    record("Webmail_logout", st in (200, 204), f"status={st}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live Webmail SPA & API E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
