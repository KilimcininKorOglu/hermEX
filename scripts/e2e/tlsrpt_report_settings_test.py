#!/usr/bin/env python3
"""Live E2E suite for outbound SMTP TLS-RPT (RFC 8460) Admin UI setting parity."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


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


def main() -> int:
    parser = argparse.ArgumentParser(description="E2E test for outbound TLS-RPT Admin UI toggle")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    opener, cj = build_opener(args.insecure)
    login_body = json.dumps({"login": args.admin_user, "password": args.admin_password}).encode("utf-8")
    st, _ = http_call(
        opener, "POST", f"{admin_url}/admin/login",
        headers={"Content-Type": "application/json"}, data=login_body,
    )
    if st not in (200, 204):
        record("admin_login", False, f"status={st}")
        return 1
    csrf = cookie_val(cj, "hermex_admin_csrf")
    record("admin_login", bool(csrf), f"status={st}")

    st, html = http_call(opener, "GET", f"{admin_url}/admin/ui/reports")
    record("reports_page_has_tlsrpt_panel", st == 200 and 'id="tlsrpt-sending-panel"' in html, f"status={st}")
    initially_on = 'hx-post="/admin/ui/reports/tlsrpt-sending"' in html and 'name="enabled" value="1" checked' in html

    # Missing CSRF must be rejected.
    st_csrf, _ = http_call(
        opener, "POST", f"{admin_url}/admin/ui/reports/tlsrpt-sending",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data=b"",
    )
    record("missing_csrf_rejected", st_csrf == 403, f"status={st_csrf}")

    form_hdrs = {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-CSRF-Token": csrf,
        "HX-Request": "true",
    }
    try:
        st_off, body_off = http_call(opener, "POST", f"{admin_url}/admin/ui/reports/tlsrpt-sending", headers=form_hdrs, data=b"")
        record("toggle_off_ok", st_off == 200 and 'value="1" checked' not in body_off, f"status={st_off}")

        st_on, body_on = http_call(
            opener, "POST", f"{admin_url}/admin/ui/reports/tlsrpt-sending",
            headers=form_hdrs, data=urllib.parse.urlencode({"enabled": "1"}).encode("utf-8"),
        )
        record("toggle_on_ok", st_on == 200 and 'value="1" checked' in body_on, f"status={st_on}")
    finally:
        restore = urllib.parse.urlencode({"enabled": "1"}).encode("utf-8") if initially_on else b""
        http_call(opener, "POST", f"{admin_url}/admin/ui/reports/tlsrpt-sending", headers=form_hdrs, data=restore)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\nSUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
