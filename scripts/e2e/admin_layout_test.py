#!/usr/bin/env python3
"""Live E2E verification that Admin Panel pages render with unified layout and CSS."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import re
import ssl
import sys
import urllib.error
import urllib.request

ADMIN_PAGES = (
    "/admin/ui/",
    "/admin/ui/executive-brief",
    "/admin/ui/phishing-sim",
    "/admin/ui/worm",
    "/admin/ui/expiring-grants",
    "/admin/ui/signatures",
    "/admin/ui/dmarc-spf",
    "/admin/ui/antibec",
    "/admin/ui/zap",
    "/admin/ui/message-trace",
    "/admin/ui/mailflow-simulator",
    "/admin/ui/avquarantine",
    "/admin/ui/phishing-reports",
    "/admin/ui/audit",
    "/admin/ui/moderation",
    "/admin/ui/oab",
    "/admin/ui/settings",
    "/admin/ui/backups",
    "/admin/ui/migration",
    "/admin/ui/dlp",
    "/admin/ui/reports",
    "/admin/ui/status",
    "/admin/ui/tls",
    "/admin/ui/scim",
    "/admin/ui/siem",
    "/admin/ui/webhooks",
    "/admin/ui/domains/1",
    "/admin/ui/users/alice@hermesdns.com",
)

FORBIDDEN_MARKERS = (
    ('<main class="content">', "undefined <main class=\"content\">"),
    ('class="data-table"', "undefined data-table class"),
    ('class="dense"', "undefined dense class"),
    ('style="', "inline style attribute"),
)

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    body: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    label = "PASS" if ok else "FAIL"
    print(f"[{label}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    payload: dict[str, object] | None = None,
) -> HTTPResp:
    data: bytes | None = None
    headers: dict[str, str] = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=30) as resp:
            return HTTPResp(resp.status, resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, err.read().decode("utf-8", errors="replace"))


def login_admin(admin_url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener = make_opener(insecure)
    resp = http_req(opener, "POST", f"{admin_url}/admin/login", {"login": user, "password": password})
    record("admin_login", resp.status in (200, 204), f"status={resp.status}")
    return opener


def check_page(opener: urllib.request.OpenerDirector, admin_url: str, path: str) -> str:
    resp = http_req(opener, "GET", f"{admin_url}{path}")
    problems: list[str] = []
    if resp.status != 200:
        problems.append(f"HTTP {resp.status}")
    if 'class="layout"' not in resp.body:
        problems.append('missing class="layout"')
    for marker, reason in FORBIDDEN_MARKERS:
        if marker in resp.body:
            problems.append(reason)
    detail = ", ".join(problems) if problems else "status=200"
    record(f"page {path}", not problems, detail)
    return resp.body


def check_static_assets(opener: urllib.request.OpenerDirector, admin_url: str, sample_html: str) -> None:
    css_match = re.search(r'/admin/static/style\.css(?:\?v=[a-f0-9]+)?', sample_html)
    icon_match = re.search(r'/admin/static/icons\.svg(?:\?v=[a-f0-9]+)?', sample_html)
    targets = [
        ("asset style.css", css_match.group(0) if css_match else "/admin/static/style.css"),
        ("asset icons.svg", icon_match.group(0) if icon_match else "/admin/static/icons.svg"),
    ]
    for label, asset_path in targets:
        resp = http_req(opener, "GET", f"{admin_url}{asset_path}")
        record(label, resp.status == 200 and len(resp.body) > 100, f"status={resp.status} bytes={len(resp.body)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Admin Panel pages conform to unified layout and CSS")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    opener = login_admin(admin_url, args.admin_user, args.admin_password, args.insecure)
    sample_html = ""
    for path in ADMIN_PAGES:
        body = check_page(opener, admin_url, path)
        if not sample_html and path == "/admin/ui/":
            sample_html = body
    check_static_assets(opener, admin_url, sample_html)

    passed = sum(1 for _name, ok, _detail in RESULTS if ok)
    total = len(RESULTS)
    print(f"\nSummary: {passed}/{total} checks passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
