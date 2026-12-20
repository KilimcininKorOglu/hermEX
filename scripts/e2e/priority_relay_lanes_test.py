#!/usr/bin/env python3
"""Live E2E verification for RFC 6710 MT-PRIORITY relay lanes."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )
    return opener, jar


def cookie_value(jar: http.cookiejar.CookieJar, name: str) -> str:
    for item in jar:
        if item.name == name:
            return item.value
    return ""


def req_http(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    payload: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs: dict[str, str] = {"Accept": "application/json"}
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def login_admin(adm: urllib.request.OpenerDirector, jar: http.cookiejar.CookieJar, admin_url: str, user: str, password: str) -> str:
    form = urllib.parse.urlencode({"login": user, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        f"{admin_url}/admin/ui/login",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with adm.open(req, timeout=20) as resp:
        if resp.status not in (200, 302, 303):
            raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    csrf = cookie_value(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError("missing hermex_admin_csrf cookie after login")
    return csrf


def read_smtp_reply(sock: socket.socket) -> str:
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        lines = buf.decode("utf-8", errors="replace").splitlines()
        if lines and len(lines[-1]) >= 4 and lines[-1][:3].isdigit() and lines[-1][3] == " ":
            return "\n".join(lines)
    return buf.decode("utf-8", errors="replace")


def verify_smtp_mt_priority(host: str, port: int) -> None:
    with socket.create_connection((host, port), timeout=15) as sock:
        banner = read_smtp_reply(sock)
        if not banner.startswith("220"):
            raise RuntimeError(f"unexpected SMTP banner: {banner}")
        sock.sendall(b"EHLO e2e.hermex.test\r\n")
        ehlo = read_smtp_reply(sock)
        if "MT-PRIORITY" not in ehlo:
            raise RuntimeError(f"EHLO missing MT-PRIORITY: {ehlo}")
        for bad in ("10", "abc"):
            sock.sendall(f"MAIL FROM:<probe@example.com> MT-PRIORITY={bad}\r\n".encode("ascii"))
            reply = read_smtp_reply(sock)
            if not reply.startswith("501"):
                raise RuntimeError(f"expected 501 for MT-PRIORITY={bad}, got: {reply}")
        sock.sendall(b"QUIT\r\n")
        read_smtp_reply(sock)


def verify_admin_mailq_lanes(adm: urllib.request.OpenerDirector, admin_url: str, csrf: str) -> None:
    code, body = req_http(adm, "GET", f"{admin_url}/admin/mailq/summary")
    if code != 200:
        raise RuntimeError(f"GET /admin/mailq/summary failed: {code} {body}")
    summary = json.loads(body)
    for key in ("HighCount", "NormalCount", "BulkCount", "Total"):
        if key not in summary or not isinstance(summary[key], int):
            raise RuntimeError(f"summary missing int field {key}: {body}")

    code, body = req_http(adm, "GET", f"{admin_url}/admin/mailq?lane=high")
    if code != 200 or not isinstance(json.loads(body), list):
        raise RuntimeError(f"GET /admin/mailq?lane=high failed: {code} {body}")

    code, body = req_http(adm, "GET", f"{admin_url}/admin/mailq?lane=urgent")
    if code != 400:
        raise RuntimeError(f"expected 400 for invalid lane, got {code} {body}")

    code, body = req_http(
        adm,
        "POST",
        f"{admin_url}/admin/mailq/999999999/priority",
        payload={"priority": 10},
        headers={"X-CSRF-Token": csrf},
    )
    if code != 400:
        raise RuntimeError(f"expected 400 for priority=10, got {code} {body}")

    code, html = req_http(adm, "GET", f"{admin_url}/admin/ui/mailq", headers={"Accept": "text/html"})
    if code != 200 or "mailq-panel" not in html or 'name="lane"' not in html:
        raise RuntimeError(f"GET /admin/ui/mailq missing lane UI: HTTP {code}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="E2E verify RFC 6710 MT-PRIORITY relay lanes")
    parser.add_argument("--host", required=True)
    parser.add_argument("--smtp-port", type=int, default=25)
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    adm, jar = make_opener(args.insecure)
    csrf = login_admin(adm, jar, admin_url, args.admin_user, args.admin_password)
    verify_admin_mailq_lanes(adm, admin_url, csrf)
    verify_smtp_mt_priority(args.host, args.smtp_port)
    print("PRIORITY_RELAY_LANES_E2E: PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"PRIORITY_RELAY_LANES_E2E: FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
