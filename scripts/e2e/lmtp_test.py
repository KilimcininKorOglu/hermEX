#!/usr/bin/env python3
"""Live E2E verification for the RFC 2033 LMTP server and Admin policy API."""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import socket
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any

PASSED = 0
FAILED = 0


def record(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    tag = "PASS" if ok else "FAIL"
    if ok:
        PASSED += 1
    else:
        FAILED += 1
    print(f"[{tag}] {name}" + (f" -> {detail}" if detail else ""))


def admin_req(
    op: urllib.request.OpenerDirector,
    base: str,
    path: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (hdrs or {}).items():
        req.add_header(k, v)
    try:
        with op.open(req, timeout=15) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def admin_login(base: str, user: str, password: str) -> tuple[urllib.request.OpenerDirector, dict[str, str]]:
    ctx = ssl._create_unverified_context()
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(jar),
    )
    st, raw = admin_req(op, base, "/admin/login", "POST", {"username": user, "password": password})
    if st != 200:
        raise RuntimeError(f"admin login failed: {st} {raw.decode('utf-8', 'replace')}")
    csrf = ""
    for cookie in jar:
        if "csrf" in cookie.name.lower():
            csrf = cookie.value
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    return op, hdrs


def read_reply(sock: socket.socket | ssl.SSLSocket) -> tuple[int, list[str]]:
    buf = b""
    lines: list[str] = []
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError(f"unexpected EOF reading LMTP reply (partial={buf!r})")
            buf += chunk
        line_b, buf = buf.split(b"\r\n", 1)
        line = line_b.decode("utf-8", "replace")
        lines.append(line)
        if len(line) >= 4 and line[3] == " ":
            return int(line[:3]), lines
        if len(line) == 3:
            return int(line[:3]), lines


def send_cmd(sock: socket.socket | ssl.SSLSocket, line: str) -> None:
    sock.sendall((line + "\r\n").encode("utf-8"))


def probe_lmtp_socket(
    host: str,
    port: int,
    auth_user: str,
    auth_pass: str,
    sender: str,
    rcpt: str,
    external_rcpt: str,
    deliver: bool,
) -> None:
    raw = socket.create_connection((host, port), timeout=10)
    raw.settimeout(10)
    code, lines = read_reply(raw)
    record("lmtp_banner", code == 220 and "LMTP" in lines[0], lines[0])

    send_cmd(raw, "HELO e2e.local")
    code, lines = read_reply(raw)
    record("lmtp_rejects_helo", code == 500, lines[0])

    send_cmd(raw, "EHLO e2e.local")
    code, lines = read_reply(raw)
    record("lmtp_rejects_ehlo", code == 500, lines[0])

    send_cmd(raw, "LHLO e2e.local")
    code, lines = read_reply(raw)
    joined = " | ".join(lines)
    caps_ok = code == 250 and "PIPELINING" in joined and "ENHANCEDSTATUSCODES" in joined and "FUTURERELEASE" not in joined
    record("lmtp_lhlo_caps", caps_ok, joined)

    sock: socket.socket | ssl.SSLSocket = raw
    if "STARTTLS" in joined:
        send_cmd(raw, "STARTTLS")
        code, lines = read_reply(raw)
        record("lmtp_starttls", code == 220, lines[0])
        ctx = ssl._create_unverified_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
        send_cmd(sock, "LHLO e2e.local")
        code, lines = read_reply(sock)
        record("lmtp_lhlo_after_tls", code == 250, lines[0])

    if auth_user and auth_pass:
        token = base64.b64encode(f"\x00{auth_user}\x00{auth_pass}".encode("utf-8")).decode("ascii")
        send_cmd(sock, f"AUTH PLAIN {token}")
        code, lines = read_reply(sock)
        record("lmtp_auth_plain", code == 235, lines[0])

    send_cmd(sock, f"MAIL FROM:<{sender}>")
    code, lines = read_reply(sock)
    record("lmtp_mail_from", code == 250, lines[0])

    send_cmd(sock, "DATA")
    code, lines = read_reply(sock)
    record("lmtp_data_before_rcpt_503", code == 503, lines[0])

    send_cmd(sock, f"RCPT TO:<{external_rcpt}>")
    code, lines = read_reply(sock)
    record("lmtp_rejects_external_relay", code == 550 and "relay denied" in lines[0].lower(), lines[0])

    if deliver and rcpt:
        send_cmd(sock, f"RCPT TO:<{rcpt}>")
        code1, lines1 = read_reply(sock)
        send_cmd(sock, f"RCPT TO:<{rcpt}>")
        code2, lines2 = read_reply(sock)
        record("lmtp_duplicate_rcpt_accepted", code1 == 250 and code2 == 250, f"{lines1[0]} | {lines2[0]}")
        send_cmd(sock, "DATA")
        code, lines = read_reply(sock)
        record("lmtp_data_354", code == 354, lines[0])
        msg = f"From: <{sender}>\r\nTo: <{rcpt}>\r\nSubject: LMTP E2E Check\r\n\r\nLMTP RFC 2033 test body.\r\n.\r\n"
        sock.sendall(msg.encode("utf-8"))
        c1, l1 = read_reply(sock)
        c2, l2 = read_reply(sock)
        record("lmtp_per_rcpt_replies", c1 == 250 and c2 == 250, f"{l1[0]} | {l2[0]}")

    send_cmd(sock, "QUIT")
    read_reply(sock)
    sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="hermEX LMTP RFC 2033 live E2E test")
    parser.add_argument("--admin-url", default="")
    parser.add_argument("--admin-user", default="")
    parser.add_argument("--admin-pass", default="")
    parser.add_argument("--lmtp-host", default="127.0.0.1")
    parser.add_argument("--lmtp-port", type=int, default=24)
    parser.add_argument("--auth-user", default="")
    parser.add_argument("--auth-pass", default="")
    parser.add_argument("--sender", default="postmaster@hermesdns.com")
    parser.add_argument("--rcpt", default="")
    parser.add_argument("--external-rcpt", default="outside@example.invalid")
    parser.add_argument("--skip-api", action="store_true")
    parser.add_argument("--skip-wire", action="store_true")
    parser.add_argument("--deliver", action="store_true")
    args = parser.parse_args()

    original_settings: dict[str, Any] | None = None
    op: urllib.request.OpenerDirector | None = None
    hdrs: dict[str, str] = {}

    try:
        if not args.skip_api and args.admin_url:
            op, hdrs = admin_login(args.admin_url, args.admin_user, args.admin_pass)
            st, raw = admin_req(op, args.admin_url, "/admin/lmtp/settings", "GET", hdrs=hdrs)
            data = json.loads(raw.decode("utf-8")) if st == 200 else {}
            original_settings = data if st == 200 else None
            record("admin_get_lmtp_settings", st == 200 and isinstance(data.get("allowed_cidrs"), list), f"status={st}")

            st_bad, _raw_bad = admin_req(
                op,
                args.admin_url,
                "/admin/lmtp/settings",
                "PUT",
                {"enabled": True, "auth_required": True, "require_tls": True, "allowed_cidrs": ["bad-cidr"]},
                hdrs,
            )
            record("admin_rejects_bad_lmtp_cidr", st_bad == 400, f"status={st_bad}")

            st_ok, raw_ok = admin_req(
                op,
                args.admin_url,
                "/admin/lmtp/settings",
                "PUT",
                {"enabled": True, "auth_required": True, "require_tls": True, "allowed_cidrs": ["127.0.0.1/32"]},
                hdrs,
            )
            record("admin_put_lmtp_settings", st_ok == 200, raw_ok.decode("utf-8", "replace"))

        if not args.skip_wire:
            probe_lmtp_socket(
                args.lmtp_host,
                args.lmtp_port,
                args.auth_user,
                args.auth_pass,
                args.sender,
                args.rcpt,
                args.external_rcpt,
                args.deliver,
            )
    finally:
        if op is not None and original_settings is not None:
            admin_req(op, args.admin_url, "/admin/lmtp/settings", "PUT", original_settings, hdrs)

    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
