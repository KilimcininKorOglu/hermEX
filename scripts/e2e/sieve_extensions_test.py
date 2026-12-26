#!/usr/bin/env python3
"""Live E2E verification for Sieve enotify, extlists, foreverypart/mime, mailboxid, and fcc."""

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
import uuid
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


def req_raw(
    op: urllib.request.OpenerDirector,
    base: str,
    path: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (hdrs or {}).items():
        req.add_header(k, v)
    try:
        with op.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def read_ms_response(sock_file: Any) -> list[str]:
    lines: list[str] = []
    while True:
        raw = sock_file.readline()
        if not raw:
            break
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        lines.append(line)
        if line.startswith(("OK", "NO", "BYE")):
            break
    return lines


def check_managesieve(host: str, port: int, user: str, password: str, insecure: bool) -> None:
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    with socket.create_connection((host, port), timeout=15) as raw_sock:
        f = raw_sock.makefile("rwb")
        banner = read_ms_response(f)
        banner_text = "\n".join(banner)
        has_extlists = '"EXTLISTS"' in banner_text
        record("ManageSieve_EXTLISTS_banner", has_extlists, f"ok={has_extlists}")
        has_all = all(cap in banner_text for cap in ("enotify", "extlists", "foreverypart", "mime", "replace", "enclose", "extracttext", "mailboxid", "fcc"))
        record("ManageSieve_SIEVE_caps", has_all, f"all={has_all}")

        f.write(b"STARTTLS\r\n")
        f.flush()
        st = read_ms_response(f)
        if not st or not st[-1].startswith("OK"):
            record("ManageSieve_STARTTLS", False, str(st))
            return
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            tf = tls_sock.makefile("rwb")
            post_tls_banner = read_ms_response(tf)
            record("ManageSieve_post_TLS_banner", bool(post_tls_banner and post_tls_banner[-1].startswith("OK")), str(post_tls_banner[-1:] if post_tls_banner else []))
            auth_b64 = base64.b64encode(f"\x00{user}\x00{password}".encode("utf-8")).decode("ascii")
            tf.write(f'AUTHENTICATE "PLAIN" "{auth_b64}"\r\n'.encode("ascii"))
            tf.flush()
            auth_resp = read_ms_response(tf)
            auth_ok = bool(auth_resp and auth_resp[-1].startswith("OK"))
            record("ManageSieve_auth", auth_ok, str(auth_resp[-1:] if auth_resp else []))
            if not auth_ok:
                return

            script = (
                'require ["enotify", "extlists", "foreverypart", "mime", "replace", "enclose", "extracttext", "variables", "mailboxid", "fcc", "fileinto"];\n'
                'if allof(valid_notify_method "mailto:alerts@example.com", valid_ext_list ":addrbook:default") {\n'
                '  notify :fcc "Sent" :importance "2" :message "Alert" "mailto:alerts@example.com";\n'
                '  fileinto :mailboxid "Fabc_1" "INBOX";\n'
                '}\n'
                'foreverypart {\n'
                '  if header :mime :type "Content-Type" "text" {\n'
                '    extracttext :first 20 "snippet";\n'
                '    break;\n'
                '  }\n'
                '}\n'
            ).encode("utf-8")
            tf.write(f"CHECKSCRIPT {{{len(script)}+}}\r\n".encode("ascii") + script + b"\r\n")
            tf.flush()
            chk = read_ms_response(tf)
            record("ManageSieve_CHECKSCRIPT_new_exts", bool(chk and chk[-1].startswith("OK")), str(chk))
            tf.write(b"LOGOUT\r\n")
            tf.flush()


def parse_sse_or_json(raw: bytes) -> Any:
    text = raw.decode("utf-8", "replace").strip()
    if not text:
        return None
    if text.startswith("{") or text.startswith("["):
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data:"):
            part = line[5:].strip()
            if part.startswith("{"):
                return json.loads(part)
    return text


def mcp_call(op: urllib.request.OpenerDirector, base: str, token: str, name: str, args: dict[str, Any]) -> bool:
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    init_body = {
        "jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "sieve-ext-e2e", "version": "1.0"}},
    }
    st_i, rh_i, _ = req_raw(op, base, "/admin/mcp", "POST", init_body, hdrs)
    if st_i == 200 and rh_i.get("mcp-session-id"):
        hdrs["Mcp-Session-Id"] = rh_i["mcp-session-id"]
    st, _, raw = req_raw(op, base, "/admin/mcp", "POST", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}, hdrs)
    obj = parse_sse_or_json(raw) if st == 200 else None
    return st == 200 and isinstance(obj, dict) and not (obj.get("result") or {}).get("isError")


def main() -> int:
    ap = argparse.ArgumentParser(description="Live Sieve extensions E2E")
    ap.add_argument("--admin-url", required=True)
    ap.add_argument("--admin-user", required=True)
    ap.add_argument("--admin-password", required=True)
    ap.add_argument("--sieve-host", required=True)
    ap.add_argument("--sieve-port", type=int, default=4190)
    ap.add_argument("--sieve-user", required=True)
    ap.add_argument("--sieve-password", required=True)
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    check_managesieve(args.sieve_host, args.sieve_port, args.sieve_user, args.sieve_password, args.insecure)

    ctx = ssl._create_unverified_context() if args.insecure else ssl.create_default_context()
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), urllib.request.HTTPSHandler(context=ctx))

    st_u, _, _ = req_raw(op, args.admin_url, "/admin/sieve-ext-lists")
    record("SieveExtList_unauth_401", st_u == 401, f"code={st_u}")

    st_l, _, _ = req_raw(op, args.admin_url, "/admin/login", "POST", {"login": args.admin_user, "password": args.admin_password})
    record("SieveExtList_admin_login", st_l == 200, f"code={st_l}")
    if st_l != 200:
        return 1

    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    list_name = f"e2e-{uuid.uuid4().hex[:8]}"
    tok_id = 0
    created = False
    try:
        st_put, _, raw_put = req_raw(op, args.admin_url, "/admin/sieve-ext-lists", "PUT", {
            "domain_id": 0, "name": list_name, "description": "live e2e", "enabled": True, "members": ["vip@example.com"],
        }, hdrs)
        record("SieveExtList_put", st_put == 200, f"code={st_put}")
        created = st_put == 200

        st_get, _, raw_get = req_raw(op, args.admin_url, f"/admin/sieve-ext-lists/detail?domain_id=0&name={list_name}")
        obj_get = json.loads(raw_get.decode("utf-8")) if st_get == 200 else {}
        record("SieveExtList_get_members", st_get == 200 and "vip@example.com" in (obj_get.get("members") or []), f"code={st_get}")

        st_tok, _, raw_tok = req_raw(op, args.admin_url, "/admin/mcp-tokens", "POST", {"name": f"e2e-sext-{uuid.uuid4().hex[:6]}", "scope": "read_write", "expires_days": 1}, hdrs)
        tok_obj = json.loads(raw_tok.decode("utf-8")) if st_tok in (200, 201) else {}
        tok = str(tok_obj.get("token") or "")
        tok_id = int(((tok_obj.get("info") or {}).get("id")) or 0)
        if tok:
            record("SieveExtList_mcp_list", mcp_call(op, args.admin_url, tok, "list_sieve_ext_lists", {}), f"tok_id={tok_id}")
        else:
            record("SieveExtList_mcp_list", False, f"tok_status={st_tok}")

        if created:
            st_del, _, _ = req_raw(op, args.admin_url, f"/admin/sieve-ext-lists?domain_id=0&name={list_name}", "DELETE", hdrs=hdrs)
            record("SieveExtList_delete", st_del == 204, f"code={st_del}")
            created = False
    finally:
        if created:
            req_raw(op, args.admin_url, f"/admin/sieve-ext-lists?domain_id=0&name={list_name}", "DELETE", hdrs=hdrs)
        if tok_id > 0:
            req_raw(op, args.admin_url, f"/admin/mcp-tokens/{tok_id}", "DELETE", hdrs=hdrs)
        req_raw(op, args.admin_url, "/admin/logout", "POST", hdrs=hdrs)

    print(f"\nSUMMARY: {PASSED}/{PASSED + FAILED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
