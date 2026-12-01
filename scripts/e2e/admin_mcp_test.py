#!/usr/bin/env python3
"""Comprehensive live Admin API & Streamable HTTP MCP Server E2E test suite."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class AdminMCPConfig:
    admin_url: str
    admin_user: str
    admin_password: str
    opener: urllib.request.OpenerDirector
    cj: http.cookiejar.CookieJar


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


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


def http_json(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "GET",
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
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


def parse_mcp_payload(body: bytes) -> dict | None:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    if text.startswith("{"):
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data:"):
            raw = line[5:].strip()
            if raw.startswith("{"):
                return json.loads(raw)
    return None


def mcp_call(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    token: str | None,
    payload: dict,
    session_id: str = "",
) -> tuple[int, dict[str, str], dict | None]:
    hdrs = {"Accept": "application/json, text/event-stream"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if session_id:
        hdrs["Mcp-Session-Id"] = session_id
    st, resp_hdrs, body = http_json(opener, admin_url, "/admin/mcp", "POST", payload=payload, headers=hdrs)
    parsed = parse_mcp_payload(body) if st == 200 else None
    return st, resp_hdrs, parsed


def test_mcp_auth_rejections(cfg: AdminMCPConfig) -> None:
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "hermex-e2e", "version": "1.0"},
        },
    }
    st, _, _ = mcp_call(cfg.opener, cfg.admin_url, None, init_req)
    record("MCP_unauth_401", st == 401, f"status={st}")

    st, _, _ = mcp_call(cfg.opener, cfg.admin_url, "hxmcp_invalid_token_e2e", init_req)
    record("MCP_invalid_token_401", st == 401, f"status={st}")


def admin_login(cfg: AdminMCPConfig) -> dict[str, str] | None:
    st, _, _ = http_json(
        cfg.opener,
        cfg.admin_url,
        "/admin/login",
        "POST",
        payload={"login": cfg.admin_user, "password": "WrongPassword123!"},
    )
    record("Admin_bad_password_401", st == 401, f"status={st}")

    st, _, body = http_json(
        cfg.opener,
        cfg.admin_url,
        "/admin/login",
        "POST",
        payload={"login": cfg.admin_user, "password": cfg.admin_password},
    )
    ok = st == 200
    record("Admin_login", ok, f"status={st}")
    if not ok:
        return None

    hdrs: dict[str, str] = {}
    csrf = next((c.value for c in cfg.cj if "csrf" in c.name.lower()), "")
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    if body.strip().startswith(b"{"):
        data = json.loads(body)
        if isinstance(data, dict) and data.get("token"):
            hdrs["Authorization"] = f"Bearer {data['token']}"
    return hdrs


def create_token(cfg: AdminMCPConfig, hdrs: dict[str, str], scope: str) -> tuple[str, int]:
    name = f"E2E_{scope}_{uuid.uuid4().hex[:6]}"
    st, _, body = http_json(
        cfg.opener,
        cfg.admin_url,
        "/admin/mcp-tokens",
        "POST",
        payload={"name": name, "scope": scope, "expires_days": 1},
        headers=hdrs,
    )
    data = json.loads(body) if st in (200, 201) else {}
    raw_token = str(data.get("token") or "")
    tok_id = int(data.get("info", {}).get("id") or 0)
    record(f"Admin_create_mcp_token_{scope}", st in (200, 201) and raw_token.startswith("hxmcp_") and tok_id > 0, f"status={st} id={tok_id}")
    return raw_token, tok_id


def mcp_init_session(cfg: AdminMCPConfig, token: str, label: str) -> str:
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "hermex-e2e", "version": "1.0"},
        },
    }
    st, resp_hdrs, data = mcp_call(cfg.opener, cfg.admin_url, token, init_req)
    sid = resp_hdrs.get("mcp-session-id", "")
    ok = st == 200 and data is not None and "result" in data
    record(f"MCP_initialize_{label}", ok, f"status={st} sid={sid[:12]}")
    if ok:
        mcp_call(cfg.opener, cfg.admin_url, token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
    return sid


def check_read_denial(cfg: AdminMCPConfig, token: str, sid: str) -> None:
    call_write = {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "create_domain", "arguments": {"domain": "forbidden-e2e.test"}},
    }
    st, _, data = mcp_call(cfg.opener, cfg.admin_url, token, call_write, sid)
    err = (data or {}).get("error") is not None
    is_err = bool(((data or {}).get("result") or {}).get("isError"))
    record("MCP_read_scope_denies_write", st == 200 and (err or is_err), f"status={st}")


def exercise_mcp_tools(cfg: AdminMCPConfig, token: str, sid: str, scope: str) -> None:
    st, _, data = mcp_call(cfg.opener, cfg.admin_url, token, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid)
    tools = ((data or {}).get("result") or {}).get("tools", [])
    record(f"MCP_tools_list_{scope}", st == 200 and len(tools) > 0, f"count={len(tools)}")

    call_read = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_domains", "arguments": {}}}
    st, _, data = mcp_call(cfg.opener, cfg.admin_url, token, call_read, sid)
    res = (data or {}).get("result") or {}
    record(f"MCP_call_list_domains_{scope}", st == 200 and not res.get("isError", False), f"status={st}")

    if scope == "read":
        check_read_denial(cfg, token, sid)


def cleanup_tokens(cfg: AdminMCPConfig, hdrs: dict[str, str], tokens: list[tuple[str, int]]) -> None:
    for raw_token, tok_id in tokens:
        if tok_id <= 0:
            continue
        st, _, _ = http_json(cfg.opener, cfg.admin_url, f"/admin/mcp-tokens/{tok_id}", "DELETE", headers=hdrs)
        record(f"Admin_revoke_mcp_token_{tok_id}", st in (200, 204), f"status={st}")

        init_req = {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "hermex-e2e", "version": "1.0"},
            },
        }
        st_rev, _, _ = mcp_call(cfg.opener, cfg.admin_url, raw_token, init_req)
        record(f"MCP_revoked_token_401_{tok_id}", st_rev == 401, f"status={st_rev}")


def run_admin_mcp_lifecycle(cfg: AdminMCPConfig) -> None:
    hdrs = admin_login(cfg)
    if hdrs is None:
        return
    created: list[tuple[str, int]] = []
    try:
        for scope in ("read", "read_write"):
            raw_tok, tok_id = create_token(cfg, hdrs, scope)
            created.append((raw_tok, tok_id))
            if raw_tok:
                sid = mcp_init_session(cfg, raw_tok, scope)
                exercise_mcp_tools(cfg, raw_tok, sid, scope)
    finally:
        cleanup_tokens(cfg, hdrs, created)
        st_out, _, _ = http_json(cfg.opener, cfg.admin_url, "/admin/logout", "POST", payload={}, headers=hdrs)
        record("Admin_logout", st_out in (200, 204), f"status={st_out}")


def run_tests(args: argparse.Namespace) -> int:
    opener, cj = build_opener(args.insecure)
    cfg = AdminMCPConfig(
        admin_url=args.admin_url.rstrip("/"),
        admin_user=args.admin_user,
        admin_password=args.admin_password,
        opener=opener,
        cj=cj,
    )
    test_mcp_auth_rejections(cfg)
    if cfg.admin_user and cfg.admin_password:
        run_admin_mcp_lifecycle(cfg)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live Admin API & MCP Server E2E test suite")
    parser.add_argument("--admin-url", required=True, help="Admin base HTTPS URL (e.g. https://admin.hermesdns.com)")
    parser.add_argument("--admin-user", default="", help="Admin username/email (optional; enables full token lifecycle)")
    parser.add_argument("--admin-password", default="", help="Admin password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
