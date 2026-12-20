#!/usr/bin/env python3
"""Live E2E tests for DNSBL / RBL & sender IP reputation monitoring."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

EXPECTED_MCP_TOOLS = (
    "show_dnsbl_settings",
    "set_dnsbl_settings",
    "list_dnsbl_providers",
    "create_dnsbl_provider",
    "update_dnsbl_provider",
    "delete_dnsbl_provider",
    "list_dnsbl_status",
    "run_dnsbl_sweep",
    "check_egress_dnsbl",
    "list_dnsbl_runs",
    "show_dnsbl_run",
)


def request_raw(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    insecure: bool = False,
) -> tuple[int, dict[str, str], str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Accept": "application/json"}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode("utf-8", errors="replace")


def login_admin(base_url: str, user: str, password: str, insecure: bool) -> dict[str, str]:
    cj = http.cookiejar.CookieJar()
    ctx = ssl._create_unverified_context() if insecure else None
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=ctx),
    )
    form = urllib.parse.urlencode({"login": user, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/admin/ui/login",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with opener.open(req, timeout=20) as resp:
        if resp.status not in (200, 302, 303):
            raise RuntimeError(f"admin login HTTP {resp.status}")
    csrf = ""
    parts: list[str] = []
    for ck in cj:
        parts.append(f"{ck.name}={ck.value}")
        if ck.name == "hermex_admin_csrf":
            csrf = ck.value
    if not csrf:
        raise RuntimeError("missing hermex_admin_csrf cookie")
    return {"Cookie": "; ".join(parts), "X-CSRF-Token": csrf}


def mcp_call(
    base: str,
    token: str,
    method: str,
    params: dict[str, Any],
    session_id: str,
    insecure: bool,
) -> tuple[str, dict[str, Any]]:
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    if session_id:
        hdrs["Mcp-Session-Id"] = session_id
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    st, rh, body = request_raw(f"{base}/admin/mcp", method="POST", headers=hdrs, payload=payload, insecure=insecure)
    if st != 200:
        raise RuntimeError(f"MCP {method} HTTP {st}: {body[:200]}")
    sid = rh.get("mcp-session-id", session_id)
    for line in body.splitlines():
        if line.startswith("data: "):
            return sid, json.loads(line[6:])
    return sid, json.loads(body)


def verify_rest_and_ui(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    st, _, ui_body = request_raw(f"{base}/admin/ui/dnsbl-reputation", headers=hdrs, insecure=insecure)
    if st != 200 or "dnsbl-panel" not in ui_body:
        raise RuntimeError(f"DNSBL UI failed HTTP {st}")
    st, _, cfg_body = request_raw(f"{base}/admin/dnsbl/settings", headers=hdrs, insecure=insecure)
    if st != 200 or "interval_minutes" not in cfg_body:
        raise RuntimeError(f"GET /admin/dnsbl/settings failed HTTP {st}: {cfg_body[:200]}")
    st, _, prov_body = request_raw(f"{base}/admin/dnsbl/providers", headers=hdrs, insecure=insecure)
    if st != 200:
        raise RuntimeError(f"GET /admin/dnsbl/providers failed HTTP {st}")
    provs = json.loads(prov_body)
    if len(provs) < 1:
        raise RuntimeError("expected seeded DNSBL providers")
    verify_provider_and_egress_lifecycle(base, hdrs, insecure)


def verify_provider_and_egress_lifecycle(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    prov_zone = f"e2e-rbl-{int(time.time())}.invalid"
    st, _, body = request_raw(
        f"{base}/admin/dnsbl/providers",
        method="POST",
        headers=hdrs,
        payload={"zone": prov_zone, "name": "E2E RBL", "enabled": False, "weight": 50},
        insecure=insecure,
    )
    if st not in (200, 201):
        raise RuntimeError(f"create provider HTTP {st}: {body[:200]}")
    prov_id = json.loads(body)["id"]
    pool_id = 0
    try:
        st, _, pbody = request_raw(
            f"{base}/admin/egress-pools",
            method="POST",
            headers=hdrs,
            payload={"name": f"e2e-dnsbl-{int(time.time())}", "enabled": True},
            insecure=insecure,
        )
        if st not in (200, 201):
            raise RuntimeError(f"create egress pool HTTP {st}: {pbody[:200]}")
        pool_id = json.loads(pbody)["id"]
        st, _, ibody = request_raw(
            f"{base}/admin/egress-pools/{pool_id}/ips",
            method="POST",
            headers=hdrs,
            payload={"ip": "192.0.2.55", "helo_name": "mta-e2e.example.test", "enabled": True},
            insecure=insecure,
        )
        if st not in (200, 201):
            raise RuntimeError(f"add egress ip HTTP {st}: {ibody[:200]}")
        ip_id = json.loads(ibody)["id"]
        st, _, cbody = request_raw(
            f"{base}/admin/egress-ips/{ip_id}/check-dnsbl",
            method="POST",
            headers=hdrs,
            insecure=insecure,
        )
        if st != 200 or "192.0.2.55" not in cbody:
            raise RuntimeError(f"check-dnsbl failed HTTP {st}: {cbody[:200]}")
        st, _, sbody = request_raw(f"{base}/admin/dnsbl/status", headers=hdrs, insecure=insecure)
        if st != 200 or "stats" not in sbody:
            raise RuntimeError(f"GET /admin/dnsbl/status failed HTTP {st}")
    finally:
        if pool_id:
            request_raw(f"{base}/admin/egress-pools/{pool_id}", method="DELETE", headers=hdrs, insecure=insecure)
        request_raw(f"{base}/admin/dnsbl/providers/{prov_id}", method="DELETE", headers=hdrs, insecure=insecure)


def verify_mcp(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    st, _, body = request_raw(
        f"{base}/admin/mcp-tokens",
        method="POST",
        headers=hdrs,
        payload={"name": f"e2e-dnsbl-{int(time.time())}", "scope": "read_write"},
        insecure=insecure,
    )
    if st not in (200, 201):
        raise RuntimeError(f"create MCP token HTTP {st}: {body[:200]}")
    tok_obj = json.loads(body)
    token_id = tok_obj.get("id") or tok_obj.get("ID")
    token_val = tok_obj.get("token", "")
    try:
        sid, _ = mcp_call(
            base, token_val, "initialize",
            {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}},
            "", insecure,
        )
        _, tools_resp = mcp_call(base, token_val, "tools/list", {}, sid, insecure)
        names = {t["name"] for t in tools_resp.get("result", {}).get("tools", [])}
        missing = [t for t in EXPECTED_MCP_TOOLS if t not in names]
        if missing:
            raise RuntimeError(f"missing MCP tools: {missing}")
        _, call_resp = mcp_call(base, token_val, "tools/call", {"name": "show_dnsbl_settings", "arguments": {}}, sid, insecure)
        if call_resp.get("result", {}).get("isError"):
            raise RuntimeError(f"show_dnsbl_settings MCP error: {call_resp}")
    finally:
        if token_id:
            request_raw(f"{base}/admin/mcp-tokens/{token_id}", method="DELETE", headers=hdrs, insecure=insecure)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E test for DNSBL reputation monitor")
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    base = args.admin_url.rstrip("/")
    hdrs = login_admin(base, args.admin_user, args.admin_pass, args.insecure)
    verify_rest_and_ui(base, hdrs, args.insecure)
    verify_mcp(base, hdrs, args.insecure)
    print("PASS: dnsbl_reputation live E2E checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
