#!/usr/bin/env python3
"""Live E2E tests for graceful pod drain and maintenance mode."""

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
    "get_pod_drain_status",
    "drain_pod",
    "resume_pod",
    "list_pod_drains",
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


def verify_mcp_tools(admin_base: str, admin_hdrs: dict[str, str], insecure: bool) -> None:
    st, _, body = request_raw(
        f"{admin_base}/admin/mcp-tokens",
        method="POST",
        headers=admin_hdrs,
        payload={"name": f"e2e-drain-{int(time.time())}", "scope": "read_write"},
        insecure=insecure,
    )
    if st not in (200, 201):
        raise RuntimeError(f"create MCP token HTTP {st}: {body[:200]}")
    tok_obj = json.loads(body)
    token_id = tok_obj.get("id") or tok_obj.get("ID")
    token_val = tok_obj.get("token", "")
    try:
        sid, _ = mcp_call(
            admin_base, token_val, "initialize",
            {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}},
            "", insecure,
        )
        _, tools_resp = mcp_call(admin_base, token_val, "tools/list", {}, sid, insecure)
        names = {t["name"] for t in tools_resp.get("result", {}).get("tools", [])}
        missing = [t for t in EXPECTED_MCP_TOOLS if t not in names]
        if missing:
            raise RuntimeError(f"missing MCP tools: {missing}")
    finally:
        if token_id:
            request_raw(f"{admin_base}/admin/mcp-tokens/{token_id}", method="DELETE", headers=admin_hdrs, insecure=insecure)


def run_e2e(args: argparse.Namespace) -> None:
    admin_base = args.admin_url.rstrip("/")
    admin_hdrs = login_admin(admin_base, args.admin_user, args.admin_password, args.insecure)
    verify_mcp_tools(admin_base, admin_hdrs, args.insecure)

    node = args.node
    st, _, before_body = request_raw(f"{admin_base}/admin/cluster/nodes/{node}/drain", headers=admin_hdrs, insecure=args.insecure)
    if st != 200:
        raise RuntimeError(f"GET drain status HTTP {st}: {before_body[:200]}")
    before = json.loads(before_body)
    if before.get("server", {}).get("drain_state") != "active":
        raise RuntimeError(f"expected node {node} active before test, got {before.get('server')}")

    drained = False
    try:
        st, _, dbody = request_raw(
            f"{admin_base}/admin/cluster/nodes/{node}/drain",
            method="POST",
            headers=admin_hdrs,
            payload={"reason": "live-e2e-drain", "timeout_seconds": 30, "ignore_deferred_mail": True, "force": True},
            insecure=args.insecure,
        )
        if st != 200:
            raise RuntimeError(f"POST drain HTTP {st}: {dbody[:200]}")
        drained = True
        run = json.loads(dbody)
        if run.get("status") != "completed":
            raise RuntimeError(f"unexpected drain run status: {run}")

        st, _, sbody = request_raw(f"{admin_base}/admin/servers/{node}", headers=admin_hdrs, insecure=args.insecure)
        if st != 200:
            raise RuntimeError(f"GET server HTTP {st}: {sbody[:200]}")
        srv = json.loads(sbody)
        if srv.get("drain_state") != "maintenance":
            raise RuntimeError(f"expected maintenance drain_state, got {srv}")

        st, _, hbody = request_raw(f"{admin_base}/admin/cluster/drains?node_id={node}&limit=5", headers=admin_hdrs, insecure=args.insecure)
        if st != 200:
            raise RuntimeError(f"GET drain history HTTP {st}: {hbody[:200]}")
        runs = json.loads(hbody).get("runs") or []
        if not runs or runs[0].get("node_id") != node:
            raise RuntimeError(f"expected drain history row for node {node}, got {runs}")
    finally:
        if drained:
            rst, _, rbody = request_raw(
                f"{admin_base}/admin/cluster/nodes/{node}/resume",
                method="POST",
                headers=admin_hdrs,
                payload={},
                insecure=args.insecure,
            )
            if rst != 200:
                raise RuntimeError(f"POST resume HTTP {rst}: {rbody[:200]}")
            resumed = json.loads(rbody)
            if resumed.get("drain_state") != "active":
                raise RuntimeError(f"expected active after resume, got {resumed}")

    print("PASS: pod_drain live E2E checks")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Live E2E tests for graceful pod drain and maintenance mode")
    p.add_argument("--base-url", default="")
    p.add_argument("--admin-url", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password", required=True)
    p.add_argument("--node", type=int, default=1)
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


if __name__ == "__main__":
    run_e2e(parse_args())
