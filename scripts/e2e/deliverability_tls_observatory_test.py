#!/usr/bin/env python3
"""Live E2E verification for Post-Quantum TLS (X25519MLKEM768) and Deliverability Observatory."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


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
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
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


def verify_system_observatory_and_pqc(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    st, _, ui = request_raw(f"{base}/admin/ui/deliverability-observatory", headers=hdrs, insecure=insecure)
    if st != 200 or "delivobs-panel" not in ui:
        raise RuntimeError(f"observatory UI failed HTTP {st}")
    st, _, raw = request_raw(f"{base}/admin/deliverability/observatory?days=7", headers=hdrs, insecure=insecure)
    if st != 200:
        raise RuntimeError(f"observatory REST failed HTTP {st}: {raw[:200]}")
    data = json.loads(raw)
    if not data.get("pqc_enabled"):
        raise RuntimeError(f"expected pqc_enabled=true, got {data.get('pqc_enabled')}")
    st_bad, _, _ = request_raw(f"{base}/admin/deliverability/observatory?days=999", headers=hdrs, insecure=insecure)
    if st_bad != 400:
        raise RuntimeError(f"expected HTTP 400 for invalid days, got {st_bad}")
    st_tls, _, tls_raw = request_raw(f"{base}/admin/tls/settings", headers=hdrs, insecure=insecure)
    tls_obj = json.loads(tls_raw) if st_tls == 200 else {}
    if st_tls != 200 or not (tls_obj.get("PQCEnabled") or tls_obj.get("pqc_enabled")):
        raise RuntimeError(f"TLS settings missing PQCEnabled=true: HTTP {st_tls} {tls_raw[:200]}")


def verify_domain_rbac(base: str, dom_user: str, dom_pass: str, insecure: bool) -> None:
    if not dom_user or not dom_pass:
        return
    hdrs = login_admin(base, dom_user, dom_pass, insecure)
    st, _, raw = request_raw(f"{base}/admin/deliverability/observatory?days=7", headers=hdrs, insecure=insecure)
    if st != 200:
        raise RuntimeError(f"domain observatory REST failed HTTP {st}: {raw[:200]}")
    data = json.loads(raw)
    if data.get("warmup_ips"):
        raise RuntimeError("domain admin must not see cluster-wide warmup_ips")
    st_forb, _, _ = request_raw(f"{base}/admin/deliverability/observatory?domain_id=1", headers=hdrs, insecure=insecure)
    if st_forb != 403:
        raise RuntimeError(f"expected HTTP 403 for cross-domain query, got {st_forb}")


def verify_mcp_tool(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    st, _, body = request_raw(
        f"{base}/admin/mcp-tokens",
        method="POST", headers=hdrs,
        payload={"name": "e2e-deliv-obs", "scope": "read"},
        insecure=insecure,
    )
    if st not in (200, 201):
        raise RuntimeError(f"create MCP token HTTP {st}: {body[:200]}")
    tok = json.loads(body)
    tok_id = tok.get("id") or tok.get("ID")
    tok_val = tok.get("token", "")
    try:
        sid, _ = mcp_call(
            base, tok_val, "initialize",
            {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}},
            "", insecure,
        )
        _, resp = mcp_call(base, tok_val, "tools/list", {}, sid, insecure)
        names = {t["name"] for t in resp.get("result", {}).get("tools", [])}
        if "show_deliverability_observatory" not in names:
            raise RuntimeError("missing MCP tool show_deliverability_observatory")
    finally:
        if tok_id:
            request_raw(f"{base}/admin/mcp-tokens/{tok_id}", method="DELETE", headers=hdrs, insecure=insecure)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E test for PQC TLS and Deliverability Observatory")
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--domain-user", default="")
    parser.add_argument("--domain-pass", default="")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    base = args.admin_url.rstrip("/")
    hdrs = login_admin(base, args.admin_user, args.admin_pass, args.insecure)
    verify_system_observatory_and_pqc(base, hdrs, args.insecure)
    verify_domain_rbac(base, args.domain_user, args.domain_pass, args.insecure)
    verify_mcp_tool(base, hdrs, args.insecure)
    print("PASS: deliverability_tls_observatory live E2E checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
