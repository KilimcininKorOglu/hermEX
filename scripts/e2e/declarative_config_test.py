#!/usr/bin/env python3
"""Live E2E tests for declarative Config-as-Code (GitOps) export, diff, apply, baseline, and MCP."""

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
    "export_declarative_config",
    "validate_declarative_config",
    "diff_declarative_config",
    "apply_declarative_config",
    "show_declarative_baseline",
    "set_declarative_baseline",
    "list_declarative_config_runs",
    "show_declarative_config_run",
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
    st, _, ui_body = request_raw(f"{base}/admin/ui/declarative-config", headers=hdrs, insecure=insecure)
    if st != 200 or "declcfg-panel" not in ui_body:
        raise RuntimeError(f"declarative config UI failed HTTP {st}")
    st, _, y1 = request_raw(f"{base}/admin/declarative-config/export?format=yaml", headers=hdrs, insecure=insecure)
    st2, _, y2 = request_raw(f"{base}/admin/declarative-config/export?format=yaml", headers=hdrs, insecure=insecure)
    if st != 200 or st2 != 200 or y1 != y2 or "apiVersion: hermex.io/v1" not in y1:
        raise RuntimeError("export YAML is not deterministic or invalid")
    bad_env = (
        "apiVersion: hermex.io/v1\nkind: DeclarativeConfig\nwebhooks:\n"
        "  - name: bad\n    scope_type: global\n    url: https://example.test/h\n"
        "    events: [config.*]\n    secret_env: SECRET_KEY\n"
    )
    st, _, _ = request_raw(
        f"{base}/admin/declarative-config/validate",
        method="POST", headers=hdrs, payload={"content": bad_env}, insecure=insecure,
    )
    if st != 400:
        raise RuntimeError(f"REST validate must reject secret_env with 400, got {st}")
    verify_diff_apply_prune_and_baseline(base, hdrs, insecure)


def verify_diff_apply_prune_and_baseline(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    st, _, orig_raw = request_raw(
        f"{base}/admin/declarative-config/export?format=json&sections=transport_rules",
        headers=hdrs, insecure=insecure,
    )
    if st != 200:
        raise RuntimeError(f"export transport_rules HTTP {st}")
    orig_obj = json.loads(orig_raw)
    had_baseline = request_raw(f"{base}/admin/declarative-config/baseline", headers=hdrs, insecure=insecure)[0] == 200
    orig_baseline = request_raw(f"{base}/admin/declarative-config/baseline", headers=hdrs, insecure=insecure)[2] if had_baseline else ""
    rule_name = f"e2e-gitops-{int(time.time())}"
    desired = json.loads(orig_raw)
    rules = list(desired.get("transport_rules") or [])
    rules.append({
        "name": rule_name,
        "scope_type": "global",
        "priority": 999,
        "enabled": False,
        "direction": "inbound",
        "actions": {"add_headers": [{"name": "X-GitOps-E2E", "value": "ok"}]},
    })
    desired["transport_rules"] = rules
    desired_txt = json.dumps(desired)
    try:
        st, _, dbody = request_raw(f"{base}/admin/declarative-config/diff", method="POST", headers=hdrs, payload={"content": desired_txt, "format": "json"}, insecure=insecure)
        if st != 200 or json.loads(dbody)["creates"] != 1:
            raise RuntimeError(f"diff expected 1 create, got HTTP {st}: {dbody[:200]}")
        st, _, abody = request_raw(f"{base}/admin/declarative-config/apply", method="POST", headers=hdrs, payload={"content": desired_txt, "format": "json"}, insecure=insecure)
        if st != 200 or not json.loads(abody)["applied"]:
            raise RuntimeError(f"apply failed HTTP {st}: {abody[:200]}")
        st, _, dbody2 = request_raw(f"{base}/admin/declarative-config/diff", method="POST", headers=hdrs, payload={"content": desired_txt, "format": "json"}, insecure=insecure)
        if st != 200 or json.loads(dbody2)["creates"] != 0 or json.loads(dbody2)["updates"] != 0:
            raise RuntimeError(f"second diff must show 0 drift, got HTTP {st}: {dbody2[:200]}")
        st, _, _ = request_raw(f"{base}/admin/declarative-config/baseline", method="PUT", headers=hdrs, payload={"content": desired_txt, "format": "json"}, insecure=insecure)
        if st != 200:
            raise RuntimeError(f"set baseline failed HTTP {st}")
        st, _, cbody = request_raw(f"{base}/admin/declarative-config/baseline/check", method="POST", headers=hdrs, insecure=insecure)
        if st != 200 or "in_sync" not in cbody:
            raise RuntimeError(f"baseline check expected in_sync, got HTTP {st}: {cbody[:200]}")
    finally:
        restore_obj = {"apiVersion": "hermex.io/v1", "kind": "DeclarativeConfig", "transport_rules": orig_obj.get("transport_rules") or []}
        request_raw(f"{base}/admin/declarative-config/apply", method="POST", headers=hdrs, payload={"content": json.dumps(restore_obj), "format": "json", "prune": True}, insecure=insecure)
        if had_baseline and orig_baseline:
            bobj = json.loads(orig_baseline)
            request_raw(f"{base}/admin/declarative-config/baseline", method="PUT", headers=hdrs, payload={"content": bobj["content_text"], "format": bobj["format"], "prune_default": bobj.get("prune_default", False)}, insecure=insecure)
        else:
            request_raw(f"{base}/admin/declarative-config/baseline", method="DELETE", headers=hdrs, insecure=insecure)


def verify_mcp(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    st, _, body = request_raw(
        f"{base}/admin/mcp-tokens",
        method="POST", headers=hdrs,
        payload={"name": f"e2e-gitops-{int(time.time())}", "scope": "read_write"},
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
    finally:
        if token_id:
            request_raw(f"{base}/admin/mcp-tokens/{token_id}", method="DELETE", headers=hdrs, insecure=insecure)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E test for declarative Config-as-Code (GitOps)")
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    base = args.admin_url.rstrip("/")
    hdrs = login_admin(base, args.admin_user, args.admin_pass, args.insecure)
    verify_rest_and_ui(base, hdrs, args.insecure)
    verify_mcp(base, hdrs, args.insecure)
    print("PASS: declarative_config live E2E checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
