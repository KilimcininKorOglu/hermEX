#!/usr/bin/env python3
"""Live E2E checks for Managed DNS Sync API, UI, RBAC, webhooks, alerts, and MCP."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

EXPECTED_MCP_TOOLS = (
    "show_dns_sync_settings",
    "set_dns_sync_settings",
    "list_dns_sync_policies",
    "show_domain_dns_sync",
    "set_domain_dns_sync",
    "plan_domain_dns_sync",
    "apply_domain_dns_sync",
    "run_dns_sync_sweep",
    "list_dns_sync_runs",
    "show_dns_sync_run",
)


def request_raw(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    insecure: bool = False,
) -> tuple[int, dict[str, str], str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Accept": "application/json"}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=25) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, hdrs, exc.read().decode("utf-8", errors="replace")


def login_admin(base_url: str, user: str, password: str, insecure: bool) -> tuple[str, str]:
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
            raise RuntimeError(f"admin login returned HTTP {resp.status}")
    csrf = ""
    parts: list[str] = []
    for ck in cj:
        parts.append(f"{ck.name}={ck.value}")
        if ck.name == "hermex_admin_csrf":
            csrf = ck.value
    if not csrf:
        raise RuntimeError("missing hermex_admin_csrf cookie after login")
    return "; ".join(parts), csrf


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
    st, resp_hdrs, body = request_raw(f"{base}/admin/mcp", method="POST", headers=hdrs, payload=payload, insecure=insecure)
    if st != 200:
        raise RuntimeError(f"MCP {method} HTTP {st}: {body[:200]}")
    next_sid = resp_hdrs.get("mcp-session-id", session_id)
    for line in body.splitlines():
        if line.startswith("data: "):
            return next_sid, json.loads(line[6:])
    return next_sid, json.loads(body)


def check_settings_roundtrip(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    st, _, body = request_raw(f"{base}/admin/dns-sync/settings", headers=hdrs, insecure=insecure)
    if st != 200:
        raise RuntimeError(f"GET settings failed: {st} {body[:200]}")
    orig = json.loads(body)
    st_bad, _, _ = request_raw(
        f"{base}/admin/dns-sync/settings", method="PUT", headers=hdrs,
        payload={"check_interval_minutes": 1}, insecure=insecure,
    )
    if st_bad != 400:
        raise RuntimeError(f"invalid interval expected 400, got {st_bad}")
    try:
        st_upd, _, _ = request_raw(
            f"{base}/admin/dns-sync/settings", method="PUT", headers=hdrs,
            payload={"check_interval_minutes": 45, "default_ttl_seconds": 360}, insecure=insecure,
        )
        if st_upd != 200:
            raise RuntimeError(f"PUT settings failed: {st_upd}")
    finally:
        request_raw(
            f"{base}/admin/dns-sync/settings", method="PUT", headers=hdrs,
            payload={
                "enabled": bool(orig.get("enabled", False)),
                "check_interval_minutes": int(orig.get("check_interval_minutes", 60)),
                "default_ttl_seconds": int(orig.get("default_ttl_seconds", 300)),
                "run_retention_days": int(orig.get("run_retention_days", 30)),
            },
            insecure=insecure,
        )


def check_catalogs_and_ui(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    for path in ("/admin/dns-sync/policies", "/admin/dns-sync/runs", "/admin/ui/dns-sync"):
        st, _, body = request_raw(f"{base}{path}", headers=hdrs, insecure=insecure)
        if st != 200:
            raise RuntimeError(f"GET {path} returned {st}: {body[:200]}")
    st_ev, _, ev_body = request_raw(f"{base}/admin/webhooks/events", headers=hdrs, insecure=insecure)
    if st_ev != 200:
        raise RuntimeError(f"GET /admin/webhooks/events returned {st_ev}")
    events = json.loads(ev_body).get("events", [])
    for ev in ("dns.sync.drift", "dns.sync.repaired", "dns.sync.failed"):
        if ev not in events:
            raise RuntimeError(f"missing webhook event {ev}")
    st_ui, _, ui_body = request_raw(f"{base}/admin/ui/observability", headers=hdrs, insecure=insecure)
    if st_ui != 200 or "dns_drift_domains" not in ui_body or "dns_sync_failures_recent" not in ui_body:
        raise RuntimeError("missing dns sync metrics in /admin/ui/observability")


def check_mcp_tools(base: str, hdrs: dict[str, str], insecure: bool) -> None:
    st, _, body = request_raw(
        f"{base}/admin/mcp-tokens", method="POST", headers=hdrs,
        payload={"name": f"e2e-dnssync-{int(time.time())}", "scope": "read_write"},
        insecure=insecure,
    )
    if st not in (200, 201):
        raise RuntimeError(f"create mcp token failed: {st} {body[:200]}")
    tok_data = json.loads(body)
    tok_id = tok_data.get("id") or tok_data.get("ID")
    token = tok_data.get("token", "")
    try:
        sid, _ = mcp_call(
            base, token, "initialize",
            {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}},
            "", insecure,
        )
        _, listed = mcp_call(base, token, "tools/list", {}, sid, insecure)
        tool_names = [t["name"] for t in listed["result"]["tools"]]
        for want in EXPECTED_MCP_TOOLS:
            if want not in tool_names:
                raise RuntimeError(f"missing MCP tool: {want}")
        _, res = mcp_call(base, token, "tools/call", {"name": "show_dns_sync_settings", "arguments": {}}, sid, insecure)
        if res["result"].get("isError"):
            raise RuntimeError(f"show_dns_sync_settings failed: {res}")
    finally:
        if tok_id:
            request_raw(f"{base}/admin/mcp-tokens/{tok_id}", method="DELETE", headers=hdrs, insecure=insecure)


def check_isolated_domain_lifecycle(base: str, hdrs: dict[str, str], webhook_url: str, insecure: bool) -> None:
    dom_name = f"e2e-dnssync-{int(time.time())}.invalid"
    st, _, body = request_raw(f"{base}/admin/domains", method="POST", headers=hdrs, payload={"name": dom_name}, insecure=insecure)
    if st not in (200, 201):
        raise RuntimeError(f"create temp domain failed: {st} {body[:200]}")
    created_dom = json.loads(body)
    dom_id = int(created_dom.get("id") or created_dom.get("ID"))
    prov_id: int | None = None
    acme_prov_id: int | None = None
    try:
        st_dom_ui, _, _ = request_raw(f"{base}/admin/ui/domains/{dom_id}", headers=hdrs, insecure=insecure)
        if st_dom_ui != 200:
            raise RuntimeError(f"domain detail UI failed: {st_dom_ui}")
        st_bad_mode, _, _ = request_raw(
            f"{base}/admin/dns-sync/domains/{dom_id}", method="PUT", headers=hdrs,
            payload={"mode": "invalid"}, insecure=insecure,
        )
        if st_bad_mode != 400:
            raise RuntimeError(f"invalid mode expected 400, got {st_bad_mode}")
        st_acme, _, acme_body = request_raw(
            f"{base}/admin/tls/dns-providers", method="POST", headers=hdrs,
            payload={
                "name": f"e2e-acme-only-{int(time.time())}",
                "provider": "acmedns",
                "enabled": True,
                "config": {"server_url": "https://auth.example.invalid"},
                "credentials": {"username": "u", "password": "p", "subdomain": "s"},
            },
            insecure=insecure,
        )
        if st_acme in (200, 201):
            acme_data = json.loads(acme_body)
            acme_prov_id = int(acme_data.get("id") or acme_data.get("ID"))
            st_rej, _, _ = request_raw(
                f"{base}/admin/dns-sync/domains/{dom_id}", method="PUT", headers=hdrs,
                payload={"mode": "detect_only", "provider_id": acme_prov_id}, insecure=insecure,
            )
            if st_rej != 400:
                raise RuntimeError(f"acmedns provider binding expected 400, got {st_rej}")
        if webhook_url:
            prov_id = run_webhook_sync_cycle(base, hdrs, dom_id, webhook_url, insecure)
    finally:
        if prov_id:
            request_raw(f"{base}/admin/tls/dns-providers/{prov_id}", method="DELETE", headers=hdrs, insecure=insecure)
        if acme_prov_id:
            request_raw(f"{base}/admin/tls/dns-providers/{acme_prov_id}", method="DELETE", headers=hdrs, insecure=insecure)
        request_raw(f"{base}/admin/domains/{dom_id}", method="DELETE", headers=hdrs, insecure=insecure)


def run_webhook_sync_cycle(base: str, hdrs: dict[str, str], dom_id: int, webhook_url: str, insecure: bool) -> int:
    st, _, body = request_raw(
        f"{base}/admin/tls/dns-providers", method="POST", headers=hdrs,
        payload={
            "name": f"e2e-dnssync-wh-{int(time.time())}",
            "provider": "webhook",
            "enabled": True,
            "config": {"endpoint": webhook_url, "allow_internal": "true"},
        },
        insecure=insecure,
    )
    if st not in (200, 201):
        raise RuntimeError(f"create webhook provider failed: {st} {body[:200]}")
    prov_data = json.loads(body)
    prov_id = int(prov_data.get("id") or prov_data.get("ID"))
    st_pol, _, pol_body = request_raw(
        f"{base}/admin/dns-sync/domains/{dom_id}", method="PUT", headers=hdrs,
        payload={"mode": "auto_repair", "provider_id": prov_id, "record_groups": ["mx", "spf", "dmarc"]},
        insecure=insecure,
    )
    if st_pol != 200:
        raise RuntimeError(f"set policy failed: {st_pol} {pol_body[:200]}")
    st_plan, _, plan_body = request_raw(f"{base}/admin/dns-sync/domains/{dom_id}/plan", method="POST", headers=hdrs, payload={}, insecure=insecure)
    if st_plan != 200 or json.loads(plan_body)["plan"]["status"] != "drift":
        raise RuntimeError(f"plan expected drift: {st_plan} {plan_body[:200]}")
    st_app, _, app_body = request_raw(f"{base}/admin/dns-sync/domains/{dom_id}/apply", method="POST", headers=hdrs, payload={}, insecure=insecure)
    if st_app != 200 or json.loads(app_body)["plan"]["status"] != "repaired":
        raise RuntimeError(f"apply expected repaired: {st_app} {app_body[:200]}")
    st_replan, _, replan_body = request_raw(f"{base}/admin/dns-sync/domains/{dom_id}/plan", method="POST", headers=hdrs, payload={}, insecure=insecure)
    if st_replan != 200 or json.loads(replan_body)["plan"]["status"] != "in_sync":
        raise RuntimeError(f"replan expected in_sync: {st_replan} {replan_body[:200]}")
    return prov_id


def run_checks(args: argparse.Namespace) -> int:
    base = args.admin_url.rstrip("/")
    st_unauth, _, _ = request_raw(f"{base}/admin/dns-sync/settings", insecure=args.insecure)
    if st_unauth != 401:
        print(f"FAIL: unauthenticated settings expected 401, got {st_unauth}", file=sys.stderr)
        return 1
    cookie, csrf = login_admin(base, args.admin_user, args.admin_password, args.insecure)
    hdrs = {"Cookie": cookie, "X-CSRF-Token": csrf}
    check_settings_roundtrip(base, hdrs, args.insecure)
    check_catalogs_and_ui(base, hdrs, args.insecure)
    check_mcp_tools(base, hdrs, args.insecure)
    check_isolated_domain_lifecycle(base, hdrs, args.webhook_url, args.insecure)
    mode = "with webhook sync cycle" if args.webhook_url else "control-plane only"
    print(f"PASS: dns_sync live E2E checks ({mode})")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E tests for Managed DNS Sync")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--webhook-url", default="", help="Optional isolated mock DNS webhook URL")
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


if __name__ == "__main__":
    sys.exit(run_checks(parse_args()))
