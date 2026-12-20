#!/usr/bin/env python3
"""Live E2E tests for multi-threshold quota warnings and Webmail Storage Assistant."""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from typing import Any

EXPECTED_MCP_TOOLS = (
    "list_quota_warning_policies",
    "set_quota_warning_policy",
    "delete_quota_warning_policy",
    "list_quota_warning_states",
    "run_quota_warning_sweep",
    "reset_quota_warning_state",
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


def login_webmail(base_url: str, email: str, password: str, insecure: bool) -> dict[str, str]:
    cj = http.cookiejar.CookieJar()
    ctx = ssl._create_unverified_context() if insecure else None
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=ctx),
    )
    data = json.dumps({"email": email, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/v1/auth/login",
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with opener.open(req, timeout=20) as resp:
        if resp.status != 200:
            raise RuntimeError(f"webmail login HTTP {resp.status}")
    return {"Cookie": "; ".join(f"{ck.name}={ck.value}" for ck in cj)}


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
        payload={"name": f"e2e-quota-{int(time.time())}", "scope": "read_write"},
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


def make_mail_with_attachment(sender: str, recipient: str, subject: str, size_bytes: int) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.set_content("E2E quota warning storage cleanup message.")
    msg.add_attachment(b"Q" * size_bytes, maintype="application", subtype="octet-stream", filename="big-e2e.bin")
    return msg.as_bytes()


def run_e2e(args: argparse.Namespace) -> None:
    admin_base = args.admin_url.rstrip("/")
    webmail_base = args.base_url.rstrip("/")
    admin_hdrs = login_admin(admin_base, args.admin_user, args.admin_password, args.insecure)

    verify_mcp_tools(admin_base, admin_hdrs, args.insecure)

    st, _, dom_body = request_raw(f"{admin_base}/admin/domains", headers=admin_hdrs, insecure=args.insecure)
    if st != 200:
        raise RuntimeError(f"list domains HTTP {st}: {dom_body[:200]}")
    domains = json.loads(dom_body)
    target_dom = next((d for d in domains if d.get("name") == args.domain or d.get("Name") == args.domain), None)
    if not target_dom:
        raise RuntimeError(f"domain {args.domain} not found")
    dom_id = target_dom.get("id") or target_dom.get("ID")

    test_email = f"e2equota-{int(time.time())}-{secrets.token_hex(2)}@{args.domain}"
    test_pass = f"Qw!{secrets.token_hex(8)}9A"
    policy_created = False
    user_created = False
    try:
        st, _, pbody = request_raw(
            f"{admin_base}/admin/quota-warnings/policies",
            method="PUT",
            headers=admin_hdrs,
            payload={
                "scope_type": "domain",
                "scope_id": dom_id,
                "enabled": True,
                "thresholds": [80, 90, 95],
                "cooldown_hours": 24,
                "notify_admin": False,
                "admin_threshold_pct": 95,
            },
            insecure=args.insecure,
        )
        if st != 200:
            raise RuntimeError(f"PUT quota policy HTTP {st}: {pbody[:200]}")
        policy_created = True

        st, _, ubody = request_raw(
            f"{admin_base}/admin/users",
            method="POST",
            headers=admin_hdrs,
            payload={"email": test_email, "password": test_pass, "displayname": "Quota E2E"},
            insecure=args.insecure,
        )
        if st not in (200, 201):
            raise RuntimeError(f"create temp user HTTP {st}: {ubody[:200]}")
        user_created = True

        # Set a tight quota (100 KiB warning, 200 KiB receive/send) and import ~88 KiB attachment via Webmail API.
        st, _, qbody = request_raw(
            f"{admin_base}/admin/users/{urllib.parse.quote(test_email)}/quota",
            method="PUT",
            headers=admin_hdrs,
            payload={"storageKB": 100, "receiveKB": 200, "sendKB": 200},
            insecure=args.insecure,
        )
        if st not in (200, 204):
            raise RuntimeError(f"set quota HTTP {st}: {qbody[:200]}")

        wm_hdrs = login_webmail(webmail_base, test_email, test_pass, args.insecure)
        raw_eml = make_mail_with_attachment("sender@example.com", test_email, "Quota E2E Big Attachment", 88 * 1024)
        st, _, ibody = request_raw(
            f"{webmail_base}/api/v1/mail/import",
            method="POST",
            headers=wm_hdrs,
            payload={"file": base64.b64encode(raw_eml).decode("ascii"), "folder": "inbox"},
            insecure=args.insecure,
        )
        if st != 200:
            raise RuntimeError(f"import mail HTTP {st}: {ibody[:200]}")

        st, _, ov_body = request_raw(f"{webmail_base}/api/v1/storage/overview", headers=wm_hdrs, insecure=args.insecure)
        if st != 200:
            raise RuntimeError(f"storage overview HTTP {st}: {ov_body[:200]}")
        ov = json.loads(ov_body)
        if ov.get("effectiveLimitBytes") != 100 * 1024 or ov.get("warningTier", 0) < 80:
            raise RuntimeError(f"unexpected overview before sweep: {ov}")

        st, _, sw_body = request_raw(f"{admin_base}/admin/quota-warnings/sweep", method="POST", headers=admin_hdrs, insecure=args.insecure)
        if st != 200:
            raise RuntimeError(f"sweep HTTP {st}: {sw_body[:200]}")
        sw = json.loads(sw_body)
        if sw.get("warned", 0) < 1:
            raise RuntimeError(f"expected warned >= 1 in sweep, got {sw}")

        st, _, att_body = request_raw(f"{webmail_base}/api/v1/storage/largest-attachments", headers=wm_hdrs, insecure=args.insecure)
        if st != 200:
            raise RuntimeError(f"largest attachments HTTP {st}: {att_body[:200]}")
        atts = json.loads(att_body).get("items") or []
        if not atts:
            raise RuntimeError("expected at least one large attachment")

        first = atts[0]
        st, _, cl_body = request_raw(
            f"{webmail_base}/api/v1/storage/cleanup",
            method="POST",
            headers=wm_hdrs,
            payload={"action": "strip_attachments", "attachments": [{"id": first["id"], "attachNum": first["attachNum"]}]},
            insecure=args.insecure,
        )
        if st != 200:
            raise RuntimeError(f"strip attachment HTTP {st}: {cl_body[:200]}")
        cl = json.loads(cl_body)
        if cl.get("processed") != 1 or cl.get("reclaimedBytes", 0) <= 0:
            raise RuntimeError(f"unexpected strip cleanup result: {cl}")

        st, _, _ = request_raw(f"{admin_base}/admin/quota-warnings/sweep", method="POST", headers=admin_hdrs, insecure=args.insecure)
        if st != 200:
            raise RuntimeError(f"second sweep HTTP {st}")

        st, _, states_body = request_raw(
            f"{admin_base}/admin/quota-warnings/states?domain={urllib.parse.quote(args.domain)}",
            headers=admin_hdrs,
            insecure=args.insecure,
        )
        if st != 200:
            raise RuntimeError(f"list states HTTP {st}: {states_body[:200]}")
        active = [s for s in (json.loads(states_body).get("states") or []) if s.get("user_email") == test_email]
        if active:
            raise RuntimeError(f"expected warning state cleared after cleanup, got {active}")

        print("PASS: quota_warnings_storage live E2E checks")
    finally:
        if user_created:
            request_raw(f"{admin_base}/admin/users/{urllib.parse.quote(test_email)}", method="DELETE", headers=admin_hdrs, insecure=args.insecure)
        if policy_created:
            request_raw(f"{admin_base}/admin/quota-warnings/policies/domain/{dom_id}", method="DELETE", headers=admin_hdrs, insecure=args.insecure)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Live E2E tests for quota warnings and storage assistant")
    p.add_argument("--base-url", required=True)
    p.add_argument("--admin-url", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password", required=True)
    p.add_argument("--domain", default="hermesdns.com")
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


if __name__ == "__main__":
    run_e2e(parse_args())
