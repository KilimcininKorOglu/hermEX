#!/usr/bin/env python3
"""Live E2E verification for MTA Shadow Redundancy / Safety Net."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import smtplib
import ssl
import sys
import time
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


def req_json(
    op: urllib.request.OpenerDirector,
    base: str,
    path: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (hdrs or {}).items():
        req.add_header(k, v)
    try:
        with op.open(req, timeout=20) as resp:
            raw = resp.read()
            parsed = json.loads(raw.decode("utf-8")) if raw else None
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, parsed
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else None
        except Exception:
            parsed = raw.decode("utf-8", "replace")
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, parsed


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


def parse_sse_or_json(raw: bytes) -> Any:
    text = raw.decode("utf-8", errors="replace").strip()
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


def mcp_call(op: urllib.request.OpenerDirector, base: str, token: str, req_id: int, name: str, args: dict[str, Any]) -> tuple[bool, Any]:
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    init_payload = {
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "hermex-safety-net-e2e", "version": "1.0"},
        },
    }
    st_i, rh_i, _ = req_raw(op, base, "/admin/mcp", "POST", init_payload, hdrs)
    if st_i == 200 and rh_i.get("mcp-session-id"):
        hdrs["Mcp-Session-Id"] = rh_i["mcp-session-id"]
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": args},
    }
    st, _, raw = req_raw(op, base, "/admin/mcp", "POST", payload, hdrs)
    obj = parse_sse_or_json(raw) if st == 200 else None
    if st != 200 or not isinstance(obj, dict):
        return False, {"status": st, "body": obj}
    res = obj.get("result") or {}
    if res.get("isError"):
        return False, res
    content = res.get("content") or []
    txt = content[0].get("text", "") if content and isinstance(content[0], dict) else ""
    try:
        return True, json.loads(txt) if txt else {}
    except Exception:
        return True, txt


def wait_for_entry(op: urllib.request.OpenerDirector, base: str, recipient: str, msg_id: str) -> dict[str, Any] | None:
    for _ in range(12):
        st, _, obj = req_json(op, base, f"/admin/safety-net?recipient={recipient}&limit=20")
        if st == 200 and isinstance(obj, dict):
            for it in obj.get("items") or []:
                if isinstance(it, dict) and msg_id in str(it.get("message_id", "")):
                    return it
        time.sleep(0.5)
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Live Safety Net E2E suite")
    ap.add_argument("--admin-url", required=True)
    ap.add_argument("--smtp-host", required=True)
    ap.add_argument("--smtp-port", type=int, default=25)
    ap.add_argument("--admin-user", required=True)
    ap.add_argument("--admin-password", required=True)
    ap.add_argument("--recipient", required=True)
    ap.add_argument("--sender", default="safetynet-e2e@example.com")
    ap.add_argument("--smtp-user", default="")
    ap.add_argument("--smtp-password", default="")
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    ctx = ssl._create_unverified_context() if args.insecure else ssl.create_default_context()
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), urllib.request.HTTPSHandler(context=ctx))

    st_unauth, _, _ = req_json(op, args.admin_url, "/admin/safety-net")
    record("SafetyNet_unauth_401", st_unauth == 401, f"code={st_unauth}")

    st_l, _, _ = req_json(op, args.admin_url, "/admin/login", "POST", {"login": args.admin_user, "password": args.admin_password})
    record("SafetyNet_admin_login", st_l == 200, f"code={st_l}")
    if st_l != 200:
        return 1

    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}

    tok_id = 0
    entry_id = 0
    try:
        st_tok, _, tok_obj = req_json(op, args.admin_url, "/admin/mcp-tokens", "POST", {"name": f"e2e-sn-{uuid.uuid4().hex[:6]}", "scope": "read_write", "expires_days": 1}, hdrs)
        tok = str((tok_obj or {}).get("token", ""))
        tok_id = int(((tok_obj or {}).get("info") or {}).get("id", 0) or (tok_obj or {}).get("id", 0) or 0)
        record("SafetyNet_mcp_token", st_tok in (200, 201) and bool(tok) and tok_id > 0, f"status={st_tok} id={tok_id}")

        marker = uuid.uuid4().hex[:10]
        msg_id = f"<sn-{marker}@hermex.e2e>"
        raw_msg = (
            f"From: {args.sender}\r\n"
            f"To: {args.recipient}\r\n"
            f"Subject: SafetyNet E2E {marker}\r\n"
            f"Message-ID: {msg_id}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n"
            f"Safety Net live payload {marker}\r\n"
        )
        with smtplib.SMTP(args.smtp_host, args.smtp_port, timeout=15) as smtp:
            smtp.ehlo("e2e.hermesdns.com")
            if smtp.has_extn("STARTTLS"):
                smtp.starttls(context=ctx)
                smtp.ehlo("e2e.hermesdns.com")
            if args.smtp_user and args.smtp_password:
                smtp.login(args.smtp_user, args.smtp_password)
            smtp.sendmail(args.sender, [args.recipient], raw_msg)
        record("SafetyNet_smtp_delivered", True, msg_id)

        item = wait_for_entry(op, args.admin_url, args.recipient, msg_id)
        entry_id = int((item or {}).get("id", 0) or 0)
        record("SafetyNet_captured_local", entry_id > 0, f"id={entry_id}")

        if entry_id > 0:
            st_sh, _, sh_obj = req_json(op, args.admin_url, f"/admin/safety-net/{entry_id}")
            record("SafetyNet_show_integrity", st_sh == 200 and isinstance(sh_obj, dict) and sh_obj.get("integrity_ok") is True, f"code={st_sh}")

            st_dr, _, dr_obj = req_json(op, args.admin_url, "/admin/safety-net/replay", "POST", {"id": entry_id, "dry_run": True}, hdrs)
            record("SafetyNet_replay_dry_run", st_dr == 200 and isinstance(dr_obj, dict) and dr_obj.get("matched") == 1, f"res={dr_obj}")

            st_rp, _, rp_obj = req_json(op, args.admin_url, "/admin/safety-net/replay", "POST", {"id": entry_id, "mode": "local", "skip_existing": True}, hdrs)
            record("SafetyNet_replay_skip_existing", st_rp == 200 and isinstance(rp_obj, dict) and rp_obj.get("skipped") == 1, f"res={rp_obj}")

            ok_mcp, _ = mcp_call(op, args.admin_url, tok, 1, "safety_net_stats", {})
            record("SafetyNet_mcp_stats", ok_mcp, f"ok={ok_mcp}")

            st_del, _, _ = req_json(op, args.admin_url, f"/admin/safety-net/{entry_id}", "DELETE", hdrs=hdrs)
            record("SafetyNet_delete_cleanup", st_del == 200, f"code={st_del}")
            entry_id = 0
    finally:
        if entry_id > 0:
            req_json(op, args.admin_url, f"/admin/safety-net/{entry_id}", "DELETE", hdrs=hdrs)
        if tok_id > 0:
            req_json(op, args.admin_url, f"/admin/mcp-tokens/{tok_id}", "DELETE", hdrs=hdrs)
        req_json(op, args.admin_url, "/admin/logout", "POST", hdrs=hdrs)

    print(f"\nSUMMARY: {PASSED}/{PASSED + FAILED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
