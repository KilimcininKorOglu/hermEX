#!/usr/bin/env python3
"""Live E2E verification for Webmail self-service alias requests and DomainAdmin approval."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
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


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )
    return op, jar


def cookie_val(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    return ""


def http_json(
    op: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (hdrs or {}).items():
        req.add_header(k, v)
    try:
        with op.open(req, timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def login_admin(base: str, user: str, password: str, insecure: bool) -> tuple[urllib.request.OpenerDirector, dict[str, str]] | None:
    op, jar = make_opener(insecure)
    st, _ = http_json(op, f"{base}/admin/login", "POST", {"login": user, "password": password})
    csrf = cookie_val(jar, "hermex_admin_csrf") if st == 200 else ""
    if not csrf:
        return None
    return op, {"X-CSRF-Token": csrf}


def login_webmail(base: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector | None:
    op, _ = make_opener(insecure)
    st, _ = http_json(op, f"{base}/api/v1/auth/login", "POST", {"email": user, "password": password})
    return op if st == 200 else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-base", required=True)
    ap.add_argument("--webmail-base", required=True)
    ap.add_argument("--sys-user", required=True)
    ap.add_argument("--sys-pass", required=True)
    ap.add_argument("--dom-admin-user", required=True)
    ap.add_argument("--dom-admin-pass", required=True)
    ap.add_argument("--user-email", required=True)
    ap.add_argument("--user-pass", required=True)
    ap.add_argument("--domain", required=True)
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    sys_sess = login_admin(args.admin_base, args.sys_user, args.sys_pass, args.insecure)
    record("sys_admin_login", sys_sess is not None)
    da_sess = login_admin(args.admin_base, args.dom_admin_user, args.dom_admin_pass, args.insecure)
    record("dom_admin_login", da_sess is not None)
    user_op = login_webmail(args.webmail_base, args.user_email, args.user_pass, args.insecure)
    record("webmail_user_login", user_op is not None)
    if not sys_sess or not da_sess or not user_op:
        return 1

    sys_op, sys_hdr = sys_sess
    da_op, da_hdr = da_sess
    st, orig_raw = http_json(sys_op, f"{args.admin_base}/admin/alias-requests/settings", hdrs=sys_hdr)
    orig = json.loads(orig_raw) if st == 200 else {}
    record("get_orig_settings", st == 200, f"HTTP {st}")

    alias = f"e2e-alias-{uuid.uuid4().hex[:8]}@{args.domain}"
    req_id = 0
    try:
        st, _ = http_json(sys_op, f"{args.admin_base}/admin/alias-requests/settings", "PUT", {
            "enabled": True, "allow_temporary": True, "max_pending_per_user": 5, "max_temporary_days": 30, "request_ttl_hours": 24,
        }, sys_hdr)
        record("enable_alias_requests", st == 200, f"HTTP {st}")

        st, c_raw = http_json(user_op, f"{args.webmail_base}/api/v1/alias-requests", "POST", {
            "alias": alias, "reason": "Live E2E check", "durationDays": 7,
        })
        created = json.loads(c_raw) if st == 201 else {}
        req_id = int(created.get("id", 0) or 0)
        record("webmail_submit_request", st == 201 and req_id > 0, f"HTTP {st} alias={alias}")

        st, l_raw = http_json(da_op, f"{args.admin_base}/admin/approvals?action=alias_create&status=pending", hdrs=da_hdr)
        items = json.loads(l_raw).get("approvals", []) if st == 200 else []
        seen = any(int(it.get("id", 0)) == req_id for it in items)
        record("domain_admin_sees_pending", st == 200 and seen, f"HTTP {st} seen={seen}")

        st, _ = http_json(da_op, f"{args.admin_base}/admin/approvals/{req_id}/approve", "POST", {"note": "E2E approved"}, da_hdr)
        record("domain_admin_approves", st == 200, f"HTTP {st}")

        st, u_raw = http_json(user_op, f"{args.webmail_base}/api/v1/alias-requests")
        active = json.loads(u_raw).get("aliases", []) if st == 200 else []
        found = any(it.get("alias") == alias and int(it.get("expiresAt", 0)) > 0 for it in active)
        record("temp_alias_active_with_expiry", st == 200 and found, f"HTTP {st} found={found}")
    finally:
        if orig:
            restore = {k: orig[k] for k in ("enabled", "allow_temporary", "max_pending_per_user", "max_temporary_days", "request_ttl_hours") if k in orig}
            st, _ = http_json(sys_op, f"{args.admin_base}/admin/alias-requests/settings", "PUT", restore, sys_hdr)
            record("restore_settings", st == 200, f"HTTP {st}")

    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
