#!/usr/bin/env python3
"""Live E2E verification for SMTP Partner Connectors and Direct Send CRUD + port 25 guard."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import smtplib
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


def check_forged_sender_refused(smtp_host: str, domain: str) -> None:
    try:
        with smtplib.SMTP(smtp_host, 25, timeout=10) as client:
            ehlo_code, _ = client.ehlo("e2e-check.example")
            if ehlo_code != 250:
                record("smtp_forged_hosted_sender_refused", False, f"ehlo={ehlo_code}")
                return
            code, _ = client.mail(f"spoof@{domain}")
            record("smtp_forged_hosted_sender_refused", code == 550, f"code={code}")
    except Exception as exc:
        record("smtp_forged_hosted_sender_refused", False, str(exc))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-base", required=True)
    ap.add_argument("--smtp-host", required=True)
    ap.add_argument("--admin-user", required=True)
    ap.add_argument("--admin-pass", required=True)
    ap.add_argument("--domain", required=True)
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    op, jar = make_opener(args.insecure)
    st, _ = http_json(op, f"{args.admin_base}/admin/login", "POST", {"login": args.admin_user, "password": args.admin_pass})
    csrf = cookie_val(jar, "hermex_admin_csrf") if st == 200 else ""
    record("admin_login", st == 200 and bool(csrf), f"HTTP {st}")
    if not csrf:
        return 1
    hdr = {"X-CSRF-Token": csrf}

    st, lraw = http_json(op, f"{args.admin_base}/admin/smtp-connectors", hdrs=hdr)
    record("list_non_null", st == 200 and isinstance(json.loads(lraw).get("connectors"), list), f"HTTP {st}")

    st, _ = http_json(op, f"{args.admin_base}/admin/smtp-connectors", "POST", {
        "name": f"bad-{uuid.uuid4().hex[:6]}", "connector_type": "direct_send", "enabled": True, "require_tls": True,
    }, hdr)
    record("reject_anon_direct_send_without_cidr", st == 400, f"HTTP {st}")

    st, _ = http_json(op, f"{args.admin_base}/admin/smtp-connectors", "POST", {
        "name": f"badcert-{uuid.uuid4().hex[:6]}", "connector_type": "outbound_partner",
        "match_domains": ["partner.example"], "enabled": True, "require_tls": True, "require_cert": True,
    }, hdr)
    record("reject_require_cert_without_pin", st == 400, f"HTTP {st}")

    cid = 0
    try:
        name = f"e2e-partner-{uuid.uuid4().hex[:8]}"
        st, craw = http_json(op, f"{args.admin_base}/admin/smtp-connectors", "POST", {
            "name": name, "connector_type": "outbound_partner", "enabled": False, "priority": 50,
            "match_domains": ["*.partner.example"], "smarthost_host": "relay.partner.example", "smarthost_port": 587,
            "smarthost_encryption": "starttls", "require_tls": True, "require_cert": True,
            "cert_fingerprints": ["a" * 64], "cert_sans": ["*.partner.example"],
        }, hdr)
        obj = json.loads(craw) if st == 201 else {}
        cid = int(obj.get("id", 0) or 0)
        record("create_partner_connector", st == 201 and cid > 0, f"HTTP {st} id={cid}")
        if cid > 0:
            st, _ = http_json(op, f"{args.admin_base}/admin/smtp-connectors/{cid}", "PUT", {
                "name": name, "connector_type": "outbound_partner", "enabled": False, "priority": 40,
                "match_domains": ["*.partner.example"], "smarthost_host": "relay.partner.example", "smarthost_port": 587,
                "smarthost_encryption": "starttls", "require_tls": True, "require_cert": True,
                "cert_fingerprints": ["b" * 64], "cert_sans": ["*.partner.example"],
            }, hdr)
            record("update_partner_connector", st == 200, f"HTTP {st}")
    finally:
        if cid > 0:
            st, _ = http_json(op, f"{args.admin_base}/admin/smtp-connectors/{cid}", "DELETE", hdrs=hdr)
            record("cleanup_connector", st == 204, f"HTTP {st}")

    check_forged_sender_refused(args.smtp_host, args.domain)
    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
