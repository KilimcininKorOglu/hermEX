#!/usr/bin/env python3
"""Live E2E verification for org storage analytics, usage metering, and chargeback reports."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def make_opener(insecure: bool) -> urllib.request.OpenerDirector:
    jar = http.cookiejar.CookieJar()
    handlers: list[Any] = [urllib.request.HTTPCookieProcessor(jar)]
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def req_raw(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    hdrs = {"Accept": "application/json"}
    data = None
    if body is not None:
        hdrs["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if headers:
        hdrs.update(headers)
    code, _, raw = req_raw(opener, method, url, data=data, headers=hdrs)
    text = raw.decode("utf-8", "replace")
    try:
        return code, json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        return code, text


def admin_login(opener: urllib.request.OpenerDirector, admin_url: str, user: str, password: str) -> str:
    form = urllib.parse.urlencode({"login": user, "password": password}).encode("utf-8")
    code, _, _ = req_raw(
        opener, "POST", f"{admin_url}/admin/ui/login",
        data=form, headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert code in (200, 302, 303), f"admin login status {code}"
    for handler in opener.handlers:
        if isinstance(handler, urllib.request.HTTPCookieProcessor):
            for ck in handler.cookiejar:
                if ck.name == "hermex_admin_csrf":
                    return ck.value
    raise AssertionError("missing hermex_admin_csrf cookie")


def verify_auditor_rbac(base: str, auditor_user: str, auditor_password: str, insecure: bool) -> None:
    aud_op = make_opener(insecure)
    aud_csrf = admin_login(aud_op, base, auditor_user, auditor_password)
    aud_hdrs = {"X-CSRF-Token": aud_csrf}
    ov_code, _ = req_json(aud_op, "GET", f"{base}/admin/storage-analytics/overview", headers=aud_hdrs)
    assert ov_code == 200, f"auditor overview expected 200, got {ov_code}"
    cb_code, _ = req_json(aud_op, "GET", f"{base}/admin/storage-analytics/chargeback", headers=aud_hdrs)
    assert cb_code == 200, f"auditor chargeback expected 200, got {cb_code}"
    wr_code, _ = req_json(
        aud_op, "PUT", f"{base}/admin/storage-analytics/rates/0",
        {"currency": "USD", "price_per_mailbox_cents": 100}, headers=aud_hdrs,
    )
    assert wr_code == 403, f"auditor rate write expected 403, got {wr_code}"
    st_code, _ = req_json(
        aud_op, "PUT", f"{base}/admin/storage-analytics/settings",
        {"enabled": True, "snapshot_hour_utc": 2, "inactive_days_default": 90, "retention_days": 365},
        headers=aud_hdrs,
    )
    assert st_code == 403, f"auditor settings write expected 403, got {st_code}"
    print("[PASS] 2. Auditor read-only access allowed and writes refused (403)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Storage analytics and chargeback live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--auditor-user", default="")
    parser.add_argument("--auditor-password", default="")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    base = args.admin_url.rstrip("/")
    unauth_op = make_opener(args.insecure)
    ua_code, _, _ = req_raw(unauth_op, "GET", f"{base}/admin/storage-analytics/overview")
    assert ua_code == 401, f"expected 401 unauth overview, got {ua_code}"
    print("[PASS] 1. Unauthenticated overview refused (401)")

    if args.auditor_user and args.auditor_password:
        verify_auditor_rbac(base, args.auditor_user, args.auditor_password, args.insecure)

    admin_op = make_opener(args.insecure)
    csrf = admin_login(admin_op, base, args.admin_user, args.admin_password)
    hdrs = {"X-CSRF-Token": csrf}

    rate_created = False
    try:
        bad_code, bad_body = req_json(
            admin_op, "PUT", f"{base}/admin/storage-analytics/rates/0",
            {"currency": "ZZ", "price_per_mailbox_cents": -1}, headers=hdrs,
        )
        assert bad_code == 400, f"expected 400 invalid rate, got {bad_code} {bad_body}"
        print("[PASS] 3. Invalid chargeback rate rejected (400)")

        rate_payload = {
            "currency": "USD",
            "price_per_mailbox_cents": 500,
            "price_per_shared_cents": 200,
            "included_gib_per_mailbox": 5,
            "price_per_gib_cents": 100,
            "price_per_1k_outbound_cents": 25,
        }
        up_code, up_body = req_json(admin_op, "PUT", f"{base}/admin/storage-analytics/rates/0", rate_payload, headers=hdrs)
        assert up_code == 200 and up_body.get("currency") == "USD", f"rate save failed: {up_code} {up_body}"
        rate_created = True
        print("[PASS] 4. Global chargeback rate plan saved")

        sn_code, sn_body = req_json(admin_op, "POST", f"{base}/admin/storage-analytics/snapshot", {}, headers=hdrs)
        assert sn_code == 200 and sn_body.get("mailboxes", 0) >= 1, f"snapshot failed: {sn_code} {sn_body}"
        print(f"[PASS] 5. Snapshot collected ({sn_body.get('mailboxes')} mailboxes)")

        ov_code, ov_body = req_json(admin_op, "GET", f"{base}/admin/storage-analytics/overview?days=30&inactive_days=90", headers=hdrs)
        assert ov_code == 200 and ov_body.get("total_mailboxes", 0) >= 1, f"overview failed: {ov_code} {ov_body}"
        assert "growth" in ov_body and "top_attachments" in ov_body and "inactive_mailboxes" in ov_body
        print("[PASS] 6. Overview JSON contains growth, attachments, inactive mailboxes, and volume")

        cb_code, cb_body = req_json(admin_op, "GET", f"{base}/admin/storage-analytics/chargeback?days=30", headers=hdrs)
        assert cb_code == 200 and len(cb_body.get("rows", [])) >= 1, f"chargeback json failed: {cb_code} {cb_body}"
        csv_code, csv_hdrs, csv_raw = req_raw(admin_op, "GET", f"{base}/admin/storage-analytics/chargeback?days=30&format=csv", headers=hdrs)
        assert csv_code == 200 and csv_hdrs.get("content-type", "").startswith("text/csv"), f"csv failed: {csv_code} {csv_hdrs}"
        assert b"snapshot_date,org_id,org_name" in csv_raw, f"unexpected csv body: {csv_raw[:200]!r}"
        print("[PASS] 7. Chargeback JSON and CSV verified")

        ui_code, _, ui_raw = req_raw(admin_op, "GET", f"{base}/admin/ui/storage-analytics")
        assert ui_code == 200 and b"/admin/ui/storage-analytics/settings" in ui_raw, f"UI page failed: {ui_code}"
        print("[PASS] 8. Admin UI storage analytics page rendered")
        return 0
    finally:
        if rate_created:
            req_raw(admin_op, "DELETE", f"{base}/admin/storage-analytics/rates/0", headers=hdrs)


if __name__ == "__main__":
    sys.exit(main())
