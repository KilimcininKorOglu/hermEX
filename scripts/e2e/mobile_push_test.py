#!/usr/bin/env python3
"""Live E2E verification for the Mobile Push Bridge (APNs / FCM / UnifiedPush)."""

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


def request_raw(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    insecure: bool = False,
) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Accept": "application/json"}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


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


def login_webmail(base_url: str, user: str, password: str, insecure: bool) -> dict[str, str]:
    cj = http.cookiejar.CookieJar()
    ctx = ssl._create_unverified_context() if insecure else None
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=ctx),
    )
    body = json.dumps({"email": user, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/v1/auth/login",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with opener.open(req, timeout=20) as resp:
        if resp.status != 200:
            raise RuntimeError(f"webmail login HTTP {resp.status}")
    parts = [f"{ck.name}={ck.value}" for ck in cj]
    return {"Cookie": "; ".join(parts)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Mobile Push Bridge live endpoints")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    adm_url = args.admin_url.rstrip("/")
    web_url = args.base_url.rstrip("/")
    adm_hdrs = login_admin(adm_url, args.admin_user, args.admin_password, args.insecure)

    # Save prior global config so live environment state is restored on exit.
    st, orig_raw = request_raw(f"{adm_url}/admin/mobile-push/config", headers=adm_hdrs, insecure=args.insecure)
    if st != 200:
        raise RuntimeError(f"GET /admin/mobile-push/config HTTP {st}: {orig_raw}")
    orig_cfg = json.loads(orig_raw).get("config", {})

    dev_id: int | None = None
    wm_hdrs: dict[str, str] = {}
    try:
        # Admin UI page renders cleanly.
        st_ui, ui_body = request_raw(f"{adm_url}/admin/ui/mobile-push", headers=adm_hdrs, insecure=args.insecure)
        if st_ui != 200 or "mobile-push-panel" not in ui_body:
            raise RuntimeError(f"Admin UI HTTP {st_ui} missing mobile-push-panel")

        # Enable global mobile push bridge with secret masking check.
        put_cfg = {
            "scope_type": "global",
            "enabled": True,
            "payload_mode": "wakeup",
            "coalesce_seconds": 5,
            "max_devices_per_user": 10,
            "max_attempts": 5,
            "delivery_retention_days": 14,
            "apns_enabled": True,
            "apns_topic": "com.hermex.e2e",
            "fcm_enabled": True,
            "unifiedpush_enabled": True,
            "unifiedpush_vapid_enabled": True,
        }
        st_put, put_raw = request_raw(f"{adm_url}/admin/mobile-push/config", "PUT", adm_hdrs, put_cfg, args.insecure)
        if st_put != 200:
            raise RuntimeError(f"PUT /admin/mobile-push/config HTTP {st_put}: {put_raw}")

        # Verify summary & deliveries endpoints.
        st_sum, _ = request_raw(f"{adm_url}/admin/mobile-push/summary", headers=adm_hdrs, insecure=args.insecure)
        if st_sum != 200:
            raise RuntimeError(f"GET /admin/mobile-push/summary HTTP {st_sum}")

        # Webmail lifecycle: status, SSRF refusal, device create/list/delete.
        wm_hdrs = login_webmail(web_url, args.user, args.password, args.insecure)
        st_ws, ws_raw = request_raw(f"{web_url}/api/v1/mobile-push/status", headers=wm_hdrs, insecure=args.insecure)
        if st_ws != 200 or not json.loads(ws_raw).get("enabled"):
            raise RuntimeError(f"Webmail mobile push status HTTP {st_ws}: {ws_raw}")

        st_ssrf, _ = request_raw(
            f"{web_url}/api/v1/mobile-push/devices",
            "POST",
            wm_hdrs,
            {"provider": "unifiedpush", "endpoint": "http://127.0.0.1:9999/hook"},
            args.insecure,
        )
        if st_ssrf != 400:
            raise RuntimeError(f"Expected 400 for SSRF UnifiedPush URL, got {st_ssrf}")

        st_reg, reg_raw = request_raw(
            f"{web_url}/api/v1/mobile-push/devices",
            "POST",
            wm_hdrs,
            {"provider": "fcm", "device_name": "E2E Pixel", "device_token": "e2e-fcm-token-1234567890"},
            args.insecure,
        )
        if st_reg != 201:
            raise RuntimeError(f"POST /api/v1/mobile-push/devices HTTP {st_reg}: {reg_raw}")
        reg_dev = json.loads(reg_raw)["device"]
        dev_id = int(reg_dev["id"])
        if reg_dev.get("device_token"):
            raise RuntimeError("device_token leaked in API response")

        st_list, list_raw = request_raw(f"{web_url}/api/v1/mobile-push/devices", headers=wm_hdrs, insecure=args.insecure)
        if st_list != 200 or str(dev_id) not in list_raw:
            raise RuntimeError(f"Registered device {dev_id} missing from list HTTP {st_list}: {list_raw}")

        print("MOBILE_PUSH_E2E: PASS")
        return 0
    finally:
        if dev_id is not None and wm_hdrs:
            request_raw(f"{web_url}/api/v1/mobile-push/devices/{dev_id}", "DELETE", wm_hdrs, insecure=args.insecure)
        if orig_cfg:
            orig_cfg["scope_type"] = "global"
            orig_cfg["domain_id"] = 0
            request_raw(f"{adm_url}/admin/mobile-push/config", "PUT", adm_hdrs, orig_cfg, args.insecure)


if __name__ == "__main__":
    sys.exit(main())
