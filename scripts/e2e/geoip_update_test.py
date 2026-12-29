#!/usr/bin/env python3
"""Live E2E suite for automatic GeoIP MMDB updater settings (Admin UI + REST)."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    label = "PASS" if ok else "FAIL"
    print(f"[{label}] {name}" + (f" -> {detail}" if detail else ""))


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )
    return opener, cj


def http_call(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=data, headers=dict(headers or {}), method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description="E2E test for automatic GeoIP MMDB updater settings")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    opener, cj = build_opener(args.insecure)
    login_body = json.dumps({"login": args.admin_user, "password": args.admin_password}).encode("utf-8")
    st, _ = http_call(
        opener, "POST", f"{admin_url}/admin/login",
        headers={"Content-Type": "application/json"}, data=login_body,
    )
    csrf = cookie_val(cj, "hermex_admin_csrf")
    if st not in (200, 204) or not csrf:
        record("admin_login", False, f"status={st}")
        return 1
    record("admin_login", True, f"status={st}")

    st_ui, html = http_call(opener, "GET", f"{admin_url}/admin/ui/security-center")
    record("ui_panel_present", st_ui == 200 and 'id="geoip-update-panel"' in html, f"status={st_ui}")

    st_csrf, _ = http_call(
        opener, "POST", f"{admin_url}/admin/ui/security-center/geoip",
        headers={"Content-Type": "application/x-www-form-urlencoded"}, data=b"",
    )
    record("missing_csrf_rejected", st_csrf == 403, f"status={st_csrf}")

    st_get, body_get = http_call(opener, "GET", f"{admin_url}/admin/security-center/geoip")
    if st_get != 200:
        record("rest_get", False, f"status={st_get}")
        return 1
    payload = json.loads(body_get)
    orig = payload["settings"]
    record("license_key_masked", "license_key" not in orig and "has_license_key" in orig, f"enabled={orig.get('enabled')}")

    api_hdrs = {"Content-Type": "application/json", "X-CSRF-Token": csrf}
    try:
        st_nocheck, _ = http_call(
            opener, "PUT", f"{admin_url}/admin/security-center/geoip",
            headers=api_hdrs,
            data=json.dumps({
                "enabled": True,
                "source_mode": "custom_url",
                "custom_url": "https://example.com/GeoLite2-City.tar.gz",
                "checksum_url": "",
                "expected_sha256": "",
                "allow_internal_url": False,
            }).encode("utf-8"),
        )
        record("custom_url_missing_checksum_rejected", st_nocheck == 400, f"status={st_nocheck}")

        st_ssrf, _ = http_call(
            opener, "PUT", f"{admin_url}/admin/security-center/geoip",
            headers=api_hdrs,
            data=json.dumps({
                "enabled": True,
                "source_mode": "custom_url",
                "custom_url": "http://127.0.0.1/GeoLite2-City.mmdb",
                "expected_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "allow_internal_url": False,
            }).encode("utf-8"),
        )
        record("ssrf_loopback_rejected", st_ssrf == 400, f"status={st_ssrf}")

        st_badsha, _ = http_call(
            opener, "PUT", f"{admin_url}/admin/security-center/geoip",
            headers=api_hdrs,
            data=json.dumps({"expected_sha256": "not-hex"}).encode("utf-8"),
        )
        record("invalid_sha256_rejected", st_badsha == 400, f"status={st_badsha}")

        st_ok, body_ok = http_call(
            opener, "PUT", f"{admin_url}/admin/security-center/geoip",
            headers=api_hdrs,
            data=json.dumps({
                "enabled": False,
                "source_mode": "maxmind",
                "edition_id": "GeoLite2-Country",
                "interval_hours": 24,
            }).encode("utf-8"),
        )
        ok_data = json.loads(body_ok) if st_ok == 200 else {}
        record("rest_put_roundtrip", st_ok == 200 and ok_data.get("edition_id") == "GeoLite2-Country", f"status={st_ok}")
    finally:
        restore = {
            "enabled": orig.get("enabled", False),
            "source_mode": orig.get("source_mode", "maxmind"),
            "edition_id": orig.get("edition_id", "GeoLite2-City"),
            "account_id": orig.get("account_id", ""),
            "custom_url": orig.get("custom_url", ""),
            "checksum_url": orig.get("checksum_url", ""),
            "expected_sha256": orig.get("expected_sha256", ""),
            "allow_internal_url": orig.get("allow_internal_url", False),
            "interval_hours": orig.get("interval_hours", 168),
        }
        http_call(opener, "PUT", f"{admin_url}/admin/security-center/geoip", headers=api_hdrs, data=json.dumps(restore).encode("utf-8"))

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\nSUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
