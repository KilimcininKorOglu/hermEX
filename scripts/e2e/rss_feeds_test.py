#!/usr/bin/env python3
"""Live E2E suite for SSRF-guarded RSS/Atom feed folders and admin policy parity."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    body: bytes


@dataclass
class AdminSession:
    opener: urllib.request.OpenerDirector
    csrf: str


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


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
) -> HTTPResp:
    data: bytes | None = None
    hdrs = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=25) as resp:
            return HTTPResp(resp.status, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, err.read())


def parse_obj(resp: HTTPResp) -> dict[str, object]:
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> AdminSession:
    opener, cj = build_opener(insecure)
    resp = req_json(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    return AdminSession(opener, cookie_val(cj, "hermex_admin_csrf"))


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _cj = build_opener(insecure)
    resp = req_json(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed: HTTP {resp.status}")
    return opener


def adm_hdrs(sess: AdminSession) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def run_admin_policy_checks(adm: AdminSession, admin_url: str) -> None:
    r_get = req_json(adm.opener, "GET", f"{admin_url}/admin/rss-settings")
    orig = parse_obj(r_get)
    record("admin_rss_settings_get", r_get.status == 200 and "enabled" in orig, f"status={r_get.status}")
    if r_get.status != 200 or not orig:
        return
    try:
        next_max = 42 if orig.get("max_feeds_per_user") != 42 else 43
        r_put = req_json(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/rss-settings",
            headers=adm_hdrs(adm),
            payload={"max_feeds_per_user": next_max},
        )
        updated = parse_obj(r_put)
        record(
            "admin_rss_settings_roundtrip",
            r_put.status == 200 and updated.get("max_feeds_per_user") == next_max,
            f"status={r_put.status} got={updated.get('max_feeds_per_user')}",
        )
        r_bad = req_json(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/rss-settings",
            headers=adm_hdrs(adm),
            payload={"max_feeds_per_user": 0},
        )
        record("admin_rss_settings_reject_invalid", r_bad.status == 400, f"status={r_bad.status}")
    finally:
        patch_keys = (
            "enabled",
            "allow_internal_http",
            "http_timeout_sec",
            "min_refresh_sec",
            "default_refresh_sec",
            "max_feed_bytes",
            "max_feeds_per_user",
            "max_items_per_feed",
        )
        restore_body = {k: orig[k] for k in patch_keys if k in orig}
        r_restore = req_json(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/rss-settings",
            headers=adm_hdrs(adm),
            payload=restore_body,
        )
        restored = parse_obj(r_restore)
        record(
            "admin_rss_settings_restored",
            r_restore.status == 200 and restored.get("max_feeds_per_user") == orig.get("max_feeds_per_user"),
            f"status={r_restore.status} got={restored.get('max_feeds_per_user')}",
        )


def run_webmail_checks(base_url: str, user: str, password: str, insecure: bool) -> None:
    unauth, _cj = build_opener(insecure)
    r_u = req_json(unauth, "GET", f"{base_url}/api/v1/rss/feeds")
    record("webmail_rss_unauth_401", r_u.status == 401, f"status={r_u.status}")

    wm = webmail_login(base_url, user, password, insecure)
    r_st = req_json(wm, "GET", f"{base_url}/api/v1/rss/settings")
    st_obj = parse_obj(r_st)
    record("webmail_rss_settings_200", r_st.status == 200 and "maxFeedsPerUser" in st_obj, f"status={r_st.status}")

    r_list = req_json(wm, "GET", f"{base_url}/api/v1/rss/feeds")
    list_obj = parse_obj(r_list)
    record("webmail_rss_list_array", r_list.status == 200 and isinstance(list_obj.get("feeds"), list), f"status={r_list.status}")

    blocked_urls = [
        ("ssrf_loopback", "http://127.0.0.1/rss.xml"),
        ("ssrf_metadata", "https://169.254.169.254/latest/meta-data/"),
        ("ssrf_file_scheme", "file:///etc/passwd"),
    ]
    for name, bad_url in blocked_urls:
        r_bad = req_json(wm, "POST", f"{base_url}/api/v1/rss/feeds", payload={"name": "Bad", "url": bad_url})
        record(f"webmail_rss_reject_{name}", r_bad.status == 400, f"status={r_bad.status}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="RSS/Atom feed folders live E2E test")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    adm = admin_login(args.admin_url.rstrip("/"), args.admin_user, args.admin_password, args.insecure)
    run_admin_policy_checks(adm, args.admin_url.rstrip("/"))
    run_webmail_checks(args.base_url.rstrip("/"), args.user, args.password, args.insecure)
    failed = [item for item in RESULTS if not item[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
