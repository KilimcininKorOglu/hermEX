#!/usr/bin/env python3
"""Live E2E test for the white-label CSS theme editor draft/publish/rollback flow."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from typing import Any


def build_opener() -> tuple[urllib.request.OpenerDirector, CookieJar]:
    jar = CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)), jar


def cookie_val(jar: CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return str(c.value)
    return ""


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    csrf: str = "",
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if csrf:
        headers["X-CSRF-Token"] = csrf
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return err.code, parsed


def main() -> int:
    admin_url = os.environ.get("HERMEX_ADMIN_URL", "https://admin.hermesdns.com").rstrip("/")
    web_url = os.environ.get("HERMEX_WEBMAIL_URL", "https://mail.hermesdns.com").rstrip("/")
    admin_user = os.environ["HERMEX_ADMIN_USER"]
    admin_pass = os.environ["HERMEX_ADMIN_PASS"]
    domain_id = int(os.environ.get("HERMEX_DOMAIN_ID", "1"))
    domain_name = os.environ.get("HERMEX_DOMAIN", "hermesdns.com")

    opener, jar = build_opener()
    status, login = req_json(
        opener,
        "POST",
        f"{admin_url}/admin/login",
        {"login": admin_user, "password": admin_pass},
    )
    if status != 200:
        raise RuntimeError(f"admin login failed: {status} {login}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError("missing hermex_admin_csrf cookie after login")

    # 1. Verify UI editor page loads with CSP-safe preview assets.
    ui_url = f"{admin_url}/admin/ui/branding/editor?scope=domain&id={domain_id}"
    with opener.open(ui_url, timeout=15) as resp:
        html = resp.read().decode("utf-8")
        if resp.status != 200 or "te-preview-stage" not in html:
            raise RuntimeError(f"editor UI check failed: status={resp.status}")

    # 2. Capture initial public branding.
    pub_url = f"{web_url}/api/v1/branding?domain={urllib.parse.quote(domain_name)}"
    pub_op, _ = build_opener()
    _, initial_pub = req_json(pub_op, "GET", pub_url)
    orig_app_name = str(initial_pub.get("app_name", ""))

    # 3. Reject unsafe CSS token.
    bad_status, _ = req_json(
        opener,
        "PUT",
        f"{admin_url}/admin/branding/editor/domain/{domain_id}/draft",
        {"border_radius": "999px; background:red"},
        csrf=csrf,
    )
    if bad_status != 400:
        raise RuntimeError(f"unsafe token should be 400, got {bad_status}")

    # 4. Save draft and confirm public endpoint does not leak it.
    marker = "E2E Theme Preview"
    st_draft, draft_state = req_json(
        opener,
        "PUT",
        f"{admin_url}/admin/branding/editor/domain/{domain_id}/draft",
        {
            "app_name": marker,
            "primary_color": "#0f766e",
            "button_text_color": "#ffffff",
            "border_radius": "lg",
            "font_family": "inter",
            "login_layout": "centered",
            "logo_align": "center",
            "logo_size": "lg",
            "sidebar_logo_mode": "logo-only",
        },
        csrf=csrf,
    )
    if st_draft != 200 or not draft_state.get("has_draft"):
        raise RuntimeError(f"draft save failed: {st_draft} {draft_state}")

    before_op, _ = build_opener()
    _, before_pub = req_json(before_op, "GET", pub_url)
    if before_pub.get("app_name") == marker:
        raise RuntimeError("draft leaked into public /api/v1/branding")

    # 5. Publish, verify public endpoint, then rollback to restore state.
    st_pub, _ = req_json(
        opener,
        "POST",
        f"{admin_url}/admin/branding/editor/domain/{domain_id}/publish",
        csrf=csrf,
    )
    if st_pub != 200:
        raise RuntimeError(f"publish failed: {st_pub}")

    after_op, _ = build_opener()
    _, after_pub = req_json(after_op, "GET", pub_url)
    if after_pub.get("app_name") != marker or after_pub.get("login_layout") != "centered":
        raise RuntimeError(f"published theme missing from public branding: {after_pub}")

    st_rb, rb_state = req_json(
        opener,
        "POST",
        f"{admin_url}/admin/branding/editor/domain/{domain_id}/rollback",
        csrf=csrf,
    )
    if st_rb != 200:
        raise RuntimeError(f"rollback failed: {st_rb}")
    if rb_state.get("previous", {}).get("app_name") != marker:
        raise RuntimeError(f"rollback did not preserve previous snapshot: {rb_state}")

    restored_op, _ = build_opener()
    _, restored_pub = req_json(restored_op, "GET", pub_url)
    if orig_app_name and restored_pub.get("app_name") != orig_app_name:
        raise RuntimeError(f"rollback mismatch: got {restored_pub.get('app_name')}, want {orig_app_name}")

    print("PASS: branding_theme_editor_test")
    return 0


if __name__ == "__main__":
    sys.exit(main())
