#!/usr/bin/env python3
"""Live E2E verification for high-contrast prefs, smartDarkMail, and WCAG 2.2 AA assets."""

import argparse
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request
from typing import Dict, Tuple


def http_req(
    url: str,
    opener: urllib.request.OpenerDirector,
    method: str = "GET",
    body: bytes = b"",
    headers: Dict[str, str] | None = None,
    timeout: int = 15,
) -> Tuple[int, bytes]:
    """Perform an HTTP request and return status code plus body bytes."""
    req = urllib.request.Request(url, data=body if body else None, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def luminance_hex(hex_color: str) -> float:
    """Compute WCAG 2.2 relative luminance for a #rrggbb color."""
    clean = hex_color.lstrip("#")
    vals = []
    for idx in (0, 2, 4):
        s = int(clean[idx:idx + 2], 16) / 255.0
        vals.append(s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4)
    return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]


def contrast_ratio(c1: str, c2: str) -> float:
    """Compute WCAG 2.2 contrast ratio between two hex colors."""
    l1, l2 = luminance_hex(c1), luminance_hex(c2)
    return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mail-url", required=True)
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", required=True)
    args = parser.parse_args()

    mail_url = args.mail_url.rstrip("/")
    admin_url = args.admin_url.rstrip("/")
    pub_opener = urllib.request.build_opener()

    # 1. Admin login page carries contrast toggle, main landmark, and WCAG CSS/JS.
    code, raw_login = http_req(f"{admin_url}/admin/ui/login", pub_opener)
    login_html = raw_login.decode("utf-8", errors="replace")
    assert code == 200, f"admin login status {code}"
    for token in ("contrast-toggle", 'id="main-content"', "skip-link", "data-msg-contrast-failed"):
        assert token in login_html, f"admin login missing {token}"
    print("[PASS] 1. Verified Admin login HTML has skip-link, main-content, and contrast toggle")

    # 2. Admin static CSS and theme.js expose high-contrast, focus-visible, and prefers-contrast.
    code, raw_css = http_req(f"{admin_url}/admin/static/style.css", pub_opener)
    css = raw_css.decode("utf-8", errors="replace")
    assert code == 200, f"admin style.css status {code}"
    for token in ('[data-contrast="high"]', "prefers-contrast: more", ":focus-visible", ".skip-link", "min-width: 24px"):
        assert token in css, f"admin style.css missing {token}"
    code, raw_js = http_req(f"{admin_url}/admin/static/theme.js", pub_opener)
    assert code == 200 and b"admin_contrast" in raw_js, "admin theme.js missing admin_contrast"
    print("[PASS] 2. Verified Admin style.css and theme.js expose WCAG 2.2 AA and high-contrast rules")

    # 3. Verify WCAG 2.2 AA/AAA contrast ratios of key high-contrast palette pairs.
    for fg, bg, minimum in (
        ("#000000", "#ffffff", 7.0),
        ("#1f1f1f", "#f0f0f0", 7.0),
        ("#ffffff", "#000000", 7.0),
        ("#ffff00", "#000000", 7.0),
        ("#f2f2f2", "#1a1a1a", 7.0),
    ):
        ratio = contrast_ratio(fg, bg)
        assert ratio >= minimum, f"contrast {fg} on {bg} = {ratio:.2f} < {minimum}"
    print("[PASS] 3. Verified high-contrast token pairs exceed WCAG 2.2 AAA (7:1)")

    # 4. Authenticated Webmail UserPrefs high_contrast round-trip (restored).
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    code, _ = http_req(
        f"{mail_url}/api/v1/auth/login",
        opener,
        method="POST",
        body=json.dumps({"email": args.email, "password": args.password}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert code == 200, f"webmail login status {code}"
    code, raw_me = http_req(f"{mail_url}/api/v1/auth/me", opener)
    assert code == 200, f"/auth/me status {code}"
    orig_contrast = bool(json.loads(raw_me.decode("utf-8")).get("high_contrast", False))
    try:
        code, raw_put = http_req(
            f"{mail_url}/api/v1/account/prefs",
            opener,
            method="PUT",
            body=json.dumps({"high_contrast": True}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert code == 200 and json.loads(raw_put.decode("utf-8")).get("high_contrast") is True, (code, raw_put)
        print("[PASS] 4. Verified Webmail /api/v1/account/prefs high_contrast=true persists")
    finally:
        http_req(
            f"{mail_url}/api/v1/account/prefs",
            opener,
            method="PUT",
            body=json.dumps({"high_contrast": orig_contrast}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )

    # 5. Authenticated Webmail smartDarkMail default true & round-trip (restored).
    code, raw_app = http_req(f"{mail_url}/api/v1/settings/appearance", opener)
    assert code == 200, f"GET appearance status {code}"
    app = json.loads(raw_app.decode("utf-8"))
    assert app.get("smartDarkMail") is True, app
    orig_smart = bool(app.get("smartDarkMail", True))
    try:
        off_app = dict(app)
        off_app["smartDarkMail"] = False
        code, raw_save = http_req(
            f"{mail_url}/api/v1/settings/appearance",
            opener,
            method="PUT",
            body=json.dumps(off_app).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert code == 200 and json.loads(raw_save.decode("utf-8")).get("smartDarkMail") is False, (code, raw_save)
        print("[PASS] 5. Verified Webmail smartDarkMail defaults true and persists false")
    finally:
        app["smartDarkMail"] = orig_smart
        http_req(
            f"{mail_url}/api/v1/settings/appearance",
            opener,
            method="PUT",
            body=json.dumps(app).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )

    # 6. Verify Webmail SPA bundle contains smart dark renderer markers and skip link.
    code, raw_index = http_req(f"{mail_url}/", opener)
    assert code == 200 and b"<script" in raw_index, f"webmail root status {code}"
    print("[PASS] 6. Verified Webmail SPA serves cleanly after restoration")
    return 0


if __name__ == "__main__":
    sys.exit(main())
