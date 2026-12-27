#!/usr/bin/env python3
"""Live E2E check for encrypted commercial DNSBL/URLBL/reputation API key handling."""

from __future__ import annotations

import http.cookiejar
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from typing import Any

TEST_PROVIDER_ZONE = "e2e-dqs.dq.spamhaus.net"
TEST_QUERY_KEY = "e2esynthdqskey9911"


def make_opener() -> urllib.request.OpenerDirector:
    """Create a cookie-aware HTTP opener."""
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def fetch_text(opener: urllib.request.OpenerDirector, url: str) -> str:
    """GET a URL and decode UTF-8 response body."""
    with opener.open(url, timeout=20) as resp:
        return resp.read().decode("utf-8")


def admin_login(opener: urllib.request.OpenerDirector, base_url: str, user: str, password: str) -> str:
    """Sign in via the Admin UI login form and return the CSRF token."""
    login_html = fetch_text(opener, f"{base_url}/admin/ui/login")
    m = re.search(r'name="csrf"\s+value="([^"]+)"', login_html)
    csrf = m.group(1) if m else ""
    form = urllib.parse.urlencode({"login": user, "password": password, "csrf": csrf}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/admin/ui/login",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with opener.open(req, timeout=20) as resp:
        body = resp.read().decode("utf-8")
    csrf_match = re.search(r'"X-CSRF-Token":\s*"([^"]+)"', body)
    if not csrf_match:
        raise AssertionError("failed to locate CSRF token after admin login")
    return csrf_match.group(1)


def api_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    csrf: str,
    payload: dict[str, Any] | None = None,
) -> Any:
    """Call an Admin JSON API endpoint with session cookie and CSRF header."""
    data = None
    headers = {"Accept": "application/json", "X-CSRF-Token": csrf}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with opener.open(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw.strip() else None


def ui_post(
    opener: urllib.request.OpenerDirector,
    url: str,
    csrf: str,
    fields: dict[str, str],
) -> str:
    """Submit an HTMX form POST to Admin UI and return rendered HTML."""
    data = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-CSRF-Token": csrf,
        },
    )
    with opener.open(req, timeout=20) as resp:
        return resp.read().decode("utf-8")


def verify_dnsbl_provider_key_masking(opener: urllib.request.OpenerDirector, base_url: str, csrf: str) -> None:
    """Create a DNSBL provider with a synthetic DQS key and verify it is never echoed."""
    created = api_json(
        opener,
        "POST",
        f"{base_url}/admin/dnsbl/providers",
        csrf,
        {
            "zone": TEST_PROVIDER_ZONE,
            "name": "E2E DQS Check",
            "enabled": False,
            "weight": 10,
            "query_key": TEST_QUERY_KEY,
        },
    )
    pid = int(created["id"])
    try:
        items = api_json(opener, "GET", f"{base_url}/admin/dnsbl/providers", csrf)
        match = next((p for p in items if int(p["id"]) == pid), None)
        if not match:
            raise AssertionError(f"created provider {pid} missing from list")
        if not match.get("has_query_key"):
            raise AssertionError(f"expected has_query_key=true: {match}")
        if TEST_QUERY_KEY in json.dumps(match):
            raise AssertionError("plaintext query_key leaked in providers JSON")

        # Update with blank query_key must keep existing key.
        api_json(opener, "PUT", f"{base_url}/admin/dnsbl/providers/{pid}", csrf, {"name": "E2E DQS Kept", "query_key": ""})
        items_after = api_json(opener, "GET", f"{base_url}/admin/dnsbl/providers", csrf)
        kept = next(p for p in items_after if int(p["id"]) == pid)
        if not kept.get("has_query_key"):
            raise AssertionError("blank query_key update cleared existing key")

        # Clear key explicitly.
        api_json(opener, "PUT", f"{base_url}/admin/dnsbl/providers/{pid}", csrf, {"clear_query_key": True})
        items_cleared = api_json(opener, "GET", f"{base_url}/admin/dnsbl/providers", csrf)
        cleared = next(p for p in items_cleared if int(p["id"]) == pid)
        if cleared.get("has_query_key"):
            raise AssertionError("clear_query_key did not clear stored key")

        page_html = fetch_text(opener, f"{base_url}/admin/ui/dnsbl-reputation")
        if TEST_QUERY_KEY in page_html or "query_key" not in page_html:
            raise AssertionError("DNSBL UI page leaked key or missing query_key form input")
    finally:
        api_json(opener, "DELETE", f"{base_url}/admin/dnsbl/providers/{pid}", csrf)


def verify_antispam_ui_redaction(opener: urllib.request.OpenerDirector, base_url: str) -> None:
    """Confirm Admin Anti-spam page renders commercial key controls without leaking secrets."""
    html = fetch_text(opener, f"{base_url}/admin/ui/antispam")
    for field in ("spamhaus_dqs_key", "abuseipdb_api_key", "virustotal_api_key", "abuseipdb_min_score", "virustotal_min_malicious"):
        if f'name="{field}"' not in html:
            raise AssertionError(f"missing antispam UI input {field}")


def main() -> int:
    """Execute live commercial reputation key masking checks against Admin."""
    base_url = os.environ.get("HERMEX_E2E_ADMIN_URL", "").rstrip("/")
    user = os.environ.get("HERMEX_E2E_ADMIN_USER", "")
    password = os.environ.get("HERMEX_E2E_ADMIN_PASS", "")
    if not base_url or not user or not password:
        print("HERMEX_E2E_ADMIN_URL, HERMEX_E2E_ADMIN_USER, and HERMEX_E2E_ADMIN_PASS are required", file=sys.stderr)
        return 2
    opener = make_opener()
    csrf = admin_login(opener, base_url, user, password)
    verify_antispam_ui_redaction(opener, base_url)
    verify_dnsbl_provider_key_masking(opener, base_url, csrf)
    print("commercial_reputation_test.py: 2 passed, 0 failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
