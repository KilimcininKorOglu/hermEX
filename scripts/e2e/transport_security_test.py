#!/usr/bin/env python3
"""Live E2E test for HTTP/3 settings, TLS ECH rotation, and CSP/NEL reporting."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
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


def req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    r = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with opener.open(r, timeout=15) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read().decode("utf-8", errors="replace")


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    csrf: str = "",
) -> tuple[int, Any]:
    hdrs: dict[str, str] = {}
    body = None
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    st, _, raw = req(opener, method, url, body=body, headers=hdrs)
    if not raw.strip():
        return st, {}
    try:
        return st, json.loads(raw)
    except json.JSONDecodeError:
        return st, {"raw": raw}


def main() -> int:
    admin_url = os.environ.get("HERMEX_ADMIN_URL", "https://admin.hermesdns.com").rstrip("/")
    web_url = os.environ.get("HERMEX_WEBMAIL_URL", "https://mail.hermesdns.com").rstrip("/")
    admin_user = os.environ["HERMEX_ADMIN_USER"]
    admin_pass = os.environ["HERMEX_ADMIN_PASS"]
    pub_host = os.environ.get("HERMEX_ECH_PUBLIC_NAME", "mail.hermesdns.com")

    opener, jar = build_opener()
    st, body = req_json(opener, "POST", f"{admin_url}/admin/login", {"login": admin_user, "password": admin_pass})
    if st != 200:
        raise RuntimeError(f"admin login failed: {st} {body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError("missing hermex_admin_csrf cookie")

    # 1. Verify Reporting-Endpoints, NEL, and report-to CSP header on webmail.
    pub_op, _ = build_opener()
    st, hdrs, _ = req(pub_op, "GET", f"{web_url}/api/v1/branding")
    if st != 200:
        raise RuntimeError(f"branding GET failed: {st}")
    if "hermex-csp=" not in hdrs.get("reporting-endpoints", "") or "report-to hermex-csp" not in hdrs.get("content-security-policy", ""):
        raise RuntimeError(f"missing CSP reporting headers: {hdrs}")
    if "hermex-nel" not in hdrs.get("nel", ""):
        raise RuntimeError(f"missing NEL header: {hdrs}")

    # 2. Verify GET rejected (405) and bad MIME rejected (415).
    st_get, _, _ = req(pub_op, "GET", f"{web_url}/_reports/csp")
    if st_get != 405:
        raise RuntimeError(f"GET /_reports/csp = {st_get}, want 405")
    st_ct, _, _ = req(pub_op, "POST", f"{web_url}/_reports/csp", b"{}", {"Content-Type": "text/plain"})
    if st_ct != 415:
        raise RuntimeError(f"bad Content-Type = {st_ct}, want 415")

    # 3. Post CSP & NEL reports with query tokens; ensure 204 and query stripped.
    csp_payload = json.dumps({
        "csp-report": {
            "document-uri": f"{web_url}/inbox?token=e2e-secret-token#frag",
            "blocked-uri": "https://blocked.e2e.invalid/x.js?k=v",
            "effective-directive": "script-src",
            "disposition": "enforce",
            "status-code": 200,
        }
    }).encode("utf-8")
    st_csp, _, _ = req(pub_op, "POST", f"{web_url}/_reports/csp", csp_payload, {"Content-Type": "application/csp-report"})
    if st_csp != 204:
        raise RuntimeError(f"POST /_reports/csp = {st_csp}, want 204")

    nel_payload = json.dumps([
        {
            "type": "network-error",
            "url": f"{web_url}/api/v1/auth/me?secret=nel-tok",
            "body": {"type": "tcp.timed_out", "phase": "connection", "status_code": 0, "protocol": "h3"},
        }
    ]).encode("utf-8")
    st_nel, _, _ = req(pub_op, "POST", f"{web_url}/_reports/nel", nel_payload, {"Content-Type": "application/reports+json"})
    if st_nel != 204:
        raise RuntimeError(f"POST /_reports/nel = {st_nel}, want 204")

    st_rep, rep_list = req_json(opener, "GET", f"{admin_url}/admin/security/browser-reports?limit=10")
    if st_rep != 200 or not isinstance(rep_list, list) or not rep_list:
        raise RuntimeError(f"list browser reports failed: {st_rep} {rep_list}")
    serialized = json.dumps(rep_list)
    if "e2e-secret-token" in serialized or "nel-tok" in serialized:
        raise RuntimeError("query token leaked into stored browser reports")

    # 4. Rotate ECH key, confirm secret omitted & HTTPS record generated, then delete key.
    st_tr, orig_tr = req_json(opener, "GET", f"{admin_url}/admin/tls/transport")
    if st_tr != 200:
        raise RuntimeError(f"GET /admin/tls/transport failed: {st_tr}")
    orig_settings = orig_tr["settings"]

    key_id = 0
    try:
        updated = dict(orig_settings)
        updated["ech_enabled"] = True
        updated["ech_public_name"] = pub_host
        st_put, _ = req_json(opener, "PUT", f"{admin_url}/admin/tls/transport", updated, csrf=csrf)
        if st_put != 200:
            raise RuntimeError(f"PUT transport failed: {st_put}")
        st_rot, rot = req_json(opener, "POST", f"{admin_url}/admin/tls/ech-keys/rotate", {"public_name": pub_host}, csrf=csrf)
        if st_rot != 200 or "private_key" in json.dumps(rot):
            raise RuntimeError(f"ECH rotate failed or leaked private_key: {st_rot} {rot}")
        key_id = int(rot["id"])
        st_after, after_tr = req_json(opener, "GET", f"{admin_url}/admin/tls/transport")
        if st_after != 200 or f'ech="{rot["config_list_b64"]}"' not in str(after_tr.get("https_record", "")):
            raise RuntimeError(f"HTTPS record missing rotated ECH key: {after_tr}")
    finally:
        if key_id > 0:
            req_json(opener, "DELETE", f"{admin_url}/admin/tls/ech-keys/{key_id}", csrf=csrf)
        req_json(opener, "PUT", f"{admin_url}/admin/tls/transport", orig_settings, csrf=csrf)

    print("PASS: transport_security_test")
    return 0


if __name__ == "__main__":
    sys.exit(main())