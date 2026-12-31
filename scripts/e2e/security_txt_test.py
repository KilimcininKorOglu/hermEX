#!/usr/bin/env python3
"""Live E2E test for RFC 9116 /.well-known/security.txt, OpenPGP signing, and domain overrides."""

from __future__ import annotations

import datetime
import json
import os
import sys
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from typing import Any


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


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
) -> tuple[int, dict[str, str], bytes]:
    r = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with opener.open(r, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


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
        return st, json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return st, {"raw": raw.decode("utf-8", errors="replace")}


def login_admin(opener: urllib.request.OpenerDirector, jar: CookieJar, admin_url: str, user: str, pw: str) -> str:
    st, body = req_json(opener, "POST", f"{admin_url}/admin/login", {"login": user, "password": pw})
    assert st == 200, f"login failed: {st} {body}"
    csrf = cookie_val(jar, "hermex_admin_csrf")
    assert csrf, "missing hermex_admin_csrf"
    return csrf


def main() -> int:
    admin_url = os.environ.get("HERMEX_ADMIN_URL", "https://admin.hermesdns.com").rstrip("/")
    mail_url = os.environ.get("HERMEX_MAIL_URL", "https://mail.hermesdns.com").rstrip("/")
    admin_user = os.environ["HERMEX_ADMIN_USER"]
    admin_pass = os.environ["HERMEX_ADMIN_PASS"]
    override_domain_id = int(os.environ.get("HERMEX_OVERRIDE_DOMAIN_ID", "3"))

    anon, _ = build_opener()
    st, _ = req_json(anon, "GET", f"{admin_url}/admin/security-txt")
    assert st == 401, f"unauth GET returned {st}, want 401"

    opener, jar = build_opener()
    csrf = login_admin(opener, jar, admin_url, admin_user, admin_pass)
    st, _, ui_raw = req(opener, "GET", f"{admin_url}/admin/ui/security-center")
    assert st == 200 and b"security-txt-panel" in ui_raw, f"security-center UI check failed: {st}"

    st, orig_data = req_json(opener, "GET", f"{admin_url}/admin/security-txt?domain_id=0")
    assert st == 200, f"GET global security-txt failed: {st} {orig_data}"
    orig_pol = orig_data["policy"]

    expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    st, _ = req_json(
        opener, "PUT", f"{admin_url}/admin/security-txt",
        {"domain_id": 0, "enabled": True, "sign_mode": "unsigned", "contacts": ["http://bad.example.com"], "expires": expires},
        csrf=csrf,
    )
    assert st == 400, f"http:// Contact returned {st}, want 400"

    st, _ = req_json(
        opener, "PUT", f"{admin_url}/admin/security-txt",
        {"domain_id": 0, "enabled": True, "sign_mode": "unsigned", "contacts": ["mailto:sec@hermesdns.com"], "expires": past},
        csrf=csrf,
    )
    assert st == 400, f"past Expires returned {st}, want 400"

    no_redir = urllib.request.build_opener(NoRedirect())
    try:
        st, gen = req_json(
            opener, "POST", f"{admin_url}/admin/security-txt/key/generate",
            {"domain_id": 0, "algorithm": "curve25519", "expiry_days": 365}, csrf=csrf,
        )
        assert st == 200 and gen["policy"]["has_signing_key"], f"key generate failed: {st} {gen}"

        st, saved = req_json(
            opener, "PUT", f"{admin_url}/admin/security-txt",
            {
                "domain_id": 0, "enabled": True, "sign_mode": "managed",
                "contacts": ["mailto:postmaster@hermesdns.com"],
                "expires": expires,
                "auto_canonical": True,
                "publish_encryption_url": True,
                "preferred_languages": "en, tr",
            },
            csrf=csrf,
        )
        assert st == 200 and saved["policy"]["enabled"], f"PUT managed failed: {st} {saved}"

        st, hdrs, raw = req(no_redir, "GET", f"{mail_url}/.well-known/security.txt")
        text = raw.decode("utf-8", errors="replace")
        assert st == 200, f"mail security.txt returned {st}: {text}"
        assert "text/plain" in hdrs.get("content-type", ""), f"unexpected content-type: {hdrs}"
        assert "BEGIN PGP SIGNED MESSAGE" in text, f"missing PGP signature: {text}"
        assert "Canonical: https://mail.hermesdns.com/.well-known/security.txt" in text, f"missing canonical: {text}"
        assert "Encryption: https://mail.hermesdns.com/.well-known/security-pgp-key.asc" in text, f"missing encryption URL: {text}"

        st, hdrs, raw_admin = req(no_redir, "GET", f"{admin_url}/.well-known/security.txt")
        assert st == 200 and b"Canonical: https://admin.hermesdns.com/.well-known/security.txt" in raw_admin, f"admin security.txt failed: {st}"

        st, hdrs, _ = req(no_redir, "GET", f"{mail_url}/security.txt")
        assert st == 301 and hdrs.get("location") == "/.well-known/security.txt", f"legacy redirect failed: {st} {hdrs}"

        st, hdrs, key_raw = req(no_redir, "GET", f"{mail_url}/.well-known/security-pgp-key.asc")
        assert st == 200 and b"BEGIN PGP PUBLIC KEY BLOCK" in key_raw and b"PRIVATE KEY" not in key_raw, f"public key fetch failed: {st}"

        st, ov = req_json(
            opener, "PUT", f"{admin_url}/admin/security-txt",
            {
                "domain_id": override_domain_id, "enabled": True, "sign_mode": "unsigned",
                "contacts": ["mailto:admin@sanalofis.com.tr"], "expires": expires,
            },
            csrf=csrf,
        )
        assert st == 200 and ov["policy"]["domain_id"] == override_domain_id, f"domain override PUT failed: {st} {ov}"
        st, ov_list = req_json(opener, "GET", f"{admin_url}/admin/security-txt/overrides")
        assert st == 200 and any(int(p["domain_id"]) == override_domain_id for p in ov_list.get("overrides", [])), f"override list missing: {ov_list}"
    finally:
        req_json(opener, "DELETE", f"{admin_url}/admin/security-txt?domain_id={override_domain_id}", csrf=csrf)
        req_json(opener, "DELETE", f"{admin_url}/admin/security-txt/key?domain_id=0", csrf=csrf)
        restore_exp = ""
        if orig_pol.get("expires_at", 0) > 0:
            restore_exp = datetime.datetime.fromtimestamp(orig_pol["expires_at"] / 1000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        req_json(
            opener, "PUT", f"{admin_url}/admin/security-txt",
            {
                "domain_id": 0, "enabled": bool(orig_pol.get("enabled", False)),
                "sign_mode": "unsigned" if orig_pol.get("sign_mode") == "managed" else str(orig_pol.get("sign_mode", "unsigned")),
                "contacts": orig_pol.get("contacts") or [],
                "expires": restore_exp,
                "auto_canonical": bool(orig_pol.get("auto_canonical", True)),
                "canonical_urls": orig_pol.get("canonical_urls") or [],
                "publish_encryption_url": bool(orig_pol.get("publish_encryption_url", True)),
                "encryption_urls": orig_pol.get("encryption_urls") or [],
                "acknowledgments_urls": orig_pol.get("acknowledgments_urls") or [],
                "hiring_urls": orig_pol.get("hiring_urls") or [],
                "policy_urls": orig_pol.get("policy_urls") or [],
                "preferred_languages": str(orig_pol.get("preferred_languages", "")),
                "comments": orig_pol.get("comments") or [],
                "ext_fields": orig_pol.get("ext_fields") or [],
                "presigned_body": str(orig_pol.get("presigned_body", "")),
            },
            csrf=csrf,
        )

    print("PASS: security_txt_test")
    return 0


if __name__ == "__main__":
    sys.exit(main())
