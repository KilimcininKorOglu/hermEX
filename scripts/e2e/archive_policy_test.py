#!/usr/bin/env python3
"""Live E2E suite for encrypted archive and zip-bomb policy (Admin UI/API + SMTP)."""

from __future__ import annotations

import argparse
import http.cookiejar
import io
import json
import smtplib
import ssl
import struct
import sys
import urllib.error
import urllib.request
import zipfile
import zlib
from email.message import EmailMessage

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


def build_encrypted_zip_bytes(entry_name: str, payload: bytes) -> bytes:
    """Builds a minimal ZIP with general-purpose encryption flag bit 0 set."""
    name_b = entry_name.encode("utf-8")
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    enc_data = b"\x00" * 12 + payload
    local_hdr = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50, 20, 0x0001, 0, 0, 0, crc, len(enc_data), len(payload), len(name_b), 0,
    )
    central_hdr = struct.pack(
        "<IHHHHHHIIIHHHHHII",
        0x02014B50, 20, 20, 0x0001, 0, 0, 0, crc, len(enc_data), len(payload), len(name_b), 0, 0, 0, 0, 0, 0,
    )
    cd_offset = len(local_hdr) + len(name_b) + len(enc_data)
    cd_size = len(central_hdr) + len(name_b)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, cd_size, cd_offset, 0)
    return local_hdr + name_b + enc_data + central_hdr + name_b + eocd


def build_ratio_bomb_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("zeros.txt", b"0" * (256 * 1024))
    return buf.getvalue()


def send_smtp_attachment(host: str, port: int, sender: str, rcpt: str, filename: str, blob: bytes) -> tuple[bool, str]:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = rcpt
    msg["Subject"] = "archive-policy-e2e"
    msg.set_content("archive policy test payload")
    msg.add_attachment(blob, maintype="application", subtype="zip", filename=filename)
    try:
        with smtplib.SMTP(host, port, timeout=20) as client:
            client.ehlo("e2e.local")
            client.send_message(msg, from_addr=sender, to_addrs=[rcpt])
        return True, "250 OK"
    except smtplib.SMTPResponseException as err:
        return False, f"{err.smtp_code} {err.smtp_error.decode('utf-8', errors='replace')}"
    except OSError as err:
        return False, str(err)


def test_admin_api_roundtrip(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    api_hdrs: dict[str, str],
    domain: str,
) -> dict[str, object] | None:
    st, html = http_call(opener, "GET", f"{admin_url}/admin/ui/avquarantine")
    record("ui_panel_present", st == 200 and 'id="archive-policy-panel"' in html, f"status={st}")

    st_csrf, _ = http_call(
        opener, "POST", f"{admin_url}/admin/ui/avquarantine/archive-policy",
        headers={"Content-Type": "application/x-www-form-urlencoded"}, data=b"",
    )
    record("missing_csrf_rejected", st_csrf == 403, f"status={st_csrf}")

    st_get, body_get = http_call(opener, "GET", f"{admin_url}/admin/av-quarantine/archive-policy")
    if st_get != 200:
        record("rest_get_global", False, f"status={st_get}")
        return None
    orig = json.loads(body_get)
    record("rest_get_global", "encrypted_action" in orig and "max_ratio" in orig, f"enc={orig.get('encrypted_action')}")

    bad = dict(orig)
    bad["max_ratio"] = 1
    st_bad, _ = http_call(
        opener, "PUT", f"{admin_url}/admin/av-quarantine/archive-policy",
        headers=api_hdrs, data=json.dumps(bad).encode("utf-8"),
    )
    record("invalid_max_ratio_rejected", st_bad == 400, f"status={st_bad}")

    st_doms, body_doms = http_call(opener, "GET", f"{admin_url}/admin/domains")
    dom_id = 0
    if st_doms == 200:
        for row in json.loads(body_doms):
            dname = str(row.get("Name", row.get("name", "")))
            if dname.lower() == domain.lower():
                dom_id = int(row.get("ID", row.get("id", 0)))
                break
    record("domain_override_lookup", dom_id > 0, f"status={st_doms} dom_id={dom_id}")
    if dom_id > 0:
        custom = dict(orig)
        custom["encrypted_action"] = "reject"
        custom["bomb_action"] = "reject"
        custom["enabled"] = True
        st_put, _ = http_call(
            opener, "PUT", f"{admin_url}/admin/domains/{dom_id}/archive-policy",
            headers=api_hdrs, data=json.dumps(custom).encode("utf-8"),
        )
        record("domain_override_put", st_put == 200, f"status={st_put}")
        st_dget, body_dget = http_call(opener, "GET", f"{admin_url}/admin/domains/{dom_id}/archive-policy")
        dget_ok = st_dget == 200 and json.loads(body_dget).get("has_override") is True
        record("domain_override_get", dget_ok, f"status={st_dget}")
        st_del, _ = http_call(
            opener, "DELETE", f"{admin_url}/admin/domains/{dom_id}/archive-policy",
            headers=api_hdrs,
        )
        record("domain_override_reset", st_del == 200, f"status={st_del}")
    return orig


def main() -> int:
    parser = argparse.ArgumentParser(description="E2E test for encrypted archive and zip-bomb policy")
    parser.add_argument("--host", required=True)
    parser.add_argument("--smtp-port", type=int, default=25)
    parser.add_argument("--domain", default="hermesdns.com")
    parser.add_argument("--rcpt", default="alice@hermesdns.com")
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

    api_hdrs = {"Content-Type": "application/json", "X-CSRF-Token": csrf}
    orig = test_admin_api_roundtrip(opener, admin_url, api_hdrs, args.domain)
    if orig is None:
        return 1

    try:
        strict = dict(orig)
        strict["enabled"] = True
        strict["encrypted_action"] = "reject"
        strict["bomb_action"] = "reject"
        strict["max_ratio"] = 100
        st_set, _ = http_call(
            opener, "PUT", f"{admin_url}/admin/av-quarantine/archive-policy",
            headers=api_hdrs, data=json.dumps(strict).encode("utf-8"),
        )
        record("enable_strict_reject_mode", st_set == 200, f"status={st_set}")

        enc_ok, enc_detail = send_smtp_attachment(
            args.host, args.smtp_port, "archive-e2e@external.example", args.rcpt,
            "secret.zip", build_encrypted_zip_bytes("secret.txt", b"hidden"),
        )
        record("smtp_reject_encrypted_zip", (not enc_ok) and "550" in enc_detail, enc_detail)

        bomb_ok, bomb_detail = send_smtp_attachment(
            args.host, args.smtp_port, "archive-e2e@external.example", args.rcpt,
            "bomb.zip", build_ratio_bomb_zip_bytes(),
        )
        record("smtp_reject_ratio_bomb", (not bomb_ok) and "550" in bomb_detail, bomb_detail)
    finally:
        http_call(
            opener, "PUT", f"{admin_url}/admin/av-quarantine/archive-policy",
            headers=api_hdrs, data=json.dumps(orig).encode("utf-8"),
        )

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\nSUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
