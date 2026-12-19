#!/usr/bin/env python3
"""Live E2E suite for privacy-preserving Webmail image proxy and tracker blocker."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import http.cookiejar
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass
class Session:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    status = "PASS" if ok else "FAIL"
    suffix = f" -> {detail}" if detail else ""
    print(f"[{status}] {name}{suffix}")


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


def request(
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
        with opener.open(req, timeout=30) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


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


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    return Session(opener, cookie_val(cj, "hermex_admin_csrf"))


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _cj = build_opener(insecure)
    resp = request(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed: HTTP {resp.status}")
    return opener


def adm_hdrs(sess: Session) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def extract_mcp_text(res: dict[str, object]) -> str:
    content = res.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        return str(content[0].get("text", ""))
    return str(res)


def mcp_call(opener: urllib.request.OpenerDirector, admin_url: str, token: str, tool: str, args: dict[str, object]) -> tuple[bool, str]:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    resp = request(opener, "POST", f"{admin_url}/admin/mcp", headers=hdrs, payload=body)
    text = resp.body.decode("utf-8", errors="replace")
    if resp.status != 200:
        return False, f"HTTP {resp.status}: {text[:200]}"
    for line in text.splitlines():
        if line.startswith("data:"):
            text = line[5:].strip()
            break
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return False, text[:200]
    res = parsed.get("result") if isinstance(parsed, dict) else None
    if not isinstance(res, dict):
        return False, str(parsed)[:200]
    return not bool(res.get("isError")), extract_mcp_text(res)


def create_mcp_token(adm: Session, admin_url: str, name: str, scope: str) -> tuple[int, str]:
    resp = request(adm.opener, "POST", f"{admin_url}/admin/mcp-tokens", headers=adm_hdrs(adm), payload={"name": name, "scope": scope})
    obj = parse_obj(resp)
    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
    tok_id = obj.get("id") if isinstance(obj.get("id"), int) else info.get("id")
    tok_val = obj.get("token")
    if resp.status not in (200, 201) or not isinstance(tok_id, int) or not isinstance(tok_val, str):
        raise RuntimeError(f"create mcp token ({scope}) failed: HTTP {resp.status} {obj}")
    return tok_id, tok_val


def revoke_mcp_token(adm: Session, admin_url: str, tok_id: int) -> None:
    request(adm.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=adm_hdrs(adm))


def test_admin_settings(adm: Session, base_url: str, admin_url: str, insecure: bool) -> dict[str, object]:
    anon, _cj = build_opener(insecure)
    r_unauth = request(anon, "GET", f"{base_url}/api/v1/privacy/image-proxy?t=invalid")
    record("proxy_unauth_401", r_unauth.status == 401, f"HTTP {r_unauth.status}")

    r_get = request(adm.opener, "GET", f"{admin_url}/admin/privacy-proxy-settings")
    orig = parse_obj(r_get)
    record("admin_privacy_get", r_get.status == 200 and "proxy_remote_images" in orig, f"HTTP {r_get.status}")

    r_bad = request(adm.opener, "PUT", f"{admin_url}/admin/privacy-proxy-settings", headers=adm_hdrs(adm), payload={"http_timeout_sec": 1})
    record("admin_privacy_reject_bad_timeout", r_bad.status == 400, f"HTTP {r_bad.status}")

    r_unk = request(adm.opener, "PUT", f"{admin_url}/admin/privacy-proxy-settings", headers=adm_hdrs(adm), payload={"unknown_field": True})
    record("admin_privacy_reject_unknown", r_unk.status == 400, f"HTTP {r_unk.status}")

    r_put = request(
        adm.opener,
        "PUT",
        f"{admin_url}/admin/privacy-proxy-settings",
        headers=adm_hdrs(adm),
        payload={"http_timeout_sec": 12, "cache_ttl_sec": 1800, "custom_block_domains": ["e2e-tracker.invalid"]},
    )
    updated = parse_obj(r_put)
    ok_put = r_put.status == 200 and updated.get("http_timeout_sec") == 12 and updated.get("cache_ttl_sec") == 1800
    record("admin_privacy_put", ok_put, f"HTTP {r_put.status} {updated}")
    return orig


def test_mcp_parity(adm: Session, admin_url: str, insecure: bool) -> None:
    stamp = int(time.time())
    ro_id, ro_tok = create_mcp_token(adm, admin_url, f"e2e-priv-ro-{stamp}", "read")
    rw_id, rw_tok = create_mcp_token(adm, admin_url, f"e2e-priv-rw-{stamp}", "read_write")
    opener, _cj = build_opener(insecure)
    try:
        ok_ro, detail_ro = mcp_call(opener, admin_url, ro_tok, "show_privacy_proxy_settings", {})
        ro_obj = json.loads(detail_ro) if ok_ro and detail_ro.startswith("{") else {}
        record("mcp_ro_show_privacy", ok_ro and ro_obj.get("http_timeout_sec") == 12, detail_ro[:240])

        ok_ro_write, detail_ro_write = mcp_call(opener, admin_url, ro_tok, "set_privacy_proxy_settings", {"http_timeout_sec": 15})
        record("mcp_ro_deny_set_privacy", not ok_ro_write, detail_ro_write[:240])

        ok_rw, detail_rw = mcp_call(opener, admin_url, rw_tok, "set_privacy_proxy_settings", {"http_timeout_sec": 14})
        rw_obj = json.loads(detail_rw) if ok_rw and detail_rw.startswith("{") else {}
        record("mcp_rw_set_privacy", ok_rw and rw_obj.get("http_timeout_sec") == 14, detail_rw[:240])
    finally:
        revoke_mcp_token(adm, admin_url, ro_id)
        revoke_mcp_token(adm, admin_url, rw_id)


def sample_tracker_eml(recipient: str, marker: str) -> bytes:
    html = (
        f"<html><body><p>Privacy E2E {marker}</p>"
        f'<img src="https://open.sendgrid.net/wf/open?m={marker}">'
        f'<img src="https://cdn.example.org/pixel.gif" width="1" height="1">'
        f'<img src="https://e2e-tracker.invalid/h.png" style="display:none">'
        f'<img src="https://cdn.example.org/hero.png?utm_source=e2e&id=7">'
        f'<a href="https://example.org/page?id=42&fbclid=xyz&utm_campaign=test#top">Open</a>'
        f"</body></html>"
    )
    raw = (
        f"From: Privacy E2E <e2e-{marker}@newsletter.invalid>\r\n"
        f"To: {recipient}\r\n"
        f"Subject: Privacy E2E {marker}\r\n"
        f"Message-ID: <e2e-priv-{marker}@newsletter.invalid>\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: text/html; charset=utf-8\r\n\r\n"
        f"{html}\r\n"
    )
    return raw.encode("utf-8")


def find_msg_id(wm: urllib.request.OpenerDirector, base_url: str, folder: str, marker: str) -> str:
    resp = request(wm, "GET", f"{base_url}/api/v1/mail/{folder}")
    obj = parse_obj(resp)
    emails = obj.get("emails")
    if not isinstance(emails, list):
        return ""
    for em in emails:
        if isinstance(em, dict) and marker in str(em.get("subject", "")) and isinstance(em.get("id"), str):
            return str(em["id"])
    return ""


def delete_msg(wm: urllib.request.OpenerDirector, base_url: str, msg_id: str) -> None:
    if msg_id:
        q = urllib.parse.urlencode({"id": msg_id})
        request(wm, "DELETE", f"{base_url}/api/v1/mail/delete?{q}")


def assert_rewritten_detail(wm: urllib.request.OpenerDirector, base_url: str, msg_id: str) -> None:
    r_det = request(wm, "GET", f"{base_url}/api/v1/mail/message?id={urllib.parse.quote(msg_id)}")
    det = parse_obj(r_det)
    body = str(det.get("body", ""))
    priv = det.get("privacy")
    ok_priv = (
        isinstance(priv, dict)
        and priv.get("blockedTrackers") == 3
        and priv.get("proxiedImages") == 1
        and int(priv.get("strippedParams", 0)) >= 3
        and bool(priv.get("autoLoadProxied"))
    )
    record("privacy_metadata_counts", ok_priv, str(priv))
    ok_body = (
        "/api/v1/privacy/image-proxy?t=" in body
        and "id=42" in body
        and "open.sendgrid.net" not in body
        and "e2e-tracker.invalid" not in body
        and "fbclid" not in body
        and "utm_source" not in body
    )
    record("privacy_body_rewritten", ok_body, body[:240])


def test_webmail_proxy_rewrite(wm: urllib.request.OpenerDirector, base_url: str, user: str) -> None:
    r_missing = request(wm, "GET", f"{base_url}/api/v1/privacy/image-proxy")
    record("proxy_missing_token_400", r_missing.status == 400, f"HTTP {r_missing.status}")

    r_bad = request(wm, "GET", f"{base_url}/api/v1/privacy/image-proxy?t=tampered.sig")
    record("proxy_tampered_token_403", r_bad.status == 403, f"HTTP {r_bad.status}")

    marker = str(int(time.time()))
    eml_b64 = base64.b64encode(sample_tracker_eml(user, marker)).decode("ascii")
    r_imp = request(wm, "POST", f"{base_url}/api/v1/mail/import", payload={"file": eml_b64, "folder": "inbox"})
    record("privacy_import_html_mail", r_imp.status == 200, f"HTTP {r_imp.status}")

    msg_id = ""
    try:
        msg_id = find_msg_id(wm, base_url, "inbox", marker)
        record("privacy_find_imported_mail", bool(msg_id), msg_id)
        if msg_id:
            assert_rewritten_detail(wm, base_url, msg_id)
    finally:
        if msg_id:
            delete_msg(wm, base_url, msg_id)
            trash_id = find_msg_id(wm, base_url, "trash", marker)
            if trash_id:
                delete_msg(wm, base_url, trash_id)


def restore_settings(adm: Session, admin_url: str, orig: dict[str, object]) -> None:
    keys = (
        "enabled",
        "proxy_remote_images",
        "block_trackers",
        "block_1x1_at_fetch",
        "strip_tracking_params",
        "max_image_bytes",
        "http_timeout_sec",
        "cache_ttl_sec",
        "allow_internal_http",
        "custom_block_domains",
        "custom_allow_domains",
    )
    payload = {k: orig[k] for k in keys if k in orig}
    if payload:
        request(adm.opener, "PUT", f"{admin_url}/admin/privacy-proxy-settings", headers=adm_hdrs(adm), payload=payload)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    adm = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    orig: dict[str, object] = {}
    try:
        orig = test_admin_settings(adm, base_url, admin_url, args.insecure)
        test_mcp_parity(adm, admin_url, args.insecure)
        wm = webmail_login(base_url, args.user, args.password, args.insecure)
        test_webmail_proxy_rewrite(wm, base_url, args.user)
    finally:
        if orig:
            restore_settings(adm, admin_url, orig)

    passed = sum(1 for _n, ok, _d in RESULTS if ok)
    total = len(RESULTS)
    print(f"Summary: {passed}/{total} PASS")
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
