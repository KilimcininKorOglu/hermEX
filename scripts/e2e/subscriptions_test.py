#!/usr/bin/env python3
"""Live E2E suite for RFC 8058 newsletter subscriptions & one-click unsubscribe manager."""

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
    return not bool(res.get("isError")), str(res)[:200]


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


def test_unauth_and_admin_settings(adm: Session, base_url: str, admin_url: str, insecure: bool) -> dict[str, object]:
    anon, _cj = build_opener(insecure)
    r_unauth = request(anon, "GET", f"{base_url}/api/v1/subscriptions")
    record("subscriptions_unauth_401", r_unauth.status == 401, f"HTTP {r_unauth.status}")

    r_get = request(adm.opener, "GET", f"{admin_url}/admin/unsubscribe-settings")
    orig = parse_obj(r_get)
    record("admin_unsubscribe_get", r_get.status == 200 and "enabled" in orig, f"HTTP {r_get.status}")

    r_bad = request(adm.opener, "PUT", f"{admin_url}/admin/unsubscribe-settings", headers=adm_hdrs(adm), payload={"http_timeout_sec": 1})
    record("admin_unsubscribe_reject_bad_timeout", r_bad.status == 400, f"HTTP {r_bad.status}")

    r_unk = request(adm.opener, "PUT", f"{admin_url}/admin/unsubscribe-settings", headers=adm_hdrs(adm), payload={"unknown_field": True})
    record("admin_unsubscribe_reject_unknown", r_unk.status == 400, f"HTTP {r_unk.status}")

    r_put = request(
        adm.opener,
        "PUT",
        f"{admin_url}/admin/unsubscribe-settings",
        headers=adm_hdrs(adm),
        payload={"http_timeout_sec": 12, "max_scan_messages": 2500},
    )
    updated = parse_obj(r_put)
    record(
        "admin_unsubscribe_put",
        r_put.status == 200 and updated.get("http_timeout_sec") == 12 and updated.get("max_scan_messages") == 2500,
        f"HTTP {r_put.status} {updated}",
    )
    return orig


def test_mcp_parity(adm: Session, admin_url: str, insecure: bool) -> None:
    stamp = int(time.time())
    ro_id, ro_tok = create_mcp_token(adm, admin_url, f"e2e-unsub-ro-{stamp}", "read")
    rw_id, rw_tok = create_mcp_token(adm, admin_url, f"e2e-unsub-rw-{stamp}", "read_write")
    opener, _cj = build_opener(insecure)
    try:
        ok_ro, detail_ro = mcp_call(opener, admin_url, ro_tok, "show_unsubscribe_settings", {})
        record("mcp_ro_show_unsubscribe", ok_ro and "http_timeout_sec" in detail_ro, detail_ro)

        ok_ro_write, detail_ro_write = mcp_call(opener, admin_url, ro_tok, "set_unsubscribe_settings", {"http_timeout_sec": 15})
        record("mcp_ro_deny_set_unsubscribe", not ok_ro_write, detail_ro_write)

        ok_rw, detail_rw = mcp_call(opener, admin_url, rw_tok, "set_unsubscribe_settings", {"http_timeout_sec": 14})
        record("mcp_rw_set_unsubscribe", ok_rw and "14" in detail_rw, detail_rw)
    finally:
        revoke_mcp_token(adm, admin_url, ro_id)
        revoke_mcp_token(adm, admin_url, rw_id)


def find_subscription(wm: urllib.request.OpenerDirector, base_url: str, key: str, include_archive: bool = False) -> dict[str, object] | None:
    suffix = "?includeArchive=1" if include_archive else ""
    resp = request(wm, "GET", f"{base_url}/api/v1/subscriptions{suffix}")
    if resp.status != 200:
        return None
    obj = parse_obj(resp)
    items = obj.get("items")
    if not isinstance(items, list):
        return None
    for item in items:
        if isinstance(item, dict) and item.get("key") == key:
            return item
    return None


def sample_newsletter_eml(recipient: str, marker: str, list_id: str) -> bytes:
    raw = (
        f"From: E2E Newsletter <news-{marker}@newsletter.invalid>\r\n"
        f"To: {recipient}\r\n"
        f"Subject: Weekly E2E Issue {marker}\r\n"
        f"Message-ID: <e2e-unsub-{marker}@newsletter.invalid>\r\n"
        f"List-Id: E2E Digest <{list_id}>\r\n"
        f"List-Unsubscribe: <https://newsletter.invalid/unsub/{marker}>\r\n"
        f"List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        f"Synthetic RFC 8058 E2E message {marker}\r\n"
    )
    return raw.encode("utf-8")


def cleanup_synthetic_mail(wm: urllib.request.OpenerDirector, base_url: str, msg_id: str) -> None:
    if not msg_id:
        return
    q = urllib.parse.urlencode({"id": msg_id})
    request(wm, "DELETE", f"{base_url}/api/v1/mail/delete?{q}")


def test_webmail_subscription_lifecycle(wm: urllib.request.OpenerDirector, base_url: str, user: str) -> None:
    r_idor = request(wm, "GET", f"{base_url}/api/v1/subscriptions?owner=other@example.com")
    record("subscriptions_idor_403", r_idor.status == 403, f"HTTP {r_idor.status}")

    stamp = int(time.time())
    marker = f"{stamp}"
    list_id = f"e2e-{marker}.newsletter.invalid"
    key = f"list:{list_id}"
    eml_b64 = base64.b64encode(sample_newsletter_eml(user, marker, list_id)).decode("ascii")
    r_imp = request(wm, "POST", f"{base_url}/api/v1/mail/import", payload={"file": eml_b64, "folder": "inbox"})
    record("import_synthetic_newsletter", r_imp.status == 200, f"HTTP {r_imp.status}")

    msg_id = ""
    try:
        sub = find_subscription(wm, base_url, key)
        ok_found = sub is not None and sub.get("method") == "http_link" and not bool(sub.get("oneClickAvailable"))
        record("subscriptions_list_strict_dkim_fallback", ok_found, str(sub)[:200])
        if sub and isinstance(sub.get("latestMessageId"), str):
            msg_id = str(sub["latestMessageId"])

        if msg_id:
            r_det = request(wm, "GET", f"{base_url}/api/v1/mail/message?id={urllib.parse.quote(msg_id)}")
            det = parse_obj(r_det)
            unsub = det.get("unsubscribe")
            ok_det = isinstance(unsub, dict) and unsub.get("key") == key and unsub.get("method") == "http_link"
            record("mail_detail_unsubscribe_banner_meta", ok_det, str(unsub)[:200])

            r_unsub = request(wm, "POST", f"{base_url}/api/v1/subscriptions/unsubscribe", payload={"key": key, "messageId": msg_id})
            unsub_obj = parse_obj(r_unsub)
            record(
                "unsubscribe_manual_fallback_recorded",
                r_unsub.status == 200 and unsub_obj.get("status") == "manual_required" and unsub_obj.get("method") == "http_link",
                str(unsub_obj)[:200],
            )

        r_arch = request(wm, "POST", f"{base_url}/api/v1/subscriptions/bulk-action", payload={"keys": [key], "action": "archive"})
        arch_obj = parse_obj(r_arch)
        record("subscriptions_bulk_archive", r_arch.status == 200 and arch_obj.get("affectedMessages") == 1, str(arch_obj))

        r_mark = request(wm, "POST", f"{base_url}/api/v1/subscriptions/bulk-action", payload={"keys": [key], "action": "mark_active"})
        record("subscriptions_mark_active", r_mark.status == 200, f"HTTP {r_mark.status}")

        r_del = request(
            wm,
            "POST",
            f"{base_url}/api/v1/subscriptions/bulk-action",
            payload={"keys": [key], "action": "delete", "includeArchive": True},
        )
        del_obj = parse_obj(r_del)
        record("subscriptions_bulk_delete", r_del.status == 200 and del_obj.get("affectedMessages") == 1, str(del_obj))
    finally:
        # Remove moved message from Trash to avoid polluting mailbox.
        r_trash = request(wm, "GET", f"{base_url}/api/v1/mail/trash")
        trash_obj = parse_obj(r_trash)
        emails = trash_obj.get("emails")
        if isinstance(emails, list):
            for em in emails:
                if isinstance(em, dict) and marker in str(em.get("subject", "")) and isinstance(em.get("id"), str):
                    cleanup_synthetic_mail(wm, base_url, str(em["id"]))


def restore_settings(adm: Session, admin_url: str, orig: dict[str, object]) -> None:
    keys = (
        "enabled",
        "allow_one_click_http",
        "allow_mailto",
        "require_dkim",
        "http_timeout_sec",
        "max_scan_messages",
        "allow_internal_http",
    )
    payload = {k: orig[k] for k in keys if k in orig}
    if payload:
        request(adm.opener, "PUT", f"{admin_url}/admin/unsubscribe-settings", headers=adm_hdrs(adm), payload=payload)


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
        orig = test_unauth_and_admin_settings(adm, base_url, admin_url, args.insecure)
        test_mcp_parity(adm, admin_url, args.insecure)
        wm = webmail_login(base_url, args.user, args.password, args.insecure)
        test_webmail_subscription_lifecycle(wm, base_url, args.user)
    finally:
        if orig:
            restore_settings(adm, admin_url, orig)

    passed = sum(1 for _n, ok, _d in RESULTS if ok)
    total = len(RESULTS)
    print(f"Summary: {passed}/{total} PASS")
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
