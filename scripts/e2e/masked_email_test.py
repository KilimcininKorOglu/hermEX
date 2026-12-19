#!/usr/bin/env python3
"""Live E2E suite for disposable masked email aliases."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import http.cookiejar
import json
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []
CAP_MASKED = "https://www.fastmail.com/dev/maskedemail"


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
    suffix = f" -> {detail}" if detail else ""
    print(f"[{label}] {name}{suffix}")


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


def adm_hdrs(sess: AdminSession) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> AdminSession:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    return AdminSession(opener, cookie_val(cj, "hermex_admin_csrf"))


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _cj = build_opener(insecure)
    resp = request(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed: HTTP {resp.status}")
    return opener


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
        return False, f"HTTP {resp.status}: {text[:160]}"
    for line in text.splitlines():
        if line.startswith("data:"):
            text = line[5:].strip()
            break
    parsed = parse_obj(HTTPResp(resp.status, text.encode("utf-8")))
    res = parsed.get("result")
    if not isinstance(res, dict):
        return False, text[:160]
    return not bool(res.get("isError")), extract_mcp_text(res)


def create_mcp_token(adm: AdminSession, admin_url: str, name: str, scope: str) -> tuple[int, str]:
    resp = request(adm.opener, "POST", f"{admin_url}/admin/mcp-tokens", headers=adm_hdrs(adm), payload={"name": name, "scope": scope})
    obj = parse_obj(resp)
    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
    tok_id = obj.get("id") if isinstance(obj.get("id"), int) else info.get("id")
    tok_val = obj.get("token")
    if resp.status not in (200, 201) or not isinstance(tok_id, int) or not isinstance(tok_val, str):
        raise RuntimeError(f"create mcp token ({scope}) failed: HTTP {resp.status} {obj}")
    return tok_id, tok_val


def test_admin_and_mcp(adm: AdminSession, base_url: str, admin_url: str, insecure: bool) -> dict[str, object]:
    anon, _cj = build_opener(insecure)
    r_unauth = request(anon, "GET", f"{base_url}/api/v1/masked-emails")
    record("masked_unauth_401", r_unauth.status == 401, f"HTTP {r_unauth.status}")

    r_get = request(adm.opener, "GET", f"{admin_url}/admin/masked-email-settings")
    orig = parse_obj(r_get)
    record("admin_masked_get", r_get.status == 200 and "max_per_user" in orig, f"HTTP {r_get.status}")

    r_bad = request(adm.opener, "PUT", f"{admin_url}/admin/masked-email-settings", headers=adm_hdrs(adm), payload={"max_per_user": 0})
    record("admin_masked_reject_zero", r_bad.status == 400, f"HTTP {r_bad.status}")

    r_put = request(adm.opener, "PUT", f"{admin_url}/admin/masked-email-settings", headers=adm_hdrs(adm), payload={"max_per_user": 150})
    upd = parse_obj(r_put)
    record("admin_masked_put", r_put.status == 200 and upd.get("max_per_user") == 150, f"HTTP {r_put.status}")

    stamp = int(time.time())
    ro_id, ro_tok = create_mcp_token(adm, admin_url, f"e2e-mask-ro-{stamp}", "read")
    rw_id, rw_tok = create_mcp_token(adm, admin_url, f"e2e-mask-rw-{stamp}", "read_write")
    opener, _cj = build_opener(insecure)
    try:
        ok_ro, text_ro = mcp_call(opener, admin_url, ro_tok, "show_masked_email_settings", {})
        ro_obj = json.loads(text_ro) if ok_ro and text_ro.startswith("{") else {}
        record("mcp_ro_show_masked", ok_ro and ro_obj.get("max_per_user") == 150, text_ro[:180])

        ok_deny, text_deny = mcp_call(opener, admin_url, ro_tok, "set_masked_email_settings", {"max_per_user": 120})
        record("mcp_ro_deny_set_masked", not ok_deny, text_deny[:180])

        ok_rw, text_rw = mcp_call(opener, admin_url, rw_tok, "set_masked_email_settings", {"max_per_user": 140})
        rw_obj = json.loads(text_rw) if ok_rw and text_rw.startswith("{") else {}
        record("mcp_rw_set_masked", ok_rw and rw_obj.get("max_per_user") == 140, text_rw[:180])
    finally:
        request(adm.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{ro_id}", headers=adm_hdrs(adm))
        request(adm.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{rw_id}", headers=adm_hdrs(adm))
    return orig


def basic_auth_header(user: str, password: str) -> dict[str, str]:
    tok = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {tok}"}


def test_jmap_session_and_get(base_url: str, user: str, password: str, alias_id: str, insecure: bool) -> None:
    opener, _cj = build_opener(insecure)
    hdrs = basic_auth_header(user, password)
    r_sess = request(opener, "GET", f"{base_url}/jmap/session", headers=hdrs)
    sess = parse_obj(r_sess)
    caps = sess.get("capabilities")
    has_cap = isinstance(caps, dict) and CAP_MASKED in caps
    record("jmap_masked_capability", r_sess.status == 200 and has_cap, f"HTTP {r_sess.status}")
    prim = sess.get("primaryAccounts") if isinstance(sess.get("primaryAccounts"), dict) else {}
    acct_id = str(prim.get("urn:ietf:params:jmap:core", ""))
    payload = {
        "using": ["urn:ietf:params:jmap:core", CAP_MASKED],
        "methodCalls": [["MaskedEmail/get", {"accountId": acct_id, "ids": [alias_id]}, "m0"]],
    }
    r_api = request(opener, "POST", f"{base_url}/jmap/api", headers=hdrs, payload=payload)
    body = r_api.body.decode("utf-8", errors="replace")
    record("jmap_masked_get", r_api.status == 200 and alias_id in body, f"HTTP {r_api.status}")


def smtp_rcpt_check(host: str, user: str, password: str, rcpt: str, insecure: bool) -> tuple[int, str]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with smtplib.SMTP(host, 587, timeout=20) as srv:
        srv.ehlo()
        srv.starttls(context=ctx)
        srv.ehlo()
        srv.login(user, password)
        srv.mail(user)
        code, msg = srv.rcpt(rcpt)
        srv.rset()
        return code, msg.decode("utf-8", errors="replace")


def smtp_send_masked(host: str, user: str, password: str, mail_from: str, rcpt: str, marker: str, insecure: bool) -> tuple[bool, str]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    raw = (
        f"From: {mail_from}\r\nTo: {rcpt}\r\nSubject: Masked E2E {marker}\r\n"
        f"Message-ID: <e2e-mask-{marker}@hermesdns.com>\r\n\r\nMasked alias test body {marker}.\r\n"
    )
    try:
        with smtplib.SMTP(host, 587, timeout=20) as srv:
            srv.ehlo()
            srv.starttls(context=ctx)
            srv.ehlo()
            srv.login(user, password)
            srv.sendmail(mail_from, [rcpt], raw.encode("utf-8"))
        return True, "sent"
    except smtplib.SMTPException as err:
        return False, str(err)


def cleanup_msg(wm: urllib.request.OpenerDirector, base_url: str, marker: str) -> None:
    for folder in ("inbox", "trash"):
        obj = parse_obj(request(wm, "GET", f"{base_url}/api/v1/mail/{folder}"))
        emails = obj.get("emails")
        if not isinstance(emails, list):
            continue
        for em in emails:
            if isinstance(em, dict) and marker in str(em.get("subject", "")) and isinstance(em.get("id"), str):
                q = urllib.parse.urlencode({"id": em["id"]})
                request(wm, "DELETE", f"{base_url}/api/v1/mail/delete?{q}")


def has_identity(wm: urllib.request.OpenerDirector, base_url: str, addr: str) -> bool:
    obj = parse_obj(request(wm, "GET", f"{base_url}/api/v1/identities"))
    ids = obj.get("identities")
    return isinstance(ids, list) and any(str(x).lower() == addr.lower() for x in ids)


def test_masked_lifecycle(host: str, base_url: str, user: str, password: str, insecure: bool) -> None:
    wm = webmail_login(base_url, user, password, insecure)
    marker = str(int(time.time()))
    r_create = request(wm, "POST", f"{base_url}/api/v1/masked-emails", payload={"prefix": "e2e", "for_domain": "e2e.invalid", "description": f"E2E {marker}"})
    created = parse_obj(r_create)
    alias_id = str(created.get("id", ""))
    alias_email = str(created.get("email", ""))
    record("masked_create_201", r_create.status == 201 and bool(alias_id) and alias_email.startswith("e2e."), alias_email)
    if not alias_id:
        return
    test_jmap_session_and_get(base_url, user, password, alias_id, insecure)
    record("masked_identity_active", has_identity(wm, base_url, alias_email), alias_email)
    ok_send, send_detail = smtp_send_masked(host, user, password, alias_email, alias_email, marker, insecure)
    record("masked_smtp_send_and_deliver", ok_send, send_detail)
    cleanup_msg(wm, base_url, marker)
    verify_mute_and_delete(host, base_url, wm, user, password, alias_id, alias_email, insecure)


def verify_mute_and_delete(
    host: str,
    base_url: str,
    wm: urllib.request.OpenerDirector,
    user: str,
    password: str,
    alias_id: str,
    alias_email: str,
    insecure: bool,
) -> None:
    r_mute = request(wm, "PUT", f"{base_url}/api/v1/masked-emails/{alias_id}", payload={"state": "disabled"})
    record("masked_mute_200", r_mute.status == 200, f"HTTP {r_mute.status}")
    record("masked_identity_muted_absent", not has_identity(wm, base_url, alias_email), alias_email)
    code_m, msg_m = smtp_rcpt_check(host, user, password, alias_email, insecure)
    record("masked_smtp_muted_550", code_m == 550 and "5.1.1" in msg_m, f"{code_m} {msg_m}")
    r_unmute = request(wm, "PUT", f"{base_url}/api/v1/masked-emails/{alias_id}", payload={"state": "enabled"})
    record("masked_unmute_200", r_unmute.status == 200, f"HTTP {r_unmute.status}")
    r_del = request(wm, "DELETE", f"{base_url}/api/v1/masked-emails/{alias_id}")
    record("masked_delete_tombstone_200", r_del.status == 200, f"HTTP {r_del.status}")
    code_d, msg_d = smtp_rcpt_check(host, user, password, alias_email, insecure)
    record("masked_smtp_deleted_550", code_d == 550 and "5.1.1" in msg_d, f"{code_d} {msg_d}")
    r_rev = request(wm, "PUT", f"{base_url}/api/v1/masked-emails/{alias_id}", payload={"state": "enabled"})
    record("masked_revive_conflict_409", r_rev.status == 409, f"HTTP {r_rev.status}")


def restore_settings(adm: AdminSession, admin_url: str, orig: dict[str, object]) -> None:
    keys = ("enabled", "max_per_user", "default_format", "allow_custom_prefix", "allow_domain_aliases")
    payload = {k: orig[k] for k in keys if k in orig}
    if payload:
        request(adm.opener, "PUT", f"{admin_url}/admin/masked-email-settings", headers=adm_hdrs(adm), payload=payload)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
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
        orig = test_admin_and_mcp(adm, base_url, admin_url, args.insecure)
        test_masked_lifecycle(args.host, base_url, args.user, args.password, args.insecure)
    finally:
        if orig:
            restore_settings(adm, admin_url, orig)

    passed = sum(1 for _n, ok, _d in RESULTS if ok)
    total = len(RESULTS)
    print(f"Summary: {passed}/{total} PASS")
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
