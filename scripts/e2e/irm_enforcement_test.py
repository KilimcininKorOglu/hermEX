#!/usr/bin/env python3
"""Live E2E verification for Exchange IRM Enforcement & Dynamic Watermarking."""
from __future__ import annotations

import argparse
import http.cookiejar
import imaplib
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

BUILTIN_DNF_UUID = "00000000-0000-0000-0000-000000000000"
RESULTS: list[tuple[str, bool, str]] = []


@dataclass
class HttpResp:
    status: int
    body: str


@dataclass
class AdminSess:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPCookieProcessor(jar)]
    if insecure:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers), jar


def http_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
) -> HttpResp:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return HttpResp(resp.status, resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return HttpResp(exc.code, exc.read().decode("utf-8", errors="replace"))


def parse_obj(resp: HttpResp) -> dict[str, object]:
    if not resp.body:
        return {}
    try:
        obj = json.loads(resp.body)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def parse_list(resp: HttpResp) -> list[dict[str, object]]:
    if not resp.body:
        return []
    try:
        arr = json.loads(resp.body)
        if isinstance(arr, list):
            return [x for x in arr if isinstance(x, dict)]
        return []
    except ValueError:
        return []


def cookie_val(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    return ""


def login_admin(url: str, user: str, password: str, insecure: bool) -> AdminSess:
    opener, jar = make_opener(insecure)
    resp = http_json(opener, "POST", f"{url}/admin/login", payload={"login": user, "password": password})
    record("admin_login", resp.status == 200, f"status={resp.status}")
    return AdminSess(opener=opener, csrf=cookie_val(jar, "hermex_admin_csrf"))


def login_webmail(url: str, user: str, password: str, insecure: bool, label: str) -> urllib.request.OpenerDirector:
    opener, _jar = make_opener(insecure)
    resp = http_json(opener, "POST", f"{url}/api/v1/auth/login", payload={"email": user, "password": password})
    record(f"webmail_login_{label}", resp.status == 200, f"status={resp.status}")
    return opener


def admin_hdrs(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def find_message_by_subject(
    opener: urllib.request.OpenerDirector,
    webmail_url: str,
    subject: str,
    folder: str = "inbox",
    attempts: int = 15,
) -> str:
    for _attempt in range(attempts):
        resp = http_json(opener, "GET", f"{webmail_url}/api/v1/mail/{folder}?limit=25")
        data = parse_obj(resp)
        msgs = data.get("emails", [])
        if isinstance(msgs, list):
            for item in msgs:
                if isinstance(item, dict) and item.get("subject") == subject:
                    return str(item.get("id", ""))
        time.sleep(1.0)
    return ""


def delete_matching_messages(
    opener: urllib.request.OpenerDirector,
    webmail_url: str,
    folder: str,
    subject_prefix: str,
) -> None:
    resp = http_json(opener, "GET", f"{webmail_url}/api/v1/mail/{folder}?limit=50")
    data = parse_obj(resp)
    msgs = data.get("emails", [])
    if not isinstance(msgs, list):
        return
    for item in msgs:
        if isinstance(item, dict) and str(item.get("subject", "")).startswith(subject_prefix):
            delete_message(opener, webmail_url, str(item.get("id", "")))


def delete_message(opener: urllib.request.OpenerDirector, webmail_url: str, msg_id: str) -> None:
    if not msg_id:
        return
    q = urllib.parse.urlencode({"id": msg_id, "permanent": "true"})
    http_json(opener, "DELETE", f"{webmail_url}/api/v1/mail/delete?{q}")


def check_imap_placeholder(host: str, port: int, user: str, password: str, subject: str, secret_body: str, insecure: bool) -> None:
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    try:
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ctx)
        try:
            conn.login(user, password)
            conn.select("INBOX")
            typ, data = conn.search(None, "SUBJECT", f'"{subject}"')
            if typ != "OK" or not data or not data[0]:
                record("imap_placeholder", False, "message not found in INBOX")
                return
            msg_num = data[0].split()[-1]
            ftyp, fdata = conn.fetch(msg_num, "(RFC822)")
            raw = fdata[0][1].decode("utf-8", errors="replace") if ftyp == "OK" and fdata and isinstance(fdata[0], tuple) else ""
            ok = secret_body not in raw and "Information Rights Management" in raw
            record("imap_placeholder", ok, f"body_hidden={secret_body not in raw}")
        finally:
            conn.logout()
    except Exception as exc:
        record("imap_placeholder", False, f"err={exc}")


def check_admin_and_builtin(admin_url: str, sess: AdminSess) -> tuple[dict[str, object], int]:
    orig_resp = http_json(sess.opener, "GET", f"{admin_url}/admin/irm-settings")
    orig_cfg = parse_obj(orig_resp)
    record("admin_get_irm_settings", orig_resp.status == 200, f"status={orig_resp.status}")

    upd = http_json(
        sess.opener,
        "PUT",
        f"{admin_url}/admin/irm-settings",
        headers=admin_hdrs(sess),
        payload={
            "enabled": True,
            "external_policy": "allow_with_headers",
            "enforce_imap_pop3_jmap": True,
            "watermark_enabled": True,
            "watermark_text": "{email} | {template} | {date}",
            "watermark_opacity": 18,
        },
    )
    record("admin_set_irm_settings", upd.status == 200, f"status={upd.status}")

    tpl_list_resp = http_json(sess.opener, "GET", f"{admin_url}/admin/irm-templates")
    tpls = parse_list(tpl_list_resp)
    builtin = next((t for t in tpls if t.get("template_uuid") == BUILTIN_DNF_UUID), None)
    record("builtin_dnf_present", builtin is not None, f"count={len(tpls)}")

    custom_id = 0
    if builtin is not None:
        bid = int(str(builtin.get("id", 0)))
        del_b = http_json(sess.opener, "DELETE", f"{admin_url}/admin/irm-templates/{bid}", headers=admin_hdrs(sess))
        record("builtin_dnf_delete_blocked", del_b.status == 400, f"status={del_b.status}")

    c_resp = http_json(
        sess.opener,
        "POST",
        f"{admin_url}/admin/irm-templates",
        headers=admin_hdrs(sess),
        payload={
            "name": "E2E Temp IRM",
            "description": "temporary verification template",
            "reply_allowed": True,
            "reply_all_allowed": True,
            "watermark_enabled": True,
            "watermark_text": "{email} E2E",
            "enabled": True,
        },
    )
    c_obj = parse_obj(c_resp)
    if c_resp.status == 201 and c_obj.get("id"):
        custom_id = int(str(c_obj["id"]))
    record("admin_create_custom_irm_template", custom_id > 0, f"status={c_resp.status} id={custom_id}")
    return orig_cfg, custom_id


def run_webmail_and_imap_checks(args: argparse.Namespace, alice: urllib.request.OpenerDirector, bob: urllib.request.OpenerDirector) -> tuple[str, str]:
    tpl_resp = http_json(alice, "GET", f"{args.webmail_url}/api/v1/irm/templates")
    tpl_obj = parse_obj(tpl_resp)
    record("webmail_list_irm_templates", tpl_resp.status == 200 and bool(tpl_obj.get("enabled")), f"status={tpl_resp.status}")

    subject = f"IRM E2E {int(time.time())}"
    secret_body = f"SECRET-IRM-TOKEN-{int(time.time())}"
    send_resp = http_json(
        alice,
        "POST",
        f"{args.webmail_url}/api/v1/mail/send",
        payload={
            "to": [args.recipient],
            "subject": subject,
            "body": secret_body,
            "irmTemplateId": BUILTIN_DNF_UUID,
        },
    )
    record("webmail_send_protected", send_resp.status == 200, f"status={send_resp.status}")

    bob_id = find_message_by_subject(bob, args.webmail_url, subject)
    record("webmail_recipient_received", bool(bob_id), f"id={bob_id}")
    if not bob_id:
        return "", ""

    msg_resp = http_json(bob, "GET", f"{args.webmail_url}/api/v1/mail/message?id={urllib.parse.quote(bob_id)}")
    msg_obj = parse_obj(msg_resp)
    irm_meta = msg_obj.get("irm")
    has_wm = isinstance(irm_meta, dict) and bool(irm_meta.get("watermarkEnabled")) and args.recipient in str(irm_meta.get("watermarkText", ""))
    record("webmail_irm_watermark_meta", msg_resp.status == 200 and has_wm, f"irm={irm_meta}")

    exp_resp = http_json(bob, "GET", f"{args.webmail_url}/api/v1/mail/export?id={urllib.parse.quote(bob_id)}")
    record("webmail_export_blocked", exp_resp.status == 403, f"status={exp_resp.status}")

    src_resp = http_json(bob, "GET", f"{args.webmail_url}/api/v1/mail/source?id={urllib.parse.quote(bob_id)}")
    record("webmail_source_blocked", src_resp.status == 403, f"status={src_resp.status}")

    fwd_resp = http_json(
        bob,
        "POST",
        f"{args.webmail_url}/api/v1/mail/send",
        payload={
            "to": [args.sender],
            "subject": f"Fwd: {subject}",
            "body": "attempt forward",
            "sourceMessageId": bob_id,
            "responseAction": "forward",
        },
    )
    record("webmail_forward_blocked", fwd_resp.status == 403, f"status={fwd_resp.status}")

    check_imap_placeholder(args.imap_host, args.imap_port, args.recipient, args.recipient_pass, subject, secret_body, args.insecure)
    return bob_id, subject


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--webmail-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--sender", required=True)
    parser.add_argument("--sender-pass", required=True)
    parser.add_argument("--recipient", required=True)
    parser.add_argument("--recipient-pass", required=True)
    parser.add_argument("--imap-host", required=True)
    parser.add_argument("--imap-port", type=int, default=993)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_sess = login_admin(args.admin_url, args.admin_user, args.admin_pass, args.insecure)
    orig_cfg, custom_id = check_admin_and_builtin(args.admin_url, admin_sess)
    alice = login_webmail(args.webmail_url, args.sender, args.sender_pass, args.insecure, "sender")
    bob = login_webmail(args.webmail_url, args.recipient, args.recipient_pass, args.insecure, "recipient")

    bob_id = ""
    try:
        bob_id, _subject = run_webmail_and_imap_checks(args, alice, bob)
    finally:
        delete_message(bob, args.webmail_url, bob_id)
        delete_matching_messages(bob, args.webmail_url, "inbox", "IRM E2E ")
        delete_matching_messages(alice, args.webmail_url, "sent", "IRM E2E ")
        if custom_id > 0:
            http_json(admin_sess.opener, "DELETE", f"{args.admin_url}/admin/irm-templates/{custom_id}", headers=admin_hdrs(admin_sess))
        if orig_cfg:
            http_json(admin_sess.opener, "PUT", f"{args.admin_url}/admin/irm-settings", headers=admin_hdrs(admin_sess), payload=orig_cfg)

    passed = sum(1 for _n, ok, _d in RESULTS if ok)
    failed = len(RESULTS) - passed
    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
