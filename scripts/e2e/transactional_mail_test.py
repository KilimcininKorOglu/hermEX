#!/usr/bin/env python3
"""Live E2E verification for Transactional Mail API keys and Scoped SMTP Relay."""
from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

RESULTS: list[tuple[str, bool, str]] = []


@dataclass
class HttpResp:
    status: int
    body: str
    headers: dict[str, str]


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
    hdrs: dict[str, str] = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=25) as resp:
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResp(resp.status, resp.read().decode("utf-8", errors="replace"), resp_hdrs)
    except urllib.error.HTTPError as exc:
        resp_hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return HttpResp(exc.code, exc.read().decode("utf-8", errors="replace"), resp_hdrs)


def parse_obj(resp: HttpResp) -> dict[str, object]:
    if not resp.body:
        return {}
    try:
        obj = json.loads(resp.body)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def cookie_val(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    return ""


def login_admin(base: str, user: str, password: str, insecure: bool) -> AdminSess:
    op, jar = make_opener(insecure)
    resp = http_json(op, "POST", f"{base}/admin/login", payload={"login": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"admin login failed for {user}: {resp.status} {resp.body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError(f"missing admin csrf cookie for {user}")
    return AdminSess(op, csrf)


def verify_http_and_quota(
    mail_url: str,
    raw_op: urllib.request.OpenerDirector,
    raw_key: str,
    sender: str,
    rcpt: str,
) -> None:
    unauth = http_json(raw_op, "POST", f"{mail_url}/api/v1/transactional/send", payload={"from": sender, "to": [rcpt], "subject": "noauth", "text": "x"})
    record("tx-http-unauth-denied", unauth.status == 401, f"status={unauth.status}")

    auth_hdr = {"Authorization": f"Bearer {raw_key}"}
    spoof = http_json(raw_op, "POST", f"{mail_url}/api/v1/transactional/send", headers=auth_hdr, payload={"from": "spoof@hermesdns.com", "to": [rcpt], "subject": "bad", "text": "x"})
    record("tx-http-spoof-sender-denied", spoof.status == 403, f"status={spoof.status}")

    idem = f"e2e-{int(time.time())}"
    send1 = http_json(
        raw_op,
        "POST",
        f"{mail_url}/api/v1/transactional/send",
        headers=auth_hdr,
        payload={
            "from": sender,
            "from_name": "E2E Runner",
            "to": [rcpt],
            "subject": f"TX Structured {idem}",
            "text": "hello structured",
            "attachments": [{"filename": "ok.txt", "contentType": "text/plain", "content": base64.b64encode(b"ok").decode("ascii")}],
            "priority": 4,
            "idempotency_key": idem,
        },
    )
    record("tx-http-structured-send", send1.status == 202 and parse_obj(send1).get("ok") is True, f"status={send1.status}")

    replay = http_json(
        raw_op,
        "POST",
        f"{mail_url}/api/v1/transactional/send",
        headers=auth_hdr,
        payload={"from": sender, "to": [rcpt], "subject": f"TX Structured {idem}", "text": "hello structured", "idempotency_key": idem},
    )
    record("tx-http-idempotent-replay", replay.status == 202 and parse_obj(replay).get("idempotent_replay") is True, f"status={replay.status}")

    raw_msg = f"From: {sender}\r\nTo: {rcpt}\r\nSubject: TX Raw {idem}\r\n\r\nhello raw"
    send_raw = http_json(
        raw_op,
        "POST",
        f"{mail_url}/api/v1/transactional/send",
        headers={"X-API-Key": raw_key},
        payload={"raw": raw_msg},
    )
    record("tx-http-raw-send", send_raw.status == 202 and parse_obj(send_raw).get("ok") is True, f"status={send_raw.status}")


def verify_smtp_and_429(smtp_host: str, smtp_port: int, raw_key: str, sender: str, rcpt: str, mail_url: str, raw_op: urllib.request.OpenerDirector, insecure: bool) -> None:
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=20) as client:
            client.ehlo()
            client.starttls(context=ctx)
            client.ehlo()
            client.login("apikey", raw_key)
            client.sendmail(sender, [rcpt], f"From: {sender}\r\nTo: {rcpt}\r\nSubject: TX SMTP E2E\r\n\r\nhello smtp")
        record("tx-smtp-submission-send", True, f"{smtp_host}:{smtp_port}")
    except smtplib.SMTPException as exc:
        record("tx-smtp-submission-send", False, str(exc))

    # Hourly quota is 3 (structured + raw + SMTP used 3), next HTTP send must return 429.
    over = http_json(
        raw_op,
        "POST",
        f"{mail_url}/api/v1/transactional/send",
        headers={"Authorization": f"Bearer {raw_key}"},
        payload={"from": sender, "to": [rcpt], "subject": "over quota", "text": "x"},
    )
    record("tx-shared-hourly-quota-429", over.status == 429, f"status={over.status}")

    # Next SMTP RCPT must return 452.
    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=20) as client:
            client.ehlo()
            client.starttls(context=ctx)
            client.ehlo()
            client.login("apikey", raw_key)
            code, msg = client.mail(sender)
            if code != 250:
                record("tx-shared-hourly-quota-452", False, f"mail={code} {msg!r}")
                return
            rc, rmsg = client.rcpt(rcpt)
            record("tx-shared-hourly-quota-452", rc == 452, f"rcpt={rc} {rmsg!r}")
    except smtplib.SMTPException as exc:
        record("tx-shared-hourly-quota-452", False, str(exc))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--mail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--smtp-host", default="mail.hermesdns.com")
    parser.add_argument("--smtp-port", type=int, default=587)
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--dom-admin-user", default="admin@sanalofis.com.tr")
    parser.add_argument("--dom-admin-pass", default="")
    parser.add_argument("--domain-id", type=int, default=1)
    parser.add_argument("--sender", default="noreply-e2e@hermesdns.com")
    parser.add_argument("--recipient", default="alice@hermesdns.com")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    mail_url = args.mail_url.rstrip("/")
    sys_adm = login_admin(admin_url, args.admin_user, args.admin_pass, args.insecure)
    raw_op, _jar = make_opener(args.insecure)

    unauth = http_json(raw_op, "GET", f"{admin_url}/admin/transactional-keys")
    record("admin-tx-unauth-denied", unauth.status == 401, f"status={unauth.status}")

    ui = http_json(sys_adm.opener, "GET", f"{admin_url}/admin/ui/transactional", headers={"Accept": "text/html"})
    record("admin-tx-ui-renders", ui.status == 200 and "/admin/ui/transactional/keys" in ui.body, f"status={ui.status}")

    if args.dom_admin_pass:
        dom_adm = login_admin(admin_url, args.dom_admin_user, args.dom_admin_pass, args.insecure)
        bad = http_json(
            dom_adm.opener,
            "POST",
            f"{admin_url}/admin/transactional-keys",
            headers={"X-CSRF-Token": dom_adm.csrf},
            payload={"name": "cross-dom", "scope_type": "domain", "scope_id": args.domain_id, "hourly_quota": 5},
        )
        record("admin-tx-cross-domain-denied", bad.status == 403, f"status={bad.status}")

    created = http_json(
        sys_adm.opener,
        "POST",
        f"{admin_url}/admin/transactional-keys",
        headers={"X-CSRF-Token": sys_adm.csrf},
        payload={
            "name": f"e2e-tx-{int(time.time())}",
            "scope_type": "domain",
            "scope_id": args.domain_id,
            "allowed_senders": [args.sender],
            "hourly_quota": 3,
            "default_priority": 4,
            "expires_days": 1,
        },
    )
    cobj = parse_obj(created)
    raw_key = str(cobj.get("key", ""))
    info = cobj.get("info")
    key_id = int(info["id"]) if isinstance(info, dict) and isinstance(info.get("id"), (int, float)) else 0
    record("admin-tx-create", created.status == 201 and raw_key.startswith("hxtx_") and key_id > 0, f"status={created.status} id={key_id}")
    if key_id <= 0:
        return 1

    try:
        verify_http_and_quota(mail_url, raw_op, raw_key, args.sender, args.recipient)
        verify_smtp_and_429(args.smtp_host, args.smtp_port, raw_key, args.sender, args.recipient, mail_url, raw_op, args.insecure)
        usage = http_json(sys_adm.opener, "GET", f"{admin_url}/admin/transactional-keys/{key_id}/usage?hours=1", headers={"X-CSRF-Token": sys_adm.csrf})
        record("admin-tx-usage-read", usage.status == 200 and parse_obj(usage).get("used") == 3, f"status={usage.status} body={usage.body}")
    finally:
        deleted = http_json(sys_adm.opener, "DELETE", f"{admin_url}/admin/transactional-keys/{key_id}", headers={"X-CSRF-Token": sys_adm.csrf})
        record("admin-tx-cleanup-delete", deleted.status == 204, f"status={deleted.status}")

    failed = sum(1 for _n, ok, _d in RESULTS if not ok)
    print(f"\nSUMMARY: {len(RESULTS) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
