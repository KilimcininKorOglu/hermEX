#!/usr/bin/env python3
"""Live E2E verification for Mailbox Audit Logging (Search-MailboxAuditLog parity)."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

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


def cookie_val(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    return ""


def login_admin(base: str, user: str, password: str, insecure: bool) -> AdminSess:
    op, jar = make_opener(insecure)
    resp = http_json(op, "POST", f"{base}/admin/login", payload={"login": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"admin login failed: {resp.status} {resp.body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError("missing admin csrf cookie")
    return AdminSess(op, csrf)


def max_entry_id(entries: list[object]) -> int:
    top = 0
    for item in entries:
        if isinstance(item, dict) and isinstance(item.get("id"), int):
            top = max(top, int(item["id"]))
    return top


def entry_list(resp: HttpResp) -> list[object]:
    raw = parse_obj(resp).get("entries")
    return raw if isinstance(raw, list) else []


def first_message_id(resp: HttpResp) -> str:
    raw = parse_obj(resp).get("emails")
    if not isinstance(raw, list) or not raw:
        return ""
    first = raw[0]
    if isinstance(first, dict) and isinstance(first.get("id"), str):
        return first["id"]
    return ""


def verify_new_delegate_events(entries: list[object], before_max_id: int, read_msg: bool) -> tuple[bool, str]:
    fresh = [
        e for e in entries
        if isinstance(e, dict) and isinstance(e.get("id"), int) and int(e["id"]) > before_max_id and e.get("actor_type") == "delegate"
    ]
    actions = [str(e.get("action", "")) for e in fresh]
    if not fresh:
        return False, f"before_max_id={before_max_id} fresh=0"
    if read_msg and "mailbox.read" not in actions:
        return False, f"before_max_id={before_max_id} actions={actions}"
    return True, f"fresh={len(fresh)} actions={actions}"


def exercise_delegate_access(wbase: str, args: argparse.Namespace) -> bool:
    wm_op, _ = make_opener(args.insecure)
    r_wm = http_json(wm_op, "POST", f"{wbase}/api/v1/auth/login", payload={"email": args.delegate_user, "password": args.delegate_pass})
    record("mbaudit-delegate-login", r_wm.status == 200, f"status={r_wm.status}")
    tag = secrets.token_hex(3)
    owner = urllib.parse.quote(args.target_mailbox, safe="")
    r_shared = http_json(wm_op, "GET", f"{wbase}/api/v1/mail/inbox?owner={owner}&pageSize=5&_t={tag}")
    record("mbaudit-delegate-access", r_shared.status == 200, f"status={r_shared.status}")
    msg_id = first_message_id(r_shared)
    if not msg_id:
        return False
    encoded_id = urllib.parse.quote(msg_id, safe="")
    r_read = http_json(wm_op, "GET", f"{wbase}/api/v1/mail/message?owner={owner}&id={encoded_id}&_t={tag}")
    record("mbaudit-delegate-read", r_read.status == 200, f"status={r_read.status}")
    return r_read.status == 200


def run_checks(args: argparse.Namespace) -> int:
    base = args.admin_url.rstrip("/")
    wbase = args.webmail_url.rstrip("/")
    anon_op, _ = make_opener(args.insecure)
    r_unauth = http_json(anon_op, "GET", f"{base}/admin/mailbox-audit")
    record("mbaudit-unauth-401", r_unauth.status == 401, f"status={r_unauth.status}")

    adm = login_admin(base, args.admin_user, args.admin_pass, args.insecure)
    hdrs = {"X-CSRF-Token": adm.csrf}
    r_ui = http_json(adm.opener, "GET", f"{base}/admin/ui/mailbox-audit")
    record("mbaudit-ui-200", r_ui.status == 200 and "mailbox-audit-settings-panel" in r_ui.body, f"status={r_ui.status}")

    r_cfg = http_json(adm.opener, "GET", f"{base}/admin/mailbox-audit/settings")
    cfg = parse_obj(r_cfg)
    record("mbaudit-settings-defaults", r_cfg.status == 200 and cfg.get("enabled") is True and cfg.get("owner_access") is False, f"cfg={cfg}")

    r_set = http_json(adm.opener, "PUT", f"{base}/admin/mailbox-audit/settings", headers=hdrs, payload={"delegate_read": True, "owner_access": False})
    record("mbaudit-settings-put-200", r_set.status == 200, f"status={r_set.status}")

    mbox_q = urllib.parse.quote(args.target_mailbox, safe="")
    actor_q = urllib.parse.quote(args.delegate_user, safe="")
    before = http_json(adm.opener, "GET", f"{base}/admin/mailbox-audit?mailbox={mbox_q}&actor={actor_q}&limit=20")
    before_max_id = max_entry_id(entry_list(before))

    read_msg = exercise_delegate_access(wbase, args)
    time.sleep(0.3)

    r_list = http_json(adm.opener, "GET", f"{base}/admin/mailbox-audit?mailbox={mbox_q}&actor={actor_q}&limit=20")
    found_ok, found_detail = verify_new_delegate_events(entry_list(r_list), before_max_id, read_msg)
    record("mbaudit-query-found-delegate", r_list.status == 200 and found_ok, found_detail)

    r_csv = http_json(adm.opener, "GET", f"{base}/admin/mailbox-audit/export?format=csv&mailbox={mbox_q}")
    record("mbaudit-export-csv-200", r_csv.status == 200 and "message_id" in r_csv.body, f"status={r_csv.status}")

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--webmail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--delegate-user", default="bob@hermesdns.com")
    parser.add_argument("--delegate-pass", required=True)
    parser.add_argument("--target-mailbox", default="team@hermesdns.com")
    parser.add_argument("--insecure", action="store_true")
    return run_checks(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
