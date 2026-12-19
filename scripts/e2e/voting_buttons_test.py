#!/usr/bin/env python3
"""Live E2E suite for Exchange Voting Buttons (PidLidVerbStream)."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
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
    record(label, resp.status == 200, f"status={resp.status}")
    return opener


def find_msg_id(opener: urllib.request.OpenerDirector, base_url: str, folder: str, subject: str, timeout: float = 12.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        resp = http_json(opener, "GET", f"{base_url}/api/v1/mail/{folder}?limit=30")
        msgs = parse_obj(resp).get("messages", [])
        if isinstance(msgs, list):
            for item in msgs:
                if isinstance(item, dict) and subject in str(item.get("subject", "")):
                    return str(item.get("id", ""))
        time.sleep(0.75)
    return ""


def delete_matching(opener: urllib.request.OpenerDirector, base_url: str, folder: str, subject: str) -> None:
    resp = http_json(opener, "GET", f"{base_url}/api/v1/mail/{folder}?limit=50")
    msgs = parse_obj(resp).get("messages", [])
    if not isinstance(msgs, list):
        return
    for item in msgs:
        if isinstance(item, dict) and subject in str(item.get("subject", "")):
            mid = str(item.get("id", ""))
            if mid:
                q = urllib.parse.quote(mid, safe="")
                http_json(opener, "DELETE", f"{base_url}/api/v1/mail/delete?id={q}&permanent=true")


def check_admin_settings(adm: AdminSess, admin_url: str) -> dict[str, object]:
    hdr = {"X-CSRF-Token": adm.csrf}
    orig_resp = http_json(adm.opener, "GET", f"{admin_url}/admin/voting-button-settings", headers=hdr)
    orig = parse_obj(orig_resp)
    record("admin_get_settings", orig_resp.status == 200, f"status={orig_resp.status}")
    bad = http_json(adm.opener, "PUT", f"{admin_url}/admin/voting-button-settings", headers=hdr, payload={"max_options": 1})
    record("admin_reject_invalid_settings", bad.status == 400, f"status={bad.status}")
    upd = http_json(
        adm.opener, "PUT", f"{admin_url}/admin/voting-button-settings", headers=hdr,
        payload={"enabled": True, "allow_custom_options": True, "allow_response_comment": True, "max_options": 8},
    )
    record("admin_put_settings", upd.status == 200, f"status={upd.status}")
    lst = http_json(adm.opener, "GET", f"{admin_url}/admin/voting-messages?limit=20", headers=hdr)
    record("admin_list_voting_messages", lst.status == 200, f"status={lst.status}")
    return orig


def run_webmail_flow(base_url: str, alice: urllib.request.OpenerDirector, bob: urllib.request.OpenerDirector, peer: str, subject: str) -> None:
    pol = http_json(alice, "GET", f"{base_url}/api/v1/voting/policy")
    pol_obj = parse_obj(pol)
    record("webmail_voting_policy", pol.status == 200 and bool(pol_obj.get("enabled")), f"status={pol.status}")
    send_resp = http_json(
        alice, "POST", f"{base_url}/api/v1/mail/send",
        payload={
            "to": [peer],
            "subject": subject,
            "body": "E2E voting test body",
            "votingOptions": ["Onayla", "Reddet"],
            "votingSendBehavior": "prompt",
        },
    )
    record("webmail_send_voting_mail", send_resp.status == 200, f"status={send_resp.status}")
    bob_id = find_msg_id(bob, base_url, "inbox", subject)
    record("recipient_received_voting_mail", bool(bob_id), f"id={bob_id}")
    if not bob_id:
        return
    check_voting_actions(base_url, alice, bob, bob_id, subject)


def check_voting_actions(base_url: str, alice: urllib.request.OpenerDirector, bob: urllib.request.OpenerDirector, bob_id: str, subject: str) -> None:
    q = urllib.parse.quote(bob_id, safe="")
    detail = parse_obj(http_json(bob, "GET", f"{base_url}/api/v1/mail/message?id={q}"))
    voting_obj = detail.get("voting")
    has_opts = isinstance(voting_obj, dict) and len(voting_obj.get("options", [])) == 2
    record("recipient_sees_voting_options", has_opts, f"voting={voting_obj}")
    bad = http_json(bob, "POST", f"{base_url}/api/v1/mail/vote", payload={"messageId": bob_id, "optionLabel": "InvalidChoice"})
    record("reject_invalid_vote_option", bad.status == 400, f"status={bad.status}")
    v1 = http_json(bob, "POST", f"{base_url}/api/v1/mail/vote", payload={"messageId": bob_id, "optionLabel": "Onayla", "comment": "First note"})
    record("cast_first_vote", v1.status == 200, f"status={v1.status}")
    v2 = http_json(bob, "POST", f"{base_url}/api/v1/mail/vote", payload={"messageId": bob_id, "optionLabel": "Reddet", "comment": "Changed mind"})
    record("overwrite_vote_latest_wins", v2.status == 200, f"status={v2.status}")
    sent_id = find_msg_id(alice, base_url, "sent", subject)
    record("organizer_sent_item_found", bool(sent_id), f"id={sent_id}")
    if sent_id:
        verify_summary(base_url, alice, sent_id)


def verify_summary(base_url: str, alice: urllib.request.OpenerDirector, sent_id: str) -> None:
    q = urllib.parse.quote(sent_id, safe="")
    deadline = time.time() + 12.0
    ok = False
    detail = ""
    while time.time() < deadline:
        resp = http_json(alice, "GET", f"{base_url}/api/v1/mail/voting-summary?id={q}")
        obj = parse_obj(resp)
        summary = obj.get("summary")
        if isinstance(summary, dict) and summary.get("respondedCount") == 1:
            resps = summary.get("responses", [])
            if isinstance(resps, list) and resps and resps[0].get("optionLabel") == "Reddet":
                ok = True
                detail = str(resps[0].get("optionLabel"))
                break
        detail = resp.body[:120]
        time.sleep(0.75)
    record("organizer_summary_aggregated", ok, detail)


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-url", required=True)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--admin-user", required=True)
    ap.add_argument("--admin-password", required=True)
    ap.add_argument("--peer-user", default="bob@hermesdns.com")
    ap.add_argument("--peer-password", default="")
    ap.add_argument("--insecure", action="store_true")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    adm = login_admin(args.admin_url.rstrip("/"), args.admin_user, args.admin_password, args.insecure)
    orig = check_admin_settings(adm, args.admin_url.rstrip("/"))
    alice = login_webmail(args.base_url.rstrip("/"), args.user, args.password, args.insecure, "webmail_login_organizer")
    subject = f"[E2E-VOTING] {int(time.time())}"
    bob: urllib.request.OpenerDirector | None = None
    try:
        if args.peer_password:
            bob = login_webmail(args.base_url.rstrip("/"), args.peer_user, args.peer_password, args.insecure, "webmail_login_voter")
            run_webmail_flow(args.base_url.rstrip("/"), alice, bob, args.peer_user, subject)
        else:
            pol = http_json(alice, "GET", f"{args.base_url.rstrip('/')}/api/v1/voting/policy")
            record("webmail_voting_policy", pol.status == 200, f"status={pol.status}")
    finally:
        cleanup(args, adm, alice, bob, orig, subject)
    failed = [name for name, ok, _ in RESULTS if not ok]
    print(f"\nSummary: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


def cleanup(
    args: argparse.Namespace,
    adm: AdminSess,
    alice: urllib.request.OpenerDirector,
    bob: urllib.request.OpenerDirector | None,
    orig: dict[str, object],
    subject: str,
) -> None:
    base = args.base_url.rstrip("/")
    for folder in ("sent", "inbox"):
        delete_matching(alice, base, folder, subject)
    if bob is not None:
        for folder in ("inbox", "sent"):
            delete_matching(bob, base, folder, subject)
    if orig:
        restore = {k: orig[k] for k in orig if k != "updated_at"}
        http_json(adm.opener, "PUT", f"{args.admin_url.rstrip('/')}/admin/voting-button-settings", headers={"X-CSRF-Token": adm.csrf}, payload=restore)


if __name__ == "__main__":
    sys.exit(main())
