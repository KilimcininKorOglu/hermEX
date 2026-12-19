#!/usr/bin/env python3
"""Live E2E verification for recurring scheduled emails and fail-closed approval."""

from __future__ import annotations

import argparse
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
    body: bytes


@dataclass
class AdminSess:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    label = "PASS" if ok else "FAIL"
    print(f"[{label}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    ), cj


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def http_json(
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


def adm_hdrs(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def login_admin(admin_url: str, user: str, password: str, insecure: bool) -> AdminSess:
    opener, cj = make_opener(insecure)
    resp = http_json(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    record("admin_login", resp.status in (200, 204), f"status={resp.status}")
    return AdminSess(opener=opener, csrf=cookie_val(cj, "hermex_admin_csrf"))


def login_webmail(base_url: str, user: str, password: str, label: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _cj = make_opener(insecure)
    resp = http_json(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    record(label, resp.status == 200, f"status={resp.status}")
    return opener


def extract_mcp_text(res: dict[str, object]) -> str:
    content = res.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        return str(content[0].get("text", ""))
    return str(res)


def mcp_call(opener: urllib.request.OpenerDirector, admin_url: str, token: str, tool: str, args: dict[str, object]) -> tuple[bool, str]:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    resp = http_json(opener, "POST", f"{admin_url}/admin/mcp", headers=hdrs, payload=body)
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


def verify_admin_and_mcp(admin_url: str, sess: AdminSess) -> None:
    hdrs = adm_hdrs(sess)
    orig_r = http_json(sess.opener, "GET", f"{admin_url}/admin/recurring-mail-settings", headers=hdrs)
    orig = parse_obj(orig_r)
    record("admin_get_recurring_settings", orig_r.status == 200 and "min_interval_minutes" in orig, f"status={orig_r.status}")
    try:
        put_r = http_json(sess.opener, "PUT", f"{admin_url}/admin/recurring-mail-settings", headers=hdrs, payload={"max_rules_per_user": 40})
        record("admin_put_recurring_settings", put_r.status == 200 and int(str(parse_obj(put_r).get("max_rules_per_user", "0"))) == 40, f"status={put_r.status}")
        bad_r = http_json(sess.opener, "PUT", f"{admin_url}/admin/recurring-mail-settings", headers=hdrs, payload={"bogus": True})
        record("admin_put_rejects_unknown_field", bad_r.status == 400, f"status={bad_r.status}")
        run_mcp_checks(admin_url, sess)
    finally:
        http_json(sess.opener, "PUT", f"{admin_url}/admin/recurring-mail-settings", headers=hdrs, payload={
            "enabled": bool(orig.get("enabled", True)),
            "max_rules_per_user": int(str(orig.get("max_rules_per_user", 50))),
            "min_interval_minutes": int(str(orig.get("min_interval_minutes", 15))),
            "max_recipients_per_rule": int(str(orig.get("max_recipients_per_rule", 100))),
            "allow_external": bool(orig.get("allow_external", True)),
            "default_approval_timeout_minutes": int(str(orig.get("default_approval_timeout_minutes", 1440))),
        })


def run_mcp_checks(admin_url: str, sess: AdminSess) -> None:
    hdrs = adm_hdrs(sess)
    tok_r = http_json(sess.opener, "POST", f"{admin_url}/admin/mcp-tokens", headers=hdrs, payload={
        "name": f"e2e-rec-mcp-{int(time.time())}", "scope": "read", "expires_days": 1,
    })
    tok_obj = parse_obj(tok_r)
    info = tok_obj.get("info")
    tok_id = int(str(info.get("id", "0"))) if isinstance(info, dict) else 0
    tok = str(tok_obj.get("token", ""))
    record("create_mcp_token", tok_r.status in (200, 201) and bool(tok), f"status={tok_r.status}")
    try:
        ok1, txt1 = mcp_call(sess.opener, admin_url, tok, "show_recurring_mail_settings", {})
        record("mcp_show_recurring_settings", ok1 and "min_interval_minutes" in txt1, txt1[:80])
        ok2, txt2 = mcp_call(sess.opener, admin_url, tok, "list_recurring_mail_rules", {"limit": 10})
        record("mcp_list_recurring_rules", ok2, txt2[:80])
        ok3, txt3 = mcp_call(sess.opener, admin_url, tok, "show_system_settings", {})
        record("mcp_show_system_settings", ok3 and "recurring_mail_settings" in txt3, "checked")
    finally:
        if tok_id > 0:
            del_r = http_json(sess.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=hdrs)
            record("cleanup_mcp_token", del_r.status in (200, 204), f"id={tok_id}")


def find_msg_id(wm: urllib.request.OpenerDirector, base_url: str, folder: str, marker: str) -> str:
    resp = http_json(wm, "GET", f"{base_url}/api/v1/mail/{folder}")
    emails = parse_obj(resp).get("emails")
    if not isinstance(emails, list):
        return ""
    for em in emails:
        if isinstance(em, dict) and marker in str(em.get("subject", "")) and isinstance(em.get("id"), str):
            return str(em["id"])
    return ""


def delete_msg(wm: urllib.request.OpenerDirector, base_url: str, msg_id: str) -> None:
    if msg_id:
        q = urllib.parse.urlencode({"id": msg_id})
        http_json(wm, "DELETE", f"{base_url}/api/v1/mail/delete?{q}")


def verify_rule_lifecycle(base_url: str, wm: urllib.request.OpenerDirector, peer: urllib.request.OpenerDirector | None, user: str, recipient: str) -> None:
    tag = f"rec-e2e-{int(time.time())}"
    fast_r = http_json(wm, "POST", f"{base_url}/api/v1/recurring-mail/rules", payload={
        "name": f"{tag}-fast", "to": [recipient], "subjectTemplate": tag, "bodyTemplate": "Fast",
        "scheduleKind": "cron", "cronExpr": "*/1 * * * *", "timezone": "UTC",
    })
    record("reject_every_minute_cron", fast_r.status == 400, f"status={fast_r.status}")

    prev_r = http_json(wm, "POST", f"{base_url}/api/v1/recurring-mail/preview", payload={
        "scheduleKind": "weekly", "hour": 9, "minute": 0, "weekday": 1, "timezone": "Europe/Istanbul",
        "subjectTemplate": f"{tag} {{week}}", "bodyTemplate": "<p>{date} #{run_number}</p>", "isHtml": True,
    })
    prev_obj = parse_obj(prev_r)
    next_runs = prev_obj.get("nextRuns")
    record("preview_schedule", prev_r.status == 200 and isinstance(next_runs, list) and len(next_runs) == 5, f"status={prev_r.status}")

    create_r = http_json(wm, "POST", f"{base_url}/api/v1/recurring-mail/rules", payload={
        "name": tag, "from": user, "to": [recipient],
        "subjectTemplate": f"{tag} {{week}}", "bodyTemplate": "<p>{date} #{run_number}</p>",
        "isHtml": True, "saveSentCopy": True, "scheduleKind": "weekly", "hour": 9, "minute": 0, "weekday": 1,
        "timezone": "Europe/Istanbul", "requireApproval": True, "approvalLeadMinutes": 60, "approvalTimeoutMinutes": 120,
    })
    rule_id = str(parse_obj(create_r).get("id", ""))
    record("create_approval_rule", create_r.status == 201 and bool(rule_id), f"id={rule_id}")
    if not rule_id:
        return
    try:
        exercise_approval_and_skip(base_url, wm, peer, rule_id, tag)
    finally:
        del_r = http_json(wm, "DELETE", f"{base_url}/api/v1/recurring-mail/rules/{rule_id}")
        record("cleanup_recurring_rule", del_r.status == 200, f"id={rule_id}")
        delete_msg(wm, base_url, find_msg_id(wm, base_url, "sent", tag))
        if peer is not None:
            delete_msg(peer, base_url, find_msg_id(peer, base_url, "inbox", tag))


def exercise_approval_and_skip(base_url: str, wm: urllib.request.OpenerDirector, peer: urllib.request.OpenerDirector | None, rule_id: str, tag: str) -> None:
    run1_r = http_json(wm, "POST", f"{base_url}/api/v1/recurring-mail/rules/{rule_id}/run-now", payload={})
    run1 = parse_obj(run1_r)
    run1_id = int(str(run1.get("id", "0")))
    record("run_now_creates_draft", run1_r.status == 200 and run1.get("status") == "awaiting_approval" and int(str(run1.get("draft_uid", "0"))) > 0, f"run={run1_id}")
    if peer is not None and run1_id > 0:
        idor_r = http_json(peer, "POST", f"{base_url}/api/v1/recurring-mail/runs/{run1_id}/skip", payload={})
        record("cross_user_skip_blocked", idor_r.status in (403, 404), f"status={idor_r.status}")
    skip_r = http_json(wm, "POST", f"{base_url}/api/v1/recurring-mail/runs/{run1_id}/skip", payload={})
    record("owner_skip_run", skip_r.status == 200, f"status={skip_r.status}")

    run2_r = http_json(wm, "POST", f"{base_url}/api/v1/recurring-mail/rules/{rule_id}/run-now", payload={})
    run2_id = int(str(parse_obj(run2_r).get("id", "0")))
    app_r = http_json(wm, "POST", f"{base_url}/api/v1/recurring-mail/runs/{run2_id}/approve", payload={})
    record("owner_approve_and_send", app_r.status == 200, f"status={app_r.status}")
    if peer is not None:
        delivered = bool(find_msg_id(peer, base_url, "inbox", tag))
        record("recipient_received_approved_mail", delivered, tag)

    pause_r = http_json(wm, "POST", f"{base_url}/api/v1/recurring-mail/rules/{rule_id}/pause", payload={})
    resume_r = http_json(wm, "POST", f"{base_url}/api/v1/recurring-mail/rules/{rule_id}/resume", payload={})
    record("pause_and_resume_rule", pause_r.status == 200 and resume_r.status == 200, f"pause={pause_r.status} resume={resume_r.status}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Live E2E test for recurring scheduled emails")
    p.add_argument("--admin-url", required=True)
    p.add_argument("--base-url", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--peer-user", default="")
    p.add_argument("--peer-password", default="")
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    sess = login_admin(admin_url, args.admin_user, args.admin_password, args.insecure)
    wm = login_webmail(base_url, args.user, args.password, "webmail_login", args.insecure)
    peer: urllib.request.OpenerDirector | None = None
    recipient = args.user
    if args.peer_user and args.peer_password:
        peer = login_webmail(base_url, args.peer_user, args.peer_password, "peer_webmail_login", args.insecure)
        recipient = args.peer_user
    verify_admin_and_mcp(admin_url, sess)
    verify_rule_lifecycle(base_url, wm, peer, args.user, recipient)
    failed = [name for name, ok, _detail in RESULTS if not ok]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
