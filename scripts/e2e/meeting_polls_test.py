#!/usr/bin/env python3
"""Live E2E suite for Meeting Polls (FindTime)."""
from __future__ import annotations

import argparse
import datetime as dt
import http.cookiejar
import json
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


def login_webmail(url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _jar = make_opener(insecure)
    resp = http_json(opener, "POST", f"{url}/api/v1/auth/login", payload={"email": user, "password": password})
    record("webmail_login", resp.status == 200, f"status={resp.status}")
    return opener


def adm_hdrs(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def mcp_call(opener: urllib.request.OpenerDirector, admin_url: str, tok: str, name: str, args: dict[str, object]) -> tuple[bool, str]:
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
    hdrs = {"Authorization": f"Bearer {tok}", "Accept": "application/json, text/event-stream"}
    resp = http_json(opener, "POST", f"{admin_url}/admin/mcp", headers=hdrs, payload=payload)
    if resp.status != 200:
        return False, f"http={resp.status}"
    txt = resp.body
    if "data:" in txt:
        txt = "\n".join(line[5:].strip() for line in txt.splitlines() if line.startswith("data:"))
    try:
        parsed = json.loads(txt)
    except ValueError:
        return False, "bad_json"
    result = parsed.get("result")
    if not isinstance(result, dict) or result.get("isError"):
        return False, str(parsed)[:120]
    content = result.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        return True, str(content[0].get("text", ""))
    return True, txt[:120]


def verify_admin_and_mcp(admin_url: str, sess: AdminSess) -> dict[str, object]:
    hdrs = adm_hdrs(sess)
    get_r = http_json(sess.opener, "GET", f"{admin_url}/admin/meeting-poll-settings", headers=hdrs)
    orig = parse_obj(get_r)
    record("admin_get_poll_settings", get_r.status == 200 and "max_slots_per_poll" in orig, f"status={get_r.status}")
    put_r = http_json(sess.opener, "PUT", f"{admin_url}/admin/meeting-poll-settings", headers=hdrs, payload={"max_slots_per_poll": 12})
    record("admin_put_poll_settings", put_r.status == 200 and parse_obj(put_r).get("max_slots_per_poll") == 12, f"status={put_r.status}")
    bad_r = http_json(sess.opener, "PUT", f"{admin_url}/admin/meeting-poll-settings", headers=hdrs, payload={"bogus": True})
    record("admin_put_rejects_unknown_field", bad_r.status == 400, f"status={bad_r.status}")
    run_mcp_checks(admin_url, sess)
    return orig


def run_mcp_checks(admin_url: str, sess: AdminSess) -> None:
    hdrs = adm_hdrs(sess)
    tok_r = http_json(sess.opener, "POST", f"{admin_url}/admin/mcp-tokens", headers=hdrs, payload={
        "name": f"e2e-poll-mcp-{int(time.time())}", "scope": "read", "expires_days": 1,
    })
    tok_obj = parse_obj(tok_r)
    info = tok_obj.get("info")
    tok_id = int(str(info.get("id", "0"))) if isinstance(info, dict) else 0
    tok = str(tok_obj.get("token", ""))
    record("create_mcp_token", tok_r.status in (200, 201) and bool(tok), f"status={tok_r.status}")
    try:
        ok1, txt1 = mcp_call(sess.opener, admin_url, tok, "show_meeting_poll_settings", {})
        record("mcp_show_poll_settings", ok1 and "max_slots_per_poll" in txt1, txt1[:80])
        ok2, txt2 = mcp_call(sess.opener, admin_url, tok, "list_meeting_polls", {"limit": 10})
        record("mcp_list_meeting_polls", ok2 and "polls" in txt2, txt2[:80])
    finally:
        if tok_id > 0:
            del_r = http_json(sess.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=hdrs)
            record("cleanup_mcp_token", del_r.status in (200, 204), f"id={tok_id}")


def restore_settings(admin_url: str, sess: AdminSess, orig: dict[str, object]) -> None:
    if not orig:
        return
    http_json(sess.opener, "PUT", f"{admin_url}/admin/meeting-poll-settings", headers=adm_hdrs(sess), payload={
        "enabled": bool(orig.get("enabled", True)),
        "allow_external_voters": bool(orig.get("allow_external_voters", True)),
        "allow_open_voting": bool(orig.get("allow_open_voting", True)),
        "allow_calendar_holds": bool(orig.get("allow_calendar_holds", True)),
        "allow_auto_schedule": bool(orig.get("allow_auto_schedule", True)),
        "max_active_polls_per_user": int(str(orig.get("max_active_polls_per_user", 50))),
        "max_slots_per_poll": int(str(orig.get("max_slots_per_poll", 15))),
        "max_participants_per_poll": int(str(orig.get("max_participants_per_poll", 50))),
        "default_expiry_days": int(str(orig.get("default_expiry_days", 14))),
    })


def verify_poll_lifecycle(base_url: str, wm: urllib.request.OpenerDirector, insecure: bool) -> None:
    base = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0) + dt.timedelta(days=3)
    s1 = base.strftime("%Y-%m-%dT%H:%M:%SZ")
    e1 = (base + dt.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    s2 = (base + dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    e2 = (base + dt.timedelta(hours=1, minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    tag = f"poll-e2e-{int(time.time())}"
    cr = http_json(wm, "POST", f"{base_url}/api/v1/meeting-polls", payload={
        "title": tag, "location": "Room E2E", "durationMinutes": 30, "timezone": "UTC",
        "holdSlots": True, "autoSchedule": False, "allowOpenVoting": False, "sendEmails": False,
        "slots": [{"start": s1, "end": e1}, {"start": s2, "end": e2}],
        "participants": [{"email": "guest@example.com", "name": "Guest", "required": True}],
    })
    poll = parse_obj(cr)
    poll_id = str(poll.get("id", ""))
    tok = str(poll.get("token", ""))
    record("create_meeting_poll", cr.status == 201 and bool(poll_id) and bool(tok), f"id={poll_id}")
    if not poll_id:
        return
    try:
        exercise_public_vote_and_finalize(base_url, wm, poll, insecure)
    finally:
        del_r = http_json(wm, "DELETE", f"{base_url}/api/v1/meeting-polls/{poll_id}")
        record("cleanup_meeting_poll", del_r.status == 200, f"id={poll_id}")


def exercise_public_vote_and_finalize(base_url: str, wm: urllib.request.OpenerDirector, poll: dict[str, object], insecure: bool) -> None:
    anon, _jar = make_opener(insecure)
    tok = str(poll.get("token", ""))
    poll_id = str(poll.get("id", ""))
    slots = poll.get("slots") if isinstance(poll.get("slots"), list) else []
    parts = poll.get("participants") if isinstance(poll.get("participants"), list) else []
    vtok = str(parts[0].get("voter_token", "")) if parts and isinstance(parts[0], dict) else ""
    slot_id = int(str(slots[0].get("id", "0"))) if slots and isinstance(slots[0], dict) else 0

    blocked = http_json(anon, "GET", f"{base_url}/api/v1/public/polls/{tok}")
    record("private_poll_blocks_anon", blocked.status == 403, f"status={blocked.status}")

    pub_r = http_json(anon, "GET", f"{base_url}/api/v1/public/polls/{tok}?p={vtok}")
    record("public_poll_voter_token_get", pub_r.status == 200, f"status={pub_r.status}")

    vote_r = http_json(anon, "POST", f"{base_url}/api/v1/public/polls/{tok}/vote", payload={
        "voterToken": vtok, "votes": {str(slot_id): "yes"},
    })
    record("public_poll_submit_vote", vote_r.status == 200, f"status={vote_r.status}")

    spa_r = http_json(anon, "GET", f"{base_url}/poll/{tok}?p={vtok}")
    record("public_poll_spa_route", spa_r.status == 200 and "<html" in spa_r.body.lower(), f"status={spa_r.status}")

    fin_r = http_json(wm, "POST", f"{base_url}/api/v1/meeting-polls/{poll_id}/finalize", payload={"slotId": slot_id})
    fin = parse_obj(fin_r)
    ev_id = int(str(fin.get("eventId", "0")))
    record("finalize_meeting_poll", fin_r.status == 200 and ev_id > 0, f"eventId={ev_id}")
    if ev_id > 0:
        cal_del = http_json(wm, "DELETE", f"{base_url}/api/v1/calendar/events/{ev_id}")
        record("cleanup_final_calendar_event", cal_del.status == 200, f"eventId={ev_id}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Live E2E test for Meeting Polls (FindTime)")
    p.add_argument("--admin-url", required=True)
    p.add_argument("--base-url", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    sess = login_admin(admin_url, args.admin_user, args.admin_password, args.insecure)
    wm = login_webmail(base_url, args.user, args.password, args.insecure)
    orig: dict[str, object] = {}
    try:
        orig = verify_admin_and_mcp(admin_url, sess)
        verify_poll_lifecycle(base_url, wm, args.insecure)
    finally:
        restore_settings(admin_url, sess, orig)
    failed = [name for name, ok, _detail in RESULTS if not ok]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
