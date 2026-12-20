#!/usr/bin/env python3
"""Live E2E suite for Team Workspace Bundles across Admin, Webmail, CalDAV, and SMTP."""
from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import re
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


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
    raw_body: bytes | None = None,
) -> HttpResp:
    hdrs: dict[str, str] = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = raw_body
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return HttpResp(resp.status, resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as err:
        return HttpResp(err.code, err.read().decode("utf-8", errors="replace"))


def admin_login(base: str, user: str, password: str, insecure: bool) -> AdminSess:
    opener, jar = make_opener(insecure)
    http_req(opener, "GET", f"{base}/admin/ui/login")
    form = urllib.parse.urlencode({"login": user, "password": password}).encode("utf-8")
    resp = http_req(
        opener,
        "POST",
        f"{base}/admin/ui/login",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "text/html"},
        raw_body=form,
    )
    if resp.status not in (200, 302, 303):
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    csrf = ""
    for c in jar:
        if c.name == "hermex_admin_csrf":
            csrf = c.value
    return AdminSess(opener=opener, csrf=csrf)


def webmail_login(base: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _jar = make_opener(insecure)
    resp = http_req(opener, "POST", f"{base}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed for {user}: HTTP {resp.status} {resp.body[:200]}")
    return opener


def dav_propfind(url: str, user: str, password: str, insecure: bool) -> HttpResp:
    opener, _jar = make_opener(insecure)
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return http_req(
        opener,
        "PROPFIND",
        url,
        headers={"Authorization": f"Basic {token}", "Depth": "1", "Accept": "application/xml"},
    )


def admin_headers(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Team Workspace Bundles live E2E test")
    p.add_argument("--admin-url", default="https://admin.hermesdns.com")
    p.add_argument("--webmail-url", default="https://mail.hermesdns.com")
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password", required=True)
    p.add_argument("--domain", default="hermesdns.com")
    p.add_argument("--owner-user", default="alice@hermesdns.com")
    p.add_argument("--owner-password", required=True)
    p.add_argument("--member-user", default="bob@hermesdns.com")
    p.add_argument("--member-password", required=True)
    p.add_argument("--viewer-user", default="charlie@hermesdns.com")
    p.add_argument("--viewer-password", required=True)
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    admin = admin_login(args.admin_url, args.admin_user, args.admin_password, args.insecure)
    slug = f"e2e-ws-{int(time.time())}"
    ws_addr = f"{slug}@{args.domain}"
    ws_id = ""
    try:
        ui_resp = http_req(admin.opener, "GET", f"{args.admin_url}/admin/ui/workspaces", headers={"Accept": "text/html"})
        record("admin_ui_workspaces_page", ui_resp.status == 200 and "workspaces-panel" in ui_resp.body, f"status={ui_resp.status}")

        create_payload = {
            "name": "E2E Workspace",
            "slug": slug,
            "domain": args.domain,
            "category": "client",
            "client_name": "E2E Client",
            "copy_to_members": True,
            "member_send_as": True,
            "auto_sent_copy": True,
            "members": [
                {"email": args.owner_user, "role": "owner", "copy_inbox": True},
                {"email": args.member_user, "role": "member", "copy_inbox": True},
                {"email": args.viewer_user, "role": "viewer", "copy_inbox": False},
            ],
        }
        c_resp = http_req(admin.opener, "POST", f"{args.admin_url}/admin/workspaces", headers=admin_headers(admin), payload=create_payload)
        ws_data = json.loads(c_resp.body).get("data", {}) if c_resp.status == 201 else {}
        ws_id = str(ws_data.get("id", ""))
        record("admin_create_workspace", c_resp.status == 201 and bool(ws_id), f"status={c_resp.status} id={ws_id}")
        if not ws_id:
            return 1

        alice = webmail_login(args.webmail_url, args.owner_user, args.owner_password, args.insecure)
        bob = webmail_login(args.webmail_url, args.member_user, args.member_password, args.insecure)
        charlie = webmail_login(args.webmail_url, args.viewer_user, args.viewer_password, args.insecure)

        lst = http_req(alice, "GET", f"{args.webmail_url}/api/v1/workspaces")
        record("webmail_list_workspaces_owner", lst.status == 200 and ws_id in lst.body, f"status={lst.status}")

        q_owner = urllib.parse.quote(ws_addr)
        bob_task = http_req(bob, "POST", f"{args.webmail_url}/api/v1/tasks?owner={q_owner}", payload={"summary": "E2E Kickoff", "completed": False})
        record("member_create_shared_task", bob_task.status in (200, 201), f"status={bob_task.status}")

        charlie_read = http_req(charlie, "GET", f"{args.webmail_url}/api/v1/tasks?owner={q_owner}")
        record("viewer_read_shared_task", charlie_read.status == 200 and "E2E Kickoff" in charlie_read.body, f"status={charlie_read.status}")

        charlie_write = http_req(charlie, "POST", f"{args.webmail_url}/api/v1/tasks?owner={q_owner}", payload={"summary": "Denied", "completed": False})
        record("viewer_write_shared_task_denied", charlie_write.status == 403, f"status={charlie_write.status}")

        bob_contact = http_req(bob, "POST", f"{args.webmail_url}/api/v1/contacts?owner={q_owner}", payload={"name": "E2E Contact", "email": "e2e-contact@example.com"})
        record("member_create_shared_contact", bob_contact.status in (200, 201), f"status={bob_contact.status}")

        dav_bob = dav_propfind(f"{args.webmail_url}/dav/calendars/{args.member_user}/", args.member_user, args.member_password, args.insecure)
        want_tasks_href = f"/dav/calendars/{ws_addr}/tasks/"
        record("caldav_shared_tasks_discovery", dav_bob.status == 207 and want_tasks_href in dav_bob.body, f"status={dav_bob.status}")

        bob_edit_members = http_req(bob, "PUT", f"{args.webmail_url}/api/v1/workspaces/{ws_id}/members", payload={"members": [{"email": args.member_user, "role": "owner"}]})
        record("member_manage_denied", bob_edit_members.status == 403, f"status={bob_edit_members.status}")

        alice_upd = http_req(alice, "PUT", f"{args.webmail_url}/api/v1/workspaces/{ws_id}/settings", payload={"name": "E2E Workspace v2", "copy_to_members": True})
        record("owner_update_settings", alice_upd.status == 200 and "E2E Workspace v2" in alice_upd.body, f"status={alice_upd.status}")

        arch = http_req(admin.opener, "POST", f"{args.admin_url}/admin/workspaces/{ws_id}/archive", headers=admin_headers(admin))
        record("admin_archive_workspace", arch.status == 200, f"status={arch.status}")

        arch_write = http_req(bob, "POST", f"{args.webmail_url}/api/v1/tasks?owner={q_owner}", payload={"summary": "Blocked", "completed": False})
        record("archived_member_write_denied", arch_write.status == 403, f"status={arch_write.status}")

        unarch = http_req(admin.opener, "POST", f"{args.admin_url}/admin/workspaces/{ws_id}/unarchive", headers=admin_headers(admin))
        record("admin_unarchive_workspace", unarch.status == 200, f"status={unarch.status}")

        # Verify SMTP copy_to_members via send-as / mail send from viewer to workspace -> bob receives copy.
        subj = f"[E2E-WS-{slug}]"
        send_resp = http_req(
            charlie,
            "POST",
            f"{args.webmail_url}/api/v1/mail/send",
            payload={"to": [ws_addr], "subject": subj, "body": "workspace copy check"},
        )
        record("send_to_workspace", send_resp.status == 200, f"status={send_resp.status}")
        found_copy = False
        for _ in range(10):
            inbox_bob = http_req(bob, "GET", f"{args.webmail_url}/api/v1/mail/inbox")
            if inbox_bob.status == 200 and re.search(re.escape(subj), inbox_bob.body):
                found_copy = True
                break
            time.sleep(1)
        record("copy_to_members_delivered", found_copy)

        if found_copy:
            inbox_bob = http_req(bob, "GET", f"{args.webmail_url}/api/v1/mail/inbox")
            emails = json.loads(inbox_bob.body).get("emails", [])
            ids = [str(e.get("id")) for e in emails if subj in str(e.get("subject", ""))]
            if ids:
                http_req(bob, "POST", f"{args.webmail_url}/api/v1/mail/delete", payload={"ids": ids, "permanent": True})
        sent_ch = http_req(charlie, "GET", f"{args.webmail_url}/api/v1/mail/sent")
        if sent_ch.status == 200:
            s_emails = json.loads(sent_ch.body).get("emails", [])
            s_ids = [str(e.get("id")) for e in s_emails if subj in str(e.get("subject", ""))]
            if s_ids:
                http_req(charlie, "POST", f"{args.webmail_url}/api/v1/mail/delete", payload={"ids": s_ids, "permanent": True})
    finally:
        if ws_id:
            d_resp = http_req(admin.opener, "DELETE", f"{args.admin_url}/admin/workspaces/{ws_id}?delete_mailbox=true", headers=admin_headers(admin))
            record("admin_delete_workspace_cleanup", d_resp.status == 204, f"status={d_resp.status}")

    failed = [name for name, ok, _detail in RESULTS if not ok]
    print(f"SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
