#!/usr/bin/env python3
"""Live E2E suite for Inbound Mail-to-API Routing across Admin UI, REST, Gateway, and Webmail."""
from __future__ import annotations

import argparse
import base64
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
    csrf_init = ""
    for c in jar:
        if c.name == "hermex_admin_csrf":
            csrf_init = c.value
    resp = http_req(
        opener,
        "POST",
        f"{base}/admin/ui/login",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "text/html", "X-CSRF-Token": csrf_init},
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
        raise RuntimeError(f"webmail login failed for {user}: HTTP {resp.status}")
    return opener


def admin_headers(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Inbound Mail-to-API Routing live E2E test")
    p.add_argument("--admin-url", default="https://admin.hermesdns.com")
    p.add_argument("--webmail-url", default="https://mail.hermesdns.com")
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password", required=True)
    p.add_argument("--domain", default="hermesdns.com")
    p.add_argument("--domain-id", type=int, default=1)
    p.add_argument("--sender-user", default="alice@hermesdns.com")
    p.add_argument("--sender-password", required=True)
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


def sample_multipart_eml(rcpt: str) -> str:
    pdf_b64 = base64.b64encode(b"%PDF-1.4 E2E").decode("ascii")
    return "\r\n".join([
        "From: Customer <cust@example.org>",
        f"To: {rcpt}",
        "Subject: E2E Ticket INV-900",
        "Message-ID: <e2e-ir@example.org>",
        "MIME-Version: 1.0",
        'Content-Type: multipart/mixed; boundary="e2ebnd"',
        "",
        "--e2ebnd",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "Please open a ticket for INV-900.",
        "",
        "On Mon, 1 Jan 2026 Support wrote:",
        "> Previous quoted history",
        "--e2ebnd",
        'Content-Type: application/pdf; name="invoice.pdf"',
        'Content-Disposition: attachment; filename="invoice.pdf"',
        "Content-Transfer-Encoding: base64",
        "",
        pdf_b64,
        "--e2ebnd--",
        "",
    ])


def cleanup_sent_mail(opener: urllib.request.OpenerDirector, base: str, subject: str) -> None:
    sent = http_req(opener, "GET", f"{base}/api/v1/mail/sent")
    if sent.status != 200:
        return
    emails = json.loads(sent.body).get("emails", [])
    ids = [str(e.get("id")) for e in emails if subject in str(e.get("subject", ""))]
    if ids:
        http_req(opener, "POST", f"{base}/api/v1/mail/delete", payload={"ids": ids, "permanent": True})


def main() -> int:
    args = parse_args()
    admin = admin_login(args.admin_url, args.admin_user, args.admin_password, args.insecure)
    anon_opener, _jar = make_opener(args.insecure)
    tag = f"e2e-ir-{int(time.time())}"
    virtual_addr = f"{tag}@{args.domain}"
    route_id = 0
    try:
        ui_resp = http_req(admin.opener, "GET", f"{args.admin_url}/admin/ui/inbound-routes", headers={"Accept": "text/html"})
        record("admin_ui_inbound_routes_page", ui_resp.status == 200 and "inbound-routes-panel" in ui_resp.body, f"status={ui_resp.status}")

        bad_att = http_req(anon_opener, "GET", f"{args.webmail_url}/inbound-attachments/iatt_nonexistent?exp=1&sig=deadbeef")
        record("gateway_signed_attachment_rejects_bad_sig", bad_att.status == 403, f"status={bad_att.status}")

        create_payload = {
            "domain_id": args.domain_id,
            "name": f"E2E Route {tag}",
            "recipient_pattern": virtual_addr,
            "delivery_mode": "consume",
            "skip_spam": True,
            "priority": 10,
            "target_url": "https://example.invalid/inbound-hook",
            "template": "jira_issue",
            "template_config": json.dumps({"project_key": "SUP", "issue_type": "Task", "base_url": args.webmail_url}),
            "attachment_mode": "signed_url",
            "auth_header": "Authorization: Bearer e2e-secret-token",
            "enabled": True,
        }
        c_resp = http_req(admin.opener, "POST", f"{args.admin_url}/admin/inbound-routes", headers=admin_headers(admin), payload=create_payload)
        created = json.loads(c_resp.body) if c_resp.status == 201 else {}
        route_id = int(created.get("route", {}).get("id", 0))
        secret_returned = bool(created.get("secret"))
        auth_redacted = created.get("route", {}).get("auth_header") in (None, "") and bool(created.get("route", {}).get("auth_header_set"))
        record("admin_create_inbound_route", c_resp.status == 201 and route_id > 0 and secret_returned and auth_redacted, f"status={c_resp.status} id={route_id}")
        if route_id <= 0:
            return 1

        sim_resp = http_req(
            admin.opener,
            "POST",
            f"{args.admin_url}/admin/inbound-routes/{route_id}/simulate",
            headers=admin_headers(admin),
            payload={"raw_eml": sample_multipart_eml(virtual_addr), "from": "cust@example.org", "recipient": virtual_addr},
        )
        sim_json = json.loads(sim_resp.body) if sim_resp.status == 200 else {}
        sim_ok = (
            sim_resp.status == 200
            and sim_json.get("matched") is True
            and "Previous quoted history" not in sim_json.get("payload_json", "")
            and '"type":"doc"' in sim_json.get("payload_json", "")
            and sim_json.get("attachment_count") == 1
            and "e2e-secret-token" not in sim_resp.body
        )
        record("simulate_quote_strip_adf_and_redaction", sim_ok, f"status={sim_resp.status}")

        rot_resp = http_req(admin.opener, "POST", f"{args.admin_url}/admin/inbound-routes/{route_id}/rotate-secret", headers=admin_headers(admin), payload={"grace_hours": 1})
        record("rotate_inbound_route_secret", rot_resp.status == 200 and "secret" in rot_resp.body, f"status={rot_resp.status}")

        pause_resp = http_req(admin.opener, "POST", f"{args.admin_url}/admin/inbound-routes/{route_id}/pause", headers=admin_headers(admin), payload={"reason": "e2e check"})
        resume_resp = http_req(admin.opener, "POST", f"{args.admin_url}/admin/inbound-routes/{route_id}/resume", headers=admin_headers(admin))
        record("pause_and_resume_route", pause_resp.status == 200 and resume_resp.status == 200, f"pause={pause_resp.status} resume={resume_resp.status}")

        sender = webmail_login(args.webmail_url, args.sender_user, args.sender_password, args.insecure)
        subj = f"[E2E-IR-{tag}]"
        send_resp = http_req(
            sender,
            "POST",
            f"{args.webmail_url}/api/v1/mail/send",
            payload={"to": [virtual_addr], "subject": subj, "body": "Virtual consume routing check"},
        )
        record("webmail_send_to_virtual_consume", send_resp.status == 200, f"status={send_resp.status}")

        enqueued = False
        for _ in range(10):
            d_list = http_req(admin.opener, "GET", f"{args.admin_url}/admin/inbound-routes/deliveries?route_id={route_id}")
            if d_list.status == 200 and virtual_addr in d_list.body:
                enqueued = True
                break
            time.sleep(1)
        record("virtual_consume_delivery_enqueued", enqueued)
        cleanup_sent_mail(sender, args.webmail_url, subj)
    finally:
        if route_id > 0:
            del_resp = http_req(admin.opener, "DELETE", f"{args.admin_url}/admin/inbound-routes/{route_id}", headers=admin_headers(admin))
            record("admin_delete_inbound_route_cleanup", del_resp.status == 204, f"status={del_resp.status}")

    failed = [name for name, ok, _detail in RESULTS if not ok]
    print(f"SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
