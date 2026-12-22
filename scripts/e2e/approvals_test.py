#!/usr/bin/env python3
"""Live E2E verification for Four-Eyes dual-control admin approvals."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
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


def http_json(opener: urllib.request.OpenerDirector, method: str, url: str, headers: dict[str, str] | None = None, payload: object | None = None) -> HttpResp:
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
        raise RuntimeError(f"admin login failed for {user}: {resp.status} {resp.body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError(f"missing admin csrf cookie for {user}")
    return AdminSess(op, csrf)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--second-user", default="alice@hermesdns.com")
    parser.add_argument("--second-pass", required=True)
    parser.add_argument("--hold-user", default="charlie@hermesdns.com")
    parser.add_argument("--domain-id", type=int, default=1)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    base = args.admin_url.rstrip("/")
    sys1 = login_admin(base, args.admin_user, args.admin_pass, args.insecure)
    raw_op, _jar = make_opener(args.insecure)

    unauth = http_json(raw_op, "GET", f"{base}/admin/approvals")
    record("approval-unauth-denied", unauth.status == 401, f"status={unauth.status}")

    ui = http_json(sys1.opener, "GET", f"{base}/admin/ui/approvals", headers={"Accept": "text/html"})
    record("approval-ui-renders", ui.status == 200 and "/admin/ui/approvals/settings" in ui.body, f"status={ui.status}")

    orig = parse_obj(http_json(sys1.opener, "GET", f"{base}/admin/approvals/settings"))
    orig_enabled = bool(orig.get("enabled", False))
    created_hold_id = 0
    granted_second = False
    queued_id = 0
    cancel_id = 0

    try:
        # Grant temporary SystemAdmin to second user while disabled so second admin can approve.
        gr = http_json(sys1.opener, "POST", f"{base}/admin/users/{args.second_user}/roles", headers={"X-CSRF-Token": sys1.csrf}, payload={"role": "system", "scopeID": 0})
        granted_second = gr.status == 204
        record("approval-bootstrap-second-admin", gr.status == 204, f"status={gr.status}")
        if not granted_second:
            return 1
        sys2 = login_admin(base, args.second_user, args.second_pass, args.insecure)

        # Create a disposable litigation hold on a real target user, then remove it via dual-control approval.
        hold_resp = http_json(sys1.opener, "POST", f"{base}/admin/litigation-holds", headers={"X-CSRF-Token": sys1.csrf}, payload={"target_type": "user", "target_label": args.hold_user, "enabled": True, "reason": "four-eyes e2e"})
        hobj = parse_obj(hold_resp)
        created_hold_id = int(hobj["id"]) if isinstance(hobj.get("id"), (int, float)) else 0
        record("approval-seed-hold", hold_resp.status == 201 and created_hold_id > 0, f"status={hold_resp.status} id={created_hold_id} body={hold_resp.body.strip()}")
        if created_hold_id <= 0:
            return 1

        en = http_json(sys1.opener, "PUT", f"{base}/admin/approvals/settings", headers={"X-CSRF-Token": sys1.csrf}, payload={"enabled": True, "ttl_hours": 24, "min_reason_len": 0})
        record("approval-enable-policy", en.status == 200, f"status={en.status}")

        # Attempting to delete the hold now queues 202 instead of immediate deletion.
        q_resp = http_json(sys1.opener, "DELETE", f"{base}/admin/litigation-holds/{created_hold_id}", headers={"X-CSRF-Token": sys1.csrf, "X-Approval-Reason": "e2e removal"})
        qobj = parse_obj(q_resp)
        appr = qobj.get("approval") if isinstance(qobj.get("approval"), dict) else {}
        queued_id = int(appr["id"]) if isinstance(appr.get("id"), (int, float)) else 0
        record("approval-delete-hold-queued", q_resp.status == 202 and queued_id > 0, f"status={q_resp.status} id={queued_id}")

        # Self-approval must return 403.
        self_app = http_json(sys1.opener, "POST", f"{base}/admin/approvals/{queued_id}/approve", headers={"X-CSRF-Token": sys1.csrf}, payload={"note": "self"})
        record("approval-self-approve-denied", self_app.status == 403, f"status={self_app.status}")

        # Second admin approves -> hold deleted immediately.
        ok_app = http_json(sys2.opener, "POST", f"{base}/admin/approvals/{queued_id}/approve", headers={"X-CSRF-Token": sys2.csrf}, payload={"note": "e2e ok"})
        ok_obj = parse_obj(ok_app)
        record("approval-second-admin-executes", ok_app.status == 200 and ok_obj.get("status") == "executed", f"status={ok_app.status} body={ok_app.body}")
        if ok_app.status == 200 and ok_obj.get("status") == "executed":
            created_hold_id = 0

        # Queue a domain delete and verify cancel works.
        qd = http_json(sys1.opener, "DELETE", f"{base}/admin/domains/{args.domain_id}", headers={"X-CSRF-Token": sys1.csrf})
        qd_obj = parse_obj(qd)
        qd_appr = qd_obj.get("approval") if isinstance(qd_obj.get("approval"), dict) else {}
        cancel_id = int(qd_appr["id"]) if isinstance(qd_appr.get("id"), (int, float)) else 0
        record("approval-domain-delete-queued", qd.status == 202 and cancel_id > 0, f"status={qd.status} id={cancel_id}")
        if cancel_id > 0:
            can = http_json(sys1.opener, "POST", f"{base}/admin/approvals/{cancel_id}/cancel", headers={"X-CSRF-Token": sys1.csrf}, payload={"note": "e2e cancel"})
            can_obj = parse_obj(can)
            record("approval-requester-cancel", can.status == 200 and can_obj.get("status") == "cancelled", f"status={can.status}")
    finally:
        http_json(sys1.opener, "PUT", f"{base}/admin/approvals/settings", headers={"X-CSRF-Token": sys1.csrf}, payload={"enabled": orig_enabled})
        if created_hold_id > 0:
            http_json(sys1.opener, "DELETE", f"{base}/admin/litigation-holds/{created_hold_id}", headers={"X-CSRF-Token": sys1.csrf})
        if granted_second:
            rev = http_json(sys1.opener, "DELETE", f"{base}/admin/users/{args.second_user}/roles", headers={"X-CSRF-Token": sys1.csrf}, payload={"role": "system", "scopeID": 0})
            record("approval-cleanup-second-admin", rev.status == 204, f"status={rev.status}")

    failed = sum(1 for _n, ok, _d in RESULTS if not ok)
    print(f"\nSUMMARY: {len(RESULTS) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
