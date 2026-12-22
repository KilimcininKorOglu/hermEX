#!/usr/bin/env python3
"""Live E2E verification for Just-In-Time (JIT) privileged access."""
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


def csrf_hdr(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf}


def verify_access_and_ui(
    admin_url: str,
    raw_op: urllib.request.OpenerDirector,
    sys_adm: AdminSess,
    dom_adm: AdminSess | None,
) -> dict[str, object]:
    unauth = http_json(raw_op, "GET", f"{admin_url}/admin/jit/settings")
    record("jit-unauth-denied", unauth.status == 401, f"status={unauth.status}")

    cur = http_json(sys_adm.opener, "GET", f"{admin_url}/admin/jit/settings", headers=csrf_hdr(sys_adm))
    orig = parse_obj(cur)
    record(
        "jit-settings-read",
        cur.status == 200 and "allowed_permissions" in orig,
        f"status={cur.status} enabled={orig.get('enabled')} max={orig.get('max_duration_min')}",
    )

    if dom_adm is not None:
        dg = http_json(dom_adm.opener, "GET", f"{admin_url}/admin/jit/settings", headers=csrf_hdr(dom_adm))
        dp = http_json(dom_adm.opener, "PUT", f"{admin_url}/admin/jit/settings", headers=csrf_hdr(dom_adm), payload={"max_duration_min": 60})
        record("jit-domain-admin-denied", dg.status == 403 and dp.status == 403, f"get={dg.status} put={dp.status}")

    ui = http_json(sys_adm.opener, "GET", f"{admin_url}/admin/ui/jit", headers={"Accept": "text/html"})
    record("jit-ui-renders", ui.status == 200 and "/admin/ui/jit/settings" in ui.body, f"status={ui.status}")

    short = http_json(
        sys_adm.opener,
        "POST",
        f"{admin_url}/admin/jit/grants",
        headers=csrf_hdr(sys_adm),
        payload={"username": "alice@hermesdns.com", "permission": "ComplianceAdmin", "duration_min": 15, "reason": "short"},
    )
    record("jit-short-reason-rejected", short.status == 400, f"status={short.status}")

    disallowed = http_json(
        sys_adm.opener,
        "POST",
        f"{admin_url}/admin/jit/grants",
        headers=csrf_hdr(sys_adm),
        payload={"username": "alice@hermesdns.com", "permission": "AuditReader", "duration_min": 15, "reason": "E2E disallowed perm check"},
    )
    record("jit-disallowed-perm-rejected", disallowed.status == 403, f"status={disallowed.status}")
    return orig


def verify_eligibility_and_approval(
    admin_url: str,
    sys_adm: AdminSess,
    sys_user: str,
    alice_email: str,
    alice_pass: str,
    insecure: bool,
    cleanup_eligs: list[int],
    cleanup_grants: list[int],
) -> None:
    elig_resp = http_json(
        sys_adm.opener,
        "POST",
        f"{admin_url}/admin/jit/eligibilities",
        headers=csrf_hdr(sys_adm),
        payload={
            "username": alice_email,
            "permission": "ComplianceAdmin",
            "max_duration_min": 60,
            "require_approval": True,
            "note": "e2e-jit",
        },
    )
    eobj = parse_obj(elig_resp)
    elig_id = int(eobj["id"]) if isinstance(eobj.get("id"), (int, float)) else 0
    record("jit-create-eligibility", elig_resp.status == 201 and elig_id > 0, f"status={elig_resp.status} id={elig_id}")
    if elig_id > 0:
        cleanup_eligs.append(elig_id)

    alice_sess = login_admin(admin_url, alice_email, alice_pass, insecure)
    alice_set = http_json(alice_sess.opener, "GET", f"{admin_url}/admin/jit/settings", headers=csrf_hdr(alice_sess))
    alice_me = http_json(alice_sess.opener, "GET", f"{admin_url}/admin/jit/me", headers=csrf_hdr(alice_sess))
    record(
        "jit-eligible-only-scoped",
        alice_set.status == 403 and alice_me.status == 200 and "ComplianceAdmin" in alice_me.body,
        f"settings={alice_set.status} me={alice_me.status}",
    )

    req_resp = http_json(
        alice_sess.opener,
        "POST",
        f"{admin_url}/admin/jit/requests",
        headers=csrf_hdr(alice_sess),
        payload={"permission": "ComplianceAdmin", "duration_min": 30, "reason": "E2E-JIT approval workflow check"},
    )
    gobj = parse_obj(req_resp)
    gid = int(gobj["id"]) if isinstance(gobj.get("id"), (int, float)) else 0
    record("jit-request-pending", req_resp.status == 201 and gobj.get("status") == "pending" and gid > 0, f"status={req_resp.status} gid={gid}")
    if gid > 0:
        cleanup_grants.append(gid)
        app_resp = http_json(sys_adm.opener, "POST", f"{admin_url}/admin/jit/grants/{gid}/approve", headers=csrf_hdr(sys_adm), payload={"note": "e2e ok"})
        record("jit-sysadmin-approve", app_resp.status == 200 and parse_obj(app_resp).get("status") == "active", f"status={app_resp.status}")
        rev_resp = http_json(alice_sess.opener, "POST", f"{admin_url}/admin/jit/grants/{gid}/revoke", headers=csrf_hdr(alice_sess), payload={"note": "e2e done"})
        record("jit-owner-revoke", rev_resp.status == 200 and parse_obj(rev_resp).get("status") == "revoked", f"status={rev_resp.status}")
        if rev_resp.status == 200 and gid in cleanup_grants:
            cleanup_grants.remove(gid)

    sys_elig = http_json(
        sys_adm.opener,
        "POST",
        f"{admin_url}/admin/jit/eligibilities",
        headers=csrf_hdr(sys_adm),
        payload={"username": sys_user, "permission": "ComplianceAdmin", "max_duration_min": 60, "require_approval": True, "note": "e2e-self-approve"},
    )
    sobj = parse_obj(sys_elig)
    sys_elig_id = int(sobj["id"]) if isinstance(sobj.get("id"), (int, float)) else 0
    if sys_elig_id > 0:
        cleanup_eligs.append(sys_elig_id)
    sys_req = http_json(
        sys_adm.opener,
        "POST",
        f"{admin_url}/admin/jit/requests",
        headers=csrf_hdr(sys_adm),
        payload={"permission": "ComplianceAdmin", "duration_min": 15, "reason": "E2E-JIT self-approval ban check"},
    )
    sg = parse_obj(sys_req)
    sgid = int(sg["id"]) if isinstance(sg.get("id"), (int, float)) else 0
    if sgid > 0:
        cleanup_grants.append(sgid)
        self_app = http_json(sys_adm.opener, "POST", f"{admin_url}/admin/jit/grants/{sgid}/approve", headers=csrf_hdr(sys_adm), payload={})
        record("jit-self-approval-forbidden", self_app.status == 403 and "self-approval" in self_app.body, f"status={self_app.status}")
        deny_resp = http_json(sys_adm.opener, "POST", f"{admin_url}/admin/jit/grants/{sgid}/deny", headers=csrf_hdr(sys_adm), payload={"note": "e2e cleanup"})
        record("jit-deny-pending", deny_resp.status == 200 and parse_obj(deny_resp).get("status") == "denied", f"status={deny_resp.status}")
        if deny_resp.status == 200 and sgid in cleanup_grants:
            cleanup_grants.remove(sgid)


def verify_audit_tag_and_sweep(
    admin_url: str,
    sys_adm: AdminSess,
    sys_user: str,
    orig: dict[str, object],
    cleanup_grants: list[int],
) -> None:
    dg = http_json(
        sys_adm.opener,
        "POST",
        f"{admin_url}/admin/jit/grants",
        headers=csrf_hdr(sys_adm),
        payload={"username": sys_user, "permission": "DiscoveryManagement", "duration_min": 15, "reason": "E2E-JIT audit tag check"},
    )
    gobj = parse_obj(dg)
    gid = int(gobj["id"]) if isinstance(gobj.get("id"), (int, float)) else 0
    record("jit-direct-grant", dg.status == 201 and gid > 0, f"status={dg.status} gid={gid}")
    if gid > 0:
        cleanup_grants.append(gid)
        upd = http_json(
            sys_adm.opener,
            "PUT",
            f"{admin_url}/admin/jit/settings",
            headers=csrf_hdr(sys_adm),
            payload={"max_duration_min": orig.get("max_duration_min", 240), "notify_enabled": False},
        )
        record("jit-settings-update-under-grant", upd.status == 200, f"status={upd.status}")
        aud = http_json(sys_adm.opener, "GET", f"{admin_url}/admin/audit?action=jit_settings.update&limit=5", headers=csrf_hdr(sys_adm))
        compact = aud.body.replace(" ", "")
        record("jit-audit-tagged", aud.status == 200 and "jit_grant_ids" in compact and str(gid) in compact, f"status={aud.status}")
        rev = http_json(sys_adm.opener, "POST", f"{admin_url}/admin/jit/grants/{gid}/revoke", headers=csrf_hdr(sys_adm), payload={"note": "e2e done"})
        record("jit-revoke-direct-grant", rev.status == 200, f"status={rev.status}")
        if rev.status == 200 and gid in cleanup_grants:
            cleanup_grants.remove(gid)

    sw = http_json(sys_adm.opener, "POST", f"{admin_url}/admin/jit/sweep", headers=csrf_hdr(sys_adm), payload={})
    record("jit-sweep", sw.status == 200 and "expired" in sw.body, f"status={sw.status}")


def cleanup(
    admin_url: str,
    sys_adm: AdminSess,
    orig: dict[str, object],
    cleanup_eligs: list[int],
    cleanup_grants: list[int],
) -> None:
    for gid in list(cleanup_grants):
        http_json(sys_adm.opener, "POST", f"{admin_url}/admin/jit/grants/{gid}/revoke", headers=csrf_hdr(sys_adm), payload={"note": "e2e cleanup"})
    for eid in list(cleanup_eligs):
        http_json(sys_adm.opener, "DELETE", f"{admin_url}/admin/jit/eligibilities/{eid}", headers=csrf_hdr(sys_adm))
    if orig and "allowed_permissions" in orig:
        restore = {
            "enabled": orig.get("enabled", True),
            "default_duration_min": orig.get("default_duration_min", 60),
            "max_duration_min": orig.get("max_duration_min", 240),
            "min_reason_len": orig.get("min_reason_len", 10),
            "require_approval": orig.get("require_approval", False),
            "notify_enabled": orig.get("notify_enabled", True),
            "allowed_permissions": orig.get("allowed_permissions"),
        }
        res = http_json(sys_adm.opener, "PUT", f"{admin_url}/admin/jit/settings", headers=csrf_hdr(sys_adm), payload=restore)
        record("cleanup-restore-policy", res.status == 200, f"status={res.status}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--dom-admin-user", default="admin@sanalofis.com.tr")
    parser.add_argument("--dom-admin-pass", default="")
    parser.add_argument("--alice-email", default="alice@hermesdns.com")
    parser.add_argument("--alice-pass", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    sys_adm = login_admin(admin_url, args.admin_user, args.admin_pass, args.insecure)
    dom_adm = login_admin(admin_url, args.dom_admin_user, args.dom_admin_pass, args.insecure) if args.dom_admin_pass else None
    raw_op, _jar = make_opener(args.insecure)

    orig: dict[str, object] = {}
    cleanup_eligs: list[int] = []
    cleanup_grants: list[int] = []
    try:
        orig = verify_access_and_ui(admin_url, raw_op, sys_adm, dom_adm)
        # Disable email notifications during E2E to avoid spamming test inboxes; restored in finally.
        http_json(sys_adm.opener, "PUT", f"{admin_url}/admin/jit/settings", headers=csrf_hdr(sys_adm), payload={"notify_enabled": False})
        verify_eligibility_and_approval(admin_url, sys_adm, args.admin_user, args.alice_email, args.alice_pass, args.insecure, cleanup_eligs, cleanup_grants)
        verify_audit_tag_and_sweep(admin_url, sys_adm, args.admin_user, orig, cleanup_grants)
    finally:
        cleanup(admin_url, sys_adm, orig, cleanup_eligs, cleanup_grants)

    failed = sum(1 for _n, ok, _d in RESULTS if not ok)
    passed = len(RESULTS) - failed
    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
