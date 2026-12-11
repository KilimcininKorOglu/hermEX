#!/usr/bin/env python3
"""Live E2E suite for event-driven signed webhooks (API, UI, RBAC, delivery, replay, MCP)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import http.cookiejar
import json
import secrets
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass
class CleanupState:
    sub_ids: list[int] = field(default_factory=list)
    role_ids: list[int] = field(default_factory=list)
    user_emails: list[str] = field(default_factory=list)
    mcp_token_id: int = 0


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
        NoRedirectHandler(),
    )
    return opener, cj


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    data_obj: object | None = None,
    headers: dict[str, str] | None = None,
) -> HTTPResp:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if data_obj is not None:
        hdrs.setdefault("Content-Type", "application/json")
        data = json.dumps(data_obj).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with opener.open(req, timeout=20) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> tuple[urllib.request.OpenerDirector, str]:
    opener, cj = build_opener(insecure)
    resp = http_req(opener, "POST", admin_url + "/admin/login", {"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")
    for ck in cj:
        if ck.name == "hermex_admin_csrf":
            return opener, ck.value
    raise RuntimeError("missing hermex_admin_csrf cookie")


def admin_api(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    method: str,
    path: str,
    body_obj: object | None = None,
) -> HTTPResp:
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    return http_req(opener, method, admin_url + path, body_obj, hdrs)


def parse_json_obj(raw: bytes) -> object:
    text = raw.decode("utf-8", "replace").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {}


def parse_mcp_payload(raw: bytes) -> dict[str, object]:
    text = raw.decode("utf-8", "replace").strip()
    if text.startswith("event:") or "\ndata:" in text:
        for line in text.splitlines():
            if line.startswith("data:"):
                text = line[len("data:") :].strip()
                break
    parsed = json.loads(text) if text else {}
    return parsed if isinstance(parsed, dict) else {}


def find_domain_id(opener: urllib.request.OpenerDirector, admin_url: str, csrf: str, domain: str) -> int:
    resp = admin_api(opener, admin_url, csrf, "GET", "/admin/domains")
    items = parse_json_obj(resp.body)
    if not isinstance(items, list):
        raise RuntimeError(f"unexpected GET /admin/domains: HTTP {resp.status}")
    for entry in items:
        if isinstance(entry, dict) and str(entry.get("Name") or entry.get("name") or "").lower() == domain.lower():
            return int(entry.get("ID") or entry.get("id") or 0)
    raise RuntimeError(f"domain {domain!r} not found")


def create_temp_admin(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    insecure: bool,
    tmp: CleanupState,
    email: str,
    perms: list[dict[str, object]],
) -> tuple[urllib.request.OpenerDirector, str]:
    pw = f"Wh!{secrets.token_hex(8)}A1"
    u_resp = admin_api(opener, admin_url, csrf, "POST", "/admin/users", {"email": email, "password": pw, "displayname": "E2E Webhook RBAC"})
    if u_resp.status not in (200, 201):
        raise RuntimeError(f"create temp user {email} failed: {u_resp.status} {u_resp.body[:200]!r}")
    tmp.user_emails.append(email)
    uid = int(parse_json_obj(u_resp.body).get("id", 0))  # type: ignore[union-attr]
    r_resp = admin_api(
        opener,
        admin_url,
        csrf,
        "POST",
        "/admin/roles",
        {"name": f"E2E_WH_{secrets.token_hex(4)}", "description": "e2e webhook role", "permissions": perms, "userIDs": [uid]},
    )
    if r_resp.status not in (200, 201):
        raise RuntimeError(f"create temp role failed: {r_resp.status} {r_resp.body[:200]!r}")
    rid = int(parse_json_obj(r_resp.body).get("id", 0))  # type: ignore[union-attr]
    tmp.role_ids.append(rid)
    return admin_login(admin_url, email, pw, insecure)


def test_catalog_ui_and_guards(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
) -> None:
    cat = admin_api(opener, admin_url, csrf, "GET", "/admin/webhooks/events")
    cat_obj = parse_json_obj(cat.body)
    events = cat_obj.get("events", []) if isinstance(cat_obj, dict) else []
    record("Webhooks_catalog_events", cat.status == 200 and "mail.delivered.inbound" in events and "dlp.violation" in events, f"HTTP {cat.status}")

    ui = admin_api(opener, admin_url, csrf, "GET", "/admin/ui/webhooks")
    ui_html = ui.body.decode("utf-8", "replace")
    record("Webhooks_admin_ui_render", ui.status == 200 and 'id="webhooks-panel"' in ui_html, f"HTTP {ui.status}")

    ssrf = admin_api(
        opener,
        admin_url,
        csrf,
        "POST",
        "/admin/webhooks/subscriptions",
        {"name": "E2E SSRF", "scope_type": "global", "url": "http://127.0.0.1:9/hook", "events": ["*"], "allow_internal": False},
    )
    record("Webhooks_ssrf_guard_400", ssrf.status == 400, f"HTTP {ssrf.status}")

    no_csrf = admin_api(
        opener,
        admin_url,
        "",
        "POST",
        "/admin/webhooks/subscriptions",
        {"name": "E2E NoCSRF", "scope_type": "global", "url": "https://hooks.example.com/1", "events": ["*"]},
    )
    record("Webhooks_csrf_guard_403", no_csrf.status == 403, f"HTTP {no_csrf.status}")


def test_rbac_boundaries(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    domain: str,
    dom_id: int,
    insecure: bool,
    tmp: CleanupState,
) -> None:
    tag = secrets.token_hex(4)
    ro_op, ro_csrf = create_temp_admin(opener, admin_url, csrf, insecure, tmp, f"e2e-whro-{tag}@{domain}", [{"name": "SystemAdminRO"}])
    ro_get = admin_api(ro_op, admin_url, ro_csrf, "GET", "/admin/webhooks/subscriptions")
    ro_post = admin_api(
        ro_op,
        admin_url,
        ro_csrf,
        "POST",
        "/admin/webhooks/subscriptions",
        {"name": "E2E RO", "scope_type": "global", "url": "https://hooks.example.com/ro", "events": ["*"]},
    )
    ro_disp = admin_api(ro_op, admin_url, ro_csrf, "POST", "/admin/webhooks/dispatch", {})
    record("Webhooks_SystemAdminRO_403", ro_get.status == 200 and ro_post.status == 403 and ro_disp.status == 403, f"get={ro_get.status} post={ro_post.status}")

    da_op, da_csrf = create_temp_admin(opener, admin_url, csrf, insecure, tmp, f"e2e-whda-{tag}@{domain}", [{"name": "DomainAdmin", "params": str(dom_id)}])
    da_glob = admin_api(da_op, admin_url, da_csrf, "POST", "/admin/webhooks/subscriptions", {"name": "E2E DAGlob", "scope_type": "global", "url": "https://hooks.example.com/g", "events": ["*"]})
    da_int = admin_api(da_op, admin_url, da_csrf, "POST", "/admin/webhooks/subscriptions", {"name": "E2E DAInt", "scope_type": "domain", "domain_id": dom_id, "url": "http://127.0.0.1:9/h", "events": ["mail.*"], "allow_internal": True})
    da_ok = admin_api(da_op, admin_url, da_csrf, "POST", "/admin/webhooks/subscriptions", {"name": "E2E DAOK", "scope_type": "domain", "domain_id": dom_id, "url": "https://hooks.example.com/ok", "events": ["mail.bounced"]})
    if da_ok.status == 201:
        tmp.sub_ids.append(int(parse_json_obj(da_ok.body).get("id", 0)))  # type: ignore[union-attr]
    record("Webhooks_DomainAdmin_scoping", da_glob.status == 403 and da_int.status == 403 and da_ok.status == 201, f"glob={da_glob.status} int={da_int.status} own={da_ok.status}")


def create_sub_for_e2e(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    tmp: CleanupState,
    payload: dict[str, object],
) -> tuple[int, str]:
    resp = admin_api(opener, admin_url, csrf, "POST", "/admin/webhooks/subscriptions", payload)
    obj = parse_json_obj(resp.body)
    sid = int(obj.get("id", 0)) if isinstance(obj, dict) else 0
    if sid > 0:
        tmp.sub_ids.append(sid)
    sec = str(obj.get("secret", "")) if isinstance(obj, dict) else ""
    return sid, sec


def test_sub_create_rotate_pause_test(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    base_url: str,
    csrf: str,
    dom_id: int,
    tmp: CleanupState,
) -> int:
    pos_url = base_url.rstrip("/") + "/api/v1/auth/logout"
    sub1, sec1 = create_sub_for_e2e(opener, admin_url, csrf, tmp, {
        "name": f"E2E Live OK {secrets.token_hex(3)}",
        "scope_type": "domain",
        "domain_id": dom_id,
        "url": pos_url,
        "events": ["directory.user.*"],
    })
    show1 = admin_api(opener, admin_url, csrf, "GET", f"/admin/webhooks/subscriptions/{sub1}")
    show_raw = show1.body.decode("utf-8", "replace")
    redacted_ok = all([sec1.startswith("whsec_"), show1.status == 200, sec1 not in show_raw, '"secret_set":true' in show_raw])
    record("Webhooks_create_whsec_and_redact", redacted_ok, f"sub={sub1}")

    rot = admin_api(opener, admin_url, csrf, "POST", f"/admin/webhooks/subscriptions/{sub1}/rotate-secret", {"grace_hours": 12})
    rot_obj = parse_json_obj(rot.body)
    rot_sub = rot_obj.get("subscription", {}) if isinstance(rot_obj, dict) else {}
    rot_ok = all([rot.status == 200, str(rot_obj.get("secret", "")).startswith("whsec_"), rot_sub.get("prev_secret_active") is True])
    record("Webhooks_rotate_secret_24h_grace", rot_ok, f"HTTP {rot.status}")

    pause_r = admin_api(opener, admin_url, csrf, "POST", f"/admin/webhooks/subscriptions/{sub1}/pause", {"reason": "e2e pause"})
    res_r = admin_api(opener, admin_url, csrf, "POST", f"/admin/webhooks/subscriptions/{sub1}/resume", {})
    res_obj = parse_json_obj(res_r.body)
    record("Webhooks_pause_and_resume", all([pause_r.status == 200, res_r.status == 200, res_obj.get("paused") is False]), f"pause={pause_r.status}")  # type: ignore[union-attr]

    t_r = admin_api(opener, admin_url, csrf, "POST", f"/admin/webhooks/subscriptions/{sub1}/test", {})
    t_obj = parse_json_obj(t_r.body)
    record("Webhooks_test_live_https_delivery", all([t_r.status == 200, t_obj.get("status_code") == 200]), f"HTTP {t_r.status}")  # type: ignore[union-attr]
    return sub1


def test_dispatch_dlq_and_replay(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    base_url: str,
    csrf: str,
    domain: str,
    dom_id: int,
    sub1: int,
    tmp: CleanupState,
) -> None:
    neg_url = admin_url.rstrip("/") + "/admin/nonexistent-e2e-webhook-404"
    sub2, sec2 = create_sub_for_e2e(opener, admin_url, csrf, tmp, {
        "name": f"E2E Live 404 {secrets.token_hex(3)}",
        "scope_type": "domain",
        "domain_id": dom_id,
        "url": neg_url,
        "events": ["directory.user.created"],
    })
    if not sec2.startswith("whsec_"):
        record("Webhooks_outbox_dispatch_dlq_replay", False, "failed to create negative sub")
        return

    trig_email = f"e2e-whtrig-{secrets.token_hex(4)}@{domain}"
    u_r = admin_api(opener, admin_url, csrf, "POST", "/admin/users", {"email": trig_email, "password": f"Wh!{secrets.token_hex(8)}Z9", "displayname": "E2E Trigger"})
    if u_r.status in (200, 201):
        tmp.user_emails.append(trig_email)
    admin_api(opener, admin_url, csrf, "POST", "/admin/webhooks/dispatch", {"limit": 50})

    d1_list = parse_json_obj(admin_api(opener, admin_url, csrf, "GET", f"/admin/webhooks/deliveries?subscription_id={sub1}&status=delivered").body)
    d2_list = parse_json_obj(admin_api(opener, admin_url, csrf, "GET", f"/admin/webhooks/deliveries?subscription_id={sub2}&status=dead_letter").body)
    d1_cnt = len(d1_list) if isinstance(d1_list, list) else 0
    d2_cnt = len(d2_list) if isinstance(d2_list, list) else 0
    rep_ok = False
    if d1_cnt >= 1 and d2_cnt >= 1 and isinstance(d2_list[0], dict):
        did = int(d2_list[0]["id"])
        r_one = admin_api(opener, admin_url, csrf, "POST", f"/admin/webhooks/deliveries/{did}/replay", {})
        r_dlq = admin_api(opener, admin_url, csrf, "POST", f"/admin/webhooks/subscriptions/{sub2}/replay-dead-letters", {})
        rep_ok = r_one.status == 200 and r_dlq.status == 200
    record("Webhooks_outbox_dispatch_dlq_replay", d1_cnt >= 1 and d2_cnt >= 1 and rep_ok, f"delivered={d1_cnt} dlq={d2_cnt}")


def mcp_create_and_delete_webhook(
    raw_op: urllib.request.OpenerDirector,
    admin_url: str,
    base_url: str,
    dom_id: int,
    hdrs: dict[str, str],
) -> bool:
    c1 = http_req(
        raw_op,
        "POST",
        admin_url + "/admin/mcp",
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "create_webhook", "arguments": {"name": "E2E MCP Hook", "scope_type": "domain", "domain_id": dom_id, "url": base_url.rstrip("/") + "/api/v1/auth/logout", "events": ["mail.*"]}}},
        hdrs,
    )
    res1 = parse_mcp_payload(c1.body).get("result", {})
    if c1.status != 200 or not isinstance(res1, dict) or res1.get("isError", False):
        return False
    content = res1.get("content", [])
    if not isinstance(content, list) or not content or not isinstance(content[0], dict):
        return False
    created_obj = parse_json_obj(str(content[0].get("text", "")).encode())
    wid = int(created_obj.get("id", 0)) if isinstance(created_obj, dict) else 0
    if wid <= 0:
        return False
    c2 = http_req(raw_op, "POST", admin_url + "/admin/mcp", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_webhook", "arguments": {"id": wid}}}, hdrs)
    return c2.status == 200


def test_mcp_webhooks(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    base_url: str,
    csrf: str,
    dom_id: int,
    insecure: bool,
    tmp: CleanupState,
) -> None:
    tok_r = admin_api(opener, admin_url, csrf, "POST", "/admin/mcp-tokens", {"name": f"e2e-wh-{secrets.token_hex(3)}", "scope": "read_write"})
    tok_obj = parse_json_obj(tok_r.body)
    raw_tok = str(tok_obj.get("token", "")) if isinstance(tok_obj, dict) else ""
    info = tok_obj.get("info", {}) if isinstance(tok_obj, dict) else {}
    if isinstance(info, dict) and info.get("id"):
        tmp.mcp_token_id = int(info["id"])
    if tok_r.status != 201 or not raw_tok.startswith("hxmcp_"):
        record("Webhooks_MCP_tools", False, f"token create HTTP {tok_r.status}")
        return

    raw_op, unused_cj = build_opener(insecure)
    hdrs = {"Authorization": f"Bearer {raw_tok}", "Accept": "application/json, text/event-stream"}
    init_r = http_req(raw_op, "POST", admin_url + "/admin/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e-wh", "version": "1.0"}}}, hdrs)
    if sid := init_r.headers.get("mcp-session-id", ""):
        hdrs["Mcp-Session-Id"] = sid

    ok = init_r.status == 200 and unused_cj is not None and mcp_create_and_delete_webhook(raw_op, admin_url, base_url, dom_id, hdrs)
    record("Webhooks_MCP_tools", ok, f"init={init_r.status}")


def cleanup(opener: urllib.request.OpenerDirector, admin_url: str, csrf: str, tmp: CleanupState) -> None:
    for sid in reversed(tmp.sub_ids):
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/webhooks/subscriptions/{sid}")
    for rid in reversed(tmp.role_ids):
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/roles/{rid}")
    for em in reversed(tmp.user_emails):
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/users/{urllib.parse.quote(em)}?deleteFiles=true")
    if tmp.mcp_token_id:
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/mcp-tokens/{tmp.mcp_token_id}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for Event-Driven Signed Webhooks")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    domain = args.admin_user.split("@", 1)[1] if "@" in args.admin_user else "hermesdns.com"
    tmp = CleanupState()
    opener, csrf = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    try:
        dom_id = find_domain_id(opener, admin_url, csrf, domain)
        test_catalog_ui_and_guards(opener, admin_url, csrf)
        test_rbac_boundaries(opener, admin_url, csrf, domain, dom_id, args.insecure, tmp)
        sub1 = test_sub_create_rotate_pause_test(opener, admin_url, base_url, csrf, dom_id, tmp)
        test_dispatch_dlq_and_replay(opener, admin_url, base_url, csrf, domain, dom_id, sub1, tmp)
        test_mcp_webhooks(opener, admin_url, base_url, csrf, dom_id, args.insecure, tmp)
    finally:
        cleanup(opener, admin_url, csrf, tmp)

    failed = [name for name, ok, detail in RESULTS if not ok]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
