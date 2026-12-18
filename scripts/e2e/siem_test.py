#!/usr/bin/env python3
"""Live E2E suite for Real-Time SIEM Streaming (RFC 5424/CEF/LEEF/Splunk HEC) and Sharded Audit Chain."""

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
    sink_ids: list[int] = field(default_factory=list)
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


def create_temp_admin(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    insecure: bool,
    tmp: CleanupState,
    email: str,
    perms: list[dict[str, object]],
) -> tuple[urllib.request.OpenerDirector, str]:
    pw = f"Sm!{secrets.token_hex(8)}A1"
    u_resp = admin_api(opener, admin_url, csrf, "POST", "/admin/users", {"email": email, "password": pw, "displayname": "E2E SIEM RBAC"})
    if u_resp.status not in (200, 201):
        raise RuntimeError(f"create temp user {email} failed: {u_resp.status}")
    tmp.user_emails.append(email)
    uid = int(parse_json_obj(u_resp.body).get("id", 0))  # type: ignore[union-attr]
    r_resp = admin_api(
        opener,
        admin_url,
        csrf,
        "POST",
        "/admin/roles",
        {"name": f"E2E_SIEM_{secrets.token_hex(4)}", "description": "e2e siem role", "permissions": perms, "userIDs": [uid]},
    )
    if r_resp.status not in (200, 201):
        raise RuntimeError(f"create temp role failed: {r_resp.status}")
    tmp.role_ids.append(int(parse_json_obj(r_resp.body).get("id", 0)))  # type: ignore[union-attr]
    return admin_login(admin_url, email, pw, insecure)


def test_audit_chain_and_exports(opener: urllib.request.OpenerDirector, admin_url: str, csrf: str) -> None:
    ver = admin_api(opener, admin_url, csrf, "GET", "/admin/audit/verify")
    ver_obj = parse_json_obj(ver.body)
    valid = isinstance(ver_obj, dict) and ver_obj.get("valid") is True
    record("SIEM_sharded_audit_chain_verify", ver.status == 200 and valid, f"HTTP {ver.status} body={ver.body[:120]!r}")

    cef = admin_api(opener, admin_url, csrf, "GET", "/admin/audit/export?format=cef&limit=5")
    leef = admin_api(opener, admin_url, csrf, "GET", "/admin/audit/export?format=leef&limit=5")
    cef_ok = cef.status == 200 and b"CEF:0|hermEX|hermEX|1.0|" in cef.body
    leef_ok = leef.status == 200 and b"LEEF:2.0|hermEX|hermEX|1.0|" in leef.body
    record("SIEM_audit_export_cef_and_leef", cef_ok and leef_ok, f"cef={cef.status} leef={leef.status}")

    ui = admin_api(opener, admin_url, csrf, "GET", "/admin/ui/siem")
    ui_html = ui.body.decode("utf-8", "replace")
    record("SIEM_admin_ui_render", ui.status == 200 and 'id="siem-panel"' in ui_html, f"HTTP {ui.status}")


def test_guards_and_rbac(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    domain: str,
    insecure: bool,
    tmp: CleanupState,
) -> None:
    ssrf_sys = admin_api(
        opener, admin_url, csrf, "POST", "/admin/siem/sinks",
        {"name": "E2E SSRF Syslog", "kind": "syslog_tls", "endpoint": "127.0.0.1:6514", "allow_internal": False},
    )
    ssrf_hec = admin_api(
        opener, admin_url, csrf, "POST", "/admin/siem/sinks",
        {"name": "E2E SSRF HEC", "kind": "splunk_hec", "endpoint": "https://127.0.0.1:8088/services/collector/event", "hec_token": "tok", "allow_internal": False},
    )
    record("SIEM_ssrf_guard_400", ssrf_sys.status == 400 and ssrf_hec.status == 400, f"sys={ssrf_sys.status} hec={ssrf_hec.status}")

    no_csrf = admin_api(
        opener, admin_url, "", "POST", "/admin/siem/sinks",
        {"name": "E2E NoCSRF", "kind": "syslog_tls", "endpoint": "siem.example.com:6514"},
    )
    record("SIEM_csrf_guard_403", no_csrf.status == 403, f"HTTP {no_csrf.status}")

    tag = secrets.token_hex(4)
    aud_op, aud_csrf = create_temp_admin(opener, admin_url, csrf, insecure, tmp, f"e2e-siemaud-{tag}@{domain}", [{"name": "AuditReader"}])
    aud_get = admin_api(aud_op, admin_url, aud_csrf, "GET", "/admin/siem/sinks")
    aud_post = admin_api(aud_op, admin_url, aud_csrf, "POST", "/admin/siem/flush", {})
    record("SIEM_AuditReader_readonly", aud_get.status == 200 and aud_post.status == 403, f"get={aud_get.status} flush={aud_post.status}")

    ro_op, ro_csrf = create_temp_admin(opener, admin_url, csrf, insecure, tmp, f"e2e-siemro-{tag}@{domain}", [{"name": "SystemAdminRO"}])
    ro_get = admin_api(ro_op, admin_url, ro_csrf, "GET", "/admin/siem/sinks")
    ro_post = admin_api(ro_op, admin_url, ro_csrf, "POST", "/admin/siem/flush", {})
    record("SIEM_SystemAdminRO_readonly", ro_get.status == 200 and ro_post.status == 403, f"get={ro_get.status} flush={ro_post.status}")


def test_live_splunk_hec_lifecycle(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    base_url: str,
    csrf: str,
    tmp: CleanupState,
) -> None:
    hec_url = base_url.rstrip("/") + "/api/v1/auth/logout"
    tok = "e2e-hec-secret-" + secrets.token_hex(6)
    c_r = admin_api(
        opener, admin_url, csrf, "POST", "/admin/siem/sinks",
        {
            "name": f"E2E Splunk {secrets.token_hex(3)}",
            "kind": "splunk_hec",
            "format": "splunk_json",
            "endpoint": hec_url,
            "hec_token": tok,
            "hec_index": "audit_e2e",
            "start_from": "now",
        },
    )
    c_raw = c_r.body.decode("utf-8", "replace")
    c_obj = parse_json_obj(c_r.body)
    sid = int(c_obj.get("id", 0)) if isinstance(c_obj, dict) else 0
    if sid > 0:
        tmp.sink_ids.append(sid)
    create_ok = all([c_r.status == 201, sid > 0, tok not in c_raw, '"hec_token_set":true' in c_raw])
    record("SIEM_create_and_secret_redact", create_ok, f"HTTP {c_r.status} sid={sid}")
    if sid <= 0:
        return

    upd_r = admin_api(opener, admin_url, csrf, "PUT", f"/admin/siem/sinks/{sid}", {"hec_index": "audit_e2e_v2"})
    t_r = admin_api(opener, admin_url, csrf, "POST", f"/admin/siem/sinks/{sid}/test", {})
    record("SIEM_update_and_live_test", upd_r.status == 200 and t_r.status == 200, f"upd={upd_r.status} test={t_r.status}")

    p_r = admin_api(opener, admin_url, csrf, "POST", f"/admin/siem/sinks/{sid}/pause", {"reason": "e2e"})
    r_r = admin_api(opener, admin_url, csrf, "POST", f"/admin/siem/sinks/{sid}/resume", {})
    f_r = admin_api(opener, admin_url, csrf, "POST", "/admin/siem/flush", {})
    f_obj = parse_json_obj(f_r.body)
    flush_ok = all([
        p_r.status == 200,
        r_r.status == 200,
        f_r.status == 200,
        isinstance(f_obj, dict) and int(f_obj.get("sinks_processed", 0)) >= 1,
    ])
    record("SIEM_pause_resume_and_flush", flush_ok, f"flush={f_r.body[:120]!r}")


def mcp_exercise_siem_tools(
    raw_op: urllib.request.OpenerDirector,
    admin_url: str,
    base_url: str,
    hdrs: dict[str, str],
) -> bool:
    c1 = http_req(
        raw_op, "POST", admin_url + "/admin/mcp",
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "create_siem_sink", "arguments": {"name": f"E2E MCP SIEM {secrets.token_hex(3)}", "kind": "splunk_hec", "endpoint": base_url.rstrip("/") + "/api/v1/auth/logout", "hec_token": "mcp-e2e-tok"}}},
        hdrs,
    )
    res1 = parse_mcp_payload(c1.body).get("result", {})
    if c1.status != 200 or not isinstance(res1, dict) or res1.get("isError", False):
        return False
    content = res1.get("content", [])
    if not isinstance(content, list) or not content or not isinstance(content[0], dict):
        return False
    created = parse_json_obj(str(content[0].get("text", "")).encode())
    sid = int(created.get("id", 0)) if isinstance(created, dict) else 0
    if sid <= 0:
        return False
    c2 = http_req(
        raw_op, "POST", admin_url + "/admin/mcp",
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_siem_sink", "arguments": {"id": sid}}},
        hdrs,
    )
    c3 = http_req(
        raw_op, "POST", admin_url + "/admin/mcp",
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "export_audit_events", "arguments": {"format": "cef", "limit": 2}}},
        hdrs,
    )
    return c2.status == 200 and c3.status == 200 and b"CEF:0|hermEX|" in c3.body


def test_mcp_siem(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    base_url: str,
    csrf: str,
    insecure: bool,
    tmp: CleanupState,
) -> None:
    tok_r = admin_api(opener, admin_url, csrf, "POST", "/admin/mcp-tokens", {"name": f"e2e-siem-{secrets.token_hex(3)}", "scope": "read_write"})
    tok_obj = parse_json_obj(tok_r.body)
    raw_tok = str(tok_obj.get("token", "")) if isinstance(tok_obj, dict) else ""
    info = tok_obj.get("info", {}) if isinstance(tok_obj, dict) else {}
    if isinstance(info, dict) and info.get("id"):
        tmp.mcp_token_id = int(info["id"])
    if tok_r.status != 201 or not raw_tok.startswith("hxmcp_"):
        record("SIEM_MCP_tools", False, f"token create HTTP {tok_r.status}")
        return

    raw_op, unused_cj = build_opener(insecure)
    hdrs = {"Authorization": f"Bearer {raw_tok}", "Accept": "application/json, text/event-stream"}
    init_r = http_req(
        raw_op, "POST", admin_url + "/admin/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e-siem", "version": "1.0"}}},
        hdrs,
    )
    if sid := init_r.headers.get("mcp-session-id", ""):
        hdrs["Mcp-Session-Id"] = sid
    ok = init_r.status == 200 and unused_cj is not None and mcp_exercise_siem_tools(raw_op, admin_url, base_url, hdrs)
    record("SIEM_MCP_tools", ok, f"init={init_r.status}")


def cleanup(opener: urllib.request.OpenerDirector, admin_url: str, csrf: str, tmp: CleanupState) -> None:
    for sid in reversed(tmp.sink_ids):
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/siem/sinks/{sid}")
    for rid in reversed(tmp.role_ids):
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/roles/{rid}")
    for em in reversed(tmp.user_emails):
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/users/{urllib.parse.quote(em)}?deleteFiles=true")
    if tmp.mcp_token_id:
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/mcp-tokens/{tmp.mcp_token_id}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for Real-Time SIEM Streaming and Sharded Audit Chain")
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
        test_audit_chain_and_exports(opener, admin_url, csrf)
        test_guards_and_rbac(opener, admin_url, csrf, domain, args.insecure, tmp)
        test_live_splunk_hec_lifecycle(opener, admin_url, base_url, csrf, tmp)
        test_mcp_siem(opener, admin_url, base_url, csrf, args.insecure, tmp)
    finally:
        cleanup(opener, admin_url, csrf, tmp)

    failed = [name for name, ok, detail in RESULTS if not ok]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
