#!/usr/bin/env python3
"""Live E2E suite for OpenLDAP / Active Directory sync, SSRF/TLS guards, RBAC, and optional live sync."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )
    return opener, cj


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    json_body: object | None = None,
    headers: dict[str, str] | None = None,
) -> HTTPResp:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with opener.open(req, timeout=20) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def parse_json(raw: bytes, default: object) -> object:
    if not raw:
        return default
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return default


def parse_json_dict(raw: bytes) -> dict[str, object]:
    val = parse_json(raw, {})
    return val if isinstance(val, dict) else {}


def csrf_headers(cj: http.cookiejar.CookieJar) -> dict[str, str]:
    csrf = next((c.value for c in cj if c.name == "hermex_admin_csrf"), "")
    return {"X-CSRF-Token": csrf} if csrf else {}


def admin_login(opener: urllib.request.OpenerDirector, cj: http.cookiejar.CookieJar, base: str, user: str, password: str) -> dict[str, str]:
    resp = http_req(opener, "POST", f"{base}/admin/login", {"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")
    hdrs = csrf_headers(cj)
    if not hdrs:
        raise RuntimeError("missing hermex_admin_csrf cookie after login")
    return hdrs


def mcp_init(opener: urllib.request.OpenerDirector, base: str, hdrs: dict[str, str]) -> tuple[str, int, str]:
    r_tok = http_req(opener, "POST", f"{base}/admin/mcp-tokens", {"name": f"e2e-ldap-{uuid.uuid4().hex[:6]}", "scope": "read_write"}, hdrs)
    data = parse_json_dict(r_tok.body)
    info = data.get("info")
    info_id = info.get("id") if isinstance(info, dict) else None
    tok = str(data.get("token") or "")
    tok_id = int(info_id or data.get("id") or 0)
    if not tok or tok_id <= 0:
        raise RuntimeError(f"failed to create MCP token HTTP {r_tok.status}")
    init_hdrs = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    payload = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e-ldap", "version": "1.0"}}}
    r_in = http_req(opener, "POST", f"{base}/admin/mcp", payload, init_hdrs)
    sid = r_in.headers.get("mcp-session-id", "")
    if sid:
        init_hdrs["Mcp-Session-Id"] = sid
    http_req(opener, "POST", f"{base}/admin/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, init_hdrs)
    return tok, tok_id, sid


def extract_sse_json(raw: str) -> dict[str, object]:
    trimmed = raw.strip()
    if trimmed.startswith("{"):
        return json.loads(trimmed)
    for line in trimmed.splitlines():
        if line.startswith("data:"):
            candidate = line[5:].strip()
            if candidate.startswith("{"):
                return json.loads(candidate)
    return {}


def parse_mcp_result(status: int, obj: dict[str, object]) -> tuple[bool, object]:
    res = obj.get("result")
    if status != 200 or bool(obj.get("error")) or not isinstance(res, dict):
        return False, obj
    if res.get("isError"):
        return False, obj
    content = res.get("content")
    has_first = isinstance(content, list) and len(content) > 0 and isinstance(content[0], dict)
    first = content[0] if has_first else {}
    txt = str(first.get("text") or "").strip()
    parsed = json.loads(txt) if txt.startswith(("{", "[")) else {"text": txt}
    return True, parsed


def mcp_call(opener: urllib.request.OpenerDirector, base: str, tok: str, sid: str, req_id: int, name: str, args: dict[str, object] | None = None) -> tuple[bool, object]:
    hdrs = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if sid:
        hdrs["Mcp-Session-Id"] = sid
    payload = {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}
    r = http_req(opener, "POST", f"{base}/admin/mcp", payload, hdrs)
    obj = extract_sse_json(r.body.decode("utf-8", "replace"))
    return parse_mcp_result(r.status, obj)


def test_security_and_validation(opener: urllib.request.OpenerDirector, base: str, hdrs: dict[str, str], insecure: bool) -> None:
    anon_op, cj_anon = build_opener(insecure)
    del cj_anon
    r_unauth = http_req(anon_op, "GET", f"{base}/admin/ldap/connections")
    r_nocsrf = http_req(opener, "POST", f"{base}/admin/ldap/connections", {"Name": "no-csrf", "URI": "ldaps://ldap.invalid:636", "BaseDN": "dc=x,dc=y"})
    record("LDAP_unauth_and_csrf_rejected", r_unauth.status == 401 and r_nocsrf.status == 403, f"unauth={r_unauth.status} nocsrf={r_nocsrf.status}")

    r_plain = http_req(opener, "POST", f"{base}/admin/ldap/connections", {"Name": f"plain-{uuid.uuid4().hex[:6]}", "URI": "ldap://ldap.invalid:389", "StartTLS": False, "BaseDN": "dc=x,dc=y"}, hdrs)
    r_bad_attr = http_req(opener, "POST", f"{base}/admin/ldap/connections", {"Name": f"attr-{uuid.uuid4().hex[:6]}", "URI": "ldaps://ldap.invalid:636", "BaseDN": "dc=x,dc=y", "UsernameAttr": "bad attr!"}, hdrs)
    record("LDAP_rejects_plaintext_and_bad_attr", r_plain.status == 400 and r_bad_attr.status == 400, f"plain={r_plain.status} attr={r_bad_attr.status}")


def find_domain(opener: urllib.request.OpenerDirector, base: str, hdrs: dict[str, str], preferred: str) -> tuple[int, str]:
    r = http_req(opener, "GET", f"{base}/admin/domains", headers=hdrs)
    doms = parse_json(r.body, [])
    rows = [d for d in (doms if isinstance(doms, list) else []) if isinstance(d, dict)]
    if not rows:
        return 0, ""
    wanted = preferred.lower()
    chosen = next((d for d in rows if wanted and str(d.get("Name", "")).lower() == wanted), rows[0])
    return int(chosen.get("ID") or 0), str(chosen.get("Name") or "")


def verify_connection_crud(opener: urllib.request.OpenerDirector, base: str, hdrs: dict[str, str]) -> int:
    name = f"e2e-ldap-{uuid.uuid4().hex[:6]}"
    r_cr = http_req(opener, "POST", f"{base}/admin/ldap/connections", {"Name": name, "URI": "ldaps://ad-e2e.invalid:636", "StartTLS": False, "BindDN": "cn=svc,dc=e2e,dc=invalid", "BindPassword": "Secret!123", "BaseDN": "dc=e2e,dc=invalid", "UsernameAttr": "mail"}, hdrs)
    conn_id = int(parse_json_dict(r_cr.body).get("id") or 0)
    if r_cr.status != 201 or conn_id <= 0:
        record("LDAP_connection_CRUD_and_secret_redaction", False, f"create={r_cr.status}")
        return 0

    r_get = http_req(opener, "GET", f"{base}/admin/ldap/connections/{conn_id}", headers=hdrs)
    conn_view = parse_json_dict(r_get.body).get("Connection")
    redacted_ok = isinstance(conn_view, dict) and conn_view.get("BindPasswordSet") is True and "Secret!123" not in r_get.body.decode("utf-8", "replace")
    r_upd = http_req(opener, "PUT", f"{base}/admin/ldap/connections/{conn_id}", {"Name": f"{name}-upd", "URI": "ldap://ad-e2e.invalid:389", "StartTLS": True, "BindDN": "cn=svc,dc=e2e,dc=invalid", "BaseDN": "dc=e2e,dc=invalid", "UsernameAttr": "mail"}, hdrs)
    r_get2 = http_req(opener, "GET", f"{base}/admin/ldap/connections/{conn_id}", headers=hdrs)
    c2 = parse_json_dict(r_get2.body).get("Connection")
    kept_pw = isinstance(c2, dict) and c2.get("BindPasswordSet") is True and c2.get("StartTLS") is True
    record("LDAP_connection_CRUD_and_secret_redaction", all([redacted_ok, r_upd.status == 204, kept_pw]), f"id={conn_id} redacted={redacted_ok} upd={r_upd.status}")
    return conn_id


def verify_binding_crud_and_ui(opener: urllib.request.OpenerDirector, base: str, hdrs: dict[str, str], conn_id: int, dom_id: int, tok: str, sid: str) -> int:
    r_bad = http_req(opener, "POST", f"{base}/admin/ldap/bindings", {"ConnectionID": conn_id, "DomainID": dom_id, "Preset": "unknown-preset"}, hdrs)
    r_bind = http_req(opener, "POST", f"{base}/admin/ldap/bindings", {"ConnectionID": conn_id, "DomainID": dom_id, "Preset": "ad", "SyncIntervalMinutes": 15}, hdrs)
    bind_id = int(parse_json_dict(r_bind.body).get("id") or 0)
    if r_bind.status != 201 or bind_id <= 0:
        record("LDAP_binding_CRUD_reset_MCP_and_UI", False, f"bad={r_bad.status} bind={r_bind.status}")
        return 0

    b_obj = parse_json_dict(http_req(opener, "GET", f"{base}/admin/ldap/bindings/{bind_id}", headers=hdrs).body)
    mapping = b_obj.get("Mapping") if isinstance(b_obj.get("Mapping"), dict) else {}
    init_ok = all([r_bad.status == 400, b_obj.get("SyncIntervalMinutes") == 15, bool(mapping.get("hideMissingUsers"))])

    ok_bad_iv, bad_res = mcp_call(opener, base, tok, sid, 11, "update_ldap_binding", {"id": bind_id, "connection_id": conn_id, "sync_interval_minutes": 2, "mapping": {"hideMissingUsers": True}})
    ok_upd, upd_res = mcp_call(opener, base, tok, sid, 12, "update_ldap_binding", {"id": bind_id, "connection_id": conn_id, "sync_interval_minutes": 30, "mapping": {"hideMissingUsers": False}})
    del bad_res, upd_res
    r_rst = http_req(opener, "POST", f"{base}/admin/ldap/bindings/{bind_id}/reset", {}, hdrs)
    r_ui_list = http_req(opener, "GET", f"{base}/admin/ui/ldap", headers=hdrs)
    r_ui_det = http_req(opener, "GET", f"{base}/admin/ui/ldap/bindings/{bind_id}", headers=hdrs)
    ui_txt = r_ui_det.body.decode("utf-8", "replace")
    ui_ok = all([r_ui_list.status == 200, r_ui_det.status == 200, 'name="sync_interval_minutes"' in ui_txt, 'name="hide_missing_users"' in ui_txt])
    record("LDAP_binding_CRUD_reset_MCP_and_UI", all([init_ok, not ok_bad_iv, ok_upd, r_rst.status == 204, ui_ok]), f"bind={bind_id} rst={r_rst.status} ui={r_ui_det.status}")
    return bind_id


def verify_ro_rbac(opener: urllib.request.OpenerDirector, base: str, hdrs: dict[str, str], dom_name: str, conn_id: int, insecure: bool) -> None:
    tag = uuid.uuid4().hex[:6]
    ro_email = f"e2eldapro-{tag}@{dom_name}"
    ro_pass = "TempLdapRO!2345"
    ro_role_id = 0
    created_u = False
    try:
        r_cu = http_req(opener, "POST", f"{base}/admin/users", {"email": ro_email, "password": ro_pass, "displayname": "E2E LDAP RO"}, hdrs)
        created_u = r_cu.status in (200, 201)
        gu_obj = parse_json_dict(http_req(opener, "GET", f"{base}/admin/users/{ro_email}", headers=hdrs).body)
        uid = int(gu_obj.get("id") or gu_obj.get("ID") or 0)
        r_cr = http_req(opener, "POST", f"{base}/admin/roles", {"name": f"E2E_LDAPRO_{tag}", "description": "ro", "permissions": [{"name": "SystemAdminRO"}], "userIDs": [uid]}, hdrs)
        ro_role_id = int(parse_json_dict(r_cr.body).get("id") or 0)
        op_ro, cj_ro = build_opener(insecure)
        ro_hdrs = admin_login(op_ro, cj_ro, base, ro_email, ro_pass)
        r_read = http_req(op_ro, "GET", f"{base}/admin/ldap/connections", headers=ro_hdrs)
        r_write = http_req(op_ro, "DELETE", f"{base}/admin/ldap/connections/{conn_id}", headers=ro_hdrs)
        record("LDAP_RBAC_SystemAdminRO_403", r_read.status == 200 and r_write.status == 403, f"read={r_read.status} del={r_write.status}")
    finally:
        if ro_role_id > 0:
            http_req(opener, "DELETE", f"{base}/admin/roles/{ro_role_id}", headers=hdrs)
        if created_u:
            http_req(opener, "DELETE", f"{base}/admin/users/{ro_email}?deleteFiles=true", headers=hdrs)


def verify_optional_live_ldap(opener: urllib.request.OpenerDirector, base: str, hdrs: dict[str, str], args: argparse.Namespace, dom_id: int) -> None:
    if not args.ldap_url:
        return
    conn_id, bind_id = 0, 0
    try:
        r_c = http_req(opener, "POST", f"{base}/admin/ldap/connections", {"Name": f"e2e-live-ldap-{uuid.uuid4().hex[:6]}", "URI": args.ldap_url, "StartTLS": args.ldap_url.startswith("ldap://"), "BindDN": args.ldap_bind_dn, "BindPassword": args.ldap_bind_password, "BaseDN": args.ldap_base_dn, "UsernameAttr": "mail"}, hdrs)
        conn_id = int(parse_json_dict(r_c.body).get("id") or 0)
        if conn_id <= 0:
            record("LDAP_live_bind_and_sync", False, f"conn={r_c.status}")
            return
        r_b = http_req(opener, "POST", f"{base}/admin/ldap/bindings", {"ConnectionID": conn_id, "DomainID": dom_id, "Preset": args.ldap_preset, "SyncIntervalMinutes": 0}, hdrs)
        bind_id = int(parse_json_dict(r_b.body).get("id") or 0)
        if bind_id <= 0:
            record("LDAP_live_bind_and_sync", False, f"bind={r_b.status}")
            return
        r_s = http_req(opener, "POST", f"{base}/admin/ldap/bindings/{bind_id}/sync", {}, hdrs)
        record("LDAP_live_bind_and_sync", r_s.status in (200, 202), f"conn={conn_id} bind={bind_id} sync={r_s.status}")
    finally:
        if bind_id > 0:
            http_req(opener, "DELETE", f"{base}/admin/ldap/bindings/{bind_id}", headers=hdrs)
        if conn_id > 0:
            http_req(opener, "DELETE", f"{base}/admin/ldap/connections/{conn_id}", headers=hdrs)


def parse_cli() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="hermEX LDAP / AD Sync live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--domain", default="")
    parser.add_argument("--ldap-url", default="")
    parser.add_argument("--ldap-bind-dn", default="")
    parser.add_argument("--ldap-bind-password", default="")
    parser.add_argument("--ldap-base-dn", default="")
    parser.add_argument("--ldap-preset", default="inetorgperson")
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_cli()
    opener, cj = build_opener(args.insecure)
    base = args.admin_url.rstrip("/")
    hdrs = admin_login(opener, cj, base, args.admin_user, args.admin_password)
    tok, tok_id, sid = mcp_init(opener, base, hdrs)
    conn_id, bind_id = 0, 0
    try:
        test_security_and_validation(opener, base, hdrs, args.insecure)
        dom_id, dom_name = find_domain(opener, base, hdrs, args.domain)
        if dom_id <= 0:
            record("LDAP_domain_lookup", False, "no domain available")
            return 1
        conn_id = verify_connection_crud(opener, base, hdrs)
        if conn_id > 0:
            bind_id = verify_binding_crud_and_ui(opener, base, hdrs, conn_id, dom_id, tok, sid)
            verify_ro_rbac(opener, base, hdrs, dom_name, conn_id, args.insecure)
        verify_optional_live_ldap(opener, base, hdrs, args, dom_id)
    finally:
        if bind_id > 0:
            http_req(opener, "DELETE", f"{base}/admin/ldap/bindings/{bind_id}", headers=hdrs)
        if conn_id > 0:
            http_req(opener, "DELETE", f"{base}/admin/ldap/connections/{conn_id}", headers=hdrs)
        if tok_id > 0:
            http_req(opener, "DELETE", f"{base}/admin/mcp-tokens/{tok_id}", headers=hdrs)

    failed = sum(1 for item in RESULTS if not item[1])
    print(f"\nSUMMARY: {len(RESULTS) - failed}/{len(RESULTS)} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
