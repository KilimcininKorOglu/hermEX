#!/usr/bin/env python3
"""Live E2E suite for bidirectional Sieve <-> Exchange Inbox Rules converter across Webmail, EWS, Admin REST/UI, and MCP."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import http.cookiejar
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class E2ECfg:
    base_url: str
    admin_url: str
    admin_user: str
    admin_password: str
    insecure: bool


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
    form_data: dict[str, str] | None = None,
) -> HTTPResp:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif form_data is not None:
        data = urllib.parse.urlencode(form_data).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with opener.open(req, timeout=20) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def parse_json_dict(raw: bytes) -> dict[str, object]:
    if not raw:
        return {}
    try:
        val = json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return {}
    return val if isinstance(val, dict) else {}


def csrf_headers(cj: http.cookiejar.CookieJar) -> dict[str, str]:
    token = ""
    for cookie in cj:
        if "csrf" in cookie.name.lower():
            token = cookie.value
    return {"X-CSRF-Token": token} if token else {}


def admin_login(admin_url: str, username: str, password: str, insecure: bool) -> tuple[urllib.request.OpenerDirector, dict[str, str], bool]:
    op, cj = build_opener(insecure)
    resp = http_req(op, "POST", f"{admin_url}/admin/login", {"login": username, "password": password})
    return op, csrf_headers(cj), resp.status == 200


def create_temp_user(op: urllib.request.OpenerDirector, admin_url: str, hdrs: dict[str, str], email: str, password: str) -> int:
    resp = http_req(op, "POST", f"{admin_url}/admin/users", {"email": email, "password": password, "displayname": "E2E RuleConv"}, hdrs)
    data = parse_json_dict(resp.body)
    if resp.status not in (200, 201):
        raise RuntimeError(f"create user {email} failed: {resp.status} {resp.body[:200]!r}")
    return int(data.get("id") or 0)


def webmail_seed_and_convert(cfg: E2ECfg, email: str, password: str) -> tuple[urllib.request.OpenerDirector, dict[str, str]]:
    op, cj = build_opener(cfg.insecure)
    login = http_req(op, "POST", f"{cfg.base_url}/api/v1/auth/login", {"email": email, "password": password})
    hdrs = csrf_headers(cj)
    put_set = http_req(op, "PUT", f"{cfg.base_url}/api/v1/settings/appearance", {"theme": "dark", "locale": "en"}, hdrs)
    add_flt = http_req(
        op,
        "POST",
        f"{cfg.base_url}/api/v1/filters",
        {
            "name": "E2E Invoices",
            "enabled": True,
            "conditions": [{"field": "subject", "operator": "contains", "value": "E2EInvoice"}],
            "actions": [{"type": "moveToFolder", "target": "archive"}],
        },
        hdrs,
    )
    record("RuleConv_Webmail_seed", all([login.status == 200, put_set.status == 200, add_flt.status == 200]), f"login={login.status} flt={add_flt.status}")

    prev = http_req(op, "POST", f"{cfg.base_url}/api/v1/filters/to-sieve", {"scriptName": "e2econv", "dryRun": True}, hdrs)
    dry_missing = http_req(op, "GET", f"{cfg.base_url}/api/v1/sieve/scripts/e2econv", headers=hdrs)
    prev_ok = all([prev.status == 200, "E2EInvoice" in str(parse_json_dict(prev.body).get("script") or ""), dry_missing.status == 404])
    record("RuleConv_Webmail_filters_to_sieve_preview", prev_ok, f"status={prev.status} dryGet={dry_missing.status}")

    apply_r = http_req(op, "POST", f"{cfg.base_url}/api/v1/filters/to-sieve", {"scriptName": "e2econv", "activate": True}, hdrs)
    saved = http_req(op, "GET", f"{cfg.base_url}/api/v1/sieve/scripts/e2econv", headers=hdrs)
    apply_ok = all([apply_r.status == 200, parse_json_dict(apply_r.body).get("activated") is True, saved.status == 200])
    record("RuleConv_Webmail_filters_to_sieve_apply", apply_ok, f"status={apply_r.status} saved={saved.status}")

    webmail_verify_sieve_to_filters(cfg, op, hdrs)
    return op, hdrs


def webmail_verify_sieve_to_filters(cfg: E2ECfg, op: urllib.request.OpenerDirector, hdrs: dict[str, str]) -> None:
    strict_r = http_req(op, "POST", f"{cfg.base_url}/api/v1/sieve/to-filters", {"script": 'require ["reject"]; reject "No";', "strict": True, "dryRun": True}, hdrs)
    strict_w = parse_json_dict(strict_r.body).get("warnings")
    record("RuleConv_Webmail_strict_422", all([strict_r.status == 422, isinstance(strict_w, list), bool(strict_w)]), f"status={strict_r.status}")

    s2f = http_req(op, "POST", f"{cfg.base_url}/api/v1/sieve/to-filters", {"scriptName": "e2econv", "mode": "replace"}, hdrs)
    app_get = http_req(op, "GET", f"{cfg.base_url}/api/v1/settings/appearance", headers=hdrs)
    flt_get = http_req(op, "GET", f"{cfg.base_url}/api/v1/filters", headers=hdrs)
    s2f_ok = s2f.status == 200 and parse_json_dict(s2f.body).get("webmailSynced") is True
    app_ok = app_get.status == 200 and parse_json_dict(app_get.body).get("theme") == "dark"
    flt_ok = flt_get.status == 200 and "E2EInvoice" in flt_get.body.decode("utf-8", "replace")
    record("RuleConv_Webmail_sieve_to_filters_sync_and_settings", all([s2f_ok, app_ok, flt_ok]), f"s2f={s2f.status} app={app_ok} flt={flt_ok}")


def ews_get_inbox_rules(cfg: E2ECfg, email: str, password: str) -> HTTPResp:
    op, cj = build_opener(cfg.insecure)
    del cj
    token = base64.b64encode(f"{email}:{password}".encode("utf-8")).decode("ascii")
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
        'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
        '<soap:Header><t:RequestServerVersion Version="Exchange2016"/></soap:Header>'
        f'<soap:Body><m:GetInboxRules><m:MailboxSmtpAddress>{email}</m:MailboxSmtpAddress></m:GetInboxRules></soap:Body>'
        "</soap:Envelope>"
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{cfg.base_url}/EWS/Exchange.asmx",
        data=xml,
        method="POST",
        headers={"Authorization": f"Basic {token}", "Content-Type": "text/xml; charset=utf-8"},
    )
    try:
        with op.open(req, timeout=20) as resp:
            return HTTPResp(resp.status, {}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {}, err.read())


def verify_ews_parity(
    cfg: E2ECfg,
    wm_op: urllib.request.OpenerDirector,
    wm_hdrs: dict[str, str],
    email: str,
    password: str,
) -> None:
    std = ews_get_inbox_rules(cfg, email, password)
    std_txt = std.body.decode("utf-8", "replace")
    std_ok = std.status == 200 and "E2EInvoice" in std_txt and re.search(r"<(?:[^:>]+:)?IsNotSupported>true</", std_txt) is None
    record("RuleConv_EWS_standard_rule_supported", std_ok, f"status={std.status}")

    rej_resp = http_req(
        wm_op,
        "POST",
        f"{cfg.base_url}/api/v1/sieve/to-filters",
        {"script": 'require ["reject"]; if header :contains "Subject" "E2EBounce" { reject "Blocked"; }', "mode": "replace"},
        wm_hdrs,
    )
    ews_rej = ews_get_inbox_rules(cfg, email, password)
    rej_txt = ews_rej.body.decode("utf-8", "replace")
    rej_ok = rej_resp.status == 200 and ews_rej.status == 200 and re.search(r"<(?:[^:>]+:)?IsNotSupported>true</", rej_txt) is not None
    record("RuleConv_EWS_reject_IsNotSupported", rej_ok, f"s2f={rej_resp.status} ews={ews_rej.status}")


def verify_admin_and_rbac(
    cfg: E2ECfg,
    sys_op: urllib.request.OpenerDirector,
    sys_h: dict[str, str],
    ro_op: urllib.request.OpenerDirector,
    ro_h: dict[str, str],
    target_email: str,
) -> None:
    no_csrf = http_req(sys_op, "POST", f"{cfg.admin_url}/admin/users/{target_email}/rules/to-sieve", {"dryRun": True})
    ro_post = http_req(ro_op, "POST", f"{cfg.admin_url}/admin/users/{target_email}/rules/to-sieve", {"dryRun": True}, ro_h)
    ok_rest = http_req(sys_op, "POST", f"{cfg.admin_url}/admin/users/{target_email}/rules/to-sieve", {"dryRun": True}, sys_h)
    ui_sieve = http_req(sys_op, "POST", f"{cfg.admin_url}/admin/ui/users/{target_email}/rules/to-sieve", headers=sys_h, form_data={"dry_run": "1"})
    ui_rules = http_req(
        sys_op,
        "POST",
        f"{cfg.admin_url}/admin/ui/users/{target_email}/sieve/to-rules",
        headers=sys_h,
        form_data={"script": 'require ["fileinto"]; if header :contains "Subject" "UI" { fileinto "Archive"; }', "dry_run": "1"},
    )
    ok = all([
        no_csrf.status == 403,
        ro_post.status == 403,
        ok_rest.status == 200,
        "E2EBounce" in str(parse_json_dict(ok_rest.body).get("script") or ""),
        ui_sieve.status == 200 and b"<pre" in ui_sieve.body,
        ui_rules.status == 200,
    ])
    record("RuleConv_Admin_REST_RBAC_CSRF_and_UI", ok, f"csrf={no_csrf.status} ro={ro_post.status} rest={ok_rest.status} ui={ui_sieve.status}/{ui_rules.status}")


def parse_mcp_json(raw: bytes) -> dict[str, object]:
    text = raw.decode("utf-8", "replace").strip()
    if text.startswith("{"):
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data:"):
            candidate = line[5:].strip()
            if candidate.startswith("{"):
                return json.loads(candidate)
    return {}


def verify_mcp_tools(cfg: E2ECfg, sys_op: urllib.request.OpenerDirector, sys_h: dict[str, str], target_email: str) -> None:
    tok_resp = http_req(sys_op, "POST", f"{cfg.admin_url}/admin/mcp-tokens", {"name": f"E2E_RC_{uuid.uuid4().hex[:6]}", "scope": "read_write", "expires_days": 1}, sys_h)
    tok_data = parse_json_dict(tok_resp.body)
    raw_tok = str(tok_data.get("token") or "")
    info = tok_data.get("info") if isinstance(tok_data.get("info"), dict) else {}
    tok_id = int(info.get("id") or 0)
    try:
        hdrs = {"Authorization": f"Bearer {raw_tok}", "Accept": "application/json, text/event-stream"}
        init_r = http_req(sys_op, "POST", f"{cfg.admin_url}/admin/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}}}, hdrs)
        sid = init_r.headers.get("mcp-session-id", "")
        if sid:
            hdrs["Mcp-Session-Id"] = sid
        c1 = http_req(sys_op, "POST", f"{cfg.admin_url}/admin/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "convert_rules_to_sieve", "arguments": {"email": target_email, "dry_run": True}}}, hdrs)
        c2 = http_req(sys_op, "POST", f"{cfg.admin_url}/admin/mcp", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "convert_sieve_to_rules", "arguments": {"email": target_email, "script": 'if header :contains "Subject" "MCP" { discard; }', "dry_run": True}}}, hdrs)
        r1 = parse_mcp_json(c1.body).get("result") or {}
        r2 = parse_mcp_json(c2.body).get("result") or {}
        ok = all([raw_tok.startswith("hxmcp_"), init_r.status == 200, c1.status == 200, c2.status == 200, not r1.get("isError"), not r2.get("isError")])
        record("RuleConv_MCP_tools", ok, f"init={init_r.status} c1={c1.status} c2={c2.status}")
    finally:
        if tok_id > 0:
            http_req(sys_op, "DELETE", f"{cfg.admin_url}/admin/mcp-tokens/{tok_id}", headers=sys_h)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for bidirectional Sieve <-> Inbox Rules converter")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    cfg = E2ECfg(args.base_url.rstrip("/"), args.admin_url.rstrip("/"), args.admin_user, args.admin_password, args.insecure)
    sys_op, sys_h, logged_in = admin_login(cfg.admin_url, cfg.admin_user, cfg.admin_password, cfg.insecure)
    record("RuleConv_Admin_login", logged_in, cfg.admin_user)
    if not logged_in:
        return 1

    domain = cfg.admin_user.split("@", 1)[1] if "@" in cfg.admin_user else "hermesdns.com"
    tag = uuid.uuid4().hex[:8]
    user_email = f"e2e-ruleconv-{tag}@{domain}"
    ro_email = f"e2e-ruleconv-ro-{tag}@{domain}"
    user_pw = f"Rc!{uuid.uuid4().hex[:14]}A1"
    ro_pw = f"Ro!{uuid.uuid4().hex[:14]}B2"
    ro_role_id = 0
    try:
        create_temp_user(sys_op, cfg.admin_url, sys_h, user_email, user_pw)
        ro_uid = create_temp_user(sys_op, cfg.admin_url, sys_h, ro_email, ro_pw)
        role_r = http_req(sys_op, "POST", f"{cfg.admin_url}/admin/roles", {"name": f"E2E_RCRO_{tag}", "description": "ro", "permissions": [{"name": "SystemAdminRO"}], "userIDs": [ro_uid]}, sys_h)
        ro_role_id = int(parse_json_dict(role_r.body).get("id") or 0)
        ro_op, ro_h, ro_logged = admin_login(cfg.admin_url, ro_email, ro_pw, cfg.insecure)
        record("RuleConv_RO_login", ro_logged and ro_role_id > 0, f"role={ro_role_id}")

        wm_op, wm_hdrs = webmail_seed_and_convert(cfg, user_email, user_pw)
        verify_ews_parity(cfg, wm_op, wm_hdrs, user_email, user_pw)
        verify_admin_and_rbac(cfg, sys_op, sys_h, ro_op, ro_h, user_email)
        verify_mcp_tools(cfg, sys_op, sys_h, user_email)
    finally:
        if ro_role_id > 0:
            http_req(sys_op, "DELETE", f"{cfg.admin_url}/admin/roles/{ro_role_id}", headers=sys_h)
        http_req(sys_op, "DELETE", f"{cfg.admin_url}/admin/users/{urllib.parse.quote(ro_email)}?deleteFiles=true", headers=sys_h)
        http_req(sys_op, "DELETE", f"{cfg.admin_url}/admin/users/{urllib.parse.quote(user_email)}?deleteFiles=true", headers=sys_h)

    passed = sum(1 for item in RESULTS if item[1])
    total = len(RESULTS)
    print(f"\nrule_converter SUMMARY: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
