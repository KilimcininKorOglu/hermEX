#!/usr/bin/env python3
"""Comprehensive live Admin API & Streamable HTTP MCP Server E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from email import message_from_bytes
from email.message import EmailMessage
import hashlib
import http.cookiejar
import io
import json
import os
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
import xml.etree.ElementTree as ET

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class AdminMCPConfig:
    admin_url: str
    admin_user: str
    admin_password: str
    opener: urllib.request.OpenerDirector
    cj: http.cookiejar.CookieJar
    mail_url: str = ""
    insecure: bool = False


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


def http_json(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "GET",
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def parse_mcp_payload(body: bytes) -> dict | None:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    if text.startswith("{"):
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data:"):
            raw = line[5:].strip()
            if raw.startswith("{"):
                return json.loads(raw)
    return None


def mcp_call(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    token: str | None,
    payload: dict,
    session_id: str = "",
) -> tuple[int, dict[str, str], dict | None]:
    hdrs = {"Accept": "application/json, text/event-stream"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if session_id:
        hdrs["Mcp-Session-Id"] = session_id
    st, resp_hdrs, body = http_json(opener, admin_url, "/admin/mcp", "POST", payload=payload, headers=hdrs)
    parsed = parse_mcp_payload(body) if st == 200 else None
    return st, resp_hdrs, parsed


def test_mcp_auth_rejections(cfg: AdminMCPConfig) -> None:
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "hermex-e2e", "version": "1.0"},
        },
    }
    st, _, _ = mcp_call(cfg.opener, cfg.admin_url, None, init_req)
    record("MCP_unauth_401", st == 401, f"status={st}")

    st, _, _ = mcp_call(cfg.opener, cfg.admin_url, "hxmcp_invalid_token_e2e", init_req)
    record("MCP_invalid_token_401", st == 401, f"status={st}")


def admin_login(cfg: AdminMCPConfig) -> dict[str, str] | None:
    st, _, _ = http_json(
        cfg.opener,
        cfg.admin_url,
        "/admin/login",
        "POST",
        payload={"login": cfg.admin_user, "password": "WrongPassword123!"},
    )
    record("Admin_bad_password_401", st == 401, f"status={st}")

    st, _, body = http_json(
        cfg.opener,
        cfg.admin_url,
        "/admin/login",
        "POST",
        payload={"login": cfg.admin_user, "password": cfg.admin_password},
    )
    ok = st == 200
    record("Admin_login", ok, f"status={st}")
    if not ok:
        return None

    hdrs: dict[str, str] = {}
    csrf = next((c.value for c in cfg.cj if "csrf" in c.name.lower()), "")
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    if body.strip().startswith(b"{"):
        data = json.loads(body)
        if isinstance(data, dict) and data.get("token"):
            hdrs["Authorization"] = f"Bearer {data['token']}"
    return hdrs


def create_token(cfg: AdminMCPConfig, hdrs: dict[str, str], scope: str) -> tuple[str, int]:
    name = f"E2E_{scope}_{uuid.uuid4().hex[:6]}"
    st, _, body = http_json(
        cfg.opener,
        cfg.admin_url,
        "/admin/mcp-tokens",
        "POST",
        payload={"name": name, "scope": scope, "expires_days": 1},
        headers=hdrs,
    )
    data = json.loads(body) if st in (200, 201) else {}
    raw_token = str(data.get("token") or "")
    tok_id = int(data.get("info", {}).get("id") or 0)
    record(f"Admin_create_mcp_token_{scope}", st in (200, 201) and raw_token.startswith("hxmcp_") and tok_id > 0, f"status={st} id={tok_id}")
    return raw_token, tok_id


def mcp_init_session(cfg: AdminMCPConfig, token: str, label: str) -> str:
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "hermex-e2e", "version": "1.0"},
        },
    }
    st, resp_hdrs, data = mcp_call(cfg.opener, cfg.admin_url, token, init_req)
    sid = resp_hdrs.get("mcp-session-id", "")
    ok = st == 200 and data is not None and "result" in data
    record(f"MCP_initialize_{label}", ok, f"status={st} sid={sid[:12]}")
    if ok:
        mcp_call(cfg.opener, cfg.admin_url, token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
    return sid


def check_read_denial(cfg: AdminMCPConfig, token: str, sid: str) -> None:
    call_write = {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "create_domain", "arguments": {"domain": "forbidden-e2e.test"}},
    }
    st, _, data = mcp_call(cfg.opener, cfg.admin_url, token, call_write, sid)
    err = (data or {}).get("error") is not None
    is_err = bool(((data or {}).get("result") or {}).get("isError"))
    record("MCP_read_scope_denies_write", st == 200 and (err or is_err), f"status={st}")


def exercise_mcp_tools(cfg: AdminMCPConfig, token: str, sid: str, scope: str) -> None:
    st, _, data = mcp_call(cfg.opener, cfg.admin_url, token, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid)
    tools = ((data or {}).get("result") or {}).get("tools", [])
    record(f"MCP_tools_list_{scope}", st == 200 and len(tools) > 0, f"count={len(tools)}")

    call_read = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_domains", "arguments": {}}}
    st, _, data = mcp_call(cfg.opener, cfg.admin_url, token, call_read, sid)
    res = (data or {}).get("result") or {}
    record(f"MCP_call_list_domains_{scope}", st == 200 and not res.get("isError", False), f"status={st}")

    if scope == "read":
        check_read_denial(cfg, token, sid)


def cleanup_tokens(cfg: AdminMCPConfig, hdrs: dict[str, str], tokens: list[tuple[str, int]]) -> None:
    for raw_token, tok_id in tokens:
        if tok_id <= 0:
            continue
        st, _, _ = http_json(cfg.opener, cfg.admin_url, f"/admin/mcp-tokens/{tok_id}", "DELETE", headers=hdrs)
        record(f"Admin_revoke_mcp_token_{tok_id}", st in (200, 204), f"status={st}")

        init_req = {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "hermex-e2e", "version": "1.0"},
            },
        }
        st_rev, _, _ = mcp_call(cfg.opener, cfg.admin_url, raw_token, init_req)
        record(f"MCP_revoked_token_401_{tok_id}", st_rev == 401, f"status={st_rev}")


def mcp_tool_json(cfg: AdminMCPConfig, token: str, sid: str, call_id: int, name: str, arguments: dict | None = None) -> tuple[bool, dict | list]:
    args = {} if arguments is None else arguments
    payload = {"jsonrpc": "2.0", "id": call_id, "method": "tools/call", "params": {"name": name, "arguments": args}}
    st, _, data = mcp_call(cfg.opener, cfg.admin_url, token, payload, sid)
    if st != 200 or not isinstance(data, dict) or data.get("error"):
        return False, {}
    res = data.get("result", {})
    if res.get("isError"):
        return False, {}
    content = res.get("content", [])
    txt = str(content[0].get("text", "")).strip() if content else ""
    if not txt:
        return True, {}
    if txt.startswith(("{", "[")):
        return True, json.loads(txt)
    return True, {"text": txt}


def verify_mcp_system_sieve(cfg: AdminMCPConfig, token: str, sid: str, orig_sieve: dict) -> None:
    want_scripts = int(orig_sieve.get("max_scripts", 20)) + 1
    try:
        ok, res = mcp_tool_json(cfg, token, sid, 11, "set_sieve_settings", {"settings": {"max_scripts": want_scripts}})
        matched = isinstance(res, dict) and res.get("MaxScripts") == want_scripts
        record("MCP_set_sieve_settings", bool(ok and matched), f"ok={ok} res={res}")
    finally:
        if orig_sieve:
            mcp_tool_json(cfg, token, sid, 13, "set_sieve_settings", {"settings": orig_sieve})


def verify_mcp_system_jmap(cfg: AdminMCPConfig, token: str, sid: str, orig_jmap: dict) -> None:
    want_conc = int(orig_jmap.get("max_concurrent_requests", 8))
    try:
        ok, res = mcp_tool_json(cfg, token, sid, 12, "set_jmap_settings", {"settings": {"max_concurrent_requests": want_conc}})
        matched = isinstance(res, dict) and res.get("MaxConcurrentRequests") == want_conc
        record("MCP_set_jmap_settings", bool(ok and matched), f"ok={ok} res={res}")
    finally:
        if orig_jmap:
            mcp_tool_json(cfg, token, sid, 14, "set_jmap_settings", {"settings": orig_jmap})


def verify_mcp_system_sieve_jmap(cfg: AdminMCPConfig, token: str, sid: str) -> None:
    ok_sys, sys_data = mcp_tool_json(cfg, token, sid, 10, "show_system_settings")
    sys_dict = sys_data if isinstance(sys_data, dict) else {}
    orig_sieve = dict(sys_dict.get("sieve_settings", {}))
    orig_jmap = dict(sys_dict.get("jmap_settings", {}))
    record("MCP_system_settings_has_sieve_jmap", bool(ok_sys and orig_sieve and orig_jmap), f"ok={ok_sys}")
    verify_mcp_system_sieve(cfg, token, sid, orig_sieve)
    verify_mcp_system_jmap(cfg, token, sid, orig_jmap)


def verify_mcp_dns_srv(cfg: AdminMCPConfig, token: str, sid: str, dom_name: str) -> None:
    ok_dns, recs = mcp_tool_json(cfg, token, sid, 20, "dns_records", {"domain": dom_name})
    ok_chk, chk = mcp_tool_json(cfg, token, sid, 21, "check_dns", {"domain": dom_name})
    recs_txt = json.dumps(recs)
    chk_txt = json.dumps(chk)
    srv_present = f"_sieve._tcp.{dom_name}" in recs_txt and f"_jmap._tcp.{dom_name}" in recs_txt
    chk_present = "ManageSieve SRV" in chk_txt and "JMAP SRV" in chk_txt
    record("MCP_dns_includes_sieve_jmap_SRV", bool(ok_dns and ok_chk and srv_present and chk_present), dom_name)


def verify_mcp_public_folders(cfg: AdminMCPConfig, token: str, sid: str) -> None:
    ok_d, doms = mcp_tool_json(cfg, token, sid, 60, "list_domains", {})
    dom_list = doms if isinstance(doms, list) else []
    if not ok_d or not dom_list:
        record("MCP_public_folders_domain", False, "no domain")
        return
    dom_name = str(dom_list[0].get("name") or dom_list[0].get("Name") or "")
    ok_u, users = mcp_tool_json(cfg, token, sid, 61, "list_users", {"domain": dom_name})
    user_list = users if isinstance(users, list) else []
    grantee = ""
    if ok_u:
        for u in user_list:
            addr = str(u.get("username") or u.get("email") or "")
            if addr.endswith("@" + dom_name):
                grantee = addr
                break
    tag = uuid.uuid4().hex[:6]
    root_name = f"E2E_MCP_PF_{tag}"
    ren_name = f"E2E_MCP_PFRen_{tag}"
    sub_name = f"E2E_MCP_Sub_{tag}"
    root_fid = 0
    try:
        ok_cr, cr_res = mcp_tool_json(cfg, token, sid, 62, "create_public_folder", {"domain": dom_name, "name": root_name})
        ok_ls, ls_res = mcp_tool_json(cfg, token, sid, 63, "list_public_folders", {"domain": dom_name})
        pf_list = ls_res if isinstance(ls_res, list) else []
        match = next((f for f in pf_list if (f.get("name") or f.get("DisplayName")) == root_name), None)
        root_fid = int((match or {}).get("id") or (match or {}).get("ID") or (cr_res.get("id") if isinstance(cr_res, dict) else 0) or 0)
        record("MCP_create_public_folder", bool(ok_cr and ok_ls and root_fid > 0), f"fid={root_fid}")
        if not root_fid:
            return

        ok_rn, _ = mcp_tool_json(cfg, token, sid, 64, "rename_public_folder", {"domain": dom_name, "folder_id": root_fid, "name": ren_name})
        record("MCP_rename_public_folder", ok_rn, f"fid={root_fid}")

        ok_sub, _ = mcp_tool_json(cfg, token, sid, 65, "create_public_folder", {"domain": dom_name, "name": sub_name, "parent_id": root_fid})
        record("MCP_create_public_subfolder", ok_sub, f"parent={root_fid}")

        ok_g1, _ = mcp_tool_json(cfg, token, sid, 66, "grant_public_folder", {"domain": dom_name, "folder_id": root_fid, "grantee": "anyone", "rights": "reviewer"})
        ok_g2 = True
        ok_rev = True
        if grantee:
            ok_g2, _ = mcp_tool_json(cfg, token, sid, 67, "grant_public_folder", {"domain": dom_name, "folder_id": root_fid, "grantee": grantee, "rights": "editor"})
            ok_rev, _ = mcp_tool_json(cfg, token, sid, 68, "revoke_public_folder", {"domain": dom_name, "folder_id": root_fid, "grantee": grantee})
        ok_ls2, ls_res2 = mcp_tool_json(cfg, token, sid, 69, "list_public_folders", {"domain": dom_name})
        pf_after = next((f for f in (ls_res2 if isinstance(ls_res2, list) else []) if int(f.get("id") or f.get("ID") or 0) == root_fid), {})
        grants = pf_after.get("grants") or pf_after.get("Grants") or []
        anyone_kept = any(int(g.get("memberID", g.get("member_id", g.get("MemberID", -1)))) == 0 for g in grants)
        user_gone = not grantee or not any(str(g.get("name") or g.get("Name") or "").lower() == grantee.lower() for g in grants)
        record("MCP_public_folder_acl_and_revoke_preserves_anyone", bool(ok_g1 and ok_g2 and ok_rev and ok_ls2 and anyone_kept and user_gone), f"kept={anyone_kept} gone={user_gone}")
    finally:
        if root_fid:
            ok_del, _ = mcp_tool_json(cfg, token, sid, 70, "delete_public_folder", {"domain": dom_name, "folder_id": root_fid})
            record("MCP_delete_public_folder_cleanup", ok_del, f"fid={root_fid}")


def domain_sieve_mode(data: object) -> str:
    if not isinstance(data, dict):
        return ""
    return str(data.get("SieveRuleMode", data.get("sieve_rule_mode", "")))


def first_domain_name(cfg: AdminMCPConfig, token: str, sid: str) -> str:
    ok_dl, dom_list = mcp_tool_json(cfg, token, sid, 15, "list_domains")
    if not ok_dl or not isinstance(dom_list, list) or not dom_list:
        return ""
    entry = dom_list[0]
    return str(entry.get("Name", entry.get("name", ""))) if isinstance(entry, dict) else ""


def verify_mcp_domain_and_dns(cfg: AdminMCPConfig, token: str, sid: str) -> None:
    dom_name = first_domain_name(cfg, token, sid)
    if not dom_name:
        record("MCP_domain_sieve_and_dns", False, "no domain")
        return
    ok_sd, sd = mcp_tool_json(cfg, token, sid, 16, "show_domain", {"domain": dom_name})
    orig_mode = domain_sieve_mode(sd)
    try:
        ok_up, _ = mcp_tool_json(cfg, token, sid, 17, "update_domain", {"domain": dom_name, "sieve_rule_mode": "rules_first"})
        ok_sd2, sd2 = mcp_tool_json(cfg, token, sid, 18, "show_domain", {"domain": dom_name})
        mode_ok = domain_sieve_mode(sd2) == "rules_first"
        record("MCP_update_domain_sieve_rule_mode", bool(ok_sd and ok_up and ok_sd2 and mode_ok), dom_name)
    finally:
        mcp_tool_json(cfg, token, sid, 19, "update_domain", {"domain": dom_name, "sieve_rule_mode": orig_mode})
    verify_mcp_dns_srv(cfg, token, sid, dom_name)


def verify_mcp_canned_responses(cfg: AdminMCPConfig, token: str, sid: str, dom_name: str) -> None:
    import base64
    name = f"E2E Canned {uuid.uuid4().hex[:6]}"
    shortcut = f"mcpe2e{uuid.uuid4().hex[:4]}"
    cr_id = 0
    try:
        ok_cr, cr_obj = mcp_tool_json(
            cfg, token, sid, 27, "create_canned_response",
            {
                "domain": dom_name, "name": name, "category": "E2E", "shortcut": shortcut,
                "subject": "Subj {first_name}", "body": "Hi {company} on {date}",
                "default_to": [f"postmaster@{dom_name}"], "default_cc": [f"alice@{dom_name}"],
            },
        )
        cr_id = int(cr_obj.get("id", cr_obj.get("ID", 0)) or 0) if isinstance(cr_obj, dict) else 0
        ok_ls, ls_obj = mcp_tool_json(cfg, token, sid, 28, "list_canned_responses", {"domain": dom_name})
        listed = any(isinstance(x, dict) and int(x.get("id", x.get("ID", 0)) or 0) == cr_id for x in (ls_obj if isinstance(ls_obj, list) else []))
        record("MCP_canned_response_create_list", bool(ok_cr and cr_id > 0 and ok_ls and listed), f"id={cr_id}")
        if cr_id > 0:
            ok_att, att_obj = mcp_tool_json(
                cfg, token, sid, 290, "add_canned_response_attachment",
                {"domain": dom_name, "id": cr_id, "filename": "mcp.txt", "content_base64": base64.b64encode(b"mcp-att").decode("ascii")},
            )
            att_id = int(att_obj.get("id", att_obj.get("ID", 0)) or 0) if isinstance(att_obj, dict) else 0
            ok_la, la_obj = mcp_tool_json(cfg, token, sid, 291, "list_canned_response_attachments", {"domain": dom_name, "id": cr_id})
            att_listed = any(isinstance(x, dict) and int(x.get("id", x.get("ID", 0)) or 0) == att_id for x in (la_obj if isinstance(la_obj, list) else []))
            ok_da, _ = mcp_tool_json(cfg, token, sid, 292, "delete_canned_response_attachment", {"domain": dom_name, "id": cr_id, "attachment_id": att_id})
            record("MCP_canned_response_attachments", bool(ok_att and att_id > 0 and ok_la and att_listed and ok_da), f"att_id={att_id}")
            ok_up, up_obj = mcp_tool_json(
                cfg, token, sid, 29, "update_canned_response",
                {"domain": dom_name, "id": cr_id, "name": name + " Upd", "category": "E2E", "shortcut": shortcut, "subject": "Upd", "body": "Body"},
            )
            record("MCP_canned_response_update", bool(ok_up and isinstance(up_obj, dict)), f"ok={ok_up}")
    finally:
        if cr_id > 0:
            ok_dl, _ = mcp_tool_json(cfg, token, sid, 30, "delete_canned_response", {"domain": dom_name, "id": cr_id})
            record("MCP_canned_response_delete", bool(ok_dl), f"id={cr_id}")


def verify_mcp_user_contact_office(cfg: AdminMCPConfig, token: str, sid: str, dom_name: str) -> None:
    ok_lu, users_obj = mcp_tool_json(cfg, token, sid, 31, "list_users", {"domain": dom_name})
    if not ok_lu or not isinstance(users_obj, list) or not users_obj:
        record("MCP_user_contact_office", False, "no users in domain")
        return
    first = users_obj[0]
    email = str(first.get("Username", first.get("username", first.get("Email", first.get("email", ""))))) if isinstance(first, dict) else ""
    if not email:
        record("MCP_user_contact_office", False, f"no email in {first}")
        return
    _, orig_obj = mcp_tool_json(cfg, token, sid, 32, "show_user_contact", {"email": email})
    orig_office = str(orig_obj.get("office", "")) if isinstance(orig_obj, dict) else ""
    test_office = f"MCP Office {uuid.uuid4().hex[:5]}"
    try:
        ok_set, _ = mcp_tool_json(cfg, token, sid, 33, "set_user_contact", {"email": email, "fields": {"office": test_office}})
        ok_get, got_obj = mcp_tool_json(cfg, token, sid, 34, "show_user_contact", {"email": email})
        got_office = str(got_obj.get("office", "")) if isinstance(got_obj, dict) else ""
        record("MCP_user_contact_office", bool(ok_set and ok_get and got_office == test_office), f"{email}={got_office}")
    finally:
        mcp_tool_json(cfg, token, sid, 35, "set_user_contact", {"email": email, "fields": {"office": orig_office}})


def verify_mcp_openpgp_and_wkd(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str, dom_name: str) -> None:
    ok_lu, users_obj = mcp_tool_json(cfg, token, sid, 36, "list_users", {"domain": dom_name})
    first = users_obj[0] if (ok_lu and isinstance(users_obj, list) and users_obj) else None
    email = str(first.get("Username", first.get("username", first.get("Email", first.get("email", ""))))) if isinstance(first, dict) else ""
    if email:
        ok_mcp_pgp, _ = mcp_tool_json(cfg, token, sid, 37, "show_user_openpgp", {"email": email})
        st_rest_pgp, _, _ = http_json(cfg.opener, cfg.admin_url, f"/admin/users/{email}/openpgp", headers=hdrs)
        record("MCP_and_Admin_show_user_openpgp", bool(ok_mcp_pgp and st_rest_pgp == 200), f"{email} rest={st_rest_pgp}")

    _, sd = mcp_tool_json(cfg, token, sid, 38, "show_domain", {"domain": dom_name})
    orig_wkd = bool(sd.get("WKDEnabled", sd.get("wkd_enabled", False))) if isinstance(sd, dict) else False
    try:
        ok_up, _ = mcp_tool_json(cfg, token, sid, 39, "update_domain", {"domain": dom_name, "wkd_enabled": True})
        ok_dns, recs = mcp_tool_json(cfg, token, sid, 40, "dns_records", {"domain": dom_name})
        cname_present = f"openpgpkey.{dom_name}" in json.dumps(recs)
        mail_base = f"https://mail.{dom_name}"
        st_wkd, _, _ = http_json(cfg.opener, mail_base, f"/.well-known/openpgpkey/{dom_name}/policy")
        record(
            "MCP_domain_wkd_and_live_policy",
            bool(ok_up and ok_dns and cname_present and st_wkd == 200),
            f"{dom_name} cname={cname_present} policy={st_wkd}",
        )
    finally:
        mcp_tool_json(cfg, token, sid, 41, "update_domain", {"domain": dom_name, "wkd_enabled": orig_wkd})


def _live_eas_provision_bytes(cfg: AdminMCPConfig, mail_base: str) -> bytes:
    # Minimal WBXML Provision phase-1 request: Provision(0x45) > Policies(0x46) >
    # Policy(0x47) > PolicyType(0x48)="MS-EAS-Provisioning-WBXML" > END*3 (page 14)
    wbxml_req = (
        b"\x03\x01\x6a\x00\x00\x0e\x45\x46\x47\x48\x03"
        b"MS-EAS-Provisioning-WBXML\x00\x01\x01\x01\x01"
    )
    creds = base64.b64encode(f"{cfg.admin_user}:{cfg.admin_password}".encode()).decode()
    url = (
        f"{mail_base}/Microsoft-Server-ActiveSync"
        f"?Cmd=Provision&User={urllib.parse.quote(cfg.admin_user)}"
        "&DeviceId=e2eapplist1&DeviceType=iPhone"
    )
    req = urllib.request.Request(url, data=wbxml_req, method="POST")
    req.add_header("Authorization", f"Basic {creds}")
    req.add_header("Content-Type", "application/vnd.ms-sync.wbxml")
    req.add_header("MS-ASProtocolVersion", "14.1")
    req.add_header("X-MS-PolicyKey", "0")
    try:
        with cfg.opener.open(req, timeout=20) as resp:
            return resp.read()
    except urllib.error.HTTPError:
        return b""


def verify_mcp_syncpolicy_app_lists(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str, dom_name: str) -> None:
    target_user = cfg.admin_user
    orig_st, _, orig_user_bytes = http_json(cfg.opener, cfg.admin_url, f"/admin/users/{urllib.parse.quote(target_user)}/syncpolicy", headers=hdrs)
    orig_user_pol = json.loads(orig_user_bytes) if orig_st == 200 else {}
    if not isinstance(orig_user_pol, dict):
        orig_user_pol = {}

    _, sd = mcp_tool_json(cfg, token, sid, 42, "show_domain", {"domain": dom_name})
    orig_dom_pol = sd.get("sync_policy", {}) if isinstance(sd, dict) and isinstance(sd.get("sync_policy"), dict) else {}

    bad_hash_st, _, _ = http_json(
        cfg.opener, cfg.admin_url, f"/admin/users/{urllib.parse.quote(target_user)}/syncpolicy",
        "PUT", payload={"ApprovedApplicationList": ["not-a-sha1"]}, headers=hdrs,
    )
    bad_rom_st, _, _ = http_json(
        cfg.opener, cfg.admin_url, f"/admin/users/{urllib.parse.quote(target_user)}/syncpolicy",
        "PUT", payload={"UnapprovedInROMApplicationList": ["../evil.exe"]}, headers=hdrs,
    )
    record("SyncPolicy_app_lists_reject_400", bad_hash_st == 400 and bad_rom_st == 400, f"hash={bad_hash_st} rom={bad_rom_st}")

    hex_hash = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
    b64_hash = "2jmj7l5rSw0yVb/vlWAYkK/YBwk="
    try:
        ok_dom, _ = mcp_tool_json(
            cfg, token, sid, 43, "set_domain_syncpolicy",
            {"domain": dom_name, "policy": {"ApprovedApplicationList": [hex_hash], "UnapprovedInROMApplicationList": ["games.exe"]}},
        )
        ok_sd, sd2 = mcp_tool_json(cfg, token, sid, 44, "show_domain", {"domain": dom_name})
        dom_sp = sd2.get("sync_policy", {}) if isinstance(sd2, dict) else {}
        record(
            "MCP_domain_syncpolicy_app_lists",
            bool(ok_dom and ok_sd and dom_sp.get("ApprovedApplicationList") == [hex_hash] and dom_sp.get("UnapprovedInROMApplicationList") == ["games.exe"]),
            f"sp={dom_sp}",
        )

        user_pol = {
            **orig_user_pol,
            "ApprovedApplicationList": [hex_hash, b64_hash],
            "UnapprovedInROMApplicationList": ["calc.exe"],
        }
        ok_usr, _ = mcp_tool_json(cfg, token, sid, 45, "set_user_syncpolicy", {"email": target_user, "policy": user_pol})
        ok_su, su = mcp_tool_json(cfg, token, sid, 46, "show_user", {"email": target_user})
        usr_sp = su.get("sync_policy", {}) if isinstance(su, dict) else {}
        wbxml = _live_eas_provision_bytes(cfg, f"https://mail.{dom_name}")
        has_wire = (
            b"\x77" in wbxml and b"calc.exe" in wbxml
            and b"\x79" in wbxml and hex_hash.encode() in wbxml and b64_hash.encode() in wbxml
        )
        record(
            "MCP_user_syncpolicy_app_lists_and_EAS_wire",
            bool(ok_usr and ok_su and usr_sp.get("ApprovedApplicationList") == [hex_hash, b64_hash] and has_wire),
            f"wire_bytes={len(wbxml)} has_wire={has_wire}",
        )
    finally:
        mcp_tool_json(cfg, token, sid, 47, "set_domain_syncpolicy", {"domain": dom_name, "policy": orig_dom_pol})
        mcp_tool_json(cfg, token, sid, 48, "set_user_syncpolicy", {"email": target_user, "policy": orig_user_pol})


def _adm_b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _adm_cbor_hdr(major: int, n: int) -> bytes:
    prefix = major << 5
    if n < 24:
        return bytes([prefix | n])
    if n < 256:
        return bytes([prefix | 24, n])
    if n < 65536:
        return struct.pack(">BH", prefix | 25, n)
    return struct.pack(">BI", prefix | 26, n)


def _adm_cbor_enc(val: object) -> bytes:
    if isinstance(val, bool):
        return b"\xf5" if val else b"\xf4"
    if isinstance(val, int):
        if val >= 0:
            return _adm_cbor_hdr(0, val)
        return _adm_cbor_hdr(1, -1 - val)
    if isinstance(val, bytes):
        return _adm_cbor_hdr(2, len(val)) + val
    if isinstance(val, str):
        raw = val.encode("utf-8")
        return _adm_cbor_hdr(3, len(raw)) + raw
    if isinstance(val, dict):
        items = sorted(val.items(), key=lambda kv: _adm_cbor_enc(kv[0]))
        out = [_adm_cbor_hdr(5, len(items))]
        for k, v in items:
            out.append(_adm_cbor_enc(k))
            out.append(_adm_cbor_enc(v))
        return b"".join(out)
    raise TypeError(f"unsupported CBOR type: {type(val)}")


class _AdminE2EPasskeyDevice:
    def __init__(self, workdir: str) -> None:
        self.key_path = os.path.join(workdir, "adm_p256.pem")
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.key_path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        spki = subprocess.check_output(
            ["openssl", "ec", "-in", self.key_path, "-pubout", "-outform", "DER"],
            stderr=subprocess.DEVNULL,
        )
        if len(spki) < 65 or spki[-65] != 0x04:
            raise RuntimeError("unexpected SPKI DER layout for P-256")
        self.x = spki[-64:-32]
        self.y = spki[-32:]
        self.cred_id = b"adm-e2e-" + os.urandom(8)
        self.user_handle = b""
        self.sign_count = 0

    def attest(self, rp_id: str, origin: str, challenge: str, user_handle_b64: str) -> dict:
        if user_handle_b64:
            pad = "=" * ((4 - len(user_handle_b64) % 4) % 4)
            self.user_handle = base64.urlsafe_b64decode(user_handle_b64 + pad)
        cose = _adm_cbor_enc({1: 2, 3: -7, -1: 1, -2: self.x, -3: self.y})
        rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        ad = (
            rp_hash
            + bytes([0x01 | 0x04 | 0x08 | 0x10 | 0x40])
            + struct.pack(">I", self.sign_count)
            + (b"\x00" * 16)
            + struct.pack(">H", len(self.cred_id))
            + self.cred_id
            + cose
        )
        att_obj = _adm_cbor_enc({"fmt": "none", "attStmt": {}, "authData": ad})
        cd = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": origin}).encode("utf-8")
        cid = _adm_b64u(self.cred_id)
        return {
            "id": cid,
            "rawId": cid,
            "type": "public-key",
            "transports": ["internal"],
            "response": {"clientDataJSON": _adm_b64u(cd), "attestationObject": _adm_b64u(att_obj)},
        }

    def assertion(self, rp_id: str, origin: str, challenge: str, uv: bool, count: int) -> dict:
        self.sign_count = count
        rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        flags = 0x01 | (0x04 if uv else 0x00)
        ad = rp_hash + bytes([flags]) + struct.pack(">I", count)
        cd = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}).encode("utf-8")
        signed = ad + hashlib.sha256(cd).digest()
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", self.key_path],
            input=signed,
            capture_output=True,
            check=True,
        ).stdout
        cid = _adm_b64u(self.cred_id)
        resp = {
            "clientDataJSON": _adm_b64u(cd),
            "authenticatorData": _adm_b64u(ad),
            "signature": _adm_b64u(sig),
        }
        if self.user_handle:
            resp["userHandle"] = _adm_b64u(self.user_handle)
        return {"id": cid, "rawId": cid, "type": "public-key", "response": resp}


def _admin_csrf_hdr(cj: http.cookiejar.CookieJar) -> dict[str, str]:
    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    return {"X-CSRF-Token": csrf} if csrf else {}


def verify_mcp_webauthn(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str, dom_name: str) -> None:
    st_beg, _, b_beg = http_json(cfg.opener, cfg.admin_url, "/admin/webauthn/login/begin", "POST", payload={})
    d_beg = json.loads(b_beg) if (st_beg == 200 and b_beg) else {}
    rp_id = str((d_beg.get("publicKey") or {}).get("rpId", "")) if isinstance(d_beg, dict) else ""
    host = urllib.parse.urlparse(cfg.admin_url).hostname or ""
    rp_ok = bool(rp_id) and (host == rp_id or host.endswith("." + rp_id))
    record("Admin_webauthn_login_begin_rp", st_beg == 200 and rp_ok, f"st={st_beg} rpId={rp_id}")

    temp_user = f"e2ewa-{uuid.uuid4().hex[:8]}@{dom_name}"
    temp_pass = "TempPass!2345"
    created = False
    try:
        ok_cu, _ = mcp_tool_json(
            cfg, token, sid, 49, "create_user",
            {"email": temp_user, "password": temp_pass, "displayname": "E2E Passkey Admin"},
        )
        created = bool(ok_cu)
        ok_grant, _ = mcp_tool_json(
            cfg, token, sid, 50, "grant_admin",
            {"email": temp_user, "role": "system"},
        )
        ok_list, wa_obj = mcp_tool_json(cfg, token, sid, 51, "list_user_webauthn", {"email": temp_user})
        st_rest, _, b_rest = http_json(cfg.opener, cfg.admin_url, f"/admin/users/{temp_user}/webauthn", headers=hdrs)
        rest_obj = json.loads(b_rest) if (st_rest == 200 and b_rest) else {}

        if created and ok_grant:
            _verify_admin_passkey_self_enrollment(cfg, temp_user, temp_pass)

        ok_clr, _ = mcp_tool_json(cfg, token, sid, 52, "clear_user_2fa", {"email": temp_user})
        record(
            "MCP_and_Admin_user_webauthn_2fa",
            bool(created and ok_grant and ok_list and isinstance(wa_obj, dict) and "credentials" in wa_obj and st_rest == 200 and "totpEnabled" in rest_obj and ok_clr),
            f"user={temp_user} rest={st_rest}",
        )
    finally:
        if created:
            mcp_tool_json(cfg, token, sid, 53, "delete_user", {"email": temp_user, "delete_files": True})


def _verify_admin_passkey_self_enrollment(cfg: AdminMCPConfig, user: str, password: str) -> None:
    op1, cj1 = build_opener(cfg.insecure)
    st_l, _, _ = http_json(op1, cfg.admin_url, "/admin/login", "POST", payload={"login": user, "password": password})
    h1 = _admin_csrf_hdr(cj1)
    st_ui, _, b_ui = http_json(op1, cfg.admin_url, "/admin/ui/change-password")
    ui_ok = st_ui == 200 and b"data-webauthn-account" in b_ui

    st_nocsrf, _, _ = http_json(op1, cfg.admin_url, "/admin/webauthn/register/begin", "POST", payload={"password": password})
    st_badpw, _, _ = http_json(op1, cfg.admin_url, "/admin/webauthn/register/begin", "POST", payload={"password": "Wrong!"}, headers=h1)
    st_rbeg, _, b_rbeg = http_json(op1, cfg.admin_url, "/admin/webauthn/register/begin", "POST", payload={"password": password}, headers=h1)
    rbeg = json.loads(b_rbeg) if (st_rbeg == 200 and b_rbeg) else {}
    pk = rbeg.get("publicKey") or {}
    reg_rp = str((pk.get("rp") or {}).get("id", ""))
    record(
        "Admin_self_enroll_begin_and_ui",
        st_l == 200 and ui_ok and st_nocsrf == 403 and st_badpw == 401 and st_rbeg == 200 and bool(reg_rp),
        f"ui={st_ui} nocsrf={st_nocsrf} badpw={st_badpw} beg={st_rbeg} rp={reg_rp}",
    )
    if st_rbeg != 200:
        return

    with tempfile.TemporaryDirectory() as td:
        dev = _AdminE2EPasskeyDevice(td)
        att = dev.attest(reg_rp, cfg.admin_url, str(pk.get("challenge", "")), str((pk.get("user") or {}).get("id", "")))
        st_rfin, _, b_rfin = http_json(
            op1, cfg.admin_url, "/admin/webauthn/register/finish", "POST",
            payload={"challengeId": rbeg.get("challengeId"), "name": "Live E2E Key", "credential": att}, headers=h1,
        )
        rfin = json.loads(b_rfin) if (st_rfin == 200 and b_rfin) else {}
        cred_id = int((rfin.get("credential") or {}).get("id") or 0)
        codes = rfin.get("recoveryCodes") or []
        st_ren, _, _ = http_json(op1, cfg.admin_url, f"/admin/webauthn/credentials/{cred_id}", "PATCH", payload={"name": "Live E2E Renamed"}, headers=h1)
        st_lst, _, b_lst = http_json(op1, cfg.admin_url, "/admin/webauthn/credentials")
        lst = json.loads(b_lst) if (st_lst == 200 and b_lst) else {}
        record(
            "Admin_self_enroll_finish_list_rename",
            st_rfin == 200 and cred_id > 0 and len(codes) > 0 and st_ren == 200 and st_lst == 200 and b"Live E2E Renamed" in b_lst and lst.get("currentRpId") == reg_rp,
            f"fin={st_rfin} id={cred_id} ren={st_ren} lst={st_lst}",
        )

        # Passwordless login (UV=0 rejected, UV=1 accepted, rollback rejected).
        op2, _ = build_opener(cfg.insecure)
        _, _, b_lb1 = http_json(op2, cfg.admin_url, "/admin/webauthn/login/begin", "POST", payload={})
        dlb1 = json.loads(b_lb1) if b_lb1 else {}
        ass_nouv = dev.assertion(str((dlb1.get("publicKey") or {}).get("rpId", "")), cfg.admin_url, str((dlb1.get("publicKey") or {}).get("challenge", "")), False, 1)
        st_nouv, _, _ = http_json(op2, cfg.admin_url, "/admin/webauthn/login/finish", "POST", payload={"challengeId": dlb1.get("challengeId"), "credential": ass_nouv})

        st_lb2, _, b_lb2 = http_json(op2, cfg.admin_url, "/admin/webauthn/login/begin", "POST", payload={})
        dlb2 = json.loads(b_lb2) if b_lb2 else {}
        ass_uv = dev.assertion(str((dlb2.get("publicKey") or {}).get("rpId", "")), cfg.admin_url, str((dlb2.get("publicKey") or {}).get("challenge", "")), True, 2)
        st_uv, _, _ = http_json(op2, cfg.admin_url, "/admin/webauthn/login/finish", "POST", payload={"challengeId": dlb2.get("challengeId"), "credential": ass_uv})
        st_who, _, _ = http_json(op2, cfg.admin_url, "/admin/whoami")

        # Pending 2FA verification flow.
        op3, cj3 = build_opener(cfg.insecure)
        st_l3, _, b_l3 = http_json(op3, cfg.admin_url, "/admin/login", "POST", payload={"login": user, "password": password})
        l3 = json.loads(b_l3) if (st_l3 == 200 and b_l3) else {}
        h3 = _admin_csrf_hdr(cj3)
        st_2beg, _, b_2beg = http_json(op3, cfg.admin_url, "/admin/webauthn/2fa/begin", "POST", payload={}, headers=h3)
        d2 = json.loads(b_2beg) if (st_2beg == 200 and b_2beg) else {}
        ass_2 = dev.assertion(str((d2.get("publicKey") or {}).get("rpId", "")), cfg.admin_url, str((d2.get("publicKey") or {}).get("challenge", "")), False, 3)
        st_2fin, _, _ = http_json(op3, cfg.admin_url, "/admin/webauthn/2fa/finish", "POST", payload={"challengeId": d2.get("challengeId"), "credential": ass_2}, headers=h3)
        st_who3, _, _ = http_json(op3, cfg.admin_url, "/admin/whoami")
        record(
            "Admin_passkey_login_and_2fa_after_self_enroll",
            st_nouv == 401 and st_lb2 == 200 and st_uv == 200 and st_who == 200 and l3.get("secondFactorRequired") is True and st_2beg == 200 and st_2fin == 200 and st_who3 == 200,
            f"nouv={st_nouv} uv={st_uv} who={st_who} 2fa={st_2fin}",
        )

        # Regenerate recovery codes + delete with wrong/right password.
        st_reg, _, b_reg = http_json(op1, cfg.admin_url, "/admin/webauthn/recovery-codes", "POST", payload={"password": password}, headers=h1)
        dreg = json.loads(b_reg) if (st_reg == 200 and b_reg) else {}
        st_del_bad, _, _ = http_json(op1, cfg.admin_url, f"/admin/webauthn/credentials/{cred_id}", "DELETE", payload={"password": "Wrong!"}, headers=h1)
        st_del_ok, _, _ = http_json(op1, cfg.admin_url, f"/admin/webauthn/credentials/{cred_id}", "DELETE", payload={"password": password}, headers=h1)
        record(
            "Admin_self_recovery_regen_and_delete",
            st_reg == 200 and len(dreg.get("recoveryCodes") or []) > 0 and st_del_bad == 401 and st_del_ok == 200,
            f"regen={st_reg} del_bad={st_del_bad} del_ok={st_del_ok}",
        )


def verify_mcp_audit_trail(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str) -> None:
    st_ui, _, _ = http_json(cfg.opener, cfg.admin_url, "/admin/ui/audit", headers=hdrs)
    st_api, _, b_api = http_json(cfg.opener, cfg.admin_url, "/admin/audit?limit=10", headers=hdrs)
    api_obj = json.loads(b_api) if (st_api == 200 and b_api) else {}
    record("Admin_UI_and_API_audit_list", st_ui == 200 and st_api == 200 and isinstance(api_obj.get("events"), list), f"ui={st_ui} api={st_api}")

    ok_mcp, mcp_obj = mcp_tool_json(cfg, token, sid, 53, "list_audit_events", {"source": "mcp", "limit": 20})
    mcp_events = mcp_obj.get("events", []) if isinstance(mcp_obj, dict) else []
    corr_ok = any(
        isinstance(ev, dict)
        and ev.get("source") == "mcp"
        and int(ev.get("auth_token_id") or 0) > 0
        and bool(ev.get("auth_token_name"))
        and bool(ev.get("remote_ip"))
        and bool(ev.get("correlation_id"))
        for ev in mcp_events
    )
    record("MCP_list_audit_events_correlation", bool(ok_mcp and corr_ok), f"ok={ok_mcp} count={len(mcp_events)}")

    first_id = int(mcp_events[0].get("id") or 0) if mcp_events else 0
    ok_show, ev_obj = mcp_tool_json(cfg, token, sid, 54, "show_audit_event", {"id": first_id}) if first_id > 0 else (False, {})
    record(
        "MCP_show_audit_event",
        bool(ok_show and isinstance(ev_obj, dict) and int(ev_obj.get("id") or 0) == first_id and len(str(ev_obj.get("event_hash") or "")) == 64),
        f"id={first_id} ok={ok_show}",
    )

    ok_ej, ej_obj = mcp_tool_json(cfg, token, sid, 55, "export_audit_events", {"format": "json", "limit": 5})
    st_nd, _, raw_nd = mcp_call(cfg.opener, cfg.admin_url, token, {"jsonrpc": "2.0", "id": 56, "method": "tools/call", "params": {"name": "export_audit_events", "arguments": {"format": "ndjson", "limit": 5}}}, sid)
    nd_txt = str(((raw_nd or {}).get("result") or {}).get("content", [{}])[0].get("text") or "")
    nd_lines = [ln for ln in nd_txt.splitlines() if ln.strip()]
    nd_ok = st_nd == 200 and len(nd_lines) > 0 and all(isinstance(json.loads(ln), dict) for ln in nd_lines)

    st_mc, _, raw_mc = mcp_call(cfg.opener, cfg.admin_url, token, {"jsonrpc": "2.0", "id": 57, "method": "tools/call", "params": {"name": "export_audit_events", "arguments": {"format": "csv", "limit": 5}}}, sid)
    mc_txt = str(((raw_mc or {}).get("result") or {}).get("content", [{}])[0].get("text") or "")
    st_hc, _, b_hc = http_json(cfg.opener, cfg.admin_url, "/admin/audit/export?format=csv&limit=5", headers=hdrs)
    csv_hdr = "id,occurred_at_utc,source,"
    record(
        "Audit_export_json_ndjson_csv",
        bool(ok_ej and isinstance(ej_obj, dict) and "events" in ej_obj and nd_ok and st_mc == 200 and csv_hdr in mc_txt and st_hc == 200 and csv_hdr.encode() in b_hc and b"\r\n" in b_hc),
        f"json={ok_ej} ndjson={nd_ok} http_csv={st_hc}",
    )

    st_as, _, _ = http_json(cfg.opener, cfg.admin_url, "/admin/audit/settings", headers=hdrs)
    st_ver, _, b_ver = http_json(cfg.opener, cfg.admin_url, "/admin/audit/verify", headers=hdrs)
    ok_mver, mver_obj = mcp_tool_json(cfg, token, sid, 58, "verify_audit_chain")
    if st_as == 200:
        ver_obj = json.loads(b_ver) if (st_ver == 200 and b_ver) else {}
        record(
            "Audit_verify_chain_sysadmin",
            bool(st_ver == 200 and ver_obj.get("valid") is True and ok_mver and isinstance(mver_obj, dict) and mver_obj.get("valid") is True),
            f"http={st_ver} valid={ver_obj.get('valid')}",
        )
    else:
        record("Audit_verify_chain_domain_403", st_ver == 403 and not ok_mver, f"http={st_ver} mcp_ok={ok_mver}")


def verify_mcp_central_logs(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str) -> None:
    st_logs, _, b_logs = http_json(cfg.opener, cfg.admin_url, "/admin/ui/logs", headers=hdrs)
    logs_html = b_logs.decode("utf-8", errors="replace") if st_logs == 200 else ""
    logs_ui_ok = st_logs == 200 and ("process.start" in logs_html or "<table" in logs_html)
    ok_tail, tail_obj = mcp_tool_json(cfg, token, sid, 59, "tail_logs", {"limit": 10})
    ok_fail, fail_obj = mcp_tool_json(cfg, token, sid, 60, "list_mailbox_failures")
    fail_ok = isinstance(fail_obj, list) or fail_obj == {"text": "null"}
    record(
        "Central_MariaDB_logs_UI_and_MCP",
        bool(logs_ui_ok and ok_tail and isinstance(tail_obj, list) and len(tail_obj) > 0 and ok_fail and fail_ok),
        f"ui={st_logs} tail={len(tail_obj) if isinstance(tail_obj, list) else tail_obj}",
    )


def verify_mcp_ops_and_status(cfg: AdminMCPConfig, token: str, sid: str) -> None:
    st_tools, _, d_tools = mcp_call(cfg.opener, cfg.admin_url, token, {"jsonrpc": "2.0", "id": 61, "method": "tools/list"}, sid)
    tools = ((d_tools or {}).get("result") or {}).get("tools", []) if st_tools == 200 else []
    backup_tool = next((t for t in tools if isinstance(t, dict) and t.get("name") == "backup_db"), None)
    props = ((backup_tool or {}).get("inputSchema") or {}).get("properties") or {}
    has_backup_schema = isinstance(backup_tool, dict) and "include_logs" in props and "output" in props
    record("MCP_backup_db_tool_registered", has_backup_schema, f"found={backup_tool is not None}")

    move_tool = next((t for t in tools if isinstance(t, dict) and t.get("name") == "move_mailbox"), None)
    mv_props = ((move_tool or {}).get("inputSchema") or {}).get("properties") or {}
    has_move_schema = isinstance(move_tool, dict) and "email" in mv_props and "target_node" in mv_props and "keep_source" in mv_props
    record("MCP_move_mailbox_tool_registered", has_move_schema, f"found={move_tool is not None}")

    st_mv_bad, _, d_mv_bad = mcp_call(
        cfg.opener,
        cfg.admin_url,
        token,
        {"jsonrpc": "2.0", "id": 68, "method": "tools/call", "params": {"name": "move_mailbox", "arguments": {"email": cfg.admin_user, "target_node": 999}}},
        sid,
    )
    res_mv_bad = (d_mv_bad or {}).get("result") or {}
    mv_rejected = st_mv_bad == 200 and (bool(res_mv_bad.get("isError")) or bool((d_mv_bad or {}).get("error")))
    record("MCP_move_mailbox_rejects_unknown_node", mv_rejected, f"status={st_mv_bad} isError={res_mv_bad.get('isError')}")

    ok_stat, stat_obj = mcp_tool_json(cfg, token, sid, 62, "status")
    stat_ok = ok_stat and isinstance(stat_obj, list) and len(stat_obj) >= 12 and all(
        isinstance(item, dict) and item.get("Status") == "Up" for item in stat_obj
    )
    record("MCP_status_all_daemons_up", bool(stat_ok), f"ok={ok_stat} count={len(stat_obj) if isinstance(stat_obj, list) else 0}")

    st_rel, _, d_rel = mcp_call(
        cfg.opener,
        cfg.admin_url,
        token,
        {"jsonrpc": "2.0", "id": 63, "method": "tools/call", "params": {"name": "backup_db", "arguments": {"output": "relative/bad.sql.gz"}}},
        sid,
    )
    res_rel = (d_rel or {}).get("result") or {}
    rel_rejected = st_rel == 200 and (bool(res_rel.get("isError")) or bool((d_rel or {}).get("error")))
    record("MCP_backup_db_rejects_relative_output", rel_rejected, f"status={st_rel} isError={res_rel.get('isError')}")

    ok_mq, mq_obj = mcp_tool_json(cfg, token, sid, 64, "mailq")
    record("MCP_mailq_mariadb_spool", bool(ok_mq and isinstance(mq_obj, list)), f"ok={ok_mq} len={len(mq_obj) if isinstance(mq_obj, list) else mq_obj}")

    ok_oab, oab_obj = mcp_tool_json(cfg, token, sid, 65, "rebuild_oab", {"force": False})
    oab_tenants = oab_obj.get("tenants") if isinstance(oab_obj, dict) else None
    record("MCP_oab_mariadb_rebuild", bool(ok_oab and isinstance(oab_tenants, list) and len(oab_tenants) >= 1), f"ok={ok_oab} tenants={len(oab_tenants) if isinstance(oab_tenants, list) else oab_obj}")

    ok_avq, avq_obj = mcp_tool_json(cfg, token, sid, 66, "list_av_quarantine")
    record("MCP_list_av_quarantine", bool(ok_avq and isinstance(avq_obj, list)), f"ok={ok_avq}")


def verify_ui_shared_antispam(cfg: AdminMCPConfig, hdrs: dict[str, str]) -> None:
    st_as, _, body_as = http_json(cfg.opener, cfg.admin_url, "/admin/ui/antispam", headers=hdrs)
    text_as = body_as.decode("utf-8", errors="replace")
    has_rules = st_as == 200 and "mariadb/antispam_artifacts" in text_as
    record("Admin_UI_antispam_mariadb_artifacts", has_rules, f"status={st_as} has_rules={has_rules}")


def verify_mcp_cluster_servers(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str, dom_name: str) -> None:
    ok_ls, ls_obj = mcp_tool_json(cfg, token, sid, 67, "list_servers")
    has_primary = isinstance(ls_obj, list) and any(isinstance(s, dict) and s.get("id") == 0 for s in ls_obj)
    record("MCP_list_servers", bool(ok_ls and has_primary), f"ok={ok_ls} count={len(ls_obj) if isinstance(ls_obj, list) else ls_obj}")

    st_ui, _, body_ui = http_json(cfg.opener, cfg.admin_url, "/admin/ui/servers", headers=hdrs)
    text_ui = body_ui.decode("utf-8", errors="replace")
    record("Admin_UI_servers_200", st_ui == 200 and "primary" in text_ui, f"status={st_ui}")

    st_api_stat, _, b_api_stat = http_json(cfg.opener, cfg.admin_url, "/admin/status", headers=hdrs)
    st_ui_stat, _, _ = http_json(cfg.opener, cfg.admin_url, "/admin/ui/status", headers=hdrs)
    st_pan_stat, _, b_pan_stat = http_json(cfg.opener, cfg.admin_url, "/admin/ui/status/panel", headers=hdrs)
    stat_rows = json.loads(b_api_stat) if (st_api_stat == 200 and b_api_stat) else None
    ok_stat_json = isinstance(stat_rows, list) and len(stat_rows) >= 12
    pan_html = b_pan_stat.decode("utf-8", errors="replace")
    record(
        "Admin_live_status_endpoints_200",
        bool(st_api_stat == 200 and ok_stat_json and st_ui_stat == 200 and st_pan_stat == 200 and "<table" in pan_html),
        f"api={st_api_stat} ui={st_ui_stat} panel={st_pan_stat}",
    )

    node_id = 250
    try:
        mcp_call(cfg.opener, cfg.admin_url, token, {
            "jsonrpc": "2.0", "id": 68, "method": "tools/call",
            "params": {"name": "delete_server", "arguments": {"id": node_id}},
        }, session_id=sid)
        ok_cr, _ = mcp_tool_json(cfg, token, sid, 69, "create_server", {
            "id": node_id, "name": "e2e-pod", "hostname": "e2e-pod.internal",
            "internal_http_url": "https://e2e-pod.internal:8080", "enabled": True, "weight": 50,
        })
        ok_sh, sh_obj = mcp_tool_json(cfg, token, sid, 70, "show_server", {"id": node_id})
        ok_up, _ = mcp_tool_json(cfg, token, sid, 71, "update_server", {"id": node_id, "notes": "e2e-updated"})
        ok_dl, _ = mcp_tool_json(cfg, token, sid, 72, "delete_server", {"id": node_id})
        crud_ok = bool(ok_cr and ok_sh and isinstance(sh_obj, dict) and sh_obj.get("name") == "e2e-pod" and ok_up and ok_dl)
        record("MCP_server_crud_lifecycle", crud_ok, f"cr={ok_cr} sh={ok_sh} up={ok_up} dl={ok_dl}")
    finally:
        mcp_call(cfg.opener, cfg.admin_url, token, {
            "jsonrpc": "2.0", "id": 73, "method": "tools/call",
            "params": {"name": "delete_server", "arguments": {"id": node_id}},
        }, session_id=sid)

    if dom_name:
        ok_cur, cur_obj = mcp_tool_json(cfg, token, sid, 74, "show_domain", {"domain": dom_name})
        orig_hs = cur_obj.get("Homeserver", 0) if isinstance(cur_obj, dict) else 0
        ok_set, _ = mcp_tool_json(cfg, token, sid, 75, "update_domain", {"domain": dom_name, "homeserver": 0})
        ok_chk, chk_obj = mcp_tool_json(cfg, token, sid, 76, "show_domain", {"domain": dom_name})
        ok_rst, _ = mcp_tool_json(cfg, token, sid, 77, "update_domain", {"domain": dom_name, "homeserver": orig_hs})
        hs_ok = bool(ok_cur and ok_set and ok_chk and isinstance(chk_obj, dict) and chk_obj.get("Homeserver") == 0 and ok_rst)
        record("MCP_domain_homeserver_update_restore", hs_ok, f"orig={orig_hs} cur={ok_chk}")


def verify_mcp_ldap_sync_options(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str, dom_name: str) -> None:
    if not dom_name:
        return
    ok_sd, sd = mcp_tool_json(cfg, token, sid, 78, "show_domain", {"domain": dom_name})
    dom_id = int(sd.get("ID", sd.get("id", 0)) or 0) if ok_sd and isinstance(sd, dict) else 0
    if dom_id <= 0:
        record("MCP_ldap_schedule_and_hide_missing", False, f"no domain id for {dom_name}")
        return
    conn_name = f"e2e-ldap-{uuid.uuid4().hex[:6]}"
    conn_id, bind_id = 0, 0
    try:
        ok_cc, cc_obj = mcp_tool_json(cfg, token, sid, 79, "create_ldap_connection", {
            "name": conn_name, "uri": "ldaps://ad-e2e.invalid:636", "base_dn": "dc=e2e,dc=invalid",
        })
        conn_id = int(cc_obj.get("id", cc_obj.get("ID", 0)) or 0) if isinstance(cc_obj, dict) else 0
        if not ok_cc or conn_id <= 0:
            record("MCP_ldap_schedule_and_hide_missing", False, f"create conn failed ok={ok_cc} obj={cc_obj}")
            return
        ok_bd, bd_obj = mcp_tool_json(cfg, token, sid, 80, "bind_ldap_domain", {
            "connection_id": conn_id, "domain_id": dom_id, "preset": "ad", "sync_interval_minutes": 15,
        })
        bind_id = int(bd_obj.get("id", bd_obj.get("ID", 0)) or 0) if isinstance(bd_obj, dict) else 0
        ok_lb, lb_obj = mcp_tool_json(cfg, token, sid, 81, "list_ldap_bindings")
        b_row = next((b for b in (lb_obj if isinstance(lb_obj, list) else []) if int(b.get("ID", 0) or 0) == bind_id), {})
        b_ok = (
            ok_bd and bind_id > 0 and ok_lb
            and int(b_row.get("SyncIntervalMinutes", 0) or 0) == 15
            and bool((b_row.get("Mapping") or {}).get("hideMissingUsers"))
        )
        ok_bad, _ = mcp_tool_json(cfg, token, sid, 82, "update_ldap_binding", {
            "id": bind_id, "connection_id": conn_id, "sync_interval_minutes": 2,
            "mapping": {"hideMissingUsers": True},
        })
        ok_upd, _ = mcp_tool_json(cfg, token, sid, 83, "update_ldap_binding", {
            "id": bind_id, "connection_id": conn_id, "sync_interval_minutes": 30,
            "mapping": {"hideMissingUsers": False},
        })
        ok_lb2, lb2_obj = mcp_tool_json(cfg, token, sid, 84, "list_ldap_bindings")
        b_row2 = next((b for b in (lb2_obj if isinstance(lb2_obj, list) else []) if int(b.get("ID", 0) or 0) == bind_id), {})
        upd_ok = (
            not ok_bad and ok_upd and ok_lb2
            and int(b_row2.get("SyncIntervalMinutes", 0) or 0) == 30
            and not bool((b_row2.get("Mapping") or {}).get("hideMissingUsers"))
        )
        st_ui, _, ui_raw = http_json(cfg.opener, cfg.admin_url, f"/admin/ui/ldap/bindings/{bind_id}", headers=hdrs)
        ui_txt = ui_raw.decode("utf-8", errors="replace")
        ui_ok = st_ui == 200 and 'name="sync_interval_minutes"' in ui_txt and 'name="hide_missing_users"' in ui_txt
        record("MCP_ldap_schedule_and_hide_missing", bool(b_ok and upd_ok and ui_ok), f"bind={b_ok} upd={upd_ok} ui={st_ui}")
    finally:
        if bind_id > 0:
            mcp_tool_json(cfg, token, sid, 85, "delete_ldap_binding", {"id": bind_id})
        if conn_id > 0:
            mcp_tool_json(cfg, token, sid, 86, "delete_ldap_connection", {"id": conn_id})


def exercise_sieve_jmap_mcp(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str) -> None:
    verify_mcp_system_sieve_jmap(cfg, token, sid)
    verify_mcp_domain_and_dns(cfg, token, sid)
    dom_name = first_domain_name(cfg, token, sid)
    if dom_name:
        verify_mcp_canned_responses(cfg, token, sid, dom_name)
        verify_mcp_user_contact_office(cfg, token, sid, dom_name)
        verify_mcp_openpgp_and_wkd(cfg, hdrs, token, sid, dom_name)
        verify_mcp_syncpolicy_app_lists(cfg, hdrs, token, sid, dom_name)
        verify_mcp_webauthn(cfg, hdrs, token, sid, dom_name)
    verify_mcp_audit_trail(cfg, hdrs, token, sid)
    verify_mcp_central_logs(cfg, hdrs, token, sid)
    verify_mcp_ops_and_status(cfg, token, sid)
    verify_ui_shared_antispam(cfg, hdrs)
    verify_mcp_cluster_servers(cfg, hdrs, token, sid, dom_name)
    verify_mcp_ldap_sync_options(cfg, hdrs, token, sid, dom_name)
    ok_sys, sys_obj = mcp_tool_json(cfg, token, sid, 25, "show_system_settings")
    has_mig = isinstance(sys_obj, dict) and "migration_settings" in sys_obj and "audit_settings" in sys_obj
    record("MCP_migration_and_audit_settings_present", bool(ok_sys and has_mig), f"ok={ok_sys}")
    ok_lm, lm = mcp_tool_json(cfg, token, sid, 26, "list_migrations")
    record("MCP_list_migrations", bool(ok_lm and isinstance(lm, list)), f"ok={ok_lm}")


def verify_mcp_contacts_export_import(cfg: AdminMCPConfig, token: str, sid: str) -> None:
    ok_vcf, out_vcf = mcp_tool_json(cfg, token, sid, 53, "export_contacts", {"email": cfg.admin_user, "format": "vcf", "version": "4.0"})
    ok_csv, out_csv = mcp_tool_json(cfg, token, sid, 54, "export_contacts", {"email": cfg.admin_user, "format": "csv"})
    sample = base64.b64encode(b"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:MCP E2E Probe\r\nEMAIL:mcpe2e@example.invalid\r\nEND:VCARD\r\n").decode("ascii")
    ok_imp, out_imp = mcp_tool_json(
        cfg, token, sid, 55, "import_contacts",
        {"email": cfg.admin_user, "data_base64": sample, "format": "vcf", "duplicate_policy": "skip", "dry_run": True},
    )
    ok = (
        ok_vcf and isinstance(out_vcf, dict) and out_vcf.get("format") == "vcf" and "data_base64" in out_vcf
        and ok_csv and isinstance(out_csv, dict) and out_csv.get("format") == "csv" and "data_base64" in out_csv
        and ok_imp and isinstance(out_imp, dict) and isinstance(out_imp.get("summary"), dict) and out_imp["summary"].get("dry_run") is True
    )
    record("MCP_export_and_import_contacts", bool(ok), f"vcf={ok_vcf} csv={ok_csv} imp={ok_imp}")


def verify_mcp_calendar_sharing(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str) -> None:
    ok_get, orig = mcp_tool_json(cfg, token, sid, 87, "show_calendar_sharing_settings")
    orig_dict = orig if isinstance(orig, dict) else {}
    orig_max_detail = str(orig_dict.get("public_max_detail_level") or "full")
    orig_max_links = int(orig_dict.get("public_max_links_per_user") or 10)
    target_detail = "limited" if orig_max_detail == "full" else "full"
    try:
        ok_set, upd = mcp_tool_json(
            cfg, token, sid, 88, "set_calendar_sharing_settings",
            {"public_max_detail_level": target_detail, "public_max_links_per_user": orig_max_links},
        )
        ok_subs, subs_obj = mcp_tool_json(cfg, token, sid, 89, "list_calendar_subscriptions", {"limit": 20})
        ok_links, links_obj = mcp_tool_json(cfg, token, sid, 90, "list_calendar_public_links", {"limit": 20})
        st_rest, _, _ = http_json(cfg.opener, cfg.admin_url, "/admin/calendar-sharing", headers=hdrs)
        st_ui, _, b_ui = http_json(cfg.opener, cfg.admin_url, "/admin/ui/limits", headers=hdrs)
        ui_has = st_ui == 200 and b"/admin/ui/limits/calendar-sharing" in b_ui
        subs_ok = ok_subs and isinstance(subs_obj, dict) and isinstance(subs_obj.get("subscriptions"), list)
        links_ok = ok_links and isinstance(links_obj, dict) and isinstance(links_obj.get("links"), list)
        upd_ok = ok_set and isinstance(upd, dict) and upd.get("public_max_detail_level") == target_detail
        record(
            "MCP_and_Admin_calendar_sharing",
            bool(ok_get and upd_ok and subs_ok and links_ok and st_rest == 200 and ui_has),
            f"get={ok_get} set={upd_ok} subs={subs_ok} links={links_ok} rest={st_rest} ui={st_ui}",
        )
    finally:
        if orig_dict:
            mcp_tool_json(
                cfg, token, sid, 91, "set_calendar_sharing_settings",
                {"public_max_detail_level": orig_max_detail, "public_max_links_per_user": orig_max_links},
            )


def _mcp_tool_names(cfg: AdminMCPConfig, token: str, sid: str) -> set[str]:
    st, _, data = mcp_call(cfg.opener, cfg.admin_url, token, {"jsonrpc": "2.0", "id": 190, "method": "tools/list"}, sid)
    if st != 200:
        return set()
    tools = ((data or {}).get("result") or {}).get("tools", [])
    return {str(t.get("name")) for t in tools if isinstance(t, dict) and t.get("name")}


def _verify_rbac_role_slice(
    cfg: AdminMCPConfig,
    admin_hdrs: dict[str, str],
    sys_tok: str,
    sys_sid: str,
    dom_name: str,
    role_map: dict[str, int],
    tmp_email: str,
    tmp_pass: str,
    tmp_uid: int,
    tmp_mcp_tok: str,
) -> None:
    specs = [
        (
            "Discovery Management",
            [(f"/admin/ediscovery/{cfg.admin_user}/items", "GET", None, 200), ("/admin/litigation-holds", "GET", None, 200), ("/admin/dlp-rules", "GET", None, 403), ("/admin/backups/targets", "GET", None, 403)],
            {"list_held_items", "export_held_item", "list_litigation_holds"},
            {"list_dlp_rules", "list_audit_events", "list_backup_targets"},
        ),
        (
            "Compliance Admin",
            [("/admin/dlp-rules", "GET", None, 200), ("/admin/moderation/settings", "GET", None, 200), ("/admin/litigation-holds", "GET", None, 200), (f"/admin/ediscovery/{cfg.admin_user}/items", "GET", None, 403), ("/admin/mailq", "GET", None, 403)],
            {"list_dlp_rules", "set_moderation_settings", "list_litigation_holds"},
            {"list_held_items", "export_held_item", "list_audit_events", "mailq"},
        ),
        (
            "Audit Reader",
            [("/admin/audit", "GET", None, 200), ("/admin/audit/verify", "GET", None, 200), ("/admin/audit/settings", "PUT", {"retention_days": 30}, 403), (f"/admin/ediscovery/{cfg.admin_user}/items", "GET", None, 403)],
            {"list_audit_events", "verify_audit_chain"},
            {"set_audit_retention", "list_held_items", "list_backup_targets"},
        ),
        (
            "Queue Operator",
            [("/admin/mailq", "GET", None, 200), ("/admin/tasq/status", "GET", None, 200), ("/admin/backups/targets", "GET", None, 403), ("/admin/audit", "GET", None, 403)],
            {"mailq", "taskq_status"},
            {"status", "list_backup_targets", "list_held_items"},
        ),
        (
            "Quarantine Operator",
            [("/admin/ui/avquarantine", "GET", None, 200), ("/admin/ui/spam-history", "GET", None, 200), ("/admin/mailq", "GET", None, 403), ("/admin/backups/targets", "GET", None, 403)],
            {"list_av_quarantine", "release_quarantine", "list_user_quarantine", "spam_history"},
            {"set_antispam", "mailq", "list_backup_targets"},
        ),
        (
            "Backup Operator",
            [("/admin/backups/targets", "GET", None, 200), ("/admin/backups/policies", "GET", None, 200), ("/admin/audit", "GET", None, 403), ("/admin/mailq", "GET", None, 403)],
            {"list_backup_targets", "create_backup_policy", "backup_db"},
            {"ensure_schema", "list_audit_events", "mailq"},
        ),
    ]
    for role_name, http_checks, want_tools, hide_tools in specs:
        rid = role_map.get(role_name, 0)
        if rid <= 0:
            record(f"RBAC_builtin_{role_name}", False, "role missing")
            continue
        ok_show, role_obj = mcp_tool_json(cfg, sys_tok, sys_sid, 191, "show_role", {"id": rid})
        orig_uids = list(role_obj.get("UserIDs") or []) if ok_show and isinstance(role_obj, dict) else []
        try:
            new_uids = orig_uids if tmp_uid in orig_uids else orig_uids + [tmp_uid]
            mcp_tool_json(cfg, sys_tok, sys_sid, 192, "update_role", {
                "id": rid,
                "name": role_name,
                "description": str(role_obj.get("Description") or ""),
                "permissions": [{"name": str(p.get("name")), "params": str(p.get("params") or "")} for p in (role_obj.get("Permissions") or [])],
                "user_ids": new_uids,
            })
            op_r, cj_r = build_opener(cfg.insecure)
            st_log, _, _ = http_json(op_r, cfg.admin_url, "/admin/login", "POST", payload={"login": tmp_email, "password": tmp_pass})
            h_r = _admin_csrf_hdr(cj_r)
            http_ok = st_log == 200
            http_details: list[str] = [f"login={st_log}"]
            for path, method, payload, want_st in http_checks:
                got_st, _, _ = http_json(op_r, cfg.admin_url, path, method, payload=payload, headers=h_r if method != "GET" else None)
                http_details.append(f"{method} {path}={got_st}(want {want_st})")
                if got_st != want_st:
                    http_ok = False
            role_sid = mcp_init_session(cfg, tmp_mcp_tok, f"rbac_{role_name.replace(' ', '_')}")
            visible = _mcp_tool_names(cfg, tmp_mcp_tok, role_sid)
            mcp_ok = bool(visible) and want_tools.issubset(visible) and hide_tools.isdisjoint(visible)
            record(
                f"RBAC_builtin_{role_name.replace(' ', '_')}",
                bool(http_ok and mcp_ok),
                f"http=[{', '.join(http_details)}] missing={sorted(want_tools - visible)} leaked={sorted(hide_tools & visible)}",
            )
        finally:
            mcp_tool_json(cfg, sys_tok, sys_sid, 193, "update_role", {
                "id": rid,
                "name": role_name,
                "description": str(role_obj.get("Description") or "") if isinstance(role_obj, dict) else "",
                "permissions": [{"name": str(p.get("name")), "params": str(p.get("params") or "")} for p in (role_obj.get("Permissions") or [])] if isinstance(role_obj, dict) else [],
                "user_ids": orig_uids,
            })


def verify_mcp_rbac_fine_grained(cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str, dom_name: str) -> None:
    expected_perms = {
        "SystemAdmin", "SystemAdminRO", "OrgAdmin", "DomainAdmin", "DomainAdminRO",
        "DomainPurge", "ResetPasswd", "DiscoveryManagement", "ComplianceAdmin",
        "AuditReader", "QueueOperator", "QuarantineOperator", "BackupOperator",
        "ApplicationImpersonation",
    }
    ok_perms, perms_obj = mcp_tool_json(cfg, token, sid, 180, "list_role_permissions")
    got_perms = {str(p.get("name")) for p in (perms_obj if isinstance(perms_obj, list) else []) if isinstance(p, dict)}
    st_rp, _, b_rp = http_json(cfg.opener, cfg.admin_url, "/admin/roles/permissions", headers=hdrs)
    rest_perms = {str(p.get("name")) for p in (json.loads(b_rp) if st_rp == 200 and b_rp else []) if isinstance(p, dict)}
    record(
        "RBAC_14_permissions_catalog",
        bool(ok_perms and st_rp == 200 and expected_perms.issubset(got_perms) and expected_perms.issubset(rest_perms)),
        f"mcp={len(got_perms)} rest={len(rest_perms)} missing={sorted(expected_perms - got_perms)}",
    )

    builtin_names = {
        "Discovery Management", "Compliance Admin", "Audit Reader",
        "Queue Operator", "Quarantine Operator", "Backup Operator",
    }
    ok_roles, roles_obj = mcp_tool_json(cfg, token, sid, 181, "list_roles")
    role_map = {str(r.get("Name")): int(r.get("ID") or 0) for r in (roles_obj if isinstance(roles_obj, list) else []) if isinstance(r, dict)}
    record(
        "RBAC_builtin_roles_present",
        bool(ok_roles and builtin_names.issubset(role_map.keys())),
        f"missing={sorted(builtin_names - set(role_map.keys()))}",
    )
    if not dom_name:
        return

    tmp_email = f"e2erbac-{uuid.uuid4().hex[:8]}@{dom_name}"
    tmp_pass = "TempRbac!2345"
    created_user = False
    ro_role_id = 0
    tmp_tok_id = 0
    try:
        ok_cu, _ = mcp_tool_json(cfg, token, sid, 182, "create_user", {
            "email": tmp_email, "password": tmp_pass, "displayname": "E2E RBAC Operator",
        })
        ok_su, su_obj = mcp_tool_json(cfg, token, sid, 183, "show_user", {"email": tmp_email})
        tmp_uid = int(su_obj.get("ID", su_obj.get("id", 0)) or 0) if ok_su and isinstance(su_obj, dict) else 0
        created_user = bool(ok_cu and tmp_uid > 0)
        if not created_user:
            record("RBAC_fine_grained_setup", False, f"ok_cu={ok_cu} uid={tmp_uid}")
            return

        ro_name = f"E2E_SysRO_{uuid.uuid4().hex[:6]}"
        ok_ro, ro_obj = mcp_tool_json(cfg, token, sid, 184, "create_role", {
            "name": ro_name,
            "description": "e2e temp SystemAdminRO",
            "permissions": [{"name": "SystemAdminRO"}],
            "user_ids": [tmp_uid],
        })
        ro_role_id = int(ro_obj.get("id", 0) or 0) if ok_ro and isinstance(ro_obj, dict) else 0

        st_mt, _, b_mt = http_json(
            cfg.opener, cfg.admin_url, "/admin/mcp-tokens", "POST",
            payload={"name": f"E2ERBAC_{uuid.uuid4().hex[:6]}", "scope": "read_write", "user": tmp_email, "expires_days": 1},
            headers=hdrs,
        )
        mt_obj = json.loads(b_mt) if st_mt in (200, 201) and b_mt else {}
        tmp_mcp_tok = str(mt_obj.get("token") or "")
        tmp_tok_id = int((mt_obj.get("info") or {}).get("id") or 0)

        if ro_role_id > 0 and tmp_mcp_tok:
            op_ro, _ = build_opener(cfg.insecure)
            st_rol, _, _ = http_json(op_ro, cfg.admin_url, "/admin/login", "POST", payload={"login": tmp_email, "password": tmp_pass})
            st_ed1, _, _ = http_json(op_ro, cfg.admin_url, f"/admin/ediscovery/{cfg.admin_user}/items")
            st_ed2, _, _ = http_json(op_ro, cfg.admin_url, f"/admin/ui/litigation-holds/ediscovery?email={cfg.admin_user}")
            st_ed3, _, _ = http_json(op_ro, cfg.admin_url, "/admin/ediscovery/cases")
            st_ed4, _, _ = http_json(op_ro, cfg.admin_url, "/admin/ui/ediscovery")
            ro_sid = mcp_init_session(cfg, tmp_mcp_tok, "rbac_sysro")
            ro_vis = _mcp_tool_names(cfg, tmp_mcp_tok, ro_sid)
            record(
                "RBAC_SystemAdminRO_denied_eDiscovery",
                bool(
                    st_rol == 200
                    and st_ed1 == 403
                    and st_ed2 == 403
                    and st_ed3 == 403
                    and st_ed4 == 403
                    and "list_held_items" not in ro_vis
                    and "export_held_item" not in ro_vis
                    and "list_ediscovery_cases" not in ro_vis
                ),
                f"login={st_rol} items={st_ed1} cases={st_ed3} ui={st_ed4}",
            )
            mcp_tool_json(cfg, token, sid, 185, "delete_role", {"id": ro_role_id})
            ro_role_id = 0

        if tmp_mcp_tok:
            _verify_rbac_role_slice(cfg, hdrs, token, sid, dom_name, role_map, tmp_email, tmp_pass, tmp_uid, tmp_mcp_tok)
    finally:
        if ro_role_id > 0:
            mcp_tool_json(cfg, token, sid, 198, "delete_role", {"id": ro_role_id})
        if tmp_tok_id > 0:
            http_json(cfg.opener, cfg.admin_url, f"/admin/mcp-tokens/{tmp_tok_id}", "DELETE", headers=hdrs)
        if created_user:
            mcp_tool_json(cfg, token, sid, 199, "delete_user", {"email": tmp_email, "delete_files": True})


def _mrm_http_basic(
    opener: urllib.request.OpenerDirector,
    url: str,
    user: str,
    password: str,
    body: bytes | None = None,
    content_type: str = "text/xml; charset=utf-8",
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method="POST" if body is not None else "GET")
    tok = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    req.add_header("Authorization", f"Basic {tok}")
    if body is not None:
        req.add_header("Content-Type", content_type)
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def _verify_mrm_autodiscover_ews(
    opener: urllib.request.OpenerDirector,
    mail_url: str,
    email: str,
    password: str,
    tag_name: str,
) -> None:
    pox = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">'
        f'<Request><EMailAddress>{email}</EMailAddress>'
        '<AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>'
        '</Request></Autodiscover>'
    ).encode("utf-8")
    st_pox, _, b_pox = _mrm_http_basic(opener, mail_url + "/autodiscover/autodiscover.xml", email, password, pox)
    record("MRM_Autodiscover_POX_AlternateMailboxes", st_pox == 200 and b"<Type>Archive</Type>" in b_pox, f"st={st_pox}")

    soap_ad = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:a="http://schemas.microsoft.com/exchange/2010/Autodiscover" '
        'xmlns:wsa="http://www.w3.org/2005/08/addressing">'
        '<soap:Header><a:RequestedServerVersion>Exchange2016</a:RequestedServerVersion></soap:Header>'
        '<soap:Body><a:GetUserSettingsRequestMessage><a:Request>'
        f'<a:Users><a:User><a:Mailbox>{email}</a:Mailbox></a:User></a:Users>'
        '<a:RequestedSettings><a:Setting>AlternateMailboxes</a:Setting></a:RequestedSettings>'
        '</a:Request></a:GetUserSettingsRequestMessage></soap:Body></soap:Envelope>'
    ).encode("utf-8")
    st_soap, _, b_soap = _mrm_http_basic(
        opener,
        mail_url + "/autodiscover/autodiscover.svc",
        email,
        password,
        soap_ad,
        extra_headers={"SOAPAction": '"http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetUserSettings"'},
    )
    record("MRM_Autodiscover_SOAP_AlternateMailboxes", st_soap == 200 and b"AlternateMailboxes" in b_soap and b"<Type>Archive</Type>" in b_soap, f"st={st_soap}")

    def ews_post(inner_xml: str) -> tuple[int, bytes]:
        env = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
            'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
            'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
            '<soap:Header><t:RequestServerVersion Version="Exchange2016"/></soap:Header>'
            f'<soap:Body>{inner_xml}</soap:Body></soap:Envelope>'
        ).encode("utf-8")
        st, _, b = _mrm_http_basic(opener, mail_url + "/ews/exchange.asmx", email, password, env)
        return st, b

    st_urpt, b_urpt = ews_post("<m:GetUserRetentionPolicyTags/>")
    record("MRM_EWS_GetUserRetentionPolicyTags", st_urpt == 200 and tag_name.encode("utf-8") in b_urpt, f"st={st_urpt}")

    st_ar, b_ar = ews_post(
        '<m:GetFolder><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>'
        '<m:FolderIds><t:DistinguishedFolderId Id="archivemsgfolderroot"/></m:FolderIds></m:GetFolder>'
    )
    record("MRM_EWS_ArchiveRoot_enabled", st_ar == 200 and b"NoError" in b_ar, f"st={st_ar}")

    st_ci, b_ci = ews_post(
        '<m:CreateItem MessageDisposition="SaveOnly">'
        '<m:SavedItemFolderId><t:DistinguishedFolderId Id="drafts"/></m:SavedItemFolderId>'
        '<m:Items><t:Message><t:Subject>E2E ArchiveItem Msg</t:Subject><t:Body BodyType="Text">Body</t:Body></t:Message></m:Items>'
        '</m:CreateItem>'
    )
    item_id = ""
    if st_ci == 200 and b'ItemId Id="' in b_ci:
        part = b_ci.split(b'ItemId Id="', 1)[1]
        item_id = part.split(b'"', 1)[0].decode("utf-8", errors="replace")
    ok_arch = False
    if item_id:
        st_ai, b_ai = ews_post(
            '<m:ArchiveItem><m:ArchiveSourceFolderId><t:DistinguishedFolderId Id="drafts"/></m:ArchiveSourceFolderId>'
            f'<m:ItemIds><t:ItemId Id="{item_id}"/></m:ItemIds></m:ArchiveItem>'
        )
        ok_arch = st_ai == 200 and b"NoError" in b_ai and b"ItemId" in b_ai
        detail = f"created={bool(item_id)} st={st_ai}"
    else:
        detail = f"created=False st_ci={st_ci}"
    record("MRM_EWS_ArchiveItem", ok_arch, detail)


def _verify_mrm_webmail_jmap_imap_mapi(
    opener: urllib.request.OpenerDirector,
    mail_url: str,
    email: str,
    password: str,
    arch_guid: str,
    del_tag_guid: str,
    insecure: bool,
) -> None:
    st_wl, _, _ = http_json(opener, mail_url, "/api/v1/auth/login", "POST", payload={"email": email, "password": password})
    st_as, _, b_as = http_json(opener, mail_url, "/api/v1/archive/status")
    as_obj = json.loads(b_as) if st_as == 200 and b_as else {}
    st_rt, _, b_rt = http_json(opener, mail_url, "/api/v1/retention/tags")
    st_fret, _, _ = http_json(opener, mail_url, "/api/v1/folders/inbox/retention", "PUT", payload={"policyTag": del_tag_guid})
    st_ai, _, b_ai = http_json(opener, mail_url, "/api/v1/mail/drafts?mailbox=archive")
    ai_obj = json.loads(b_ai) if st_ai == 200 and b_ai else {}
    arch_emails = ai_obj.get("emails") or []
    ok_wm = (
        st_wl == 200
        and as_obj.get("enabled") is True
        and st_rt == 200 and del_tag_guid.encode("utf-8") in b_rt
        and st_fret == 200
        and len(arch_emails) >= 1
    )
    record("MRM_Webmail_archive_and_folder_tag", ok_wm, f"login={st_wl} arch_msgs={len(arch_emails)}")
    if arch_emails:
        aid = str(arch_emails[0].get("id") or "")
        st_res, _, _ = http_json(
            opener, mail_url, "/api/v1/mail/restore-from-archive", "POST",
            payload={"ids": [aid], "toFolder": "inbox"},
        )
        st_in, _, b_in = http_json(opener, mail_url, "/api/v1/mail/inbox")
        in_emails = (json.loads(b_in).get("emails") or []) if st_in == 200 and b_in else []
        prim_id = str(in_emails[0].get("id") or "") if in_emails else ""
        st_mva, _, _ = (
            http_json(opener, mail_url, "/api/v1/mail/move-to-archive", "POST", payload={"ids": [prim_id]})
            if prim_id else (0, {}, b"")
        )
        record(
            "MRM_Webmail_restore_and_move",
            st_res == 200 and bool(prim_id) and st_mva == 200,
            f"restore={st_res} prim={bool(prim_id)} move={st_mva}",
        )

    # JMAP secondary account + Quota/get + Email/copy.
    st_js, _, b_js = _mrm_http_basic(opener, mail_url + "/jmap/session", email, password)
    sess = json.loads(b_js) if st_js == 200 and b_js else {}
    accts = sess.get("accounts") or {}
    prim_acct = str((sess.get("primaryAccounts") or {}).get("urn:ietf:params:jmap:mail") or "")
    arch_acct = next((aid for aid, a in accts.items() if aid != prim_acct and isinstance(a, dict)), "")
    ok_jmap = False
    if arch_acct and prim_acct:
        jpayload = json.dumps({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:quota"],
            "methodCalls": [
                ["Quota/get", {"accountId": arch_acct}, "q0"],
                ["Email/query", {"accountId": arch_acct, "limit": 1}, "e0"],
            ],
        }).encode("utf-8")
        st_ja, _, b_ja = _mrm_http_basic(opener, mail_url + "/jmap/api", email, password, jpayload, "application/json")
        mr = (json.loads(b_ja).get("methodResponses") or []) if st_ja == 200 else []
        q_ok = len(mr) >= 1 and mr[0][0] == "Quota/get" and len(mr[0][1].get("list") or []) >= 1
        eids = mr[1][1].get("ids") or [] if len(mr) >= 2 else []
        if q_ok and eids:
            inbox_res = _mrm_http_basic(
                opener, mail_url + "/jmap/api", email, password,
                json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [["Mailbox/get", {"accountId": prim_acct}, "m0"]]}).encode("utf-8"),
                "application/json",
            )
            mbs = json.loads(inbox_res[2]).get("methodResponses")[0][1].get("list") or []
            inbox_id = next((str(m["id"]) for m in mbs if m.get("role") == "inbox"), "")
            copy_pay = json.dumps({
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                "methodCalls": [["Email/copy", {"fromAccountId": arch_acct, "accountId": prim_acct, "create": {"c1": {"id": eids[0], "mailboxIds": {inbox_id: True}}}}, "cp0"]],
            }).encode("utf-8")
            st_cp, _, b_cp = _mrm_http_basic(opener, mail_url + "/jmap/api", email, password, copy_pay, "application/json")
            cp_mr = (json.loads(b_cp).get("methodResponses") or []) if st_cp == 200 else []
            ok_jmap = bool(cp_mr and "c1" in (cp_mr[0][1].get("created") or {}))
    record("MRM_JMAP_archive_account_and_copy", ok_jmap, f"archAcct={bool(arch_acct)} mr={mr[:2] if arch_acct else []}")

    # IMAP NAMESPACE + Online Archive LIST & GETQUOTAROOT + COPY.
    host = urllib.parse.urlparse(mail_url).hostname or ""
    ok_imap = False
    if host:
        ctx = tls_context(insecure)
        with ctx.wrap_socket(socket.create_connection((host, 993), timeout=12), server_hostname=host) as s:
            s.settimeout(12)
            def imap_cmd(tag: str, cmd: str) -> str:
                s.sendall(f"{tag} {cmd}\r\n".encode("utf-8"))
                out = ""
                while f"{tag} " not in out:
                    out += s.recv(8192).decode("utf-8", errors="replace")
                return out
            imap_cmd("A0", f'LOGIN "{email}" "{password}"')
            ns_resp = imap_cmd("A1", "NAMESPACE")
            ls_resp = imap_cmd("A2", 'LIST "" "Online Archive/%"')
            q_resp = imap_cmd("A3", 'GETQUOTAROOT "Online Archive/INBOX"')
            sel_resp = imap_cmd("A4", "SELECT INBOX")
            cp_resp = imap_cmd("A5", 'COPY 1 "Online Archive/INBOX"')
            imap_cmd("A6", "LOGOUT")
            ok_imap = (
                "A1 OK" in ns_resp and '"Online Archive/"' in ns_resp
                and "A2 OK" in ls_resp and '"Online Archive/INBOX"' in ls_resp
                and "A3 OK" in q_resp and "QUOTA" in q_resp
                and "A4 OK" in sel_resp and "A5 OK" in cp_resp
            )
    record("MRM_IMAP_OnlineArchive_full", ok_imap, f"host={host}")

    # MAPI/HTTP archive ESSDN RopLogon.
    ok_mapi = False
    if arch_guid:
        user_dn = f"/o=hermEX/ou=Exchange Administrative Group/cn=Recipients/cn={email.split('@')[0]}\x00".encode("ascii")
        conn_body = user_dn + struct.pack("<IIII", 0, 1252, 1033, 1033) + struct.pack("<I", 0)
        st_mc, hdr_mc, _ = _mrm_http_basic(
            opener, mail_url + "/mapi/emsmdb", email, password, conn_body,
            "application/mapi-http",
            {"X-RequestType": "Connect", "X-RequestId": str(uuid.uuid4()), "X-ClientInfo": "e2e-mrm"},
        )
        if st_mc == 200 and hdr_mc.get("x-responsecode") == "0":
            essdn = f"/o=First Organization/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=archive-{arch_guid.lower()}\x00".encode("ascii")
            rop = struct.pack("<BBBBIIH", 0xFE, 0, 0, 0x01, 0, 0, len(essdn)) + essdn
            rop_size = 2 + len(rop)
            inner = struct.pack("<H", rop_size) + rop + struct.pack("<I", 0xFFFFFFFF)
            rb = struct.pack("<HHHH", 0, 0x0004, len(inner), len(inner)) + inner
            exec_body = struct.pack("<II", 0, len(rb)) + rb + struct.pack("<I", 0x8000)
            st_me, hdr_me, b_me = _mrm_http_basic(
                opener, mail_url + "/mapi/emsmdb", email, password, exec_body,
                "application/mapi-http",
                {"X-RequestType": "Execute", "X-RequestId": str(uuid.uuid4()), "X-ClientInfo": "e2e-mrm"},
            )
            _, _, pay = b_me.partition(b"\r\n\r\n")
            if st_me == 200 and hdr_me.get("x-responsecode") == "0" and len(pay) >= 24:
                out_buf = pay[16:]
                hdr_sz = struct.unpack_from("<HHHH", out_buf, 0)[2]
                resp_rop_sz = struct.unpack_from("<H", out_buf, 8)[0]
                ec_arch = struct.unpack_from("<I", out_buf, 12)[0]
                ok_mapi = hdr_sz > 0 and resp_rop_sz > 4 and ec_arch == 0
            _mrm_http_basic(
                opener, mail_url + "/mapi/emsmdb", email, password, struct.pack("<I", 0),
                "application/mapi-http",
                {"X-RequestType": "Disconnect", "X-RequestId": str(uuid.uuid4()), "X-ClientInfo": "e2e-mrm"},
            )
    record("MRM_MAPIHTTP_ArchiveESSDN_RopLogon", ok_mapi, f"guid={bool(arch_guid)}")


def verify_mrm_and_online_archive_full(
    cfg: AdminMCPConfig,
    token: str,
    sid: str,
    dom_name: str,
) -> None:
    if not dom_name or not cfg.mail_url:
        return
    tmp_email = f"e2emrm-{uuid.uuid4().hex[:8]}@{dom_name}"
    tmp_pass = "TempMrm!2345"
    del_tag_id = 0
    arch_tag_id = 0
    pol_id = 0
    hold_id = 0
    created_user = False
    try:
        ok_cu, _ = mcp_tool_json(cfg, token, sid, 210, "create_user", {
            "email": tmp_email, "password": tmp_pass, "displayname": "E2E MRM User",
        })
        created_user = ok_cu
        if not ok_cu:
            record("MRM_E2E_user_setup", False, "create_user failed")
            return

        ok_en, en_obj = mcp_tool_json(cfg, token, sid, 211, "enable_user_archive", {
            "email": tmp_email, "display_name": "E2E Online Archive", "quota_kb": 51200,
        })
        ok_sh, sh_obj = mcp_tool_json(cfg, token, sid, 212, "show_user_archive", {"email": tmp_email})
        ok_up, _ = mcp_tool_json(cfg, token, sid, 213, "update_user_archive", {"email": tmp_email, "quota_kb": 65536})
        arch_guid = str((sh_obj or {}).get("guid") or (en_obj or {}).get("guid") or "") if isinstance(sh_obj, dict) else ""
        record("MRM_MCP_enable_show_update_archive", bool(ok_en and ok_sh and ok_up and (sh_obj or {}).get("enabled") is True and arch_guid), f"guid={bool(arch_guid)}")

        del_tag_name = f"E2EDel_{uuid.uuid4().hex[:6]}"
        arch_tag_name = f"E2EArch_{uuid.uuid4().hex[:6]}"
        ok_t1, t1_obj = mcp_tool_json(cfg, token, sid, 214, "create_retention_tag", {
            "name": del_tag_name, "tag_type": "Personal", "retention_days": 365, "action": "DeleteAndAllowRecovery", "is_visible": True,
        })
        del_tag_id = int((t1_obj or {}).get("id") or 0) if isinstance(t1_obj, dict) else 0
        del_tag_guid = str((t1_obj or {}).get("guid") or "") if isinstance(t1_obj, dict) else ""

        ok_t2, t2_obj = mcp_tool_json(cfg, token, sid, 215, "create_retention_tag", {
            "name": arch_tag_name, "tag_type": "Personal", "retention_days": 30, "action": "MoveToArchive", "is_visible": True,
        })
        arch_tag_id = int((t2_obj or {}).get("id") or 0) if isinstance(t2_obj, dict) else 0

        ok_p, p_obj = mcp_tool_json(cfg, token, sid, 216, "create_retention_policy", {
            "name": f"E2EPol_{uuid.uuid4().hex[:6]}", "tag_ids": [i for i in (del_tag_id, arch_tag_id) if i > 0],
        })
        pol_id = int((p_obj or {}).get("id") or 0) if isinstance(p_obj, dict) else 0

        ok_su, _ = mcp_tool_json(cfg, token, sid, 217, "set_user_retention", {
            "email": tmp_email, "retention_policy_id": pol_id, "retention_hold": False,
        })
        ok_ms, _ = mcp_tool_json(cfg, token, sid, 218, "show_mrm_settings")
        ok_run, run_obj = mcp_tool_json(cfg, token, sid, 219, "run_mrm", {"dry_run": True})
        ok_runs, runs_obj = mcp_tool_json(cfg, token, sid, 220, "list_mrm_runs", {"limit": 5})
        record(
            "MRM_MCP_tags_policy_settings_and_run",
            bool(ok_t1 and ok_t2 and ok_p and ok_su and ok_ms and ok_run and isinstance(run_obj, dict) and ok_runs and isinstance(runs_obj, list)),
            f"tag1={del_tag_id} pol={pol_id}",
        )

        user_op, _ = build_opener(cfg.insecure)
        _verify_mrm_autodiscover_ews(user_op, cfg.mail_url, tmp_email, tmp_pass, del_tag_name)
        _verify_mrm_webmail_jmap_imap_mapi(user_op, cfg.mail_url, tmp_email, tmp_pass, arch_guid, del_tag_guid, cfg.insecure)

        ok_dis, _ = mcp_tool_json(cfg, token, sid, 221, "disable_user_archive", {"email": tmp_email})
        ok_lh, lh_obj = mcp_tool_json(cfg, token, sid, 222, "create_litigation_hold", {
            "target_type": "user", "target_label": tmp_email, "reason": "E2E Archive Purge Guard",
        })
        hold_id = int((lh_obj or {}).get("id") or 0) if isinstance(lh_obj, dict) else 0
        ok_purge_blocked, _ = mcp_tool_json(cfg, token, sid, 223, "purge_user_archive", {"email": tmp_email})
        if hold_id > 0:
            mcp_tool_json(cfg, token, sid, 224, "delete_litigation_hold", {"id": hold_id})
            hold_id = 0
        ok_purge_after, _ = mcp_tool_json(cfg, token, sid, 225, "purge_user_archive", {"email": tmp_email})
        record(
            "MRM_MCP_LitHold_blocks_archive_purge",
            bool(ok_dis and ok_lh and (not ok_purge_blocked) and ok_purge_after),
            f"dis={ok_dis} blocked={not ok_purge_blocked} after={ok_purge_after}",
        )
    finally:
        if hold_id > 0:
            mcp_tool_json(cfg, token, sid, 226, "delete_litigation_hold", {"id": hold_id})
        if pol_id > 0:
            mcp_tool_json(cfg, token, sid, 227, "delete_retention_policy", {"id": pol_id})
        if del_tag_id > 0:
            mcp_tool_json(cfg, token, sid, 228, "delete_retention_tag", {"id": del_tag_id})
        if arch_tag_id > 0:
            mcp_tool_json(cfg, token, sid, 229, "delete_retention_tag", {"id": arch_tag_id})
        if created_user:
            mcp_tool_json(cfg, token, sid, 230, "delete_user", {"email": tmp_email, "delete_files": True})


def _edisc_ews_post(
    opener: urllib.request.OpenerDirector,
    mail_url: str,
    user: str,
    password: str,
    body_xml: str,
) -> tuple[int, bytes]:
    env = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
        'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
        "<soap:Body>" + body_xml + "</soap:Body></soap:Envelope>"
    ).encode("utf-8")
    st, _, raw = _mrm_http_basic(opener, mail_url + "/ews/exchange.asmx", user, password, env)
    return st, raw


def _verify_zip_custody(name: str, zip_bytes: bytes, want_sha256: str) -> None:
    got_pkg_sha = hashlib.sha256(zip_bytes).hexdigest()
    pkg_ok = bool(want_sha256 and got_pkg_sha == want_sha256)
    zf_ok = False
    with tempfile.NamedTemporaryFile(suffix=".zip") as tf:
        tf.write(zip_bytes)
        tf.flush()
        with zipfile.ZipFile(tf.name, "r") as zf:
            names = set(zf.namelist())
            has_core = {"manifest.json", "Manifest.xml", "Results.csv", "SHA256SUMS"}.issubset(names)
            mj = json.loads(zf.read("manifest.json").decode("utf-8"))
            mx = ET.fromstring(zf.read("Manifest.xml"))
            sums_ok = True
            for line in zf.read("SHA256SUMS").decode("utf-8").strip().splitlines():
                parts = line.split("  ", 1)
                if len(parts) != 2 or parts[1] not in names:
                    sums_ok = False
                    break
                if hashlib.sha256(zf.read(parts[1])).hexdigest() != parts[0]:
                    sums_ok = False
                    break
            zf_ok = bool(has_core and sums_ok and mj.get("schema_version") == "1.0" and mx.tag.endswith("ComplianceExportManifest"))
    record(name, bool(pkg_ok and zf_ok), f"pkg_sha={pkg_ok} zip={zf_ok}")


def verify_ediscovery_full_lifecycle(
    cfg: AdminMCPConfig,
    hdrs: dict[str, str],
    token: str,
    sid: str,
    dom_name: str,
) -> None:
    if not dom_name or not cfg.mail_url:
        return
    tmp_email = f"e2eedisc-{uuid.uuid4().hex[:8]}@{dom_name}"
    tmp_pass = "TempEdisc!2345"
    matter_kw = f"HeliosE2E_{uuid.uuid4().hex[:8]}"
    case_id = 0
    hold_id = 0
    search_id = 0
    export_ids: list[int] = []
    created_user = False
    try:
        ok_cu, _ = mcp_tool_json(cfg, token, sid, 240, "create_user", {
            "email": tmp_email, "password": tmp_pass, "displayname": "E2E eDiscovery Custodian",
        })
        created_user = ok_cu
        if not ok_cu:
            record("EDiscovery_E2E_user_setup", False, "create_user failed")
            return
        mcp_tool_json(cfg, token, sid, 241, "enable_user_archive", {"email": tmp_email, "display_name": "E2E Archive"})

        user_op, _ = build_opener(cfg.insecure)
        ci_xml = (
            '<m:CreateItem MessageDisposition="SaveOnly">'
            '<m:SavedItemFolderId><t:DistinguishedFolderId Id="inbox"/></m:SavedItemFolderId>'
            "<m:Items><t:Message>"
            f"<t:Subject>{matter_kw} Agreement</t:Subject>"
            f'<t:Body BodyType="Text">Original body containing {matter_kw}.</t:Body>'
            "</t:Message></m:Items></m:CreateItem>"
        )
        st_ci, b_ci = _edisc_ews_post(user_op, cfg.mail_url, tmp_email, tmp_pass, ci_xml)
        root_ci = ET.fromstring(b_ci) if st_ci == 200 else None
        item_el = root_ci.find(".//{http://schemas.microsoft.com/exchange/services/2006/types}ItemId") if root_ci is not None else None
        item_id = item_el.attrib.get("Id", "") if item_el is not None else ""
        change_key = item_el.attrib.get("ChangeKey", "") if item_el is not None else ""

        ok_c, c_obj = mcp_tool_json(cfg, token, sid, 242, "create_ediscovery_case", {
            "name": f"E2E Case {matter_kw}", "case_number": matter_kw,
        })
        case_id = int((c_obj or {}).get("id") or 0) if isinstance(c_obj, dict) else 0
        ok_cu2, _ = mcp_tool_json(cfg, token, sid, 243, "add_ediscovery_custodian", {
            "case_id": case_id, "target_type": "user", "target_label": tmp_email,
        })
        ok_h, h_obj = mcp_tool_json(cfg, token, sid, 244, "create_ediscovery_hold", {
            "case_id": case_id, "name": f"Hold {matter_kw}", "query": matter_kw,
            "targets": [{"target_type": "user", "target_label": tmp_email}],
        })
        hold_id = int((h_obj or {}).get("id") or 0) if isinstance(h_obj, dict) else 0
        ok_vk, vk_obj = mcp_tool_json(cfg, token, sid, 245, "validate_kql", {"query": f"subject:{matter_kw}"})
        record(
            "EDiscovery_case_custodian_hold_kql",
            bool(ok_c and case_id > 0 and ok_cu2 and ok_h and hold_id > 0 and ok_vk and (vk_obj or {}).get("valid") is True),
            f"case={case_id} hold={hold_id} item={bool(item_id)}",
        )

        # Trigger Copy-on-Write Versions snapshot on edit, then HardDelete into DiscoveryHolds.
        if item_id:
            ui_xml = (
                '<m:UpdateItem ConflictResolution="AlwaysOverwrite" MessageDisposition="SaveOnly">'
                "<m:ItemChanges><t:ItemChange>"
                f'<t:ItemId Id="{item_id}" ChangeKey="{change_key}"/>'
                "<t:Updates><t:SetItemField>"
                '<t:FieldURI FieldURI="item:Subject"/>'
                f"<t:Message><t:Subject>{matter_kw} Edited</t:Subject></t:Message>"
                "</t:SetItemField></t:Updates>"
                "</t:ItemChange></m:ItemChanges></m:UpdateItem>"
            )
            _edisc_ews_post(user_op, cfg.mail_url, tmp_email, tmp_pass, ui_xml)
            di_xml = f'<m:DeleteItem DeleteType="HardDelete"><m:ItemIds><t:ItemId Id="{item_id}"/></m:ItemIds></m:DeleteItem>'
            _edisc_ews_post(user_op, cfg.mail_url, tmp_email, tmp_pass, di_xml)

        ok_sr, sr_obj = mcp_tool_json(cfg, token, sid, 246, "create_ediscovery_search", {
            "case_id": case_id, "name": f"Sweep {matter_kw}", "query": matter_kw,
            "scope_type": "custodians", "include_primary": True, "include_archive": True,
            "include_recoverable": True, "include_versions": True, "deduplicate": False,
        })
        search_id = int((sr_obj or {}).get("id") or 0) if isinstance(sr_obj, dict) else 0
        done_sr: dict = {}
        for _ in range(30):
            _, s_cur = mcp_tool_json(cfg, token, sid, 247, "show_ediscovery_search", {"id": search_id})
            if isinstance(s_cur, dict) and s_cur.get("status") in ("done", "failed"):
                done_sr = s_cur
                break
            time.sleep(0.5)
        cnt = int(done_sr.get("item_count") or 0)
        record("EDiscovery_search_preserves_hold_and_versions", bool(ok_sr and done_sr.get("status") == "done" and cnt >= 2), f"status={done_sr.get('status')} items={cnt}")

        for fmt_name in ("zip_eml", "pst_per_mailbox"):
            ok_ex, ex_obj = mcp_tool_json(cfg, token, sid, 248, "create_ediscovery_export", {
                "case_id": case_id, "search_id": search_id, "name": f"Exp_{fmt_name}", "format": fmt_name,
            })
            eid = int((ex_obj or {}).get("id") or 0) if isinstance(ex_obj, dict) else 0
            if eid > 0:
                export_ids.append(eid)
            done_ex: dict = {}
            for _ in range(30):
                _, e_cur = mcp_tool_json(cfg, token, sid, 249, "show_ediscovery_export", {"id": eid})
                if isinstance(e_cur, dict) and e_cur.get("status") in ("done", "failed"):
                    done_ex = e_cur
                    break
                time.sleep(0.5)
            st_dl, _, b_dl = http_json(cfg.opener, cfg.admin_url, f"/admin/ediscovery/exports/{eid}/download", headers=hdrs)
            if ok_ex and done_ex.get("status") == "done" and st_dl == 200:
                _verify_zip_custody(f"EDiscovery_export_{fmt_name}_custody", b_dl, str(done_ex.get("package_sha256") or ""))
            else:
                record(f"EDiscovery_export_{fmt_name}_custody", False, f"status={done_ex.get('status')} dl={st_dl}")
    finally:
        for eid in export_ids:
            mcp_tool_json(cfg, token, sid, 250, "delete_ediscovery_export", {"id": eid})
        if search_id > 0:
            mcp_tool_json(cfg, token, sid, 251, "delete_ediscovery_search", {"id": search_id})
        if hold_id > 0:
            mcp_tool_json(cfg, token, sid, 252, "delete_ediscovery_hold", {"id": hold_id})
        if case_id > 0:
            mcp_tool_json(cfg, token, sid, 253, "delete_ediscovery_case", {"id": case_id})
        if created_user:
            mcp_tool_json(cfg, token, sid, 254, "delete_user", {"email": tmp_email, "delete_files": True})


def _quar_web_login(cfg: AdminMCPConfig, email: str, password: str) -> tuple[bool, urllib.request.OpenerDirector, dict[str, str]]:
    op, cj = build_opener(cfg.insecure)
    st, _, _ = http_json(op, cfg.mail_url, "/api/v1/auth/login", "POST", payload={"email": email, "password": password})
    if st != 200:
        return False, op, {}
    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    return True, op, ({"X-CSRF-Token": csrf} if csrf else {})


def _quar_poll_inbox(op: urllib.request.OpenerDirector, mail_url: str, hdrs: dict[str, str], subject: str, attempts: int = 15) -> str:
    for _ in range(attempts):
        st, _, b = http_json(op, mail_url, "/api/v1/mail/inbox?limit=15", headers=hdrs)
        if st == 200 and b:
            for item in (json.loads(b) or {}).get("emails") or []:
                if isinstance(item, dict) and item.get("subject") == subject and item.get("id"):
                    return str(item["id"])
        time.sleep(0.5)
    return ""


def _quar_submit_eicar(cfg: AdminMCPConfig, sender: str, password: str, subj: str, dom_name: str) -> bool:
    host = urllib.parse.urlparse(cfg.mail_url).hostname or ""
    if not host:
        return False
    eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = sender
    msg["Subject"] = subj
    msg["Message-ID"] = f"<{uuid.uuid4().hex}@{dom_name}>"
    msg.set_content("E2E ClamAV EICAR wrapper body")
    msg.add_attachment(eicar.encode("ascii"), maintype="text", subtype="plain", filename="eicar-test.txt")
    with smtplib.SMTP(host, 587, timeout=20) as srv:
        srv.ehlo()
        srv.starttls(context=tls_context(cfg.insecure))
        srv.ehlo()
        srv.login(sender, password)
        srv.sendmail(sender, [sender], msg.as_bytes())
    return True


def _quar_wait_av_record(cfg: AdminMCPConfig, hdrs: dict[str, str], subj: str) -> dict | None:
    for _ in range(20):
        st, _, b = http_json(cfg.opener, cfg.admin_url, "/admin/av-quarantine?limit=50", headers=hdrs)
        if st == 200 and b:
            rows = json.loads(b) or []
            for row in rows:
                if isinstance(row, dict) and row.get("Subject", row.get("subject")) == subj:
                    return row
        time.sleep(0.5)
    return None


def _quar_verify_sod(
    cfg: AdminMCPConfig,
    q_id: int,
    ro_op: urllib.request.OpenerDirector,
    ro_hdrs: dict[str, str],
    op_op: urllib.request.OpenerDirector,
    op_hdrs: dict[str, str],
) -> None:
    st_ro_ls, _, _ = http_json(ro_op, cfg.admin_url, "/admin/av-quarantine")
    st_ro_in, _, _ = http_json(ro_op, cfg.admin_url, f"/admin/av-quarantine/{q_id}")
    st_ro_dl, _, _ = http_json(ro_op, cfg.admin_url, f"/admin/av-quarantine/{q_id}/download?format=eml")
    st_ro_rel, _, _ = http_json(ro_op, cfg.admin_url, f"/admin/av-quarantine/{q_id}/release", "POST", payload={"reason": "no"}, headers=ro_hdrs)
    ro_ok = st_ro_ls == 200 and st_ro_in == 403 and st_ro_dl == 403 and st_ro_rel == 403
    record("AVQuarantine_SoD_SystemAdminRO_403", ro_ok, f"ls={st_ro_ls} in={st_ro_in} dl={st_ro_dl} rel={st_ro_rel}")

    st_in, _, b_in = http_json(op_op, cfg.admin_url, f"/admin/av-quarantine/{q_id}")
    prev = json.loads(b_in) if st_in == 200 and b_in else {}
    rec_obj = prev.get("record") if isinstance(prev, dict) else {}
    rec_id = int((rec_obj or {}).get("ID", (rec_obj or {}).get("id", 0)) or 0) if isinstance(rec_obj, dict) else 0
    record(
        "AVQuarantine_Operator_inspect",
        st_in == 200 and rec_id == q_id and "eicar" in b_in.decode("utf-8", "replace").lower(),
        f"st={st_in} id={rec_id}",
    )

    st_zip, h_zip, b_zip = http_json(op_op, cfg.admin_url, f"/admin/av-quarantine/{q_id}/download?format=zip&password=E2eZipPass1")
    zip_ok = False
    if st_zip == 200 and h_zip.get("x-content-type-options") == "nosniff" and "no-store" in h_zip.get("cache-control", "") and "application/zip" in h_zip.get("content-type", ""):
        try:
            with zipfile.ZipFile(io.BytesIO(b_zip), "r") as zf:
                names = zf.namelist()
                raw_inner = zf.read(names[0], pwd=b"E2eZipPass1") if names else b""
                if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in raw_inner:
                    zip_ok = True
                elif raw_inner:
                    parsed = message_from_bytes(raw_inner)
                    for part in parsed.walk():
                        payload = part.get_payload(decode=True) or b""
                        if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in payload:
                            zip_ok = True
                            break
        except (zipfile.BadZipFile, RuntimeError):
            zip_ok = False
    record("AVQuarantine_Operator_encrypted_zip_decrypt", zip_ok, f"st={st_zip} len={len(b_zip)}")

    st_eml, h_eml, b_eml = http_json(op_op, cfg.admin_url, f"/admin/av-quarantine/{q_id}/download?format=eml")
    eml_ok = st_eml == 200 and h_eml.get("x-content-type-options") == "nosniff" and b"eicar-test.txt" in b_eml
    record("AVQuarantine_Operator_raw_eml_download", eml_ok, f"st={st_eml}")

    st_set, _, _ = http_json(op_op, cfg.admin_url, "/admin/av-quarantine/settings", "PUT", payload={"retain_days": 30, "user_av_policy": "admin_only"}, headers=op_hdrs)
    record("AVQuarantine_Operator_settings_403", st_set == 403, f"st={st_set}")


def _quar_verify_portal_and_release(
    cfg: AdminMCPConfig,
    token: str,
    sid: str,
    q_id: int,
    subj: str,
    user_email: str,
    user_pass: str,
    op_op: urllib.request.OpenerDirector,
    op_hdrs: dict[str, str],
) -> None:
    u_ok, u_op, u_hdrs = _quar_web_login(cfg, user_email, user_pass)
    if not u_ok:
        record("AVQuarantine_user_portal_and_release", False, "user webmail login failed")
        return
    st_sum, _, b_sum = http_json(u_op, cfg.mail_url, "/api/v1/quarantine/summary", headers=u_hdrs)
    sum_obj = json.loads(b_sum) if st_sum == 200 and b_sum else {}
    st_av, _, b_av = http_json(u_op, cfg.mail_url, "/api/v1/quarantine/av", headers=u_hdrs)
    av_items = (json.loads(b_av) or {}).get("items") or [] if st_av == 200 and b_av else []
    mine = next((it for it in av_items if isinstance(it, dict) and int(it.get("id") or 0) == q_id), None)
    safe_meta = bool(mine and mine.get("infected_file") == "eicar-test.txt" and "raw" not in mine and "body" not in mine)
    record("Webmail_AV_quarantine_portal_list", st_sum == 200 and int(sum_obj.get("av_count") or 0) >= 1 and safe_meta, f"sum={sum_obj} mine={mine}")

    st_req1, _, b_req1 = http_json(u_op, cfg.mail_url, f"/api/v1/quarantine/av/{q_id}/request-release", "POST", payload={"reason": "Need attachment"}, headers=u_hdrs)
    st_deny, _, _ = http_json(op_op, cfg.admin_url, f"/admin/av-quarantine/{q_id}/deny-request", "POST", payload={"reason": "Retry after scan"}, headers=op_hdrs)
    st_req2, _, _ = http_json(u_op, cfg.mail_url, f"/api/v1/quarantine/av/{q_id}/request-release", "POST", payload={"reason": "Verified safe E2E"}, headers=u_hdrs)
    ok_rel, _ = mcp_tool_json(cfg, token, sid, 271, "release_quarantine", {"id": q_id, "reason": "E2E approved release"})
    inb_id = _quar_poll_inbox(u_op, cfg.mail_url, u_hdrs, subj, 16) if ok_rel else ""
    st_raw, _, b_raw = http_json(u_op, cfg.mail_url, f"/api/v1/mail/export?id={urllib.parse.quote(inb_id)}", headers=u_hdrs) if inb_id else (0, {}, b"")
    raw_txt = b_raw.decode("utf-8", errors="replace")
    headers_ok = (
        st_req1 == 200
        and b"pending" in b_req1
        and st_deny == 200
        and st_req2 == 200
        and ok_rel
        and st_raw == 200
        and f"X-Hermex-Quarantine-Released: id={q_id}" in raw_txt
        and "X-Forefront-Antispam-Report: SFV:SKQ;" in raw_txt
    )
    record("AVQuarantine_request_deny_and_real_release_headers", headers_ok, f"req1={st_req1} deny={st_deny} req2={st_req2} rel={ok_rel} inb={bool(inb_id)}")


def _quar_verify_phishing_arf_and_triage(
    cfg: AdminMCPConfig,
    hdrs: dict[str, str],
    token: str,
    sid: str,
    user_email: str,
    user_pass: str,
    op_email: str,
    op_pass: str,
    op_op: urllib.request.OpenerDirector,
    op_hdrs: dict[str, str],
    created_phish_ids: list[int],
) -> None:
    u_ok, u_op, u_hdrs = _quar_web_login(cfg, user_email, user_pass)
    op_ok, op_w_op, op_w_hdrs = _quar_web_login(cfg, op_email, op_pass)
    if not u_ok or not op_ok:
        record("ReportPhishing_ARF_and_triage", False, "webmail login failed")
        return

    tag = uuid.uuid4().hex[:8]
    subj = f"E2E Phish Sample {tag}"
    st_s, _, _ = http_json(op_w_op, cfg.mail_url, "/api/v1/mail/send", "POST", payload={"to": [user_email], "subject": subj, "body": "Verify your urgent bank account login."}, headers=op_w_hdrs)
    msg_id = _quar_poll_inbox(u_op, cfg.mail_url, u_hdrs, subj, 16) if st_s == 200 else ""
    st_rp, _, b_rp = http_json(
        u_op, cfg.mail_url, "/api/v1/mail/report-phishing", "POST",
        payload={"id": msg_id, "comment": "Looks spoofed", "block_sender": False}, headers=u_hdrs,
    ) if msg_id else (0, {}, b"")
    rp_obj = json.loads(b_rp) if st_rp == 200 and b_rp else {}
    rep_id = int(rp_obj.get("report_id") or 0)
    if rep_id > 0:
        created_phish_ids.append(rep_id)
    arf_id = ""
    for _ in range(16):
        st_ai, _, b_ai = http_json(op_w_op, cfg.mail_url, "/api/v1/mail/inbox?limit=15", headers=op_w_hdrs)
        if st_ai == 200 and b_ai:
            for item in (json.loads(b_ai) or {}).get("emails") or []:
                if isinstance(item, dict) and subj in str(item.get("subject") or "") and item.get("id"):
                    arf_id = str(item["id"])
                    break
        if arf_id:
            break
        time.sleep(0.5)
    st_arf_raw, _, b_arf_raw = http_json(op_w_op, cfg.mail_url, f"/api/v1/mail/export?id={urllib.parse.quote(arf_id)}", headers=op_w_hdrs) if arf_id else (0, {}, b"")
    arf_has_feedback = b"Feedback-Type: fraud" in b_arf_raw
    if st_arf_raw == 200 and b_arf_raw and not arf_has_feedback:
        parsed_arf = message_from_bytes(b_arf_raw)
        for part in parsed_arf.walk():
            payload = part.get_payload(decode=True) or b""
            raw_part = part.as_bytes()
            if b"Feedback-Type: fraud" in payload or b"Feedback-Type: fraud" in raw_part:
                arf_has_feedback = True
                break
    arf_ok = (
        st_rp == 200
        and rep_id > 0
        and rp_obj.get("arf_sent") is True
        and st_arf_raw == 200
        and b"multipart/" in b_arf_raw
        and arf_has_feedback
    )
    record("ReportPhishing_ARF_delivery", arf_ok, f"rp={st_rp} id={rep_id} arf={bool(arf_id)} fb={arf_has_feedback}")

    ok_ls, ls_obj = mcp_tool_json(cfg, token, sid, 272, "list_phishing_reports", {"limit": 20})
    found_in_mcp = ok_ls and isinstance(ls_obj, list) and any(isinstance(x, dict) and int(x.get("id") or 0) == rep_id for x in ls_obj)
    st_insp, _, b_insp = http_json(op_op, cfg.admin_url, f"/admin/phishing-reports/{rep_id}")
    st_pzip, _, b_pzip = http_json(op_op, cfg.admin_url, f"/admin/phishing-reports/{rep_id}/download?format=zip&password=E2ePhishPass1")
    st_dec, _, b_dec = http_json(
        op_op, cfg.admin_url, f"/admin/phishing-reports/{rep_id}/decide", "POST",
        payload={"status": "confirmed_phishing", "note": "Verified phishing", "block_sender": False, "retrain_bayes": False},
        headers=op_hdrs,
    )
    triage_ok = (
        found_in_mcp
        and st_insp == 200
        and b"Looks spoofed" in b_insp
        and st_pzip == 200
        and b_pzip.startswith(b"PK\x03\x04")
        and st_dec == 200
        and b"confirmed_phishing" in b_dec
    )
    record("Admin_phishing_triage_and_zip_download", triage_ok, f"mcp={found_in_mcp} insp={st_insp} zip={st_pzip} dec={st_dec}")

    moved_id = _quar_poll_inbox(u_op, cfg.mail_url, u_hdrs, subj, 2)
    ns_msg_id = moved_id
    if not ns_msg_id:
        _, _, b_tr = http_json(u_op, cfg.mail_url, "/api/v1/mail/trash?limit=10", headers=u_hdrs)
        for item in (json.loads(b_tr) or {}).get("emails") or []:
            if isinstance(item, dict) and item.get("subject") == subj and item.get("id"):
                ns_msg_id = str(item["id"])
                break
    st_ns, _, b_ns = http_json(
        u_op, cfg.mail_url, "/api/v1/mail/report-not-spam", "POST",
        payload={"id": ns_msg_id, "allow_sender": False}, headers=u_hdrs,
    ) if ns_msg_id else (0, {}, b"")
    ns_id = int((json.loads(b_ns) or {}).get("report_id") or 0) if st_ns == 200 and b_ns else 0
    if ns_id > 0:
        created_phish_ids.append(ns_id)
    record("Webmail_report_not_spam", st_ns == 200 and ns_id > 0, f"st={st_ns} id={ns_id}")


def verify_av_quarantine_portal_and_phishing_e2e(
    cfg: AdminMCPConfig,
    hdrs: dict[str, str],
    token: str,
    sid: str,
    dom_name: str,
) -> None:
    if not dom_name or not cfg.mail_url:
        return
    tag = uuid.uuid4().hex[:8]
    tmp_user = f"e2equ-{tag}@{dom_name}"
    tmp_op = f"e2eqop-{tag}@{dom_name}"
    tmp_ro = f"e2eqro-{tag}@{dom_name}"
    tmp_pass = "TempE2eQuar!2345"
    created_users: list[str] = []
    ro_role_id = 0
    qop_role_id = 0
    qop_orig_uids: list[int] = []
    qop_orig_obj: dict = {}
    orig_settings: dict | None = None
    eicar_qid = 0
    created_phish_ids: list[int] = []

    try:
        uids: dict[str, int] = {}
        for em, dn in ((tmp_user, "E2E Quar User"), (tmp_op, "E2E Quar Op"), (tmp_ro, "E2E Quar RO")):
            ok_u, _ = mcp_tool_json(cfg, token, sid, 270, "create_user", {"email": em, "password": tmp_pass, "displayname": dn})
            ok_s, su = mcp_tool_json(cfg, token, sid, 270, "show_user", {"email": em})
            uid = int((su or {}).get("ID", (su or {}).get("id", 0)) or 0) if ok_s and isinstance(su, dict) else 0
            if ok_u and uid > 0:
                created_users.append(em)
                uids[em] = uid
        if len(uids) != 3:
            record("AVQuarantine_E2E_user_setup", False, f"created={len(uids)}")
            return

        ok_rls, rls_obj = mcp_tool_json(cfg, token, sid, 270, "list_roles")
        role_map = {str(r.get("Name")): int(r.get("ID") or 0) for r in (rls_obj if isinstance(rls_obj, list) else []) if isinstance(r, dict)}
        qop_role_id = role_map.get("Quarantine Operator", 0)
        if qop_role_id > 0:
            ok_sr, qop_raw = mcp_tool_json(cfg, token, sid, 270, "show_role", {"id": qop_role_id})
            if ok_sr and isinstance(qop_raw, dict):
                qop_orig_obj = qop_raw
                qop_orig_uids = list(qop_raw.get("UserIDs") or [])
                mcp_tool_json(cfg, token, sid, 270, "update_role", {
                    "id": qop_role_id,
                    "name": "Quarantine Operator",
                    "description": str(qop_raw.get("Description") or ""),
                    "permissions": [{"name": str(p.get("name")), "params": str(p.get("params") or "")} for p in (qop_raw.get("Permissions") or [])],
                    "user_ids": qop_orig_uids + [uids[tmp_op]],
                })

        ok_ro, ro_obj = mcp_tool_json(cfg, token, sid, 270, "create_role", {
            "name": f"E2E_QRO_{tag}", "description": "e2e temp RO",
            "permissions": [{"name": "SystemAdminRO", "params": ""}],
            "user_ids": [uids[tmp_ro]],
        })
        ro_role_id = int((ro_obj or {}).get("ID", (ro_obj or {}).get("id", 0)) or 0) if ok_ro and isinstance(ro_obj, dict) else 0

        op_ro, cj_ro = build_opener(cfg.insecure)
        http_json(op_ro, cfg.admin_url, "/admin/login", "POST", payload={"login": tmp_ro, "password": tmp_pass})
        ro_hdrs = _admin_csrf_hdr(cj_ro)
        op_op, cj_op = build_opener(cfg.insecure)
        http_json(op_op, cfg.admin_url, "/admin/login", "POST", payload={"login": tmp_op, "password": tmp_pass})
        op_hdrs = _admin_csrf_hdr(cj_op)

        st_gs, _, b_gs = http_json(cfg.opener, cfg.admin_url, "/admin/av-quarantine/settings", headers=hdrs)
        if st_gs == 200 and b_gs:
            orig_settings = json.loads(b_gs)
            http_json(
                cfg.opener, cfg.admin_url, "/admin/av-quarantine/settings", "PUT",
                payload={
                    "retain_days": int(orig_settings.get("retain_days") or 30),
                    "user_av_policy": str(orig_settings.get("user_av_policy") or "request_release"),
                    "phishing_reporting_mailbox": tmp_op,
                    "phishing_arf_enabled": True,
                },
                headers=hdrs,
            )

        eicar_subj = f"E2E EICAR {tag}"
        sent_ok = _quar_submit_eicar(cfg, tmp_user, tmp_pass, eicar_subj, dom_name)
        q_row = _quar_wait_av_record(cfg, hdrs, eicar_subj) if sent_ok else None
        eicar_qid = int((q_row or {}).get("ID", (q_row or {}).get("id", 0)) or 0)
        record("AVQuarantine_ClamAV_EICAR_trigger", bool(sent_ok and eicar_qid > 0), f"sent={sent_ok} qid={eicar_qid}")
        if eicar_qid > 0:
            _quar_verify_sod(cfg, eicar_qid, op_ro, ro_hdrs, op_op, op_hdrs)
            _quar_verify_portal_and_release(cfg, token, sid, eicar_qid, eicar_subj, tmp_user, tmp_pass, op_op, op_hdrs)

        _quar_verify_phishing_arf_and_triage(
            cfg, hdrs, token, sid, tmp_user, tmp_pass, tmp_op, tmp_pass, op_op, op_hdrs, created_phish_ids,
        )
    finally:
        for rep_id in created_phish_ids:
            http_json(cfg.opener, cfg.admin_url, f"/admin/phishing-reports/{rep_id}", "DELETE", headers=hdrs)
        if eicar_qid > 0:
            http_json(cfg.opener, cfg.admin_url, f"/admin/av-quarantine/{eicar_qid}", "DELETE", headers=hdrs)
        if orig_settings is not None:
            http_json(
                cfg.opener, cfg.admin_url, "/admin/av-quarantine/settings", "PUT",
                payload={
                    "retain_days": int(orig_settings.get("retain_days") or 30),
                    "user_av_policy": str(orig_settings.get("user_av_policy") or "request_release"),
                    "phishing_reporting_mailbox": str(orig_settings.get("phishing_reporting_mailbox") or ""),
                    "phishing_arf_enabled": bool(orig_settings.get("phishing_arf_enabled")),
                },
                headers=hdrs,
            )
        if qop_role_id > 0 and qop_orig_obj:
            mcp_tool_json(cfg, token, sid, 279, "update_role", {
                "id": qop_role_id,
                "name": "Quarantine Operator",
                "description": str(qop_orig_obj.get("Description") or ""),
                "permissions": [{"name": str(p.get("name")), "params": str(p.get("params") or "")} for p in (qop_orig_obj.get("Permissions") or [])],
                "user_ids": qop_orig_uids,
            })
        if ro_role_id > 0:
            mcp_tool_json(cfg, token, sid, 279, "delete_role", {"id": ro_role_id})
        for em in created_users:
            mcp_tool_json(cfg, token, sid, 279, "delete_user", {"email": em, "delete_files": True})


def verify_mcp_delegate_settings_and_photo(
    cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str, dom_name: str,
) -> None:
    if not dom_name:
        return
    tag = uuid.uuid4().hex[:8]
    owner_em = f"e2e_del_own_{tag}@{dom_name}"
    grantee_em = f"e2e_del_gr_{tag}@{dom_name}"
    temp_pass = f"Del#Pass!{tag}1"
    created: list[str] = []
    png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
    try:
        for em, disp in ((owner_em, "E2E Del Owner"), (grantee_em, "E2E Del Grantee")):
            ok_u, _ = mcp_tool_json(
                cfg, token, sid, 281, "create_user",
                {"email": em, "password": temp_pass, "displayname": disp, "status": 0},
            )
            if ok_u:
                created.append(em)
        if len(created) < 2:
            record("MCP_DelegateSettings_UserProvision", False, f"created={created}")
            return

        ok_sd, _ = mcp_tool_json(cfg, token, sid, 282, "set_delegates", {"email": owner_em, "values": [grantee_em]})
        ok_sa, _ = mcp_tool_json(
            cfg, token, sid, 283, "set_delegate_access",
            {"email": owner_em, "grantee": grantee_em, "access": "read"},
        )
        ok_ds, _ = mcp_tool_json(
            cfg, token, sid, 284, "set_delegate_settings",
            {
                "email": owner_em,
                "deliver_meeting_requests": "DelegatesOnly",
                "grantee": grantee_em,
                "receive_copies_of_meeting_messages": True,
                "view_private_items": True,
            },
        )
        ok_ld, ld_obj = mcp_tool_json(cfg, token, sid, 285, "list_delegates", {"email": owner_em})
        dels = list((ld_obj or {}).get("delegates") or []) if isinstance(ld_obj, dict) else []
        flags_map = dict((ld_obj or {}).get("flags") or {}) if isinstance(ld_obj, dict) else {}
        match_row = dict(flags_map.get(grantee_em.lower()) or flags_map.get(grantee_em) or {})
        has_delegate = any(
            (str(d.get("grantee", "")) if isinstance(d, dict) else str(d)).lower() == grantee_em.lower()
            for d in dels
        )
        ok_flags = (
            ok_sd
            and ok_sa
            and ok_ds
            and ok_ld
            and has_delegate
            and isinstance(ld_obj, dict)
            and ld_obj.get("deliver_meeting_requests") == "DelegatesOnly"
            and bool(match_row.get("receive_copies_of_meeting_messages"))
            and bool(match_row.get("view_private_items"))
        )
        record("MCP_DelegateSettings_Flags_And_List", ok_flags, f"scope={isinstance(ld_obj, dict) and ld_obj.get('deliver_meeting_requests')}")

        ok_sp, _ = mcp_tool_json(cfg, token, sid, 286, "set_user_photo", {"email": owner_em, "content_base64": png_b64})
        svg_b64 = base64.b64encode(b"<svg><script>alert(1)</script></svg>").decode("ascii")
        ok_bad, _ = mcp_tool_json(cfg, token, sid, 287, "set_user_photo", {"email": owner_em, "content_base64": svg_b64})
        photo_url = f"{cfg.admin_url}/admin/ui/users/{urllib.parse.quote(owner_em)}/photo"
        req_get = urllib.request.Request(photo_url)
        try:
            with cfg.opener.open(req_get, timeout=15) as resp_get:
                st_get, got_ct, got_raw = resp_get.status, resp_get.headers.get("Content-Type", ""), resp_get.read()
        except urllib.error.HTTPError as exc:
            st_get, got_ct, got_raw = exc.code, "", b""
        ok_dp, _ = mcp_tool_json(cfg, token, sid, 288, "delete_user_photo", {"email": owner_em})
        try:
            with cfg.opener.open(req_get, timeout=15) as resp_gone:
                st_gone = resp_gone.status
        except urllib.error.HTTPError as exc:
            st_gone = exc.code
        ok_photo = ok_sp and (not ok_bad) and st_get == 200 and got_ct == "image/png" and got_raw == base64.b64decode(png_b64) and ok_dp and st_gone == 404
        record("MCP_Admin_UserPhoto_Set_Get_SVGReject_Delete", ok_photo, f"get={st_get} gone={st_gone}")
    finally:
        for em in created:
            mcp_tool_json(cfg, token, sid, 289, "delete_user", {"email": em, "delete_files": True})


def _generate_e2e_ca_pem() -> str:
    proc = subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", "/dev/null", "-subj", "/CN=E2E-BIMI-Root",
            "-addext", "basicConstraints=critical,CA:TRUE", "-days", "7",
        ],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout


def verify_transport_security_dane_uribl_bimi(
    cfg: AdminMCPConfig, token: str, sid: str, dom_name: str,
) -> None:
    if not dom_name:
        return
    # 1. Domain DANE toggle + DNS TLSA prescription + check_dns DANE item, then restore.
    ok_d_on, _ = mcp_tool_json(cfg, token, sid, 301, "update_domain", {"domain": dom_name, "dane_enabled": True})
    ok_rec, recs = mcp_tool_json(cfg, token, sid, 302, "dns_records", {"domain": dom_name})
    has_tlsa_rec = isinstance(recs, list) and any(
        isinstance(r, dict) and r.get("Type") == "TLSA" and str(r.get("Name", "")).startswith("_25._tcp.")
        for r in recs
    )
    ok_chk, chk_obj = mcp_tool_json(cfg, token, sid, 303, "check_dns", {"domain": dom_name})
    chk_items = (chk_obj or {}).get("items") or [] if isinstance(chk_obj, dict) else []
    has_tlsa_chk = any(isinstance(it, dict) and it.get("label") == "DANE TLSA" for it in chk_items)
    mcp_tool_json(cfg, token, sid, 304, "update_domain", {"domain": dom_name, "dane_enabled": False})
    record(
        "MCP_DANE_Enable_Prescribe_Check_Restore",
        ok_d_on and ok_rec and has_tlsa_rec and ok_chk and has_tlsa_chk,
        f"tlsa_rec={has_tlsa_rec} tlsa_chk={has_tlsa_chk}",
    )

    # 2. Relay dsn_delay_seconds & Antispam uribl_hit/uribl_zones round-trip + restore.
    ok_sys, sys_obj = mcp_tool_json(cfg, token, sid, 305, "show_system_settings", {})
    orig_relay = dict((sys_obj or {}).get("relay") or {}) if isinstance(sys_obj, dict) else {}
    orig_as = dict((sys_obj or {}).get("antispam") or {}) if isinstance(sys_obj, dict) else {}
    try:
        ok_rel, rel_res = mcp_tool_json(
            cfg, token, sid, 306, "set_relay_settings",
            {"settings": {"dsn_delay_seconds": 1800}},
        )
        ok_as, as_res = mcp_tool_json(
            cfg, token, sid, 307, "set_antispam",
            {"settings": {"uribl_hit": 7, "uribl_zones": "multi.uribl.com"}},
        )
        rel_ok = ok_rel and isinstance(rel_res, dict) and int(rel_res.get("DSNDelaySeconds") or 0) == 1800
        as_ok = ok_as and isinstance(as_res, dict) and int(as_res.get("URIBLHit") or 0) == 7 and as_res.get("URIBLZones") == "multi.uribl.com"
        record("MCP_RelayDSNDelay_And_URIBL_Settings", ok_sys and rel_ok and as_ok, f"rel={rel_ok} as={as_ok}")
    finally:
        if orig_relay:
            mcp_tool_json(cfg, token, sid, 308, "set_relay_settings", {"settings": {"dsn_delay_seconds": int(orig_relay.get("DSNDelaySeconds") or 0)}})
        if orig_as:
            mcp_tool_json(
                cfg, token, sid, 309, "set_antispam",
                {"settings": {"uribl_hit": int(orig_as.get("URIBLHit") or 0), "uribl_zones": str(orig_as.get("URIBLZones") or "")}},
            )

    # 3. TLS S/MIME cipher toggle + restore, and BIMI Root CA CRUD + cleanup.
    orig_tls = dict((sys_obj or {}).get("tls_settings") or {}) if isinstance(sys_obj, dict) else {}
    orig_mode = str(orig_tls.get("Mode") or "manual")
    orig_cipher = str(orig_tls.get("SMIMECipher") or "aes-256-gcm")
    try:
        ok_c1, t1 = mcp_tool_json(cfg, token, sid, 310, "set_tls_mode", {"mode": orig_mode, "smime_cipher": "aes-256-cbc"})
        record(
            "MCP_SMIMECipher_Toggle",
            ok_c1 and isinstance(t1, dict) and t1.get("SMIMECipher") == "aes-256-cbc",
            f"cipher={isinstance(t1, dict) and t1.get('SMIMECipher')}",
        )
    finally:
        mcp_tool_json(cfg, token, sid, 311, "set_tls_mode", {"mode": orig_mode, "smime_cipher": orig_cipher})

    ca_pem = _generate_e2e_ca_pem()
    if ca_pem:
        ok_ba, ba_obj = mcp_tool_json(cfg, token, sid, 312, "add_bimi_root", {"label": "E2E Temp BIMI CA", "cert_pem": ca_pem})
        ba_id = int((ba_obj or {}).get("id") or 0) if isinstance(ba_obj, dict) else 0
        ok_bl, bl_list = mcp_tool_json(cfg, token, sid, 313, "list_bimi_roots", {})
        found_ba = isinstance(bl_list, list) and any(isinstance(x, dict) and int(x.get("id") or 0) == ba_id for x in bl_list)
        ok_bd, _ = mcp_tool_json(cfg, token, sid, 314, "delete_bimi_root", {"id": ba_id}) if ba_id > 0 else (False, None)
        record("MCP_BIMIRootCA_Lifecycle", ok_ba and ba_id > 0 and ok_bl and found_ba and ok_bd, f"id={ba_id}")


def verify_egress_ip_pools_and_warmup(
    cfg: AdminMCPConfig, hdrs: dict[str, str], token: str, sid: str, dom_name: str,
) -> None:
    tag = uuid.uuid4().hex[:8]
    pool_name = f"e2e-egress-{tag}"
    tmp_dom = f"e2e-egress-{tag}.test"
    tmp_org = f"E2EEgressOrg_{tag}"
    pool_id = 0
    ip_id = 0
    org_id = 0
    dom_created = False
    try:
        ok_cp, cp_obj = mcp_tool_json(cfg, token, sid, 320, "create_egress_pool", {
            "name": pool_name,
            "description": "E2E Outbound IP Pool",
            "is_default": False,
            "strict_local": False,
            "enabled": True,
        })
        pool_id = int((cp_obj or {}).get("id") or 0) if isinstance(cp_obj, dict) else 0
        ok_lp, lp_obj = mcp_tool_json(cfg, token, sid, 321, "list_egress_pools")
        found_pool = isinstance(lp_obj, list) and any(isinstance(x, dict) and x.get("name") == pool_name for x in lp_obj)
        ok_up, _ = mcp_tool_json(cfg, token, sid, 322, "update_egress_pool", {
            "id": pool_id,
            "description": "E2E Updated Pool",
        }) if pool_id > 0 else (False, None)
        record("Egress_Pool_CRUD", bool(ok_cp and pool_id > 0 and ok_lp and found_pool and ok_up), f"pool_id={pool_id}")

        ok_ai, ai_obj = mcp_tool_json(cfg, token, sid, 323, "add_egress_ip", {
            "pool_id": pool_id,
            "ip": "198.51.100.244",
            "helo_name": f"mta-e2e.{dom_name}" if dom_name else "mta-e2e.hermesdns.com",
            "weight": 150,
            "enabled": True,
            "warmup_enabled": True,
            "warmup_profile": "standard",
        }) if pool_id > 0 else (False, None)
        ip_id = int((ai_obj or {}).get("id") or 0) if isinstance(ai_obj, dict) else 0
        ok_sp, sp_obj = mcp_tool_json(cfg, token, sid, 324, "show_egress_pool", {"id": pool_id}) if pool_id > 0 else (False, None)
        ips_list = (sp_obj or {}).get("ips") or [] if isinstance(sp_obj, dict) else []
        ip_row = next((x for x in ips_list if isinstance(x, dict) and int(x.get("id") or 0) == ip_id), None)
        warmup_ok = bool(ip_row and ip_row.get("warmup_active") is True and int(ip_row.get("daily_cap") or 0) > 0)
        ok_ui, _ = mcp_tool_json(cfg, token, sid, 325, "update_egress_ip", {"id": ip_id, "weight": 200}) if ip_id > 0 else (False, None)
        ok_pi, _ = mcp_tool_json(cfg, token, sid, 326, "pause_egress_ip", {"id": ip_id, "reason": "e2e pause"}) if ip_id > 0 else (False, None)
        ok_ri, _ = mcp_tool_json(cfg, token, sid, 327, "resume_egress_ip", {"id": ip_id}) if ip_id > 0 else (False, None)
        ok_rw, _ = mcp_tool_json(cfg, token, sid, 328, "reset_egress_warmup", {"id": ip_id}) if ip_id > 0 else (False, None)
        ok_fc, fc_obj = mcp_tool_json(cfg, token, sid, 329, "check_egress_fcrdns", {"id": ip_id}) if ip_id > 0 else (False, None)
        fcr_ok = ok_fc and isinstance(fc_obj, dict) and fc_obj.get("ip") == "198.51.100.244"
        record(
            "Egress_IP_Warmup_Pause_FCrDNS",
            bool(ok_ai and ip_id > 0 and ok_sp and warmup_ok and ok_ui and ok_pi and ok_ri and ok_rw and fcr_ok),
            f"ip_id={ip_id} warmup={warmup_ok} fcr={fcr_ok}",
        )

        ok_co, co_obj = mcp_tool_json(cfg, token, sid, 330, "create_org", {"name": tmp_org, "description": "E2E Egress"})
        org_id = int((co_obj or {}).get("id") or 0) if isinstance(co_obj, dict) else 0
        ok_so, _ = mcp_tool_json(cfg, token, sid, 331, "set_org_egress_pool", {"org_id": org_id, "pool_id": pool_id}) if org_id > 0 and pool_id > 0 else (False, None)
        ok_cd, _ = mcp_tool_json(cfg, token, sid, 332, "create_domain", {"domain": tmp_dom})
        dom_created = ok_cd
        ok_sd, _ = mcp_tool_json(cfg, token, sid, 333, "set_domain_egress_pool", {"domain": tmp_dom, "pool_id": pool_id}) if dom_created and pool_id > 0 else (False, None)
        ok_dr, dr_obj = mcp_tool_json(cfg, token, sid, 334, "dns_records", {"domain": tmp_dom}) if dom_created else (False, None)
        dr_txt = json.dumps(dr_obj or [])
        spf_ptr_ok = ok_dr and ("ip4:198.51.100.244" in dr_txt) and ("100.51.198.in-addr.arpa" in dr_txt)
        st_ui, _, b_ui = http_json(cfg.opener, cfg.admin_url, "/admin/ui/egress-pools", headers=hdrs)
        ui_ok = st_ui == 200 and pool_name.encode("utf-8") in b_ui
        record(
            "Egress_Assignments_SPF_PTR_UI",
            bool(ok_so and ok_sd and spf_ptr_ok and ui_ok),
            f"org={org_id} spf_ptr={spf_ptr_ok} ui={st_ui}",
        )
    finally:
        if dom_created:
            mcp_tool_json(cfg, token, sid, 335, "set_domain_egress_pool", {"domain": tmp_dom, "pool_id": 0})
            mcp_tool_json(cfg, token, sid, 336, "delete_domain", {"domain": tmp_dom})
        if org_id > 0:
            mcp_tool_json(cfg, token, sid, 337, "set_org_egress_pool", {"org_id": org_id, "pool_id": 0})
            mcp_tool_json(cfg, token, sid, 338, "delete_org", {"id": org_id})
        if ip_id > 0:
            mcp_tool_json(cfg, token, sid, 339, "delete_egress_ip", {"id": ip_id})
        if pool_id > 0:
            mcp_tool_json(cfg, token, sid, 340, "delete_egress_pool", {"id": pool_id})


def verify_cloud_migration_orchestration_e2e(cfg: AdminMCPConfig, hdrs: dict, token: str, sid: str, dom_name: str) -> None:
    if not dom_name:
        record("Cloud_Migration_Endpoints", False, "empty dom_name")
        return
    ok_ld, ld_obj = mcp_tool_json(cfg, token, sid, 350, "list_domains")
    dom_id = 0
    if ok_ld and isinstance(ld_obj, list):
        for d in ld_obj:
            if isinstance(d, dict) and str(d.get("Name", d.get("name", ""))) == dom_name:
                dom_id = int(d.get("ID") or d.get("id") or 0)
                break
    if dom_id <= 0:
        record("Cloud_Migration_Endpoints", False, f"domain_id not found for {dom_name}")
        return
    ts = int(time.time())
    ep_name = f"E2E-M365-{ts}"
    imap_ep_name = f"E2E-IMAP-XO-{ts}"
    batch_name = f"E2E-Wave-{ts}"
    ep_id = 0
    imap_ep_id = 0
    batch_id = 0
    xo_job_id = 0
    try:
        ok_ep, ep_obj = mcp_tool_json(cfg, token, sid, 351, "create_migration_endpoint", {
            "name": ep_name,
            "provider": "m365_graph",
            "domain_id": dom_id,
            "tenant_id": "e2e-tenant",
            "client_id": "e2e-cid",
            "client_secret": "e2e-cloud-secret-val",
            "auth_mode": "client_credentials",
        })
        ep_id = int((ep_obj or {}).get("id") or 0) if isinstance(ep_obj, dict) else 0
        ok_iep, iep_obj = mcp_tool_json(cfg, token, sid, 352, "create_migration_endpoint", {
            "name": imap_ep_name,
            "provider": "imap_xoauth2",
            "domain_id": dom_id,
            "host": "imap.example.test",
            "port": 993,
            "tls_mode": "ssl",
            "auth_mode": "xoauth2",
            "username": f"alice@{dom_name}",
            "password": "e2e-refresh-secret",
        })
        imap_ep_id = int((iep_obj or {}).get("id") or 0) if isinstance(iep_obj, dict) else 0
        ok_le, le_obj = mcp_tool_json(cfg, token, sid, 353, "list_migration_endpoints")
        ok_se, se_obj = mcp_tool_json(cfg, token, sid, 354, "show_migration_endpoint", {"id": ep_id}) if ep_id > 0 else (False, {})
        redacted = ok_se and isinstance(se_obj, dict) and se_obj.get("client_secret_set") is True and "e2e-cloud-secret-val" not in json.dumps(se_obj)
        ok_ue, _ = mcp_tool_json(cfg, token, sid, 355, "update_migration_endpoint", {"id": ep_id, "name": ep_name + "-V2", "domain_id": dom_id}) if ep_id > 0 else (False, {})
        listed = ok_le and isinstance(le_obj, list) and any(isinstance(x, dict) and int(x.get("id") or 0) == ep_id for x in le_obj)
        record(
            "Cloud_Migration_Endpoints",
            bool(ok_ep and ep_id > 0 and ok_iep and imap_ep_id > 0 and listed and redacted and ok_ue),
            f"ep={ep_id} imap_ep={imap_ep_id} redacted={redacted}",
        )

        ok_cb, cb_obj = mcp_tool_json(cfg, token, sid, 356, "create_migration_batch", {
            "name": batch_name,
            "endpoint_id": ep_id,
            "sync_interval_minutes": 30,
            "dry_run": True,
            "mappings": [{"source_user": f"alice@{dom_name}", "target_email": f"alice@{dom_name}"}],
        }) if ep_id > 0 else (False, {})
        batch_id = int(((cb_obj or {}).get("batch") or {}).get("id") or 0) if isinstance(cb_obj, dict) else 0
        ok_lb, _ = mcp_tool_json(cfg, token, sid, 357, "list_migration_batches")
        ok_sb, _ = mcp_tool_json(cfg, token, sid, 358, "show_migration_batch", {"id": batch_id}) if batch_id > 0 else (False, {})
        ok_pb, _ = mcp_tool_json(cfg, token, sid, 359, "pause_migration_batch", {"id": batch_id}) if batch_id > 0 else (False, {})
        ok_rb, _ = mcp_tool_json(cfg, token, sid, 360, "resume_migration_batch", {"id": batch_id}) if batch_id > 0 else (False, {})
        ok_cut, _ = mcp_tool_json(cfg, token, sid, 361, "trigger_migration_batch_cutover", {"id": batch_id, "cutover_at": 1999999999}) if batch_id > 0 else (False, {})
        ok_canb, _ = mcp_tool_json(cfg, token, sid, 362, "cancel_migration_batch", {"id": batch_id}) if batch_id > 0 else (False, {})
        st_ui, _, b_ui = http_json(cfg.opener, cfg.admin_url, "/admin/ui/migration", headers=hdrs)
        ui_ok = st_ui == 200 and batch_name.encode("utf-8") in b_ui and ep_name.encode("utf-8") in b_ui
        record(
            "Cloud_Migration_Batch_And_UI",
            bool(ok_cb and batch_id > 0 and ok_lb and ok_sb and ok_pb and ok_rb and ok_cut and ok_canb and ui_ok),
            f"batch={batch_id} ui={st_ui}",
        )

        ok_bad, _ = mcp_tool_json(cfg, token, sid, 363, "start_imap_migration", {
            "email": f"alice@{dom_name}",
            "host": "imap.example.test",
            "tls": "none",
            "username": "alice",
            "auth_mode": "xoauth2",
            "access_token": "e2e-oauth-tok",
            "dry_run": True,
        })
        ok_good, good_obj = mcp_tool_json(cfg, token, sid, 364, "start_imap_migration", {
            "email": f"alice@{dom_name}",
            "host": "imap.example.test",
            "port": 993,
            "tls": "ssl",
            "username": "alice",
            "auth_mode": "oauthbearer",
            "access_token": "e2e-oauth-secret",
            "sync_interval_minutes": 15,
            "dry_run": True,
        })
        xo_job_id = int((good_obj or {}).get("ID") or (good_obj or {}).get("id") or 0) if isinstance(good_obj, dict) else 0
        tok_redacted = ok_good and "e2e-oauth-secret" not in json.dumps(good_obj)
        ok_canj, _ = mcp_tool_json(cfg, token, sid, 365, "cancel_migration", {"id": xo_job_id}) if xo_job_id > 0 else (False, {})
        ok_showj, showj_obj = mcp_tool_json(cfg, token, sid, 365, "show_migration", {"id": xo_job_id}) if xo_job_id > 0 else (False, {})
        j_status = str((showj_obj or {}).get("Status") or "") if isinstance(showj_obj, dict) else ""
        record(
            "IMAP_XOAUTH2_Plaintext_Rejected_TLS_OK",
            bool((not ok_bad) and ok_good and xo_job_id > 0 and tok_redacted and ok_showj and (ok_canj or j_status in ("cancelled", "failed"))),
            f"bad_rejected={not ok_bad} xo_job={xo_job_id} redacted={tok_redacted} status={j_status}",
        )
    finally:
        if batch_id > 0:
            mcp_tool_json(cfg, token, sid, 366, "delete_migration_batch", {"id": batch_id})
        if imap_ep_id > 0:
            mcp_tool_json(cfg, token, sid, 367, "delete_migration_endpoint", {"id": imap_ep_id})
        if ep_id > 0:
            mcp_tool_json(cfg, token, sid, 368, "delete_migration_endpoint", {"id": ep_id})


def run_admin_mcp_lifecycle(cfg: AdminMCPConfig) -> None:
    hdrs = admin_login(cfg)
    if hdrs is None:
        return
    created: list[tuple[str, int]] = []
    try:
        for scope in ("read", "read_write"):
            raw_tok, tok_id = create_token(cfg, hdrs, scope)
            created.append((raw_tok, tok_id))
            if raw_tok:
                sid = mcp_init_session(cfg, raw_tok, scope)
                exercise_mcp_tools(cfg, raw_tok, sid, scope)
                if scope == "read_write":
                    exercise_sieve_jmap_mcp(cfg, hdrs, raw_tok, sid)
                    verify_mcp_contacts_export_import(cfg, raw_tok, sid)
                    verify_mcp_public_folders(cfg, raw_tok, sid)
                    verify_mcp_calendar_sharing(cfg, hdrs, raw_tok, sid)
                    dom_name = first_domain_name(cfg, raw_tok, sid)
                    time.sleep(25)
                    verify_mcp_rbac_fine_grained(cfg, hdrs, raw_tok, sid, dom_name)
                    verify_mrm_and_online_archive_full(cfg, raw_tok, sid, dom_name)
                    time.sleep(25)
                    verify_ediscovery_full_lifecycle(cfg, hdrs, raw_tok, sid, dom_name)
                    time.sleep(15)
                    verify_av_quarantine_portal_and_phishing_e2e(cfg, hdrs, raw_tok, sid, dom_name)
                    verify_mcp_delegate_settings_and_photo(cfg, hdrs, raw_tok, sid, dom_name)
                    verify_transport_security_dane_uribl_bimi(cfg, raw_tok, sid, dom_name)
                    verify_egress_ip_pools_and_warmup(cfg, hdrs, raw_tok, sid, dom_name)
                    verify_cloud_migration_orchestration_e2e(cfg, hdrs, raw_tok, sid, dom_name)
    finally:
        cleanup_tokens(cfg, hdrs, created)
        st_out, _, _ = http_json(cfg.opener, cfg.admin_url, "/admin/logout", "POST", payload={}, headers=hdrs)
        record("Admin_logout", st_out in (200, 204), f"status={st_out}")


def derive_mail_url(admin_url: str, override: str) -> str:
    if override.strip():
        return override.strip().rstrip("/")
    parsed = urllib.parse.urlparse(admin_url)
    host = parsed.hostname or ""
    if host.startswith("admin."):
        mail_host = "mail." + host[len("admin."):]
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{mail_host}{port}"
    return admin_url.rstrip("/")


def tls_context(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def recv_until(sock: socket.socket, markers: tuple[bytes, ...], timeout: float = 8.0) -> str:
    sock.settimeout(timeout)
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        for m in markers:
            if m in buf:
                return buf.decode("utf-8", errors="replace")
    return buf.decode("utf-8", errors="replace")


def probe_imaps_forged_proxy(host: str, insecure: bool) -> tuple[bool, str]:
    forged = base64.b64encode(b"postmaster@hermesdns.com\x000\x00forged-sig").decode("ascii")
    with socket.create_connection((host, 993), timeout=10) as raw:
        with tls_context(insecure).wrap_socket(raw, server_hostname=host) as tls:
            banner = recv_until(tls, (b"\r\n",))
            tls.sendall(f"a1 AUTHENTICATE X-HERMEX-PROXY {forged}\r\n".encode("ascii"))
            reply = recv_until(tls, (b"a1 ",))
            tls.sendall(b"a2 LOGOUT\r\n")
    rejected = "a1 NO" in reply or "a1 BAD" in reply
    return rejected, f"banner={banner.strip()[:40]} reply={reply.strip()}"


def probe_pop3s_forged_proxy(host: str, insecure: bool) -> tuple[bool, str]:
    forged = base64.b64encode(b"postmaster@hermesdns.com\x000\x00forged-sig").decode("ascii")
    with socket.create_connection((host, 995), timeout=10) as raw:
        with tls_context(insecure).wrap_socket(raw, server_hostname=host) as tls:
            banner = recv_until(tls, (b"\r\n",))
            tls.sendall(f"AUTH X-HERMEX-PROXY {forged}\r\n".encode("ascii"))
            reply = recv_until(tls, (b"\r\n",))
            tls.sendall(b"QUIT\r\n")
    rejected = reply.startswith("-ERR")
    return rejected, f"banner={banner.strip()[:40]} reply={reply.strip()}"


def probe_sieve_forged_proxy(host: str, insecure: bool) -> tuple[bool, str]:
    forged = base64.b64encode(b"postmaster@hermesdns.com\x000\x00forged-sig").decode("ascii")
    with socket.create_connection((host, 4190), timeout=10) as raw:
        greeting = recv_until(raw, (b"OK",))
        raw.sendall(b"STARTTLS\r\n")
        stls = recv_until(raw, (b"OK", b"NO", b"BYE"))
        if not stls.strip().splitlines()[-1].startswith("OK"):
            return False, f"starttls={stls.strip()} greeting={greeting.strip()[:40]}"
        with tls_context(insecure).wrap_socket(raw, server_hostname=host) as tls:
            _ = recv_until(tls, (b"OK",))
            tls.sendall(f'AUTHENTICATE "X-HERMEX-PROXY" "{forged}"\r\n'.encode("ascii"))
            reply = recv_until(tls, (b"NO", b"OK", b"BYE"))
            tls.sendall(b"LOGOUT\r\n")
    rejected = "NO" in reply or "BYE" in reply
    return rejected and "OK" not in reply.splitlines()[-1], f"reply={reply.strip()}"


def verify_cluster_internal_guards(cfg: AdminMCPConfig, insecure: bool) -> None:
    forged_hdrs = {
        "X-Hermex-Hop": "99",
        "X-Hermex-Internal-Auth": "0.forgednode.deadbeefdeadbeef",
    }
    for path in (
        "/_internal/cluster/deliver",
        "/_internal/cluster/quota-check",
        "/_internal/cluster/pod/photo",
        "/_internal/cluster/pod/admin/ops",
        "/_internal/cluster/pod/admin/health",
        "/_internal/cluster/pod/admin/mailbox-move-stage",
    ):
        st_unauth, _, _ = http_json(cfg.opener, cfg.mail_url, path, "POST", payload={})
        st_forged, _, _ = http_json(cfg.opener, cfg.mail_url, path, "POST", payload={}, headers=forged_hdrs)
        record(
            f"Cluster_guard_403_{path.rsplit('/', 1)[-1]}",
            st_unauth == 403 and st_forged == 403,
            f"unauth={st_unauth} forged={st_forged}",
        )

    for adm_path in (
        "/_internal/cluster/pod/admin/store",
        "/_internal/cluster/pod/admin/health",
        "/_internal/cluster/pod/admin/mailbox-move-stage",
    ):
        st_adm_unauth, _, _ = http_json(cfg.opener, cfg.admin_url, adm_path, "POST", payload={})
        st_adm_forged, _, _ = http_json(cfg.opener, cfg.admin_url, adm_path, "POST", payload={}, headers=forged_hdrs)
        record(
            f"Cluster_admin_podbridge_guard_403_{adm_path.rsplit('/', 1)[-1]}",
            st_adm_unauth == 403 and st_adm_forged == 403,
            f"unauth={st_adm_unauth} forged={st_adm_forged}",
        )

    st_brand, _, _ = http_json(cfg.opener, cfg.mail_url, "/api/v1/branding", headers=forged_hdrs)
    record("Cluster_gateway_strips_forged_hop_headers", st_brand == 200, f"status={st_brand}")

    mail_host = urllib.parse.urlparse(cfg.mail_url).hostname or ""
    if not mail_host:
        return
    for name, fn in (
        ("Cluster_imaps_rejects_forged_proxy_sasl", probe_imaps_forged_proxy),
        ("Cluster_pop3s_rejects_forged_proxy_sasl", probe_pop3s_forged_proxy),
        ("Cluster_sieve_rejects_forged_proxy_sasl", probe_sieve_forged_proxy),
    ):
        try:
            ok, detail = fn(mail_host, insecure)
            record(name, ok, detail)
        except OSError as exc:
            record(name, False, f"err={exc}")


def run_tests(args: argparse.Namespace) -> int:
    opener, cj = build_opener(args.insecure)
    cfg = AdminMCPConfig(
        admin_url=args.admin_url.rstrip("/"),
        admin_user=args.admin_user,
        admin_password=args.admin_password,
        opener=opener,
        cj=cj,
        mail_url=derive_mail_url(args.admin_url, args.mail_url),
        insecure=args.insecure,
    )
    test_mcp_auth_rejections(cfg)
    verify_cluster_internal_guards(cfg, args.insecure)
    if cfg.admin_user and cfg.admin_password:
        run_admin_mcp_lifecycle(cfg)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live Admin API & MCP Server E2E test suite")
    parser.add_argument("--admin-url", required=True, help="Admin base HTTPS URL (e.g. https://admin.hermesdns.com)")
    parser.add_argument("--mail-url", default="", help="Mail gateway base HTTPS URL (defaults to admin host with mail. prefix)")
    parser.add_argument("--admin-user", default="", help="Admin username/email (optional; enables full token lifecycle)")
    parser.add_argument("--admin-password", default="", help="Admin password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
