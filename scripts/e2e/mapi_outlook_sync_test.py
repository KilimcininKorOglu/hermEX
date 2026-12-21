#!/usr/bin/env python3
"""Live E2E test for MAPI/Outlook SearchFolder, QuickSteps, and Category sync across all surfaces."""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import ssl
import struct
import subprocess
import sys
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from typing import Any

EC_ACCESS_DENIED = 0x80070005


class Results:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        if ok:
            self.passed += 1
            print(f"[PASS] {name}" + (f" -> {detail}" if detail else ""))
        else:
            self.failed += 1
            print(f"[FAIL] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool = False) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 25,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def basic_auth(user: str, password: str) -> str:
    raw = f"{user}:{password}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def csrf_from_opener(opener: urllib.request.OpenerDirector) -> str:
    for h in opener.handlers:
        if isinstance(h, urllib.request.HTTPCookieProcessor):
            for c in h.cookiejar:
                if "csrf" in c.name.lower():
                    return c.value
    return ""


def json_call(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    payload: Any = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    hdrs: dict[str, str] = dict(extra_headers or {})
    body: bytes | None = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    st, _, raw = http_req(opener, method, url, body=body, headers=hdrs)
    if not raw:
        return st, None
    try:
        return st, json.loads(raw.decode("utf-8"))
    except json.JSONDecodeError:
        return st, raw.decode("utf-8", "replace")


def webmail_login(base: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    op = make_opener(insecure)
    st, data = json_call(op, "POST", f"{base}/api/v1/auth/login", {"email": user, "password": password})
    if st != 200:
        raise RuntimeError(f"webmail login failed for {user}: {st} {data}")
    return op


def admin_login(base: str, user: str, password: str, insecure: bool) -> tuple[urllib.request.OpenerDirector, str]:
    op = make_opener(insecure)
    st, data = json_call(op, "POST", f"{base}/admin/login", {"login": user, "password": password})
    if st not in (200, 204):
        raise RuntimeError(f"admin login failed for {user}: {st} {data}")
    csrf = csrf_from_opener(op)
    if isinstance(data, dict) and data.get("csrf"):
        csrf = str(data["csrf"])
    return op, csrf


def admin_call(
    op: urllib.request.OpenerDirector,
    base: str,
    csrf: str,
    method: str,
    path: str,
    payload: Any = None,
) -> tuple[int, Any]:
    hdrs: dict[str, str] = {}
    if csrf and method.upper() not in ("GET", "HEAD"):
        hdrs["X-CSRF-Token"] = csrf
    return json_call(op, method, f"{base}{path}", payload=payload, extra_headers=hdrs)


def ews_soap(base: str, user: str, password: str, body_xml: str, insecure: bool) -> tuple[int, str]:
    env = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
        ' xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"'
        ' xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"'
        ' xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
        f"<soap:Header><t:RequestServerVersion Version=\"Exchange2016\"/></soap:Header><soap:Body>{body_xml}</soap:Body></soap:Envelope>"
    ).encode("utf-8")
    st, _, raw = http_req(
        make_opener(insecure),
        "POST",
        f"{base}/EWS/Exchange.asmx",
        body=env,
        headers={"Content-Type": "text/xml; charset=utf-8", "Authorization": basic_auth(user, password)},
    )
    return st, raw.decode("utf-8", "replace")


def mapi_connect(op: urllib.request.OpenerDirector, base: str, user: str, password: str) -> tuple[int, dict[str, str]]:
    dn = f"/o=hermEX/ou=Exchange Administrative Group/cn=Recipients/cn={user.split('@')[0]}\x00".encode("ascii")
    body = dn + struct.pack("<IIII", 0, 1252, 1033, 1033) + struct.pack("<I", 0)
    hdrs = {
        "Authorization": basic_auth(user, password),
        "Content-Type": "application/mapi-http",
        "X-ClientInfo": str(uuid.uuid4()),
        "X-RequestId": f"{uuid.uuid4()}:1",
        "X-RequestType": "Connect",
    }
    st, rh, _ = http_req(op, "POST", f"{base}/mapi/emsmdb", body=body, headers=hdrs)
    return st, rh


def mapi_execute(
    op: urllib.request.OpenerDirector,
    base: str,
    user: str,
    password: str,
    rop_payload: bytes,
    handles: list[int],
) -> tuple[bytes, list[int]]:
    rop_size = 2 + len(rop_payload)
    inner = struct.pack("<H", rop_size) + rop_payload + struct.pack(f"<{len(handles)}I", *handles)
    rpc_hdr = struct.pack("<HHHH", 0, 0x0004, len(inner), len(inner))
    rb = rpc_hdr + inner
    exec_body = struct.pack("<II", 0, len(rb)) + rb + struct.pack("<I", 0x8000)
    hdrs = {
        "Authorization": basic_auth(user, password),
        "Content-Type": "application/mapi-http",
        "X-ClientInfo": str(uuid.uuid4()),
        "X-RequestId": f"{uuid.uuid4()}:2",
        "X-RequestType": "Execute",
    }
    st, rh, raw = http_req(op, "POST", f"{base}/mapi/emsmdb", body=exec_body, headers=hdrs)
    _, sep, payload = raw.partition(b"\r\n\r\n")
    if st != 200 or rh.get("x-responsecode") != "0" or not sep or len(payload) < 20:
        raise RuntimeError(f"MAPI Execute failed: status={st} rc={rh.get('x-responsecode')} len={len(payload)}")
    status_code, err_code, _, out_size = struct.unpack_from("<IIII", payload, 0)
    if status_code != 0 or err_code != 0 or out_size < 10:
        raise RuntimeError(f"MAPI Execute payload error: sc={status_code} ec={err_code} out_size={out_size}")
    out_buf = payload[16 : 16 + out_size]
    _, _, hdr_size, _ = struct.unpack_from("<HHHH", out_buf, 0)
    buf_payload = out_buf[8 : 8 + hdr_size]
    resp_rop_size = struct.unpack_from("<H", buf_payload, 0)[0]
    resp_rops = buf_payload[2:resp_rop_size]
    tail = buf_payload[resp_rop_size:]
    out_handles = list(struct.unpack_from(f"<{len(tail) // 4}I", tail, 0))
    return resp_rops, out_handles


def parse_ren_combined_actions(raw: bytes) -> bytes:
    off = 0
    while off + 4 <= len(raw):
        pid, blen = struct.unpack_from("<HH", raw, off)
        off += 4
        if pid == 0:
            break
        block = raw[off : off + blen]
        off += blen
        if pid != 0x8007:
            continue
        eoff = 0
        while eoff + 4 <= len(block):
            eid, elen = struct.unpack_from("<HH", block, eoff)
            eoff += 4
            if eid == 0:
                break
            val = block[eoff : eoff + elen]
            eoff += elen
            if eid == 0x0001 and val:
                return val
    return b""


def read_mapi_ren_and_protection(
    base: str, user: str, password: str, insecure: bool, res: Results, check_protect: bool
) -> bytes:
    op = make_opener(insecure)
    st, rh = mapi_connect(op, base, user, password)
    if st != 200 or rh.get("x-responsecode") != "0":
        res.check("MAPI_Connect", False, f"status={st} rc={rh.get('x-responsecode')}")
        return b""
    rop_logon = struct.pack("<BBBBIIH", 0xFE, 0, 0, 0x01, 0, 0, 0)
    r_logon, handles = mapi_execute(op, base, user, password, rop_logon, [0xFFFFFFFF])
    if len(r_logon) < 6 or struct.unpack_from("<I", r_logon, 2)[0] != 0:
        res.check("MAPI_RopLogon", False, f"len={len(r_logon)}")
        return b""
    logon_h = handles[0]
    # RopGetPropertiesSpecific (0x07): PropertySizeLimit(2)=0, WantUnicode(2)=1, TagCount(2)=1, Tag=0x36D90102
    req_props = struct.pack("<BBBHHHI", 0x07, 0, 0, 0, 1, 1, 0x36D90102)
    r_props, _ = mapi_execute(op, base, user, password, req_props, [logon_h])
    ec = struct.unpack_from("<I", r_props, 2)[0] if len(r_props) >= 6 else 1
    ren_bytes = b""
    if ec == 0 and len(r_props) >= 9 and r_props[6] == 0:
        raw_len = struct.unpack_from("<H", r_props, 7)[0]
        ren_bytes = r_props[9 : 9 + raw_len]
    comb = parse_ren_combined_actions(ren_bytes)
    res.check("MAPI_AdditionalRenEntryIdsEx_0x8007", ec == 0 and len(comb) > 0, f"ec={ec:#x} ren_len={len(ren_bytes)} comb_len={len(comb)}")
    if check_protect:
        val = "evil".encode("utf-16-le") + b"\x00\x00"
        pv = struct.pack("<HI", 1, 0x6781001F) + val
        req_set = struct.pack("<BBBH", 0x0A, 0, 0, len(pv)) + pv
        r_set, _ = mapi_execute(op, base, user, password, req_set, [logon_h])
        sec = struct.unpack_from("<I", r_set, 2)[0] if len(r_set) >= 6 else 0
        res.check("MAPI_ProtectedStorePropDenied", sec == EC_ACCESS_DENIED, f"ec={sec:#x}")
    return ren_bytes


def run_webmail_and_ews_checks(
    mail_base: str, user: str, password: str, insecure: bool, res: Results
) -> None:
    wm = webmail_login(mail_base, user, password, insecure)
    tag = uuid.uuid4().hex[:6]
    sf_name = f"E2E-SF-{tag}"
    qs_name = f"E2E-QS-{tag}"
    sf_id = ""
    qs_id = 0
    draft_id = ""
    orig_cats: list[dict[str, Any]] = []
    try:
        st, cat_get = json_call(wm, "GET", f"{mail_base}/api/v1/categories")
        if st == 200 and isinstance(cat_get, dict):
            orig_cats = list(cat_get.get("categories") or [])
        res.check("Webmail_GET_categories", st == 200, f"status={st}")

        test_cats = orig_cats + [{"name": f"E2ECat-{tag}", "color": "", "color_index": -1, "keyboard_shortcut": 5}]
        st, _ = json_call(wm, "PUT", f"{mail_base}/api/v1/categories", {"categories": test_cats})
        res.check("Webmail_PUT_categories", st == 200, f"status={st}")

        ews_st, ews_xml = ews_soap(
            mail_base,
            user,
            password,
            '<m:GetUserConfiguration><m:UserConfigurationName Name="CategoryList">'
            '<t:DistinguishedFolderId Id="calendar"/></m:UserConfigurationName>'
            "<m:UserConfigurationProperties>XmlData</m:UserConfigurationProperties></m:GetUserConfiguration>",
            insecure,
        )
        decoded_ok = False
        if ews_st == 200 and "XmlData" in ews_xml:
            root = ET.fromstring(ews_xml)
            for el in root.iter():
                if el.tag.endswith("XmlData") and el.text:
                    xml_doc = base64.b64decode(el.text).decode("utf-8", "replace")
                    decoded_ok = (
                        'xmlns="CategoryList.xsd"' in xml_doc
                        and f"E2ECat-{tag}" in xml_doc
                        and 'keyboardShortcut="5"' in xml_doc
                    )
        res.check("EWS_CategoryList_Sync", decoded_ok, f"status={ews_st}")

        st, sf_out = json_call(wm, "POST", f"{mail_base}/api/v1/search-folders", {"name": sf_name, "subject": f"e2e-{tag}"})
        if st in (200, 201) and isinstance(sf_out, dict):
            sf_id = str(sf_out.get("id") or "")
        res.check("Webmail_POST_search_folder", bool(sf_id), f"status={st} id={sf_id}")

        ews_sf_st, ews_sf_xml = ews_soap(
            mail_base,
            user,
            password,
            '<m:FindFolder Traversal="Shallow"><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>'
            '<m:ParentFolderIds><t:DistinguishedFolderId Id="searchfolders"/></m:ParentFolderIds></m:FindFolder>',
            insecure,
        )
        res.check("EWS_FindSearchFolder_Sync", ews_sf_st == 200 and sf_name in ews_sf_xml, f"status={ews_sf_st}")

        st, qs_out = json_call(
            wm,
            "POST",
            f"{mail_base}/api/v1/quick-steps",
            {"name": qs_name, "ordinal": 1, "actions": [{"type": "mark_read"}, {"type": "reply", "body": "E2E reply"}]},
        )
        if st in (200, 201) and isinstance(qs_out, dict):
            qs_id = int(qs_out.get("id") or 0)
        res.check("Webmail_POST_quick_step", qs_id > 0, f"status={st} id={qs_id}")

        # Seed a temporary draft via EWS or Webmail, run QuickStep, then clean up.
        st, dr_out = json_call(wm, "POST", f"{mail_base}/api/v1/mail/draft", {"to": [user], "subject": f"QS-{tag}", "body": "hi"})
        if st in (200, 201) and isinstance(dr_out, dict):
            draft_id = str(dr_out.get("id") or "")
        if qs_id > 0 and draft_id:
            st, run_out = json_call(wm, "POST", f"{mail_base}/api/v1/quick-steps/{qs_id}/run", {"message_ids": [draft_id]})
            reply_draft = str(run_out.get("draft_id") or "") if isinstance(run_out, dict) else ""
            res.check("Webmail_Run_quick_step_draft", st == 200 and bool(reply_draft), f"status={st} draft={reply_draft}")
            if reply_draft:
                json_call(wm, "DELETE", f"{mail_base}/api/v1/mail/{reply_draft}?permanent=1")

        # Cross-check two independent MAPI/HTTP sessions read identical RSF_PID_COMBINED_ACTIONS.
        comb1 = read_mapi_ren_and_protection(mail_base, user, password, insecure, res, True)
        comb2 = read_mapi_ren_and_protection(mail_base, user, password, insecure, res, False)
        res.check("MAPI_TwoSessions_QuickStepRenParity", bool(comb1) and comb1 == comb2, f"len1={len(comb1)} len2={len(comb2)}")
    finally:
        if draft_id:
            json_call(wm, "DELETE", f"{mail_base}/api/v1/mail/{draft_id}?permanent=1")
        if qs_id > 0:
            json_call(wm, "DELETE", f"{mail_base}/api/v1/quick-steps/{qs_id}")
        if sf_id:
            json_call(wm, "DELETE", f"{mail_base}/api/v1/search-folders/{sf_id}")
        json_call(wm, "PUT", f"{mail_base}/api/v1/categories", {"categories": orig_cats})


def run_admin_rbac_mcp_and_cli_checks(
    admin_base: str,
    sys_user: str,
    sys_pass: str,
    help_user: str,
    help_pass: str,
    dom_user: str,
    dom_pass: str,
    target_user: str,
    dom_target: str,
    ssh_host: str,
    insecure: bool,
    res: Results,
) -> None:
    sys_op, sys_csrf = admin_login(admin_base, sys_user, sys_pass, insecure)
    help_op, help_csrf = admin_login(admin_base, help_user, help_pass, insecure)
    dom_op, dom_csrf = admin_login(admin_base, dom_user, dom_pass, insecure)

    st, _, html_raw = http_req(sys_op, "GET", f"{admin_base}/admin/ui/users/{target_user}/outlook-sync")
    res.check("AdminUI_SystemAdmin_GET", st == 200 and b"user-outlook-sync-panel" in html_raw, f"status={st}")

    tag = uuid.uuid4().hex[:6]
    sf_id = 0
    qs_id = 0
    try:
        st, sf = admin_call(sys_op, admin_base, sys_csrf, "POST", f"/admin/users/{target_user}/search-folders", {"name": f"ADM-{tag}", "subject": "adm"})
        if st == 201 and isinstance(sf, dict):
            sf_id = int(sf.get("id") or 0)
        res.check("AdminREST_SystemAdmin_SF_Create", sf_id > 0, f"status={st} id={sf_id}")
        if sf_id > 0:
            st, _ = admin_call(sys_op, admin_base, sys_csrf, "PUT", f"/admin/users/{target_user}/search-folders/{sf_id}", {"name": f"ADM2-{tag}", "subject": "adm2"})
            res.check("AdminREST_SystemAdmin_SF_Update", st == 200, f"status={st}")

        st, qs = admin_call(
            sys_op, admin_base, sys_csrf, "POST", f"/admin/users/{target_user}/quick-steps",
            {"name": f"ADM-QS-{tag}", "ordinal": 1, "actions": [{"type": "mark_read"}]},
        )
        if st == 201 and isinstance(qs, dict):
            qs_id = int(qs.get("id") or 0)
        res.check("AdminREST_SystemAdmin_QS_Create", qs_id > 0, f"status={st} id={qs_id}")

        # Helpdesk read-only checks.
        for suffix in ("search-folders", "quick-steps", "categories"):
            hst, _ = admin_call(help_op, admin_base, help_csrf, "GET", f"/admin/users/{target_user}/{suffix}")
            res.check(f"AdminREST_Helpdesk_GET_{suffix}", hst == 200, f"status={hst}")
        hst, _ = admin_call(help_op, admin_base, help_csrf, "POST", f"/admin/users/{target_user}/search-folders", {"name": "Denied"})
        res.check("AdminREST_Helpdesk_POST_403", hst == 403, f"status={hst}")

        # DomainAdmin isolation checks.
        dst_own, _ = admin_call(dom_op, admin_base, dom_csrf, "GET", f"/admin/users/{dom_target}/search-folders")
        dst_for, _ = admin_call(dom_op, admin_base, dom_csrf, "GET", f"/admin/users/{target_user}/search-folders")
        res.check("AdminREST_DomainAdmin_Isolation", dst_own == 200 and dst_for == 403, f"own={dst_own} foreign={dst_for}")

        # MCP parity checks via temporary read-only token.
        run_mcp_parity_checks(sys_op, admin_base, sys_csrf, target_user, insecure, res)

        # SSH CLI parity checks.
        if ssh_host:
            for cmd in ("list-user-search-folders", "list-user-quick-steps", "list-user-categories"):
                proc = subprocess.run(
                    ["ssh", ssh_host, f"/opt/hermex/current/bin/hermex-admin -config /etc/hermex/config.json {cmd} {target_user}"],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                res.check(f"CLI_{cmd}", proc.returncode == 0, f"rc={proc.returncode} err={proc.stderr.strip()[:120]}")
    finally:
        if qs_id > 0:
            admin_call(sys_op, admin_base, sys_csrf, "DELETE", f"/admin/users/{target_user}/quick-steps/{qs_id}")
        if sf_id > 0:
            admin_call(sys_op, admin_base, sys_csrf, "DELETE", f"/admin/users/{target_user}/search-folders/{sf_id}")


def parse_mcp_sse_json(raw: bytes) -> dict[str, Any] | None:
    txt = raw.decode("utf-8", "replace").strip()
    if txt.startswith("{"):
        parsed = json.loads(txt)
        return parsed if isinstance(parsed, dict) else None
    for line in txt.splitlines():
        if line.startswith("data:"):
            piece = line[5:].strip()
            if piece.startswith("{"):
                parsed = json.loads(piece)
                return parsed if isinstance(parsed, dict) else None
    return None


def mcp_post(
    op: urllib.request.OpenerDirector,
    admin_base: str,
    token: str,
    payload: dict[str, Any],
    sid: str = "",
) -> tuple[int, dict[str, str], dict[str, Any] | None]:
    hdrs = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {token}",
    }
    if sid:
        hdrs["Mcp-Session-Id"] = sid
    st, rh, raw = http_req(op, "POST", f"{admin_base}/admin/mcp", body=json.dumps(payload).encode("utf-8"), headers=hdrs)
    return st, rh, parse_mcp_sse_json(raw)


def run_mcp_parity_checks(
    sys_op: urllib.request.OpenerDirector,
    admin_base: str,
    sys_csrf: str,
    target_user: str,
    insecure: bool,
    res: Results,
) -> None:
    st, data = admin_call(
        sys_op, admin_base, sys_csrf, "POST", "/admin/mcp-tokens",
        {"name": f"e2e-outlook-sync-{uuid.uuid4().hex[:6]}", "scope": "read_write", "expires_days": 1},
    )
    tok = str(data.get("token") or "") if isinstance(data, dict) else ""
    tok_id = int(((data.get("info") or {}).get("id") or data.get("id") or data.get("ID") or 0)) if isinstance(data, dict) else 0
    if st not in (200, 201) or not tok or tok_id <= 0:
        res.check("MCP_Token_Create", False, f"status={st}")
        return
    mcp_op = make_opener(insecure)
    try:
        ist, irh, idata = mcp_post(mcp_op, admin_base, tok, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}},
        })
        sid = irh.get("mcp-session-id", "")
        if ist != 200 or not isinstance(idata, dict) or idata.get("error"):
            res.check("MCP_Initialize", False, f"status={ist}")
            return
        mcp_post(mcp_op, admin_base, tok, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
        for idx, tool in enumerate(("list_user_search_folders", "list_user_quick_steps", "list_user_categories"), start=2):
            tst, _, tdata = mcp_post(mcp_op, admin_base, tok, {
                "jsonrpc": "2.0", "id": idx, "method": "tools/call",
                "params": {"name": tool, "arguments": {"email": target_user}},
            }, sid)
            ok = tst == 200 and isinstance(tdata, dict) and not tdata.get("error") and not (tdata.get("result") or {}).get("isError")
            res.check(f"MCP_{tool}", ok, f"status={tst}")
    finally:
        admin_call(sys_op, admin_base, sys_csrf, "DELETE", f"/admin/mcp-tokens/{tok_id}")


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mail-url", default="https://mail.hermesdns.com")
    ap.add_argument("--admin-url", default="https://admin.hermesdns.com")
    ap.add_argument("--user", default="alice@hermesdns.com")
    ap.add_argument("--password", required=True)
    ap.add_argument("--sys-user", default="postmaster@hermesdns.com")
    ap.add_argument("--sys-password", required=True)
    ap.add_argument("--help-user", default="bob@hermesdns.com")
    ap.add_argument("--help-password", required=True)
    ap.add_argument("--dom-user", default="admin@sanalofis.com.tr")
    ap.add_argument("--dom-password", required=True)
    ap.add_argument("--dom-target", default="elif@sanalofis.com.tr")
    ap.add_argument("--ssh-host", default="mail-hermesdns")
    ap.add_argument("--insecure", action="store_true")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    res = Results()
    run_webmail_and_ews_checks(args.mail_url.rstrip("/"), args.user, args.password, args.insecure, res)
    run_admin_rbac_mcp_and_cli_checks(
        args.admin_url.rstrip("/"),
        args.sys_user, args.sys_password,
        args.help_user, args.help_password,
        args.dom_user, args.dom_password,
        args.user, args.dom_target,
        args.ssh_host, args.insecure, res,
    )
    print(f"Summary: {res.passed} passed, {res.failed} failed")
    return 0 if res.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
