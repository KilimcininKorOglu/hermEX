#!/usr/bin/env python3
"""Live E2E verification for hermEX migration, archive export/import, and bulk CSV tools."""

from __future__ import annotations

import argparse
import base64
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
class E2EConfig:
    base_url: str
    user: str
    password: str
    admin_url: str
    admin_user: str
    admin_password: str
    opener: urllib.request.OpenerDirector
    cj: http.cookiejar.CookieJar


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
        urllib.request.HTTPRedirectHandler(),
        urllib.request.HTTPCookieProcessor(cj),
    )
    return opener, cj


def http_req(
    opener: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data, method=method)
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def http_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    return http_req(opener, url, method=method, data=body, headers=hdrs)


def build_multipart(
    field_name: str,
    filename: str,
    file_bytes: bytes,
    fields: dict[str, str],
) -> tuple[bytes, str]:
    boundary = "----hermexE2E" + uuid.uuid4().hex[:12]
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8"))
    chunks.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def verify_webmail_archives(cfg: E2EConfig) -> None:
    st_unauth, _, _ = http_req(cfg.opener, f"{cfg.base_url}/api/v1/mail/export-archive?format=mbox")
    record("Webmail_archive_unauth_401", st_unauth == 401, f"status={st_unauth}")

    st_login, _, _ = http_json(
        cfg.opener,
        f"{cfg.base_url}/api/v1/auth/login",
        method="POST",
        payload={"email": cfg.user, "password": cfg.password},
    )
    record("Webmail_archive_login", st_login == 200, f"status={st_login}")
    csrf = next((c.value for c in cfg.cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}

    st_mbox, _, mbox_bytes = http_req(cfg.opener, f"{cfg.base_url}/api/v1/mail/export-archive?format=mbox", headers=hdrs)
    st_pst, _, pst_bytes = http_req(cfg.opener, f"{cfg.base_url}/api/v1/mail/export-archive?format=pst", headers=hdrs)
    st_shared, _, _ = http_req(cfg.opener, f"{cfg.base_url}/api/v1/mail/export-archive?format=mbox&owner=bob@example.com", headers=hdrs)
    record("Webmail_archive_export_mbox", st_mbox == 200 and len(mbox_bytes) >= 0, f"status={st_mbox} bytes={len(mbox_bytes)}")
    record("Webmail_archive_export_pst", st_pst == 200 and pst_bytes[:4] == b"!BDN", f"status={st_pst} bytes={len(pst_bytes)}")
    record("Webmail_archive_shared_refused", st_shared == 403, f"status={st_shared}")

    dry_verify_webmail_import(cfg, hdrs, mbox_bytes, pst_bytes)
    http_json(cfg.opener, f"{cfg.base_url}/api/v1/auth/logout", method="POST", payload={}, headers=hdrs)


def dry_verify_webmail_import(cfg: E2EConfig, hdrs: dict[str, str], mbox_bytes: bytes, pst_bytes: bytes) -> None:
    mbox_sample = mbox_bytes if mbox_bytes else b"From sample@hermesdns.com Mon Jan 1 00:00:00 2024\r\nSubject: sample\r\n\r\nhi\r\n"
    for fmt, fname, payload in [("mbox", "sample.mbox", mbox_sample), ("pst", "sample.pst", pst_bytes)]:
        body, ctype = build_multipart("file", fname, payload, {"format": fmt, "dry_run": "1"})
        req_hdrs = dict(hdrs)
        req_hdrs["Content-Type"] = ctype
        st, _, raw = http_req(cfg.opener, f"{cfg.base_url}/api/v1/mail/import-archive", method="POST", data=body, headers=req_hdrs)
        parsed = json.loads(raw) if st == 200 else {}
        ok = st == 200 and parsed.get("dry_run") is True and parsed.get("format") == fmt
        record(f"Webmail_archive_dry_import_{fmt}", ok, f"status={st}")


def mcp_call(cfg: E2EConfig, token: str, payload: dict, sid: str = "") -> tuple[int, dict[str, str], dict | None]:
    hdrs = {"Accept": "application/json, text/event-stream", "Authorization": f"Bearer {token}"}
    if sid:
        hdrs["Mcp-Session-Id"] = sid
    st, resp_hdrs, body = http_json(cfg.opener, f"{cfg.admin_url}/admin/mcp", method="POST", payload=payload, headers=hdrs)
    return st, resp_hdrs, parse_mcp_body(body)


def parse_mcp_body(body: bytes) -> dict | None:
    txt = body.decode("utf-8", errors="replace").strip()
    if txt.startswith("{"):
        return json.loads(txt)
    for line in txt.splitlines():
        if line.startswith("data:"):
            raw = line[5:].strip()
            if raw.startswith("{"):
                return json.loads(raw)
    return None


def mcp_tool_call(cfg: E2EConfig, token: str, sid: str, cid: int, name: str, args: dict | None = None) -> tuple[bool, dict | list]:
    payload = {"jsonrpc": "2.0", "id": cid, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}
    st, _, data = mcp_call(cfg, token, payload, sid)
    if st != 200 or not isinstance(data, dict) or data.get("error"):
        return False, {}
    res = data.get("result") or {}
    if res.get("isError"):
        return False, {}
    content = res.get("content") or []
    txt = str(content[0].get("text", "")).strip() if content else ""
    if txt.startswith(("{", "[")):
        return True, json.loads(txt)
    return True, {"text": txt}


def init_mcp_session(cfg: E2EConfig, hdrs: dict[str, str]) -> tuple[str, int, str, bool]:
    st, _, raw = http_json(
        cfg.opener,
        f"{cfg.admin_url}/admin/mcp-tokens",
        method="POST",
        payload={"name": f"e2e-mig-{uuid.uuid4().hex[:6]}", "scope": "read_write", "expires_days": 1},
        headers=hdrs,
    )
    data = json.loads(raw) if st in (200, 201) else {}
    tok = str(data.get("token") or "")
    tok_id = int(data.get("info", {}).get("id") or 0)
    if not tok or tok_id <= 0:
        record("Admin_create_mig_mcp_token", False, f"status={st}")
        return "", 0, "", False
    st_init, resp_h, init_data = mcp_call(
        cfg,
        tok,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e-mig", "version": "1.0"}},
        },
    )
    sid = resp_h.get("mcp-session-id", "")
    init_ok = st_init == 200 and isinstance(init_data, dict) and "result" in init_data
    if init_ok:
        mcp_call(cfg, tok, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
    record("Admin_create_mig_mcp_token", init_ok, f"id={tok_id} status={st_init}")
    return tok, tok_id, sid, init_ok


def exercise_admin_mcp_migration(cfg: E2EConfig, tok: str, sid: str) -> None:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "hermesdns.com"
    temp_user = f"e2emig_{uuid.uuid4().hex[:8]}@{domain}"
    temp_alias = f"e2emig_al_{uuid.uuid4().hex[:8]}@{domain}"

    ok_sys, sys_obj = mcp_tool_call(cfg, tok, sid, 10, "show_system_settings")
    mig_cfg = sys_obj.get("migration_settings", {}) if isinstance(sys_obj, dict) else {}
    orig_val = mig_cfg.get("value", {}) if isinstance(mig_cfg, dict) else {}
    orig_bytes = int(orig_val.get("MaxUploadBytes") or 536870912)
    record("MCP_system_settings_migration", ok_sys and "migration_settings" in (sys_obj if isinstance(sys_obj, dict) else {}), "")

    try:
        mcp_tool_call(cfg, tok, sid, 11, "set_migration_settings", {"settings": {"max_upload_bytes": orig_bytes}})
        run_bulk_and_archive_mcp(cfg, tok, sid, temp_user, temp_alias)
        run_imap_job_lifecycle_mcp(cfg, tok, sid, temp_user)
    finally:
        mcp_tool_call(cfg, tok, sid, 90, "delete_alias", {"alias": temp_alias})
        mcp_tool_call(cfg, tok, sid, 91, "delete_user", {"email": temp_user, "delete_files": True})
        mcp_tool_call(cfg, tok, sid, 92, "set_migration_settings", {"settings": {"max_upload_bytes": orig_bytes}})


def run_bulk_and_archive_mcp(cfg: E2EConfig, tok: str, sid: str, temp_user: str, temp_alias: str) -> None:
    run_bulk_csv_mcp(cfg, tok, sid, temp_user, temp_alias)
    run_archive_roundtrip_mcp(cfg, tok, sid, temp_user)


def run_bulk_csv_mcp(cfg: E2EConfig, tok: str, sid: str, temp_user: str, temp_alias: str) -> None:
    csv_users = f"email,password,display_name,quota_mb\n{temp_user},E2eStrong!1234,E2E Temp,128\n"
    ok_dry, dry_res = mcp_tool_call(cfg, tok, sid, 20, "bulk_create_users", {"csv": csv_users, "dry_run": True})
    ok_live, live_res = mcp_tool_call(cfg, tok, sid, 21, "bulk_create_users", {"csv": csv_users, "dry_run": False})
    created_u = isinstance(live_res, dict) and live_res.get("created") == 1
    record("MCP_bulk_create_users", ok_dry and ok_live and created_u, f"dry={dry_res}")

    csv_alias = f"alias,main\n{temp_alias},{temp_user}\n"
    ok_al, al_res = mcp_tool_call(cfg, tok, sid, 22, "bulk_create_aliases", {"csv": csv_alias, "dry_run": False})
    created_a = isinstance(al_res, dict) and al_res.get("created") == 1
    record("MCP_bulk_create_aliases", ok_al and created_a, f"res={al_res}")


def run_archive_roundtrip_mcp(cfg: E2EConfig, tok: str, sid: str, temp_user: str) -> None:
    ok_em, em = mcp_tool_call(cfg, tok, sid, 23, "export_mbox", {"email": cfg.user})
    ok_ep, ep = mcp_tool_call(cfg, tok, sid, 24, "export_pst", {"email": cfg.user})
    em_b64 = str(em.get("data_base64") or "") if isinstance(em, dict) else ""
    ep_b64 = str(ep.get("data_base64") or "") if isinstance(ep, dict) else ""
    pst_head = base64.b64decode(ep_b64)[:4] if ep_b64 else b""
    record("MCP_export_mbox_pst", ok_em and ok_ep and pst_head == b"!BDN", f"pst_bytes={len(ep_b64)}")

    mbox_payload = em_b64 or base64.b64encode(b"From a@hermesdns.com Mon Jan 1 00:00:00 2024\r\nSubject: e2e\r\n\r\nhi\r\n").decode("ascii")
    ok_im, _ = mcp_tool_call(cfg, tok, sid, 25, "import_mbox", {"email": temp_user, "data_base64": mbox_payload, "dry_run": False})
    ok_ip, _ = mcp_tool_call(cfg, tok, sid, 26, "import_pst", {"email": temp_user, "data_base64": ep_b64, "dry_run": False, "skip_dedup": True})
    record("MCP_import_mbox_pst", ok_im and ok_ip, f"mbox={ok_im} pst={ok_ip}")


def run_imap_job_lifecycle_mcp(cfg: E2EConfig, tok: str, sid: str, temp_user: str) -> None:
    ok_s, job = mcp_tool_call(
        cfg,
        tok,
        sid,
        30,
        "start_imap_migration",
        {"email": temp_user, "host": "127.0.0.1", "port": 1993, "tls": "ssl", "username": "u", "password": "secret-password", "dry_run": True},
    )
    job_id = int(job.get("ID") or job.get("id") or 0) if isinstance(job, dict) else 0
    ok_l, lst = mcp_tool_call(cfg, tok, sid, 31, "list_migrations", {"limit": 10})
    ok_sh, _ = mcp_tool_call(cfg, tok, sid, 32, "show_migration", {"id": job_id}) if job_id > 0 else (False, {})
    ok_c, _ = mcp_tool_call(cfg, tok, sid, 33, "cancel_migration", {"id": job_id}) if job_id > 0 else (False, {})
    ok_r, _ = mcp_tool_call(cfg, tok, sid, 34, "resume_migration", {"id": job_id, "password": "secret-password-2"}) if job_id > 0 else (False, {})
    if job_id > 0:
        mcp_tool_call(cfg, tok, sid, 35, "cancel_migration", {"id": job_id})
    record("MCP_imap_migration_lifecycle", ok_s and ok_l and ok_sh and ok_c and ok_r and isinstance(lst, list), f"job_id={job_id}")


def verify_admin_migrations(cfg: E2EConfig) -> None:
    st_l, _, _ = http_json(cfg.opener, f"{cfg.admin_url}/admin/login", method="POST", payload={"login": cfg.admin_user, "password": cfg.admin_password})
    if st_l != 200:
        record("Admin_migration_login", False, f"status={st_l}")
        return
    csrf = next((c.value for c in cfg.cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    tok, tok_id, sid, init_ok = init_mcp_session(cfg, hdrs)
    try:
        if tok and init_ok:
            exercise_admin_mcp_migration(cfg, tok, sid)
    finally:
        if tok_id > 0:
            http_json(cfg.opener, f"{cfg.admin_url}/admin/mcp-tokens/{tok_id}", method="DELETE", headers=hdrs)
        http_json(cfg.opener, f"{cfg.admin_url}/admin/logout", method="POST", payload={}, headers=hdrs)


def run_tests(args: argparse.Namespace) -> int:
    opener, cj = build_opener(args.insecure)
    cfg = E2EConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        admin_url=args.admin_url.rstrip("/"),
        admin_user=args.admin_user,
        admin_password=args.admin_password,
        opener=opener,
        cj=cj,
    )
    verify_webmail_archives(cfg)
    if cfg.admin_url and cfg.admin_user and cfg.admin_password:
        verify_admin_migrations(cfg)
    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E suite for migration and bulk tools")
    parser.add_argument("--base-url", required=True, help="Webmail HTTPS URL")
    parser.add_argument("--user", required=True, help="Webmail user email")
    parser.add_argument("--password", required=True, help="Webmail user password")
    parser.add_argument("--admin-url", default="", help="Admin HTTPS URL (optional)")
    parser.add_argument("--admin-user", default="", help="Admin user email")
    parser.add_argument("--admin-password", default="", help="Admin password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verify")
    return run_tests(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
