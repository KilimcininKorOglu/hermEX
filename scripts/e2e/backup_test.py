#!/usr/bin/env python3
"""Live E2E suite for scheduled/off-site backup targets, policies, runs, verification, UI, metrics, and MCP."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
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
class TempBackupState:
    target_id: int = 0
    policy_id: int = 0
    mcp_token_id: int = 0
    recovery_folder: str = ""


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
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> HTTPResp:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def admin_login(opener: urllib.request.OpenerDirector, cj: http.cookiejar.CookieJar, admin_url: str, user: str, password: str) -> str:
    payload = json.dumps({"login": user, "password": password}).encode()
    resp = http_req(opener, "POST", admin_url + "/admin/login", payload, {"Content-Type": "application/json"})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")
    for ck in cj:
        if ck.name == "hermex_admin_csrf":
            return ck.value
    raise RuntimeError("missing hermex_admin_csrf cookie after admin login")


def admin_api(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    method: str,
    path: str,
    body_obj: object | None = None,
    timeout: int = 30,
) -> HTTPResp:
    hdrs = {"X-CSRF-Token": csrf}
    data: bytes | None = None
    if body_obj is not None:
        hdrs["Content-Type"] = "application/json"
        data = json.dumps(body_obj).encode()
    return http_req(opener, method, admin_url + path, data, hdrs, timeout=timeout)


def mcp_call(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    token: str,
    method: str,
    params: dict[str, object],
) -> dict[str, object]:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    resp = http_req(
        opener,
        "POST",
        admin_url + "/admin/mcp",
        body,
        {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    if resp.status != 200:
        raise RuntimeError(f"MCP {method} HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")
    raw = resp.body.decode("utf-8", "replace").strip()
    if raw.startswith("event:") or "\ndata:" in raw:
        for line in raw.splitlines():
            if line.startswith("data:"):
                raw = line[len("data:") :].strip()
                break
    return json.loads(raw)


def check_unauth_rbac(opener: urllib.request.OpenerDirector, admin_url: str) -> None:
    r1 = http_req(opener, "GET", admin_url + "/admin/backups/targets")
    record("unauth backup API rejected", r1.status == 401, f"status={r1.status}")


def check_ssrf_and_redaction(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    state: TempBackupState,
    suffix: str,
) -> None:
    r_ssrf = admin_api(opener, admin_url, csrf, "POST", "/admin/backups/targets", {
        "name": f"e2e-ssrf-{suffix}",
        "kind": "s3",
        "s3_endpoint": "http://127.0.0.1:9000",
        "s3_bucket": "bucket",
        "s3_access_key": "ak",
        "s3_secret_key": "sk",
        "allow_internal": False,
    })
    record("backup target SSRF blocked when allow_internal=false", r_ssrf.status == 400, f"status={r_ssrf.status}")

    secret_pass = "e2e-aes256-gcm-pass-" + suffix
    local_dir = f"/var/lib/hermex/backup/e2e-{suffix}"
    r_create = admin_api(opener, admin_url, csrf, "POST", "/admin/backups/targets", {
        "name": f"e2e-local-{suffix}",
        "kind": "local",
        "local_path": local_dir,
        "encrypt_enabled": True,
        "encrypt_passphrase": secret_pass,
        "enabled": True,
    })
    created = json.loads(r_create.body.decode()) if r_create.status == 201 else {}
    state.target_id = int(created.get("id", 0))
    leaked = secret_pass in r_create.body.decode("utf-8", "replace")
    record(
        "create encrypted backup target with passphrase redaction",
        r_create.status == 201 and state.target_id > 0 and not leaked and bool(created.get("encrypt_passphrase_set")),
        f"id={state.target_id} status={r_create.status}",
    )

    r_test = admin_api(opener, admin_url, csrf, "POST", f"/admin/backups/targets/{state.target_id}/test")
    record("test local backup target connectivity", r_test.status == 200 and b'"ok":true' in r_test.body, f"status={r_test.status}")


def check_policy_run_verify_and_metrics(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    state: TempBackupState,
    suffix: str,
    scope: str,
) -> tuple[int, str]:
    r_pol = admin_api(opener, admin_url, csrf, "POST", "/admin/backups/policies", {
        "name": f"e2e-full-{suffix}",
        "target_id": state.target_id,
        "scope": scope,
        "include_logs": False,
        "compression": "zstd",
        "schedule_preset": "daily",
        "timezone": "Europe/Istanbul",
        "retention_mode": "gfs",
        "gfs_daily": 7,
        "gfs_weekly": 4,
        "gfs_monthly": 6,
        "drill_mode": "after_backup",
        "enabled": True,
    })
    pol = json.loads(r_pol.body.decode()) if r_pol.status == 201 else {}
    state.policy_id = int(pol.get("id", 0))
    record("create scheduled GFS backup policy with after_backup drill", r_pol.status == 201 and state.policy_id > 0 and pol.get("drill_mode") == "after_backup", f"id={state.policy_id} scope={scope}")

    r_run = admin_api(opener, admin_url, csrf, "POST", f"/admin/backups/policies/{state.policy_id}/run", timeout=120)
    run_obj = json.loads(r_run.body.decode()) if r_run.status == 200 else {}
    run_id = int(run_obj.get("id", 0))
    obj_key = str(run_obj.get("object_key", ""))
    record(f"run encrypted Zstd {scope} backup immediately", r_run.status == 200 and run_obj.get("status") == "succeeded" and obj_key.endswith(".tar.zst.enc"), f"run_id={run_id} key={obj_key}")

    r_drills = admin_api(opener, admin_url, csrf, "GET", f"/admin/backups/drills?run_id={run_id}")
    drills = json.loads(r_drills.body.decode()) if r_drills.status == 200 else []
    auto_ok = len(drills) >= 1 and drills[0].get("status") == "passed" and int(drills[0].get("db_tables_verified", 0)) > 0
    if scope == "full":
        auto_ok = auto_ok and int(drills[0].get("mailboxes_passed", 0)) > 0
    record("after_backup automatic restore drill passed", auto_ok, f"count={len(drills)} tables={drills[0].get('db_tables_verified', 0) if drills else 0} mailboxes={drills[0].get('mailboxes_passed', 0) if drills else 0}")

    r_mdrill = admin_api(opener, admin_url, csrf, "POST", f"/admin/backups/runs/{run_id}/drill", timeout=120)
    mdr = json.loads(r_mdrill.body.decode()) if r_mdrill.status == 200 else {}
    record("manual isolated restore drill passed", r_mdrill.status == 200 and mdr.get("status") == "passed", f"drill_id={mdr.get('id', 0)}")

    r_ver = admin_api(opener, admin_url, csrf, "POST", f"/admin/backups/runs/{run_id}/verify", timeout=90)
    record("verify remote backup SHA-256 and AEAD chunks", r_ver.status == 200 and b'"ok":true' in r_ver.body, f"status={r_ver.status}")

    r_objs = admin_api(opener, admin_url, csrf, "GET", f"/admin/backups/targets/{state.target_id}/objects")
    objs = json.loads(r_objs.body.decode()) if r_objs.status == 200 else []
    record("list remote objects and manifest", r_objs.status == 200 and any(o.get("key") == obj_key for o in objs) and any(o.get("key") == obj_key + ".manifest.json" for o in objs), f"count={len(objs)}")

    r_metrics = admin_api(opener, admin_url, csrf, "GET", "/admin/metrics")
    m_txt = r_metrics.body.decode("utf-8", "replace")
    has_gauges = "hermex_backup_last_success_timestamp_seconds" in m_txt and "hermex_backup_drill_last_status" in m_txt
    record("Prometheus /admin/metrics exposes backup and drill gauges", r_metrics.status == 200 and has_gauges, f"status={r_metrics.status}")
    return run_id, obj_key


def check_item_level_restore(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    state: TempBackupState,
    run_id: int,
    mailbox_user: str,
    suffix: str,
) -> None:
    if not mailbox_user:
        return
    r_mbs = admin_api(opener, admin_url, csrf, "GET", f"/admin/backups/runs/{run_id}/mailboxes", timeout=120)
    mbs = json.loads(r_mbs.body.decode()) if r_mbs.status == 200 else []
    has_mb = any(str(m.get("email", "")).lower() == mailbox_user.lower() for m in mbs)
    record("list mailboxes inside full backup run", r_mbs.status == 200 and has_mb, f"count={len(mbs)} target={mailbox_user}")
    if not has_mb:
        return

    q = urllib.parse.urlencode({"mailbox": mailbox_user, "limit": "20"})
    r_br = admin_api(opener, admin_url, csrf, "GET", f"/admin/backups/runs/{run_id}/browse?{q}", timeout=120)
    br = json.loads(r_br.body.decode()) if r_br.status == 200 else {}
    items = br.get("items") or []
    record("browse mailbox items inside backup run", r_br.status == 200 and len(items) > 0, f"items={len(items)}")
    if not items:
        return

    chosen_id = int(items[0]["message_id"])
    folder_name = f"e2e-restore-{suffix}"
    state.recovery_folder = folder_name
    payload = {
        "source_mailbox": mailbox_user,
        "target_mailbox": mailbox_user,
        "mode": "items",
        "message_ids": [chosen_id],
        "destination_mode": "recovery_folder",
        "destination_folder": folder_name,
        "skip_duplicates": True,
    }
    r_rst1 = admin_api(opener, admin_url, csrf, "POST", f"/admin/backups/runs/{run_id}/restore-items", payload, timeout=120)
    rec1 = json.loads(r_rst1.body.decode()) if r_rst1.status == 200 else {}
    record("restore selected item into recovery folder", r_rst1.status == 200 and int(rec1.get("restored_count", 0)) == 1, f"status={r_rst1.status} restored={rec1.get('restored_count', 0)}")

    r_rst2 = admin_api(opener, admin_url, csrf, "POST", f"/admin/backups/runs/{run_id}/restore-items", payload, timeout=120)
    rec2 = json.loads(r_rst2.body.decode()) if r_rst2.status == 200 else {}
    record("skip_duplicates prevents duplicate restore", r_rst2.status == 200 and int(rec2.get("restored_count", 0)) == 0 and int(rec2.get("skipped_count", 0)) == 1, f"restored={rec2.get('restored_count', 0)} skipped={rec2.get('skipped_count', 0)}")


def cleanup_recovery_folder_webmail(webmail_url: str, user: str, password: str, folder_name: str, insecure: bool) -> None:
    if not webmail_url or not user or not password or not folder_name:
        return
    wm_url = webmail_url.rstrip("/")
    op, cj = build_opener(insecure)
    login_body = json.dumps({"email": user, "password": password}).encode()
    r_login = http_req(op, "POST", wm_url + "/api/v1/auth/login", login_body, {"Content-Type": "application/json"})
    if r_login.status != 200:
        print(f"[WARN] webmail cleanup login failed: HTTP {r_login.status}")
        return
    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    r_folders = http_req(op, "GET", wm_url + "/api/v1/folders", headers=hdrs)
    if r_folders.status != 200:
        print(f"[WARN] webmail cleanup folder list failed: HTTP {r_folders.status}")
        return
    folders = json.loads(r_folders.body.decode())
    items = folders if isinstance(folders, list) else (folders.get("folders") or [])
    for fld in items:
        name = str(fld.get("name") or fld.get("displayName") or "")
        fid = str(fld.get("id") or "")
        if name == folder_name and fid:
            r_del = http_req(op, "DELETE", f"{wm_url}/api/v1/folders/{urllib.parse.quote(fid, safe='')}", headers=hdrs)
            if r_del.status not in (200, 204):
                print(f"[WARN] webmail cleanup delete folder {fid} failed: HTTP {r_del.status}")
            break


def check_auditor_rbac(args: argparse.Namespace, admin_url: str) -> None:
    if not args.auditor_user or not args.auditor_password:
        return
    ro_op, ro_cj = build_opener(args.insecure)
    ro_csrf = admin_login(ro_op, ro_cj, admin_url, args.auditor_user, args.auditor_password)
    r_get = admin_api(ro_op, admin_url, ro_csrf, "GET", "/admin/backups/drills")
    r_post = admin_api(ro_op, admin_url, ro_csrf, "POST", "/admin/backups/runs/1/drill")
    r_rest = admin_api(ro_op, admin_url, ro_csrf, "POST", "/admin/backups/runs/1/restore-items", {"source_mailbox": "alice@example.com", "mode": "items", "message_ids": [1]})
    record("auditor RO can read drills but cannot run drills or restores", r_get.status == 200 and r_post.status == 403 and r_rest.status == 403, f"get={r_get.status} drill={r_post.status} restore={r_rest.status}")


def check_ui_and_mcp(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    state: TempBackupState,
    run_id: int,
    obj_key: str,
    suffix: str,
) -> None:
    r_ui = http_req(opener, "GET", admin_url + "/admin/ui/backups")
    ui_html = r_ui.body.decode("utf-8", "replace")
    has_ui = f"e2e-local-{suffix}" in ui_html and f"e2e-full-{suffix}" in ui_html and "/admin/ui/backups/explore" in ui_html
    record("Admin UI /admin/ui/backups renders targets, policies, drills, and explorer", r_ui.status == 200 and has_ui, f"status={r_ui.status}")

    r_bad_rest = admin_api(opener, admin_url, csrf, "POST", f"/admin/backups/runs/{run_id}/restore-items", {"source_mailbox": "alice@example.com", "mode": "items"})
    record("restore-items rejects missing message_ids", r_bad_rest.status == 400, f"status={r_bad_rest.status}")

    r_rest_hist = admin_api(opener, admin_url, csrf, "GET", "/admin/backups/restores")
    record("list item-level restore history", r_rest_hist.status == 200, f"status={r_rest_hist.status}")

    r_tok = admin_api(opener, admin_url, csrf, "POST", "/admin/mcp-tokens", {"name": f"e2e-bak-mcp-{suffix}", "scope": "read_write", "expires_days": 1})
    if r_tok.status not in (200, 201):
        record("MCP exposes backup tools", False, f"token create HTTP {r_tok.status}")
        return
    tok_obj = json.loads(r_tok.body.decode())
    raw_tok = str(tok_obj.get("token", ""))
    info = tok_obj.get("info")
    if isinstance(info, dict):
        state.mcp_token_id = int(info.get("id", 0))
    else:
        state.mcp_token_id = int(tok_obj.get("id", 0))
    mcp_call(opener, admin_url, raw_tok, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e-backup", "version": "1.0"}})
    tools_resp = mcp_call(opener, admin_url, raw_tok, "tools/list", {})
    names = {t["name"] for t in tools_resp.get("result", {}).get("tools", [])}
    want = {
        "list_backup_targets", "create_backup_target", "list_backup_policies",
        "run_backup_policy", "verify_backup_run", "list_backup_drills",
        "show_backup_drill", "run_backup_drill", "list_backup_run_mailboxes",
        "browse_backup_run", "restore_backup_items", "list_backup_item_restores",
    }
    record("MCP exposes backup, drill, and item-restore tools", want.issubset(names), f"missing={sorted(want - names)}")

    if obj_key:
        r_del_obj = mcp_call(opener, admin_url, raw_tok, "tools/call", {
            "name": "delete_backup_object",
            "arguments": {"id": state.target_id, "key": obj_key},
        })
        is_err = bool(r_del_obj.get("result", {}).get("isError"))
        mcp_call(opener, admin_url, raw_tok, "tools/call", {
            "name": "delete_backup_object",
            "arguments": {"id": state.target_id, "key": obj_key + ".manifest.json"},
        })
        record("MCP delete_backup_object cleans uploaded archive", not is_err, f"isError={is_err}")


def cleanup(opener: urllib.request.OpenerDirector, admin_url: str, csrf: str, state: TempBackupState) -> None:
    if state.mcp_token_id:
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/mcp-tokens/{state.mcp_token_id}")
    if state.policy_id:
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/backups/policies/{state.policy_id}")
    if state.target_id:
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/backups/targets/{state.target_id}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E verification for scheduled and off-site backups")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--auditor-user", default="")
    parser.add_argument("--auditor-password", default="")
    parser.add_argument("--webmail-url", default="")
    parser.add_argument("--mailbox-user", default="")
    parser.add_argument("--mailbox-password", default="")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    opener, cj = build_opener(args.insecure)
    state = TempBackupState()
    suffix = secrets.token_hex(4)
    scope = "full" if args.mailbox_user else "db"

    check_unauth_rbac(opener, admin_url)
    check_auditor_rbac(args, admin_url)
    csrf = admin_login(opener, cj, admin_url, args.admin_user, args.admin_password)
    try:
        check_ssrf_and_redaction(opener, admin_url, csrf, state, suffix)
        run_id, obj_key = check_policy_run_verify_and_metrics(opener, admin_url, csrf, state, suffix, scope)
        check_item_level_restore(opener, admin_url, csrf, state, run_id, args.mailbox_user, suffix)
        check_ui_and_mcp(opener, admin_url, csrf, state, run_id, obj_key, suffix)
    finally:
        cleanup_recovery_folder_webmail(args.webmail_url, args.mailbox_user, args.mailbox_password, state.recovery_folder, args.insecure)
        cleanup(opener, admin_url, csrf, state)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nBACKUP E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
