#!/usr/bin/env python3
"""Live E2E suite for Scheduled DKIM Key Rotation (defaults, policy, staging, DNS pending checks, RBAC, and MCP parity)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import http.cookiejar
import json
import secrets
import ssl
import sys
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass
class CleanupState:
    orig_defaults: dict[str, object] | None = None
    defaults_modified: bool = False
    domain_id: int = 0
    domain_policy_modified: bool = False
    staged_selectors: list[str] = field(default_factory=list)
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
        raise RuntimeError(f"admin login failed for {user}: status={resp.status}")
    for cookie in cj:
        if cookie.name == "hermex_admin_csrf":
            return opener, cookie.value
    raise RuntimeError("missing hermex_admin_csrf cookie")


def admin_call(
    opener: urllib.request.OpenerDirector,
    csrf: str,
    method: str,
    url: str,
    data_obj: object | None = None,
) -> HTTPResp:
    return http_req(opener, method, url, data_obj=data_obj, headers={"X-CSRF-Token": csrf})


def parse_mcp_body(raw: bytes) -> dict[str, object]:
    text = raw.decode("utf-8", errors="replace").strip()
    if text.startswith("event:") or "\ndata:" in text:
        for line in text.splitlines():
            if line.startswith("data:"):
                text = line[5:].strip()
    return json.loads(text)


def mcp_call(opener: urllib.request.OpenerDirector, mcp_url: str, hdrs: dict[str, str], tool: str, args: dict[str, object]) -> dict[str, object]:
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    resp = http_req(opener, "POST", mcp_url, data_obj=payload, headers=hdrs)
    if resp.status != 200:
        raise RuntimeError(f"MCP {tool} HTTP {resp.status}: {resp.body[:200]!r}")
    return parse_mcp_body(resp.body)


def mcp_ok(res: dict[str, object]) -> bool:
    if "error" in res:
        return False
    inner = res.get("result")
    if isinstance(inner, dict) and inner.get("isError"):
        return False
    return isinstance(inner, dict)


def verify_global_defaults(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, cleanup: CleanupState) -> None:
    get_r = admin_call(opener, csrf, "GET", admin_url + "/admin/dkim/rotation-defaults")
    if get_r.status != 200:
        record("get_dkim_rotation_defaults", False, f"status={get_r.status}")
        return
    defs = json.loads(get_r.body)
    cleanup.orig_defaults = defs
    has_keys = "interval_days" in defs and "grace_period_days" in defs and "revoke_mode" in defs
    record("get_dkim_rotation_defaults", has_keys, f"interval={defs.get('interval_days')} grace={defs.get('grace_period_days')}")

    bad_r = admin_call(opener, csrf, "PUT", admin_url + "/admin/dkim/rotation-defaults", {"interval_days": 2})
    record("reject_short_dkim_interval", bad_r.status == 400, f"status={bad_r.status}")

    upd_r = admin_call(opener, csrf, "PUT", admin_url + "/admin/dkim/rotation-defaults", {"grace_period_days": 15})
    if upd_r.status == 200:
        cleanup.defaults_modified = True
    upd_json = json.loads(upd_r.body) if upd_r.status == 200 else {}
    record("update_dkim_rotation_defaults", upd_r.status == 200 and upd_json.get("grace_period_days") == 15, f"status={upd_r.status}")


def find_domain_ids(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str) -> tuple[int, str, int]:
    doms_resp = admin_call(opener, csrf, "GET", admin_url + "/admin/domains")
    if doms_resp.status != 200:
        return 0, "", 0
    doms = json.loads(doms_resp.body)
    target = next((d for d in doms if d.get("Name") == "sanalofis.com.tr"), None) or (doms[0] if doms else None)
    other = next((d for d in doms if d.get("Name") == "hermesdns.com"), None)
    if not target:
        return 0, "", 0
    return int(target["ID"]), str(target["Name"]), int(other["ID"]) if other else 0


def verify_domain_stage_and_dns(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, cleanup: CleanupState) -> tuple[str, str]:
    dom_id, dom_name, other_id = find_domain_ids(opener, csrf, admin_url)
    if dom_id <= 0:
        record("find_target_domain", False, "no domains found")
        return "", ""
    cleanup.domain_id = dom_id

    pol_resp = admin_call(
        opener,
        csrf,
        "PUT",
        f"{admin_url}/admin/domains/{dom_id}/dkim/rotation",
        {
            "enabled": True,
            "interval_days": 90,
            "grace_period_days": 14,
            "key_type": "ed25519",
            "selector_prefix": "e2erot",
            "auto_publish_dns": False,
        },
    )
    cleanup.domain_policy_modified = pol_resp.status == 200
    record("set_domain_dkim_rotation", pol_resp.status == 200, f"domain={dom_name} status={pol_resp.status}")

    rot_resp = admin_call(opener, csrf, "POST", f"{admin_url}/admin/domains/{dom_id}/dkim/rotate", {})
    rot_txt = rot_resp.body.decode("utf-8", errors="replace")
    rot_json = json.loads(rot_txt) if rot_resp.status == 200 else {}
    staged_sel = str(rot_json.get("staged_selector", ""))
    if staged_sel:
        cleanup.staged_selectors.append(staged_sel)
    no_priv_leak = "PRIVATE KEY" not in rot_txt and "private_key" not in rot_txt
    record("stage_dkim_selector", rot_resp.status == 200 and staged_sel.startswith("e2erot-") and no_priv_leak, f"staged={staged_sel}")

    chk_resp = admin_call(opener, csrf, "POST", f"{admin_url}/admin/domains/{dom_id}/dkim/rotate?check_only=true", {})
    chk_json = json.loads(chk_resp.body) if chk_resp.status == 200 else {}
    not_promoted = chk_resp.status == 200 and not chk_json.get("promoted_selector") and chk_json.get("awaiting_dns_selector") == staged_sel
    record("no_early_promote_without_dns", not_promoted, f"awaiting={chk_json.get('awaiting_dns_selector')}")

    ui_resp = admin_call(opener, csrf, "GET", f"{admin_url}/admin/ui/domains/{dom_id}")
    ui_txt = ui_resp.body.decode("utf-8", errors="replace")
    has_ui = ui_resp.status == 200 and staged_sel in ui_txt and "DKIM (Pending)" in ui_txt
    record("ui_prescribes_pending_dkim", has_ui, f"status={ui_resp.status}")

    dnscheck_resp = admin_call(opener, csrf, "GET", f"{admin_url}/admin/domains/{dom_id}/dnscheck")
    chk_body = dnscheck_resp.body.decode("utf-8", errors="replace")
    has_chk = dnscheck_resp.status == 200 and f"DKIM (Pending: {staged_sel})" in chk_body
    record("dnscheck_reports_pending_dkim", has_chk, f"status={dnscheck_resp.status}")
    return dom_name, staged_sel


def verify_rbac(admin_url: str, dom_id: int, other_id: int, insecure: bool) -> None:
    try:
        bob_op, bob_csrf = admin_login(admin_url, "bob@hermesdns.com", "Vtc+k8OgTeN!^lbDJ2Yda2ok", insecure)
        bob_get = admin_call(bob_op, bob_csrf, "GET", admin_url + "/admin/dkim/rotation-defaults")
        record("rbac_helpdesk_denied", bob_get.status == 403, f"status={bob_get.status}")
    except RuntimeError as err:
        record("rbac_helpdesk_denied", "403" in str(err) or "401" in str(err), str(err))

    ch_op, ch_csrf = admin_login(admin_url, "charlie@hermesdns.com", "YqgGVVewA_CuD1BGB^wm=fFM", insecure)
    ch_get = admin_call(ch_op, ch_csrf, "GET", admin_url + "/admin/dkim/rotation-defaults")
    ch_put = admin_call(ch_op, ch_csrf, "PUT", admin_url + "/admin/dkim/rotation-defaults", {})
    record("rbac_auditor_ro", ch_get.status == 200 and ch_put.status == 403, f"get={ch_get.status} put={ch_put.status}")

    if dom_id > 0:
        sa_op, sa_csrf = admin_login(admin_url, "admin@sanalofis.com.tr", "c%TL=XEm&CWwbE6!EY=42h=4", insecure)
        own_get = admin_call(sa_op, sa_csrf, "GET", f"{admin_url}/admin/domains/{dom_id}/dkim/rotation")
        glob_get = admin_call(sa_op, sa_csrf, "GET", admin_url + "/admin/dkim/rotation-defaults")
        other_ok = True
        if other_id > 0 and other_id != dom_id:
            other_get = admin_call(sa_op, sa_csrf, "GET", f"{admin_url}/admin/domains/{other_id}/dkim/rotation")
            other_ok = other_get.status == 403
        record("rbac_domain_admin_scoped", own_get.status == 200 and glob_get.status == 403 and other_ok, f"own={own_get.status} glob={glob_get.status}")


def verify_mcp_parity(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, dom_name: str, staged_sel: str, insecure: bool, cleanup: CleanupState) -> None:
    tok_resp = admin_call(opener, csrf, "POST", admin_url + "/admin/mcp-tokens", {"name": f"e2e-dkim-{secrets.token_hex(4)}", "scope": "read_write"})
    tok_data = json.loads(tok_resp.body) if tok_resp.body else {}
    info = tok_data.get("info", {}) if isinstance(tok_data, dict) else {}
    if isinstance(info, dict) and info.get("id"):
        cleanup.mcp_token_id = int(info["id"])
    token = str(tok_data.get("token", "")) if isinstance(tok_data, dict) else ""
    if tok_resp.status != 201 or not token.startswith("hxmcp_"):
        record("create_mcp_token", False, f"status={tok_resp.status}")
        return

    mcp_op, _unused_cj = build_opener(insecure)
    mcp_url = admin_url + "/admin/mcp"
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    init_r = http_req(
        mcp_op,
        "POST",
        mcp_url,
        data_obj={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e-dkim", "version": "1.0"}}},
        headers=hdrs,
    )
    if sid := init_r.headers.get("mcp-session-id", ""):
        hdrs["Mcp-Session-Id"] = sid

    sys_res = mcp_call(mcp_op, mcp_url, hdrs, "show_system_settings", {})
    defs_res = mcp_call(mcp_op, mcp_url, hdrs, "show_dkim_rotation_defaults", {})
    dom_res = mcp_call(mcp_op, mcp_url, hdrs, "show_dkim_rotation", {"domain": dom_name}) if dom_name else {}
    retire_res = mcp_call(mcp_op, mcp_url, hdrs, "retire_dkim", {"domain": dom_name, "selector": staged_sel}) if dom_name and staged_sel else {}
    sys_ok = mcp_ok(sys_res) and "dkim_rotation_defaults" in json.dumps(sys_res)
    ok = all([init_r.status == 200, sys_ok, mcp_ok(defs_res), mcp_ok(dom_res), (not staged_sel or mcp_ok(retire_res))])
    record("mcp_dkim_rotation_tools", ok, "show_system_settings + show_dkim_rotation_defaults + show_dkim_rotation + retire_dkim")


def run_cleanup(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, cleanup: CleanupState) -> None:
    if cleanup.domain_id > 0:
        for sel in cleanup.staged_selectors:
            admin_call(opener, csrf, "POST", f"{admin_url}/admin/ui/domains/{cleanup.domain_id}/dkim/{sel}/delete")
        if cleanup.domain_policy_modified:
            admin_call(opener, csrf, "DELETE", f"{admin_url}/admin/domains/{cleanup.domain_id}/dkim/rotation")
    if cleanup.defaults_modified and cleanup.orig_defaults is not None:
        admin_call(opener, csrf, "PUT", admin_url + "/admin/dkim/rotation-defaults", cleanup.orig_defaults)
    if cleanup.mcp_token_id > 0:
        admin_call(opener, csrf, "DELETE", f"{admin_url}/admin/mcp-tokens/{cleanup.mcp_token_id}")


def main() -> int:
    parser = argparse.ArgumentParser(description="hermEX Scheduled DKIM Rotation Live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    opener, csrf = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    cleanup = CleanupState()
    try:
        verify_global_defaults(opener, csrf, admin_url, cleanup)
        dom_id, _name, other_id = find_domain_ids(opener, csrf, admin_url)
        dom_name, staged_sel = verify_domain_stage_and_dns(opener, csrf, admin_url, cleanup)
        verify_rbac(admin_url, dom_id, other_id, args.insecure)
        verify_mcp_parity(opener, csrf, admin_url, dom_name, staged_sel, args.insecure, cleanup)
    finally:
        run_cleanup(opener, csrf, admin_url, cleanup)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nDKIM ROTATION E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
