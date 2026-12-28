#!/usr/bin/env python3
"""Live E2E suite for RFC 8463 concurrent RSA + Ed25519 DKIM dual-signing."""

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
    domain_id: int = 0
    domain_name: str = ""
    policy_existed: bool = False
    orig_policy: dict[str, object] | None = None
    orig_active_selectors: list[str] = field(default_factory=list)
    policy_modified: bool = False
    created_selectors: list[str] = field(default_factory=list)
    mcp_token_id: int = 0


def record(name: str, ok: bool, detail: str = "") -> None:
    label = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{label}] {name}" + (f" -> {detail}" if detail else ""))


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
    form_data: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
) -> HTTPResp:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if data_obj is not None:
        hdrs.setdefault("Content-Type", "application/json")
        data = json.dumps(data_obj).encode()
    elif form_data is not None:
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        data = urllib.parse.urlencode(form_data).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with opener.open(req, timeout=20) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> tuple[urllib.request.OpenerDirector, str]:
    opener, cj = build_opener(insecure)
    resp = http_req(opener, "POST", admin_url + "/admin/login", data_obj={"login": user, "password": password})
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
    form_data: dict[str, str] | None = None,
) -> HTTPResp:
    return http_req(opener, method, url, data_obj=data_obj, form_data=form_data, headers={"X-CSRF-Token": csrf})


def parse_mcp_body(raw: bytes) -> dict[str, object]:
    text = raw.decode("utf-8", errors="replace").strip()
    if text.startswith("event:") or "\ndata:" in text:
        for line in text.splitlines():
            if line.startswith("data:"):
                text = line[5:].strip()
    return json.loads(text)


def mcp_call(
    opener: urllib.request.OpenerDirector,
    mcp_url: str,
    hdrs: dict[str, str],
    tool: str,
    args: dict[str, object],
) -> dict[str, object]:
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


def select_domain(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, target_domain: str) -> tuple[int, str]:
    resp = admin_call(opener, csrf, "GET", admin_url + "/admin/domains")
    if resp.status != 200:
        return 0, ""
    doms = json.loads(resp.body)
    if target_domain:
        found = next((d for d in doms if d.get("Name") == target_domain), None)
        if found:
            return int(found["ID"]), str(found["Name"])
        return 0, ""
    found = next((d for d in doms if d.get("Name") == "sanalofis.com.tr"), None) or (doms[0] if doms else None)
    if not found:
        return 0, ""
    return int(found["ID"]), str(found["Name"])


def snapshot_domain_policy(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, cleanup: CleanupState) -> None:
    resp = admin_call(opener, csrf, "GET", f"{admin_url}/admin/domains/{cleanup.domain_id}/dkim/rotation")
    if resp.status == 200:
        data = json.loads(resp.body)
        ovr = data.get("override")
        if isinstance(ovr, dict):
            cleanup.policy_existed = True
            cleanup.orig_policy = ovr
    mode_r = admin_call(opener, csrf, "GET", f"{admin_url}/admin/domains/{cleanup.domain_id}/dkim/mode")
    if mode_r.status == 200:
        mode_data = json.loads(mode_r.body)
        active = mode_data.get("active_keys", [])
        if isinstance(active, list):
            cleanup.orig_active_selectors = [str(k.get("Selector", "")) for k in active if isinstance(k, dict) and k.get("Selector")]


def verify_mode_toggle(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, cleanup: CleanupState) -> None:
    base = f"{admin_url}/admin/domains/{cleanup.domain_id}/dkim/mode"
    bad_r = admin_call(opener, csrf, "PUT", base, data_obj={"signing_mode": "invalid"})
    record("reject_invalid_signing_mode", bad_r.status == 400, f"status={bad_r.status}")

    set_r = admin_call(opener, csrf, "PUT", base, data_obj={"signing_mode": "dual"})
    if set_r.status == 200:
        cleanup.policy_modified = True
    payload = json.loads(set_r.body) if set_r.status == 200 else {}
    record("set_dkim_mode_dual", set_r.status == 200 and payload.get("signing_mode") == "dual", f"status={set_r.status}")

    get_r = admin_call(opener, csrf, "GET", base)
    get_json = json.loads(get_r.body) if get_r.status == 200 else {}
    record("get_dkim_mode_dual", get_r.status == 200 and get_json.get("signing_mode") == "dual", f"status={get_r.status}")


def verify_dual_rotation_and_dns(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, cleanup: CleanupState) -> list[str]:
    dom_id = cleanup.domain_id
    prefix = f"e2edual{secrets.token_hex(2)}"
    pol_r = admin_call(
        opener,
        csrf,
        "PUT",
        f"{admin_url}/admin/domains/{dom_id}/dkim/rotation",
        data_obj={
            "enabled": True,
            "interval_days": 90,
            "grace_period_days": 14,
            "key_type": "dual",
            "selector_prefix": prefix,
            "auto_publish_dns": False,
        },
    )
    if pol_r.status == 200:
        cleanup.policy_modified = True
    record("set_dual_rotation_policy", pol_r.status == 200, f"status={pol_r.status}")

    rot_r = admin_call(opener, csrf, "POST", f"{admin_url}/admin/domains/{dom_id}/dkim/rotate", data_obj={})
    raw = rot_r.body.decode("utf-8", errors="replace")
    rot_json = json.loads(raw) if rot_r.status == 200 else {}
    staged = [str(s) for s in rot_json.get("staged_selectors", [])]
    cleanup.created_selectors.extend(staged)
    has_rsa = any(s.startswith(prefix + "-rsa-") for s in staged)
    has_ed = any(s.startswith(prefix + "-ed25519-") for s in staged)
    no_leak = "PRIVATE KEY" not in raw and "private_key" not in raw
    record("rotate_dual_stages_both_algorithms", rot_r.status == 200 and has_rsa and has_ed and no_leak, f"staged={staged}")

    ui_r = admin_call(opener, csrf, "GET", f"{admin_url}/admin/ui/domains/{dom_id}")
    ui_txt = ui_r.body.decode("utf-8", errors="replace")
    ok_ui = ui_r.status == 200 and all(s in ui_txt for s in staged) and "signing_mode" in ui_txt
    record("ui_renders_dual_mode_and_selectors", ok_ui, f"status={ui_r.status}")
    return staged


def verify_concurrent_activation_and_dns(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, cleanup: CleanupState, staged: list[str]) -> None:
    if len(staged) != 2:
        record("concurrent_dual_activation", False, f"expected 2 staged selectors, got {staged}")
        return
    dom_id = cleanup.domain_id
    for sel in staged:
        r = admin_call(opener, csrf, "POST", f"{admin_url}/admin/ui/domains/{dom_id}/dkim/{sel}/activate", form_data={})
        if r.status != 200:
            record("concurrent_dual_activation", False, f"activate {sel} status={r.status}")
            return

    mode_r = admin_call(opener, csrf, "GET", f"{admin_url}/admin/domains/{dom_id}/dkim/mode")
    mode_json = json.loads(mode_r.body) if mode_r.status == 200 else {}
    active_sels = {str(k.get("Selector", "")) for k in mode_json.get("active_keys", [])}
    both_active = mode_r.status == 200 and all(s in active_sels for s in staged)
    record("concurrent_dual_activation", both_active, f"active={sorted(active_sels)}")

    chk_r = admin_call(opener, csrf, "GET", f"{admin_url}/admin/domains/{dom_id}/dnscheck")
    chk_txt = chk_r.body.decode("utf-8", errors="replace")
    checked_both = chk_r.status == 200 and all((s in chk_txt) for s in staged)
    record("dnscheck_includes_both_active_selectors", checked_both, f"status={chk_r.status}")


def verify_mcp_parity(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, insecure: bool, cleanup: CleanupState) -> None:
    tok_r = admin_call(opener, csrf, "POST", admin_url + "/admin/mcp-tokens", data_obj={"name": f"e2e-dual-{secrets.token_hex(4)}", "scope": "read_write"})
    tok_json = json.loads(tok_r.body) if tok_r.body else {}
    info = tok_json.get("info", {}) if isinstance(tok_json, dict) else {}
    if isinstance(info, dict) and info.get("id"):
        cleanup.mcp_token_id = int(info["id"])
    token = str(tok_json.get("token", "")) if isinstance(tok_json, dict) else ""
    if tok_r.status != 201 or not token.startswith("hxmcp_"):
        record("mcp_dkim_mode_parity", False, f"token status={tok_r.status}")
        return

    mcp_op, _unused = build_opener(insecure)
    mcp_url = admin_url + "/admin/mcp"
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    init_r = http_req(
        mcp_op,
        "POST",
        mcp_url,
        data_obj={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e-dual", "version": "1.0"}}},
        headers=hdrs,
    )
    if sid := init_r.headers.get("mcp-session-id", ""):
        hdrs["Mcp-Session-Id"] = sid

    show_r = mcp_call(mcp_op, mcp_url, hdrs, "show_dkim_mode", {"domain": cleanup.domain_name})
    set_r = mcp_call(mcp_op, mcp_url, hdrs, "set_dkim_mode", {"domain": cleanup.domain_name, "signing_mode": "single"})
    ok = init_r.status == 200 and mcp_ok(show_r) and mcp_ok(set_r) and "dual" in json.dumps(show_r)
    record("mcp_dkim_mode_parity", ok, "show_dkim_mode + set_dkim_mode")


def run_cleanup(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, cleanup: CleanupState) -> None:
    dom_id = cleanup.domain_id
    if dom_id > 0:
        for sel in cleanup.orig_active_selectors:
            admin_call(opener, csrf, "POST", f"{admin_url}/admin/ui/domains/{dom_id}/dkim/{sel}/activate", form_data={})
        for sel in cleanup.created_selectors:
            admin_call(opener, csrf, "POST", f"{admin_url}/admin/ui/domains/{dom_id}/dkim/{sel}/delete", form_data={})
        if cleanup.policy_modified:
            if cleanup.policy_existed and cleanup.orig_policy is not None:
                admin_call(opener, csrf, "PUT", f"{admin_url}/admin/domains/{dom_id}/dkim/rotation", data_obj=cleanup.orig_policy)
            else:
                admin_call(opener, csrf, "DELETE", f"{admin_url}/admin/domains/{dom_id}/dkim/rotation")
    if cleanup.mcp_token_id > 0:
        admin_call(opener, csrf, "DELETE", f"{admin_url}/admin/mcp-tokens/{cleanup.mcp_token_id}")


def main() -> int:
    parser = argparse.ArgumentParser(description="hermEX Dual DKIM Signing Live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=False, default="")
    parser.add_argument("--domain", default="")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    opener, csrf = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    cleanup = CleanupState()
    try:
        cleanup.domain_id, cleanup.domain_name = select_domain(opener, csrf, admin_url, args.domain)
        if cleanup.domain_id <= 0:
            record("select_domain", False, f"domain={args.domain!r} not found")
            return 1
        snapshot_domain_policy(opener, csrf, admin_url, cleanup)
        verify_mode_toggle(opener, csrf, admin_url, cleanup)
        staged = verify_dual_rotation_and_dns(opener, csrf, admin_url, cleanup)
        verify_concurrent_activation_and_dns(opener, csrf, admin_url, cleanup, staged)
        verify_mcp_parity(opener, csrf, admin_url, args.insecure, cleanup)
    finally:
        run_cleanup(opener, csrf, admin_url, cleanup)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nDKIM DUAL SIGNING E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
