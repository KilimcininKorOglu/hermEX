#!/usr/bin/env python3
"""Live E2E suite for ACME DNS-01 providers, settings, domain CNAME delegation, RBAC, and MCP parity."""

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
    provider_ids: list[int] = field(default_factory=list)
    mcp_token_id: int = 0
    domain_id: int = 0
    orig_domain_provider: int | None = None
    orig_domain_wildcard: bool | None = None
    domain_modified: bool = False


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
    if resp.status != 200:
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


def mcp_call(opener: urllib.request.OpenerDirector, base_url: str, hdrs: dict[str, str], tool: str, args: dict[str, object]) -> dict[str, object]:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }
    resp = http_req(opener, "POST", base_url, data_obj=payload, headers=hdrs)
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


def parse_mcp_body(raw: bytes) -> dict[str, object]:
    text = raw.decode("utf-8", errors="replace").strip()
    if text.startswith("event:") or "\ndata:" in text:
        for line in text.splitlines():
            if line.startswith("data:"):
                text = line[5:].strip()
    return json.loads(text)


def verify_tls_settings_and_reconcile(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str) -> None:
    st_resp = admin_call(opener, csrf, "GET", admin_url + "/admin/tls/settings")
    if st_resp.status != 200:
        record("get_tls_settings", False, f"status={st_resp.status}")
        return
    st = json.loads(st_resp.body)
    has_fields = "ACMEChallenge" in st and "ACMEWildcard" in st and "Mode" in st
    record("get_tls_settings", has_fields, f"mode={st.get('Mode')} challenge={st.get('ACMEChallenge')}")

    bad_put = admin_call(
        opener,
        csrf,
        "PUT",
        admin_url + "/admin/tls/settings",
        {"mode": "acme", "acme_email": st.get("ACMEEmail") or "ops@hermesdns.com", "acme_agreed": True, "acme_challenge": "tls-alpn-01", "acme_wildcard": True},
    )
    record("reject_wildcard_alpn", bad_put.status == 400, f"status={bad_put.status}")


def verify_provider_crud_and_ssrf(
    opener: urllib.request.OpenerDirector,
    csrf: str,
    admin_url: str,
    base_url: str,
    cleanup: CleanupState,
) -> int:
    bad_ssrf = admin_call(
        opener,
        csrf,
        "POST",
        admin_url + "/admin/tls/dns-providers",
        {"name": f"e2e-ssrf-{secrets.token_hex(3)}", "provider": "webhook", "config": {"endpoint": "http://127.0.0.1:8080/hook"}},
    )
    record("reject_ssrf_webhook", bad_ssrf.status == 400, f"status={bad_ssrf.status}")

    secret_tok = f"e2e-secret-{secrets.token_hex(8)}"
    create_ok = admin_call(
        opener,
        csrf,
        "POST",
        admin_url + "/admin/tls/dns-providers",
        {
            "name": f"e2e-wh-{secrets.token_hex(4)}",
            "provider": "webhook",
            "enabled": True,
            "domain_patterns": ["*.e2e-acme.hermesdns.com"],
            "config": {"endpoint": base_url + "/api/v1/auth/logout"},
            "credentials": {"bearer_token": secret_tok},
            "override_domain": "_acme-auth.e2e.hermesdns.com",
            "ttl_seconds": 120,
        },
    )
    raw = create_ok.body.decode("utf-8", errors="replace")
    if create_ok.status != 201:
        record("create_webhook_provider", False, f"status={create_ok.status} body={raw[:200]}")
        return 0
    created = json.loads(raw)
    pid = int(created["id"])
    cleanup.provider_ids.append(pid)
    record("create_webhook_provider_redacted", created.get("credentials_set") is True and secret_tok not in raw, f"id={pid}")

    test_ok = admin_call(opener, csrf, "POST", f"{admin_url}/admin/tls/dns-providers/{pid}/test")
    ok_json = json.loads(test_ok.body) if test_ok.status == 200 else {}
    record("test_webhook_provider_200", test_ok.status == 200 and ok_json.get("ok") is True, str(ok_json))

    upd_fail = admin_call(
        opener,
        csrf,
        "PUT",
        f"{admin_url}/admin/tls/dns-providers/{pid}",
        {"config": {"endpoint": f"{admin_url}/admin/nonexistent-e2e-{secrets.token_hex(3)}"}},
    )
    record("update_provider_preserve_creds", upd_fail.status == 200 and json.loads(upd_fail.body).get("credentials_set") is True, f"status={upd_fail.status}")

    test_fail = admin_call(opener, csrf, "POST", f"{admin_url}/admin/tls/dns-providers/{pid}/test")
    fail_json = json.loads(test_fail.body) if test_fail.status == 200 else {}
    record("test_webhook_provider_404_fails", test_fail.status == 200 and fail_json.get("ok") is False, str(fail_json))
    return pid


def verify_domain_binding_and_cname(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, pid: int, cleanup: CleanupState) -> str:
    if pid <= 0:
        return ""
    doms_resp = admin_call(opener, csrf, "GET", admin_url + "/admin/domains")
    if doms_resp.status != 200:
        record("list_domains_for_binding", False, f"status={doms_resp.status}")
        return ""
    doms = json.loads(doms_resp.body)
    target = next((d for d in doms if d.get("Name") == "sanalofis.com.tr"), None) or (doms[0] if doms else None)
    if not target:
        record("find_target_domain", False, "no domains returned")
        return ""
    dom_id = int(target["ID"])
    dom_name = str(target.get("Name", ""))
    cur_resp = admin_call(opener, csrf, "GET", f"{admin_url}/admin/domains/{dom_id}")
    cur = json.loads(cur_resp.body)
    cleanup.domain_id = dom_id
    cleanup.orig_domain_provider = cur.get("ACMEDNSProviderID")
    cleanup.orig_domain_wildcard = cur.get("ACMEWildcard")

    bind_resp = admin_call(opener, csrf, "PUT", f"{admin_url}/admin/domains/{dom_id}/acme-dns", {"acme_dns_provider_id": pid, "acme_wildcard": False})
    cleanup.domain_modified = bind_resp.status == 200
    record("bind_domain_acme_dns", bind_resp.status == 200, f"domain={dom_name} status={bind_resp.status}")

    ui_resp = admin_call(opener, csrf, "GET", f"{admin_url}/admin/ui/domains/{dom_id}")
    ui_txt = ui_resp.body.decode("utf-8", errors="replace")
    has_cname_ui = ui_resp.status == 200 and "_acme-auth.e2e.hermesdns.com" in ui_txt and "_acme-challenge." in ui_txt
    record("prescribe_acme_dns01_cname_ui", has_cname_ui, f"status={ui_resp.status}")

    chk_resp = admin_call(opener, csrf, "GET", f"{admin_url}/admin/domains/{dom_id}/dnscheck")
    chk_txt = chk_resp.body.decode("utf-8", errors="replace")
    has_cname_check = chk_resp.status == 200 and "ACME DNS-01 CNAME" in chk_txt and "_acme-auth.e2e.hermesdns.com" in chk_txt
    record("dnscheck_acme_dns01_cname", has_cname_check, f"status={chk_resp.status}")
    return dom_name


def verify_rbac(admin_url: str, insecure: bool) -> None:
    try:
        bob_op, bob_csrf = admin_login(admin_url, "bob@hermesdns.com", "Vtc+k8OgTeN!^lbDJ2Yda2ok", insecure)
        bob_get = admin_call(bob_op, bob_csrf, "GET", admin_url + "/admin/tls/dns-providers")
        record("rbac_helpdesk_denied", bob_get.status == 403, f"status={bob_get.status}")
    except RuntimeError as err:
        record("rbac_helpdesk_denied", "403" in str(err) or "401" in str(err), str(err))

    ch_op, ch_csrf = admin_login(admin_url, "charlie@hermesdns.com", "YqgGVVewA_CuD1BGB^wm=fFM", insecure)
    ch_get = admin_call(ch_op, ch_csrf, "GET", admin_url + "/admin/tls/dns-providers")
    ch_post = admin_call(ch_op, ch_csrf, "POST", admin_url + "/admin/tls/dns-providers", {})
    record("rbac_auditor_ro", ch_get.status == 200 and ch_post.status == 403, f"get={ch_get.status} post={ch_post.status}")


def verify_mcp_parity(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, dom_name: str, insecure: bool, cleanup: CleanupState) -> None:
    tok_resp = admin_call(opener, csrf, "POST", admin_url + "/admin/mcp-tokens", {"name": f"e2e-acme-{secrets.token_hex(4)}", "scope": "read_write"})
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
        data_obj={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e-acme", "version": "1.0"}}},
        headers=hdrs,
    )
    if sid := init_r.headers.get("mcp-session-id", ""):
        hdrs["Mcp-Session-Id"] = sid

    st_res = mcp_call(mcp_op, mcp_url, hdrs, "show_tls_settings", {})
    list_res = mcp_call(mcp_op, mcp_url, hdrs, "list_acme_dns_providers", {})
    dns_res = mcp_call(mcp_op, mcp_url, hdrs, "dns_records", {"domain": dom_name}) if dom_name else {}
    dns_ok = (not dom_name) or (mcp_ok(dns_res) and "_acme-auth.e2e.hermesdns.com" in json.dumps(dns_res))
    ok = init_r.status == 200 and mcp_ok(st_res) and mcp_ok(list_res) and dns_ok
    record("mcp_acme_dns_tools", ok, "show_tls_settings + list_acme_dns_providers + dns_records")


def run_cleanup(opener: urllib.request.OpenerDirector, csrf: str, admin_url: str, cleanup: CleanupState) -> None:
    if cleanup.domain_modified and cleanup.domain_id > 0:
        admin_call(
            opener,
            csrf,
            "PUT",
            f"{admin_url}/admin/domains/{cleanup.domain_id}/acme-dns",
            {"acme_dns_provider_id": cleanup.orig_domain_provider, "acme_wildcard": cleanup.orig_domain_wildcard},
        )
    for pid in cleanup.provider_ids:
        admin_call(opener, csrf, "DELETE", f"{admin_url}/admin/tls/dns-providers/{pid}")
    if cleanup.mcp_token_id > 0:
        admin_call(opener, csrf, "DELETE", f"{admin_url}/admin/mcp-tokens/{cleanup.mcp_token_id}")


def main() -> int:
    parser = argparse.ArgumentParser(description="hermEX ACME DNS-01 Live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    opener, csrf = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    cleanup = CleanupState()
    try:
        verify_tls_settings_and_reconcile(opener, csrf, admin_url)
        pid = verify_provider_crud_and_ssrf(opener, csrf, admin_url, base_url, cleanup)
        dom_name = verify_domain_binding_and_cname(opener, csrf, admin_url, pid, cleanup)
        verify_rbac(admin_url, args.insecure)
        verify_mcp_parity(opener, csrf, admin_url, dom_name, args.insecure, cleanup)
    finally:
        run_cleanup(opener, csrf, admin_url, cleanup)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nACME DNS-01 E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
