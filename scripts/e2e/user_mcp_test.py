#!/usr/bin/env python3
"""Live E2E verification for the personal user MCP server (/mcp/user)."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

RESULTS: list[tuple[str, bool, str]] = []


@dataclass
class HttpResp:
    status: int
    body: str
    headers: dict[str, str]


@dataclass
class AdminSess:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPCookieProcessor(jar)]
    if insecure:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers), jar


def http_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
) -> HttpResp:
    hdrs: dict[str, str] = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=25) as resp:
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResp(resp.status, resp.read().decode("utf-8", errors="replace"), resp_hdrs)
    except urllib.error.HTTPError as exc:
        resp_hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return HttpResp(exc.code, exc.read().decode("utf-8", errors="replace"), resp_hdrs)


def parse_obj(resp: HttpResp) -> dict[str, object]:
    if not resp.body:
        return {}
    try:
        obj = json.loads(resp.body)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def cookie_val(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    return ""


def login_admin(base: str, user: str, password: str, insecure: bool) -> AdminSess:
    op, jar = make_opener(insecure)
    resp = http_json(op, "POST", f"{base}/admin/login", payload={"login": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"admin login failed: {resp.status} {resp.body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError("missing admin csrf cookie")
    return AdminSess(op, csrf)


def login_webmail(base: str, email: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    op, _jar = make_opener(insecure)
    resp = http_json(op, "POST", f"{base}/api/v1/auth/login", payload={"email": email, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed for {email}: {resp.status} {resp.body}")
    return op


def mcp_call(
    op: urllib.request.OpenerDirector,
    endpoint: str,
    token: str,
    req_id: int,
    method: str,
    params: dict[str, object] | None = None,
) -> HttpResp:
    payload: dict[str, object] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    return http_json(
        op,
        "POST",
        endpoint,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
        },
        payload=payload,
    )


def parse_mcp_json(resp: HttpResp) -> dict[str, object]:
    body = resp.body.strip()
    if body.startswith("{"):
        try:
            obj = json.loads(body)
            return obj if isinstance(obj, dict) else {}
        except ValueError:
            return {}
    for line in body.splitlines():
        if line.startswith("data:"):
            try:
                obj = json.loads(line[5:].strip())
                return obj if isinstance(obj, dict) else {}
            except ValueError:
                continue
    return {}


def verify_admin_and_metadata(admin_url: str, mail_url: str, adm: AdminSess, raw_op: urllib.request.OpenerDirector) -> None:
    meta = http_json(raw_op, "GET", f"{mail_url}/.well-known/oauth-protected-resource/mcp/user")
    meta_obj = parse_obj(meta)
    record(
        "rfc9728-metadata",
        meta.status == 200 and meta_obj.get("resource") == f"{mail_url}/mcp/user",
        f"status={meta.status} resource={meta_obj.get('resource')}",
    )

    unauth = http_json(raw_op, "POST", f"{mail_url}/mcp/user", payload={})
    www = unauth.headers.get("www-authenticate", "")
    record(
        "mcp-unauth-challenge",
        unauth.status == 401 and "resource_metadata=" in www,
        f"status={unauth.status} www-auth={www}",
    )

    bad_admin = http_json(
        raw_op,
        "POST",
        f"{mail_url}/mcp/user",
        headers={"Authorization": "Bearer hxmcp_fake_admin_token"},
        payload={},
    )
    record("admin-prefix-rejected", bad_admin.status == 401, f"status={bad_admin.status}")

    aset = http_json(adm.opener, "GET", f"{admin_url}/admin/user-mcp-settings", headers={"X-CSRF-Token": adm.csrf})
    aobj = parse_obj(aset)
    record(
        "admin-settings-default",
        aset.status == 200 and aobj.get("enabled") is True and aobj.get("allow_send") is False,
        f"status={aset.status} enabled={aobj.get('enabled')} allow_send={aobj.get('allow_send')}",
    )


def verify_user_tokens_and_mcp(
    admin_url: str,
    mail_url: str,
    adm: AdminSess,
    alice_op: urllib.request.OpenerDirector,
    bob_op: urllib.request.OpenerDirector,
    insecure: bool,
) -> int:
    deny_send = http_json(
        alice_op,
        "POST",
        f"{mail_url}/api/v1/account/mcp/tokens",
        payload={"name": "e2e-send", "scopes": ["mcp:mail.send"], "ttl_days": 1},
    )
    record("deny-send-scope-while-disabled", deny_send.status == 403, f"status={deny_send.status}")

    mint = http_json(
        alice_op,
        "POST",
        f"{mail_url}/api/v1/account/mcp/tokens",
        payload={"name": "e2e-reader", "scopes": ["mcp:mail.read", "mcp:public_folders"], "ttl_days": 1},
    )
    mobj = parse_obj(mint)
    token = str(mobj.get("token", ""))
    info = mobj.get("info")
    token_id = int(info["id"]) if isinstance(info, dict) and "id" in info else 0
    record(
        "mint-personal-token",
        mint.status == 201 and token.startswith("hxumcp_") and token_id > 0,
        f"status={mint.status} id={token_id}",
    )
    if not token or token_id <= 0:
        return 0

    bob_del = http_json(bob_op, "DELETE", f"{mail_url}/api/v1/account/mcp/tokens/{token_id}")
    record("idor-revoke-denied", bob_del.status == 404, f"status={bob_del.status}")

    adm_list = http_json(adm.opener, "GET", f"{admin_url}/admin/user-mcp-tokens", headers={"X-CSRF-Token": adm.csrf})
    record("admin-lists-user-token", adm_list.status == 200 and f'"id":{token_id}' in adm_list.body.replace(" ", ""), f"status={adm_list.status}")

    raw_op, _jar = make_opener(insecure)
    init_resp = mcp_call(
        raw_op,
        f"{mail_url}/mcp/user",
        token,
        1,
        "initialize",
        {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "e2e-check", "version": "1.0.0"},
        },
    )
    record("mcp-initialize", init_resp.status == 200, f"status={init_resp.status}")

    tools_resp = mcp_call(raw_op, f"{mail_url}/mcp/user", token, 2, "tools/list", {})
    tools_obj = parse_mcp_json(tools_resp)
    result = tools_obj.get("result")
    tool_list = result.get("tools", []) if isinstance(result, dict) else []
    names = {t.get("name") for t in tool_list if isinstance(t, dict)}
    record(
        "mcp-scoped-tools-list",
        "list_mail" in names and "list_public_folders" in names and "send_mail" not in names and "list_shared_mailboxes" not in names,
        f"count={len(names)}",
    )

    folders_resp = mcp_call(raw_op, f"{mail_url}/mcp/user", token, 3, "tools/call", {"name": "list_folders", "arguments": {}})
    record("mcp-list-folders", folders_resp.status == 200 and "inbox" in folders_resp.body, f"status={folders_resp.status}")

    pf_resp = mcp_call(raw_op, f"{mail_url}/mcp/user", token, 4, "tools/call", {"name": "list_public_folders", "arguments": {}})
    record("mcp-list-public-folders", pf_resp.status == 200 and "Engineering" in pf_resp.body, f"status={pf_resp.status}")

    audit_resp = http_json(alice_op, "GET", f"{mail_url}/api/v1/account/mcp/audit?limit=10")
    record(
        "user-audit-recorded-sanitized",
        audit_resp.status == 200 and "user_mcp.list_folders" in audit_resp.body and token not in audit_resp.body,
        f"status={audit_resp.status}",
    )

    return token_id


def cleanup_token(mail_url: str, alice_op: urllib.request.OpenerDirector, token_id: int) -> None:
    if token_id <= 0:
        return
    rev = http_json(alice_op, "DELETE", f"{mail_url}/api/v1/account/mcp/tokens/{token_id}")
    record("cleanup-revoke-token", rev.status == 200, f"status={rev.status}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--mail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--admin-user", default="postmaster@hermesdns.com")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--alice-email", default="alice@hermesdns.com")
    parser.add_argument("--alice-pass", required=True)
    parser.add_argument("--bob-email", default="bob@hermesdns.com")
    parser.add_argument("--bob-pass", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    mail_url = args.mail_url.rstrip("/")
    adm = login_admin(admin_url, args.admin_user, args.admin_pass, args.insecure)
    alice_op = login_webmail(mail_url, args.alice_email, args.alice_pass, args.insecure)
    bob_op = login_webmail(mail_url, args.bob_email, args.bob_pass, args.insecure)
    raw_op, _jar = make_opener(args.insecure)

    verify_admin_and_metadata(admin_url, mail_url, adm, raw_op)
    token_id = verify_user_tokens_and_mcp(admin_url, mail_url, adm, alice_op, bob_op, args.insecure)
    cleanup_token(mail_url, alice_op, token_id)

    failed = sum(1 for _n, ok, _d in RESULTS if not ok)
    passed = len(RESULTS) - failed
    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
