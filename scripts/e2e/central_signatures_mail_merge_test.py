#!/usr/bin/env python3
"""Live E2E verification for central signatures, campaign banners, and Mail Merge."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import ssl
import sys
import time
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    body: bytes


@dataclass
class AdminSess:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    label = "PASS" if ok else "FAIL"
    print(f"[{label}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    ), cj


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def http_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
) -> HTTPResp:
    data: bytes | None = None
    hdrs = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=30) as resp:
            return HTTPResp(resp.status, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, err.read())


def parse_obj(resp: HTTPResp) -> dict[str, object]:
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def adm_hdrs(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def login_admin(admin_url: str, user: str, password: str, insecure: bool) -> AdminSess:
    opener, cj = make_opener(insecure)
    resp = http_json(
        opener,
        "POST",
        f"{admin_url}/admin/login",
        payload={"login": user, "password": password},
    )
    ok = resp.status in (200, 204)
    record("admin_login", ok, f"status={resp.status}")
    return AdminSess(opener=opener, csrf=cookie_val(cj, "hermex_admin_csrf"))


def login_webmail(base_url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _cj = make_opener(insecure)
    resp = http_json(
        opener,
        "POST",
        f"{base_url}/api/v1/auth/login",
        payload={"email": user, "password": password},
    )
    record("webmail_login", resp.status == 200, f"status={resp.status}")
    return opener


def extract_mcp_text(res: dict[str, object]) -> str:
    content = res.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        return str(content[0].get("text", ""))
    return str(res)


def mcp_call(opener: urllib.request.OpenerDirector, admin_url: str, token: str, tool: str, args: dict[str, object]) -> tuple[bool, str]:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    resp = http_json(opener, "POST", f"{admin_url}/admin/mcp", headers=hdrs, payload=body)
    text = resp.body.decode("utf-8", errors="replace")
    if resp.status != 200:
        return False, f"HTTP {resp.status}: {text[:160]}"
    for line in text.splitlines():
        if line.startswith("data:"):
            text = line[5:].strip()
            break
    parsed = parse_obj(HTTPResp(resp.status, text.encode("utf-8")))
    res = parsed.get("result")
    if not isinstance(res, dict):
        return False, text[:160]
    return not bool(res.get("isError")), extract_mcp_text(res)


def run_mcp_checks(admin_url: str, sess: AdminSess) -> None:
    hdrs = adm_hdrs(sess)
    tok_resp = http_json(
        sess.opener,
        "POST",
        f"{admin_url}/admin/mcp-tokens",
        headers=hdrs,
        payload={"name": f"e2e-sig-mcp-{int(time.time())}", "scope": "read", "expires_days": 1},
    )
    tok_obj = parse_obj(tok_resp)
    info = tok_obj.get("info")
    tok_id = int(str(info.get("id", "0"))) if isinstance(info, dict) else 0
    tok = str(tok_obj.get("token", ""))
    record("create_mcp_token", tok_resp.status in (200, 201) and bool(tok), f"status={tok_resp.status}")
    try:
        ok1, txt1 = mcp_call(sess.opener, admin_url, tok, "list_signature_templates", {})
        record("mcp_list_signature_templates", ok1, txt1[:80])
        ok2, txt2 = mcp_call(sess.opener, admin_url, tok, "show_mail_merge_settings", {})
        record("mcp_show_mail_merge_settings", ok2 and "max_recipients_per_job" in txt2, txt2[:80])
    finally:
        if tok_id > 0:
            del_r = http_json(sess.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=hdrs)
            record("cleanup_mcp_token", del_r.status in (200, 204), f"id={tok_id}")


def run_signature_and_banner_flow(admin_url: str, base_url: str, sess: AdminSess, wm: urllib.request.OpenerDirector, sender: str) -> None:
    hdrs = adm_hdrs(sess)
    tag = f"e2e-sig-{int(time.time())}"
    tpl_resp = http_json(
        sess.opener,
        "POST",
        f"{admin_url}/admin/signature-templates",
        headers=hdrs,
        payload={
            "name": tag,
            "scope_type": "global",
            "priority": 1,
            "enabled": True,
            "direction": "external",
            "senders": [sender],
            "html_template": f"<p>{tag} {{name}} | {{title}}</p>",
            "suppress_personal": True,
        },
    )
    tpl_id = int(str(parse_obj(tpl_resp).get("id", "0")))
    record("create_signature_template", tpl_resp.status == 201 and tpl_id > 0, f"id={tpl_id}")
    ban_resp = http_json(
        sess.opener,
        "POST",
        f"{admin_url}/admin/campaign-banners",
        headers=hdrs,
        payload={
            "name": f"{tag}-banner",
            "scope_type": "global",
            "priority": 2,
            "enabled": True,
            "direction": "external",
            "position": "below_signature",
            "senders": [sender],
            "link_url": "https://example.com/e2e",
            "alt_text": f"{tag}-alt",
        },
    )
    ban_id = int(str(parse_obj(ban_resp).get("id", "0")))
    record("create_campaign_banner", ban_resp.status == 201 and ban_id > 0, f"id={ban_id}")
    try:
        verify_previews(admin_url, base_url, sess, wm, sender, tag)
    finally:
        cleanup_sig_and_banner(admin_url, sess, tpl_id, ban_id)


def verify_previews(admin_url: str, base_url: str, sess: AdminSess, wm: urllib.request.OpenerDirector, sender: str, tag: str) -> None:
    hdrs = adm_hdrs(sess)
    ap = http_json(
        sess.opener,
        "POST",
        f"{admin_url}/admin/signatures/preview",
        headers=hdrs,
        payload={"sender": sender, "direction": "external"},
    )
    ap_obj = parse_obj(ap)
    record(
        "admin_signature_preview",
        ap.status == 200 and bool(ap_obj.get("matched")) and tag in str(ap_obj.get("combined_html", "")),
        f"status={ap.status}",
    )
    wp = http_json(wm, "GET", f"{base_url}/api/v1/signatures/central-preview?direction=external")
    wp_obj = parse_obj(wp)
    record(
        "webmail_signature_preview",
        wp.status == 200 and bool(wp_obj.get("suppress_personal")) and tag in str(wp_obj.get("combined_html", "")),
        f"status={wp.status}",
    )


def cleanup_sig_and_banner(admin_url: str, sess: AdminSess, tpl_id: int, ban_id: int) -> None:
    hdrs = adm_hdrs(sess)
    if tpl_id > 0:
        d1 = http_json(sess.opener, "DELETE", f"{admin_url}/admin/signature-templates/{tpl_id}", headers=hdrs)
        record("cleanup_signature_template", d1.status == 200, f"id={tpl_id}")
    if ban_id > 0:
        d2 = http_json(sess.opener, "DELETE", f"{admin_url}/admin/campaign-banners/{ban_id}", headers=hdrs)
        record("cleanup_campaign_banner", d2.status == 200, f"id={ban_id}")


def poll_merge_job(wm: urllib.request.OpenerDirector, base_url: str, job_id: str) -> dict[str, object]:
    for _ in range(15):
        resp = http_json(wm, "GET", f"{base_url}/api/v1/mail-merge/jobs/{job_id}")
        obj = parse_obj(resp)
        if obj.get("status") in ("completed", "partial", "failed", "cancelled"):
            return obj
        time.sleep(1)
    return {}


def run_mail_merge_flow(admin_url: str, base_url: str, sess: AdminSess, wm: urllib.request.OpenerDirector, sender: str) -> None:
    hdrs = adm_hdrs(sess)
    ms = http_json(sess.opener, "GET", f"{admin_url}/admin/mail-merge-settings", headers=hdrs)
    record("admin_mail_merge_settings", ms.status == 200 and "max_recipients_per_job" in parse_obj(ms), f"status={ms.status}")
    ws = http_json(wm, "GET", f"{base_url}/api/v1/mail-merge/settings")
    record("webmail_mail_merge_settings", ws.status == 200, f"status={ws.status}")
    wsrc = http_json(wm, "GET", f"{base_url}/api/v1/mail-merge/sources")
    record("webmail_mail_merge_sources", wsrc.status == 200, f"status={wsrc.status}")
    payload = {
        "sourceType": "csv",
        "csv": f"email,name\n{sender},Self Test\n",
        "subjectTemplate": f"E2E Merge {int(time.time())} {{{{name}}}}",
        "bodyTemplate": "<p>Hi {{name}}</p>",
        "isHtml": True,
        "saveSentCopy": False,
    }
    prev = http_json(wm, "POST", f"{base_url}/api/v1/mail-merge/preview", payload=payload)
    record("webmail_mail_merge_preview", prev.status == 200 and parse_obj(prev).get("totalValid") == 1, f"status={prev.status}")
    job_resp = http_json(wm, "POST", f"{base_url}/api/v1/mail-merge/jobs", payload=payload)
    job_id = str(parse_obj(job_resp).get("id", ""))
    record("webmail_create_mail_merge_job", job_resp.status == 201 and bool(job_id), f"id={job_id}")
    if job_id:
        done = poll_merge_job(wm, base_url, job_id)
        record("webmail_mail_merge_completed", done.get("status") == "completed" and done.get("sent_count") == 1, f"status={done.get('status')} sent={done.get('sent_count')}")
    aj = http_json(sess.opener, "GET", f"{admin_url}/admin/mail-merge/jobs", headers=hdrs)
    record("admin_list_mail_merge_jobs", aj.status == 200, f"status={aj.status}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    sess = login_admin(admin_url, args.admin_user, args.admin_password, args.insecure)
    wm = login_webmail(base_url, args.user, args.password, args.insecure)
    run_signature_and_banner_flow(admin_url, base_url, sess, wm, args.user)
    run_mcp_checks(admin_url, sess)
    run_mail_merge_flow(admin_url, base_url, sess, wm, args.user)

    passed = sum(1 for _name, ok, _detail in RESULTS if ok)
    total = len(RESULTS)
    print(f"\nSummary: {passed}/{total} checks passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
