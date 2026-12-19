#!/usr/bin/env python3
"""Live E2E suite for Automated Executive Security Brief."""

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
class Session:
    opener: urllib.request.OpenerDirector
    cj: http.cookiejar.CookieJar
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    status = "PASS" if ok else "FAIL"
    suffix = f" -> {detail}" if detail else ""
    print(f"[{status}] {name}{suffix}")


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


def request(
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
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def parse_json_obj(resp: HTTPResp) -> dict[str, object]:
    raw = resp.body.decode("utf-8", errors="replace").strip()
    if not raw:
        return {}
    obj = json.loads(raw)
    return obj if isinstance(obj, dict) else {}


def parse_json_list(resp: HTTPResp) -> list[dict[str, object]]:
    raw = resp.body.decode("utf-8", errors="replace").strip()
    if not raw:
        return []
    obj = json.loads(raw)
    if not isinstance(obj, list):
        return []
    return [x for x in obj if isinstance(x, dict)]


def parse_mcp_payload(body: bytes) -> dict[str, object]:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    if text.startswith("{"):
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {}
    for line in text.splitlines():
        if line.startswith("data:"):
            raw = line[5:].strip()
            if raw.startswith("{"):
                obj = json.loads(raw)
                return obj if isinstance(obj, dict) else {}
    return {}


def csrf_from_jar(cj: http.cookiejar.CookieJar) -> str:
    for cookie in cj:
        if "csrf" in cookie.name.lower():
            return cookie.value
    return ""


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"admin login failed for {user}: HTTP {resp.status}")
    return Session(opener=opener, cj=cj, csrf=csrf_from_jar(cj))


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed for {user}: HTTP {resp.status}")
    return Session(opener=opener, cj=cj, csrf=csrf_from_jar(cj))


def admin_headers(sess: Session) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def delete_matching_inbox_mail(base_url: str, user: str, password: str, tag: str, insecure: bool) -> None:
    if not (base_url and user and password):
        return
    sess = webmail_login(base_url, user, password, insecure)
    hdrs = admin_headers(sess)
    resp = request(sess.opener, "GET", f"{base_url}/api/v1/mail/inbox?limit=25", headers=hdrs)
    if resp.status != 200:
        return
    emails = parse_json_obj(resp).get("emails")
    if not isinstance(emails, list):
        return
    for item in emails:
        if isinstance(item, dict) and tag in str(item.get("subject", "")) and item.get("id"):
            msg_id = urllib.parse.quote(str(item["id"]))
            request(sess.opener, "DELETE", f"{base_url}/api/v1/mail/delete?id={msg_id}", headers=hdrs)


def find_domain_id(adm: Session, admin_url: str, name: str) -> int:
    resp = request(adm.opener, "GET", f"{admin_url}/admin/domains")
    for item in parse_json_list(resp):
        dname = str(item.get("name") or item.get("Name") or "")
        if dname.lower() == name.lower():
            return int(item.get("id") or item.get("ID") or 0)
    return 0


def check_crud_preview_send_and_artifacts(adm: Session, admin_url: str, base_url: str, args: argparse.Namespace, dom_id: int, tag: str) -> None:
    hdrs = admin_headers(adm)
    pol_name = f"E2E Brief {tag}"
    pol_id = 0
    try:
        r_prev = request(
            adm.opener,
            "POST",
            f"{admin_url}/admin/executive-brief/preview",
            headers=hdrs,
            payload={"scope_type": "domain", "scope_id": dom_id, "lookback_days": 7, "lang": "tr", "live_dns_checks": True},
        )
        prev = parse_json_obj(r_prev)
        comp = prev.get("compliance") if isinstance(prev.get("compliance"), dict) else {}
        ok_prev = r_prev.status == 200 and isinstance(comp.get("average_score"), int) and isinstance(prev.get("threats"), dict) and isinstance(prev.get("dlp"), dict) and isinstance(prev.get("quota"), dict)
        record("sysadmin_preview_live_dns", ok_prev, f"HTTP {r_prev.status} score={comp.get('average_score')}")

        r_create = request(
            adm.opener,
            "POST",
            f"{admin_url}/admin/executive-brief/policies",
            headers=hdrs,
            payload={
                "name": pol_name,
                "scope_type": "domain",
                "scope_id": dom_id,
                "enabled": True,
                "day_of_week": 1,
                "hour_utc": 8,
                "minute_utc": 0,
                "lang": "tr",
                "auto_include_admins": False,
                "extra_recipients": [args.user],
                "include_pdf": True,
                "live_dns_checks": False,
                "lookback_days": 7,
            },
        )
        created = parse_json_obj(r_create)
        pol_id = int(created.get("id") or 0)
        record("sysadmin_policy_create", r_create.status == 201 and pol_id > 0, f"HTTP {r_create.status} id={pol_id}")

        r_list = request(adm.opener, "GET", f"{admin_url}/admin/executive-brief/policies")
        listed = any(int(item.get("id") or 0) == pol_id for item in parse_json_list(r_list))
        record("sysadmin_policy_list", r_list.status == 200 and listed, f"HTTP {r_list.status} listed={listed}")

        r_upd = request(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/executive-brief/policies/{pol_id}",
            headers=hdrs,
            payload={
                "name": f"{pol_name} TR",
                "scope_type": "domain",
                "scope_id": dom_id,
                "enabled": True,
                "day_of_week": 2,
                "hour_utc": 9,
                "minute_utc": 0,
                "lang": "tr",
                "auto_include_admins": False,
                "extra_recipients": [args.user],
                "include_pdf": True,
                "live_dns_checks": False,
                "lookback_days": 7,
            },
        )
        record("sysadmin_policy_update", r_upd.status == 200, f"HTTP {r_upd.status}")

        r_send = request(adm.opener, "POST", f"{admin_url}/admin/executive-brief/policies/{pol_id}/send", headers=hdrs, payload={})
        send_obj = parse_json_obj(r_send)
        run = send_obj.get("run") if isinstance(send_obj.get("run"), dict) else {}
        run_id = int(run.get("id") or 0)
        ok_send = r_send.status == 200 and run_id > 0 and run.get("status") == "sent" and int(run.get("delivered_count") or 0) == 1
        record("sysadmin_send_email_and_run", ok_send, f"HTTP {r_send.status} run={run_id} status={run.get('status')} delivered={run.get('delivered_count')}")

        if run_id > 0:
            r_html = request(adm.opener, "GET", f"{admin_url}/admin/executive-brief/runs/{run_id}/html")
            record("sysadmin_run_html_200", r_html.status == 200 and tag.encode("utf-8") in r_html.body, f"HTTP {r_html.status} bytes={len(r_html.body)}")
            r_pdf = request(adm.opener, "GET", f"{admin_url}/admin/executive-brief/runs/{run_id}/pdf")
            ok_pdf = r_pdf.status == 200 and "application/pdf" in r_pdf.headers.get("content-type", "") and r_pdf.body.startswith(b"%PDF-1.4")
            record("sysadmin_run_pdf_14", ok_pdf, f"HTTP {r_pdf.status} bytes={len(r_pdf.body)}")

        r_ui = request(adm.opener, "GET", f"{admin_url}/admin/ui/executive-brief")
        record("sysadmin_ui_page_200", r_ui.status == 200 and b"/admin/ui/executive-brief/policies" in r_ui.body, f"HTTP {r_ui.status}")
    finally:
        if pol_id > 0:
            r_del = request(adm.opener, "DELETE", f"{admin_url}/admin/executive-brief/policies/{pol_id}", headers=hdrs)
            record("sysadmin_policy_delete_cleanup", r_del.status == 204, f"HTTP {r_del.status}")
        delete_matching_inbox_mail(base_url, args.user, args.password, tag, args.insecure)


def check_rbac(admin_url: str, args: argparse.Namespace, dom1_id: int, dom2_id: int) -> None:
    unauth_op, _cj = build_opener(args.insecure)
    r_unauth = request(unauth_op, "GET", f"{admin_url}/admin/executive-brief/policies")
    record("rbac_unauth_401", r_unauth.status == 401, f"HTTP {r_unauth.status}")

    aud = admin_login(admin_url, args.auditor_user, args.auditor_password, args.insecure)
    r_aud_list = request(aud.opener, "GET", f"{admin_url}/admin/executive-brief/policies")
    r_aud_prev = request(aud.opener, "POST", f"{admin_url}/admin/executive-brief/preview", headers=admin_headers(aud), payload={"scope_type": "domain", "scope_id": dom1_id, "lookback_days": 7})
    r_aud_write = request(aud.opener, "POST", f"{admin_url}/admin/executive-brief/policies", headers=admin_headers(aud), payload={"name": "Nope", "scope_type": "global", "auto_include_admins": True, "lookback_days": 7})
    record("rbac_auditor_read_only", r_aud_list.status == 200 and r_aud_prev.status == 200 and r_aud_write.status == 403, f"list={r_aud_list.status} prev={r_aud_prev.status} write={r_aud_write.status}")

    bob = admin_login(admin_url, args.helpdesk_user, args.helpdesk_password, args.insecure)
    r_bob = request(bob.opener, "GET", f"{admin_url}/admin/executive-brief/policies")
    record("rbac_helpdesk_403", r_bob.status == 403, f"HTTP {r_bob.status}")

    dom = admin_login(admin_url, args.other_domain_admin, args.other_domain_password, args.insecure)
    r_own = request(dom.opener, "POST", f"{admin_url}/admin/executive-brief/preview", headers=admin_headers(dom), payload={"scope_type": "domain", "scope_id": dom2_id, "lookback_days": 7})
    r_cross = request(dom.opener, "POST", f"{admin_url}/admin/executive-brief/preview", headers=admin_headers(dom), payload={"scope_type": "domain", "scope_id": dom1_id, "lookback_days": 7})
    r_glob = request(dom.opener, "POST", f"{admin_url}/admin/executive-brief/preview", headers=admin_headers(dom), payload={"scope_type": "global", "lookback_days": 7})
    record("rbac_domain_admin_scoped", r_own.status == 200 and r_cross.status == 403 and r_glob.status == 403, f"own={r_own.status} cross={r_cross.status} global={r_glob.status}")


def mcp_call(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    token: str,
    payload: dict[str, object],
    session_id: str = "",
) -> tuple[int, dict[str, str], dict[str, object]]:
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    if session_id:
        hdrs["Mcp-Session-Id"] = session_id
    resp = request(opener, "POST", f"{admin_url}/admin/mcp", headers=hdrs, payload=payload)
    return resp.status, resp.headers, parse_mcp_payload(resp.body)


def check_mcp_read_only(adm: Session, admin_url: str, dom_id: int, tag: str) -> None:
    hdrs = admin_headers(adm)
    r_tok = request(adm.opener, "POST", f"{admin_url}/admin/mcp-tokens", headers=hdrs, payload={"name": f"E2E_eb_{tag}", "scope": "read", "expires_days": 1})
    tok_obj = parse_json_obj(r_tok)
    token = str(tok_obj.get("token") or "")
    info = tok_obj.get("info") if isinstance(tok_obj.get("info"), dict) else {}
    tok_id = int(info.get("id") or 0)
    if r_tok.status not in (200, 201) or not token or tok_id <= 0:
        record("mcp_preview_executive_brief", False, f"token HTTP {r_tok.status}")
        return
    try:
        st, ih, idata = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "hermex-e2e-eb", "version": "1.0"}},
        })
        sid = ih.get("mcp-session-id", "")
        if st != 200 or "result" not in idata:
            record("mcp_preview_executive_brief", False, f"init HTTP {st}")
            return
        mcp_call(adm.opener, admin_url, token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
        st2, _h, data2 = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "preview_executive_brief", "arguments": {"scope_type": "domain", "scope_id": dom_id, "lookback_days": 7, "lang": "tr"}},
        }, sid)
        res = data2.get("result") if isinstance(data2.get("result"), dict) else {}
        ok = st2 == 200 and not bool(res.get("isError"))
        record("mcp_preview_executive_brief", ok, f"HTTP {st2} isError={bool(res.get('isError'))}")
    finally:
        request(adm.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=hdrs)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for Automated Executive Security Brief")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", default="")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", default="")
    parser.add_argument("--domain", default="hermesdns.com")
    parser.add_argument("--other-domain", default="sanalofis.com.tr")
    parser.add_argument("--helpdesk-user", default="bob@hermesdns.com")
    parser.add_argument("--helpdesk-password", default="Vtc+k8OgTeN!^lbDJ2Yda2ok")
    parser.add_argument("--auditor-user", default="charlie@hermesdns.com")
    parser.add_argument("--auditor-password", default="YqgGVVewA_CuD1BGB^wm=fFM")
    parser.add_argument("--other-domain-admin", default="admin@sanalofis.com.tr")
    parser.add_argument("--other-domain-password", default="c%TL=XEm&CWwbE6!EY=42h=4")
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    tag = f"e2ebrief-{secrets.token_hex(4)}"
    adm = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    dom1_id = find_domain_id(adm, admin_url, args.domain)
    dom2_id = find_domain_id(adm, admin_url, args.other_domain)
    if dom1_id <= 0 or dom2_id <= 0:
        print(f"Could not resolve domain IDs: {args.domain}={dom1_id}, {args.other_domain}={dom2_id}", file=sys.stderr)
        return 2
    check_crud_preview_send_and_artifacts(adm, admin_url, base_url, args, dom1_id, tag)
    check_rbac(admin_url, args, dom1_id, dom2_id)
    check_mcp_read_only(adm, admin_url, dom1_id, tag)
    failed = [name for name, ok, _d in RESULTS if not ok]
    print(f"\nEXECUTIVE BRIEF E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
