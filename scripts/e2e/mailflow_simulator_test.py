#!/usr/bin/env python3
"""Live E2E suite for Interactive Dry-Run Mail Flow and Rule Simulator."""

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
        with opener.open(req, timeout=20) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def parse_json_obj(resp: HTTPResp) -> dict[str, object]:
    raw = resp.body.decode("utf-8", errors="replace").strip()
    if not raw:
        return {}
    obj = json.loads(raw)
    return obj if isinstance(obj, dict) else {}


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


def admin_headers(sess: Session) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def mcp_call(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    token: str,
    payload: dict[str, object],
    session_id: str = "",
) -> tuple[int, dict[str, str], dict[str, object]]:
    hdrs = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
    }
    if session_id:
        hdrs["Mcp-Session-Id"] = session_id
    resp = request(opener, "POST", f"{admin_url}/admin/mcp", headers=hdrs, payload=payload)
    return resp.status, resp.headers, parse_mcp_payload(resp.body)


def trace_count_for_tag(adm: Session, admin_url: str, tag: str) -> int:
    q = urllib.parse.quote(tag)
    resp = request(adm.opener, "GET", f"{admin_url}/admin/message-trace?q={q}&limit=10")
    if resp.status != 200:
        return -1
    traces = parse_json_obj(resp).get("traces")
    return len(traces) if isinstance(traces, list) else 0


def check_system_admin_simulations(adm: Session, admin_url: str, user: str, tag: str) -> None:
    hdrs = admin_headers(adm)

    r_in = request(
        adm.opener,
        "POST",
        f"{admin_url}/admin/mailflow/simulate",
        headers=hdrs,
        payload={
            "from": "partner@example.org",
            "recipients": [user],
            "subject": f"E2E Inbound {tag}",
            "body": f"Normal dry-run inbound test {tag}",
            "direction": "inbound",
            "run_dns_checks": False,
            "simulated_spf": "pass",
            "simulated_dkim": "pass",
            "simulated_dmarc": "pass",
        },
    )
    in_obj = parse_json_obj(r_in)
    steps_in = in_obj.get("steps")
    ok_in = r_in.status == 200 and in_obj.get("dry_run") is True and in_obj.get("direction") == "inbound" and isinstance(steps_in, list) and len(steps_in) >= 5
    record("sysadmin_synthetic_inbound", ok_in, f"HTTP {r_in.status} action={in_obj.get('final_action')} steps={len(steps_in) if isinstance(steps_in, list) else -1}")

    r_dmarc = request(
        adm.opener,
        "POST",
        f"{admin_url}/admin/mailflow/simulate",
        headers=hdrs,
        payload={
            "from": "spoofed@example.org",
            "recipients": [user],
            "subject": f"E2E DMARC Reject {tag}",
            "body": f"DMARC policy override test {tag}",
            "direction": "inbound",
            "run_dns_checks": False,
            "simulated_spf": "fail",
            "simulated_dkim": "fail",
            "simulated_dmarc": "fail",
            "simulated_dmarc_policy": "reject",
        },
    )
    dm_obj = parse_json_obj(r_dmarc)
    antispam = dm_obj.get("antispam") if isinstance(dm_obj.get("antispam"), dict) else {}
    ok_dm = r_dmarc.status == 200 and dm_obj.get("dry_run") is True and antispam.get("dmarc_reject") is True
    record("sysadmin_dmarc_reject_override", ok_dm, f"HTTP {r_dmarc.status} final={dm_obj.get('final_action')} dmarc_reject={antispam.get('dmarc_reject')}")

    r_out = request(
        adm.opener,
        "POST",
        f"{admin_url}/admin/mailflow/simulate",
        headers=hdrs,
        payload={
            "from": user,
            "auth_user": user,
            "recipients": ["external@example.com"],
            "subject": f"E2E Outbound {tag}",
            "body": f"Egress routing test {tag}",
            "direction": "outbound",
            "run_dns_checks": False,
        },
    )
    out_obj = parse_json_obj(r_out)
    egress = out_obj.get("egress")
    ok_out = r_out.status == 200 and out_obj.get("dry_run") is True and out_obj.get("direction") == "outbound" and isinstance(egress, list) and len(egress) >= 1
    record("sysadmin_synthetic_outbound_egress", ok_out, f"HTTP {r_out.status} egress={len(egress) if isinstance(egress, list) else -1}")

    raw_eml = (
        f"From: raw-sender@example.org\r\n"
        f"To: {user}\r\n"
        f"Subject: E2E Raw EML {tag}\r\n"
        f"Message-ID: <{tag}@example.org>\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n"
        f"Raw RFC 5322 simulator body {tag}\r\n"
    )
    r_raw = request(
        adm.opener,
        "POST",
        f"{admin_url}/admin/mailflow/simulate",
        headers=hdrs,
        payload={"raw": raw_eml, "direction": "inbound", "run_dns_checks": False},
    )
    raw_obj = parse_json_obj(r_raw)
    ok_raw = r_raw.status == 200 and raw_obj.get("dry_run") is True and raw_obj.get("sender") == "raw-sender@example.org"
    record("sysadmin_raw_eml_simulate", ok_raw, f"HTTP {r_raw.status} sender={raw_obj.get('sender')}")

    r_bad = request(
        adm.opener,
        "POST",
        f"{admin_url}/admin/mailflow/simulate",
        headers=hdrs,
        payload={"from": "x@example.org", "recipients": [], "direction": "inbound"},
    )
    record("sysadmin_reject_missing_recipients", r_bad.status == 400, f"HTTP {r_bad.status}")

    r_ui = request(adm.opener, "GET", f"{admin_url}/admin/ui/mailflow-simulator")
    body_text = r_ui.body.decode("utf-8", errors="replace")
    ok_ui = r_ui.status == 200 and "/admin/ui/mailflow-simulator/run" in body_text
    record("sysadmin_ui_page_200", ok_ui, f"HTTP {r_ui.status}")


def check_rbac(admin_url: str, args: argparse.Namespace, user: str, tag: str) -> None:
    unauth_op, _cj = build_opener(args.insecure)
    r_unauth = request(unauth_op, "POST", f"{admin_url}/admin/mailflow/simulate", payload={"from": "a@example.org", "recipients": [user]})
    record("rbac_unauth_401", r_unauth.status == 401, f"HTTP {r_unauth.status}")

    aud = admin_login(admin_url, args.auditor_user, args.auditor_password, args.insecure)
    r_aud = request(
        aud.opener,
        "POST",
        f"{admin_url}/admin/mailflow/simulate",
        headers=admin_headers(aud),
        payload={"from": "audit@example.org", "recipients": [user], "subject": f"Audit {tag}", "direction": "inbound"},
    )
    record("rbac_auditor_200", r_aud.status == 200 and parse_json_obj(r_aud).get("dry_run") is True, f"HTTP {r_aud.status}")

    bob = admin_login(admin_url, args.helpdesk_user, args.helpdesk_password, args.insecure)
    r_bob = request(
        bob.opener,
        "POST",
        f"{admin_url}/admin/mailflow/simulate",
        headers=admin_headers(bob),
        payload={"from": "help@example.org", "recipients": [user], "subject": f"Helpdesk {tag}", "direction": "inbound"},
    )
    record("rbac_helpdesk_403", r_bob.status == 403, f"HTTP {r_bob.status}")

    dom = admin_login(admin_url, args.other_domain_admin, args.other_domain_password, args.insecure)
    r_own = request(
        dom.opener,
        "POST",
        f"{admin_url}/admin/mailflow/simulate",
        headers=admin_headers(dom),
        payload={"from": "partner@example.org", "recipients": [args.other_domain_user], "subject": f"Own {tag}", "direction": "inbound"},
    )
    r_foreign = request(
        dom.opener,
        "POST",
        f"{admin_url}/admin/mailflow/simulate",
        headers=admin_headers(dom),
        payload={"from": "partner@example.org", "recipients": [user], "subject": f"Cross {tag}", "direction": "inbound"},
    )
    record("rbac_domain_admin_own_200_cross_403", r_own.status == 200 and r_foreign.status == 403, f"own={r_own.status} foreign={r_foreign.status}")


def check_mcp_tool(adm: Session, admin_url: str, user: str, tag: str) -> None:
    hdrs = admin_headers(adm)
    r_tok = request(
        adm.opener,
        "POST",
        f"{admin_url}/admin/mcp-tokens",
        headers=hdrs,
        payload={"name": f"E2E_mailflow_{tag}", "scope": "read", "expires_days": 1},
    )
    tok_obj = parse_json_obj(r_tok)
    token = str(tok_obj.get("token") or "")
    info = tok_obj.get("info") if isinstance(tok_obj.get("info"), dict) else {}
    tok_id = int(info.get("id") or 0)
    if r_tok.status not in (200, 201) or not token or tok_id <= 0:
        record("mcp_token_create", False, f"HTTP {r_tok.status}")
        return
    try:
        init_st, init_hdrs, init_data = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "hermex-e2e-mailflow", "version": "1.0"},
            },
        })
        sid = init_hdrs.get("mcp-session-id", "")
        if init_st != 200 or "result" not in init_data:
            record("mcp_simulate_mail_flow", False, f"init HTTP {init_st}")
            return
        mcp_call(adm.opener, admin_url, token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
        st, _h, data = mcp_call(
            adm.opener,
            admin_url,
            token,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "simulate_mail_flow",
                    "arguments": {
                        "from": "mcp@example.org",
                        "recipients": [user],
                        "subject": f"MCP {tag}",
                        "body": f"MCP simulator call {tag}",
                        "direction": "inbound",
                    },
                },
            },
            sid,
        )
        res = data.get("result") if isinstance(data.get("result"), dict) else {}
        is_err = bool(res.get("isError"))
        content = res.get("content") if isinstance(res.get("content"), list) else []
        text = str(content[0].get("text") or "") if content and isinstance(content[0], dict) else ""
        ok = st == 200 and not is_err and '"dry_run": true' in text.lower() or (st == 200 and not is_err and '"dry_run":true' in text.lower())
        record("mcp_simulate_mail_flow", ok, f"HTTP {st} isError={is_err}")
    finally:
        request(adm.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=hdrs)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for Mail Flow Simulator")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", default="")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", default="")
    parser.add_argument("--helpdesk-user", default="bob@hermesdns.com")
    parser.add_argument("--helpdesk-password", default="Vtc+k8OgTeN!^lbDJ2Yda2ok")
    parser.add_argument("--auditor-user", default="charlie@hermesdns.com")
    parser.add_argument("--auditor-password", default="YqgGVVewA_CuD1BGB^wm=fFM")
    parser.add_argument("--other-domain-admin", default="admin@sanalofis.com.tr")
    parser.add_argument("--other-domain-password", default="c%TL=XEm&CWwbE6!EY=42h=4")
    parser.add_argument("--other-domain-user", default="elif@sanalofis.com.tr")
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    tag = f"e2esim-{secrets.token_hex(4)}"
    adm = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    before_traces = trace_count_for_tag(adm, admin_url, tag)
    check_system_admin_simulations(adm, admin_url, args.user, tag)
    check_rbac(admin_url, args, args.user, tag)
    check_mcp_tool(adm, admin_url, args.user, tag)
    after_traces = trace_count_for_tag(adm, admin_url, tag)
    record("read_only_zero_trace_created", before_traces == 0 and after_traces == 0, f"before={before_traces} after={after_traces}")
    failed = [name for name, ok, _detail in RESULTS if not ok]
    print(f"\nMAIL FLOW SIMULATOR E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
