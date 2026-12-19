#!/usr/bin/env python3
"""Live E2E suite for Phishing Simulation and Security Awareness Campaigns."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import re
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
    raw_body: bytes | None = None,
) -> HTTPResp:
    data = raw_body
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
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def parse_json_list(resp: HTTPResp) -> list[dict[str, object]]:
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    if not isinstance(obj, list):
        return []
    return [item for item in obj if isinstance(item, dict)]


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed for {user}: HTTP {resp.status}")
    return Session(opener, cj, cookie_val(cj, "hermex_admin_csrf"))


def admin_headers(sess: Session) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"webmail login failed for {user}: HTTP {resp.status}")
    return Session(opener, cj, cookie_val(cj, "hermex_csrf"))


def find_domain_id(adm: Session, admin_url: str, domain_name: str) -> int:
    resp = request(adm.opener, "GET", f"{admin_url}/admin/domains")
    if resp.status != 200:
        return 0
    for item in parse_json_list(resp):
        if str(item.get("domainname") or item.get("name") or item.get("Name") or "").lower() == domain_name.lower():
            return int(item.get("id") or item.get("ID") or 0)
    return 0


def find_message_by_subject(wm: Session, base_url: str, folder: str, subject_needle: str) -> str:
    resp = request(wm.opener, "GET", f"{base_url}/api/v1/mail/{folder}?limit=30")
    if resp.status != 200:
        return ""
    data = parse_json_obj(resp)
    msgs = data.get("emails") if isinstance(data.get("emails"), list) else []
    for item in msgs:
        if isinstance(item, dict) and subject_needle in str(item.get("subject") or ""):
            return str(item.get("id") or "")
    return ""


def extract_sim_token(wm: Session, base_url: str, msg_id: str) -> str:
    q = urllib.parse.urlencode({"id": msg_id})
    resp = request(wm.opener, "GET", f"{base_url}/api/v1/mail/source?{q}")
    if resp.status != 200:
        return ""
    text = resp.body.decode("utf-8", errors="replace")
    m = re.search(r"(?im)^X-Hermex-Simulation:\s*([0-9a-f]{64})\s*$", text)
    return m.group(1) if m else ""


def parse_mcp_payload(body: bytes) -> dict[str, object]:
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    if text.startswith("{"):
        return json.loads(text)
    for line in reversed(text.splitlines()):
        if line.startswith("data:"):
            candidate = line[5:].strip()
            if candidate.startswith("{"):
                return json.loads(candidate)
    return {}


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


def check_templates(adm: Session, admin_url: str, dom1_id: int, tag: str) -> int:
    hdrs = admin_headers(adm)
    r_list = request(adm.opener, "GET", f"{admin_url}/admin/phishing-sim/templates")
    tpls = parse_json_list(r_list)
    builtin_ok = r_list.status == 200 and len(tpls) >= 4
    record("builtin_templates_present", builtin_ok, f"HTTP {r_list.status} count={len(tpls)}")

    r_imm = request(adm.opener, "DELETE", f"{admin_url}/admin/phishing-sim/templates/1", headers=hdrs)
    record("builtin_template_immutable", r_imm.status == 409, f"HTTP {r_imm.status}")

    r_create = request(adm.opener, "POST", f"{admin_url}/admin/phishing-sim/templates", headers=hdrs, payload={
        "name": f"E2E Cred {tag}",
        "mode": "credential_harvest",
        "lang": "tr",
        "sender_name": "BT Guvenlik Sim",
        "sender_email": "sim-notice@security-drill.example",
        "subject": f"E2E PhishSim {tag}",
        "html_body": "<p>Merhaba {{RECIPIENT}}, <a href=\"{{LINK}}\">dogrula</a></p>",
        "text_body": "Merhaba {{RECIPIENT}}: {{LINK}}",
        "training_title": "E2E Farkindalik",
        "training_body": "Parola saklanmadi.",
        "red_flags": ["Harici alan adi", "Aciliyet dili"],
        "scope_type": "domain",
        "scope_id": dom1_id,
    })
    tpl = parse_json_obj(r_create)
    tpl_id = int(tpl.get("id") or 0)
    record("custom_template_create", r_create.status == 201 and tpl_id > 0, f"HTTP {r_create.status} id={tpl_id}")
    return tpl_id


def check_campaign_end_to_end(
    adm: Session,
    wm: Session,
    admin_url: str,
    base_url: str,
    args: argparse.Namespace,
    dom1_id: int,
    tpl_id: int,
    tag: str,
) -> int:
    hdrs = admin_headers(adm)
    r_camp = request(adm.opener, "POST", f"{admin_url}/admin/phishing-sim/campaigns", headers=hdrs, payload={
        "name": f"E2E Camp {tag}",
        "template_id": tpl_id,
        "scope_type": "domain",
        "scope_id": dom1_id,
        "target_type": "users",
        "target_users": [args.user],
        "base_url": base_url,
        "lang": "tr",
    })
    camp = parse_json_obj(r_camp)
    camp_id = int(camp.get("id") or 0)
    record("campaign_create", r_camp.status == 201 and camp_id > 0, f"HTTP {r_camp.status} id={camp_id}")
    if camp_id <= 0:
        return 0

    r_launch = request(adm.opener, "POST", f"{admin_url}/admin/phishing-sim/campaigns/{camp_id}/launch", headers=hdrs, payload={})
    launch = parse_json_obj(r_launch)
    record("campaign_launch_direct", r_launch.status == 200 and int(launch.get("sent_count") or 0) == 1, f"HTTP {r_launch.status} sent={launch.get('sent_count')}")

    r_targets = request(adm.opener, "GET", f"{admin_url}/admin/phishing-sim/campaigns/{camp_id}/targets")
    targets = parse_json_list(r_targets)
    no_tok_leak = r_targets.status == 200 and len(targets) == 1 and not targets[0].get("token")
    record("targets_omit_raw_token", no_tok_leak, f"HTTP {r_targets.status} count={len(targets)}")

    msg_id = find_message_by_subject(wm, base_url, "inbox", tag)
    sim_token = extract_sim_token(wm, base_url, msg_id) if msg_id else ""
    record("delivered_to_inbox_with_header", bool(msg_id and sim_token), f"msg_id={msg_id} token_len={len(sim_token)}")
    if not (msg_id and sim_token):
        return camp_id

    verify_landing_and_report(adm, wm, admin_url, base_url, camp_id, msg_id, sim_token, tag, args.insecure)
    cleanup_message(wm, base_url, msg_id, tag)
    return camp_id


def verify_landing_and_report(
    adm: Session,
    wm: Session,
    admin_url: str,
    base_url: str,
    camp_id: int,
    msg_id: str,
    sim_token: str,
    tag: str,
    insecure: bool,
) -> None:
    anon, _cj = build_opener(insecure)
    r_bad = request(anon, "GET", f"{base_url}/phishsim/invalid-token")
    record("landing_rejects_bad_token", r_bad.status == 404, f"HTTP {r_bad.status}")

    r_get = request(anon, "GET", f"{base_url}/phishsim/{sim_token}")
    get_body = r_get.body.decode("utf-8", errors="replace")
    get_ok = (
        r_get.status == 200
        and r_get.headers.get("cache-control") == "no-store"
        and r_get.headers.get("x-frame-options") == "DENY"
        and 'autocomplete="off"' in get_body
    )
    record("landing_get_headers_and_form", get_ok, f"HTTP {r_get.status} cc={r_get.headers.get('cache-control')}")

    secret_pw = f"E2E_NEVER_STORE_{tag}!"
    form = urllib.parse.urlencode({"u": "alice", "p": secret_pw}).encode("utf-8")
    r_sub = request(
        anon, "POST", f"{base_url}/phishsim/{sim_token}/submit",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        raw_body=form,
    )
    sub_body = r_sub.body.decode("utf-8", errors="replace")
    r_ev = request(adm.opener, "GET", f"{admin_url}/admin/phishing-sim/campaigns/{camp_id}/events")
    ev_text = r_ev.body.decode("utf-8", errors="replace")
    sub_ok = r_sub.status == 200 and secret_pw not in sub_body and secret_pw not in ev_text
    record("credential_submit_no_password_stored", sub_ok, f"HTTP {r_sub.status} leaked={secret_pw in ev_text}")

    r_rep = request(wm.opener, "POST", f"{base_url}/api/v1/mail/report-phishing", payload={"id": msg_id, "comment": "e2e"})
    rep = parse_json_obj(r_rep)
    rep_ok = (
        r_rep.status == 200
        and rep.get("simulation") is True
        and rep.get("arf_sent") is False
        and int(rep.get("report_id") or 0) == 0
    )
    record("webmail_report_phishing_correlated", rep_ok, f"HTTP {r_rep.status} sim={rep.get('simulation')} arf={rep.get('arf_sent')}")

    r_met = request(adm.opener, "GET", f"{admin_url}/admin/phishing-sim/campaigns/{camp_id}/metrics")
    m = parse_json_obj(r_met)
    met_ok = (
        r_met.status == 200
        and int(m.get("delivered_count") or 0) == 1
        and int(m.get("clicked_count") or 0) == 1
        and int(m.get("submitted_count") or 0) == 1
        and int(m.get("reported_count") or 0) == 1
    )
    record("metrics_accuracy", met_ok, f"HTTP {r_met.status} clicked={m.get('clicked_count')} sub={m.get('submitted_count')} rep={m.get('reported_count')}")


def cleanup_message(wm: Session, base_url: str, orig_id: str, tag: str) -> None:
    q = urllib.parse.urlencode({"id": orig_id})
    request(wm.opener, "DELETE", f"{base_url}/api/v1/mail/delete?{q}")
    trash_id = find_message_by_subject(wm, base_url, "trash", tag)
    if trash_id:
        tq = urllib.parse.urlencode({"id": trash_id})
        request(wm.opener, "DELETE", f"{base_url}/api/v1/mail/delete?{tq}")


def check_rbac(admin_url: str, args: argparse.Namespace, dom1_id: int, camp_id: int) -> None:
    anon, _cj = build_opener(args.insecure)
    r_anon = request(anon, "GET", f"{admin_url}/admin/phishing-sim/campaigns")
    record("rbac_anon_401", r_anon.status == 401, f"HTTP {r_anon.status}")

    hd = admin_login(admin_url, args.helpdesk_user, args.helpdesk_password, args.insecure)
    r_hd = request(hd.opener, "GET", f"{admin_url}/admin/phishing-sim/campaigns")
    record("rbac_helpdesk_403", r_hd.status == 403, f"HTTP {r_hd.status}")

    aud = admin_login(admin_url, args.auditor_user, args.auditor_password, args.insecure)
    r_aud_r = request(aud.opener, "GET", f"{admin_url}/admin/phishing-sim/templates")
    r_aud_w = request(aud.opener, "POST", f"{admin_url}/admin/phishing-sim/campaigns", headers=admin_headers(aud), payload={
        "name": "AudBlocked", "template_id": 1, "scope_type": "domain", "scope_id": dom1_id, "target_type": "domain",
    })
    record("rbac_auditor_read_only", r_aud_r.status == 200 and r_aud_w.status == 403, f"read={r_aud_r.status} write={r_aud_w.status}")

    other = admin_login(admin_url, args.other_domain_admin, args.other_domain_password, args.insecure)
    r_cross = request(other.opener, "GET", f"{admin_url}/admin/phishing-sim/campaigns/{camp_id}/metrics")
    r_glob = request(other.opener, "POST", f"{admin_url}/admin/phishing-sim/templates", headers=admin_headers(other), payload={
        "name": "CrossGlob", "mode": "link_click", "lang": "en", "sender_email": "x@sim.example",
        "subject": "X", "html_body": "x", "training_title": "T", "training_body": "B", "scope_type": "global",
    })
    record("rbac_cross_domain_and_global_403", r_cross.status == 403 and r_glob.status == 403, f"cross={r_cross.status} global={r_glob.status}")


def check_mcp_read_only(adm: Session, admin_url: str, camp_id: int, tag: str) -> None:
    hdrs = admin_headers(adm)
    r_tok = request(adm.opener, "POST", f"{admin_url}/admin/mcp-tokens", headers=hdrs, payload={"name": f"E2E_psim_{tag}", "scope": "read", "expires_days": 1})
    tok_obj = parse_json_obj(r_tok)
    token = str(tok_obj.get("token") or "")
    info = tok_obj.get("info") if isinstance(tok_obj.get("info"), dict) else {}
    tok_id = int(info.get("id") or 0)
    if r_tok.status not in (200, 201) or not token or tok_id <= 0:
        record("mcp_read_only_phishsim", False, f"token HTTP {r_tok.status}")
        return
    try:
        st, ih, idata = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "hermex-e2e-psim", "version": "1.0"}},
        })
        sid = ih.get("mcp-session-id", "")
        if st != 200 or "result" not in idata:
            record("mcp_read_only_phishsim", False, f"init HTTP {st}")
            return
        mcp_call(adm.opener, admin_url, token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
        st2, _h, d2 = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "get_phishing_sim_metrics", "arguments": {"id": camp_id}},
        }, sid)
        res = d2.get("result") if isinstance(d2.get("result"), dict) else {}
        ok = st2 == 200 and not bool(res.get("isError"))
        record("mcp_read_only_phishsim", ok, f"HTTP {st2} isError={bool(res.get('isError'))}")
    finally:
        request(adm.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=hdrs)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for Phishing Simulation")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--domain", default="hermesdns.com")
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
    tag = f"e2epsim-{secrets.token_hex(4)}"
    adm = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    wm = webmail_login(base_url, args.user, args.password, args.insecure)
    dom1_id = find_domain_id(adm, admin_url, args.domain)
    if dom1_id <= 0:
        print(f"Could not resolve domain ID for {args.domain}", file=sys.stderr)
        return 2
    tpl_id = 0
    camp_id = 0
    try:
        tpl_id = check_templates(adm, admin_url, dom1_id, tag)
        if tpl_id > 0:
            camp_id = check_campaign_end_to_end(adm, wm, admin_url, base_url, args, dom1_id, tpl_id, tag)
        if camp_id > 0:
            check_rbac(admin_url, args, dom1_id, camp_id)
            check_mcp_read_only(adm, admin_url, camp_id, tag)
    finally:
        hdrs = admin_headers(adm)
        if camp_id > 0:
            request(adm.opener, "DELETE", f"{admin_url}/admin/phishing-sim/campaigns/{camp_id}", headers=hdrs)
        if tpl_id > 0:
            request(adm.opener, "DELETE", f"{admin_url}/admin/phishing-sim/templates/{tpl_id}", headers=hdrs)
    failed = [name for name, ok, _d in RESULTS if not ok]
    print(f"\nPHISHING SIM E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
