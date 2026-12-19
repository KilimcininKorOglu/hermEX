#!/usr/bin/env python3
"""Live E2E suite for Immutable WORM Compliance Archive (S3 Object Lock / RFC 3161)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import http.cookiejar
import json
import secrets
import ssl
import sys
import time
import urllib.error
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


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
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


def find_domain_id(adm: Session, admin_url: str, domain_name: str) -> int:
    resp = request(adm.opener, "GET", f"{admin_url}/admin/domains")
    if resp.status != 200:
        return 0
    for item in parse_json_list(resp):
        if str(item.get("domainname") or item.get("name") or item.get("Name") or "").lower() == domain_name.lower():
            return int(item.get("id") or item.get("ID") or 0)
    return 0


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


def check_rbac(admin_url: str, args: argparse.Namespace) -> None:
    anon, _cj = build_opener(args.insecure)
    r_anon = request(anon, "GET", f"{admin_url}/admin/worm/targets")
    record("rbac_anon_401", r_anon.status == 401, f"HTTP {r_anon.status}")

    hd = admin_login(admin_url, args.helpdesk_user, args.helpdesk_password, args.insecure)
    r_hd = request(hd.opener, "GET", f"{admin_url}/admin/worm/targets")
    record("rbac_helpdesk_403", r_hd.status == 403, f"HTTP {r_hd.status}")

    aud = admin_login(admin_url, args.auditor_user, args.auditor_password, args.insecure)
    r_aud_r = request(aud.opener, "GET", f"{admin_url}/admin/worm/targets")
    r_aud_w = request(aud.opener, "POST", f"{admin_url}/admin/worm/targets", headers=admin_headers(aud), payload={
        "name": "AudBlocked", "kind": "local_worm", "local_path": "/tmp/hermex-worm-aud-blocked",
        "lock_mode": "GOVERNANCE", "default_retention_days": 30, "tsa_mode": "none", "enabled": True,
    })
    record("rbac_auditor_read_only", r_aud_r.status == 200 and r_aud_w.status == 403, f"read={r_aud_r.status} write={r_aud_w.status}")

    other = admin_login(admin_url, args.other_domain_admin, args.other_domain_password, args.insecure)
    r_dom = request(other.opener, "POST", f"{admin_url}/admin/worm/targets", headers=admin_headers(other), payload={
        "name": "DomBlocked", "kind": "local_worm", "local_path": "/tmp/hermex-worm-dom-blocked",
        "lock_mode": "GOVERNANCE", "default_retention_days": 30, "tsa_mode": "none", "enabled": True,
    })
    record("rbac_domain_admin_target_403", r_dom.status == 403, f"HTTP {r_dom.status}")


def check_target_and_policy(adm: Session, admin_url: str, dom1_id: int, tag: str, local_dir: str) -> tuple[int, int]:
    hdrs = admin_headers(adm)
    r_tgt = request(adm.opener, "POST", f"{admin_url}/admin/worm/targets", headers=hdrs, payload={
        "name": f"E2E-WORM-{tag}",
        "kind": "local_worm",
        "local_path": local_dir,
        "lock_mode": "GOVERNANCE",
        "default_retention_days": 30,
        "tsa_mode": "self_signed",
        "enabled": True,
    })
    tgt = parse_json_obj(r_tgt)
    tgt_id = int(tgt.get("id") or 0)
    record("create_local_worm_target", r_tgt.status == 201 and tgt_id > 0, f"HTTP {r_tgt.status} id={tgt_id}")
    if tgt_id <= 0:
        return 0, 0

    r_test = request(adm.opener, "POST", f"{admin_url}/admin/worm/targets/{tgt_id}/test", headers=hdrs, payload={})
    test_obj = parse_json_obj(r_test)
    record("test_local_worm_target", r_test.status == 200 and test_obj.get("ok") is True, f"HTTP {r_test.status} ok={test_obj.get('ok')}")

    r_pol = request(adm.opener, "POST", f"{admin_url}/admin/worm/policies", headers=hdrs, payload={
        "name": f"E2E-Policy-{tag}",
        "scope_type": "domain",
        "scope_id": dom1_id,
        "target_id": tgt_id,
        "enabled": True,
        "source_type": "both",
        "journal_scope": "all",
        "lock_mode": "GOVERNANCE",
        "retention_days": 30,
    })
    pol = parse_json_obj(r_pol)
    pol_id = int(pol.get("id") or 0)
    r_list = request(adm.opener, "GET", f"{admin_url}/admin/worm/policies")
    listed = any(int(p.get("id") or 0) == pol_id for p in parse_json_list(r_list))
    record("policy_create_and_list", r_pol.status == 201 and pol_id > 0 and listed, f"HTTP {r_pol.status} id={pol_id} listed={listed}")
    return tgt_id, pol_id


def check_seal_verify_and_locks(adm: Session, admin_url: str, dom1_id: int, tgt_id: int, pol_id: int, tag: str) -> None:
    hdrs = admin_headers(adm)
    raw_eml = (
        f"From: alice@hermesdns.com\r\n"
        f"To: bob@hermesdns.com\r\n"
        f"Subject: WORM E2E {tag}\r\n"
        f"Message-ID: <worm-{tag}@hermesdns.com>\r\n"
        f"\r\n"
        f"Immutable compliance archive test {tag}\r\n"
    )
    want_sha = hashlib.sha256(raw_eml.encode("utf-8")).hexdigest()
    r_seal = request(adm.opener, "POST", f"{admin_url}/admin/worm/seal", headers=hdrs, payload={
        "target_id": tgt_id,
        "policy_id": pol_id,
        "source_type": "journaling",
        "scope_type": "domain",
        "scope_id": dom1_id,
        "sender": "alice@hermesdns.com",
        "recipients": ["bob@hermesdns.com"],
        "subject": f"WORM E2E {tag}",
        "message_id": f"<worm-{tag}@hermesdns.com>",
        "raw_eml": raw_eml,
    })
    rec = parse_json_obj(r_seal)
    rec_id = int(rec.get("id") or 0)
    retain_until = int(rec.get("retain_until") or 0)
    seal_ok = (
        r_seal.status == 201
        and rec_id > 0
        and str(rec.get("sha256") or "") == want_sha
        and bool(rec.get("tsa_serial"))
        and bool(rec.get("entry_hash"))
    )
    record("seal_eml_and_rfc3161", seal_ok, f"HTTP {r_seal.status} id={rec_id} sha_match={str(rec.get('sha256') or '') == want_sha}")
    if rec_id <= 0:
        return

    r_eml = request(adm.opener, "GET", f"{admin_url}/admin/worm/records/{rec_id}/eml")
    got_sha = hashlib.sha256(r_eml.body).hexdigest()
    record("download_eml_sha256", r_eml.status == 200 and got_sha == want_sha, f"HTTP {r_eml.status} match={got_sha == want_sha}")

    r_tsr = request(adm.opener, "GET", f"{admin_url}/admin/worm/records/{rec_id}/tsr")
    tsr_ok = r_tsr.status == 200 and len(r_tsr.body) > 64 and r_tsr.body[0] == 0x30
    record("download_tsr_der", tsr_ok, f"HTTP {r_tsr.status} len={len(r_tsr.body)}")

    r_ver = request(adm.opener, "POST", f"{admin_url}/admin/worm/records/{rec_id}/verify", headers=hdrs, payload={})
    ver = parse_json_obj(r_ver)
    ver_ok = (
        r_ver.status == 200
        and ver.get("ok") is True
        and ver.get("hash_ok") is True
        and ver.get("lock_ok") is True
        and ver.get("timestamp_ok") is True
    )
    record("verify_sealed_record", ver_ok, f"HTTP {r_ver.status} ok={ver.get('ok')} err={ver.get('error')}")

    r_chain = request(adm.opener, "POST", f"{admin_url}/admin/worm/targets/{tgt_id}/verify-chain", headers=hdrs, payload={})
    ch = parse_json_obj(r_chain)
    record("verify_hash_chain_initial", r_chain.status == 200 and ch.get("ok") is True and int(ch.get("count") or 0) >= 1, f"HTTP {r_chain.status} count={ch.get('count')}")

    r_short = request(adm.opener, "POST", f"{admin_url}/admin/worm/records/{rec_id}/extend-retention", headers=hdrs, payload={"retain_until": max(1, retain_until - 60)})
    record("shorten_retention_refused_400", r_short.status == 400, f"HTTP {r_short.status}")

    new_until = max(retain_until, int(time.time())) + 3600
    r_ext = request(adm.opener, "POST", f"{admin_url}/admin/worm/records/{rec_id}/extend-retention", headers=hdrs, payload={"retain_until": new_until})
    r_chain2 = request(adm.opener, "POST", f"{admin_url}/admin/worm/targets/{tgt_id}/verify-chain", headers=hdrs, payload={})
    ch2 = parse_json_obj(r_chain2)
    record("extend_retention_preserves_chain", r_ext.status == 200 and r_chain2.status == 200 and ch2.get("ok") is True, f"ext={r_ext.status} chain_ok={ch2.get('ok')}")

    r_hold_on = request(adm.opener, "POST", f"{admin_url}/admin/worm/records/{rec_id}/legal-hold", headers=hdrs, payload={"legal_hold": True})
    r_del_locked = request(adm.opener, "DELETE", f"{admin_url}/admin/worm/targets/{tgt_id}", headers=hdrs)
    r_hold_off = request(adm.opener, "POST", f"{admin_url}/admin/worm/records/{rec_id}/legal-hold", headers=hdrs, payload={"legal_hold": False})
    hold_ok = r_hold_on.status == 200 and r_del_locked.status == 409 and r_hold_off.status == 200
    record("legal_hold_blocks_target_delete", hold_ok, f"on={r_hold_on.status} del={r_del_locked.status} off={r_hold_off.status}")


def check_ui_and_mcp(adm: Session, admin_url: str, tgt_id: int, tag: str) -> None:
    r_ui = request(adm.opener, "GET", f"{admin_url}/admin/ui/worm")
    ui_text = r_ui.body.decode("utf-8", errors="replace")
    record("admin_ui_worm_page", r_ui.status == 200 and "WORM" in ui_text, f"HTTP {r_ui.status}")

    hdrs = admin_headers(adm)
    r_tok = request(adm.opener, "POST", f"{admin_url}/admin/mcp-tokens", headers=hdrs, payload={"name": f"E2E_worm_{tag}", "scope": "read", "expires_days": 1})
    tok_obj = parse_json_obj(r_tok)
    token = str(tok_obj.get("token") or "")
    info = tok_obj.get("info") if isinstance(tok_obj.get("info"), dict) else {}
    tok_id = int(info.get("id") or 0)
    if r_tok.status not in (200, 201) or not token or tok_id <= 0:
        record("mcp_read_only_worm", False, f"token HTTP {r_tok.status}")
        return
    try:
        st, ih, idata = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "hermex-e2e-worm", "version": "1.0"}},
        })
        sid = ih.get("mcp-session-id", "")
        if st != 200 or "result" not in idata:
            record("mcp_read_only_worm", False, f"init HTTP {st}")
            return
        mcp_call(adm.opener, admin_url, token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
        st_l, _hl, dl = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "list_worm_targets", "arguments": {}},
        }, sid)
        st_r, _hr, dr = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "list_worm_records", "arguments": {"target_id": tgt_id}},
        }, sid)
        st_c, _hc, dc = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "verify_worm_chain", "arguments": {"id": tgt_id}},
        }, sid)
        _sw, _hw, dw = mcp_call(adm.opener, admin_url, token, {
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "create_worm_target", "arguments": {"name": "Blocked", "kind": "local_worm", "local_path": "/tmp/hermex-worm-mcp-blocked"}},
        }, sid)
        res_l = dl.get("result") if isinstance(dl.get("result"), dict) else {}
        res_r = dr.get("result") if isinstance(dr.get("result"), dict) else {}
        res_c = dc.get("result") if isinstance(dc.get("result"), dict) else {}
        res_w = dw.get("result") if isinstance(dw.get("result"), dict) else {}
        write_blocked = "error" in dw or bool(res_w.get("isError"))
        ok = (
            st_l == 200 and not bool(res_l.get("isError"))
            and st_r == 200 and not bool(res_r.get("isError"))
            and st_c == 200 and not bool(res_c.get("isError"))
            and write_blocked
        )
        record("mcp_read_only_worm", ok, f"list={st_l} rec={st_r} chain={st_c} write_blocked={write_blocked}")
    finally:
        request(adm.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=hdrs)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for WORM Compliance Archive")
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
    tag = secrets.token_hex(4)
    local_dir = f"/tmp/hermex-worm-e2e-{tag}"
    adm = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    dom1_id = find_domain_id(adm, admin_url, args.domain)
    if dom1_id <= 0:
        print(f"Could not resolve domain ID for {args.domain}", file=sys.stderr)
        return 2
    tgt_id = 0
    pol_id = 0
    try:
        check_rbac(admin_url, args)
        tgt_id, pol_id = check_target_and_policy(adm, admin_url, dom1_id, tag, local_dir)
        if tgt_id > 0:
            check_seal_verify_and_locks(adm, admin_url, dom1_id, tgt_id, pol_id, tag)
            check_ui_and_mcp(adm, admin_url, tgt_id, tag)
    finally:
        hdrs = admin_headers(adm)
        if pol_id > 0:
            request(adm.opener, "DELETE", f"{admin_url}/admin/worm/policies/{pol_id}", headers=hdrs)
        if tgt_id > 0:
            r_del = request(adm.opener, "DELETE", f"{admin_url}/admin/worm/targets/{tgt_id}", headers=hdrs)
            record("cleanup_worm_target", r_del.status == 204, f"HTTP {r_del.status}")
    failed = [name for name, ok, _d in RESULTS if not ok]
    print(f"\nWORM ARCHIVE E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
