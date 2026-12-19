#!/usr/bin/env python3
"""Live E2E suite for DMARC ruf forensics, SPF flattener, and DMARC policy simulator."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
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
class Session:
    opener: urllib.request.OpenerDirector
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


def parse_obj(resp: HTTPResp) -> dict[str, object]:
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    return Session(opener, cookie_val(cj, "hermex_admin_csrf"))


def adm_hdrs(sess: Session) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def sample_ruf_eml(domain: str, marker: str, ip: str) -> str:
    return (
        f"From: dmarc@reporter.example\r\n"
        f"To: postmaster@{domain}\r\n"
        f"Subject: Report Domain: {domain} Submitter: reporter.example\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: multipart/report; report-type=feedback-report; boundary=\"e2eb\"\r\n\r\n"
        f"--e2eb\r\nContent-Type: text/plain\r\n\r\nFailure report.\r\n"
        f"--e2eb\r\nContent-Type: message/feedback-report\r\n\r\n"
        f"Feedback-Type: auth-failure\r\nUser-Agent: E2E/1.0\r\nVersion: 1\r\n"
        f"Original-Mail-From: bad@{domain}\r\nOriginal-Rcpt-To: victim@example.org\r\n"
        f"Source-IP: {ip}\r\nAuthentication-Results: mx.example.org; dmarc=fail\r\n"
        f"Auth-Failure: dmarc\r\nIdentity-Alignment: none\r\nDKIM-Domain: {domain}\r\n"
        f"Delivery-Result: reject\r\n"
        f"--e2eb\r\nContent-Type: text/rfc822-headers\r\n\r\n"
        f"From: bad@{domain}\r\nTo: victim@example.org\r\nSubject: {marker}\r\n"
        f"Authorization: Bearer secret-{marker}\r\n\r\n--e2eb--\r\n"
    )


def mcp_call(opener: urllib.request.OpenerDirector, admin_url: str, token: str, tool: str, args: dict[str, object]) -> tuple[bool, str]:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    resp = request(opener, "POST", f"{admin_url}/admin/mcp", headers=hdrs, payload=body)
    text = resp.body.decode("utf-8", errors="replace")
    if resp.status != 200:
        return False, f"HTTP {resp.status}: {text[:200]}"
    for line in text.splitlines():
        if line.startswith("data:"):
            text = line[5:].strip()
            break
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return False, text[:200]
    res = parsed.get("result") if isinstance(parsed, dict) else None
    if not isinstance(res, dict):
        return False, str(parsed)[:200]
    return not bool(res.get("isError")), str(res)[:200]


def pick_domain(adm: Session, admin_url: str, want: str) -> tuple[int, str]:
    resp = request(adm.opener, "GET", f"{admin_url}/admin/domains")
    if resp.status != 200:
        raise RuntimeError(f"list domains HTTP {resp.status}")
    items = json.loads(resp.body.decode("utf-8", errors="replace"))
    for it in items:
        if isinstance(it, dict) and str(it.get("Name", it.get("name", ""))).lower() == want.lower():
            return int(it.get("ID", it.get("id", 0))), want
    if items and isinstance(items[0], dict):
        return int(items[0].get("ID", items[0].get("id", 0))), str(items[0].get("Name", items[0].get("name", "")))
    raise RuntimeError("no domain found")


def test_ruf_lifecycle(adm: Session, admin_url: str, dom_id: int, dom_name: str) -> None:
    marker = "E2ESecretPayroll"
    ip = "198.51.100.222"
    ing = request(
        adm.opener, "POST", f"{admin_url}/admin/reports/failures/ingest",
        headers=adm_hdrs(adm), payload={"domain_id": dom_id, "raw_eml": sample_ruf_eml(dom_name, marker, ip)},
    )
    rep_id = int(parse_obj(ing).get("id", 0) or 0)
    record("ruf_ingest_201", ing.status == 201 and rep_id > 0, f"HTTP {ing.status} id={rep_id}")
    if rep_id <= 0:
        return
    try:
        red = request(adm.opener, "GET", f"{admin_url}/admin/reports/failures/{rep_id}")
        red_hdrs = str(parse_obj(red).get("OriginalHeaders", ""))
        record("ruf_pii_redacted_default", red.status == 200 and "[REDACTED]" in red_hdrs and marker not in red_hdrs and f"secret-{marker}" not in red_hdrs, f"HTTP {red.status}")
        raw = request(adm.opener, "GET", f"{admin_url}/admin/reports/failures/{rep_id}?raw=1")
        raw_hdrs = str(parse_obj(raw).get("OriginalHeaders", ""))
        record("ruf_raw_sysadmin_allowed", raw.status == 200 and marker in raw_hdrs, f"HTTP {raw.status}")
        lst = request(adm.opener, "GET", f"{admin_url}/admin/reports/failures?source_ip={ip}")
        record("ruf_filter_by_ip", lst.status == 200 and ip in lst.body.decode("utf-8", errors="replace"), f"HTTP {lst.status}")
        summ = request(adm.opener, "GET", f"{admin_url}/admin/reports/failures/summary?source_ip={ip}")
        record("ruf_summary_200", summ.status == 200 and ip in summ.body.decode("utf-8", errors="replace"), f"HTTP {summ.status}")
        csv_exp = request(adm.opener, "GET", f"{admin_url}/admin/reports/failures/export?format=csv&source_ip={ip}")
        record("ruf_export_csv", csv_exp.status == 200 and "text/csv" in csv_exp.headers.get("content-type", ""), f"HTTP {csv_exp.status}")
    finally:
        dlt = request(adm.opener, "DELETE", f"{admin_url}/admin/reports/failures/{rep_id}", headers=adm_hdrs(adm))
        record("ruf_delete_cleanup", dlt.status == 204, f"HTTP {dlt.status}")


def test_policy_and_simulator(adm: Session, admin_url: str, dom_id: int, dom_name: str) -> None:
    orig_resp = request(adm.opener, "GET", f"{admin_url}/admin/domains/{dom_id}/dmarc-policy")
    orig_obj = parse_obj(orig_resp)
    orig_pol = orig_obj.get("policy") if isinstance(orig_obj.get("policy"), dict) else {}
    record("dmarc_policy_get", orig_resp.status == 200, f"HTTP {orig_resp.status}")
    no_csrf = request(adm.opener, "PUT", f"{admin_url}/admin/domains/{dom_id}/dmarc-policy", payload={"p": "reject", "pct": 100})
    record("dmarc_policy_csrf_403", no_csrf.status == 403, f"HTTP {no_csrf.status}")
    bad = request(adm.opener, "PUT", f"{admin_url}/admin/domains/{dom_id}/dmarc-policy", headers=adm_hdrs(adm), payload={"p": "invalid", "pct": 100})
    record("dmarc_policy_invalid_400", bad.status == 400, f"HTTP {bad.status}")
    updated = {
        "p": "quarantine", "sp": "reject", "pct": 75, "adkim": "s", "aspf": "r",
        "rua_uri": f"mailto:postmaster@{dom_name}", "ruf_enabled": True,
        "ruf_uri": f"mailto:postmaster@{dom_name}", "fo": "1", "redact_ruf_pii": True,
    }
    try:
        put_r = request(adm.opener, "PUT", f"{admin_url}/admin/domains/{dom_id}/dmarc-policy", headers=adm_hdrs(adm), payload=updated)
        rec = str(parse_obj(put_r).get("record", ""))
        record("dmarc_policy_put_ruf", put_r.status == 200 and "pct=75" in rec and "ruf=" in rec, f"HTTP {put_r.status}")
        sim_r = request(adm.opener, "POST", f"{admin_url}/admin/domains/{dom_id}/dmarc-simulate", headers=adm_hdrs(adm), payload={"adkim": "r", "aspf": "r", "pct": 100, "days": 30})
        sim_obj = parse_obj(sim_r)
        record("dmarc_simulate_200", sim_r.status == 200 and isinstance(sim_obj.get("impacts"), list), f"HTTP {sim_r.status}")
    finally:
        if orig_pol:
            request(adm.opener, "PUT", f"{admin_url}/admin/domains/{dom_id}/dmarc-policy", headers=adm_hdrs(adm), payload=orig_pol)


def test_spf_and_mcp(adm: Session, admin_url: str, dom_id: int, dom_name: str) -> None:
    val_r = request(adm.opener, "POST", f"{admin_url}/admin/domains/{dom_id}/spf-validate", headers=adm_hdrs(adm), payload={"record": "v=spf1 ip4:198.51.100.1 -all"})
    val_obj = parse_obj(val_r)
    record("spf_validate_200", val_r.status == 200 and val_obj.get("valid") is True, f"HTTP {val_r.status}")
    orig_fl_r = request(adm.opener, "GET", f"{admin_url}/admin/domains/{dom_id}/spf-flattener")
    orig_fl = parse_obj(orig_fl_r).get("flattener")
    try:
        save_r = request(
            adm.opener, "PUT", f"{admin_url}/admin/domains/{dom_id}/spf-flattener",
            headers=adm_hdrs(adm), payload={"enabled": True, "source_record": "v=spf1 ip4:198.51.100.1 -all", "refresh_interval_s": 3600},
        )
        record("spf_flattener_put_200", save_r.status == 200, f"HTTP {save_r.status}")
        ref_r = request(adm.opener, "POST", f"{admin_url}/admin/domains/{dom_id}/spf-flattener/refresh", headers=adm_hdrs(adm), payload={})
        record("spf_flattener_refresh_200", ref_r.status == 200, f"HTTP {ref_r.status}")
    finally:
        if isinstance(orig_fl, dict):
            request(adm.opener, "PUT", f"{admin_url}/admin/domains/{dom_id}/spf-flattener", headers=adm_hdrs(adm), payload=orig_fl)
    test_mcp_ro_guard(adm, admin_url, dom_name)


def test_mcp_ro_guard(adm: Session, admin_url: str, dom_name: str) -> None:
    tok_r = request(adm.opener, "POST", f"{admin_url}/admin/mcp-tokens", headers=adm_hdrs(adm), payload={"name": "E2EDMARCRO", "scope": "read"})
    tok_obj = parse_obj(tok_r)
    tok_id = int(tok_obj.get("id", 0) or 0)
    token = str(tok_obj.get("token", ""))
    if not token:
        record("mcp_ro_token_create", False, f"HTTP {tok_r.status}")
        return
    try:
        ok_r, d_r = mcp_call(adm.opener, admin_url, token, "show_domain_dmarc_policy", {"domain": dom_name})
        record("mcp_ro_read_allowed", ok_r, d_r)
        ok_w, d_w = mcp_call(adm.opener, admin_url, token, "set_domain_dmarc_policy", {"domain": dom_name, "p": "reject", "pct": 100})
        record("mcp_ro_write_denied", not ok_w, d_w)
    finally:
        if tok_id > 0:
            request(adm.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=adm_hdrs(adm))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for DMARC ruf, SPF flattener, and simulator")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", default="")
    parser.add_argument("--user", default="")
    parser.add_argument("--password", default="")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    adm = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    dom_id, dom_name = pick_domain(adm, admin_url, "hermesdns.com")
    ui_dmarc = request(adm.opener, "GET", f"{admin_url}/admin/ui/dmarc-spf?domain_id={dom_id}")
    record("admin_ui_dmarc_spf_200", ui_dmarc.status == 200, f"HTTP {ui_dmarc.status}")
    ui_rep = request(adm.opener, "GET", f"{admin_url}/admin/ui/reports?kind=failure")
    record("admin_ui_reports_failure_200", ui_rep.status == 200, f"HTTP {ui_rep.status}")
    test_ruf_lifecycle(adm, admin_url, dom_id, dom_name)
    test_policy_and_simulator(adm, admin_url, dom_id, dom_name)
    test_spf_and_mcp(adm, admin_url, dom_id, dom_name)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\nDMARC/SPF TOOLS E2E SUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
