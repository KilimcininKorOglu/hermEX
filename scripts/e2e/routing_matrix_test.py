#!/usr/bin/env python3
"""Live E2E suite for Wildcard Subdomain and Regex Recipient Routing Matrix."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import secrets
import smtplib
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
        with opener.open(req, timeout=25) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def admin_login(admin_base: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = http_req(opener, "POST", f"{admin_base}/admin/login", payload={"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed: HTTP {resp.status} {resp.body.decode('utf-8', 'replace')}")
    csrf = ""
    for cookie in cj:
        if "csrf" in cookie.name.lower():
            csrf = cookie.value
    if not csrf:
        raise RuntimeError(f"missing CSRF cookie (cookies: {[c.name for c in cj]})")
    return Session(opener=opener, cj=cj, csrf=csrf)


def api_json(sess: Session, method: str, url: str, payload: object | None = None) -> tuple[int, object]:
    headers = {"X-CSRF-Token": sess.csrf} if method in ("POST", "PUT", "PATCH", "DELETE") else {}
    resp = http_req(sess.opener, method, url, headers=headers, payload=payload)
    raw = resp.body.decode("utf-8", errors="replace").strip()
    if not raw:
        return resp.status, None
    try:
        return resp.status, json.loads(raw)
    except json.JSONDecodeError:
        return resp.status, raw


def send_smtp_probe(host: str, port: int, mail_from: str, rcpt_to: str, body: str) -> tuple[int, str]:
    with smtplib.SMTP(host, port, timeout=20) as client:
        client.ehlo("e2e-routing-probe.example")
        code_m, msg_m = client.mail(mail_from)
        if code_m >= 400:
            return code_m, msg_m.decode("utf-8", "replace")
        code_r, msg_r = client.rcpt(rcpt_to)
        if code_r >= 400:
            return code_r, msg_r.decode("utf-8", "replace")
        code_d, msg_d = client.data(body.encode("utf-8"))
        return code_d, msg_d.decode("utf-8", "replace")


def find_domain_id(sess: Session, base: str, domain: str) -> int:
    st, doms = api_json(sess, "GET", f"{base}/admin/domains")
    if st != 200 or not isinstance(doms, list):
        raise RuntimeError(f"could not list domains: {st}")
    for d in doms:
        if isinstance(d, dict):
            name = str(d.get("Name") or d.get("name") or "")
            raw_id = d.get("ID") if d.get("ID") is not None else d.get("id")
            if name.lower() == domain.lower() and raw_id is not None:
                return int(raw_id)
    raise RuntimeError(f"domain not found: {domain}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Live E2E test for Wildcard Subdomain and Regex Recipient Routing Matrix")
    p.add_argument("--admin-base", default="https://admin.hermesdns.com")
    p.add_argument("--smtp-host", default="mail.hermesdns.com")
    p.add_argument("--smtp-port", type=int, default=25)
    p.add_argument("--admin-user", default="postmaster@hermesdns.com")
    p.add_argument("--admin-pass", required=True)
    p.add_argument("--domain", default="hermesdns.com")
    p.add_argument("--target-mailbox", default="team@hermesdns.com")
    p.add_argument("--existing-user", default="alice@hermesdns.com")
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


def check_wildcard_dns(sess: Session, base: str, dom_id: int, domain: str, want_present: bool, label: str) -> None:
    ui_resp = http_req(sess.opener, "GET", f"{base}/admin/ui/domains/{dom_id}")
    ui_ok = False
    if ui_resp.status == 200:
        has_wc = f"*.{domain}" in ui_resp.body.decode("utf-8", "replace")
        ui_ok = has_wc == want_present
    chk_st, chk_body = api_json(sess, "GET", f"{base}/admin/domains/{dom_id}/dnscheck")
    chk_ok = False
    if chk_st == 200 and isinstance(chk_body, dict):
        items = chk_body.get("items") or []
        has_item = any(isinstance(it, dict) and it.get("label") == "Wildcard MX" for it in items)
        chk_ok = has_item == want_present
    record(label, ui_ok and chk_ok, f"ui_status={ui_resp.status} ui_ok={ui_ok} dnscheck_status={chk_st} chk_ok={chk_ok}")


def create_test_rules(sess: Session, base: str, dom_id: int, domain: str, target_mbx: str, token: str) -> list[int]:
    ids: list[int] = []
    specs = [
        {
            "domain_id": dom_id,
            "name": f"e2e-block-{token}",
            "priority": 10,
            "enabled": True,
            "domain_match_mode": "wildcard_single",
            "domain_pattern": f"*.{domain}",
            "local_match_mode": "exact",
            "local_pattern": "blocked",
            "target_type": "reject",
            "reject_reason": "blocked by e2e routing matrix",
            "stop_processing": True,
        },
        {
            "domain_id": dom_id,
            "name": f"e2e-wildcard-{token}",
            "priority": 20,
            "enabled": True,
            "domain_match_mode": "wildcard_single",
            "domain_pattern": f"*.{domain}",
            "local_match_mode": "any",
            "local_pattern": "*",
            "target_type": "mailbox",
            "target_value": target_mbx,
            "target_folder": "Subdomains/${subdomain}",
            "add_headers_json": '{"X-E2E-Subdomain":"${subdomain}"}',
            "stop_processing": True,
        },
        {
            "domain_id": dom_id,
            "name": f"e2e-regex-{token}",
            "priority": 30,
            "enabled": True,
            "domain_match_mode": "exact",
            "domain_pattern": domain,
            "local_match_mode": "regex",
            "local_pattern": f"^e2e-inv-{token}-([0-9]+)$",
            "target_type": "mailbox",
            "target_value": target_mbx,
            "target_folder": "Invoices/$1",
            "stop_processing": True,
        },
    ]
    for spec in specs:
        st, body = api_json(sess, "POST", f"{base}/admin/routing-matrix", spec)
        ok = st == 201 and isinstance(body, dict) and int(body.get("id", 0)) > 0
        record(f"create_{spec['name']}", ok, f"status={st}")
        if ok and isinstance(body, dict):
            ids.append(int(body["id"]))
    return ids


def run_probes(sess: Session, base: str, args: argparse.Namespace, token: str) -> None:
    dom = args.domain
    mail_from = f"probe-{token}@ext.invalid"
    msg = f"From: {mail_from}\r\nSubject: E2E routing matrix {token}\r\n\r\nRouting matrix verification.\r\n"

    st_sim, sim_body = api_json(
        sess,
        "POST",
        f"{base}/admin/routing-matrix/simulate",
        {"recipient": f"alerts@eu.{dom}", "sender": mail_from},
    )
    sim_ok = st_sim == 200 and isinstance(sim_body, dict) and sim_body.get("matched") is True
    record("simulate_wildcard", sim_ok, f"status={st_sim}")

    code_wc, det_wc = send_smtp_probe(args.smtp_host, args.smtp_port, mail_from, f"alerts@eu.{dom}", msg)
    record("smtp_wildcard_accept", code_wc == 250, f"code={code_wc} detail={det_wc.strip()}")

    code_re, det_re = send_smtp_probe(args.smtp_host, args.smtp_port, mail_from, f"e2e-inv-{token}-2026@{dom}", msg)
    record("smtp_regex_accept", code_re == 250, f"code={code_re} detail={det_re.strip()}")

    code_blk, det_blk = send_smtp_probe(args.smtp_host, args.smtp_port, mail_from, f"blocked@eu.{dom}", msg)
    record("smtp_wildcard_reject", code_blk == 550, f"code={code_blk} detail={det_blk.strip()}")

    code_ex, det_ex = send_smtp_probe(args.smtp_host, args.smtp_port, mail_from, args.existing_user, msg)
    record("smtp_existing_untouched", code_ex == 250, f"code={code_ex} detail={det_ex.strip()}")

    st_hits, hits = api_json(sess, "GET", f"{base}/admin/routing-matrix/hits?limit=20")
    hit_ok = st_hits == 200 and isinstance(hits, list) and any(
        isinstance(h, dict) and str(h.get("original_recipient", "")).lower() == f"alerts@eu.{dom}".lower()
        for h in hits
    )
    record("hit_log_recorded", hit_ok, f"status={st_hits}")

    st_stats, stats = api_json(sess, "GET", f"{base}/admin/routing-matrix/stats?hours=24")
    record("stats_endpoint", st_stats == 200 and isinstance(stats, dict), f"status={st_stats}")


def main() -> int:
    args = parse_args()
    base = args.admin_base.rstrip("/")
    sess = admin_login(base, args.admin_user, args.admin_pass, args.insecure)
    dom_id = find_domain_id(sess, base, args.domain)
    token = secrets.token_hex(4)

    ui_resp = http_req(sess.opener, "GET", f"{base}/admin/ui/routing-matrix")
    record("ui_page_200", ui_resp.status == 200, f"status={ui_resp.status}")

    rule_ids: list[int] = []
    try:
        rule_ids = create_test_rules(sess, base, dom_id, args.domain, args.target_mailbox, token)
        check_wildcard_dns(sess, base, dom_id, args.domain, True, "dns_wildcard_present")
        if len(rule_ids) == 3:
            run_probes(sess, base, args, token)
    finally:
        for rid in rule_ids:
            api_json(sess, "DELETE", f"{base}/admin/routing-matrix/{rid}")
        check_wildcard_dns(sess, base, dom_id, args.domain, False, "dns_wildcard_cleaned")

    failed = [r for r in RESULTS if not r[1]]
    print(f"Summary: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
