#!/usr/bin/env python3
"""Live E2E suite for SMTP Honeypot / Spam Traps, auto Bayes training, IP/domain blocking, and SIEM audit."""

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
    form_data: dict[str, str] | None = None,
) -> HTTPResp:
    data: bytes | None = None
    hdrs = dict(headers or {})
    if form_data is not None:
        data = urllib.parse.urlencode(form_data).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif payload is not None:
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
        raise RuntimeError(f"missing CSRF cookie after admin login (cookies: {[c.name for c in cj]})")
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
        client.ehlo("e2e-trap-probe.example")
        code_m, msg_m = client.mail(mail_from)
        if code_m >= 400:
            return code_m, msg_m.decode("utf-8", "replace")
        code_r, msg_r = client.rcpt(rcpt_to)
        if code_r >= 400:
            return code_r, msg_r.decode("utf-8", "replace")
        code_d, msg_d = client.data(body.encode("utf-8"))
        return code_d, msg_d.decode("utf-8", "replace")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Live E2E test for SMTP Honeypot / Spam Traps")
    p.add_argument("--admin-base", default="https://admin.hermesdns.com")
    p.add_argument("--smtp-host", default="mail.hermesdns.com")
    p.add_argument("--smtp-port", type=int, default=25)
    p.add_argument("--admin-user", default="postmaster@hermesdns.com")
    p.add_argument("--admin-pass", required=True)
    p.add_argument("--domain", default="hermesdns.com")
    p.add_argument("--existing-user", default="alice@hermesdns.com")
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    sess = admin_login(args.admin_base.rstrip("/"), args.admin_user, args.admin_pass, args.insecure)
    base = args.admin_base.rstrip("/")
    token = secrets.token_hex(4)
    trap_addr = f"e2e-trap-{token}@{args.domain}"
    sender_domain = f"e2e-trap-{token}.invalid"
    sender_addr = f"bot@{sender_domain}"

    orig_st, orig_cfg = api_json(sess, "GET", f"{base}/admin/spam-traps/settings")
    record("get_settings", orig_st == 200 and isinstance(orig_cfg, dict), f"status={orig_st}")
    trap_id = 0
    hit_ip = ""

    try:
        st_cfg, _ = api_json(
            sess,
            "PUT",
            f"{base}/admin/spam-traps/settings",
            {
                "enabled": True,
                "default_smtp_action": "sink",
                "auto_train_bayes": True,
                "bayes_weight": 1,
                "auto_block_ip": True,
                "block_ip_threshold": 1,
                "block_ip_ttl_hours": 1,
                "auto_block_domain": True,
                "block_domain_threshold": 1,
                "block_window_minutes": 60,
                "protect_free_providers": True,
            },
        )
        record("enable_settings", st_cfg == 200, f"status={st_cfg}")

        st_col, _ = api_json(sess, "POST", f"{base}/admin/spam-traps", {"address": args.existing_user, "trap_type": "pristine"})
        record("collision_rejected_existing_user", st_col == 400, f"status={st_col}")

        st_cr, created = api_json(
            sess,
            "POST",
            f"{base}/admin/spam-traps",
            {"address": trap_addr, "trap_type": "pristine", "smtp_action": "sink", "note": "e2e"},
        )
        ok_cr = st_cr == 201 and isinstance(created, dict) and int(created.get("id", 0)) > 0
        if ok_cr and isinstance(created, dict):
            trap_id = int(created["id"])
        record("create_spam_trap", ok_cr, f"status={st_cr} trap={trap_addr}")

        st_dry, dry_res = api_json(
            sess,
            "POST",
            f"{base}/admin/spam-traps/test",
            {"address": trap_addr, "mail_from": sender_addr, "remote_ip": "198.51.100.42"},
        )
        record(
            "dry_run_test",
            st_dry == 200 and isinstance(dry_res, dict) and dry_res.get("matched_trap") is True,
            f"status={st_dry} res={dry_res}",
        )

        st_sim, sim_res = api_json(
            sess,
            "POST",
            f"{base}/admin/mailflow/simulate",
            {"from": sender_addr, "recipients": [trap_addr], "subject": "E2E trap sim", "body": "simulation body"},
        )
        sim_steps = sim_res.get("steps", []) if isinstance(sim_res, dict) else []
        has_stage = any(isinstance(s, dict) and s.get("stage") == "spam_trap" for s in sim_steps)
        record("mailflow_simulator_stage", st_sim == 200 and has_stage, f"status={st_sim}")

        msg_body = (
            f"From: <{sender_addr}>\r\n"
            f"To: <{trap_addr}>\r\n"
            f"Subject: E2E Honeypot Probe {token}\r\n"
            f"Message-ID: <e2e-trap-{token}@{sender_domain}>\r\n"
            f"\r\n"
            f"Unique spam trap verification body {token} with enough tokens for automatic Bayes training.\r\n"
        )
        code, detail = send_smtp_probe(args.smtp_host, args.smtp_port, sender_addr, trap_addr, msg_body)
        record("smtp_trap_silent_sink", code == 250, f"code={code} detail={detail}")

        st_hits, hits_raw = api_json(sess, "GET", f"{base}/admin/spam-traps/hits?trap_id={trap_id}&limit=10")
        hits = hits_raw if isinstance(hits_raw, list) else []
        first_hit = hits[0] if hits and isinstance(hits[0], dict) else {}
        hit_ip = str(first_hit.get("remote_ip", ""))
        record(
            "hit_recorded_and_bayes_trained",
            st_hits == 200 and len(hits) >= 1 and first_hit.get("bayes_trained") is True,
            f"hits={len(hits)} bayes={first_hit.get('bayes_trained')} ip={hit_ip} skip={first_hit.get('bayes_skipped_reason')}",
        )

        st_aud, aud_raw = api_json(sess, "GET", f"{base}/admin/audit?action=security.spam_trap.hit&limit=10")
        aud_items = aud_raw.get("events", []) if isinstance(aud_raw, dict) else (aud_raw if isinstance(aud_raw, list) else [])
        found_aud = any(isinstance(ev, dict) and ev.get("target") == trap_addr for ev in aud_items)
        record("siem_audit_event_recorded", st_aud == 200 and found_aud, f"status={st_aud} count={len(aud_items)}")

        st_blk, blk_raw = api_json(sess, "GET", f"{base}/admin/spam-traps/blocked-ips")
        blk_list = blk_raw if isinstance(blk_raw, list) else []
        ip_listed = bool(hit_ip) and any(isinstance(b, dict) and b.get("ip") == hit_ip for b in blk_list)
        record("auto_ip_block_listed", st_blk == 200 and (ip_listed or hit_ip in ("127.0.0.1", "::1")), f"ip={hit_ip} listed={ip_listed}")

        sa_resp = http_req(sess.opener, "GET", f"{base}/admin/ui/sender-access")
        sa_html = sa_resp.body.decode("utf-8", errors="replace")
        dom_blocked = sender_domain in sa_html
        record("auto_domain_block_in_sender_access", sa_resp.status == 200 and dom_blocked, f"status={sa_resp.status} domain={sender_domain} blocked={dom_blocked}")

        if ip_listed and hit_ip:
            code2, detail2 = send_smtp_probe(args.smtp_host, args.smtp_port, f"other@{sender_domain}", trap_addr, msg_body)
            record("blocked_ip_rejected_at_mail_from", code2 >= 500, f"code={code2} detail={detail2}")

    finally:
        if hit_ip and hit_ip not in ("127.0.0.1", "::1"):
            api_json(sess, "DELETE", f"{base}/admin/spam-traps/blocked-ips/{urllib.parse.quote(hit_ip, safe='')}")
        http_req(
            sess.opener,
            "POST",
            f"{base}/admin/ui/sender-access/delete",
            headers={"X-CSRF-Token": sess.csrf},
            form_data={"pattern": sender_domain},
        )
        if trap_id > 0:
            api_json(sess, "DELETE", f"{base}/admin/spam-traps/{trap_id}")
        if isinstance(orig_cfg, dict):
            api_json(sess, "PUT", f"{base}/admin/spam-traps/settings", orig_cfg)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSummary: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
