#!/usr/bin/env python3
"""Live E2E suite for ClamAV quarantine actions, user quarantine portal, ARF phishing reports, and SoD."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from email import message_from_bytes
from email.message import EmailMessage
import http.cookiejar
import io
import json
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class ActorSession:
    opener: urllib.request.OpenerDirector
    hdrs: dict[str, str]


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def tls_context(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=tls_context(insecure)),
        urllib.request.HTTPCookieProcessor(cj),
    )
    return opener, cj


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    json_body: object | None = None,
    headers: dict[str, str] | None = None,
) -> HTTPResp:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with opener.open(req, timeout=25) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def parse_json(raw: bytes, default: object) -> object:
    if not raw:
        return default
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return default


def parse_json_dict(raw: bytes) -> dict[str, object]:
    val = parse_json(raw, {})
    return val if isinstance(val, dict) else {}


def admin_login(base: str, user: str, password: str, insecure: bool) -> ActorSession:
    op, cj = build_opener(insecure)
    r = http_req(op, "POST", f"{base}/admin/login", {"login": user, "password": password})
    if r.status not in (200, 204):
        raise RuntimeError(f"admin login HTTP {r.status}")
    csrf = next((c.value for c in cj if c.name == "hermex_admin_csrf"), "")
    return ActorSession(op, {"X-CSRF-Token": csrf} if csrf else {})


def web_login(mail_url: str, user: str, password: str, insecure: bool) -> ActorSession:
    op, cj = build_opener(insecure)
    r = http_req(op, "POST", f"{mail_url}/api/v1/auth/login", {"email": user, "password": password})
    if r.status != 200:
        raise RuntimeError(f"webmail login HTTP {r.status}")
    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    return ActorSession(op, {"X-CSRF-Token": csrf} if csrf else {})


def submit_eicar(host: str, sender: str, password: str, subj: str, dom: str, insecure: bool) -> None:
    eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = sender
    msg["Subject"] = subj
    msg["Message-ID"] = f"<{uuid.uuid4().hex}@{dom}>"
    msg.set_content("E2E ClamAV EICAR test body")
    msg.add_attachment(eicar.encode("ascii"), maintype="text", subtype="plain", filename="eicar-test.txt")
    ctx = tls_context(insecure)
    with smtplib.SMTP(host, 587, timeout=20) as srv:
        srv.ehlo()
        srv.starttls(context=ctx)
        srv.ehlo()
        srv.login(sender, password)
        srv.sendmail(sender, [sender], msg.as_bytes())


def poll_av_record(sess: ActorSession, admin_url: str, subj: str) -> int:
    for attempt in range(20):
        del attempt
        r = http_req(sess.opener, "GET", f"{admin_url}/admin/av-quarantine?limit=50", headers=sess.hdrs)
        rows = parse_json(r.body, []) if r.status == 200 else []
        for row in (rows if isinstance(rows, list) else []):
            if isinstance(row, dict) and row.get("Subject", row.get("subject")) == subj:
                return int(row.get("ID", row.get("id", 0)) or 0)
        time.sleep(0.5)
    return 0


def poll_inbox_id(sess: ActorSession, mail_url: str, subj_part: str) -> str:
    for attempt in range(18):
        del attempt
        emails = parse_json_dict(http_req(sess.opener, "GET", f"{mail_url}/api/v1/mail/inbox?limit=15", headers=sess.hdrs).body).get("emails")
        for it in (emails if isinstance(emails, list) else []):
            if isinstance(it, dict) and subj_part in str(it.get("subject") or "") and it.get("id"):
                return str(it["id"])
        time.sleep(0.5)
    return ""


def zip_contains_eicar(raw_zip: bytes, pwd: bytes) -> bool:
    if not raw_zip:
        return False
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        raw_inner = zf.read(zf.namelist()[0], pwd=pwd) if zf.namelist() else b""
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in raw_inner:
        return True
    parsed = message_from_bytes(raw_inner)
    return any(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in (part.get_payload(decode=True) or b"") for part in parsed.walk())


def verify_av_zip_and_sod(admin_url: str, q_id: int, op: ActorSession, ro: ActorSession) -> None:
    r_ls = http_req(ro.opener, "GET", f"{admin_url}/admin/av-quarantine", headers=ro.hdrs)
    r_in = http_req(ro.opener, "GET", f"{admin_url}/admin/av-quarantine/{q_id}", headers=ro.hdrs)
    r_dl = http_req(ro.opener, "GET", f"{admin_url}/admin/av-quarantine/{q_id}/download?format=eml", headers=ro.hdrs)
    r_rl = http_req(ro.opener, "POST", f"{admin_url}/admin/av-quarantine/{q_id}/release", {"reason": "no"}, ro.hdrs)
    record("AVQuarantine_SystemAdminRO_403_SoD", all([r_ls.status == 200, r_in.status == 403, r_dl.status == 403, r_rl.status == 403]), f"ls={r_ls.status} in={r_in.status} dl={r_dl.status} rel={r_rl.status}")

    r_opin = http_req(op.opener, "GET", f"{admin_url}/admin/av-quarantine/{q_id}", headers=op.hdrs)
    r_zip = http_req(op.opener, "GET", f"{admin_url}/admin/av-quarantine/{q_id}/download?format=zip&password=ZipPass!1", headers=op.hdrs)
    zip_ok = r_zip.status == 200 and zip_contains_eicar(r_zip.body, b"ZipPass!1")
    r_set403 = http_req(op.opener, "PUT", f"{admin_url}/admin/av-quarantine/settings", {"retain_days": 30}, op.hdrs)
    record("AVQuarantine_Operator_inspect_zip_and_settings403", all([r_opin.status == 200, zip_ok, r_set403.status == 403]), f"insp={r_opin.status} zip={zip_ok} set={r_set403.status}")


def verify_portal_and_release(admin_url: str, mail_url: str, q_id: int, subj: str, u_em: str, op_em: str, pw: str, op: ActorSession, insecure: bool) -> None:
    u_sess = web_login(mail_url, u_em, pw, insecure)
    other_sess = web_login(mail_url, op_em, pw, insecure)
    r_other = http_req(other_sess.opener, "POST", f"{mail_url}/api/v1/quarantine/av/{q_id}/request-release", {"reason": "cross user"}, other_sess.hdrs)

    r_sum = http_req(u_sess.opener, "GET", f"{mail_url}/api/v1/quarantine/summary", headers=u_sess.hdrs)
    r_av = http_req(u_sess.opener, "GET", f"{mail_url}/api/v1/quarantine/av", headers=u_sess.hdrs)
    r_req1 = http_req(u_sess.opener, "POST", f"{mail_url}/api/v1/quarantine/av/{q_id}/request-release", {"reason": "Need file"}, u_sess.hdrs)
    r_deny = http_req(op.opener, "POST", f"{admin_url}/admin/av-quarantine/{q_id}/deny-request", {"reason": "Check first"}, op.hdrs)
    r_req2 = http_req(u_sess.opener, "POST", f"{mail_url}/api/v1/quarantine/av/{q_id}/request-release", {"reason": "Approved E2E"}, u_sess.hdrs)
    r_rel = http_req(op.opener, "POST", f"{admin_url}/admin/av-quarantine/{q_id}/release", {"reason": "Verified safe"}, op.hdrs)
    mid = poll_inbox_id(u_sess, mail_url, subj) if r_rel.status == 200 else ""
    raw_txt = http_req(u_sess.opener, "GET", f"{mail_url}/api/v1/mail/export?id={urllib.parse.quote(mid)}", headers=u_sess.hdrs).body.decode("utf-8", "replace") if mid else ""
    ok = all([
        r_other.status in (403, 404),
        r_sum.status == 200,
        r_av.status == 200,
        r_req1.status == 200,
        r_deny.status == 200,
        r_req2.status == 200,
        r_rel.status == 200,
        f"X-Hermex-Quarantine-Released: id={q_id}" in raw_txt,
        "X-Forefront-Antispam-Report: SFV:SKQ;" in raw_txt,
    ])
    record("AVQuarantine_user_portal_deny_and_release", ok, f"other={r_other.status} req={r_req1.status}/{r_req2.status} deny={r_deny.status} rel={r_rel.status} inb={bool(mid)}")


def arf_contains_feedback(raw_bytes: bytes) -> bool:
    if not raw_bytes:
        return False
    if b"Feedback-Type: fraud" in raw_bytes:
        return True
    parsed = message_from_bytes(raw_bytes)
    return any(b"Feedback-Type: fraud" in (part.get_payload(decode=True) or b"") for part in parsed.walk())


def verify_phishing_arf(admin_url: str, mail_url: str, u_em: str, op_em: str, pw: str, op: ActorSession, ro: ActorSession, rep_ids: list[int], insecure: bool) -> None:
    u_sess = web_login(mail_url, u_em, pw, insecure)
    op_wsess = web_login(mail_url, op_em, pw, insecure)
    subj = f"E2E Phish {uuid.uuid4().hex[:6]}"
    http_req(op_wsess.opener, "POST", f"{mail_url}/api/v1/mail/send", {"to": [u_em], "subject": subj, "body": "Urgent password reset"}, op_wsess.hdrs)
    mid = poll_inbox_id(u_sess, mail_url, subj)
    r_rp = http_req(u_sess.opener, "POST", f"{mail_url}/api/v1/mail/report-phishing", {"id": mid, "comment": "Spoofed mail", "block_sender": False}, u_sess.hdrs) if mid else HTTPResp(0, {}, b"")
    rep_id = int(parse_json_dict(r_rp.body).get("report_id") or 0) if r_rp.status == 200 else 0
    if rep_id > 0:
        rep_ids.append(rep_id)
    arf_id = poll_inbox_id(op_wsess, mail_url, subj)
    r_arf = http_req(op_wsess.opener, "GET", f"{mail_url}/api/v1/mail/export?id={urllib.parse.quote(arf_id)}", headers=op_wsess.hdrs) if arf_id else HTTPResp(0, {}, b"")
    has_fb = arf_contains_feedback(r_arf.body)
    r_dec = http_req(op.opener, "POST", f"{admin_url}/admin/phishing-reports/{rep_id}/decide", {"status": "confirmed_phishing", "note": "Confirmed", "block_sender": False, "retrain_bayes": False}, op.hdrs) if rep_id > 0 else HTTPResp(0, {}, b"")
    r_ro = http_req(ro.opener, "POST", f"{admin_url}/admin/phishing-reports/{rep_id}/decide", {"status": "confirmed_phishing"}, ro.hdrs) if rep_id > 0 else HTTPResp(403, {}, b"")
    record("AVQuarantine_Phishing_ARF_and_triage", all([r_rp.status == 200, rep_id > 0, has_fb, r_dec.status == 200, r_ro.status == 403]), f"rep={rep_id} arf={has_fb} dec={r_dec.status} ro={r_ro.status}")


def provision_quarantine_actors(
    sys_sess: ActorSession,
    admin_url: str,
    dom: str,
    pw: str,
    created_u: list[str],
    created_r: list[int],
) -> tuple[str, str, str]:
    tag = uuid.uuid4().hex[:6]
    u_em, op_em, ro_em = f"e2equ-{tag}@{dom}", f"e2eqop-{tag}@{dom}", f"e2eqro-{tag}@{dom}"
    uids: dict[str, int] = {}
    for em in (u_em, op_em, ro_em):
        r_c = http_req(sys_sess.opener, "POST", f"{admin_url}/admin/users", {"email": em, "password": pw, "displayname": "E2E Quar"}, sys_sess.hdrs)
        if r_c.status in (200, 201):
            created_u.append(em)
        gu_obj = parse_json_dict(http_req(sys_sess.opener, "GET", f"{admin_url}/admin/users/{em}", headers=sys_sess.hdrs).body)
        uids[em] = int(gu_obj.get("id") or gu_obj.get("ID") or 0)
    for nm, perm, target in ((f"E2EQOP_{tag}", "QuarantineOperator", op_em), (f"E2EQRO_{tag}", "SystemAdminRO", ro_em)):
        rid = int(parse_json_dict(http_req(sys_sess.opener, "POST", f"{admin_url}/admin/roles", {"name": nm, "description": "e2e", "permissions": [{"name": perm}], "userIDs": [uids[target]]}, sys_sess.hdrs).body).get("id") or 0)
        if rid > 0:
            created_r.append(rid)
    return u_em, op_em, ro_em


def parse_cli() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="hermEX AV Quarantine & Phishing ARF live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--host", default="")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--tls-server-name", default="")
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def first_domain_name(sys_sess: ActorSession, admin_url: str) -> str:
    doms = parse_json(http_req(sys_sess.opener, "GET", f"{admin_url}/admin/domains", headers=sys_sess.hdrs).body, [])
    rows = [d for d in (doms if isinstance(doms, list) else []) if isinstance(d, dict)]
    return str(rows[0].get("Name") or "") if rows else ""


def main() -> int:
    args = parse_cli()
    admin_url = args.admin_url.rstrip("/")
    mail_url = args.base_url.rstrip("/")
    smtp_host = args.host or (urllib.parse.urlparse(mail_url).hostname or "")
    sys_sess = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    dom = first_domain_name(sys_sess, admin_url)

    pw = "TempQuar!2345"
    created_u: list[str] = []
    created_r: list[int] = []
    rep_ids: list[int] = []
    q_id = 0
    orig_cfg: dict[str, object] | None = None
    try:
        u_em, op_em, ro_em = provision_quarantine_actors(sys_sess, admin_url, dom, pw, created_u, created_r)
        r_gs = http_req(sys_sess.opener, "GET", f"{admin_url}/admin/av-quarantine/settings", headers=sys_sess.hdrs)
        orig_cfg = parse_json_dict(r_gs.body) if r_gs.status == 200 else None
        http_req(sys_sess.opener, "PUT", f"{admin_url}/admin/av-quarantine/settings", {"retain_days": int((orig_cfg or {}).get("retain_days") or 30), "user_av_policy": "request_release", "phishing_reporting_mailbox": op_em, "phishing_arf_enabled": True}, sys_sess.hdrs)

        op_sess = admin_login(admin_url, op_em, pw, args.insecure)
        ro_sess = admin_login(admin_url, ro_em, pw, args.insecure)
        subj = f"E2E EICAR {uuid.uuid4().hex[:6]}"
        submit_eicar(smtp_host, u_em, pw, subj, dom, args.insecure)
        q_id = poll_av_record(sys_sess, admin_url, subj)
        record("AVQuarantine_ClamAV_EICAR_captured", q_id > 0, f"qid={q_id}")
        if q_id > 0:
            verify_av_zip_and_sod(admin_url, q_id, op_sess, ro_sess)
            verify_portal_and_release(admin_url, mail_url, q_id, subj, u_em, op_em, pw, op_sess, args.insecure)
        verify_phishing_arf(admin_url, mail_url, u_em, op_em, pw, op_sess, ro_sess, rep_ids, args.insecure)
    finally:
        cleanup_quarantine(sys_sess, admin_url, rep_ids, q_id, orig_cfg, created_r, created_u)

    failed = sum(1 for item in RESULTS if not item[1])
    print(f"\nSUMMARY: {len(RESULTS) - failed}/{len(RESULTS)} passed, {failed} failed")
    return 1 if failed else 0


def cleanup_quarantine(
    sys_sess: ActorSession,
    admin_url: str,
    rep_ids: list[int],
    q_id: int,
    orig_cfg: dict[str, object] | None,
    created_r: list[int],
    created_u: list[str],
) -> None:
    for rid in rep_ids:
        http_req(sys_sess.opener, "DELETE", f"{admin_url}/admin/phishing-reports/{rid}", headers=sys_sess.hdrs)
    if q_id > 0:
        http_req(sys_sess.opener, "DELETE", f"{admin_url}/admin/av-quarantine/{q_id}", headers=sys_sess.hdrs)
    if orig_cfg is not None:
        http_req(sys_sess.opener, "PUT", f"{admin_url}/admin/av-quarantine/settings", {"retain_days": int(orig_cfg.get("retain_days") or 30), "user_av_policy": str(orig_cfg.get("user_av_policy") or "request_release"), "phishing_reporting_mailbox": str(orig_cfg.get("phishing_reporting_mailbox") or ""), "phishing_arf_enabled": bool(orig_cfg.get("phishing_arf_enabled"))}, sys_sess.hdrs)
    for rid in created_r:
        http_req(sys_sess.opener, "DELETE", f"{admin_url}/admin/roles/{rid}", headers=sys_sess.hdrs)
    for em in created_u:
        http_req(sys_sess.opener, "DELETE", f"{admin_url}/admin/users/{em}?deleteFiles=true", headers=sys_sess.hdrs)


if __name__ == "__main__":
    sys.exit(main())
