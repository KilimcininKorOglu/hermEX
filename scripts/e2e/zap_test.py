#!/usr/bin/env python3
"""Live E2E suite for Zero-Hour Auto Purge (ZAP)."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import http.cookiejar
import json
import secrets
import ssl
import sys
import time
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


def parse_json_list(resp: HTTPResp) -> list[dict[str, object]]:
    raw = resp.body.decode("utf-8", errors="replace").strip()
    if not raw:
        return []
    obj = json.loads(raw)
    if not isinstance(obj, list):
        return []
    return [x for x in obj if isinstance(x, dict)]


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


def webmail_login(mail_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{mail_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed for {user}: HTTP {resp.status}")
    return Session(opener=opener, cj=cj, csrf=csrf_from_jar(cj))


def wait_for_inbox_subject(sess: Session, mail_url: str, subject: str) -> bool:
    hdrs = {"X-CSRF-Token": sess.csrf} if sess.csrf else {}
    for _attempt in range(20):
        resp = request(sess.opener, "GET", f"{mail_url}/api/v1/mail/inbox?limit=25", headers=hdrs)
        if resp.status == 200:
            emails = parse_json_obj(resp).get("emails")
            if isinstance(emails, list):
                for item in emails:
                    if isinstance(item, dict) and str(item.get("subject", "")) == subject:
                        return True
        time.sleep(0.5)
    return False


def delete_matching_messages(sess: Session, mail_url: str, folder: str, subject: str) -> None:
    hdrs = {"X-CSRF-Token": sess.csrf} if sess.csrf else {}
    resp = request(sess.opener, "GET", f"{mail_url}/api/v1/mail/{folder}?limit=30", headers=hdrs)
    if resp.status != 200:
        return
    emails = parse_json_obj(resp).get("emails")
    if not isinstance(emails, list):
        return
    for item in emails:
        if isinstance(item, dict) and str(item.get("subject", "")) == subject and item.get("id"):
            msg_id = urllib.parse.quote(str(item["id"]))
            request(sess.opener, "DELETE", f"{mail_url}/api/v1/mail/delete?id={msg_id}", headers=hdrs)


def find_domain_id(adm: Session, admin_url: str, name: str) -> int:
    resp = request(adm.opener, "GET", f"{admin_url}/admin/domains")
    for item in parse_json_list(resp):
        if str(item.get("name", "")).lower() == name.lower():
            val = item.get("id", 0)
            return int(val) if isinstance(val, (int, float, str)) else 0
    return 0


def check_rbac_roles(admin_url: str, args: argparse.Namespace, primary_domain_id: int) -> None:
    unauth_op, _cj = build_opener(args.insecure)
    unauth = request(unauth_op, "GET", f"{admin_url}/admin/zap/jobs")
    record("unauth_rejected_401", unauth.status == 401, f"HTTP {unauth.status}")

    bob = admin_login(admin_url, args.helpdesk_user, args.helpdesk_password, args.insecure)
    bob_api = request(bob.opener, "GET", f"{admin_url}/admin/zap/jobs")
    bob_ui = request(bob.opener, "GET", f"{admin_url}/admin/ui/zap")
    record("helpdesk_forbidden_403", bob_api.status == 403 and bob_ui.status == 403, f"api={bob_api.status} ui={bob_ui.status}")

    aud = admin_login(admin_url, args.auditor_user, args.auditor_password, args.insecure)
    aud_hdr = {"X-CSRF-Token": aud.csrf}
    aud_jobs = request(aud.opener, "GET", f"{admin_url}/admin/zap/jobs?limit=5")
    aud_set = request(aud.opener, "GET", f"{admin_url}/admin/zap/settings")
    aud_run = request(aud.opener, "POST", f"{admin_url}/admin/zap/jobs", aud_hdr, {"scope_type": "all", "senders": ["bad.invalid"], "dry_run": True})
    aud_put = request(aud.opener, "PUT", f"{admin_url}/admin/zap/settings", aud_hdr, {
        "enabled": True, "auto_clamav_enabled": True, "default_action": "quarantine",
        "lookback_hours": 48, "poll_interval_seconds": 300,
    })
    record(
        "auditor_read_only",
        aud_jobs.status == 200 and aud_set.status == 200 and aud_run.status == 403 and aud_put.status == 403,
        f"jobs={aud_jobs.status} set={aud_set.status} run={aud_run.status} put={aud_put.status}",
    )

    dom = admin_login(admin_url, args.other_domain_admin, args.other_domain_password, args.insecure)
    dom_hdr = {"X-CSRF-Token": dom.csrf}
    dom_all = request(dom.opener, "POST", f"{admin_url}/admin/zap/jobs", dom_hdr, {"scope_type": "all", "senders": ["bad.invalid"], "dry_run": True})
    dom_other = request(dom.opener, "POST", f"{admin_url}/admin/zap/jobs", dom_hdr, {
        "scope_type": "domain", "scope_domain_id": primary_domain_id, "senders": ["bad.invalid"], "dry_run": True,
    })
    record(
        "cross_domain_isolated_403",
        dom_all.status == 403 and dom_other.status == 403,
        f"all={dom_all.status} other_domain={dom_other.status}",
    )


def run_zap_job(adm: Session, admin_url: str, payload: dict[str, object]) -> tuple[HTTPResp, dict[str, object], list[dict[str, object]]]:
    resp = request(adm.opener, "POST", f"{admin_url}/admin/zap/jobs", {"X-CSRF-Token": adm.csrf}, payload)
    obj = parse_json_obj(resp)
    job = obj.get("job")
    items = obj.get("items")
    job_dict = job if isinstance(job, dict) else {}
    item_list = [x for x in items if isinstance(x, dict)] if isinstance(items, list) else []
    return resp, job_dict, item_list


def check_quarantine_and_rollback(adm: Session, admin_url: str, mailbox: str, url_token: str) -> tuple[int, int]:
    resp, job, items = run_zap_job(adm, admin_url, {
        "action": "quarantine", "scope_type": "mailbox", "scope_mailbox": mailbox,
        "urls": [url_token], "reason": "e2e zap quarantine",
    })
    job_id = int(job.get("id", 0)) if isinstance(job.get("id"), (int, float)) else 0
    purged = int(job.get("messages_purged", 0)) if isinstance(job.get("messages_purged"), (int, float)) else 0
    q_id = 0
    if items and isinstance(items[0].get("quarantine_id"), (int, float)):
        q_id = int(items[0]["quarantine_id"])
    av_resp = request(adm.opener, "GET", f"{admin_url}/admin/av-quarantine?limit=50")
    av_match = any(
        int(rec.get("id", 0)) == q_id and str(rec.get("direction", "")) == "zap"
        for rec in parse_json_list(av_resp)
        if isinstance(rec.get("id"), (int, float))
    )
    rb_resp = request(adm.opener, "POST", f"{admin_url}/admin/zap/jobs/{job_id}/rollback", {"X-CSRF-Token": adm.csrf}, {})
    rb_restored = parse_json_obj(rb_resp).get("restored")
    ok = resp.status == 200 and purged == 1 and q_id > 0 and av_match and rb_resp.status == 200 and rb_restored == 1
    record(
        "quarantine_and_av_record_and_rollback",
        ok,
        f"http={resp.status} purged={purged} qid={q_id} av_match={av_match} rb={rb_restored}",
    )
    return job_id, q_id


def check_soft_delete_by_attachment_sha(adm: Session, admin_url: str, mailbox: str, att_sha: str) -> None:
    resp, job, _items = run_zap_job(adm, admin_url, {
        "action": "soft_delete", "scope_type": "mailbox", "scope_mailbox": mailbox,
        "attachment_sha256": [att_sha], "reason": "e2e zap attachment sha",
    })
    job_id = int(job.get("id", 0)) if isinstance(job.get("id"), (int, float)) else 0
    purged = int(job.get("messages_purged", 0)) if isinstance(job.get("messages_purged"), (int, float)) else 0
    rb_resp = request(adm.opener, "POST", f"{admin_url}/admin/zap/jobs/{job_id}/rollback", {"X-CSRF-Token": adm.csrf}, {})
    rb_restored = parse_json_obj(rb_resp).get("restored")
    ok = resp.status == 200 and purged == 1 and rb_resp.status == 200 and rb_restored == 1
    record("soft_delete_and_rollback", ok, f"http={resp.status} purged={purged} rb={rb_restored}")


def check_settings_and_ui(adm: Session, admin_url: str, orig: dict[str, object], job_id: int) -> None:
    hdr = {"X-CSRF-Token": adm.csrf}
    bad = request(adm.opener, "PUT", f"{admin_url}/admin/zap/settings", hdr, {
        "enabled": True, "auto_clamav_enabled": True, "default_action": "invalid",
        "lookback_hours": 48, "poll_interval_seconds": 300,
    })
    orig_hours = int(orig.get("lookback_hours", 48)) if isinstance(orig.get("lookback_hours"), (int, float)) else 48
    new_hours = 36 if orig_hours != 36 else 24
    ok_set = request(adm.opener, "PUT", f"{admin_url}/admin/zap/settings", hdr, {
        "enabled": bool(orig.get("enabled", True)),
        "auto_clamav_enabled": bool(orig.get("auto_clamav_enabled", True)),
        "default_action": str(orig.get("default_action", "quarantine")),
        "lookback_hours": new_hours,
        "poll_interval_seconds": int(orig.get("poll_interval_seconds", 300)) if isinstance(orig.get("poll_interval_seconds"), (int, float)) else 300,
    })
    saved = parse_json_obj(ok_set)
    record("settings_round_trip", bad.status == 400 and ok_set.status == 200 and saved.get("lookback_hours") == new_hours, f"bad={bad.status} ok={ok_set.status}")

    ui_list = request(adm.opener, "GET", f"{admin_url}/admin/ui/zap")
    ui_det = request(adm.opener, "GET", f"{admin_url}/admin/ui/zap/{job_id}") if job_id > 0 else HTTPResp(404, {}, b"")
    record("ui_pages_200", ui_list.status == 200 and ui_det.status == 200 and "Zero-Hour Auto Purge" in ui_list.body.decode("utf-8", errors="replace"), f"list={ui_list.status} detail={ui_det.status}")


def run_checks(args: argparse.Namespace) -> None:
    admin_url = args.admin_url.rstrip("/")
    mail_url = args.base_url.rstrip("/")
    tag = f"e2ezap-{secrets.token_hex(4)}"
    subject = f"E2E ZAP {tag}"
    url_token = f"zap-{tag}.invalid"
    att_bytes = f"hermex-zap-evidence-{tag}\n".encode("utf-8")
    att_sha = hashlib.sha256(att_bytes).hexdigest()

    adm = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    alice = webmail_login(mail_url, args.user, args.password, args.insecure)
    bob_mail = webmail_login(mail_url, args.helpdesk_user, args.helpdesk_password, args.insecure)
    primary_domain = args.user.split("@", 1)[1] if "@" in args.user else "hermesdns.com"
    primary_domain_id = find_domain_id(adm, admin_url, primary_domain) or 1
    orig_set = parse_json_obj(request(adm.opener, "GET", f"{admin_url}/admin/zap/settings"))
    adm_hdr = {"X-CSRF-Token": adm.csrf}
    created_qid = 0
    job_id = 0

    try:
        check_rbac_roles(admin_url, args, primary_domain_id)

        alice_hdr = {"X-CSRF-Token": alice.csrf} if alice.csrf else {}
        send_resp = request(alice.opener, "POST", f"{mail_url}/api/v1/mail/send", alice_hdr, {
            "to": [args.helpdesk_user],
            "subject": subject,
            "body": f"ZAP check link https://{url_token}/verify",
            "attachments": [{
                "filename": "zap-test.txt",
                "contentType": "text/plain",
                "content": base64.b64encode(att_bytes).decode("ascii"),
            }],
        })
        delivered = send_resp.status == 200 and wait_for_inbox_subject(bob_mail, mail_url, subject)
        record("webmail_send_with_attachment", delivered, f"http={send_resp.status}")

        dry_resp, dry_job, _dry_items = run_zap_job(adm, admin_url, {
            "action": "quarantine", "scope_type": "mailbox", "scope_mailbox": args.helpdesk_user,
            "urls": [url_token], "dry_run": True, "reason": "e2e dry run",
        })
        dry_matched = int(dry_job.get("messages_matched", 0)) if isinstance(dry_job.get("messages_matched"), (int, float)) else 0
        dry_purged = int(dry_job.get("messages_purged", 0)) if isinstance(dry_job.get("messages_purged"), (int, float)) else 0
        record("dry_run_matches", dry_resp.status == 200 and dry_matched >= 1 and dry_purged == 0, f"matched={dry_matched} purged={dry_purged}")

        job_id, created_qid = check_quarantine_and_rollback(adm, admin_url, args.helpdesk_user, url_token)
        check_soft_delete_by_attachment_sha(adm, admin_url, args.helpdesk_user, att_sha)
        check_settings_and_ui(adm, admin_url, orig_set, job_id)
    finally:
        request(adm.opener, "PUT", f"{admin_url}/admin/zap/settings", adm_hdr, {
            "enabled": bool(orig_set.get("enabled", True)),
            "auto_clamav_enabled": bool(orig_set.get("auto_clamav_enabled", True)),
            "default_action": str(orig_set.get("default_action", "quarantine")),
            "lookback_hours": int(orig_set.get("lookback_hours", 48)) if isinstance(orig_set.get("lookback_hours"), (int, float)) else 48,
            "poll_interval_seconds": int(orig_set.get("poll_interval_seconds", 300)) if isinstance(orig_set.get("poll_interval_seconds"), (int, float)) else 300,
        })
        if created_qid > 0:
            request(adm.opener, "DELETE", f"{admin_url}/admin/av-quarantine/{created_qid}", adm_hdr)
        delete_matching_messages(bob_mail, mail_url, "inbox", subject)
        delete_matching_messages(alice, mail_url, "sent", subject)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for Zero-Hour Auto Purge (ZAP)")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--helpdesk-user", default="bob@hermesdns.com")
    parser.add_argument("--helpdesk-password", default="Vtc+k8OgTeN!^lbDJ2Yda2ok")
    parser.add_argument("--auditor-user", default="charlie@hermesdns.com")
    parser.add_argument("--auditor-password", default="YqgGVVewA_CuD1BGB^wm=fFM")
    parser.add_argument("--other-domain-admin", default="admin@sanalofis.com.tr")
    parser.add_argument("--other-domain-password", default="c%TL=XEm&CWwbE6!EY=42h=4")
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    run_checks(parse_args())
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\nZAP E2E SUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
