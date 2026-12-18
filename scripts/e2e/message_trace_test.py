#!/usr/bin/env python3
"""Live E2E suite for Message Trace and Delivery Timeline."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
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


def parse_json(resp: HTTPResp) -> dict[str, object]:
    raw = resp.body.decode("utf-8", errors="replace").strip()
    if not raw:
        return {}
    obj = json.loads(raw)
    return obj if isinstance(obj, dict) else {}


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


def delete_matching_messages(sess: Session, mail_url: str, folder: str, subject: str) -> None:
    hdrs = {"X-CSRF-Token": sess.csrf} if sess.csrf else {}
    resp = request(sess.opener, "GET", f"{mail_url}/api/v1/mail/{folder}?limit=20", headers=hdrs)
    if resp.status != 200:
        return
    emails = parse_json(resp).get("emails")
    if not isinstance(emails, list):
        return
    for item in emails:
        if isinstance(item, dict) and str(item.get("subject", "")) == subject and item.get("id"):
            msg_id = urllib.parse.quote(str(item["id"]))
            request(sess.opener, "DELETE", f"{mail_url}/api/v1/mail/delete?id={msg_id}", headers=hdrs)


def find_trace_by_tag(adm: Session, admin_url: str, tag: str) -> str:
    q = urllib.parse.quote(tag)
    for _attempt in range(20):
        resp = request(adm.opener, "GET", f"{admin_url}/admin/message-trace?q={q}&limit=10")
        if resp.status == 200:
            traces = parse_json(resp).get("traces")
            if isinstance(traces, list):
                for tr in traces:
                    if isinstance(tr, dict) and tr.get("trace_id"):
                        return str(tr["trace_id"])
        time.sleep(0.5)
    return ""


def check_rbac_roles(admin_url: str, args: argparse.Namespace, trace_id: str, tag: str) -> None:
    unauth_op, _cj = build_opener(args.insecure)
    unauth = request(unauth_op, "GET", f"{admin_url}/admin/message-trace")
    record("unauth_rejected_401", unauth.status == 401, f"HTTP {unauth.status}")

    bob = admin_login(admin_url, args.helpdesk_user, args.helpdesk_password, args.insecure)
    bob_api = request(bob.opener, "GET", f"{admin_url}/admin/message-trace")
    bob_ui = request(bob.opener, "GET", f"{admin_url}/admin/ui/message-trace")
    record("helpdesk_forbidden_403", bob_api.status == 403 and bob_ui.status == 403, f"api={bob_api.status} ui={bob_ui.status}")

    aud = admin_login(admin_url, args.auditor_user, args.auditor_password, args.insecure)
    aud_list = request(aud.opener, "GET", f"{admin_url}/admin/message-trace?limit=5")
    aud_set = request(aud.opener, "GET", f"{admin_url}/admin/message-trace/settings")
    aud_put = request(aud.opener, "PUT", f"{admin_url}/admin/message-trace/settings", {"X-CSRF-Token": aud.csrf}, {"enabled": True, "retention_days": 30})
    record("auditor_read_only", aud_list.status == 200 and aud_set.status == 200 and aud_put.status == 403, f"list={aud_list.status} get={aud_set.status} put={aud_put.status}")

    dom = admin_login(admin_url, args.other_domain_admin, args.other_domain_password, args.insecure)
    dom_list = request(dom.opener, "GET", f"{admin_url}/admin/message-trace?q={urllib.parse.quote(tag)}")
    dom_traces = parse_json(dom_list).get("traces")
    dom_det = request(dom.opener, "GET", f"{admin_url}/admin/message-trace/{trace_id}") if trace_id else HTTPResp(404, {}, b"")
    isolated = dom_list.status == 200 and isinstance(dom_traces, list) and len(dom_traces) == 0 and dom_det.status == 403
    record("cross_domain_isolated_403", isolated, f"list={dom_list.status} detail={dom_det.status}")


def check_trace_timeline_export_ui(adm: Session, admin_url: str, trace_id: str, tag: str) -> None:
    det = request(adm.opener, "GET", f"{admin_url}/admin/message-trace/{trace_id}")
    events = parse_json(det).get("events")
    stages = {str(e.get("stage", "")) for e in events if isinstance(e, dict)} if isinstance(events, list) else set()
    record("trace_timeline_receive_and_delivery", det.status == 200 and "receive" in stages and "delivery" in stages, f"stages={sorted(stages)}")

    csv_resp = request(adm.opener, "GET", f"{admin_url}/admin/message-trace/export?format=csv&q={urllib.parse.quote(tag)}")
    csv_text = csv_resp.body.decode("utf-8", errors="replace")
    record("export_csv_200", csv_resp.status == 200 and "trace_id" in csv_text and trace_id in csv_text, f"HTTP {csv_resp.status}")

    ui_list = request(adm.opener, "GET", f"{admin_url}/admin/ui/message-trace?q={urllib.parse.quote(tag)}")
    ui_det = request(adm.opener, "GET", f"{admin_url}/admin/ui/message-trace/{trace_id}")
    record("ui_pages_200", ui_list.status == 200 and ui_det.status == 200 and trace_id in ui_det.body.decode("utf-8", errors="replace"), f"list={ui_list.status} detail={ui_det.status}")


def run_checks(args: argparse.Namespace) -> None:
    admin_url = args.admin_url.rstrip("/")
    mail_url = args.base_url.rstrip("/")
    tag = f"e2emt-{secrets.token_hex(4)}"
    subject = f"E2E Message Trace {tag}"
    adm = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    alice = webmail_login(mail_url, args.user, args.password, args.insecure)
    bob_mail = webmail_login(mail_url, args.helpdesk_user, args.helpdesk_password, args.insecure)

    orig_set_resp = request(adm.opener, "GET", f"{admin_url}/admin/message-trace/settings")
    orig_set = parse_json(orig_set_resp)
    orig_enabled = bool(orig_set.get("enabled", True))
    orig_days = int(orig_set.get("retention_days", 30))  # type: ignore[arg-type]
    adm_hdr = {"X-CSRF-Token": adm.csrf}

    try:
        alice_hdr = {"X-CSRF-Token": alice.csrf} if alice.csrf else {}
        send_resp = request(alice.opener, "POST", f"{mail_url}/api/v1/mail/send", alice_hdr, {
            "to": [args.helpdesk_user],
            "subject": subject,
            "body": f"Message trace verification {tag}",
        })
        record("webmail_send_200", send_resp.status == 200, f"HTTP {send_resp.status}")

        trace_id = find_trace_by_tag(adm, admin_url, tag)
        record("trace_found_by_subject", bool(trace_id), f"trace_id={trace_id}")

        if trace_id:
            check_trace_timeline_export_ui(adm, admin_url, trace_id, tag)
        check_rbac_roles(admin_url, args, trace_id, tag)

        bad_set = request(adm.opener, "PUT", f"{admin_url}/admin/message-trace/settings", adm_hdr, {"enabled": True, "retention_days": 0})
        new_days = 45 if orig_days != 45 else 46
        ok_set = request(adm.opener, "PUT", f"{admin_url}/admin/message-trace/settings", adm_hdr, {"enabled": True, "retention_days": new_days})
        saved = parse_json(ok_set)
        record("settings_round_trip", bad_set.status == 400 and ok_set.status == 200 and saved.get("retention_days") == new_days, f"bad={bad_set.status} ok={ok_set.status}")
    finally:
        request(adm.opener, "PUT", f"{admin_url}/admin/message-trace/settings", adm_hdr, {"enabled": orig_enabled, "retention_days": orig_days})
        delete_matching_messages(bob_mail, mail_url, "inbox", subject)
        delete_matching_messages(alice, mail_url, "sent", subject)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for Message Trace")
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
    print(f"\nMESSAGE TRACE E2E SUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
