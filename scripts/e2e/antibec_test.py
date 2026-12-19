#!/usr/bin/env python3
"""Live E2E suite for External Sender Banner and Anti-BEC protection."""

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


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed for {user}: HTTP {resp.status}")
    return Session(opener=opener, cj=cj, csrf=csrf_from_jar(cj))


def admin_headers(sess: Session) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def find_domain_id(admin_url: str, sess: Session, name: str) -> int:
    resp = request(sess.opener, "GET", f"{admin_url}/admin/domains")
    for item in parse_json_list(resp):
        dom_name = str(item.get("name") or item.get("Name") or "")
        if dom_name.lower() == name.lower():
            return int(item.get("id") or item.get("ID") or 0)
    raise RuntimeError(f"domain {name} not found in /admin/domains")


def run_rbac_checks(args: argparse.Namespace, admin_url: str, dom_id: int) -> None:
    if args.helpdesk_user and args.helpdesk_password:
        hd = admin_login(admin_url, args.helpdesk_user, args.helpdesk_password, args.insecure)
        r_hd = request(hd.opener, "GET", f"{admin_url}/admin/antibec/policies")
        record("helpdesk_policies_403", r_hd.status == 403, f"HTTP {r_hd.status}")
    if args.auditor_user and args.auditor_password:
        aud = admin_login(admin_url, args.auditor_user, args.auditor_password, args.insecure)
        r_get = request(aud.opener, "GET", f"{admin_url}/admin/antibec/events")
        r_put = request(
            aud.opener,
            "PUT",
            f"{admin_url}/admin/antibec/policy",
            headers=admin_headers(aud),
            payload={"scope_type": "global", "scope_id": 0, "vip_action": "tag", "lookalike_action": "tag", "lookalike_max_distance": 1},
        )
        record("auditor_read_ok_write_403", r_get.status == 200 and r_put.status == 403, f"get={r_get.status} put={r_put.status}")
    if args.domain_admin_user and args.domain_admin_password:
        da = admin_login(admin_url, args.domain_admin_user, args.domain_admin_password, args.insecure)
        r_glob = request(
            da.opener,
            "PUT",
            f"{admin_url}/admin/antibec/policy",
            headers=admin_headers(da),
            payload={"scope_type": "global", "scope_id": 0, "vip_action": "tag", "lookalike_action": "tag", "lookalike_max_distance": 1},
        )
        r_cross = request(
            da.opener,
            "PUT",
            f"{admin_url}/admin/antibec/policy",
            headers=admin_headers(da),
            payload={"scope_type": "domain", "scope_id": dom_id, "vip_action": "tag", "lookalike_action": "tag", "lookalike_max_distance": 1},
        )
        record("domain_admin_global_cross_403", r_glob.status == 403 and r_cross.status == 403, f"global={r_glob.status} cross={r_cross.status}")


def run_simulator_checks(admin_url: str, sess: Session, dom_id: int, vip_name: str, dom_name: str) -> None:
    hdrs = admin_headers(sess)
    r_vip = request(
        sess.opener,
        "POST",
        f"{admin_url}/admin/antibec/test",
        headers=hdrs,
        payload={
            "domain_id": dom_id,
            "from_header": f'"{vip_name}" <scam@outside.example>',
            "envelope_from": "scam@outside.example",
            "subject": "Urgent Transfer",
        },
    )
    res_vip = parse_json_obj(r_vip).get("result")
    ok_vip = r_vip.status == 200 and isinstance(res_vip, dict) and res_vip.get("match_type") == "vip_impersonation"
    record("sim_vip_impersonation", ok_vip, str(res_vip))

    # Cyrillic 'е' (U+0435) homograph mimicking the target domain label.
    base_label = dom_name.split(".")[0]
    tld = ".".join(dom_name.split(".")[1:])
    homo_dom = base_label.replace("e", "\u0435", 1) + "." + tld if "e" in base_label else "\u0430" + base_label[1:] + "." + tld
    r_homo = request(
        sess.opener,
        "POST",
        f"{admin_url}/admin/antibec/test",
        headers=hdrs,
        payload={
            "domain_id": dom_id,
            "from_header": f"pay@{homo_dom}",
            "envelope_from": f"pay@{homo_dom}",
        },
    )
    res_homo = parse_json_obj(r_homo).get("result")
    ok_homo = r_homo.status == 200 and isinstance(res_homo, dict) and res_homo.get("match_type") == "homograph_domain"
    record("sim_homograph_domain", ok_homo, str(res_homo))

    look_dom = f"{base_label}-billing.{tld}"
    r_look = request(
        sess.opener,
        "POST",
        f"{admin_url}/admin/antibec/test",
        headers=hdrs,
        payload={
            "domain_id": dom_id,
            "from_header": f"billing@{look_dom}",
            "envelope_from": f"billing@{look_dom}",
        },
    )
    res_look = parse_json_obj(r_look).get("result")
    ok_look = r_look.status == 200 and isinstance(res_look, dict) and res_look.get("match_type") == "lookalike_domain"
    record("sim_lookalike_domain", ok_look, str(res_look))

    r_allow = request(
        sess.opener,
        "POST",
        f"{admin_url}/admin/antibec/test",
        headers=hdrs,
        payload={
            "domain_id": dom_id,
            "from_header": "trusted@e2e-allow.example",
            "envelope_from": "trusted@e2e-allow.example",
        },
    )
    res_allow = parse_json_obj(r_allow).get("result")
    ok_allow = r_allow.status == 200 and isinstance(res_allow, dict) and res_allow.get("allowlisted") is True and res_allow.get("stamp_external") is False
    record("sim_allowlist_bypass", ok_allow, str(res_allow))


def run_cross_domain_webmail_check(args: argparse.Namespace) -> None:
    if not (args.cross_user and args.cross_password and args.user and args.password):
        return
    base_url = args.base_url.rstrip("/")
    marker = f"AntiBEC-E2E-{secrets.token_hex(4)}"
    sender = webmail_login(base_url, args.cross_user, args.cross_password, args.insecure)
    rcpt = webmail_login(base_url, args.user, args.password, args.insecure)
    r_send = request(
        sender.opener,
        "POST",
        f"{base_url}/api/v1/mail/send",
        payload={"to": [args.user], "subject": marker, "body": f"Cross-domain test {marker}", "bodyType": "text"},
    )
    if r_send.status not in (200, 201, 202):
        record("cross_domain_send_external", False, f"send HTTP {r_send.status}: {r_send.body[:200]!r}")
        return
    msg_id = ""
    ext_flag = False
    try:
        for _attempt in range(15):
            r_list = request(rcpt.opener, "GET", f"{base_url}/api/v1/mail/inbox")
            emails = parse_json_obj(r_list).get("emails")
            if isinstance(emails, list):
                for row in emails:
                    if isinstance(row, dict) and row.get("subject") == marker:
                        msg_id = str(row.get("id", ""))
                        ext_flag = bool(row.get("external"))
                        break
            if msg_id:
                break
            time.sleep(1.0)
        detail_ext = False
        if msg_id:
            r_det = request(rcpt.opener, "GET", f"{base_url}/api/v1/mail/message?id={urllib.parse.quote(msg_id)}")
            detail_ext = r_det.status == 200 and bool(parse_json_obj(r_det).get("external"))
        record("cross_domain_webmail_external_flag", bool(msg_id) and ext_flag and detail_ext, f"id={msg_id} list_ext={ext_flag} detail_ext={detail_ext}")
    finally:
        if msg_id:
            request(rcpt.opener, "DELETE", f"{base_url}/api/v1/mail/delete?id={urllib.parse.quote(msg_id)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E suite for Anti-BEC and External Sender Banner")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--user", default="")
    parser.add_argument("--password", default="")
    parser.add_argument("--cross-user", default="")
    parser.add_argument("--cross-password", default="")
    parser.add_argument("--helpdesk-user", default="")
    parser.add_argument("--helpdesk-password", default="")
    parser.add_argument("--auditor-user", default="")
    parser.add_argument("--auditor-password", default="")
    parser.add_argument("--domain-admin-user", default="")
    parser.add_argument("--domain-admin-password", default="")
    parser.add_argument("--domain", default="hermesdns.com")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    anon_opener, _anon_cj = build_opener(args.insecure)
    r_unauth = request(anon_opener, "GET", f"{admin_url}/admin/antibec/policies")
    record("unauth_policies_401", r_unauth.status == 401, f"HTTP {r_unauth.status}")

    sess = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    hdrs = admin_headers(sess)
    r_get = request(sess.opener, "GET", f"{admin_url}/admin/antibec/policy?scope_type=global")
    record("get_global_policy_200", r_get.status == 200, f"HTTP {r_get.status}")

    r_ui = request(sess.opener, "GET", f"{admin_url}/admin/ui/antibec")
    record("ui_antibec_page_200", r_ui.status == 200 and b"Anti-BEC" in r_ui.body, f"HTTP {r_ui.status}")

    r_del_glob = request(sess.opener, "DELETE", f"{admin_url}/admin/antibec/policy?scope_type=global&scope_id=0", headers=hdrs)
    record("delete_global_policy_refused", r_del_glob.status == 400, f"HTTP {r_del_glob.status}")

    dom_id = find_domain_id(admin_url, sess, args.domain)
    prev_dom_resp = request(sess.opener, "GET", f"{admin_url}/admin/antibec/policy?scope_type=domain&scope_id={dom_id}")
    prev_dom_obj = parse_json_obj(prev_dom_resp)
    had_prev = bool(prev_dom_obj.get("explicit"))
    prev_policy = prev_dom_obj.get("policy")
    vip_id = 0
    try:
        r_put = request(
            sess.opener,
            "PUT",
            f"{admin_url}/admin/antibec/policy",
            headers=hdrs,
            payload={
                "scope_type": "domain",
                "scope_id": dom_id,
                "external_tag_enabled": True,
                "external_banner_enabled": False,
                "bec_enabled": True,
                "auto_protect_directory": True,
                "protect_own_domains": True,
                "lookalike_max_distance": 1,
                "vip_action": "tag",
                "lookalike_action": "tag",
                "allowlist": ["trusted@e2e-allow.example"],
            },
        )
        record("put_domain_policy_override", r_put.status == 200, f"HTTP {r_put.status}")

        vip_name = f"E2E Executive {secrets.token_hex(3)}"
        r_vip = request(
            sess.opener,
            "POST",
            f"{admin_url}/admin/antibec/vips",
            headers=hdrs,
            payload={"scope_type": "domain", "scope_id": dom_id, "display_name": vip_name, "email": f"exec@{args.domain}"},
        )
        vip_obj = parse_json_obj(r_vip)
        vip_id = int(vip_obj.get("id", 0)) if r_vip.status == 201 else 0
        record("create_vip_201", r_vip.status == 201 and vip_id > 0, f"HTTP {r_vip.status} id={vip_id}")

        run_simulator_checks(admin_url, sess, dom_id, vip_name, args.domain)
        run_rbac_checks(args, admin_url, dom_id)
        run_cross_domain_webmail_check(args)
    finally:
        if vip_id > 0:
            request(sess.opener, "DELETE", f"{admin_url}/admin/antibec/vips/{vip_id}", headers=hdrs)
        if had_prev and isinstance(prev_policy, dict):
            request(sess.opener, "PUT", f"{admin_url}/admin/antibec/policy", headers=hdrs, payload=prev_policy)
        else:
            request(sess.opener, "DELETE", f"{admin_url}/admin/antibec/policy?scope_type=domain&scope_id={dom_id}", headers=hdrs)

    passed = sum(1 for _n, ok, _d in RESULTS if ok)
    total = len(RESULTS)
    print(f"\nSummary: {passed}/{total} passed")
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
