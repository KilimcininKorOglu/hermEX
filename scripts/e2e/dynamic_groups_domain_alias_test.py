#!/usr/bin/env python3
"""Live E2E suite for Dynamic Distribution Groups and Domain Aliases."""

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


def admin_headers(sess: Session) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def find_domain(admin_url: str, sess: Session, hint: str) -> tuple[int, str]:
    resp = request(sess.opener, "GET", f"{admin_url}/admin/domains")
    domains = parse_json_list(resp)
    for item in domains:
        name = str(item.get("name") or item.get("Name") or "")
        dom_id = int(item.get("id") or item.get("ID") or 0)
        if hint and name.lower() == hint.lower():
            return dom_id, name
    if domains:
        first = domains[0]
        return int(first.get("id") or first.get("ID") or 0), str(first.get("name") or first.get("Name") or "")
    raise RuntimeError("no domains returned from /admin/domains")


def test_dynamic_groups(admin_url: str, sess: Session, domain_name: str, suffix: str) -> None:
    list_addr = f"e2e-dyn-{suffix}@{domain_name}"
    dyn_filter = {
        "match_mode": "all",
        "rules": [{"field": "department", "operator": "equals", "value": "Engineering"}],
    }
    created = False
    try:
        r_prev = request(
            sess.opener,
            "POST",
            f"{admin_url}/admin/mlists/dynamic/preview",
            headers=admin_headers(sess),
            payload={"domain": domain_name, "filter": dyn_filter},
        )
        prev_obj = parse_json_obj(r_prev)
        members_raw = prev_obj.get("members")
        record("dynamic_group_preview", r_prev.status == 200 and isinstance(members_raw, list), f"HTTP {r_prev.status} count={len(members_raw) if isinstance(members_raw, list) else -1}")

        r_create = request(
            sess.opener,
            "POST",
            f"{admin_url}/admin/mlists/dynamic",
            headers=admin_headers(sess),
            payload={"listname": list_addr, "privilege": 2, "filter": dyn_filter},
        )
        created = r_create.status == 201
        record("dynamic_group_create", created, f"HTTP {r_create.status}")

        enc_addr = urllib.parse.quote(list_addr, safe="")
        r_get = request(sess.opener, "GET", f"{admin_url}/admin/mlists/{enc_addr}/filter")
        record("dynamic_group_get_filter", r_get.status == 200 and b"Engineering" in r_get.body, f"HTTP {r_get.status}")

        r_bad = request(
            sess.opener,
            "PUT",
            f"{admin_url}/admin/mlists/{enc_addr}/filter",
            headers=admin_headers(sess),
            payload={"match_mode": "all", "rules": [], "expression": "department = 'Eng'; DROP TABLE users"},
        )
        record("dynamic_group_reject_injection", r_bad.status == 400, f"HTTP {r_bad.status}")

        r_upd = request(
            sess.opener,
            "PUT",
            f"{admin_url}/admin/mlists/{enc_addr}/filter",
            headers=admin_headers(sess),
            payload={"match_mode": "any", "rules": [{"field": "domain", "operator": "equals", "value": domain_name}]},
        )
        record("dynamic_group_update_filter", r_upd.status in (200, 204), f"HTTP {r_upd.status}")
    finally:
        if created:
            enc_addr = urllib.parse.quote(list_addr, safe="")
            request(sess.opener, "DELETE", f"{admin_url}/admin/mlists/{enc_addr}", headers=admin_headers(sess))


def test_domain_aliases(admin_url: str, base_url: str, sess: Session, dom_id: int, domain_name: str, user: str, password: str, suffix: str, insecure: bool) -> None:
    alias_domain = f"e2e-alias-{suffix}.example.test"
    alias_id = 0
    try:
        r_create = request(
            sess.opener,
            "POST",
            f"{admin_url}/admin/domain-aliases",
            headers=admin_headers(sess),
            payload={
                "alias_domain": alias_domain,
                "target_domain_id": dom_id,
                "allow_send_as": True,
                "mta_sts_enabled": True,
                "wkd_enabled": True,
                "dane_enabled": True,
            },
        )
        obj = parse_json_obj(r_create)
        alias_id = int(obj.get("id") or 0)
        record("domain_alias_create", r_create.status == 201 and alias_id > 0, f"HTTP {r_create.status} id={alias_id}")

        r_list = request(sess.opener, "GET", f"{admin_url}/admin/domain-aliases")
        listed = any(str(x.get("alias_domain") or "") == alias_domain for x in parse_json_list(r_list))
        record("domain_alias_list", r_list.status == 200 and listed, f"HTTP {r_list.status} listed={listed}")

        r_dns = request(sess.opener, "GET", f"{admin_url}/admin/domain-aliases/{alias_id}/dns")
        dns_list = parse_json_list(r_dns)
        has_mx = any(str(x.get("type") or x.get("Type") or "").upper() == "MX" for x in dns_list)
        record("domain_alias_dns_records", r_dns.status == 200 and has_mx, f"HTTP {r_dns.status} records={len(dns_list)}")

        r_gen = request(
            sess.opener,
            "POST",
            f"{admin_url}/admin/domain-aliases/{alias_id}/dkim/generate",
            headers=admin_headers(sess),
            payload={"selector": "hermex"},
        )
        record("domain_alias_dkim_generate", r_gen.status in (200, 201), f"HTTP {r_gen.status}")

        if base_url and user and password and "@" in user:
            local = user.split("@", 1)[0]
            alias_login = f"{local}@{alias_domain}"
            wm_opener, _cj = build_opener(insecure)
            r_login = request(wm_opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": alias_login, "password": password})
            record("domain_alias_webmail_login", r_login.status == 200, f"HTTP {r_login.status} login={alias_login}")

        r_upd = request(
            sess.opener,
            "PUT",
            f"{admin_url}/admin/domain-aliases/{alias_id}",
            headers=admin_headers(sess),
            payload={"allow_send_as": False},
        )
        record("domain_alias_update", r_upd.status in (200, 204), f"HTTP {r_upd.status}")
    finally:
        if alias_id > 0:
            r_del = request(sess.opener, "DELETE", f"{admin_url}/admin/domain-aliases/{alias_id}", headers=admin_headers(sess))
            record("domain_alias_delete_cleanup", r_del.status in (200, 204), f"HTTP {r_del.status}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E test for dynamic groups and domain aliases")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", default="")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--user", default="")
    parser.add_argument("--password", default="")
    parser.add_argument("--domain", default="hermesdns.com")
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    suffix = secrets.token_hex(4)
    sess = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    dom_id, domain_name = find_domain(admin_url, sess, args.domain)
    test_dynamic_groups(admin_url, sess, domain_name, suffix)
    test_domain_aliases(admin_url, base_url, sess, dom_id, domain_name, args.user, args.password, suffix, args.insecure)
    failed = [name for name, ok, _detail in RESULTS if not ok]
    print(f"Summary: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
