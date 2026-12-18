#!/usr/bin/env python3
"""Live E2E suite for SCIM 2.0 Provisioning Server (RFC 7643 / 7644)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import http.cookiejar
import json
import secrets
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
class CleanupState:
    scim_token_id: int = 0
    scim_token_raw: str = ""
    created_users: list[str] = field(default_factory=list)
    created_groups: list[str] = field(default_factory=list)
    hard_token_id: int = 0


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


def admin_login(opener: urllib.request.OpenerDirector, cj: http.cookiejar.CookieJar, admin_url: str, user: str, password: str) -> str:
    resp = request(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    for cookie in cj:
        if cookie.name == "hermex_admin_csrf":
            return cookie.value
    return ""


def parse_json(resp: HTTPResp) -> dict[str, object]:
    raw = resp.body.decode("utf-8", errors="replace").strip()
    if not raw:
        return {}
    return json.loads(raw)


def run_checks(args: argparse.Namespace) -> None:
    opener, cj = build_opener(args.insecure)
    admin_url = args.admin_url.rstrip("/")
    mail_url = args.base_url.rstrip("/")
    state = CleanupState()
    csrf = admin_login(opener, cj, admin_url, args.admin_user, args.admin_password)
    adm_hdr = {"X-CSRF-Token": csrf}
    tag = secrets.token_hex(4)

    try:
        doms_resp = request(opener, "GET", f"{admin_url}/admin/domains")
        doms = json.loads(doms_resp.body.decode("utf-8"))
        target_domain = next((d for d in doms if str(d.get("Name", "")).lower() == "hermesdns.com"), doms[0])
        domain_id = int(target_domain["ID"])
        domain_name = str(target_domain["Name"])

        unauth = request(opener, "GET", f"{mail_url}/scim/v2/Users")
        record("unauth_rejected_401", unauth.status == 401, f"HTTP {unauth.status}")

        tok_resp = request(opener, "POST", f"{admin_url}/admin/scim/tokens", adm_hdr, {
            "name": f"e2e-scim-{tag}",
            "scope_type": "domain",
            "scope_id": domain_id,
            "default_domain_id": domain_id,
            "delete_mode": "suspend",
            "expires_days": 1,
        })
        tok_data = parse_json(tok_resp)
        state.scim_token_id = int(tok_data.get("info", {}).get("id", 0))  # type: ignore[union-attr]
        state.scim_token_raw = str(tok_data.get("token", ""))
        record("create_scim_token", tok_resp.status == 201 and state.scim_token_raw.startswith("hxscim_"), f"id={state.scim_token_id}")
        scim_hdr = {"Authorization": f"Bearer {state.scim_token_raw}", "Content-Type": "application/scim+json"}

        spc_mail = request(opener, "GET", f"{mail_url}/scim/v2/ServiceProviderConfig", scim_hdr)
        spc_adm = request(opener, "GET", f"{admin_url}/scim/v2/ServiceProviderConfig", scim_hdr)
        record("discovery_both_hosts", spc_mail.status == 200 and spc_adm.status == 200, f"mail={spc_mail.status} admin={spc_adm.status}")

        schemas_resp = request(opener, "GET", f"{mail_url}/scim/v2/Schemas", scim_hdr)
        rtypes_resp = request(opener, "GET", f"{mail_url}/scim/v2/ResourceTypes", scim_hdr)
        record("schemas_and_resource_types", schemas_resp.status == 200 and rtypes_resp.status == 200)

        cross_resp = request(opener, "POST", f"{mail_url}/scim/v2/Users", scim_hdr, {
            "userName": f"cross-{tag}@sanalofis.com.tr",
            "displayName": "Cross Domain E2E",
        })
        record("cross_domain_forbidden_403", cross_resp.status == 403, f"HTTP {cross_resp.status}")

        user_email = f"scim-e2e-{tag}@{domain_name}"
        create_user = request(opener, "POST", f"{mail_url}/scim/v2/Users", scim_hdr, {
            "userName": user_email,
            "externalId": f"ext-{tag}",
            "name": {"givenName": "SCIM", "familyName": "Tester"},
            "title": "QA Engineer",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "Platform"},
        })
        u_data = parse_json(create_user)
        user_id = str(u_data.get("id", ""))
        user_etag = create_user.headers.get("etag", "")
        if create_user.status == 201:
            state.created_users.append(user_email)
        record("create_passwordless_user", create_user.status == 201 and bool(user_id) and u_data.get("active") is True, f"id={user_id}")

        stale = request(opener, "PATCH", f"{mail_url}/scim/v2/Users/{user_id}", {**scim_hdr, "If-Match": 'W/"999"'}, {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "title", "value": "Stale"}],
        })
        record("etag_conflict_412", stale.status == 412, f"HTTP {stale.status}")

        patch_user = request(opener, "PATCH", f"{mail_url}/scim/v2/Users/{user_id}", {**scim_hdr, "If-Match": user_etag}, {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "Replace", "path": "title", "value": "Lead QA"}],
        })
        record("patch_user_title", patch_user.status == 200 and parse_json(patch_user).get("title") == "Lead QA")

        flt_enc = f'userName+eq+%22{user_email}%22'
        get_flt = request(opener, "GET", f"{mail_url}/scim/v2/Users?filter={flt_enc}", scim_hdr)
        get_flt_res = parse_json(get_flt).get("Resources", [])
        record("filter_users_get", get_flt.status == 200 and len(get_flt_res) == 1)  # type: ignore[arg-type]

        post_search = request(opener, "POST", f"{mail_url}/scim/v2/Users/.search", scim_hdr, {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
            "filter": f'userName eq "{user_email}"',
        })
        post_search_res = parse_json(post_search).get("Resources", [])
        record("search_users_post", post_search.status == 200 and len(post_search_res) == 1)  # type: ignore[arg-type]

        grp_name = f"SCIM Group {tag}"
        grp_email = f"scim-group-{tag}@{domain_name}"
        create_grp = request(opener, "POST", f"{mail_url}/scim/v2/Groups", scim_hdr, {
            "displayName": grp_name,
            "members": [{"value": user_id}],
        })
        g_data = parse_json(create_grp)
        grp_id = str(g_data.get("id", ""))
        if create_grp.status == 201:
            state.created_groups.append(grp_email)
        record("create_group_auto_address", create_grp.status == 201 and len(g_data.get("members", [])) == 1, f"id={grp_id}")  # type: ignore[arg-type]

        grp_flt = request(opener, "GET", f'{mail_url}/scim/v2/Groups?filter=displayName+eq+%22{grp_name.replace(" ", "%20")}%22', scim_hdr)
        grp_flt_res = parse_json(grp_flt).get("Resources", [])
        record("filter_groups_get", grp_flt.status == 200 and len(grp_flt_res) == 1)  # type: ignore[arg-type]

        rem_grp = request(opener, "PATCH", f"{mail_url}/scim/v2/Groups/{grp_id}", scim_hdr, {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "Remove", "path": f'members[value eq "{user_id}"]'}],
        })
        record("patch_group_remove_member", rem_grp.status == 200 and len(parse_json(rem_grp).get("members", [])) == 0)  # type: ignore[arg-type]

        del_grp = request(opener, "DELETE", f"{mail_url}/scim/v2/Groups/{grp_id}", scim_hdr)
        if del_grp.status == 204 and grp_email in state.created_groups:
            state.created_groups.remove(grp_email)
        record("delete_group", del_grp.status == 204, f"HTTP {del_grp.status}")

        susp = request(opener, "DELETE", f"{mail_url}/scim/v2/Users/{user_id}", scim_hdr)
        check_susp = request(opener, "GET", f"{mail_url}/scim/v2/Users/{user_id}", scim_hdr)
        record("delete_user_suspends_preserving_mailbox", susp.status == 204 and parse_json(check_susp).get("active") is False)

        dis = request(opener, "PUT", f"{admin_url}/admin/scim/tokens/{state.scim_token_id}", adm_hdr, {"enabled": False})
        after_dis = request(opener, "GET", f"{mail_url}/scim/v2/Users", scim_hdr)
        record("disable_token_blocks_scim", dis.status == 200 and after_dis.status == 401, f"after={after_dis.status}")
    finally:
        for grp_addr in state.created_groups:
            request(opener, "POST", f"{admin_url}/admin/ui/mlists/{grp_addr}/delete", adm_hdr)
        for usr_addr in state.created_users:
            request(opener, "DELETE", f"{admin_url}/admin/users/{usr_addr}?deleteFiles=true", adm_hdr)
        if state.scim_token_id:
            request(opener, "DELETE", f"{admin_url}/admin/scim/tokens/{state.scim_token_id}", adm_hdr)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live E2E suite for SCIM 2.0 Provisioning Server")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    run_checks(parse_args())
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\nSCIM E2E SUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
