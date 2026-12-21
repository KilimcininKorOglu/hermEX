#!/usr/bin/env python3
"""Live E2E verification for Address Book Policies (ABP) and Hierarchical Address Book (HAB)."""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any


class Result:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, name: str, cond: bool, detail: str = "") -> None:
        if cond:
            self.passed += 1
            print(f"[PASS] {name}")
        else:
            self.failed += 1
            print(f"[FAIL] {name}: {detail}")


def make_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def basic_header(user: str, password: str) -> str:
    raw = f"{user}:{password}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def admin_login(opener: urllib.request.OpenerDirector, base: str, user: str, password: str) -> str:
    data = json.dumps({"login": user, "password": password}).encode("utf-8")
    code, raw = http_req(
        opener,
        "POST",
        f"{base}/admin/login",
        body=data,
        headers={"Content-Type": "application/json"},
    )
    if code not in (200, 204):
        raise RuntimeError(f"admin login failed: {code} {raw.decode('utf-8', 'replace')}")
    if raw:
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, dict) and parsed.get("csrf"):
                return str(parsed["csrf"])
        except json.JSONDecodeError:
            pass
    for handler in opener.handlers:
        if isinstance(handler, urllib.request.HTTPCookieProcessor):
            for cookie in handler.cookiejar:
                if "csrf" in cookie.name.lower():
                    return cookie.value
    return ""


def admin_json(
    opener: urllib.request.OpenerDirector,
    base: str,
    csrf_token: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers: dict[str, str] = {}
    if csrf_token and method.upper() not in ("GET", "HEAD"):
        headers["X-CSRF-Token"] = csrf_token
    if body is not None:
        headers["Content-Type"] = "application/json"
    code, raw = http_req(opener, method, f"{base}{path}", body=body, headers=headers)
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else None
    except json.JSONDecodeError:
        parsed = raw.decode("utf-8", "replace")
    return code, parsed


def webmail_login(opener: urllib.request.OpenerDirector, base: str, user: str, password: str) -> None:
    data = json.dumps({"email": user, "password": password}).encode("utf-8")
    code, raw = http_req(
        opener,
        "POST",
        f"{base}/api/v1/auth/login",
        body=data,
        headers={"Content-Type": "application/json"},
    )
    if code != 200:
        raise RuntimeError(f"webmail login failed: {code} {raw.decode('utf-8', 'replace')}")


def autodiscover_oab_url(mail_base: str, user: str, password: str) -> tuple[int, str]:
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">'
        '<Request>'
        f'<EMailAddress>{user}</EMailAddress>'
        '<AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>'
        '</Request></Autodiscover>'
    ).encode("utf-8")
    code, raw = http_req(
        make_opener(),
        "POST",
        f"{mail_base}/autodiscover/autodiscover.xml",
        body=body,
        headers={
            "Content-Type": "text/xml; charset=utf-8",
            "Authorization": basic_header(user, password),
        },
    )
    text = raw.decode("utf-8", "replace")
    match = re.search(r"<OABUrl>([^<]+)</OABUrl>", text, re.IGNORECASE)
    return code, (match.group(1) if match else "")


def run_suite(args: argparse.Namespace) -> int:
    res = Result()
    admin_op = make_opener()
    token = admin_login(admin_op, args.admin_url, args.admin_user, args.admin_pass)

    wm_alice = make_opener()
    wm_charlie = make_opener()
    webmail_login(wm_alice, args.mail_url, args.alice_user, args.alice_pass)
    webmail_login(wm_charlie, args.mail_url, args.charlie_user, args.charlie_pass)

    abp_id: int | None = None
    hab_root_id: int | None = None
    hab_child_id: int | None = None

    try:
        # Baseline directory and Autodiscover OAB URL for charlie before ABP assignment.
        b_code, b_raw = http_req(wm_charlie, "GET", f"{args.mail_url}/api/v1/directory")
        b_emails = [str(e.get("email", "")).lower() for e in json.loads(b_raw.decode("utf-8")).get("entries", [])] if b_code == 200 else []
        res.check("baseline charlie sees alice in GAL", args.alice_user.lower() in b_emails, f"code={b_code} emails={b_emails}")

        oab_b_code, oab_before = autodiscover_oab_url(args.mail_url, args.charlie_user, args.charlie_pass)
        res.check("autodiscover returns baseline OABUrl", oab_b_code == 200 and "/oab/" in oab_before.lower(), f"code={oab_b_code} url={oab_before}")

        # Create Security-only ABP scoped to the domain.
        c_code, c_body = admin_json(
            admin_op,
            args.admin_url,
            token,
            "POST",
            "/admin/abp",
            {
                "name": "E2E Security ABP",
                "scope_type": "domain",
                "scope_id": args.domain_id,
                "enabled": True,
                "gal_departments": ["Security"],
                "room_departments": ["Security"],
                "block_cross_abp_freebusy": False,
                "note": "temporary e2e abp",
            },
        )
        res.check("create ABP", c_code == 201 and isinstance(c_body, dict) and int(c_body.get("id", 0)) > 0, f"code={c_code} body={c_body}")
        if c_code == 201:
            abp_id = int(c_body["id"])

        if abp_id is not None:
            p_code, p_body = admin_json(admin_op, args.admin_url, token, "GET", f"/admin/abp/{abp_id}/preview")
            p_gal = [str(e.get("address", e.get("email", ""))).lower() for e in p_body.get("gal", [])] if isinstance(p_body, dict) else []
            res.check("ABP preview excludes alice", p_code == 200 and args.alice_user.lower() not in p_gal, f"code={p_code} preview={p_body}")

            a_code, _ = admin_json(
                admin_op,
                args.admin_url,
                token,
                "POST",
                "/admin/abp/user-assignments",
                {"username": args.charlie_user, "abp_id": abp_id},
            )
            res.check("assign ABP to charlie", a_code == 200, f"code={a_code}")

            s_code, s_raw = http_req(wm_charlie, "GET", f"{args.mail_url}/api/v1/directory")
            s_emails = [str(e.get("email", "")).lower() for e in json.loads(s_raw.decode("utf-8")).get("entries", [])] if s_code == 200 else []
            res.check(
                "charlie GAL segmented by ABP",
                s_code == 200 and args.charlie_user.lower() in s_emails and args.alice_user.lower() not in s_emails,
                f"emails={s_emails}",
            )

            oab_a_code, oab_after = autodiscover_oab_url(args.mail_url, args.charlie_user, args.charlie_pass)
            res.check(
                "charlie Autodiscover OABUrl segmented",
                oab_a_code == 200 and bool(oab_after) and oab_after != oab_before,
                f"before={oab_before} after={oab_after}",
            )

        # Create HAB root + child node and manager hierarchy.
        hr_code, hr_body = admin_json(
            admin_op,
            args.admin_url,
            token,
            "POST",
            "/admin/hab/groups",
            {
                "scope_type": "domain",
                "scope_id": args.domain_id,
                "name": "E2E Root Dept",
                "seniority_index": 100,
                "enabled": True,
            },
        )
        res.check("create HAB root node", hr_code == 201 and isinstance(hr_body, dict), f"code={hr_code} body={hr_body}")
        if hr_code == 201:
            hab_root_id = int(hr_body["id"])
            hc_code, hc_body = admin_json(
                admin_op,
                args.admin_url,
                token,
                "POST",
                "/admin/hab/groups",
                {
                    "scope_type": "domain",
                    "scope_id": args.domain_id,
                    "parent_id": hab_root_id,
                    "name": "E2E Child Team",
                    "seniority_index": 50,
                    "enabled": True,
                },
            )
            res.check("create HAB child node", hc_code == 201 and isinstance(hc_body, dict), f"code={hc_code} body={hc_body}")
            if hc_code == 201:
                hab_child_id = int(hc_body["id"])
                m_code, _ = admin_json(
                    admin_op,
                    args.admin_url,
                    token,
                    "PUT",
                    f"/admin/hab/groups/{hab_child_id}/members",
                    {"members": [{"email": args.alice_user, "seniority_index": 90}, {"email": args.charlie_user, "seniority_index": 40}]},
                )
                res.check("set HAB group members", m_code == 200, f"code={m_code}")

        h_code, _ = admin_json(
            admin_op,
            args.admin_url,
            token,
            "PUT",
            "/admin/hab/hierarchy",
            {"username": args.bob_user, "manager_email": args.alice_user, "seniority_index": 50},
        )
        res.check("set user manager hierarchy", h_code == 200, f"code={h_code}")

        # Verify alice sees full HAB tree & Org Chart with bob under alice.
        wa_code, wa_raw = http_req(wm_alice, "GET", f"{args.mail_url}/api/v1/directory/hab")
        wa_json = json.loads(wa_raw.decode("utf-8")) if wa_code == 200 else {}
        root_names = [d.get("name") for d in wa_json.get("departments", [])]
        org_text = json.dumps(wa_json.get("org_chart", []))
        res.check(
            "alice HAB tree shows root dept and Org Chart",
            wa_code == 200 and "E2E Root Dept" in root_names and args.bob_user.lower() in org_text.lower(),
            f"code={wa_code} roots={root_names}",
        )

        # Verify charlie (under Security ABP) does not see alice in HAB child members.
        wc_code, wc_raw = http_req(wm_charlie, "GET", f"{args.mail_url}/api/v1/directory/hab")
        wc_text = wc_raw.decode("utf-8").lower() if wc_code == 200 else ""
        res.check(
            "charlie HAB tree filtered by ABP",
            wc_code == 200 and args.alice_user.lower() not in wc_text,
            f"code={wc_code} body={wc_text[:300]}",
        )
    finally:
        admin_json(admin_op, args.admin_url, token, "DELETE", f"/admin/abp/user-assignments?username={args.charlie_user}")
        admin_json(
            admin_op,
            args.admin_url,
            token,
            "PUT",
            "/admin/hab/hierarchy",
            {"username": args.bob_user, "manager_email": "", "seniority_index": 0},
        )
        if hab_child_id is not None:
            admin_json(admin_op, args.admin_url, token, "DELETE", f"/admin/hab/groups/{hab_child_id}")
        if hab_root_id is not None:
            admin_json(admin_op, args.admin_url, token, "DELETE", f"/admin/hab/groups/{hab_root_id}")
        if abp_id is not None:
            admin_json(admin_op, args.admin_url, token, "DELETE", f"/admin/abp/{abp_id}")

    print(f"\nSummary: {res.passed} passed, {res.failed} failed")
    return 0 if res.failed == 0 else 1


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--domain-id", type=int, default=1)
    parser.add_argument("--alice-user", default="alice@hermesdns.com")
    parser.add_argument("--alice-pass", required=True)
    parser.add_argument("--bob-user", default="bob@hermesdns.com")
    parser.add_argument("--charlie-user", default="charlie@hermesdns.com")
    parser.add_argument("--charlie-pass", required=True)
    args = parser.parse_args()
    sys.exit(run_suite(args))


if __name__ == "__main__":
    main()
