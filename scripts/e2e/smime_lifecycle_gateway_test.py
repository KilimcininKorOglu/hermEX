#!/usr/bin/env python3
"""Live E2E check for automated S/MIME lifecycle and gateway encryption."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )
    return opener, jar


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    payload: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Accept": "application/json"}
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def cookie_value(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    return ""


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="E2E verify S/MIME lifecycle & gateway encryption")
    p.add_argument("--admin-url", required=True)
    p.add_argument("--base-url", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    adm, jar = make_opener(args.insecure)
    form = urllib.parse.urlencode({"login": args.admin_user, "password": args.admin_password}).encode("utf-8")
    login_req = urllib.request.Request(
        f"{admin_url}/admin/ui/login",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with adm.open(login_req, timeout=20) as resp:
            if resp.status not in (200, 302, 303):
                print(f"admin login failed: {resp.status}", file=sys.stderr)
                return 1
    except urllib.error.HTTPError as exc:
        print(f"admin login failed: {exc.code}", file=sys.stderr)
        return 1
    csrf = cookie_value(jar, "hermex_admin_csrf")
    if not csrf:
        print("missing hermex_admin_csrf cookie", file=sys.stderr)
        return 1
    hdrs = {"X-CSRF-Token": csrf}

    issuer_id = 0
    rule_id = 0
    try:
        st, body = req_json(adm, "GET", f"{admin_url}/admin/ui/smime-gateway", None, hdrs)
        if st != 200 or "smime-gateway-panel" not in body:
            print(f"admin UI check failed: {st}", file=sys.stderr)
            return 1

        st, body = req_json(adm, "POST", f"{admin_url}/admin/smime/issuers", {
            "domain_id": 0, "name": "E2E Temp EST", "protocol": "est", "enabled": False,
            "endpoint_url": "https://est.invalid/.well-known/est", "est_auth_mode": "basic",
            "est_username": "e2e", "est_password": "e2e-secret-must-redact",
        }, hdrs)
        if st != 200 or "e2e-secret-must-redact" in body:
            print(f"issuer create or redaction failed: {st} {body}", file=sys.stderr)
            return 1
        issuer_id = int(json.loads(body)["issuer"]["id"])

        st, body = req_json(adm, "POST", f"{admin_url}/admin/gateway-encryption/rules", {
            "domain_id": 0, "name": "E2E Temp Rule", "partner_domain": "e2e-partner.invalid",
            "enabled": False, "mode": "auto", "policy": "opportunistic",
        }, hdrs)
        if st != 200:
            print(f"rule create failed: {st} {body}", file=sys.stderr)
            return 1
        rule_id = int(json.loads(body)["rule"]["id"])

        st, _ = req_json(adm, "GET", f"{admin_url}/admin/gateway-encryption/events?limit=10", None, hdrs)
        if st != 200:
            print(f"events list failed: {st}", file=sys.stderr)
            return 1

        wm, _ = make_opener(args.insecure)
        st, body = req_json(wm, "POST", f"{base_url}/api/v1/auth/login", {"email": args.user, "password": args.password})
        if st != 200:
            print(f"webmail login failed: {st} {body}", file=sys.stderr)
            return 1
        st, body = req_json(wm, "GET", f"{base_url}/api/v1/smime/lifecycle", None, {})
        if st != 200 or "hasProfile" not in body:
            print(f"webmail lifecycle check failed: {st} {body}", file=sys.stderr)
            return 1
    finally:
        if rule_id > 0:
            req_json(adm, "DELETE", f"{admin_url}/admin/gateway-encryption/rules/{rule_id}", None, hdrs)
        if issuer_id > 0:
            req_json(adm, "DELETE", f"{admin_url}/admin/smime/issuers/{issuer_id}", None, hdrs)

    print("SMIME_LIFECYCLE_GATEWAY_E2E: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
