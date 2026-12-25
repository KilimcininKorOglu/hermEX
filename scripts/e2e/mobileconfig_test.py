#!/usr/bin/env python3
"""Live E2E test for Apple .mobileconfig provisioning and Webmail device setup."""

import argparse
import http.cookiejar
import json
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, Tuple


def http_get(
    url: str,
    opener: urllib.request.OpenerDirector,
    timeout: int = 15,
) -> Tuple[int, Dict[str, str], bytes]:
    """Perform an HTTP GET and return status, lowercased headers, and body."""
    req = urllib.request.Request(url, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, resp.read()
    except urllib.error.HTTPError as err:
        headers = {k.lower(): v for k, v in err.headers.items()}
        return err.code, headers, err.read()


def http_post_json(
    url: str,
    payload: Dict[str, object],
    opener: urllib.request.OpenerDirector,
    timeout: int = 15,
) -> Tuple[int, bytes]:
    """Perform an HTTP POST with JSON payload."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def verify_cms_der(blob: bytes) -> str:
    """Verify DER-encoded CMS/PKCS#7 signature syntax and return extracted XML."""
    proc = subprocess.run(
        ["openssl", "smime", "-verify", "-inform", "der", "-noverify"],
        input=blob,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"openssl verify failed: {proc.stderr.decode('utf-8', errors='replace')}")
    return proc.stdout.decode("utf-8")


def run_ssh_cli(ssh_host: str, cmd: str) -> str:
    """Run a hermex-admin CLI command over SSH."""
    full_cmd = f"/opt/hermex/current/bin/hermex-admin -config /etc/hermex/config.json {cmd}"
    proc = subprocess.run(
        ["ssh", ssh_host, full_cmd],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"SSH CLI failed ({cmd}): {proc.stderr or proc.stdout}")
    return proc.stdout


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mail-url", required=True)
    parser.add_argument("--ssh-host", default="")
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", default="")
    args = parser.parse_args()

    mail_url = args.mail_url.rstrip("/")
    email = args.email
    domain = email.split("@", 1)[1]
    opener = urllib.request.build_opener()

    # 1. Public well-known suite profile
    status, headers, body = http_get(
        f"{mail_url}/.well-known/apple/mobileconfig?emailaddress={urllib.parse.quote(email)}&mode=suite",
        opener,
    )
    assert status == 200, f"expected 200 for suite profile, got {status}"
    assert "application/x-apple-aspen-config" in headers.get("content-type", ""), headers
    assert headers.get("x-mobileconfig-signed") == "true", headers
    xml_suite = verify_cms_der(body)
    for token in ("com.apple.mail.managed", "com.apple.caldav.account", "com.apple.carddav.account", email):
        assert token in xml_suite, f"missing {token} in suite XML"
    print("[PASS] 1. Verified signed public suite .mobileconfig via /.well-known/apple/mobileconfig")

    # 2. Public /mail/mobileconfig EAS profile
    status, headers, body = http_get(
        f"{mail_url}/mail/mobileconfig?emailaddress={urllib.parse.quote(email)}&mode=eas",
        opener,
    )
    assert status == 200, f"expected 200 for eas profile, got {status}"
    assert headers.get("x-mobileconfig-signed") == "true", headers
    xml_eas = verify_cms_der(body)
    assert "com.apple.eas.account" in xml_eas and email in xml_eas, "missing EAS payload"
    print("[PASS] 2. Verified signed public EAS .mobileconfig via /mail/mobileconfig")

    # 3. Rejection of external domain and invalid combinations
    status, _, _ = http_get(f"{mail_url}/.well-known/apple/mobileconfig?emailaddress=user@nonexistent.invalid", opener)
    assert status == 404, f"expected 404 for unknown domain, got {status}"
    status, _, _ = http_get(
        f"{mail_url}/.well-known/apple/mobileconfig?emailaddress={urllib.parse.quote(email)}&mode=eas&platform=macos",
        opener,
    )
    assert status == 400, f"expected 400 for eas+macos, got {status}"
    print("[PASS] 3. Verified external domain returns 404 and eas+macos returns 400")

    # 4. Authenticated Webmail device-setup API and download (when password provided)
    if args.password:
        jar = http.cookiejar.CookieJar()
        auth_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        l_status, _ = http_post_json(
            f"{mail_url}/api/v1/auth/login",
            {"email": email, "password": args.password},
            auth_opener,
        )
        assert l_status == 200, f"login failed: {l_status}"
        s_status, _, s_body = http_get(f"{mail_url}/api/v1/device-setup", auth_opener)
        assert s_status == 200, f"device-setup failed: {s_status}"
        info = json.loads(s_body.decode("utf-8"))
        assert info.get("mobileconfig_enabled") is True and info.get("signing_ready") is True, info
        d_status, d_headers, d_body = http_get(f"{mail_url}/api/v1/device-setup/mobileconfig?mode=suite", auth_opener)
        assert d_status == 200 and d_headers.get("x-mobileconfig-signed") == "true", d_status
        verify_cms_der(d_body)
        print("[PASS] 4. Verified authenticated Webmail device-setup JSON and signed download")
    else:
        print("[SKIP] 4. Password not provided; skipped Webmail auth check")

    # 5. Dynamic domain toggle enforcement via SSH CLI (restored unconditionally)
    if args.ssh_host:
        try:
            run_ssh_cli(args.ssh_host, f"update-domain {domain} --mobileconfig=off")
            t_status, _, _ = http_get(
                f"{mail_url}/.well-known/apple/mobileconfig?emailaddress={urllib.parse.quote(email)}&mode=suite",
                opener,
            )
            assert t_status == 404, f"expected 404 when mobileconfig disabled, got {t_status}"
            print("[PASS] 5. Verified dynamic domain disable returns 404 without restart")
        finally:
            run_ssh_cli(args.ssh_host, f"update-domain {domain} --mobileconfig=on")
        r_status, _, _ = http_get(
            f"{mail_url}/.well-known/apple/mobileconfig?emailaddress={urllib.parse.quote(email)}&mode=suite",
            opener,
        )
        assert r_status == 200, f"expected 200 after re-enable, got {r_status}"
        print("[PASS] 6. Restored mobileconfig_enabled=on and verified 200")
    else:
        print("[SKIP] 5-6. SSH host not provided; skipped dynamic toggle check")

    return 0


if __name__ == "__main__":
    sys.exit(main())
