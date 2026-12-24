#!/usr/bin/env python3
"""Live E2E verification for Autocrypt v1.1 API/headers and read-only HKP keyserver."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def make_opener(insecure: bool, cj: http.cookiejar.CookieJar | None = None) -> urllib.request.OpenerDirector:
    handlers: list[Any] = []
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    if cj is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cj))
    return urllib.request.build_opener(*handlers)


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode("utf-8", "replace")


def ssh_admin(ssh_host: str, args: list[str]) -> str:
    cmd = ["/opt/hermex/current/bin/hermex-admin", "-config", "/etc/hermex/config.json", *args]
    res = subprocess.run(["ssh", ssh_host, " ".join(cmd)], capture_output=True, text=True, check=True)
    return res.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description="Autocrypt v1.1 and HKP live E2E")
    parser.add_argument("--base-url", default="https://mail.hermesdns.com")
    parser.add_argument("--ssh-host", default="mail-hermesdns")
    parser.add_argument("--domain", default="hermesdns.com")
    parser.add_argument("--user", default="alice@hermesdns.com")
    parser.add_argument("--password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    cj = http.cookiejar.CookieJar()
    op = make_opener(args.insecure, cj)
    raw_op = make_opener(args.insecure)

    # Read original domain flags so finally restores exact state.
    dom_out = ssh_admin(args.ssh_host, ["show-domain", args.domain])
    orig_ac = "on" if "Autocrypt:        true" in dom_out else "off"
    orig_hkp = "on" if "HKP Enabled:      true" in dom_out else "off"

    created_key = False
    try:
        # 1. POST /pks/add MUST reject with 403 Forbidden (read-only).
        code, _, _ = http_req(raw_op, "POST", f"{base}/pks/add", body=b"keytext=invalid", headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert code == 403, f"expected 403 on POST /pks/add, got {code}"
        print("[PASS] 1. POST /pks/add rejected with 403 Forbidden")

        # 2. Unknown op returns 501 Not Implemented.
        code, _, _ = http_req(raw_op, "GET", f"{base}/pks/lookup?op=bogus&search=alice")
        assert code == 501, f"expected 501 on unknown HKP op, got {code}"
        print("[PASS] 2. Unknown HKP op returns 501")

        # 3. Login to Webmail API.
        login_body = json.dumps({"email": args.user, "password": args.password}).encode("utf-8")
        code, _, body = http_req(op, "POST", f"{base}/api/v1/auth/login", body=login_body, headers={"Content-Type": "application/json"})
        assert code == 200, f"login failed: {code} {body}"

        # 4. Ensure user has an OpenPGP identity for testing.
        code, _, key_body = http_req(op, "GET", f"{base}/api/v1/openpgp/key")
        key_data = json.loads(key_body)
        if key_data.get("hasKeys") is False:
            gen_body = json.dumps({"name": "Alice E2E", "algorithm": "curve25519", "expiryDays": 365}).encode("utf-8")
            code, _, gen_resp = http_req(op, "POST", f"{base}/api/v1/openpgp/generate", body=gen_body, headers={"Content-Type": "application/json"})
            assert code == 200, f"openpgp generate failed: {code} {gen_resp}"
            key_data = json.loads(gen_resp)["key"]
            created_key = True
        fp = key_data["fingerprint"]
        print(f"[PASS] 3. OpenPGP identity ready (fp={fp[:16]}...)")

        # 5. Disabled HKP returns 404; enabling hkp_enabled serves key over /pks/lookup and /.well-known/pks/lookup.
        ssh_admin(args.ssh_host, ["update-domain", args.domain, "--hkp=off", "--autocrypt=on"])
        code, _, _ = http_req(raw_op, "GET", f"{base}/pks/lookup?op=get&options=mr&search={urllib.parse.quote(args.user)}")
        assert code == 404, f"expected 404 when HKP disabled, got {code}"
        ssh_admin(args.ssh_host, ["update-domain", args.domain, "--hkp=on"])

        code, hdrs, body = http_req(raw_op, "GET", f"{base}/pks/lookup?op=get&options=mr&search={urllib.parse.quote(args.user)}")
        assert code == 200 and hdrs.get("content-type", "").startswith("application/pgp-keys") and "BEGIN PGP PUBLIC KEY BLOCK" in body, f"HKP get failed: {code} {hdrs}"
        print("[PASS] 4. GET /pks/lookup?op=get&options=mr serves ASCII-armored key")

        code, hdrs, body = http_req(raw_op, "GET", f"{base}/.well-known/pks/lookup?op=index&options=mr&search=0x{fp}")
        assert code == 200 and body.startswith(f"info:1:1\npub:{fp}:"), f"HKP index failed: {code} {body}"
        print("[PASS] 5. GET /.well-known/pks/lookup?op=index&options=mr matches fingerprint")

        # 6. Autocrypt settings update, peers list (empty array not null), and recommendation API.
        code, _, body = http_req(op, "PUT", f"{base}/api/v1/openpgp/autocrypt/settings", body=b'{"autocryptEnabled":true,"preferEncrypt":"mutual"}', headers={"Content-Type": "application/json"})
        assert code == 200 and json.loads(body).get("preferEncrypt") == "mutual", f"autocrypt settings failed: {code} {body}"
        code, _, body = http_req(op, "GET", f"{base}/api/v1/openpgp/autocrypt/peers")
        assert code == 200 and isinstance(json.loads(body).get("peers"), list), f"autocrypt peers failed: {code} {body}"
        code, _, body = http_req(op, "POST", f"{base}/api/v1/openpgp/autocrypt/recommend", body=json.dumps({"recipients": [args.user]}).encode("utf-8"), headers={"Content-Type": "application/json"})
        assert code == 200 and json.loads(body).get("recommendation") in ("encrypt", "available"), f"autocrypt recommend failed: {code} {body}"
        print("[PASS] 6. Autocrypt settings, peers list, and recommendation API verified")
        print("[PASS] 7. All Autocrypt v1.1 and HKP live E2E checks passed")
        return 0
    finally:
        if created_key:
            http_req(op, "DELETE", f"{base}/api/v1/openpgp/key")
        ssh_admin(args.ssh_host, ["update-domain", args.domain, f"--autocrypt={orig_ac}", f"--hkp={orig_hkp}"])


if __name__ == "__main__":
    sys.exit(main())
