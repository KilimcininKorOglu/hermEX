#!/usr/bin/env python3
"""Live E2E verification for self-service domain onboarding and DNS TXT verification."""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import urllib.error
import urllib.request


def ssh_admin_cmd(host: str, args: list[str]) -> list[str]:
    remote = shlex.join(["/opt/hermex/current/bin/hermex-admin", "-config", "/etc/hermex/config.json", *args])
    return ["ssh", host, remote]


def run_admin_cli(host: str, args: list[str]) -> str:
    res = subprocess.run(ssh_admin_cmd(host, args), capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        detail = (res.stdout + res.stderr).strip()
        raise RuntimeError(f"hermex-admin {args} exited {res.returncode}: {detail}")
    return res.stdout.strip()


def http_status(url: str, method: str = "GET", data: bytes | None = None) -> int:
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code


def main() -> int:
    parser = argparse.ArgumentParser(description="Domain onboarding live E2E")
    parser.add_argument("--ssh-host", default="mail-hermesdns")
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    args = parser.parse_args()

    dom = "e2eonboard-tmp.invalid"
    orig_settings = json.loads(run_admin_cli(args.ssh_host, ["onboarding-settings"]))
    assert orig_settings["public_signup_enabled"] is False, f"expected public signup disabled by default: {orig_settings}"
    print("[PASS] 1. Verified onboarding defaults (public_signup_enabled=false)")

    pub_code = http_status(f"{args.admin_url}/admin/onboarding/public", method="POST", data=b"{}")
    assert pub_code == 403, f"expected 403 when public signup disabled, got {pub_code}"
    ui_pub_code = http_status(f"{args.admin_url}/admin/ui/register-domain")
    assert ui_pub_code == 403, f"expected 403 on disabled public UI page, got {ui_pub_code}"
    print("[PASS] 2. Confirmed public onboarding API and UI return 403 while disabled")

    created = json.loads(run_admin_cli(args.ssh_host, [
        "create-domain-onboarding", dom, "--create-org", "--org-name=E2EOnboardTmp",
    ]))
    req = created["request"]
    req_id = str(req["id"])
    assert req["verify_record_name"] == f"_hermex-verify.{dom}", req
    assert req["verify_record_value"].startswith("hermex-verification="), req
    assert len(created["status_token"]) == 64, "expected opaque 64-hex status token"
    print(f"[PASS] 3. Created pending onboarding claim id={req_id} with _hermex-verify TXT token")

    try:
        domains_out = run_admin_cli(args.ssh_host, ["list-domains"])
        assert dom not in domains_out, f"unverified domain {dom} must not appear in list-domains"
        print("[PASS] 4. Confirmed unverified domain stays absent from active domains")

        verify_out = json.loads(run_admin_cli(args.ssh_host, ["verify-domain-onboarding", req_id]))
        assert verify_out["verified"] is False, f"unexpected verification pass: {verify_out}"
        assert verify_out["request"]["status"] == "pending", verify_out
        assert verify_out["request"]["check_count"] >= 1, verify_out
        print("[PASS] 5. Confirmed missing DNS TXT record leaves claim pending and increments check_count")
    finally:
        run_admin_cli(args.ssh_host, ["cancel-domain-onboarding", req_id])
    shown = json.loads(run_admin_cli(args.ssh_host, ["show-domain-onboarding", req_id]))
    assert shown["status"] == "cancelled", shown
    print("[PASS] 6. Cancelled temporary onboarding claim cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
