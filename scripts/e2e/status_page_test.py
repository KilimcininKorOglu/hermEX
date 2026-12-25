#!/usr/bin/env python3
"""Live E2E verification for the public /status page, JSON feed, maintenance lifecycle, and Webmail banner."""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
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


def fetch_text(url: str) -> str:
    with urllib.request.urlopen(url, timeout=15) as resp:
        assert resp.status == 200, f"expected 200 for {url}, got {resp.status}"
        return resp.read().decode("utf-8", errors="replace")


def main() -> int:
    parser = argparse.ArgumentParser(description="Public status page live E2E")
    parser.add_argument("--ssh-host", default="mail-hermesdns")
    parser.add_argument("--mail-url", default="https://mail.hermesdns.com")
    parser.add_argument("--admin-url", default="https://admin.hermesdns.com")
    args = parser.parse_args()

    run_admin_cli(args.ssh_host, ["refresh-public-status"])
    html = fetch_text(f"{args.mail_url}/status")
    assert "SMTP" in html and "IMAP" in html and "Webmail" in html and "JMAP" in html, "missing core components on mail /status"
    assert "127.0.0.1:8701" not in html and "/healthz" not in html, "internal probe URL leaked on /status"
    print("[PASS] 1. Verified mail /status HTML renders components without internal leaks")

    admin_html = fetch_text(f"{args.admin_url}/status")
    assert "SMTP" in admin_html and "DAV" in admin_html, "missing components on admin /status"
    print("[PASS] 2. Verified admin /status HTML reachable")

    snap = json.loads(fetch_text(f"{args.mail_url}/status/json"))
    assert snap["enabled"] is True and len(snap["components"]) >= 6, snap
    print("[PASS] 3. Verified /status/json snapshot structure")

    created = json.loads(run_admin_cli(args.ssh_host, [
        "create-status-incident", "E2E Planned Maintenance",
        "--kind=maintenance", "--status=in_progress", "--components=smtp", "--message=E2E check",
    ]))
    inc_id = str(created["id"])
    try:
        banner = json.loads(fetch_text(f"{args.mail_url}/api/v1/status/banner"))
        assert any(m["title"] == "E2E Planned Maintenance" for m in banner["maintenances"]), banner
        html2 = fetch_text(f"{args.mail_url}/status")
        assert "E2E Planned Maintenance" in html2, "maintenance missing on /status"
        print("[PASS] 4. Confirmed active maintenance appears on /status and Webmail banner API")

        updated = json.loads(run_admin_cli(args.ssh_host, [
            "add-status-incident-update", inc_id, "completed", "E2E maintenance finished",
        ]))
        assert updated["status"] == "completed", updated
        print("[PASS] 5. Added completion update to maintenance window")
    finally:
        run_admin_cli(args.ssh_host, ["delete-status-incident", inc_id])
    banner_after = json.loads(fetch_text(f"{args.mail_url}/api/v1/status/banner"))
    assert not any(m["title"] == "E2E Planned Maintenance" for m in banner_after["maintenances"]), banner_after
    print("[PASS] 6. Deleted temporary maintenance window cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
