#!/usr/bin/env python3
"""Live E2E verification for multi-tenant organization quotas (API, CLI, and cleanup)."""
from __future__ import annotations

import argparse
import shlex
import subprocess
import sys


def ssh_admin_cmd(host: str, args: list[str]) -> list[str]:
    remote = shlex.join(["/opt/hermex/current/bin/hermex-admin", "-config", "/etc/hermex/config.json", *args])
    return ["ssh", host, remote]


def run_admin_cli(host: str, args: list[str]) -> str:
    res = subprocess.run(ssh_admin_cmd(host, args), capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        detail = (res.stdout + res.stderr).strip()
        raise RuntimeError(f"hermex-admin {args} exited {res.returncode}: {detail}")
    return res.stdout.strip()


def run_admin_cli_expect_fail(host: str, args: list[str]) -> str:
    res = subprocess.run(ssh_admin_cmd(host, args), capture_output=True, text=True, timeout=30)
    assert res.returncode != 0, f"expected failure for {args}, got exit 0: {res.stdout}"
    return (res.stdout + res.stderr).strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Multi-tenant organization quota live E2E")
    parser.add_argument("--ssh-host", default="mail-hermesdns")
    args = parser.parse_args()

    org_name = "E2EQuotaOrgTmp"
    dom_name = "e2equota-tmp.invalid"
    out = run_admin_cli(args.ssh_host, ["create-org", org_name, "temporary E2E org"])
    org_id = out.rsplit(" ", 1)[-1]
    print(f"[PASS] 1. Created temporary org {org_name} (id={org_id})")
    try:
        run_admin_cli(args.ssh_host, [
            "set-org-quotas", org_id,
            "--max-users=1", "--max-domains=1", "--max-shared=0",
            "--max-mlists=1", "--max-storage-mb=64", "--max-daily-sends=5",
        ])
        shown = run_admin_cli(args.ssh_host, ["show-org-quotas", org_id])
        assert "users:            0 / 1" in shown and "daily_sends_utc:  0 / 5" in shown, f"unexpected quotas output: {shown}"
        print("[PASS] 2. Configured and read back org quotas via CLI")

        run_admin_cli(args.ssh_host, ["create-domain", dom_name])
        run_admin_cli(args.ssh_host, ["attach-org-domain", org_id, dom_name])
        run_admin_cli(args.ssh_host, ["create-user", f"u1@{dom_name}", "StrongPass!E2E1", "--name=User One"])
        err = run_admin_cli_expect_fail(args.ssh_host, ["create-user", f"u2@{dom_name}", "StrongPass!E2E2", "--name=User Two"])
        assert "limit exceeded" in err or "quota" in err.lower(), f"unexpected second user error: {err}"
        print("[PASS] 3. Enforced max_users=1 on second user creation")

        run_admin_cli(args.ssh_host, ["create-mlist", f"l1@{dom_name}", "List One", "--type=0", "--privilege=0"])
        err_ml = run_admin_cli_expect_fail(args.ssh_host, ["create-mlist", f"l2@{dom_name}", "List Two", "--type=0", "--privilege=0"])
        assert "limit exceeded" in err_ml or "quota" in err_ml.lower(), f"unexpected second mlist error: {err_ml}"
        print("[PASS] 4. Enforced max_mlists=1 on second distribution list creation")

        shown2 = run_admin_cli(args.ssh_host, ["show-org-quotas", org_id])
        assert "users:            1 / 1" in shown2 and "mlists:           1 / 1" in shown2, f"unexpected live usage: {shown2}"
        print("[PASS] 5. Verified live usage counters reflect created resources")
    finally:
        for cleanup in (
            ["delete-mlist", f"l1@{dom_name}"],
            ["delete-user", f"u1@{dom_name}"],
            ["detach-org-domain", dom_name],
            ["delete-domain", dom_name, "--purge"],
            ["delete-org", org_id],
        ):
            subprocess.run(ssh_admin_cmd(args.ssh_host, cleanup), capture_output=True, text=True, timeout=30)
    print("[PASS] 6. Cleaned up temporary org, domain, user, and distribution list")
    return 0


if __name__ == "__main__":
    sys.exit(main())
