#!/usr/bin/env python3
"""Unified runner for all hermEX live E2E test suites."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

ALL_SUITES = (
    "smtp",
    "imap",
    "pop3",
    "sieve",
    "dav",
    "ews",
    "activesync",
    "mapihttp",
    "oab",
    "jmap",
    "webmail",
    "admin_mcp",
    "migration",
    "oauth2",
    "sso",
    "observability",
    "backup",
    "cluster_ha",
)


def admin_auth_args(args: argparse.Namespace) -> list[str]:
    if not (args.admin_user and args.admin_password):
        return []
    return ["--admin-user", args.admin_user, "--admin-password", args.admin_password]


def build_suite_cmd(suite: str, args: argparse.Namespace, e2e_dir: Path) -> list[str]:
    base = [sys.executable]
    ins = ["--insecure"] if args.insecure else []
    sni = ["--tls-server-name", args.tls_server_name] if args.tls_server_name else []

    host_scripts = {"smtp": "smtp_test.py", "imap": "imap_test.py", "pop3": "pop3_test.py", "sieve": "sieve_test.py"}
    if suite in host_scripts:
        extra = ["--peer-user", args.peer_user] if suite == "imap" and args.peer_user else []
        return base + [str(e2e_dir / host_scripts[suite]), "--host", args.host, "--user", args.user, "--password", args.password] + extra + sni + ins
    if suite == "admin_mcp":
        return base + [str(e2e_dir / "admin_mcp_test.py"), "--admin-url", args.admin_url] + admin_auth_args(args) + ins
    if suite == "migration":
        url_args = ["--admin-url", args.admin_url] if args.admin_url else []
        return base + [str(e2e_dir / "migration_test.py"), "--base-url", args.base_url, "--user", args.user, "--password", args.password] + url_args + admin_auth_args(args) + ins
    if suite == "oauth2":
        url_args = ["--admin-url", args.admin_url] if args.admin_url else []
        return base + [str(e2e_dir / "oauth2_test.py"), "--host", args.host, "--base-url", args.base_url, "--user", args.user, "--password", args.password] + url_args + admin_auth_args(args) + sni + ins
    if suite == "sso":
        return base + [str(e2e_dir / "sso_test.py"), "--base-url", args.base_url, "--admin-url", args.admin_url, "--user", args.user, "--password", args.password] + admin_auth_args(args) + ins
    if suite == "observability":
        return base + [str(e2e_dir / "observability_test.py"), "--admin-url", args.admin_url, "--base-url", args.base_url] + admin_auth_args(args) + ins
    if suite == "backup":
        return base + [str(e2e_dir / "backup_test.py"), "--admin-url", args.admin_url] + admin_auth_args(args) + ins
    if suite == "cluster_ha":
        return base + [str(e2e_dir / "cluster_ha_test.py"), "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password] + admin_auth_args(args) + ins

    script_map = {
        "dav": "dav_test.py",
        "ews": "ews_test.py",
        "activesync": "activesync_test.py",
        "mapihttp": "mapihttp_test.py",
        "oab": "oab_test.py",
        "jmap": "jmap_test.py",
        "webmail": "webmail_test.py",
    }
    return base + [str(e2e_dir / script_map[suite]), "--base-url", args.base_url, "--user", args.user, "--password", args.password] + ins


def run_suite(suite: str, cmd: list[str]) -> bool:
    print(f"\n=== RUNNING SUITE: {suite} ===")
    proc = subprocess.run(cmd, check=False)
    ok = proc.returncode == 0
    print(f"=== SUITE {suite}: {'PASS' if ok else 'FAIL'} (exit={proc.returncode}) ===")
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Run all hermEX live E2E test suites")
    parser.add_argument("--host", required=True, help="Mail host/IP for SMTP/IMAP/POP3")
    parser.add_argument("--base-url", required=True, help="HTTPS base URL for DAV/EWS/EAS/MAPI/Webmail")
    parser.add_argument("--admin-url", default="", help="HTTPS base URL for Admin/MCP (optional)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--peer-user", default="", help="Optional peer user for IMAP ACL tests")
    parser.add_argument("--admin-user", default="", help="Optional admin login for Admin/MCP tests")
    parser.add_argument("--admin-password", default="", help="Optional admin password")
    parser.add_argument("--tls-server-name", default="", help="Optional TLS SNI override")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    parser.add_argument("--suites", default=",".join(ALL_SUITES), help="Comma-separated suite list")
    args = parser.parse_args()

    e2e_dir = Path(__file__).resolve().parent
    selected = [s.strip() for s in args.suites.split(",") if s.strip()]
    results: list[tuple[str, bool]] = []
    for suite in selected:
        if suite not in ALL_SUITES:
            print(f"Unknown suite: {suite}", file=sys.stderr)
            return 2
        if suite in ("admin_mcp", "sso", "observability", "backup", "cluster_ha") and not args.admin_url:
            continue
        cmd = build_suite_cmd(suite, args, e2e_dir)
        results.append((suite, run_suite(suite, cmd)))

    failed = [s for s, ok in results if not ok]
    print(f"\nALL SUITES SUMMARY: {len(results) - len(failed)}/{len(results)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
