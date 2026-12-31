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
    "ldap_sync",
    "compliance",
    "cluster_podbridge",
    "av_quarantine",
    "webauthn",
    "rule_converter",
    "webhooks",
    "siem",
    "acme_dns01",
    "dkim_rotation",
    "dkim_dual_signing",
    "scim",
    "message_trace",
    "zap",
    "antibec",
    "dynamic_groups_domain_alias",
    "mailflow_simulator",
    "executive_brief",
    "phishing_sim",
    "worm_archive",
    "expiring_grants",
    "dmarc_spf_tools",
    "subscriptions",
    "privacy_proxy",
    "masked_email",
    "central_signatures_mail_merge",
    "admin_layout",
    "document_preview_gallery",
    "recurring_scheduled_emails",
    "structured_cards",
    "meeting_polls",
    "voting_buttons",
    "workspaces",
    "inbound_routes",
    "contact_dedup",
    "room_kiosk",
    "whitelabel_templates",
    "storage_analytics",
    "dns_sync",
    "quota_warnings_storage",
    "pod_drain",
    "dnsbl_reputation",
    "declarative_config",
    "deliverability_tls_observatory",
    "mobile_push",
    "priority_relay_lanes",
    "caldav_tz_series_conflicts",
    "rule_builder",
    "sender_macros_shortcuts",
    "rss_feeds",
    "team_ooo",
    "kanban_board",
    "doctor",
    "bench",
    "recall_parity",
    "tlsrpt_report_settings",
    "archive_policy",
    "geoip_update",
    "public_holidays",
)

ADMIN_REQUIRED_SUITES = frozenset({
    "admin_mcp",
    "sso",
    "observability",
    "backup",
    "cluster_ha",
    "ldap_sync",
    "compliance",
    "cluster_podbridge",
    "av_quarantine",
    "webauthn",
    "rule_converter",
    "webhooks",
    "siem",
    "acme_dns01",
    "dkim_rotation",
    "dkim_dual_signing",
    "message_trace",
    "zap",
    "dynamic_groups_domain_alias",
    "mailflow_simulator",
    "executive_brief",
    "phishing_sim",
    "worm_archive",
    "expiring_grants",
    "dmarc_spf_tools",
    "subscriptions",
    "privacy_proxy",
    "masked_email",
    "central_signatures_mail_merge",
    "admin_layout",
    "document_preview_gallery",
    "recurring_scheduled_emails",
    "structured_cards",
    "meeting_polls",
    "workspaces",
    "inbound_routes",
    "contact_dedup",
    "room_kiosk",
    "whitelabel_templates",
    "storage_analytics",
    "dns_sync",
    "pod_drain",
    "dnsbl_reputation",
    "declarative_config",
    "deliverability_tls_observatory",
    "mobile_push",
    "smime_lifecycle_gateway",
    "priority_relay_lanes",
    "rss_feeds",
    "team_ooo",
    "kanban_board",
    "doctor",
    "bench",
    "tlsrpt_report_settings",
    "archive_policy",
    "geoip_update",
    "public_holidays",
})

HOST_SUITES = {"smtp": "smtp_test.py", "imap": "imap_test.py", "pop3": "pop3_test.py", "sieve": "sieve_test.py"}

BASE_USER_SUITES = {
    "dav": "dav_test.py",
    "caldav_tz_series_conflicts": "caldav_tz_series_conflicts_test.py",
    "ews": "ews_test.py",
    "activesync": "activesync_test.py",
    "mapihttp": "mapihttp_test.py",
    "oab": "oab_test.py",
    "jmap": "jmap_test.py",
    "webmail": "webmail_test.py",
    "recall_parity": "recall_parity_test.py",
}


def admin_auth_args(args: argparse.Namespace) -> list[str]:
    if not (args.admin_user and args.admin_password):
        return []
    return ["--admin-user", args.admin_user, "--admin-password", args.admin_password]


def ldap_extra_args(args: argparse.Namespace) -> list[str]:
    if not args.ldap_url:
        return []
    return [
        "--ldap-url", args.ldap_url,
        "--ldap-bind-dn", args.ldap_bind_dn,
        "--ldap-bind-password", args.ldap_bind_password,
        "--ldap-base-dn", args.ldap_base_dn,
    ]


def build_admin_suite_cmd(suite: str, args: argparse.Namespace, e2e_dir: Path) -> list[str]:
    base = [sys.executable]
    ins = ["--insecure"] if args.insecure else []
    sni = ["--tls-server-name", args.tls_server_name] if args.tls_server_name else []
    adm = admin_auth_args(args)
    url_args = ["--admin-url", args.admin_url] if args.admin_url else []
    specs = {
        "admin_mcp": (["admin_mcp_test.py", "--admin-url", args.admin_url], []),
        "migration": (["migration_test.py", "--base-url", args.base_url, "--user", args.user, "--password", args.password], url_args),
        "oauth2": (["oauth2_test.py", "--host", args.host, "--base-url", args.base_url, "--user", args.user, "--password", args.password], url_args + sni),
        "sso": (["sso_test.py", "--base-url", args.base_url, "--admin-url", args.admin_url, "--user", args.user, "--password", args.password], []),
        "observability": (["observability_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "backup": (["backup_test.py", "--admin-url", args.admin_url], []),
        "cluster_ha": (["cluster_ha_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "ldap_sync": (["ldap_sync_test.py", "--admin-url", args.admin_url], ldap_extra_args(args)),
        "compliance": (["compliance_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "cluster_podbridge": (["cluster_podbridge_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--host", args.host], sni),
        "av_quarantine": (["av_quarantine_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--host", args.host], sni),
        "webauthn": (["webauthn_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "rule_converter": (["rule_converter_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "webhooks": (["webhooks_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "siem": (["siem_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "acme_dns01": (["acme_dns01_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "dkim_rotation": (["dkim_rotation_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "dkim_dual_signing": (["dkim_dual_signing_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "scim": (["scim_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "message_trace": (["message_trace_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "zap": (["zap_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "antibec": (["antibec_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "dynamic_groups_domain_alias": (["dynamic_groups_domain_alias_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "mailflow_simulator": (["mailflow_simulator_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "executive_brief": (["executive_brief_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "phishing_sim": (["phishing_sim_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "worm_archive": (["worm_archive_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "expiring_grants": (["expiring_grants_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "dmarc_spf_tools": (["dmarc_spf_tools_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "subscriptions": (["subscriptions_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "privacy_proxy": (["privacy_proxy_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "masked_email": (["masked_email_test.py", "--host", args.host, "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "central_signatures_mail_merge": (["central_signatures_mail_merge_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "admin_layout": (["admin_layout_test.py", "--admin-url", args.admin_url], []),
        "document_preview_gallery": (["document_preview_gallery_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "recurring_scheduled_emails": (["recurring_scheduled_emails_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "structured_cards": (["structured_cards_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "meeting_polls": (["meeting_polls_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "voting_buttons": (["voting_buttons_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "contact_dedup": (["contact_dedup_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "room_kiosk": (["room_kiosk_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "whitelabel_templates": (["whitelabel_templates_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "storage_analytics": (["storage_analytics_test.py", "--admin-url", args.admin_url], []),
        "dns_sync": (["dns_sync_test.py", "--admin-url", args.admin_url], []),
        "quota_warnings_storage": (["quota_warnings_storage_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "pod_drain": (["pod_drain_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url], []),
        "deliverability_tls_observatory": (["deliverability_tls_observatory_test.py", "--admin-url", args.admin_url], []),
        "mobile_push": (["mobile_push_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "smime_lifecycle_gateway": (["smime_lifecycle_gateway_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "priority_relay_lanes": (["priority_relay_lanes_test.py", "--host", args.host, "--admin-url", args.admin_url], []),
        "rss_feeds": (["rss_feeds_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "team_ooo": (["team_ooo_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "kanban_board": (["kanban_board_test.py", "--host", args.host, "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
        "doctor": (["doctor_test.py", "--admin-url", args.admin_url, "--user", args.user, "--password", args.password], []),
        "bench": (["bench_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password, "--confirm-target"], []),
        "tlsrpt_report_settings": (["tlsrpt_report_settings_test.py", "--admin-url", args.admin_url], []),
        "archive_policy": (["archive_policy_test.py", "--host", args.host, "--admin-url", args.admin_url], []),
        "geoip_update": (["geoip_update_test.py", "--admin-url", args.admin_url], []),
        "public_holidays": (["public_holidays_test.py", "--admin-url", args.admin_url, "--base-url", args.base_url, "--user", args.user, "--password", args.password], []),
    }
    head, tail = specs[suite]
    return base + [str(e2e_dir / head[0])] + head[1:] + tail + adm + ins


def build_suite_cmd(suite: str, args: argparse.Namespace, e2e_dir: Path) -> list[str]:
    base = [sys.executable]
    ins = ["--insecure"] if args.insecure else []
    sni = ["--tls-server-name", args.tls_server_name] if args.tls_server_name else []
    if suite in HOST_SUITES:
        extra = ["--peer-user", args.peer_user] if suite == "imap" and args.peer_user else []
        return base + [str(e2e_dir / HOST_SUITES[suite]), "--host", args.host, "--user", args.user, "--password", args.password] + extra + sni + ins
    if suite in BASE_USER_SUITES:
        return base + [str(e2e_dir / BASE_USER_SUITES[suite]), "--base-url", args.base_url, "--user", args.user, "--password", args.password] + ins
    if suite == "rule_builder":
        return base + [str(e2e_dir / "rule_builder_test.py"), "--host", args.host, "--base-url", args.base_url, "--user", args.user, "--password", args.password] + ins
    if suite == "sender_macros_shortcuts":
        return base + [str(e2e_dir / "sender_macros_shortcuts_test.py"), "--host", args.host, "--base-url", args.base_url, "--user", args.user, "--password", args.password] + ins
    return build_admin_suite_cmd(suite, args, e2e_dir)


def run_suite(suite: str, cmd: list[str]) -> bool:
    print(f"\n=== RUNNING SUITE: {suite} ===")
    proc = subprocess.run(cmd, check=False)
    ok = proc.returncode == 0
    print(f"=== SUITE {suite}: {'PASS' if ok else 'FAIL'} (exit={proc.returncode}) ===")
    return ok


def parse_args() -> argparse.Namespace:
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
    parser.add_argument("--ldap-url", default="", help="Optional live LDAP/LDAPS URL for ldap_sync")
    parser.add_argument("--ldap-bind-dn", default="", help="Optional LDAP bind DN")
    parser.add_argument("--ldap-bind-password", default="", help="Optional LDAP bind password")
    parser.add_argument("--ldap-base-dn", default="", help="Optional LDAP search base DN")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    parser.add_argument("--suites", default=",".join(ALL_SUITES), help="Comma-separated suite list")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    e2e_dir = Path(__file__).resolve().parent
    selected = [s.strip() for s in args.suites.split(",") if s.strip()]
    results: list[tuple[str, bool]] = []
    for suite in selected:
        if suite not in ALL_SUITES:
            print(f"Unknown suite: {suite}", file=sys.stderr)
            return 2
        if suite in ADMIN_REQUIRED_SUITES and not args.admin_url:
            continue
        results.append((suite, run_suite(suite, build_suite_cmd(suite, args, e2e_dir))))

    failed = [s for s, ok in results if not ok]
    print(f"\nALL SUITES SUMMARY: {len(results) - len(failed)}/{len(results)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
