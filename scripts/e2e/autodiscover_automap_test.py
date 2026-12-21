#!/usr/bin/env python3
"""Permanent live E2E checks for Autodiscover delegated/shared mailbox auto-mapping."""

from __future__ import annotations

import argparse
import base64
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any


def make_opener(insecure: bool = False) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(),
    )


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    payload: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Content-Type": "application/json"} if payload is not None else {}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed: Any = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw
        return exc.code, parsed


def admin_login(opener: urllib.request.OpenerDirector, base: str, user: str, password: str) -> str:
    st, data = req_json(opener, "POST", f"{base}/admin/login", {"login": user, "password": password})
    if st not in (200, 204):
        raise AssertionError(f"admin login failed: status={st} body={data}")
    if isinstance(data, dict) and data.get("csrf"):
        return str(data["csrf"])
    for h in opener.handlers:
        if isinstance(h, urllib.request.HTTPCookieProcessor):
            for cookie in h.cookiejar:
                if "csrf" in cookie.name.lower():
                    return cookie.value
    return ""


def post_xml(
    url: str,
    user: str,
    password: str,
    body: str,
    extra_headers: dict[str, str] | None = None,
    insecure: bool = False,
) -> tuple[int, str]:
    opener = make_opener(insecure)
    hdrs = {"Content-Type": "text/xml; charset=utf-8"}
    if password:
        tok = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        hdrs["Authorization"] = f"Basic {tok}"
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(url, data=body.encode("utf-8"), headers=hdrs, method="POST")
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def parse_pox_alts(xml_text: str) -> tuple[str, str, list[dict[str, str]]]:
    root = ET.fromstring(xml_text)
    ns = {"o": "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"}
    smtp_el = root.find(".//o:User/o:AutoDiscoverSMTPAddress", ns)
    dn_el = root.find(".//o:User/o:DisplayName", ns)
    alts: list[dict[str, str]] = []
    for el in root.findall(".//o:Account/o:AlternativeMailbox", ns):
        entry: dict[str, str] = {}
        for child in list(el):
            entry[child.tag.split("}", 1)[-1]] = child.text or ""
        alts.append(entry)
    return (smtp_el.text if smtp_el is not None and smtp_el.text else ""), (dn_el.text if dn_el is not None and dn_el.text else ""), alts


def soap_envelope(mailbox: str, settings: list[str]) -> str:
    ns_ad = "http://schemas.microsoft.com/exchange/2010/Autodiscover"
    ns_soap = "http://schemas.xmlsoap.org/soap/envelope/"
    s_xml = "".join(f"<a:Setting>{s}</a:Setting>" for s in settings)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<soap:Envelope xmlns:a="{ns_ad}" xmlns:soap="{ns_soap}">'
        "<soap:Body><a:GetUserSettingsRequestMessage><a:Request>"
        f"<a:Users><a:User><a:Mailbox>{mailbox}</a:Mailbox></a:User></a:Users>"
        f"<a:RequestedSettings>{s_xml}</a:RequestedSettings>"
        "</a:Request></a:GetUserSettingsRequestMessage></soap:Body></soap:Envelope>"
    )


def check(cond: bool, label: str, passed: list[str], detail: str = "") -> None:
    if not cond:
        raise AssertionError(f"FAIL {label}: {detail}")
    passed.append(label)
    print(f"PASS {label}")


def run_suite(args: argparse.Namespace) -> int:
    passed: list[str] = []
    admin_op = make_opener(args.insecure)
    csrf = admin_login(admin_op, args.admin_url, args.admin_user, args.admin_pass)
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    alice_enc = urllib.parse.quote("alice@hermesdns.com", safe="")
    team_enc = urllib.parse.quote("team@hermesdns.com", safe="")

    _, orig_team_owners = req_json(admin_op, "GET", f"{args.admin_url}/admin/users/{team_enc}/storeowners", None, hdrs)
    orig_owners = list(orig_team_owners.get("data", [])) if isinstance(orig_team_owners, dict) else []
    _, orig_alice_ds = req_json(admin_op, "GET", f"{args.admin_url}/admin/users/{alice_enc}/delegate-settings", None, hdrs)
    orig_bob_flags = orig_alice_ds.get("flags", {}).get("bob@hermesdns.com", {}) if isinstance(orig_alice_ds, dict) else {}

    pox_url = f"{args.base_url}/autodiscover/autodiscover.xml"
    soap_url = f"{args.base_url}/autodiscover/autodiscover.svc"
    try:
        owners_with_bob = sorted(set(orig_owners + ["bob@hermesdns.com"]))
        st, _ = req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{team_enc}/storeowners", owners_with_bob, hdrs)
        check(st == 204, "admin add bob to team storeowners", passed, f"status={st}")
        st, _ = req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{alice_enc}/delegate-settings", {"grantee": "bob@hermesdns.com", "auto_map": True}, hdrs)
        check(st == 200, "admin enable bob auto_map on alice", passed, f"status={st}")

        st, _ = post_xml(pox_url, "bob@hermesdns.com", "", "<Autodiscover/>", insecure=args.insecure)
        check(st == 401, "unauth POX autodiscover returns 401", passed, f"status={st}")

        st, rpc_body = post_xml(pox_url, "bob@hermesdns.com", args.bob_pass, "<Autodiscover/>", insecure=args.insecure)
        check(st == 200, "bob POX RPC HTTP 200", passed, f"status={st}")
        _, _, rpc_alts = parse_pox_alts(rpc_body)
        by_dn = {a.get("LegacyDN", "").lower(): a for a in rpc_alts if a.get("Type") == "Delegate"}
        check("/cn=alice@hermesdns.com" in "".join(by_dn.keys()) and "/cn=team@hermesdns.com" in "".join(by_dn.keys()), "POX RPC lists alice and team as Delegate", passed, str(rpc_alts))
        check(all(not a.get("SmtpAddress") and bool(a.get("Server")) for a in by_dn.values()), "POX RPC omits SmtpAddress and sets Server", passed, str(rpc_alts))

        st, mapi_body = post_xml(pox_url, "bob@hermesdns.com", args.bob_pass, "<Autodiscover/>", {"X-MapiHttpCapability": "1"}, args.insecure)
        check(st == 200, "bob POX MAPI HTTP 200", passed, f"status={st}")
        _, _, mapi_alts = parse_pox_alts(mapi_body)
        by_smtp = {a.get("SmtpAddress", "").lower(): a for a in mapi_alts if a.get("Type") == "Delegate"}
        check("alice@hermesdns.com" in by_smtp and "team@hermesdns.com" in by_smtp, "POX MAPI lists alice and team SmtpAddress", passed, str(mapi_alts))
        check(all(not a.get("LegacyDN") and not a.get("Server") for a in by_smtp.values()), "POX MAPI omits LegacyDN and Server", passed, str(mapi_alts))

        st, soap_body = post_xml(soap_url, "bob@hermesdns.com", args.bob_pass, soap_envelope("bob@hermesdns.com", ["AlternateMailboxes"]), insecure=args.insecure)
        check(st == 200 and "AlternateMailboxCollectionSetting" in soap_body, "SOAP AlternateMailboxes HTTP 200", passed, f"status={st}")
        check("alice@hermesdns.com" in soap_body and "team@hermesdns.com" in soap_body and "<Type>Delegate</Type>" in soap_body, "SOAP lists alice and team as Delegate", passed, soap_body[:400])

        sec_req = "<Autodiscover><Request><EMailAddress>team@hermesdns.com</EMailAddress></Request></Autodiscover>"
        st, sec_body = post_xml(pox_url, "bob@hermesdns.com", args.bob_pass, sec_req, {"X-MapiHttpCapability": "1"}, args.insecure)
        sec_smtp, _, sec_alts = parse_pox_alts(sec_body)
        check(st == 200 and sec_smtp.lower() == "team@hermesdns.com" and len(sec_alts) == 0 and "MailboxId=team%40hermesdns.com" in sec_body, "POX authorized secondary lookup team", passed, sec_body[:400])

        st, foreign_body = post_xml(pox_url, "bob@hermesdns.com", args.bob_pass, "<Autodiscover><Request><EMailAddress>elif@sanalofis.com.tr</EMailAddress></Request></Autodiscover>", {"X-MapiHttpCapability": "1"}, args.insecure)
        f_smtp, _, _ = parse_pox_alts(foreign_body)
        check(st == 200 and f_smtp.lower() == "bob@hermesdns.com" and "elif@sanalofis.com.tr" not in foreign_body, "POX cross-org target falls back to caller", passed, foreign_body[:400])

        st, sec_soap = post_xml(soap_url, "bob@hermesdns.com", args.bob_pass, soap_envelope("team@hermesdns.com", ["AutoDiscoverSMTPAddress", "ExternalMapiHttpMailStoreUrl", "AlternateMailboxes"]), insecure=args.insecure)
        check(st == 200 and "<Value>team@hermesdns.com</Value>" in sec_soap and "MailboxId=team%40hermesdns.com" in sec_soap and "AlternateMailboxCollectionSetting" not in sec_soap, "SOAP authorized secondary lookup team", passed, sec_soap[:400])

        st, _ = req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{alice_enc}/delegate-settings", {"grantee": "bob@hermesdns.com", "auto_map": False}, hdrs)
        check(st == 200, "admin disable bob auto_map on alice", passed, f"status={st}")
        st, opt_body = post_xml(pox_url, "bob@hermesdns.com", args.bob_pass, "<Autodiscover/>", {"X-MapiHttpCapability": "1"}, args.insecure)
        _, _, opt_alts = parse_pox_alts(opt_body)
        opt_smtps = {a.get("SmtpAddress", "").lower() for a in opt_alts}
        check(st == 200 and "alice@hermesdns.com" not in opt_smtps and "team@hermesdns.com" in opt_smtps, "opt-out hides alice while keeping team", passed, str(opt_alts))
    finally:
        req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{team_enc}/delegate-settings", {"grantee": "bob@hermesdns.com", "auto_map": True}, hdrs)
        req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{team_enc}/storeowners", orig_owners, hdrs)
        restore_payload = {
            "grantee": "bob@hermesdns.com",
            "receive_copies_of_meeting_messages": bool(orig_bob_flags.get("receive_copies_of_meeting_messages", False)),
            "view_private_items": bool(orig_bob_flags.get("view_private_items", False)),
            "auto_map": bool(orig_bob_flags.get("auto_map", True)) if orig_bob_flags.get("auto_map") is not None else True,
        }
        req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{alice_enc}/delegate-settings", restore_payload, hdrs)

    print(f"SUMMARY: {len(passed)} passed, 0 failed")
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--admin-url", default="https://admin.hermesdns.com")
    p.add_argument("--base-url", default="https://mail.hermesdns.com")
    p.add_argument("--admin-user", default="postmaster@hermesdns.com")
    p.add_argument("--admin-pass", required=True)
    p.add_argument("--bob-pass", required=True)
    p.add_argument("--insecure", action="store_true")
    return run_suite(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
