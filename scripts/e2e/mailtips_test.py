#!/usr/bin/env python3
"""Permanent live E2E verification for MS-OXWMT GetMailTips and Webmail MailTips parity."""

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
    payload: dict[str, Any] | None = None,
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


def ews_get_mailtips(
    opener: urllib.request.OpenerDirector,
    ews_url: str,
    user: str,
    password: str,
    recipients: list[str],
    requested: str = "All",
    sending_as: str | None = None,
) -> tuple[int, str]:
    sa = sending_as or user
    rcpt_xml = "".join(
        f"<t:Mailbox><t:EmailAddress>{a}</t:EmailAddress><t:RoutingType>SMTP</t:RoutingType></t:Mailbox>"
        for a in recipients
    )
    envelope = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types">'
        "<soap:Body>"
        '<GetMailTips xmlns="http://schemas.microsoft.com/exchange/services/2006/messages">'
        f"<SendingAs><t:EmailAddress>{sa}</t:EmailAddress></SendingAs>"
        f"<Recipients>{rcpt_xml}</Recipients>"
        f"<MailTipsRequested>{requested}</MailTipsRequested>"
        "</GetMailTips>"
        "</soap:Body></soap:Envelope>"
    )
    hdrs = {"Content-Type": "text/xml; charset=utf-8"}
    if password:
        tok = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        hdrs["Authorization"] = f"Basic {tok}"
    req = urllib.request.Request(ews_url, data=envelope.encode("utf-8"), headers=hdrs, method="POST")
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def parse_ews_tips(xml_text: str) -> dict[str, dict[str, str]]:
    root = ET.fromstring(xml_text)
    ns = {
        "m": "http://schemas.microsoft.com/exchange/services/2006/messages",
        "t": "http://schemas.microsoft.com/exchange/services/2006/types",
    }
    out: dict[str, dict[str, str]] = {}
    for msg in root.findall(".//m:MailTipsResponseMessageType", ns):
        mt = msg.find("m:MailTips", ns)
        if mt is None:
            continue
        addr_el = mt.find("t:RecipientAddress/t:EmailAddress", ns)
        if addr_el is None or not addr_el.text:
            continue
        entry: dict[str, str] = {}
        for child in list(mt):
            tag = child.tag.split("}", 1)[-1]
            if tag == "OutOfOffice":
                msg_el = child.find("t:ReplyBody/t:Message", ns)
                entry[tag] = msg_el.text if msg_el is not None and msg_el.text else ""
            else:
                entry[tag] = child.text or ""
        out[addr_el.text.lower()] = entry
    return out


def admin_login(opener: urllib.request.OpenerDirector, base: str, user: str, password: str) -> str:
    st, data = req_json(opener, "POST", f"{base}/admin/login", {"login": user, "password": password})
    if st not in (200, 204):
        raise AssertionError(f"admin login failed: status={st} body={data}")
    csrf = ""
    if isinstance(data, dict):
        csrf = str(data.get("csrf", ""))
    if not csrf:
        for h in opener.handlers:
            if isinstance(h, urllib.request.HTTPCookieProcessor):
                for cookie in h.cookiejar:
                    if "csrf" in cookie.name.lower():
                        csrf = cookie.value
    return csrf


def webmail_login(opener: urllib.request.OpenerDirector, base: str, user: str, password: str) -> None:
    st, data = req_json(opener, "POST", f"{base}/api/v1/auth/login", {"email": user, "password": password})
    if st != 200:
        raise AssertionError(f"webmail login failed: status={st} body={data}")


def check(cond: bool, label: str, passed: list[str], detail: str = "") -> None:
    if not cond:
        raise AssertionError(f"FAIL {label}: {detail}")
    passed.append(label)
    print(f"PASS {label}")


def run_suite(args: argparse.Namespace) -> int:
    passed: list[str] = []
    admin_op = make_opener(args.insecure)
    ews_op = make_opener(args.insecure)
    wm_op = make_opener(args.insecure)
    anon_op = make_opener(args.insecure)

    csrf = admin_login(admin_op, args.admin_url, args.admin_user, args.admin_pass)
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    bob_enc = urllib.parse.quote("bob@hermesdns.com", safe="")
    eng_enc = urllib.parse.quote("eng@hermesdns.com", safe="")

    try:
        st, _ = req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{bob_enc}", {"custom_mail_tip": "E2E Bob Tip"}, hdrs)
        check(st == 204, "admin set bob custom_mail_tip", passed, f"status={st}")
        st, _ = req_json(admin_op, "PUT", f"{args.admin_url}/admin/mlists/{eng_enc}/mailtip", {"custom_mail_tip": "E2E Eng Tip"}, hdrs)
        check(st == 204, "admin set eng mlist mailtip", passed, f"status={st}")
        st, _ = req_json(admin_op, "PUT", f"{args.admin_url}/admin/mlists/{eng_enc}/moderation", {"enabled": True, "moderators": ["postmaster@hermesdns.com"]}, hdrs)
        check(st == 204, "admin set eng mlist moderation", passed, f"status={st}")
        st, _ = req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{bob_enc}/oof", {"enabled": True, "internalReply": "E2E OOF active"}, hdrs)
        check(st in (200, 204), "admin set bob oof", passed, f"status={st}")

        st, _ = ews_get_mailtips(anon_op, args.ews_url, "alice@hermesdns.com", "", ["bob@hermesdns.com"])
        check(st == 401, "ews unauth GetMailTips returns 401", passed, f"status={st}")

        st, body = ews_get_mailtips(
            ews_op, args.ews_url, "alice@hermesdns.com", args.alice_pass,
            ["bob@hermesdns.com", "eng@hermesdns.com", "nobody-e2e@hermesdns.com", "external@example.com", "elif@sanalofis.com.tr"],
        )
        check(st == 200, "ews GetMailTips HTTP 200", passed, f"status={st}")
        tips = parse_ews_tips(body)

        bob = tips.get("bob@hermesdns.com", {})
        check(bob.get("OutOfOffice") == "E2E OOF active", "ews bob OutOfOffice", passed, str(bob))
        check(bob.get("CustomMailTip") == "E2E Bob Tip", "ews bob CustomMailTip", passed, str(bob))
        check(bob.get("Scope") == "2", "ews bob Scope=2", passed, str(bob))
        check(int(bob.get("MaxMessageSize", "0") or "0") > 0, "ews MaxMessageSize present", passed, str(bob))

        eng = tips.get("eng@hermesdns.com", {})
        check(eng.get("CustomMailTip") == "E2E Eng Tip", "ews eng CustomMailTip", passed, str(eng))
        check(eng.get("IsModerated") == "true", "ews eng IsModerated=true", passed, str(eng))
        check(int(eng.get("TotalMemberCount", "0") or "0") >= 2, "ews eng TotalMemberCount>=2", passed, str(eng))

        missing = tips.get("nobody-e2e@hermesdns.com", {})
        check(missing.get("InvalidRecipient") == "true", "ews missing local InvalidRecipient=true", passed, str(missing))

        ext = tips.get("external@example.com", {})
        check(ext.get("InvalidRecipient") == "false" and ext.get("Scope") == "4", "ews external Scope=4 valid", passed, str(ext))

        foreign = tips.get("elif@sanalofis.com.tr", {})
        check(foreign.get("Scope") == "4" and foreign.get("InvalidRecipient") == "false" and "CustomMailTip" not in foreign, "ews cross-tenant isolated as external", passed, str(foreign))

        st, filt_body = ews_get_mailtips(ews_op, args.ews_url, "alice@hermesdns.com", args.alice_pass, ["bob@hermesdns.com"], requested="CustomMailTip")
        check(st == 200 and "E2E Bob Tip" in filt_body and "<OutOfOffice" not in filt_body and "<Scope" not in filt_body, "ews MailTipsRequested filter", passed, filt_body[:300])

        st, ann_body = ews_get_mailtips(ews_op, args.ews_url, "bob@hermesdns.com", args.bob_pass, ["announce@hermesdns.com"])
        ann = parse_ews_tips(ann_body).get("announce@hermesdns.com", {})
        check(st == 200 and ann.get("DeliveryRestricted") == "true", "ews announce DeliveryRestricted for bob", passed, str(ann))

        st, _ = req_json(anon_op, "POST", f"{args.webmail_url}/api/v1/mail/mailtips", {"recipients": ["bob@hermesdns.com"]})
        check(st == 401, "webmail unauth mailtips returns 401", passed, f"status={st}")

        webmail_login(wm_op, args.webmail_url, "alice@hermesdns.com", args.alice_pass)
        st, _ = req_json(wm_op, "POST", f"{args.webmail_url}/api/v1/mail/mailtips", {"sending_as": "charlie@hermesdns.com", "recipients": ["bob@hermesdns.com"]})
        check(st == 403, "webmail forged sending_as returns 403", passed, f"status={st}")

        st, wm_data = req_json(wm_op, "POST", f"{args.webmail_url}/api/v1/mail/mailtips", {"recipients": ["bob@hermesdns.com", "eng@hermesdns.com", "nobody-e2e@hermesdns.com", "elif@sanalofis.com.tr"]})
        check(st == 200 and isinstance(wm_data, dict), "webmail mailtips HTTP 200", passed, f"status={st}")
        by_addr = {str(it.get("email_address", "")).lower(): it for it in wm_data.get("items", [])}
        check(by_addr.get("bob@hermesdns.com", {}).get("custom_mail_tip") == "E2E Bob Tip", "webmail bob custom_mail_tip parity", passed, str(by_addr.get("bob@hermesdns.com")))
        check(by_addr.get("eng@hermesdns.com", {}).get("is_moderated") is True, "webmail eng is_moderated parity", passed, str(by_addr.get("eng@hermesdns.com")))
        check(by_addr.get("nobody-e2e@hermesdns.com", {}).get("invalid_recipient") is True, "webmail missing invalid_recipient parity", passed, str(by_addr.get("nobody-e2e@hermesdns.com")))
        check(by_addr.get("elif@sanalofis.com.tr", {}).get("scope") == 4, "webmail cross-tenant scope=4 parity", passed, str(by_addr.get("elif@sanalofis.com.tr")))
    finally:
        req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{bob_enc}", {"custom_mail_tip": ""}, hdrs)
        req_json(admin_op, "PUT", f"{args.admin_url}/admin/mlists/{eng_enc}/mailtip", {"custom_mail_tip": ""}, hdrs)
        req_json(admin_op, "PUT", f"{args.admin_url}/admin/mlists/{eng_enc}/moderation", {"enabled": False, "moderators": []}, hdrs)
        req_json(admin_op, "PUT", f"{args.admin_url}/admin/users/{bob_enc}/oof", {"enabled": False}, hdrs)

    print(f"SUMMARY: {len(passed)} passed, 0 failed")
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--admin-url", default="https://admin.hermesdns.com")
    p.add_argument("--ews-url", default="https://mail.hermesdns.com/EWS/Exchange.asmx")
    p.add_argument("--webmail-url", default="https://mail.hermesdns.com")
    p.add_argument("--admin-user", default="postmaster@hermesdns.com")
    p.add_argument("--admin-pass", required=True)
    p.add_argument("--alice-pass", required=True)
    p.add_argument("--bob-pass", required=True)
    p.add_argument("--insecure", action="store_true")
    return run_suite(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
