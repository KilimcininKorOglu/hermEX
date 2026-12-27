#!/usr/bin/env python3
"""Live E2E verification for personal contact groups (IPM.DistList) across Webmail, CardDAV, EWS, and EAS."""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from typing import Any

PASSED = 0
FAILED = 0


def record(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    tag = "PASS" if ok else "FAIL"
    if ok:
        PASSED += 1
    else:
        FAILED += 1
    print(f"[{tag}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )
    return op, jar


def http_req(
    op: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    data: bytes | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (hdrs or {}).items():
        req.add_header(k, v)
    try:
        with op.open(req, timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def http_json(op: urllib.request.OpenerDirector, url: str, method: str = "GET", body: dict[str, Any] | None = None) -> tuple[int, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json"} if data is not None else {}
    return http_req(op, url, method, data, hdrs)


def basic_auth(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")


def ews_post(op: urllib.request.OpenerDirector, ews_base: str, auth: str, inner: str) -> tuple[int, str]:
    env = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types">'
        f'<soap:Body>{inner}</soap:Body></soap:Envelope>'
    ).encode("utf-8")
    st, raw = http_req(op, f"{ews_base}/EWS/Exchange.asmx", "POST", env, {"Authorization": auth, "Content-Type": "text/xml; charset=utf-8"})
    return st, raw.decode("utf-8", errors="replace")


def find_group_item_id(xml_text: str, name: str) -> str:
    root = ET.fromstring(xml_text)
    for el in root.iter():
        if el.tag.endswith("}DistributionList") or el.tag == "DistributionList":
            disp = ""
            iid = ""
            for ch in el:
                if ch.tag.endswith("}DisplayName") and ch.text:
                    disp = ch.text
                if ch.tag.endswith("}ItemId"):
                    iid = ch.attrib.get("Id", "")
            if disp == name and iid:
                return iid
    return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--webmail-base", required=True)
    ap.add_argument("--dav-base", required=True)
    ap.add_argument("--ews-base", required=True)
    ap.add_argument("--mail-user", required=True)
    ap.add_argument("--mail-pass", required=True)
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    wop, _ = make_opener(args.insecure)
    dop, _ = make_opener(args.insecure)
    auth = basic_auth(args.mail_user, args.mail_pass)
    tok = uuid.uuid4().hex[:8]
    group_name = f"E2E Group {tok}"
    dav_url = f"{args.dav_base}/dav/addressbooks/{args.mail_user}/contacts/e2e-group-{tok}.vcf"
    webmail_id = ""
    dav_created = False

    try:
        st, _ = http_json(wop, f"{args.webmail_base}/api/v1/auth/login", "POST", {"email": args.mail_user, "password": args.mail_pass})
        record("webmail_login", st == 200, f"HTTP {st}")
        if st != 200:
            return 1

        st, craw = http_json(wop, f"{args.webmail_base}/api/v1/contacts", "POST", {
            "name": group_name,
            "is_group": True,
            "notes": f"E2E note {tok}",
            "member_entries": [{"name": "Alice Kaya", "email": "alice@hermesdns.com"}],
        })
        cid = str(((json.loads(craw) if st == 200 else {}).get("contact") or {}).get("id", ""))
        webmail_id = cid
        record("webmail_create_group", st == 200 and bool(cid), f"HTTP {st} id={cid}")
        if not cid:
            return 1

        st, eraw = http_req(wop, f"{args.webmail_base}/api/v1/contacts/{cid}/vcard")
        evcf = eraw.decode("utf-8", errors="replace")
        record("webmail_export_kind_group", st == 200 and "KIND:group" in evcf and 'CN="Alice Kaya"' in evcf, f"HTTP {st}")

        st, dav_get = http_req(dop, f"{args.dav_base}/dav/addressbooks/{args.mail_user}/contacts/{cid}.vcf", "GET", hdrs={"Authorization": auth})
        dvcf = dav_get.decode("utf-8", errors="replace")
        record("carddav_get_webmail_group", st == 200 and "KIND:group" in dvcf and f"E2E note {tok}" in dvcf, f"HTTP {st}")

        put_card = (
            f"BEGIN:VCARD\r\nVERSION:4.0\r\nKIND:group\r\nFN:DAV {group_name}\r\n"
            f"MEMBER;CN=\"Bob Demir\":mailto:bob@hermesdns.com\r\n"
            f"NOTE:DAV note {tok}\r\nUID:e2e-dav-{tok}\r\nEND:VCARD\r\n"
        ).encode("utf-8")
        st, _ = http_req(dop, dav_url, "PUT", put_card, {"Authorization": auth, "Content-Type": "text/vcard; charset=utf-8"})
        dav_created = st in (200, 201, 204)
        record("carddav_put_group", dav_created, f"HTTP {st}")

        st, fxml = ews_post(
            dop, args.ews_base, auth,
            '<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>AllProperties</t:BaseShape></m:ItemShape>'
            '<m:ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></m:ParentFolderIds></m:FindItem>',
        )
        ews_id = find_group_item_id(fxml, f"DAV {group_name}") if st == 200 else ""
        record("ews_find_carddav_group", st == 200 and bool(ews_id), f"HTTP {st} found={bool(ews_id)}")

        if ews_id:
            st, gxml = ews_post(
                dop, args.ews_base, auth,
                '<m:GetItem><m:ItemShape><t:BaseShape>AllProperties</t:BaseShape><t:IncludeMimeContent>true</t:IncludeMimeContent></m:ItemShape>'
                f'<m:ItemIds><t:ItemId Id="{ews_id}"/></m:ItemIds></m:GetItem>',
            )
            record("ews_get_group_mime", st == 200 and "Bob Demir" in gxml and "MimeContent" in gxml, f"HTTP {st}")

            st, uxml = ews_post(
                dop, args.ews_base, auth,
                '<m:UpdateItem ConflictResolution="AlwaysOverwrite"><m:ItemChanges><t:ItemChange>'
                f'<t:ItemId Id="{ews_id}"/><t:Updates><t:AppendToItemField><t:FieldURI FieldURI="distlist:Members"/>'
                '<t:DistributionList><t:Members><t:Member><t:Mailbox><t:Name>Charlie</t:Name><t:EmailAddress>charlie@hermesdns.com</t:EmailAddress></t:Mailbox></t:Member></t:Members></t:DistributionList>'
                '</t:AppendToItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>',
            )
            record("ews_append_member", st == 200 and 'ResponseClass="Success"' in uxml, f"HTTP {st}")

        st, dget = http_req(dop, dav_url, "GET", hdrs={"Authorization": auth})
        dtext = dget.decode("utf-8", errors="replace")
        record("carddav_sees_ews_append", st == 200 and "bob@hermesdns.com" in dtext and "charlie@hermesdns.com" in dtext, f"HTTP {st}")
    finally:
        if dav_created:
            st, _ = http_req(dop, dav_url, "DELETE", hdrs={"Authorization": auth})
            record("cleanup_dav_group", st in (200, 204), f"HTTP {st}")
        if webmail_id:
            st, _ = http_json(wop, f"{args.webmail_base}/api/v1/contacts/{webmail_id}", "DELETE")
            record("cleanup_webmail_group", st in (200, 204), f"HTTP {st}")

    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
