#!/usr/bin/env python3
"""Comprehensive live EWS & Autodiscover E2E test suite."""

from __future__ import annotations

import argparse
import base64
import ssl
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def http_req(
    base_url: str,
    path: str,
    method: str = "POST",
    user: str | None = None,
    password: str | None = None,
    body: bytes | None = None,
    content_type: str = "text/xml; charset=utf-8",
    insecure: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, data=body, method=method)
    if user is not None and password is not None:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    if body is not None:
        req.add_header("Content-Type", content_type)
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def soap_envelope(body_xml: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
        'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
        "<soap:Header>"
        '<t:RequestServerVersion Version="Exchange2016"/>'
        "</soap:Header>"
        f"<soap:Body>{body_xml}</soap:Body>"
        "</soap:Envelope>"
    ).encode("utf-8")


def run_tests(args: argparse.Namespace) -> int:
    base_url = args.base_url.rstrip("/")
    user = args.user
    password = args.password
    ins = args.insecure

    # 1. Unauthenticated 401 on /ews/exchange.asmx
    st, hdrs, _ = http_req(base_url, "/ews/exchange.asmx", "POST", body=soap_envelope("<m:GetFolder/>"), insecure=ins)
    record("EWS_unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    # 2. Autodiscover JSON v2 (unauthenticated)
    st, _, body = http_req(
        base_url,
        f"/autodiscover/autodiscover.json/v1.0/{user}?Protocol=Ews",
        "GET",
        insecure=ins,
    )
    record("Autodiscover_JSON_v2", st == 200 and b"Url" in body, f"status={st}")

    # 3. Autodiscover POX XML
    pox_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">'
        "<Request>"
        f"<EMailAddress>{user}</EMailAddress>"
        "<AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>"
        "</Request></Autodiscover>"
    ).encode("utf-8")
    st, _, body = http_req(base_url, "/autodiscover/autodiscover.xml", "POST", user, password, body=pox_xml, insecure=ins)
    record("Autodiscover_POX", st == 200 and b"EwsUrl" in body, f"status={st}")

    # 4. GetFolder (inbox)
    get_folder = (
        "<m:GetFolder>"
        "<m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>"
        '<m:FolderIds><t:DistinguishedFolderId Id="inbox"/></m:FolderIds>'
        "</m:GetFolder>"
    )
    st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(get_folder), insecure=ins)
    record("EWS_GetFolder", st == 200 and b"NoError" in body, f"status={st}")

    # 5. FindFolder
    find_folder = (
        '<m:FindFolder Traversal="Shallow">'
        "<m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>"
        '<m:ParentFolderIds><t:DistinguishedFolderId Id="msgfolderroot"/></m:ParentFolderIds>'
        "</m:FindFolder>"
    )
    st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(find_folder), insecure=ins)
    record("EWS_FindFolder", st == 200 and b"NoError" in body, f"status={st}")

    # 6. FindItem
    find_item = (
        '<m:FindItem Traversal="Shallow">'
        "<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>"
        '<m:ParentFolderIds><t:DistinguishedFolderId Id="inbox"/></m:ParentFolderIds>'
        "</m:FindItem>"
    )
    st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(find_item), insecure=ins)
    record("EWS_FindItem", st == 200 and b"NoError" in body, f"status={st}")

    # 7. CreateItem (draft) -> GetItem -> DeleteItem
    create_item = (
        '<m:CreateItem MessageDisposition="SaveOnly">'
        '<m:SavedItemFolderId><t:DistinguishedFolderId Id="drafts"/></m:SavedItemFolderId>'
        "<m:Items><t:Message>"
        "<t:Subject>hermEX EWS E2E Draft</t:Subject>"
        '<t:Body BodyType="Text">EWS CreateItem E2E body.</t:Body>'
        "</t:Message></m:Items>"
        "</m:CreateItem>"
    )
    st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(create_item), insecure=ins)
    item_id = ""
    if st == 200 and b"NoError" in body:
        root = ET.fromstring(body)
        for el in root.iter():
            if el.tag.endswith("ItemId"):
                item_id = el.attrib.get("Id", "")
                break
    record("EWS_CreateItem", st == 200 and bool(item_id), f"status={st} id={item_id[:16]}")

    if item_id:
        get_item = (
            "<m:GetItem>"
            "<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape>"
            f'<m:ItemIds><t:ItemId Id="{item_id}"/></m:ItemIds>'
            "</m:GetItem>"
        )
        st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(get_item), insecure=ins)
        record("EWS_GetItem", st == 200 and b"NoError" in body, f"status={st}")

        update_item = (
            '<m:UpdateItem MessageDisposition="SaveOnly" ConflictResolution="AlwaysOverwrite">'
            "<m:ItemChanges><t:ItemChange>"
            f'<t:ItemId Id="{item_id}"/>'
            "<t:Updates><t:SetItemField>"
            '<t:FieldURI FieldURI="item:Subject"/>'
            "<t:Message><t:Subject>hermEX EWS E2E Draft Updated</t:Subject></t:Message>"
            "</t:SetItemField></t:Updates>"
            "</t:ItemChange></m:ItemChanges>"
            "</m:UpdateItem>"
        )
        st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(update_item), insecure=ins)
        record("EWS_UpdateItem", st == 200 and b"NoError" in body, f"status={st}")

        create_att = (
            "<m:CreateAttachment>"
            f'<m:ParentItemId Id="{item_id}"/>'
            "<m:Attachments><t:FileAttachment>"
            "<t:Name>e2e.txt</t:Name>"
            f"<t:Content>{base64.b64encode(b'hello ews').decode()}</t:Content>"
            "</t:FileAttachment></m:Attachments>"
            "</m:CreateAttachment>"
        )
        st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(create_att), insecure=ins)
        att_id = ""
        if st == 200 and b"NoError" in body:
            root = ET.fromstring(body)
            for el in root.iter():
                if el.tag.endswith("AttachmentId"):
                    att_id = el.attrib.get("Id", "")
                    break
        record("EWS_CreateAttachment", st == 200 and bool(att_id), f"status={st}")

        if att_id:
            get_att = f'<m:GetAttachment><m:AttachmentIds><t:AttachmentId Id="{att_id}"/></m:AttachmentIds></m:GetAttachment>'
            st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(get_att), insecure=ins)
            record("EWS_GetAttachment", st == 200 and b"NoError" in body, f"status={st}")

        copy_item = (
            "<m:CopyItem>"
            '<m:ToFolderId><t:DistinguishedFolderId Id="drafts"/></m:ToFolderId>'
            f'<m:ItemIds><t:ItemId Id="{item_id}"/></m:ItemIds>'
            "</m:CopyItem>"
        )
        st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(copy_item), insecure=ins)
        record("EWS_CopyItem", st == 200 and b"ResponseCode" in body, f"status={st}")

        del_item = (
            '<m:DeleteItem DeleteType="HardDelete">'
            f'<m:ItemIds><t:ItemId Id="{item_id}"/></m:ItemIds>'
            "</m:DeleteItem>"
        )
        st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(del_item), insecure=ins)
        record("EWS_DeleteItem", st == 200 and b"ResponseCode" in body, f"status={st}")

    # 8. SyncFolderHierarchy & SyncFolderItems
    sync_hier = (
        "<m:SyncFolderHierarchy>"
        "<m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>"
        "</m:SyncFolderHierarchy>"
    )
    st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(sync_hier), insecure=ins)
    record("EWS_SyncFolderHierarchy", st == 200 and b"NoError" in body, f"status={st}")

    sync_items = (
        "<m:SyncFolderItems>"
        "<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>"
        '<m:SyncFolderId><t:DistinguishedFolderId Id="inbox"/></m:SyncFolderId>'
        "<m:MaxChangesReturned>10</m:MaxChangesReturned>"
        "</m:SyncFolderItems>"
    )
    st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(sync_items), insecure=ins)
    record("EWS_SyncFolderItems", st == 200 and b"NoError" in body, f"status={st}")

    # 9. ResolveNames
    resolve_names = f"<m:ResolveNames><m:UnresolvedEntry>{user.split('@')[0]}</m:UnresolvedEntry></m:ResolveNames>"
    st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(resolve_names), insecure=ins)
    record("EWS_ResolveNames", st == 200 and b"NoError" in body, f"status={st}")

    # 10. GetUserOofSettings
    oof_req = f"<m:GetUserOofSettingsRequest><t:Mailbox><t:Address>{user}</t:Address></t:Mailbox></m:GetUserOofSettingsRequest>"
    st, _, body = http_req(base_url, "/ews/exchange.asmx", "POST", user, password, body=soap_envelope(oof_req), insecure=ins)
    record("EWS_GetUserOofSettings", st == 200 and b"OofSettings" in body, f"status={st}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live EWS & Autodiscover E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
