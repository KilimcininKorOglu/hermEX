#!/usr/bin/env python3
"""Comprehensive live EWS & Autodiscover E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class EWSConfig:
    base_url: str
    user: str
    password: str
    insecure: bool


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
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, data=body, method=method)
    if user is not None and password is not None:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    if body is not None:
        req.add_header("Content-Type", content_type)
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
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


def ews_call(cfg: EWSConfig, body_xml: str) -> tuple[int, bytes]:
    st, _, body = http_req(
        cfg.base_url,
        "/ews/exchange.asmx",
        "POST",
        cfg.user,
        cfg.password,
        body=soap_envelope(body_xml),
        insecure=cfg.insecure,
    )
    return st, body


def parse_xml(body: bytes) -> ET.Element | None:
    try:
        return ET.fromstring(body)
    except ET.ParseError:
        return None


def find_attr(body: bytes, tag_suffix: str, attr: str) -> str:
    root = parse_xml(body)
    if root is None:
        return ""
    for el in root.iter():
        if el.tag.endswith(tag_suffix):
            val = el.attrib.get(attr, "")
            if val:
                return val
    return ""


def find_text(body: bytes, tag_suffix: str) -> str:
    root = parse_xml(body)
    if root is None:
        return ""
    for el in root.iter():
        if el.tag.endswith(tag_suffix) and el.text:
            return el.text.strip()
    return ""


def has_success(body: bytes) -> bool:
    return b'ResponseClass="Success"' in body and b"NoError" in body


def has_error(body: bytes) -> bool:
    return b'ResponseClass="Error"' in body


def test_auth_and_autodiscover(cfg: EWSConfig) -> None:
    st, hdrs, _ = http_req(
        cfg.base_url,
        "/ews/exchange.asmx",
        "POST",
        body=soap_envelope("<m:GetFolder/>"),
        insecure=cfg.insecure,
    )
    record("EWS_unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    st, _, body = http_req(
        cfg.base_url,
        f"/autodiscover/autodiscover.json/v1.0/{cfg.user}?Protocol=Ews",
        "GET",
        insecure=cfg.insecure,
    )
    record("Autodiscover_JSON_v2", st == 200 and b"Url" in body, f"status={st}")

    st_mh, hdrs_mh, body_mh = http_req(
        cfg.base_url,
        f"/autodiscover/autodiscover.json/v1.0/{cfg.user}?Protocol=MapiHttp",
        "GET",
        insecure=cfg.insecure,
    )
    mh_obj = json.loads(body_mh.decode("utf-8", errors="replace")) if st_mh == 200 and body_mh else {}
    want_qs = "MailboxId=" + urllib.parse.quote(cfg.user, safe="")
    ok_mh = st_mh == 200 and mh_obj.get("Protocol") == "MapiHttp" and f"/mapi/emsmdb/?{want_qs}" in str(mh_obj.get("Url", ""))
    record("Autodiscover_JSON_v2_MapiHttp", ok_mh, f"status={st_mh} hdrs={len(hdrs_mh)} body={mh_obj}")

    st_mh_anon, hdrs_mh_anon, body_mh_anon = http_req(
        cfg.base_url,
        "/autodiscover/autodiscover.json?Email=not-an-email&Protocol=MapiHttp",
        "GET",
        insecure=cfg.insecure,
    )
    mh_anon = json.loads(body_mh_anon.decode("utf-8", errors="replace")) if st_mh_anon == 200 and body_mh_anon else {}
    ok_anon = st_mh_anon == 200 and mh_anon.get("Protocol") == "MapiHttp" and str(mh_anon.get("Url", "")).endswith("/mapi/emsmdb/") and "MailboxId" not in str(mh_anon.get("Url", ""))
    record("Autodiscover_JSON_v2_MapiHttp_invalid_no_mailboxid", ok_anon, f"status={st_mh_anon} hdrs={len(hdrs_mh_anon)} body={mh_anon}")

    pox_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">'
        "<Request>"
        f"<EMailAddress>{cfg.user}</EMailAddress>"
        "<AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>"
        "</Request></Autodiscover>"
    ).encode("utf-8")
    st, _, body = http_req(
        cfg.base_url,
        "/autodiscover/autodiscover.xml",
        "POST",
        cfg.user,
        cfg.password,
        body=pox_xml,
        insecure=cfg.insecure,
        extra_headers={"X-MapiHttpCapability": "1"},
    )
    record("Autodiscover_POX_MapiHttp", st == 200 and b"EwsUrl" in body and b"/mapi/emsmdb/?MailboxId=" in body, f"status={st}")

    ad_soap = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:a="http://schemas.microsoft.com/exchange/2010/Autodiscover" '
        'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soap:Body><a:GetUserSettingsRequestMessage><a:Request>"
        f"<a:Users><a:User><a:Mailbox>{cfg.user}</a:Mailbox></a:User></a:Users>"
        "<a:RequestedSettings>"
        "<a:Setting>MapiHttpEnabled</a:Setting>"
        "<a:Setting>ExternalMapiHttpMailStoreUrl</a:Setting>"
        "<a:Setting>ExternalMapiHttpAddressBookUrl</a:Setting>"
        "</a:RequestedSettings></a:Request></a:GetUserSettingsRequestMessage></soap:Body></soap:Envelope>"
    ).encode("utf-8")
    st_ad_soap, hdrs_ad_soap, b_ad_soap = http_req(cfg.base_url, "/autodiscover/autodiscover.svc", "POST", cfg.user, cfg.password, body=ad_soap, insecure=cfg.insecure)
    ok_ad_soap = st_ad_soap == 200 and b"true" in b_ad_soap and b"/mapi/emsmdb/?MailboxId=" in b_ad_soap and b"/mapi/nspi/?MailboxId=" in b_ad_soap
    record("Autodiscover_SOAP_MapiHttp", ok_ad_soap, f"status={st_ad_soap} hdrs={len(hdrs_ad_soap)}")


def test_folder_lifecycle(cfg: EWSConfig) -> None:
    get_folder = (
        "<m:GetFolder>"
        "<m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>"
        '<m:FolderIds><t:DistinguishedFolderId Id="inbox"/></m:FolderIds>'
        "</m:GetFolder>"
    )
    st, body = ews_call(cfg, get_folder)
    record("EWS_GetFolder", st == 200 and has_success(body), f"status={st}")

    get_snoozed = (
        "<m:GetFolder>"
        "<m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>"
        '<m:FolderIds><t:DistinguishedFolderId Id="snoozed"/></m:FolderIds>'
        "</m:GetFolder>"
    )
    st_sn, body_sn = ews_call(cfg, get_snoozed)
    record("EWS_GetFolder_snoozed", st_sn == 200 and has_success(body_sn) and b"Snoozed" in body_sn, f"status={st_sn}")

    find_folder = (
        '<m:FindFolder Traversal="Shallow">'
        "<m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>"
        '<m:ParentFolderIds><t:DistinguishedFolderId Id="msgfolderroot"/></m:ParentFolderIds>'
        "</m:FindFolder>"
    )
    st, body = ews_call(cfg, find_folder)
    record("EWS_FindFolder", st == 200 and has_success(body), f"status={st}")

    fname = f"E2E_EWS_{uuid.uuid4().hex[:8]}"
    create_folder = (
        "<m:CreateFolder>"
        '<m:ParentFolderId><t:DistinguishedFolderId Id="msgfolderroot"/></m:ParentFolderId>'
        f"<m:Folders><t:Folder><t:DisplayName>{fname}</t:DisplayName></t:Folder></m:Folders>"
        "</m:CreateFolder>"
    )
    st, body = ews_call(cfg, create_folder)
    folder_id = find_attr(body, "FolderId", "Id")
    record("EWS_CreateFolder", st == 200 and has_success(body) and bool(folder_id), f"status={st}")
    if not folder_id:
        return

    update_folder = (
        "<m:UpdateFolder><m:FolderChanges><t:FolderChange>"
        f'<t:FolderId Id="{folder_id}"/>'
        "<t:Updates><t:SetFolderField>"
        '<t:FieldURI FieldURI="folder:DisplayName"/>'
        f"<t:Folder><t:DisplayName>{fname}_Ren</t:DisplayName></t:Folder>"
        "</t:SetFolderField></t:Updates>"
        "</t:FolderChange></m:FolderChanges></m:UpdateFolder>"
    )
    st, body = ews_call(cfg, update_folder)
    record("EWS_UpdateFolder", st == 200 and has_success(body), f"status={st}")

    mark_read = (
        "<m:MarkAllItemsAsRead><m:ReadFlag>true</m:ReadFlag>"
        f'<m:FolderIds><t:FolderId Id="{folder_id}"/></m:FolderIds></m:MarkAllItemsAsRead>'
    )
    st, body = ews_call(cfg, mark_read)
    record("EWS_MarkAllItemsAsRead", st == 200 and has_success(body), f"status={st}")
    test_folder_copy_move_delete(cfg, folder_id)


def test_folder_copy_move_delete(cfg: EWSConfig, folder_id: str) -> None:
    copy_folder = (
        '<m:CopyFolder><m:ToFolderId><t:DistinguishedFolderId Id="deleteditems"/></m:ToFolderId>'
        f'<m:FolderIds><t:FolderId Id="{folder_id}"/></m:FolderIds></m:CopyFolder>'
    )
    st, body = ews_call(cfg, copy_folder)
    copied_fid = find_attr(body, "FolderId", "Id")
    record("EWS_CopyFolder", st == 200 and has_success(body) and bool(copied_fid), f"status={st}")
    if copied_fid:
        ews_call(cfg, f'<m:DeleteFolder DeleteType="HardDelete"><m:FolderIds><t:FolderId Id="{copied_fid}"/></m:FolderIds></m:DeleteFolder>')

    move_folder = (
        '<m:MoveFolder><m:ToFolderId><t:DistinguishedFolderId Id="deleteditems"/></m:ToFolderId>'
        f'<m:FolderIds><t:FolderId Id="{folder_id}"/></m:FolderIds></m:MoveFolder>'
    )
    st, body = ews_call(cfg, move_folder)
    moved_fid = find_attr(body, "FolderId", "Id") or folder_id
    record("EWS_MoveFolder", st == 200 and has_success(body), f"status={st}")

    empty_folder = (
        '<m:EmptyFolder DeleteType="HardDelete" DeleteSubFolders="false">'
        f'<m:FolderIds><t:FolderId Id="{moved_fid}"/></m:FolderIds>'
        "</m:EmptyFolder>"
    )
    st, body = ews_call(cfg, empty_folder)
    record("EWS_EmptyFolder", st == 200 and has_success(body), f"status={st}")

    del_folder = (
        '<m:DeleteFolder DeleteType="HardDelete">'
        f'<m:FolderIds><t:FolderId Id="{moved_fid}"/></m:FolderIds>'
        "</m:DeleteFolder>"
    )
    st, body = ews_call(cfg, del_folder)
    record("EWS_DeleteFolder", st == 200 and has_success(body), f"status={st}")


def delete_ews_items(cfg: EWSConfig, item_ids: list[str], label: str) -> None:
    if not item_ids:
        return
    ids_xml = "".join(f'<t:ItemId Id="{iid}"/>' for iid in item_ids)
    del_item = f'<m:DeleteItem DeleteType="HardDelete"><m:ItemIds>{ids_xml}</m:ItemIds></m:DeleteItem>'
    st, body = ews_call(cfg, del_item)
    record(label, st == 200 and has_success(body), f"status={st} count={len(item_ids)}")


def convert_id_chain(cfg: EWSConfig, start_id: str) -> tuple[bool, str]:
    cur_fmt, cur_id = "EwsId", start_id
    for dst in ("EntryId", "HexEntryId", "StoreId", "OwaId", "EwsLegacyId", "EwsId"):
        req = (
            f'<m:ConvertId DestinationFormat="{dst}"><m:SourceIds>'
            f'<t:AlternateId Format="{cur_fmt}" Id="{cur_id}" Mailbox="{cfg.user}"/>'
            "</m:SourceIds></m:ConvertId>"
        )
        st, body = ews_call(cfg, req)
        next_id = find_attr(body, "AlternateId", "Id")
        if st != 200 or not has_success(body) or not next_id:
            return False, ""
        cur_fmt, cur_id = dst, next_id
    return True, cur_id


def test_convert_id_public_folder(cfg: EWSConfig) -> None:
    pf_req = (
        '<m:FindFolder Traversal="Shallow">'
        "<m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>"
        '<m:ParentFolderIds><t:DistinguishedFolderId Id="publicfoldersroot"/></m:ParentFolderIds>'
        "</m:FindFolder>"
    )
    st, body = ews_call(cfg, pf_req)
    pf_id = find_attr(body, "FolderId", "Id")
    if st != 200 or not pf_id:
        record("EWS_ConvertId_public_folder", False, f"find status={st}")
        return
    st1, b1 = ews_call(
        cfg,
        '<m:ConvertId DestinationFormat="EntryId"><m:SourceIds>'
        f'<t:AlternatePublicFolderId Format="EwsId" FolderId="{pf_id}"/>'
        "</m:SourceIds></m:ConvertId>",
    )
    pf_entry = find_attr(b1, "AlternateId", "FolderId")
    st2, b2 = ews_call(
        cfg,
        '<m:ConvertId DestinationFormat="EwsId"><m:SourceIds>'
        f'<t:AlternatePublicFolderId Format="EntryId" FolderId="{pf_entry}"/>'
        "</m:SourceIds></m:ConvertId>",
    )
    pf_rt = find_attr(b2, "AlternateId", "FolderId")
    ok = st1 == 200 and st2 == 200 and has_success(b1) and has_success(b2) and pf_rt == pf_id
    record("EWS_ConvertId_public_folder", ok, f"roundtrip={pf_rt == pf_id}")


def test_convert_id_cross_format(cfg: EWSConfig, item_id: str) -> None:
    ok_item, rt_item = convert_id_chain(cfg, item_id)
    gi_req = (
        "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>"
        f'<m:ItemIds><t:ItemId Id="{rt_item}"/></m:ItemIds></m:GetItem>'
    )
    st_gi, gi_body = ews_call(cfg, gi_req)
    record(
        "EWS_ConvertId_cross_format_item",
        ok_item and rt_item == item_id and st_gi == 200 and has_success(gi_body),
        f"roundtrip={rt_item == item_id}",
    )

    gf_req = (
        "<m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>"
        '<m:FolderIds><t:DistinguishedFolderId Id="inbox"/></m:FolderIds></m:GetFolder>'
    )
    _, gf_body = ews_call(cfg, gf_req)
    inbox_id = find_attr(gf_body, "FolderId", "Id")
    ok_fld, rt_fld = convert_id_chain(cfg, inbox_id)
    record("EWS_ConvertId_cross_format_folder", ok_fld and rt_fld == inbox_id, f"roundtrip={rt_fld == inbox_id}")

    test_convert_id_public_folder(cfg)

    bad_req = (
        '<m:ConvertId DestinationFormat="EwsId"><m:SourceIds>'
        f'<t:AlternateId Format="EntryId" Id="not-valid-base64!!!" Mailbox="{cfg.user}"/>'
        "</m:SourceIds></m:ConvertId>"
    )
    st_bad, bad_body = ews_call(cfg, bad_req)
    record(
        "EWS_ConvertId_malformed_error",
        st_bad == 200 and b"ErrorInvalidIdMalformed" in bad_body,
        f"status={st_bad}",
    )


def test_copy_move_junk_convert(cfg: EWSConfig, item_id: str, created_ids: list[str]) -> None:
    copy_item = (
        '<m:CopyItem><m:ToFolderId><t:DistinguishedFolderId Id="drafts"/></m:ToFolderId>'
        f'<m:ItemIds><t:ItemId Id="{item_id}"/></m:ItemIds></m:CopyItem>'
    )
    st, body = ews_call(cfg, copy_item)
    copied_id = find_attr(body, "ItemId", "Id")
    record("EWS_CopyItem", st == 200 and has_success(body) and bool(copied_id), f"status={st}")
    if not copied_id:
        return

    junk_req = f'<m:MarkAsJunk IsJunk="false" MoveItem="false"><m:ItemIds><t:ItemId Id="{copied_id}"/></m:ItemIds></m:MarkAsJunk>'
    st, body = ews_call(cfg, junk_req)
    record("EWS_MarkAsJunk", st == 200 and has_success(body), f"status={st}")

    conv_req = (
        '<m:ConvertId DestinationFormat="EwsId"><m:SourceIds>'
        f'<t:AlternateId Format="EwsId" Id="{copied_id}" Mailbox="{cfg.user}"/>'
        "</m:SourceIds></m:ConvertId>"
    )
    st, body = ews_call(cfg, conv_req)
    record("EWS_ConvertId", st == 200 and has_success(body), f"status={st}")
    test_convert_id_cross_format(cfg, copied_id)

    move_item = (
        '<m:MoveItem><m:ToFolderId><t:DistinguishedFolderId Id="deleteditems"/></m:ToFolderId>'
        f'<m:ItemIds><t:ItemId Id="{copied_id}"/></m:ItemIds></m:MoveItem>'
    )
    st, body = ews_call(cfg, move_item)
    moved_id = find_attr(body, "ItemId", "Id") or copied_id
    record("EWS_MoveItem", st == 200 and has_success(body), f"status={st}")
    if moved_id != item_id:
        created_ids.append(moved_id)


def test_item_and_attachment_lifecycle(cfg: EWSConfig) -> None:
    find_item = (
        '<m:FindItem Traversal="Shallow">'
        "<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>"
        '<m:ParentFolderIds><t:DistinguishedFolderId Id="inbox"/></m:ParentFolderIds>'
        "</m:FindItem>"
    )
    st, body = ews_call(cfg, find_item)
    record("EWS_FindItem", st == 200 and has_success(body), f"status={st}")

    create_item = (
        '<m:CreateItem MessageDisposition="SaveOnly">'
        '<m:SavedItemFolderId><t:DistinguishedFolderId Id="drafts"/></m:SavedItemFolderId>'
        "<m:Items><t:Message>"
        f"<t:Subject>hermEX EWS E2E {uuid.uuid4().hex[:6]}</t:Subject>"
        '<t:Body BodyType="Text">EWS CreateItem E2E body.</t:Body>'
        "</t:Message></m:Items>"
        "</m:CreateItem>"
    )
    st, body = ews_call(cfg, create_item)
    item_id = find_attr(body, "ItemId", "Id")
    record("EWS_CreateItem", st == 200 and has_success(body) and bool(item_id), f"status={st}")
    if not item_id:
        return

    created_ids = [item_id]
    try:
        get_item = (
            "<m:GetItem><m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape>"
            f'<m:ItemIds><t:ItemId Id="{item_id}"/></m:ItemIds></m:GetItem>'
        )
        st, body = ews_call(cfg, get_item)
        record("EWS_GetItem", st == 200 and has_success(body), f"status={st}")

        update_item = (
            '<m:UpdateItem MessageDisposition="SaveOnly" ConflictResolution="AlwaysOverwrite">'
            "<m:ItemChanges><t:ItemChange>"
            f'<t:ItemId Id="{item_id}"/>'
            '<t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/>'
            "<t:Message><t:Subject>hermEX EWS E2E Draft Updated</t:Subject></t:Message>"
            "</t:SetItemField></t:Updates>"
            "</t:ItemChange></m:ItemChanges></m:UpdateItem>"
        )
        st, body = ews_call(cfg, update_item)
        record("EWS_UpdateItem", st == 200 and has_success(body), f"status={st}")
        updated_id = find_attr(body, "ItemId", "Id")
        if updated_id:
            item_id = updated_id
            created_ids[0] = item_id

        test_copy_move_junk_convert(cfg, item_id, created_ids)
        test_attachments(cfg, item_id)
    finally:
        delete_ews_items(cfg, created_ids, "EWS_DeleteItem")


def test_attachments(cfg: EWSConfig, item_id: str) -> None:
    create_att = (
        f'<m:CreateAttachment><m:ParentItemId Id="{item_id}"/>'
        "<m:Attachments><t:FileAttachment><t:Name>e2e.txt</t:Name>"
        f"<t:Content>{base64.b64encode(b'hello ews').decode()}</t:Content>"
        "</t:FileAttachment></m:Attachments></m:CreateAttachment>"
    )
    st, body = ews_call(cfg, create_att)
    att_id = find_attr(body, "AttachmentId", "Id")
    record("EWS_CreateAttachment", st == 200 and has_success(body) and bool(att_id), f"status={st}")
    if not att_id:
        return

    get_att = f'<m:GetAttachment><m:AttachmentIds><t:AttachmentId Id="{att_id}"/></m:AttachmentIds></m:GetAttachment>'
    st, body = ews_call(cfg, get_att)
    record("EWS_GetAttachment", st == 200 and has_success(body), f"status={st}")

    del_att = f'<m:DeleteAttachment><m:AttachmentIds><t:AttachmentId Id="{att_id}"/></m:AttachmentIds></m:DeleteAttachment>'
    st, body = ews_call(cfg, del_att)
    record("EWS_DeleteAttachment", st == 200 and has_success(body), f"status={st}")


def test_subscriptions(cfg: EWSConfig) -> None:
    sub_req = (
        "<m:Subscribe><m:PullSubscriptionRequest>"
        '<t:FolderIds><t:DistinguishedFolderId Id="inbox"/></t:FolderIds>'
        "<t:EventTypes><t:EventType>NewMailEvent</t:EventType></t:EventTypes>"
        "<t:Timeout>1</t:Timeout>"
        "</m:PullSubscriptionRequest></m:Subscribe>"
    )
    st, body = ews_call(cfg, sub_req)
    sub_id = find_text(body, "SubscriptionId")
    watermark = find_text(body, "Watermark") or "0"
    record("EWS_Subscribe", st == 200 and has_success(body) and bool(sub_id), f"status={st}")
    if not sub_id:
        return

    get_ev = f"<m:GetEvents><m:SubscriptionId>{sub_id}</m:SubscriptionId><m:Watermark>{watermark}</m:Watermark></m:GetEvents>"
    st, body = ews_call(cfg, get_ev)
    record("EWS_GetEvents", st == 200 and has_success(body), f"status={st}")

    unsub = f"<m:Unsubscribe><m:SubscriptionId>{sub_id}</m:SubscriptionId></m:Unsubscribe>"
    st, body = ews_call(cfg, unsub)
    record("EWS_Unsubscribe", st == 200 and has_success(body), f"status={st}")


def test_user_config_and_subscriptions(cfg: EWSConfig) -> None:
    cfg_name = f"E2E_Cfg_{uuid.uuid4().hex[:8]}"
    create_cfg = (
        "<m:CreateUserConfiguration><m:UserConfiguration>"
        f'<t:UserConfigurationName Name="{cfg_name}"><t:DistinguishedFolderId Id="inbox"/></t:UserConfigurationName>'
        "<t:XmlData>PGUyZT5vazo8L2UyZT4=</t:XmlData>"
        "</m:UserConfiguration></m:CreateUserConfiguration>"
    )
    st, body = ews_call(cfg, create_cfg)
    record("EWS_CreateUserConfiguration", st == 200 and has_success(body), f"status={st}")

    get_cfg = (
        "<m:GetUserConfiguration>"
        f'<m:UserConfigurationName Name="{cfg_name}"><t:DistinguishedFolderId Id="inbox"/></m:UserConfigurationName>'
        "<m:UserConfigurationProperties>All</m:UserConfigurationProperties>"
        "</m:GetUserConfiguration>"
    )
    st, body = ews_call(cfg, get_cfg)
    record("EWS_GetUserConfiguration", st == 200 and has_success(body), f"status={st}")

    upd_cfg = (
        "<m:UpdateUserConfiguration><m:UserConfiguration>"
        f'<t:UserConfigurationName Name="{cfg_name}"><t:DistinguishedFolderId Id="inbox"/></t:UserConfigurationName>'
        "<t:XmlData>PGUyZT51cGQ8L2UyZT4=</t:XmlData>"
        "</m:UserConfiguration></m:UpdateUserConfiguration>"
    )
    st, body = ews_call(cfg, upd_cfg)
    record("EWS_UpdateUserConfiguration", st == 200 and has_success(body), f"status={st}")

    del_cfg = (
        "<m:DeleteUserConfiguration>"
        f'<m:UserConfigurationName Name="{cfg_name}"><t:DistinguishedFolderId Id="inbox"/></m:UserConfigurationName>'
        "</m:DeleteUserConfiguration>"
    )
    st, body = ews_call(cfg, del_cfg)
    record("EWS_DeleteUserConfiguration", st == 200 and has_success(body), f"status={st}")
    test_subscriptions(cfg)


def test_sync_and_directory_ops(cfg: EWSConfig) -> None:
    now = datetime.now(timezone.utc)
    start_str = now.strftime("%Y-%m-%dT00:00:00")
    end_str = (now + timedelta(days=1)).strftime("%Y-%m-%dT00:00:00")

    ops: list[tuple[str, str]] = [
        ("EWS_SyncFolderHierarchy", "<m:SyncFolderHierarchy><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape></m:SyncFolderHierarchy>"),
        ("EWS_SyncFolderItems", '<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape><m:SyncFolderId><t:DistinguishedFolderId Id="inbox"/></m:SyncFolderId><m:MaxChangesReturned>10</m:MaxChangesReturned></m:SyncFolderItems>'),
        ("EWS_ResolveNames", f"<m:ResolveNames><m:UnresolvedEntry>{cfg.user.split('@')[0]}</m:UnresolvedEntry></m:ResolveNames>"),
        ("EWS_ResolveNames_full_contact", f'<m:ResolveNames ReturnFullContactData="true"><m:UnresolvedEntry>{cfg.user}</m:UnresolvedEntry></m:ResolveNames>'),
        ("EWS_GetAppMarketplaceUrl", "<m:GetAppMarketplaceUrl/>"),
        ("EWS_GetServerTimeZones", "<m:GetServerTimeZones/>"),
        ("EWS_GetInboxRules", f"<m:GetInboxRules><m:MailboxSmtpAddress>{cfg.user}</m:MailboxSmtpAddress></m:GetInboxRules>"),
        ("EWS_GetDelegate", f'<m:GetDelegate IncludePermissions="true"><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox></m:GetDelegate>'),
        ("EWS_GetUserAvailability", f"<m:GetUserAvailabilityRequest><t:TimeZone><t:Bias>0</t:Bias></t:TimeZone><m:MailboxDataArray><t:MailboxData><t:Email><t:Address>{cfg.user}</t:Address></t:Email><t:AttendeeType>Required</t:AttendeeType></t:MailboxData></m:MailboxDataArray><t:FreeBusyViewOptions><t:TimeWindow><t:StartTime>{start_str}</t:StartTime><t:EndTime>{end_str}</t:EndTime></t:TimeWindow><t:MergedFreeBusyIntervalInMinutes>30</t:MergedFreeBusyIntervalInMinutes><t:RequestedView>MergedOnly</t:RequestedView></t:FreeBusyViewOptions></m:GetUserAvailabilityRequest>"),
        ("EWS_GetUserOofSettings", f"<m:GetUserOofSettingsRequest><t:Mailbox><t:Address>{cfg.user}</t:Address></t:Mailbox></m:GetUserOofSettingsRequest>"),
        ("EWS_SetUserOofSettings", f"<m:SetUserOofSettingsRequest><t:Mailbox><t:Address>{cfg.user}</t:Address></t:Mailbox><t:UserOofSettings><t:OofState>Disabled</t:OofState><t:ExternalAudience>None</t:ExternalAudience></t:UserOofSettings></m:SetUserOofSettingsRequest>"),
        ("EWS_GetMailTips", f"<m:GetMailTips><m:SendingAs><t:EmailAddress>{cfg.user}</t:EmailAddress></m:SendingAs><m:Recipients><t:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></t:Mailbox></m:Recipients><m:MailTipsRequested>All</m:MailTipsRequested></m:GetMailTips>"),
        ("EWS_FindConversation", '<m:FindConversation><m:IndexedPageItemView MaxEntriesReturned="10" Offset="0" BasePoint="Beginning"/><m:ParentFolderId><t:DistinguishedFolderId Id="inbox"/></m:ParentFolderId></m:FindConversation>'),
        ("EWS_FindPeople", '<m:FindPeople><m:IndexedPageItemView MaxEntriesReturned="10" Offset="0" BasePoint="Beginning"/><m:ParentFolderId><t:DistinguishedFolderId Id="contacts"/></m:ParentFolderId></m:FindPeople>'),
        ("EWS_GetRoomLists", "<m:GetRoomLists/>"),
    ]
    for name, xml_body in ops:
        st, body = ews_call(cfg, xml_body)
        record(name, st == 200 and not has_error(body), f"status={st}")

    st, body = ews_call(cfg, f"<m:GetUserPhoto><m:Email>{cfg.user}</m:Email><m:SizeRequested>HR48x48</m:SizeRequested></m:GetUserPhoto>")
    record("EWS_GetUserPhoto", st == 200 and (b"NoError" in body or b"ErrorItemNotFound" in body), f"status={st}")

    st_gp, body_gp = ews_call(cfg, f"<m:GetPersona><m:EmailAddress><t:EmailAddress>{cfg.user}</t:EmailAddress></m:EmailAddress></m:GetPersona>")
    record("EWS_GetPersona_self", st_gp == 200 and has_success(body_gp) and cfg.user.encode("utf-8") in body_gp, f"status={st_gp}")

    test_extra_ews_ops(cfg)


def test_extra_ews_ops(cfg: EWSConfig) -> None:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "localhost"
    strict_ops: list[tuple[str, str]] = [
        ("EWS_UpdateInboxRules", "<m:UpdateInboxRules><m:Operations/></m:UpdateInboxRules>"),
        ("EWS_AddDelegate", f"<m:AddDelegate><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox><m:DelegateUsers/></m:AddDelegate>"),
        ("EWS_UpdateDelegate", f"<m:UpdateDelegate><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox><m:DelegateUsers/></m:UpdateDelegate>"),
        ("EWS_RemoveDelegate", f"<m:RemoveDelegate><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox><m:UserIds/></m:RemoveDelegate>"),
        ("EWS_GetConversationItems", "<m:GetConversationItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape><m:Conversations/></m:GetConversationItems>"),
        ("EWS_ApplyConversationAction", "<m:ApplyConversationAction><m:ConversationActions/></m:ApplyConversationAction>"),
        ("EWS_SendItem", '<m:SendItem SaveItemToFolder="false"><m:ItemIds/></m:SendItem>'),
    ]
    for name, xml_body in strict_ops:
        st, body = ews_call(cfg, xml_body)
        record(name, st == 200 and parse_xml(body) is not None and not has_error(body), f"status={st}")

    lookup_ops: list[tuple[str, str]] = [
        ("EWS_ExpandDL", f"<m:ExpandDL><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox></m:ExpandDL>"),
        ("EWS_GetRooms", f"<m:GetRooms><m:RoomList><t:EmailAddress>rooms@{domain}</t:EmailAddress></m:RoomList></m:GetRooms>"),
    ]
    for name, xml_body in lookup_ops:
        st, body = ews_call(cfg, xml_body)
        record(name, st == 200 and parse_xml(body) is not None, f"status={st}")

    test_delegate_roundtrip(cfg, domain)


def test_availability_working_hours_and_privacy(cfg: EWSConfig) -> None:
    day = (datetime.now(timezone.utc) + timedelta(days=5)).replace(hour=9, minute=0, second=0, microsecond=0)
    ev_start = day.strftime("%Y-%m-%dT%H:%M:%SZ")
    ev_end = (day + timedelta(minutes=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    win_start = day.strftime("%Y-%m-%dT00:00:00")
    win_end = (day + timedelta(days=1)).strftime("%Y-%m-%dT00:00:00")
    tag = uuid.uuid4().hex[:8]
    created_id = ""
    try:
        create_req = (
            '<m:CreateItem SendMeetingInvitations="SendToNone">'
            '<m:SavedItemFolderId><t:DistinguishedFolderId Id="calendar"/></m:SavedItemFolderId>'
            "<m:Items><t:CalendarItem>"
            f"<t:Subject>E2E Private Avail {tag}</t:Subject>"
            "<t:Sensitivity>Private</t:Sensitivity>"
            f"<t:Start>{ev_start}</t:Start>"
            f"<t:End>{ev_end}</t:End>"
            "<t:LegacyFreeBusyStatus>Busy</t:LegacyFreeBusyStatus>"
            "</t:CalendarItem></m:Items></m:CreateItem>"
        )
        st_cr, body_cr = ews_call(cfg, create_req)
        created_id = find_attr(body_cr, "ItemId", "Id")
        record("EWS_CreateCalendarItem_private", st_cr == 200 and has_success(body_cr) and bool(created_id), f"status={st_cr}")

        avail_req = (
            "<m:GetUserAvailabilityRequest>"
            "<t:TimeZone><t:Bias>0</t:Bias></t:TimeZone>"
            f"<m:MailboxDataArray><t:MailboxData><t:Email><t:Address>{cfg.user}</t:Address></t:Email>"
            "<t:AttendeeType>Required</t:AttendeeType></t:MailboxData></m:MailboxDataArray>"
            "<t:FreeBusyViewOptions>"
            f"<t:TimeWindow><t:StartTime>{win_start}</t:StartTime><t:EndTime>{win_end}</t:EndTime></t:TimeWindow>"
            "<t:MergedFreeBusyIntervalInMinutes>30</t:MergedFreeBusyIntervalInMinutes>"
            "<t:RequestedView>DetailedMerged</t:RequestedView>"
            "</t:FreeBusyViewOptions></m:GetUserAvailabilityRequest>"
        )
        st_av, body_av = ews_call(cfg, avail_req)
        merged = find_text(body_av, "MergedFreeBusy")
        has_wh = b"WorkingHours" in body_av and b"WorkingPeriodArray" in body_av
        has_busy_slot = "2" in merged
        record(
            "EWS_GetUserAvailability_merged_and_working_hours",
            st_av == 200 and not has_error(body_av) and bool(merged) and has_busy_slot and has_wh,
            f"st={st_av} len={len(merged)} wh={has_wh}",
        )
    finally:
        if created_id:
            ews_call(
                cfg,
                '<m:DeleteItem DeleteType="HardDelete" SendMeetingCancellations="SendToNone">'
                f'<m:ItemIds><t:ItemId Id="{created_id}"/></m:ItemIds></m:DeleteItem>',
            )


def test_delegate_roundtrip(cfg: EWSConfig, domain: str) -> None:
    if cfg.user.lower() != f"alice@{domain}".lower():
        return
    temp_delegate = f"charlie@{domain}"
    add_req = (
        f"<m:AddDelegate><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox>"
        "<m:DelegateUsers><t:DelegateUser>"
        f"<t:UserId><t:PrimarySmtpAddress>{temp_delegate}</t:PrimarySmtpAddress></t:UserId>"
        "<t:DelegatePermissions><t:CalendarFolderPermissionLevel>Reviewer</t:CalendarFolderPermissionLevel></t:DelegatePermissions>"
        "</t:DelegateUser></m:DelegateUsers></m:AddDelegate>"
    )
    rem_req = (
        f"<m:RemoveDelegate><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox>"
        "<m:UserIds><t:UserId>"
        f"<t:PrimarySmtpAddress>{temp_delegate}</t:PrimarySmtpAddress>"
        "</t:UserId></m:UserIds></m:RemoveDelegate>"
    )
    get_req = (
        f'<m:GetDelegate IncludePermissions="true"><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox></m:GetDelegate>'
    )
    try:
        st_add, b_add = ews_call(cfg, add_req)
        st_get, b_get = ews_call(cfg, get_req)
        ok_add = (
            st_add == 200
            and st_get == 200
            and has_success(b_add)
            and temp_delegate.encode("utf-8") in b_get
        )
        record("EWS_Delegate_add_roundtrip", ok_add, f"add={st_add} get={st_get}")
    finally:
        st_rem, b_rem = ews_call(cfg, rem_req)
        st_get2, b_get2 = ews_call(cfg, get_req)
        ok_rem = (
            st_rem == 200
            and st_get2 == 200
            and has_success(b_rem)
            and temp_delegate.encode("utf-8") not in b_get2
        )
        record("EWS_Delegate_remove_cleanup", ok_rem, f"rem={st_rem} get={st_get2}")


def test_negative_cases(cfg: EWSConfig) -> None:
    bad_get = (
        "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>"
        '<m:ItemIds><t:ItemId Id="invalid-e2e-item-id"/></m:ItemIds></m:GetItem>'
    )
    st, body = ews_call(cfg, bad_get)
    record("EWS_GetItem_invalid_error", st == 200 and has_error(body), f"status={st}")

    bad_persona = '<m:GetPersona><m:PersonaId Id="invalid"/></m:GetPersona>'
    st, body = ews_call(cfg, bad_persona)
    record("EWS_GetPersona_invalid_error", st == 200 and has_error(body), f"status={st}")


def find_rule_by_field(body: bytes, child_suffix: str, want: str) -> ET.Element | None:
    root = parse_xml(body)
    if root is None:
        return None
    for rule_el in root.iter():
        if not rule_el.tag.endswith("Rule"):
            continue
        for child in rule_el:
            if child.tag.endswith(child_suffix) and child.text and child.text.strip() == want:
                return rule_el
    return None


def rule_child_text(rule_el: ET.Element, suffix: str) -> str:
    for child in rule_el:
        if child.tag.endswith(suffix) and child.text:
            return child.text.strip()
    return ""


def rule_has_descendant(rule_el: ET.Element, section: str, leaf: str) -> bool:
    for child in rule_el:
        if not child.tag.endswith(section):
            continue
        for sub in child.iter():
            if sub.tag.endswith(leaf):
                return True
    return False


def create_draft_template(cfg: EWSConfig) -> str:
    req = (
        '<m:CreateItem MessageDisposition="SaveOnly">'
        '<m:SavedItemFolderId><t:DistinguishedFolderId Id="drafts"/></m:SavedItemFolderId>'
        "<m:Items><t:Message>"
        f"<t:Subject>E2E Reply Template {uuid.uuid4().hex[:6]}</t:Subject>"
        '<t:Body BodyType="Text">Automated rule reply body.</t:Body>'
        "</t:Message></m:Items></m:CreateItem>"
    )
    st, body = ews_call(cfg, req)
    if st != 200 or not has_success(body):
        return ""
    return find_attr(body, "ItemId", "Id")


def verify_created_rule(rule_el: ET.Element | None, rule_id: str) -> bool:
    if rule_el is None or not rule_id:
        return False
    if rule_child_text(rule_el, "IsNotSupported") == "true" or rule_child_text(rule_el, "IsInError") == "true":
        return False
    checks = [
        rule_has_descendant(rule_el, "Conditions", "WithinSizeRange"),
        rule_has_descendant(rule_el, "Exceptions", "Sensitivity"),
        rule_has_descendant(rule_el, "Actions", "ForwardAsAttachmentToRecipients"),
        rule_has_descendant(rule_el, "Actions", "ServerReplyWithMessage"),
    ]
    return all(checks)


def verify_updated_rule(rule_el: ET.Element | None) -> bool:
    if rule_el is None:
        return False
    return rule_has_descendant(rule_el, "Exceptions", "IsAutomaticForward") and rule_has_descendant(
        rule_el, "Actions", "PermanentDelete"
    )


def test_inbox_rules_roundtrip(cfg: EWSConfig, tpl_id: str) -> str:
    st_base, base_body = ews_call(cfg, f"<m:GetInboxRules><m:MailboxSmtpAddress>{cfg.user}</m:MailboxSmtpAddress></m:GetInboxRules>")
    record("EWS_InboxRules_get_baseline", st_base == 200 and has_success(base_body), f"status={st_base}")

    rule_name = f"E2E_Rule_{uuid.uuid4().hex[:8]}"
    create_req = (
        f"<m:UpdateInboxRules><m:MailboxSmtpAddress>{cfg.user}</m:MailboxSmtpAddress><m:Operations>"
        "<t:CreateRuleOperation><t:Rule>"
        f"<t:DisplayName>{rule_name}</t:DisplayName><t:Priority>1</t:Priority><t:IsEnabled>true</t:IsEnabled>"
        "<t:Conditions>"
        "<t:ContainsSubjectStrings><t:String>e2e-rule-subj</t:String></t:ContainsSubjectStrings>"
        "<t:HasAttachments>true</t:HasAttachments>"
        "<t:Importance>High</t:Importance>"
        "<t:SentToOrCcMe>true</t:SentToOrCcMe>"
        "<t:WithinSizeRange><t:MinimumSize>10</t:MinimumSize><t:MaximumSize>500</t:MaximumSize></t:WithinSizeRange>"
        "</t:Conditions>"
        "<t:Exceptions>"
        "<t:ContainsSenderStrings><t:String>vip@</t:String></t:ContainsSenderStrings>"
        "<t:Sensitivity>Confidential</t:Sensitivity>"
        "</t:Exceptions>"
        "<t:Actions>"
        "<t:AssignCategories><t:String>E2ECat</t:String></t:AssignCategories>"
        f"<t:ForwardAsAttachmentToRecipients><t:Address><t:EmailAddress>{cfg.user}</t:EmailAddress></t:Address></t:ForwardAsAttachmentToRecipients>"
        "<t:MarkImportance>Low</t:MarkImportance>"
        "<t:MarkAsRead>true</t:MarkAsRead>"
        f'<t:ServerReplyWithMessage Id="{tpl_id}"/>'
        "<t:StopProcessingRules>true</t:StopProcessingRules>"
        "</t:Actions>"
        "</t:Rule></t:CreateRuleOperation>"
        "</m:Operations></m:UpdateInboxRules>"
    )
    st_cr, cr_body = ews_call(cfg, create_req)
    record("EWS_InboxRules_create", st_cr == 200 and has_success(cr_body), f"status={st_cr}")

    st_get, get_body = ews_call(cfg, f"<m:GetInboxRules><m:MailboxSmtpAddress>{cfg.user}</m:MailboxSmtpAddress></m:GetInboxRules>")
    rule_el = find_rule_by_field(get_body, "DisplayName", rule_name)
    rule_id = rule_child_text(rule_el, "RuleId") if rule_el is not None else ""
    record("EWS_InboxRules_get_roundtrip", st_get == 200 and verify_created_rule(rule_el, rule_id), f"rule_id={rule_id}")
    if not rule_id:
        return ""

    set_req = (
        f"<m:UpdateInboxRules><m:MailboxSmtpAddress>{cfg.user}</m:MailboxSmtpAddress><m:Operations>"
        "<t:SetRuleOperation><t:Rule>"
        f"<t:RuleId>{rule_id}</t:RuleId><t:DisplayName>{rule_name}_Upd</t:DisplayName><t:Priority>1</t:Priority><t:IsEnabled>true</t:IsEnabled>"
        "<t:Exceptions><t:IsAutomaticForward>true</t:IsAutomaticForward></t:Exceptions>"
        "<t:Actions><t:PermanentDelete>true</t:PermanentDelete><t:StopProcessingRules>true</t:StopProcessingRules></t:Actions>"
        "</t:Rule></t:SetRuleOperation>"
        "</m:Operations></m:UpdateInboxRules>"
    )
    st_set, set_body = ews_call(cfg, set_req)
    st_get2, get2_body = ews_call(cfg, f"<m:GetInboxRules><m:MailboxSmtpAddress>{cfg.user}</m:MailboxSmtpAddress></m:GetInboxRules>")
    upd_el = find_rule_by_field(get2_body, "RuleId", rule_id)
    set_ok = st_set == 200 and st_get2 == 200 and has_success(set_body) and verify_updated_rule(upd_el)
    record("EWS_InboxRules_set_roundtrip", set_ok, f"status={st_set}")
    return rule_id


def test_inbox_rules_negative(cfg: EWSConfig) -> None:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "hermesdns.com"
    foreign_addr = f"bob@{domain}" if cfg.user != f"bob@{domain}" else f"charlie@{domain}"
    st_for, for_body = ews_call(cfg, f"<m:GetInboxRules><m:MailboxSmtpAddress>{foreign_addr}</m:MailboxSmtpAddress></m:GetInboxRules>")
    record("EWS_InboxRules_foreign_denied", st_for == 200 and b"ErrorAccessDenied" in for_body, f"status={st_for}")

    bad_cases: list[tuple[str, str, bytes]] = [
        (
            "EWS_InboxRules_unsupported_perm",
            "<t:DisplayName>u1</t:DisplayName><t:Priority>1</t:Priority><t:IsEnabled>true</t:IsEnabled>"
            "<t:Conditions><t:IsPermissionControlled>true</t:IsPermissionControlled></t:Conditions>"
            "<t:Actions><t:Delete>true</t:Delete></t:Actions>",
            b"UnsupportedRule",
        ),
        (
            "EWS_InboxRules_invalid_size_range",
            "<t:DisplayName>u2</t:DisplayName><t:Priority>1</t:Priority><t:IsEnabled>true</t:IsEnabled>"
            "<t:Conditions><t:WithinSizeRange><t:MinimumSize>50</t:MinimumSize><t:MaximumSize>10</t:MaximumSize></t:WithinSizeRange></t:Conditions>"
            "<t:Actions><t:Delete>true</t:Delete></t:Actions>",
            b"InvalidSizeRange",
        ),
        (
            "EWS_InboxRules_create_with_id",
            "<t:RuleId>1</t:RuleId><t:DisplayName>u3</t:DisplayName><t:Priority>1</t:Priority><t:IsEnabled>true</t:IsEnabled>"
            "<t:Conditions><t:HasAttachments>true</t:HasAttachments></t:Conditions>"
            "<t:Actions><t:Delete>true</t:Delete></t:Actions>",
            b"CreateWithRuleId",
        ),
    ]
    for name, rule_xml, want_code in bad_cases:
        req = (
            f"<m:UpdateInboxRules><m:MailboxSmtpAddress>{cfg.user}</m:MailboxSmtpAddress><m:Operations>"
            f"<t:CreateRuleOperation><t:Rule>{rule_xml}</t:Rule></t:CreateRuleOperation>"
            "</m:Operations></m:UpdateInboxRules>"
        )
        st, body = ews_call(cfg, req)
        ok = st == 200 and b"ErrorInboxRulesValidationError" in body and want_code in body
        record(name, ok, f"status={st}")


def test_inbox_rules(cfg: EWSConfig) -> None:
    tpl_id = create_draft_template(cfg)
    record("EWS_InboxRules_template_create", bool(tpl_id), "draft_tpl")
    if not tpl_id:
        return
    rule_id = ""
    try:
        rule_id = test_inbox_rules_roundtrip(cfg, tpl_id)
        test_inbox_rules_negative(cfg)
    finally:
        if rule_id:
            del_req = (
                f"<m:UpdateInboxRules><m:MailboxSmtpAddress>{cfg.user}</m:MailboxSmtpAddress><m:Operations>"
                f"<t:DeleteRuleOperation><t:RuleId>{rule_id}</t:RuleId></t:DeleteRuleOperation>"
                "</m:Operations></m:UpdateInboxRules>"
            )
            st_del, del_body = ews_call(cfg, del_req)
            st_get3, get3_body = ews_call(cfg, f"<m:GetInboxRules><m:MailboxSmtpAddress>{cfg.user}</m:MailboxSmtpAddress></m:GetInboxRules>")
            gone = st_get3 == 200 and find_rule_by_field(get3_body, "RuleId", rule_id) is None
            record("EWS_InboxRules_delete_cleanup", st_del == 200 and has_success(del_body) and gone, f"status={st_del}")
        delete_ews_items(cfg, [tpl_id], "EWS_InboxRules_template_cleanup")


def test_public_folder_write_lifecycle(cfg: EWSConfig) -> None:
    pf_req = (
        '<m:FindFolder Traversal="Shallow">'
        "<m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>"
        '<m:ParentFolderIds><t:DistinguishedFolderId Id="publicfoldersroot"/></m:ParentFolderIds>'
        "</m:FindFolder>"
    )
    st, body = ews_call(cfg, pf_req)
    root = parse_xml(body)
    folder_ids = [
        el.attrib["Id"]
        for el in (root.iter() if root is not None else [])
        if el.tag.endswith("FolderId") and el.attrib.get("Id")
    ]
    if st != 200 or not folder_ids:
        record("EWS_public_folder_find", False, f"status={st} count={len(folder_ids)}")
        return
    tag = uuid.uuid4().hex[:6]
    sub_id = ""
    for cand_fid in folder_ids:
        cr_req = (
            "<m:CreateFolder>"
            f'<m:ParentFolderId><t:FolderId Id="{cand_fid}"/></m:ParentFolderId>'
            f"<m:Folders><t:Folder><t:DisplayName>E2E_EWS_Pub_{tag}</t:DisplayName></t:Folder></m:Folders>"
            "</m:CreateFolder>"
        )
        st_cr, body_cr = ews_call(cfg, cr_req)
        if st_cr == 200 and has_success(body_cr):
            sub_id = find_attr(body_cr, "FolderId", "Id")
            break
    record("EWS_public_folder_create_subfolder", bool(sub_id), f"sub_id={bool(sub_id)}")
    if not sub_id:
        return
    try:
        ren_req = (
            "<m:UpdateFolder><m:FolderChanges><t:FolderChange>"
            f'<t:FolderId Id="{sub_id}"/>'
            "<t:Updates><t:SetFolderField>"
            '<t:FieldURI FieldURI="folder:DisplayName"/>'
            f"<t:Folder><t:DisplayName>E2E_EWS_Ren_{tag}</t:DisplayName></t:Folder>"
            "</t:SetFolderField></t:Updates>"
            "</t:FolderChange></m:FolderChanges></m:UpdateFolder>"
        )
        st_rn, body_rn = ews_call(cfg, ren_req)
        record("EWS_public_folder_rename", st_rn == 200 and has_success(body_rn), f"status={st_rn}")

        ci_req = (
            '<m:CreateItem MessageDisposition="SaveOnly">'
            f'<m:SavedItemFolderId><t:FolderId Id="{sub_id}"/></m:SavedItemFolderId>'
            f'<m:Items><t:Message><t:Subject>E2E Public Post {tag}</t:Subject><t:Body BodyType="Text">Body {tag}</t:Body></t:Message></m:Items>'
            "</m:CreateItem>"
        )
        st_ci, body_ci = ews_call(cfg, ci_req)
        item_id = find_attr(body_ci, "ItemId", "Id")
        record("EWS_public_folder_create_post", st_ci == 200 and has_success(body_ci) and bool(item_id), f"status={st_ci}")
        if item_id:
            di_req = f'<m:DeleteItem DeleteType="MoveToDeletedItems"><m:ItemIds><t:ItemId Id="{item_id}"/></m:ItemIds></m:DeleteItem>'
            st_di, body_di = ews_call(cfg, di_req)
            record("EWS_public_folder_delete_post", st_di == 200 and has_success(body_di), f"status={st_di}")
    finally:
        del_req = f'<m:DeleteFolder DeleteType="SoftDelete"><m:FolderIds><t:FolderId Id="{sub_id}"/></m:FolderIds></m:DeleteFolder>'
        st_df, body_df = ews_call(cfg, del_req)
        record("EWS_public_folder_delete_cleanup", st_df == 200 and has_success(body_df), f"status={st_df}")


def test_mrm_and_online_archive(cfg: EWSConfig) -> None:
    st_r, body_r = ews_call(cfg, "<m:GetUserRetentionPolicyTags/>")
    tags_ok = st_r == 200 and b"GetUserRetentionPolicyTagsResponse" in body_r and b'ResponseClass="Success"' in body_r
    record("EWS_GetUserRetentionPolicyTags", tags_ok, f"status={st_r}")

    gf_arch = (
        '<m:GetFolder><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>'
        '<m:FolderIds><t:DistinguishedFolderId Id="archivemsgfolderroot"/></m:FolderIds></m:GetFolder>'
    )
    st_ga, body_ga = ews_call(cfg, gf_arch)
    arch_enabled = st_ga == 200 and has_success(body_ga)
    if arch_enabled:
        arch_root_id = find_attr(body_ga, "FolderId", "Id")
        record("EWS_ArchiveRoot_GetFolder", bool(arch_root_id), f"id={bool(arch_root_id)}")
    else:
        disabled_ok = st_ga == 200 and b"ErrorArchiveMailboxNotEnabled" in body_ga
        record("EWS_ArchiveRoot_disabled_ErrorArchiveMailboxNotEnabled", disabled_ok, f"status={st_ga}")


def test_ediscovery_operations(cfg: EWSConfig, admin_cfg: EWSConfig | None) -> None:
    st_deny, body_deny = ews_call(cfg, "<m:GetSearchableMailboxes/>")
    record("EWS_eDiscovery_regular_user_denied", st_deny == 500 and b"ErrorAccessDenied" in body_deny, f"st={st_deny}")

    st_hold_deny, body_hold_deny = ews_call(
        cfg,
        '<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>'
        '<m:ParentFolderIds><t:DistinguishedFolderId Id="recoverableitemsdiscoveryholds"/></m:ParentFolderIds></m:FindItem>',
    )
    record("EWS_DiscoveryHolds_regular_user_denied", b"ErrorAccessDenied" in body_hold_deny, f"st={st_hold_deny}")

    if not admin_cfg:
        return

    bad_hdr = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
        'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
        "<soap:Header><t:ManagementRole><t:UserRoles><t:Role>BogusRole</t:Role></t:UserRoles></t:ManagementRole></soap:Header>"
        "<soap:Body><m:GetSearchableMailboxes/></soap:Body></soap:Envelope>"
    ).encode("utf-8")
    st_bh, _, b_bh = http_req(
        admin_cfg.base_url, "/ews/exchange.asmx", "POST", admin_cfg.user, admin_cfg.password,
        body=bad_hdr, insecure=admin_cfg.insecure,
    )
    record("EWS_eDiscovery_invalid_ManagementRole_rejected", st_bh == 500 and b"ErrorInvalidManagementRoleHeader" in b_bh, f"st={st_bh}")

    st_gsm, b_gsm = ews_call(admin_cfg, "<m:GetSearchableMailboxes/>")
    record("EWS_GetSearchableMailboxes_admin", st_gsm == 200 and b"NoError" in b_gsm and cfg.user.encode("utf-8") in b_gsm, f"st={st_gsm}")

    hold_guid = f"E2E-HOLD-{uuid.uuid4().hex[:8].upper()}"
    try:
        sh_create = (
            f"<m:SetHoldOnMailboxes><m:ActionType>Create</m:ActionType><m:HoldId>{hold_guid}</m:HoldId>"
            f"<m:Query>Helios</m:Query><m:Mailboxes><t:String>{cfg.user}</t:String></m:Mailboxes>"
            "<m:ItemHoldPeriod>365</m:ItemHoldPeriod></m:SetHoldOnMailboxes>"
        )
        st_sh, b_sh = ews_call(admin_cfg, sh_create)
        record("EWS_SetHoldOnMailboxes_Create", st_sh == 200 and b"NoError" in b_sh and hold_guid.encode("utf-8") in b_sh, f"st={st_sh}")

        st_gh, b_gh = ews_call(admin_cfg, f"<m:GetHoldOnMailboxes><m:HoldId>{hold_guid}</m:HoldId></m:GetHoldOnMailboxes>")
        record("EWS_GetHoldOnMailboxes", st_gh == 200 and b"NoError" in b_gh and hold_guid.encode("utf-8") in b_gh, f"st={st_gh}")

        st_dc, b_dc = ews_call(admin_cfg, "<m:GetDiscoverySearchConfiguration><m:InPlaceHoldConfigurationOnly>true</m:InPlaceHoldConfigurationOnly></m:GetDiscoverySearchConfiguration>")
        record("EWS_GetDiscoverySearchConfiguration", st_dc == 200 and b"NoError" in b_dc and hold_guid.encode("utf-8") in b_dc, f"st={st_dc}")

        sm_req = (
            "<m:SearchMailboxes><m:SearchQueries><t:MailboxQuery><t:Query>received&gt;=2020-01-01</t:Query>"
            f"<t:MailboxSearchScopes><t:MailboxSearchScope><t:Mailbox>{cfg.user}</t:Mailbox>"
            "<t:SearchScope>All</t:SearchScope></t:MailboxSearchScope></t:MailboxSearchScopes>"
            "</t:MailboxQuery></m:SearchQueries><m:ResultType>StatisticsOnly</m:ResultType></m:SearchMailboxes>"
        )
        st_sm, b_sm = ews_call(admin_cfg, sm_req)
        record("EWS_SearchMailboxes_StatisticsOnly", st_sm == 200 and b"NoError" in b_sm and b"SearchMailboxesResult" in b_sm, f"st={st_sm}")

        st_gs, b_gs = ews_call(admin_cfg, f"<m:GetNonIndexableItemStatistics><m:Mailboxes><t:String>{cfg.user}</t:String></m:Mailboxes></m:GetNonIndexableItemStatistics>")
        st_gd, b_gd = ews_call(admin_cfg, f"<m:GetNonIndexableItemDetails><m:Mailboxes><t:String>{cfg.user}</t:String></m:Mailboxes></m:GetNonIndexableItemDetails>")
        record("EWS_NonIndexable_StatsAndDetails", st_gs == 200 and b"NoError" in b_gs and st_gd == 200 and b"NoError" in b_gd, f"stats={st_gs} det={st_gd}")
    finally:
        ews_call(admin_cfg, f"<m:SetHoldOnMailboxes><m:ActionType>Remove</m:ActionType><m:HoldId>{hold_guid}</m:HoldId></m:SetHoldOnMailboxes>")


def test_contact_crud_sync_and_mimecontent(cfg: EWSConfig) -> None:
    tag = uuid.uuid4().hex[:8]
    created_ids: list[str] = []
    photo_b64 = base64.b64encode(b"e2e-contact-photo-bytes").decode("ascii")
    try:
        # 1. Create Contact with scalar + dict + photo
        full_name = f"E2EZz_{tag} Lovelace"
        create_contact_xml = (
            '<m:CreateItem MessageDisposition="SaveOnly">'
            '<m:SavedItemFolderId><t:DistinguishedFolderId Id="contacts"/></m:SavedItemFolderId>'
            "<m:Items><t:Contact>"
            f"<t:FileAs>{full_name}</t:FileAs>"
            "<t:FileAsMapping>LastCommaFirst</t:FileAsMapping>"
            f"<t:DisplayName>{full_name}</t:DisplayName>"
            "<t:GivenName>Ada</t:GivenName>"
            "<t:Surname>Lovelace</t:Surname>"
            '<t:Body BodyType="Text">OriginalNote</t:Body>'
            '<t:EmailAddresses><t:Entry Key="EmailAddress1">ada@example.org</t:Entry></t:EmailAddresses>'
            '<t:PhysicalAddresses><t:Entry Key="Business"><t:City>Istanbul</t:City></t:Entry></t:PhysicalAddresses>'
            '<t:PhoneNumbers><t:Entry Key="BusinessPhone">+902120001122</t:Entry><t:Entry Key="MobilePhone">+905559998877</t:Entry></t:PhoneNumbers>'
            '<t:ImAddresses><t:Entry Key="ImAddress1">xmpp:ada@example.org</t:Entry></t:ImAddresses>'
            f"<t:Photo>{photo_b64}</t:Photo>"
            "</t:Contact></m:Items></m:CreateItem>"
        )
        st, body = ews_call(cfg, create_contact_xml)
        cid = find_attr(body, "ItemId", "Id")
        if cid:
            created_ids.append(cid)
        record("EWS_Contact_Create", st == 200 and has_success(body) and bool(cid), f"st={st}")
        if not cid:
            return

        # 2. GetItem AllProperties + IncludeMimeContent (vCard 3.0 + Photo)
        st, body = ews_call(
            cfg,
            "<m:GetItem>"
            "<m:ItemShape><t:BaseShape>AllProperties</t:BaseShape><t:IncludeMimeContent>true</t:IncludeMimeContent></m:ItemShape>"
            f'<m:ItemIds><t:ItemId Id="{cid}"/></m:ItemIds></m:GetItem>',
        )
        mime_b64 = find_text(body, "MimeContent")
        mime_txt = base64.b64decode(mime_b64).decode("utf-8", errors="replace") if mime_b64 else ""
        record(
            "EWS_Contact_GetItem_And_MimeContent",
            st == 200 and has_success(body) and b"HasPicture>true<" in body and photo_b64.encode("ascii") in body and "BEGIN:VCARD" in mime_txt,
            f"st={st}",
        )

        # 3. FindItem ContactsView + IndexedFieldURI restriction
        st_cv, b_cv = ews_call(
            cfg,
            '<m:FindItem Traversal="Shallow">'
            "<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape>"
            f'<m:ContactsView InitialName="E2EZz_{tag}" FinalName="E2EZz_{tag}"/>'
            '<m:ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></m:ParentFolderIds></m:FindItem>',
        )
        st_ix, b_ix = ews_call(
            cfg,
            '<m:FindItem Traversal="Shallow">'
            "<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape>"
            '<m:Restriction><t:IsEqualTo><t:IndexedFieldURI FieldURI="contacts:PhoneNumber" FieldIndex="MobilePhone"/>'
            '<t:FieldURIOrConstant><t:Constant Value="+905559998877"/></t:FieldURIOrConstant></t:IsEqualTo></m:Restriction>'
            '<m:ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></m:ParentFolderIds></m:FindItem>',
        )
        record(
            "EWS_Contact_ContactsView_And_IndexedFind",
            st_cv == 200 and full_name.encode("utf-8") in b_cv and st_ix == 200 and full_name.encode("utf-8") in b_ix,
            f"cv={st_cv} ix={st_ix}",
        )

        # 4. SyncFolderItems prime -> UpdateItem (Set + Indexed + Append + Delete Photo) -> delta sync
        _, b_sp = ews_call(
            cfg,
            "<m:SyncFolderItems><m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape>"
            '<m:SyncFolderId><t:DistinguishedFolderId Id="contacts"/></m:SyncFolderId><m:MaxChangesReturned>50</m:MaxChangesReturned></m:SyncFolderItems>',
        )
        sync_state = find_text(b_sp, "SyncState")
        st_up, b_up = ews_call(
            cfg,
            f'<m:UpdateItem><m:ItemChanges><t:ItemChange><t:ItemId Id="{cid}"/><t:Updates>'
            '<t:SetItemField><t:FieldURI FieldURI="contacts:JobTitle"/><t:Contact><t:JobTitle>LeadEng</t:JobTitle></t:Contact></t:SetItemField>'
            '<t:SetItemField><t:IndexedFieldURI FieldURI="contacts:EmailAddress" FieldIndex="EmailAddress2"/>'
            '<t:Contact><t:EmailAddresses><t:Entry Key="EmailAddress2">ada2@example.org</t:Entry></t:EmailAddresses></t:Contact></t:SetItemField>'
            '<t:AppendToItemField><t:FieldURI FieldURI="item:Body"/><t:Contact><t:Body BodyType="Text"> Appended</t:Body></t:Contact></t:AppendToItemField>'
            '<t:DeleteItemField><t:FieldURI FieldURI="contacts:Photo"/></t:DeleteItemField>'
            "</t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>",
        )
        _, b_sd = ews_call(
            cfg,
            "<m:SyncFolderItems><m:ItemShape><t:BaseShape>AllProperties</t:BaseShape></m:ItemShape>"
            f'<m:SyncFolderId><t:DistinguishedFolderId Id="contacts"/></m:SyncFolderId><m:SyncState>{sync_state}</m:SyncState>'
            "<m:MaxChangesReturned>50</m:MaxChangesReturned></m:SyncFolderItems>",
        )
        record(
            "EWS_Contact_Update_Indexed_SyncDelta",
            st_up == 200 and has_success(b_up) and b"LeadEng" in b_sd and b"ada2@example.org" in b_sd and b"OriginalNote Appended" in b_sd,
            f"up={st_up}",
        )

        # 5. CreateAttachment / DeleteAttachment IsContactPhoto sync
        st_ca, b_ca = ews_call(
            cfg,
            f'<m:CreateAttachment><m:ParentItemId Id="{cid}"/><m:Attachments><t:FileAttachment>'
            f"<t:Name>ContactPicture.jpg</t:Name><t:IsContactPhoto>true</t:IsContactPhoto><t:Content>{photo_b64}</t:Content>"
            "</t:FileAttachment></m:Attachments></m:CreateAttachment>",
        )
        att_id = find_attr(b_ca, "AttachmentId", "Id")
        _, b_gp = ews_call(
            cfg,
            "<m:GetItem><m:ItemShape><t:BaseShape>AllProperties</t:BaseShape></m:ItemShape>"
            f'<m:ItemIds><t:ItemId Id="{cid}"/></m:ItemIds></m:GetItem>',
        )
        st_da, b_da = ews_call(
            cfg,
            f'<m:DeleteAttachment><m:AttachmentIds><t:AttachmentId Id="{att_id}"/></m:AttachmentIds></m:DeleteAttachment>',
        )
        _, b_gp2 = ews_call(
            cfg,
            "<m:GetItem><m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape>"
            f'<m:ItemIds><t:ItemId Id="{cid}"/></m:ItemIds></m:GetItem>',
        )
        record(
            "EWS_Contact_PhotoAttachment_Sync",
            st_ca == 200 and b"HasPicture>true<" in b_gp and st_da == 200 and has_success(b_da) and b"HasPicture>true<" not in b_gp2,
            f"ca={st_ca} da={st_da}",
        )

        # 6. CreateItem MimeContent: vCard, iCalendar, and S/MIME verbatim into Inbox
        vc_raw = f"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:e2e-vc-{tag}\r\nFN:E2E VCard {tag}\r\nN:VCard;E2E;;;\r\nEND:VCARD\r\n".encode("utf-8")
        st_vc, b_vc = ews_call(
            cfg,
            '<m:CreateItem><m:Items><t:Contact>'
            f"<t:MimeContent>{base64.b64encode(vc_raw).decode('ascii')}</t:MimeContent>"
            "</t:Contact></m:Items></m:CreateItem>",
        )
        vc_id = find_attr(b_vc, "ItemId", "Id")
        if vc_id:
            created_ids.append(vc_id)

        ical_raw = (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//E2E//EN\r\nBEGIN:VEVENT\r\n"
            f"UID:e2e-cal-{tag}@hermesdns.com\r\nDTSTAMP:20260601T080000Z\r\nDTSTART:20260615T090000Z\r\nDTEND:20260615T100000Z\r\nSUMMARY:E2E ICal {tag}\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n"
        ).encode("utf-8")
        st_cal, b_cal = ews_call(
            cfg,
            '<m:CreateItem SendMeetingInvitations="SendToNone"><m:Items><t:CalendarItem>'
            f"<t:MimeContent>{base64.b64encode(ical_raw).decode('ascii')}</t:MimeContent>"
            "</t:CalendarItem></m:Items></m:CreateItem>",
        )
        cal_id = find_attr(b_cal, "ItemId", "Id")
        if cal_id:
            created_ids.append(cal_id)

        smime_raw = (
            f"From: {cfg.user}\r\n"
            "To: bob@hermesdns.com\r\n"
            f"Subject: E2E SMIME {tag}\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="e2e-sm"\r\n'
            "\r\n--e2e-sm\r\nContent-Type: text/plain\r\n\r\nSigned body e2e.\r\n"
            '--e2e-sm\r\nContent-Type: application/pkcs7-signature; name="smime.p7s"\r\n\r\nU0lH\r\n--e2e-sm--\r\n'
        ).encode("utf-8")
        st_sm, b_sm = ews_call(
            cfg,
            '<m:CreateItem MessageDisposition="SaveOnly">'
            '<m:SavedItemFolderId><t:DistinguishedFolderId Id="inbox"/></m:SavedItemFolderId>'
            f"<m:Items><t:Message><t:MimeContent>{base64.b64encode(smime_raw).decode('ascii')}</t:MimeContent></t:Message></m:Items></m:CreateItem>",
        )
        sm_id = find_attr(b_sm, "ItemId", "Id")
        if sm_id:
            created_ids.append(sm_id)
        _, b_sm_get = ews_call(
            cfg,
            "<m:GetItem><m:ItemShape><t:BaseShape>Default</t:BaseShape><t:IncludeMimeContent>true</t:IncludeMimeContent></m:ItemShape>"
            f'<m:ItemIds><t:ItemId Id="{sm_id}"/></m:ItemIds></m:GetItem>',
        )
        got_sm = base64.b64decode(find_text(b_sm_get, "MimeContent")) if find_text(b_sm_get, "MimeContent") else b""
        record(
            "EWS_MimeContent_VCard_ICal_SMIME_Verbatim",
            st_vc == 200 and bool(vc_id) and st_cal == 200 and bool(cal_id) and st_sm == 200 and got_sm == smime_raw,
            f"vc={st_vc} cal={st_cal} sm={st_sm}",
        )

        # 7. Negative checks: Contact in Inbox, Forged From SendOnly, Task MimeContent
        _, b_bad_folder = ews_call(
            cfg,
            '<m:CreateItem><m:SavedItemFolderId><t:DistinguishedFolderId Id="inbox"/></m:SavedItemFolderId>'
            "<m:Items><t:Contact><t:DisplayName>Bad</t:DisplayName></t:Contact></m:Items></m:CreateItem>",
        )
        forged_raw = base64.b64encode(b"From: boss@hermesdns.com\r\nTo: bob@hermesdns.com\r\nSubject: X\r\n\r\nHi").decode("ascii")
        _, b_forged = ews_call(
            cfg,
            '<m:CreateItem MessageDisposition="SendOnly">'
            f"<m:Items><t:Message><t:MimeContent>{forged_raw}</t:MimeContent></t:Message></m:Items></m:CreateItem>",
        )
        task_mime = base64.b64encode(b"Subject: T\r\n\r\nBody").decode("ascii")
        _, b_task = ews_call(
            cfg,
            "<m:CreateItem><m:Items><t:Task>"
            f"<t:MimeContent>{task_mime}</t:MimeContent></t:Task></m:Items></m:CreateItem>",
        )
        record(
            "EWS_Contact_And_MimeContent_Negative",
            b"ErrorCannotCreateContactInNonContactFolder" in b_bad_folder
            and b"ErrorSendAsDenied" in b_forged
            and b"ErrorUnsupportedMimeConversion" in b_task,
            "negative codes verified",
        )
    finally:
        if created_ids:
            refs = "".join(f'<t:ItemId Id="{item_id}"/>' for item_id in created_ids)
            ews_call(cfg, f'<m:DeleteItem DeleteType="HardDelete"><m:ItemIds>{refs}</m:ItemIds></m:DeleteItem>')


def _ews_item_pair(body: bytes) -> tuple[str, str]:
    root = parse_xml(body)
    if root is None:
        return "", ""
    for el in root.iter():
        if el.tag.endswith("ItemId") and el.attrib.get("Id"):
            return el.attrib.get("Id", ""), el.attrib.get("ChangeKey", "")
    return "", ""


def _test_ews_update_find_item_attachment(cfg: EWSConfig, tag: str, cleanup_ids: list[str]) -> str:
    cr1 = (
        '<m:CreateItem MessageDisposition="SaveOnly">'
        '<m:SavedItemFolderId><t:DistinguishedFolderId Id="drafts"/></m:SavedItemFolderId>'
        "<m:Items><t:Message>"
        f"<t:Subject>E2EGap {tag} Alpha</t:Subject>"
        '<t:Body BodyType="Text">PartOne</t:Body>'
        "</t:Message></m:Items></m:CreateItem>"
    )
    st1, b1 = ews_call(cfg, cr1)
    id1, ck1 = _ews_item_pair(b1)
    if id1:
        cleanup_ids.append(id1)
    cr2 = (
        '<m:CreateItem MessageDisposition="SaveOnly">'
        '<m:SavedItemFolderId><t:DistinguishedFolderId Id="drafts"/></m:SavedItemFolderId>'
        "<m:Items><t:Message>"
        f"<t:Subject>E2EGap {tag} Beta</t:Subject>"
        '<t:Body BodyType="Text">SecondItem</t:Body>'
        "</t:Message></m:Items></m:CreateItem>"
    )
    _, b2 = ews_call(cfg, cr2)
    id2, _ = _ews_item_pair(b2)
    if id2:
        cleanup_ids.append(id2)

    upd_req = (
        '<m:UpdateItem ConflictResolution="NeverOverwrite" MessageDisposition="SaveOnly"><m:ItemChanges>'
        "<t:ItemChange>"
        f'<t:ItemId Id="{id1}" ChangeKey="{ck1}"/>'
        "<t:Updates>"
        '<t:AppendToItemField><t:FieldURI FieldURI="item:Body"/><t:Message><t:Body BodyType="Text"> PartTwo</t:Body></t:Message></t:AppendToItemField>'
        '<t:SetItemField><t:FieldURI FieldURI="item:Categories"/><t:Message><t:Categories><t:String>E2EGapCat</t:String></t:Categories></t:Message></t:SetItemField>'
        '<t:SetItemField><t:FieldURI FieldURI="item:Importance"/><t:Message><t:Importance>High</t:Importance></t:Message></t:SetItemField>'
        '<t:SetItemField><t:FieldURI FieldURI="item:Sensitivity"/><t:Message><t:Sensitivity>Private</t:Sensitivity></t:Message></t:SetItemField>'
        '<t:SetItemField><t:FieldURI FieldURI="item:Flag"/><t:Message><t:Flag><t:FlagStatus>Flagged</t:FlagStatus></t:Flag></t:Message></t:SetItemField>'
        "</t:Updates>"
        "</t:ItemChange></m:ItemChanges></m:UpdateItem>"
    )
    st_upd, b_upd = ews_call(cfg, upd_req)
    id1_after, ck2 = _ews_item_pair(b_upd)
    stale_req = (
        '<m:UpdateItem ConflictResolution="NeverOverwrite" MessageDisposition="SaveOnly"><m:ItemChanges>'
        "<t:ItemChange>"
        f'<t:ItemId Id="{id1}" ChangeKey="{ck1}"/>'
        '<t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Importance"/><t:Message><t:Importance>Low</t:Importance></t:Message></t:SetItemField></t:Updates>'
        "</t:ItemChange></m:ItemChanges></m:UpdateItem>"
    )
    _, b_stale = ews_call(cfg, stale_req)
    del_cat = (
        '<m:UpdateItem ConflictResolution="AlwaysOverwrite" MessageDisposition="SaveOnly"><m:ItemChanges>'
        f'<t:ItemChange><t:ItemId Id="{id1_after or id1}"/>'
        '<t:Updates><t:DeleteItemField><t:FieldURI FieldURI="item:Categories"/></t:DeleteItemField></t:Updates>'
        "</t:ItemChange></m:ItemChanges></m:UpdateItem>"
    )
    _, b_dcat = ews_call(cfg, del_cat)
    id1_after2, ck_after2 = _ews_item_pair(b_dcat)
    if id1_after2 and id1_after2 not in cleanup_ids:
        cleanup_ids.append(id1_after2)
    cur_id1 = id1_after2 or id1_after or id1
    _, b_get1 = ews_call(
        cfg,
        f'<m:GetItem><m:ItemShape><t:BaseShape>AllProperties</t:BaseShape></m:ItemShape><m:ItemIds><t:ItemId Id="{cur_id1}"/></m:ItemIds></m:GetItem>',
    )
    id1_latest, ck_latest = _ews_item_pair(b_get1)
    if not id1_latest:
        id1_latest, ck_latest = cur_id1, ck_after2 or ck2
    checks_upd = {
        "st1": st1 == 200,
        "st_upd": st_upd == 200,
        "upd_ok": has_success(b_upd),
        "dcat_ok": has_success(b_dcat),
        "id1_after": bool(id1_after),
        "ck_adv": ck2 != ck1,
        "stale": b"ErrorIrresolvableConflict" in b_stale,
        "part1": b"PartOne" in b_get1,
        "part2": b"PartTwo" in b_get1,
        "cat_del": b"E2EGapCat" not in b_get1,
        "imp": find_text(b_get1, "Importance") == "High",
        "sens": find_text(b_get1, "Sensitivity") == "Private",
    }
    ok_upd = all(checks_upd.values())
    bad_upd = [k for k, v in checks_upd.items() if not v]
    record("EWS_UpdateItem_AppendDeleteFields_ChangeKey", ok_upd, f"ck={ck1}->{ck_latest}" + (f" bad={bad_upd}" if bad_upd else ""))

    find_aqs = (
        '<m:FindItem Traversal="Shallow">'
        "<m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape>"
        '<m:FractionalPageItemView MaxEntriesReturned="5" Numerator="0" Denominator="1"/>'
        '<m:GroupBy Order="Ascending"><t:FieldURI FieldURI="item:Subject"/><t:AggregateOn Aggregate="Maximum"><t:FieldURI FieldURI="item:DateTimeReceived"/></t:AggregateOn></m:GroupBy>'
        '<m:SortOrder><t:FieldOrder Order="Descending"><t:FieldURI FieldURI="item:Subject"/></t:FieldOrder></m:SortOrder>'
        '<m:ParentFolderIds><t:DistinguishedFolderId Id="drafts"/></m:ParentFolderIds>'
        f"<m:QueryString ReturnHighlightTerms=\"true\">Subject:E2EGap {tag}</m:QueryString>"
        "</m:FindItem>"
    )
    st_f, b_f = ews_call(cfg, find_aqs)
    seek_req = (
        '<m:FindItem Traversal="Shallow">'
        "<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>"
        '<m:SeekToConditionPageItemView MaxEntriesReturned="1" BasePoint="Beginning">'
        '<t:Condition><t:Contains ContainmentMode="Substring" ContainmentComparison="IgnoreCase">'
        f'<t:FieldURI FieldURI="item:Subject"/><t:Constant Value="E2EGap {tag}"/>'
        "</t:Contains></t:Condition></m:SeekToConditionPageItemView>"
        '<m:ParentFolderIds><t:DistinguishedFolderId Id="drafts"/></m:ParentFolderIds></m:FindItem>'
    )
    st_sk, b_sk = ews_call(cfg, seek_req)
    ok_find = (
        st_f == 200
        and has_success(b_f)
        and b"GroupedItems" in b_f
        and b"HighlightTerms" in b_f
        and st_sk == 200
        and has_success(b_sk)
    )
    record("EWS_FindItem_AQS_Sort_Group_Paging", ok_find, f"aqs={st_f} seek={st_sk}")

    ca_req = (
        f'<m:CreateAttachment><m:ParentItemId Id="{id1_latest or id1}" ChangeKey="{ck_latest or ck2}"/>'
        "<m:Attachments><t:ItemAttachment><t:Name>Embedded E2E Item</t:Name>"
        "<t:Message><t:Subject>Inner Attached Mail</t:Subject><t:Body BodyType=\"Text\">Inner Body</t:Body></t:Message>"
        "</t:ItemAttachment></m:Attachments></m:CreateAttachment>"
    )
    st_ca, b_ca = ews_call(cfg, ca_req)
    att_id = find_attr(b_ca, "AttachmentId", "Id")
    ga_req = f'<m:GetAttachment><m:AttachmentIds><t:AttachmentId Id="{att_id}"/></m:AttachmentIds></m:GetAttachment>'
    st_ga, b_ga = ews_call(cfg, ga_req) if att_id else (0, b"")
    ok_att = st_ca == 200 and has_success(b_ca) and bool(att_id) and st_ga == 200 and has_success(b_ga) and b"Inner Attached Mail" in b_ga
    record("EWS_ItemAttachment_CreateAndGet", ok_att, f"ca={st_ca} ga={st_ga}")
    return id1_latest or id1


def _test_ews_export_upload_events_avail(cfg: EWSConfig, item_id: str, tag: str, cleanup_ids: list[str]) -> None:
    st_ex, b_ex = ews_call(cfg, f'<m:ExportItems><m:ItemIds><t:ItemId Id="{item_id}"/></m:ItemIds></m:ExportItems>')
    fx_b64 = find_text(b_ex, "Data")
    up_req = (
        '<m:UploadItems><m:Items><t:Item CreateAction="CreateNew" IsAssociated="false">'
        '<t:ParentFolderId><t:DistinguishedFolderId Id="drafts"/></t:ParentFolderId>'
        f"<t:Data>{fx_b64}</t:Data></t:Item></m:Items></m:UploadItems>"
    )
    st_up, b_up = ews_call(cfg, up_req) if fx_b64 else (0, b"")
    up_id, _ = _ews_item_pair(b_up)
    if up_id:
        cleanup_ids.append(up_id)
    record("EWS_ExportItems_UploadItems", st_ex == 200 and bool(fx_b64) and st_up == 200 and has_success(b_up) and bool(up_id), f"ex={st_ex} up={st_up}")

    day = (datetime.now(timezone.utc) + timedelta(days=7)).strftime("%Y-%m-%d")
    avail_sug = (
        "<m:GetUserAvailabilityRequest>"
        "<t:TimeZone><t:Bias>-180</t:Bias></t:TimeZone>"
        f"<m:MailboxDataArray><t:MailboxData><t:Email><t:Address>{cfg.user}</t:Address></t:Email><t:AttendeeType>Required</t:AttendeeType></t:MailboxData></m:MailboxDataArray>"
        f"<t:FreeBusyViewOptions><t:TimeWindow><t:StartTime>{day}T00:00:00</t:StartTime><t:EndTime>{day}T23:59:59</t:EndTime></t:TimeWindow><t:MergedFreeBusyIntervalInMinutes>30</t:MergedFreeBusyIntervalInMinutes><t:RequestedView>DetailedMerged</t:RequestedView></t:FreeBusyViewOptions>"
        f"<t:SuggestionsViewOptions><t:GoodThreshold>25</t:GoodThreshold><t:MaximumResultsByDay>2</t:MaximumResultsByDay><t:MeetingDurationInMinutes>30</t:MeetingDurationInMinutes><t:DetailedSuggestionsWindow><t:StartTime>{day}T00:00:00</t:StartTime><t:EndTime>{day}T23:59:59</t:EndTime></t:DetailedSuggestionsWindow></t:SuggestionsViewOptions>"
        "</m:GetUserAvailabilityRequest>"
    )
    st_av, b_av = ews_call(cfg, avail_sug)
    record("EWS_GetUserAvailability_TZ_And_Suggestions", st_av == 200 and b"SuggestionsResponse" in b_av and b"SuggestionDayResultArray" in b_av, f"st={st_av}")

    sub_req = (
        "<m:Subscribe><m:PullSubscriptionRequest>"
        '<t:FolderIds><t:DistinguishedFolderId Id="drafts"/></t:FolderIds>'
        "<t:EventTypes><t:EventType>CreatedEvent</t:EventType><t:EventType>ModifiedEvent</t:EventType><t:EventType>NewMailEvent</t:EventType></t:EventTypes>"
        "<t:Timeout>10</t:Timeout></m:PullSubscriptionRequest></m:Subscribe>"
    )
    st_sub, b_sub = ews_call(cfg, sub_req)
    sub_id = find_text(b_sub, "SubscriptionId")
    wm = find_text(b_sub, "Watermark")
    try:
        st_ev, b_ev = ews_call(cfg, f"<m:GetEvents><m:SubscriptionId>{sub_id}</m:SubscriptionId><m:Watermark>{wm}</m:Watermark></m:GetEvents>") if sub_id and wm else (0, b"")
        _, b_badwm = ews_call(cfg, f"<m:GetEvents><m:SubscriptionId>{sub_id}</m:SubscriptionId><m:Watermark>bad-wm-999</m:Watermark></m:GetEvents>") if sub_id else (0, b"")
        record("EWS_Subscribe_GetEvents_Watermark", st_sub == 200 and bool(sub_id) and st_ev == 200 and has_success(b_ev) and b"ErrorInvalidWatermark" in b_badwm, f"sub={st_sub} ev={st_ev}")
    finally:
        if sub_id:
            ews_call(cfg, f"<m:Unsubscribe><m:SubscriptionId>{sub_id}</m:SubscriptionId></m:Unsubscribe>")

    past_start = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    past_end = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rem_cal = (
        '<m:CreateItem SendMeetingInvitations="SendToNone">'
        '<m:SavedItemFolderId><t:DistinguishedFolderId Id="calendar"/></m:SavedItemFolderId>'
        f"<m:Items><t:CalendarItem><t:Subject>E2E Rem {tag}</t:Subject><t:ReminderIsSet>true</t:ReminderIsSet>"
        f"<t:ReminderMinutesBeforeStart>15</t:ReminderMinutesBeforeStart><t:Start>{past_start}</t:Start><t:End>{past_end}</t:End>"
        "</t:CalendarItem></m:Items></m:CreateItem>"
    )
    _, b_rc = ews_call(cfg, rem_cal)
    rc_id, rc_ck = _ews_item_pair(b_rc)
    if rc_id:
        cleanup_ids.append(rc_id)
    st_gr, b_gr = ews_call(cfg, "<m:GetReminders><m:MaxItems>50</m:MaxItems><m:ReminderType>All</m:ReminderType></m:GetReminders>")
    snz_at = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    st_pa, b_pa = ews_call(
        cfg,
        "<m:PerformReminderAction><m:ReminderItemActions><t:ReminderItemAction>"
        f'<t:ActionType>Snooze</t:ActionType><t:ItemId Id="{rc_id}" ChangeKey="{rc_ck}"/>'
        f"<t:NewReminderTime>{snz_at}</t:NewReminderTime>"
        "</t:ReminderItemAction></m:ReminderItemActions></m:PerformReminderAction>",
    ) if rc_id else (0, b"")
    record("EWS_Reminders_GetAndPerformAction", st_gr == 200 and f"E2E Rem {tag}".encode("utf-8") in b_gr and st_pa == 200 and has_success(b_pa), f"gr={st_gr} pa={st_pa}")


def _test_ews_photo_delegates_and_search(cfg: EWSConfig, admin_cfg: EWSConfig | None) -> None:
    _, orig_photo_resp = ews_call(cfg, f"<m:GetUserPhoto><m:Email>{cfg.user}</m:Email><m:SizeRequested>HR96x96</m:SizeRequested></m:GetUserPhoto>")
    orig_photo_b64 = find_text(orig_photo_resp, "PictureData") if has_success(orig_photo_resp) else ""
    png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
    try:
        st_sp, b_sp = ews_call(cfg, f"<m:SetUserPhoto><m:Email>{cfg.user}</m:Email><m:Content>{png_b64}</m:Content></m:SetUserPhoto>")
        st_gp, b_gp = ews_call(cfg, f"<m:GetUserPhoto><m:Email>{cfg.user}</m:Email><m:SizeRequested>HR96x96</m:SizeRequested></m:GetUserPhoto>")
        svg_b64 = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>").decode("ascii")
        _, b_bad = ews_call(cfg, f"<m:SetUserPhoto><m:Email>{cfg.user}</m:Email><m:Content>{svg_b64}</m:Content></m:SetUserPhoto>")
        record("EWS_SetUserPhoto_RoundTrip_And_SVG_Reject", st_sp == 200 and has_success(b_sp) and st_gp == 200 and png_b64.encode("ascii") in b_gp and has_error(b_bad), f"sp={st_sp} gp={st_gp}")
    finally:
        ews_call(cfg, f"<m:SetUserPhoto><m:Email>{cfg.user}</m:Email><m:Content>{orig_photo_b64}</m:Content></m:SetUserPhoto>")

    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else ""
    if domain and cfg.user.lower() == f"alice@{domain}".lower():
        temp_del = f"charlie@{domain}"
        _, b_gd0 = ews_call(cfg, f'<m:GetDelegate IncludePermissions="true"><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox></m:GetDelegate>')
        orig_scope = find_text(b_gd0, "DeliverMeetingRequests") or "DelegatesAndMe"
        try:
            add_req = (
                f"<m:AddDelegate><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox>"
                "<m:DelegateUsers><t:DelegateUser>"
                f"<t:UserId><t:PrimarySmtpAddress>{temp_del}</t:PrimarySmtpAddress></t:UserId>"
                "<t:DelegatePermissions><t:InboxFolderPermissionLevel>Reviewer</t:InboxFolderPermissionLevel></t:DelegatePermissions>"
                "<t:ReceiveCopiesOfMeetingMessages>true</t:ReceiveCopiesOfMeetingMessages>"
                "<t:ViewPrivateItems>false</t:ViewPrivateItems>"
                "</t:DelegateUser></m:DelegateUsers>"
                "<m:DeliverMeetingRequests>DelegatesAndMe</m:DeliverMeetingRequests></m:AddDelegate>"
            )
            st_ad, b_ad = ews_call(cfg, add_req)
            upd_req = (
                f"<m:UpdateDelegate><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox>"
                "<m:DelegateUsers><t:DelegateUser>"
                f"<t:UserId><t:PrimarySmtpAddress>{temp_del}</t:PrimarySmtpAddress></t:UserId>"
                "<t:ReceiveCopiesOfMeetingMessages>false</t:ReceiveCopiesOfMeetingMessages>"
                "<t:ViewPrivateItems>true</t:ViewPrivateItems>"
                "</t:DelegateUser></m:DelegateUsers>"
                "<m:DeliverMeetingRequests>DelegatesAndSendInformationToMe</m:DeliverMeetingRequests></m:UpdateDelegate>"
            )
            st_ud, b_ud = ews_call(cfg, upd_req)
            _, b_gd1 = ews_call(cfg, f'<m:GetDelegate IncludePermissions="true"><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox></m:GetDelegate>')
            ok_df = (
                st_ad == 200
                and has_success(b_ad)
                and st_ud == 200
                and has_success(b_ud)
                and b"<ViewPrivateItems>true</ViewPrivateItems>" in b_gd1
                and b"<DeliverMeetingRequests>DelegatesAndSendInformationToMe</DeliverMeetingRequests>" in b_gd1
            )
            record("EWS_DelegateFlags_And_Scope_RoundTrip", ok_df, f"ad={st_ad} ud={st_ud}")
        finally:
            ews_call(
                cfg,
                f"<m:RemoveDelegate><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox>"
                f"<m:UserIds><t:UserId><t:PrimarySmtpAddress>{temp_del}</t:PrimarySmtpAddress></t:UserId></m:UserIds></m:RemoveDelegate>",
            )
            ews_call(
                cfg,
                f"<m:UpdateDelegate><m:Mailbox><t:EmailAddress>{cfg.user}</t:EmailAddress></m:Mailbox>"
                f"<m:DelegateUsers/><m:DeliverMeetingRequests>{orig_scope}</m:DeliverMeetingRequests></m:UpdateDelegate>",
            )

    if admin_cfg is not None:
        st_gsm, b_gsm = ews_call(admin_cfg, "<m:GetSearchableMailboxes/>")
        guid_idx = b_gsm.find(b"<Guid>")
        smtp_idx = b_gsm.find(b"<PrimarySmtpAddress>")
        sm_prev = (
            "<m:SearchMailboxes><m:SearchQueries><t:MailboxQuery><t:Query>received&gt;=2020-01-01</t:Query>"
            f"<t:MailboxSearchScopes><t:MailboxSearchScope><t:Mailbox>{cfg.user}</t:Mailbox><t:SearchScope>All</t:SearchScope></t:MailboxSearchScope></t:MailboxSearchScopes>"
            "</t:MailboxQuery></m:SearchQueries><m:ResultType>PreviewOnly</m:ResultType>"
            '<m:SortBy Order="Descending"><t:FieldURI FieldURI="item:DateTimeReceived"/></m:SortBy>'
            "<m:Language>en-US</m:Language><m:PageSize>1</m:PageSize><m:PageDirection>Next</m:PageDirection></m:SearchMailboxes>"
        )
        st_spv, b_spv = ews_call(admin_cfg, sm_prev)
        ok_ed = st_gsm == 200 and guid_idx >= 0 and smtp_idx > guid_idx and st_spv == 200 and has_success(b_spv) and b"<SortValue" in b_spv and b"<OwaLink" in b_spv
        record("EWS_eDiscovery_GuidOrder_And_SearchPreview", ok_ed, f"gsm={st_gsm} spv={st_spv}")


def test_ews_gaps_lifecycle(cfg: EWSConfig, admin_cfg: EWSConfig | None) -> None:
    tag = uuid.uuid4().hex[:8]
    cleanup_ids: list[str] = []
    try:
        main_id = _test_ews_update_find_item_attachment(cfg, tag, cleanup_ids)
        _test_ews_export_upload_events_avail(cfg, main_id, tag, cleanup_ids)
        _test_ews_photo_delegates_and_search(cfg, admin_cfg)
    finally:
        if cleanup_ids:
            refs = "".join(f'<t:ItemId Id="{item_id}"/>' for item_id in cleanup_ids)
            ews_call(
                cfg,
                '<m:DeleteItem DeleteType="HardDelete" SendMeetingCancellations="SendToNone">'
                f"<m:ItemIds>{refs}</m:ItemIds></m:DeleteItem>",
            )


def _webmail_call(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "GET",
    obj: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object]]:
    data = json.dumps(obj).encode("utf-8") if obj is not None else None
    req = urllib.request.Request(base_url.rstrip("/") + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        return e.code, json.loads(raw) if raw else {}


def _get_uc_exists(cfg: EWSConfig, name: str, folder: str) -> tuple[bool, bytes]:
    req = (
        "<m:GetUserConfiguration>"
        f'<m:UserConfigurationName Name="{name}"><t:DistinguishedFolderId Id="{folder}"/></m:UserConfigurationName>'
        "<m:UserConfigurationProperties>All</m:UserConfigurationProperties>"
        "</m:GetUserConfiguration>"
    )
    st, body = ews_call(cfg, req)
    return st == 200 and has_success(body), body


def _write_uc(cfg: EWSConfig, existed: bool, name: str, folder: str, dict_xml: str, xml_b64: str) -> tuple[int, bytes]:
    op = "UpdateUserConfiguration" if existed else "CreateUserConfiguration"
    req = (
        f"<m:{op}><m:UserConfiguration>"
        f'<t:UserConfigurationName Name="{name}"><t:DistinguishedFolderId Id="{folder}"/></t:UserConfigurationName>'
        f"<t:Dictionary>{dict_xml}</t:Dictionary>"
        f"<t:XmlData>{xml_b64}</t:XmlData>"
        "<t:BinaryData/>"
        f"</m:UserConfiguration></m:{op}>"
    )
    return ews_call(cfg, req)


def _restore_uc(cfg: EWSConfig, existed: bool, orig_body: bytes, name: str, folder: str) -> None:
    if not existed:
        ews_call(
            cfg,
            "<m:DeleteUserConfiguration>"
            f'<m:UserConfigurationName Name="{name}"><t:DistinguishedFolderId Id="{folder}"/></t:UserConfigurationName>'
            "</m:DeleteUserConfiguration>",
        )
        return
    orig_xml_b64 = find_text(orig_body, "XmlData")
    root = parse_xml(orig_body)
    entries_xml: list[str] = []
    if root is not None:
        for entry in root.iter():
            if entry.tag.endswith("DictionaryEntry"):
                entries_xml.append(ET.tostring(entry, encoding="unicode"))
    _write_uc(cfg, True, name, folder, "".join(entries_xml), orig_xml_b64)


def test_fai_unification_cross_protocol(cfg: EWSConfig) -> None:
    cj = http.cookiejar.CookieJar()
    ctx = ssl.create_default_context()
    if cfg.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    web_op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(cj))
    st_in, login_body = _webmail_call(web_op, cfg.base_url, "/api/v1/auth/login", "POST", {"email": cfg.user, "password": cfg.password})
    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    st_cal0, orig_cal = _webmail_call(web_op, cfg.base_url, "/api/v1/calendar/settings", "GET", None, hdrs)
    wh_existed, wh_orig = _get_uc_exists(cfg, "WorkHours", "calendar")
    owa_existed, owa_orig = _get_uc_exists(cfg, "OWA.UserOptions", "root")
    if st_in != 200 or st_cal0 != 200:
        record("E2E_FAI_Webmail_Setup", False, f"login={st_in} body={login_body} cal={st_cal0}")
        return
    wh_xml = (
        '<?xml version="1.0"?><Root xmlns="WorkingHours.xsd"><WorkHoursVersion1>'
        "<TimeSlot><Start>10:00:00</Start><End>18:00:00</End></TimeSlot>"
        "<WorkDays>Monday Tuesday Wednesday</WorkDays>"
        "</WorkHoursVersion1></Root>"
    ).encode("utf-8")
    wh_b64 = base64.b64encode(wh_xml).decode("ascii")
    owa_dict = (
        "<t:DictionaryEntry><t:DictionaryKey><t:Type>String</t:Type><t:Value>autoaddsignature</t:Value></t:DictionaryKey>"
        "<t:DictionaryValue><t:Type>Boolean</t:Type><t:Value>True</t:Value></t:DictionaryValue></t:DictionaryEntry>"
        "<t:DictionaryEntry><t:DictionaryKey><t:Type>String</t:Type><t:Value>signaturehtml</t:Value></t:DictionaryKey>"
        "<t:DictionaryValue><t:Type>String</t:Type><t:Value>&lt;p&gt;E2E-FAI-Sig&lt;/p&gt;</t:Value></t:DictionaryValue></t:DictionaryEntry>"
    )
    try:
        st_w, b_w = _write_uc(cfg, wh_existed, "WorkHours", "calendar", "", wh_b64)
        st_o, b_o = _write_uc(cfg, owa_existed, "OWA.UserOptions", "root", owa_dict, "")
        st_cal1, cal1 = _webmail_call(web_op, cfg.base_url, "/api/v1/calendar/settings", "GET", None, hdrs)
        st_sig1, sig1 = _webmail_call(web_op, cfg.base_url, "/api/v1/signatures", "GET", None, hdrs)
        ok_wh = st_w == 200 and has_success(b_w) and st_cal1 == 200 and cal1.get("workDayStart") == 10 and cal1.get("workDayEnd") == 18
        sig_list = sig1.get("signatures", []) if isinstance(sig1.get("signatures"), list) else []
        ok_sig = st_o == 200 and has_success(b_o) and st_sig1 == 200 and any("E2E-FAI-Sig" in str(item.get("body", "")) for item in sig_list if isinstance(item, dict))
        record("E2E_FAI_WorkHours_EWS_to_Webmail", ok_wh, f"cal={cal1}")
        record("E2E_FAI_OWASignature_EWS_to_Webmail", ok_sig, f"sigs={sig_list}")
    finally:
        _restore_uc(cfg, wh_existed, wh_orig, "WorkHours", "calendar")
        _restore_uc(cfg, owa_existed, owa_orig, "OWA.UserOptions", "root")
        _webmail_call(web_op, cfg.base_url, "/api/v1/calendar/settings", "PUT", orig_cal, hdrs)
        _webmail_call(web_op, cfg.base_url, "/api/v1/auth/logout", "POST", {}, hdrs)


def run_tests(args: argparse.Namespace) -> int:
    cfg = EWSConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        insecure=args.insecure,
    )
    admin_cfg = None
    if args.admin_user and args.admin_password:
        admin_cfg = EWSConfig(base_url=cfg.base_url, user=args.admin_user, password=args.admin_password, insecure=cfg.insecure)
    test_auth_and_autodiscover(cfg)
    test_folder_lifecycle(cfg)
    test_item_and_attachment_lifecycle(cfg)
    test_user_config_and_subscriptions(cfg)
    test_fai_unification_cross_protocol(cfg)
    test_sync_and_directory_ops(cfg)
    test_availability_working_hours_and_privacy(cfg)
    test_inbox_rules(cfg)
    test_public_folder_write_lifecycle(cfg)
    test_mrm_and_online_archive(cfg)
    test_ediscovery_operations(cfg, admin_cfg)
    test_contact_crud_sync_and_mimecontent(cfg)
    test_ews_gaps_lifecycle(cfg, admin_cfg)
    test_negative_cases(cfg)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live EWS & Autodiscover E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--admin-user", default="", help="Optional DiscoveryManagement/SystemAdmin user email for eDiscovery tests")
    parser.add_argument("--admin-password", default="", help="Admin password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
