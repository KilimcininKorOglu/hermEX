#!/usr/bin/env python3
"""Live E2E verification for EWS IPM.Outlook.Recall parity and IPM.Recall.Report."""

from __future__ import annotations

import argparse
import base64
import re
import ssl
import sys
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

NS_SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
NS_M = "http://schemas.microsoft.com/exchange/services/2006/messages"
NS_T = "http://schemas.microsoft.com/exchange/services/2006/types"

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def soap_post(base_url: str, user: str, password: str, inner: str, insecure: bool) -> tuple[int, str]:
    envelope = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:t="{NS_T}" xmlns:m="{NS_M}">'
        f"<soap:Body>{inner}</soap:Body></soap:Envelope>"
    ).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + "/EWS/Exchange.asmx",
        data=envelope,
        method="POST",
    )
    tok = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    req.add_header("Authorization", f"Basic {tok}")
    req.add_header("Content-Type", "text/xml; charset=utf-8")
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def find_items(base_url: str, user: str, password: str, folder: str, insecure: bool) -> list[tuple[str, str]]:
    body = (
        f'<m:FindItem Traversal="Shallow">'
        f'<m:ItemShape><t:BaseShape>AllProperties</t:BaseShape></m:ItemShape>'
        f'<m:ParentFolderIds><t:DistinguishedFolderId Id="{folder}"/></m:ParentFolderIds>'
        f"</m:FindItem>"
    )
    st, out = soap_post(base_url, user, password, body, insecure)
    if st != 200:
        return []
    root = ET.fromstring(out)
    items: list[tuple[str, str]] = []
    for elem in root.iter(f"{{{NS_T}}}Message"):
        id_el = elem.find(f"{{{NS_T}}}ItemId")
        sub_el = elem.find(f"{{{NS_T}}}Subject")
        if id_el is not None and id_el.attrib.get("Id"):
            items.append((id_el.attrib["Id"], (sub_el.text or "") if sub_el is not None else ""))
    return items


def get_internet_msg_id(base_url: str, user: str, password: str, item_id: str, insecure: bool) -> str:
    body = (
        f"<m:GetItem>"
        f'<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>'
        f"<t:IncludeMimeContent>true</t:IncludeMimeContent>"
        f'<t:AdditionalProperties><t:ExtendedFieldURI PropertyTag="0x1035" PropertyType="String"/></t:AdditionalProperties>'
        f"</m:ItemShape>"
        f'<m:ItemIds><t:ItemId Id="{xml_escape(item_id)}"/></m:ItemIds>'
        f"</m:GetItem>"
    )
    st, out = soap_post(base_url, user, password, body, insecure)
    if st != 200:
        return ""
    root = ET.fromstring(out)
    val_el = root.find(f".//{{{NS_T}}}ExtendedProperty/{{{NS_T}}}Value")
    if val_el is not None and (val_el.text or "").strip():
        return val_el.text.strip()
    mime_el = root.find(f".//{{{NS_T}}}MimeContent")
    if mime_el is not None and mime_el.text:
        raw = base64.b64decode(mime_el.text).decode("utf-8", errors="replace")
        m = re.search(r"^Message-ID:\s*(.+)$", raw, re.I | re.M)
        if m:
            return m.group(1).strip()
    return ""


def delete_item(base_url: str, user: str, password: str, item_id: str, insecure: bool) -> None:
    body = (
        f'<m:DeleteItem DeleteType="HardDelete">'
        f'<m:ItemIds><t:ItemId Id="{xml_escape(item_id)}"/></m:ItemIds>'
        f"</m:DeleteItem>"
    )
    soap_post(base_url, user, password, body, insecure)


def update_is_read(base_url: str, user: str, password: str, item_id: str, is_read: bool, insecure: bool) -> None:
    flag = "true" if is_read else "false"
    body = (
        f'<m:UpdateItem ConflictResolution="AlwaysOverwrite" MessageDisposition="SaveOnly">'
        f"<m:ItemChanges><t:ItemChange>"
        f'<t:ItemId Id="{xml_escape(item_id)}"/>'
        f"<t:Updates><t:SetItemField>"
        f'<t:FieldURI FieldURI="message:IsRead"/>'
        f"<t:Message><t:IsRead>{flag}</t:IsRead></t:Message>"
        f"</t:SetItemField></t:Updates>"
        f"</t:ItemChange></m:ItemChanges></m:UpdateItem>"
    )
    soap_post(base_url, user, password, body, insecure)


def create_message(
    base_url: str,
    user: str,
    password: str,
    disp: str,
    subject: str,
    to_addr: str,
    item_class: str,
    target_id: str,
    insecure: bool,
) -> tuple[int, str]:
    ext = ""
    if target_id:
        ext = (
            '<t:ExtendedProperty><t:ExtendedFieldURI PropertyTag="0x1046" PropertyType="String"/>'
            f"<t:Value>{xml_escape(target_id)}</t:Value></t:ExtendedProperty>"
        )
    body = (
        f'<m:CreateItem MessageDisposition="{disp}">'
        f"<m:Items><t:Message>"
        f"<t:ItemClass>{xml_escape(item_class)}</t:ItemClass>"
        f"<t:Subject>{xml_escape(subject)}</t:Subject>"
        f'<t:Body BodyType="Text">recall e2e test</t:Body>'
        f"<t:ToRecipients><t:Mailbox><t:EmailAddress>{xml_escape(to_addr)}</t:EmailAddress></t:Mailbox></t:ToRecipients>"
        f"{ext}"
        f"</t:Message></m:Items></m:CreateItem>"
    )
    return soap_post(base_url, user, password, body, insecure)


def cleanup_by_marker(base_url: str, user: str, password: str, marker: str, insecure: bool) -> None:
    for folder in ("inbox", "sentitems", "drafts"):
        for item_id, subj in find_items(base_url, user, password, folder, insecure):
            if marker in subj:
                delete_item(base_url, user, password, item_id, insecure)


def main() -> int:
    parser = argparse.ArgumentParser(description="E2E test for EWS IPM.Outlook.Recall parity")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    marker = f"recall-e2e-{uuid.uuid4().hex[:8]}"
    try:
        st, out = create_message(
            args.base_url, args.user, args.password, "SendOnly",
            f"Recall: missing-{marker}", args.user, "IPM.Outlook.Recall", "", args.insecure,
        )
        record("missing_target_rejected", st == 200 and "ErrorInvalidPropertySet" in out, f"status={st}")

        subj_unread = f"orig-unread-{marker}"
        st, out = create_message(
            args.base_url, args.user, args.password, "SendAndSaveCopy",
            subj_unread, args.user, "IPM.Note", "", args.insecure,
        )
        record("send_unread_target", st == 200 and 'ResponseClass="Success"' in out, f"status={st}")
        inbox_matches = [i for i, s in find_items(args.base_url, args.user, args.password, "inbox", args.insecure) if subj_unread in s]
        target_item_id = inbox_matches[0] if inbox_matches else ""
        msg_id = get_internet_msg_id(args.base_url, args.user, args.password, target_item_id, args.insecure) if target_item_id else ""
        record("target_has_internet_msg_id", bool(msg_id), f"id={msg_id}")

        if msg_id:
            st, out = create_message(
                args.base_url, args.user, args.password, "SendAndSaveCopy",
                f"Recall: {subj_unread}", args.user, "IPM.Outlook.Recall", msg_id, args.insecure,
            )
            record("ews_createitem_recall_ok", st == 200 and 'ResponseClass="Success"' in out, f"status={st}")
            left = [s for _, s in find_items(args.base_url, args.user, args.password, "inbox", args.insecure) if subj_unread == s]
            record("unread_copy_removed_from_inbox", len(left) == 0, f"left={left}")
            sent_recall = [s for _, s in find_items(args.base_url, args.user, args.password, "sentitems", args.insecure) if f"Recall: {subj_unread}" in s]
            record("no_sent_copy_for_recall", len(sent_recall) == 0, f"sent={sent_recall}")
            reports = [s for _, s in find_items(args.base_url, args.user, args.password, "inbox", args.insecure) if f"Message Recall Report: {subj_unread}" in s]
            record("recall_report_delivered", len(reports) == 1, f"reports={reports}")

        subj_read = f"orig-read-{marker}"
        create_message(args.base_url, args.user, args.password, "SendOnly", subj_read, args.user, "IPM.Note", "", args.insecure)
        read_matches = [i for i, s in find_items(args.base_url, args.user, args.password, "inbox", args.insecure) if subj_read in s]
        if read_matches:
            update_is_read(args.base_url, args.user, args.password, read_matches[0], True, args.insecure)
            read_msg_id = get_internet_msg_id(args.base_url, args.user, args.password, read_matches[0], args.insecure)
            create_message(args.base_url, args.user, args.password, "SaveOnly", f"Recall: {subj_read}", args.user, "IPM.Outlook.Recall", read_msg_id, args.insecure)
            draft_matches = [i for i, s in find_items(args.base_url, args.user, args.password, "drafts", args.insecure) if f"Recall: {subj_read}" in s]
            if draft_matches:
                send_req = (
                    f'<m:SendItem SaveItemToFolder="true">'
                    f'<m:ItemIds><t:ItemId Id="{xml_escape(draft_matches[0])}"/></m:ItemIds>'
                    f"</m:SendItem>"
                )
                st, out = soap_post(args.base_url, args.user, args.password, send_req, args.insecure)
                record("ews_senditem_recall_ok", st == 200 and 'ResponseClass="Success"' in out, f"status={st}")
                still = [s for _, s in find_items(args.base_url, args.user, args.password, "inbox", args.insecure) if subj_read == s]
                record("read_copy_preserved", len(still) == 1, f"still={still}")
                drafts_left = [s for _, s in find_items(args.base_url, args.user, args.password, "drafts", args.insecure) if f"Recall: {subj_read}" in s]
                record("senditem_recall_draft_consumed", len(drafts_left) == 0, f"drafts={drafts_left}")
    finally:
        cleanup_by_marker(args.base_url, args.user, args.password, marker, args.insecure)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\nSUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) and RESULTS else 1


if __name__ == "__main__":
    sys.exit(main())
