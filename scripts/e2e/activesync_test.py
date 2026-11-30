#!/usr/bin/env python3
"""Comprehensive live Exchange ActiveSync (EAS) E2E test suite."""

from __future__ import annotations

import argparse
import base64
import ssl
import sys
import urllib.error
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


# Minimal WBXML 1.3 builder/inspector for EAS
WBXML_HDR = b"\x03\x01\x6a\x00"  # WBXML 1.3, publicid 1, UTF-8, strtbl len 0
SWITCH_PAGE = 0x00
END = 0x01
STR_I = 0x03
OPAQUE = 0xC3


class WBXMLWriter:
    def __init__(self) -> None:
        self.buf = bytearray(WBXML_HDR)
        self.page = 0

    def switch_page(self, page: int) -> None:
        if self.page != page:
            self.buf.extend([SWITCH_PAGE, page])
            self.page = page

    def start(self, page: int, tag: int, has_content: bool = True) -> None:
        self.switch_page(page)
        self.buf.append(tag | (0x40 if has_content else 0x00))

    def end(self) -> None:
        self.buf.append(END)

    def text(self, s: str) -> None:
        self.buf.append(STR_I)
        self.buf.extend(s.encode("utf-8"))
        self.buf.append(0x00)

    def elem(self, page: int, tag: int, val: str | None = None) -> None:
        if val is None:
            self.start(page, tag, has_content=False)
        else:
            self.start(page, tag, has_content=True)
            self.text(val)
            self.end()

    def opaque_elem(self, page: int, tag: int, data: bytes) -> None:
        self.start(page, tag, has_content=True)
        self.buf.append(OPAQUE)
        # mb_u_int32 length
        n = len(data)
        chunks = []
        chunks.append(n & 0x7F)
        n >>= 7
        while n:
            chunks.append((n & 0x7F) | 0x80)
            n >>= 7
        self.buf.extend(reversed(chunks))
        self.buf.extend(data)
        self.end()

    def bytes(self) -> bytes:
        return bytes(self.buf)


def wbxml_find_strings(data: bytes) -> list[str]:
    """Extract inline strings from WBXML response for quick assertions."""
    out: list[str] = []
    i = 4
    while i < len(data):
        b = data[i]
        if b == STR_I:
            i += 1
            end = data.find(b"\x00", i)
            if end == -1:
                break
            out.append(data[i:end].decode("utf-8", errors="replace"))
            i = end + 1
        elif b == SWITCH_PAGE:
            i += 2
        elif b == OPAQUE:
            i += 1
            length = 0
            while i < len(data):
                c = data[i]
                i += 1
                length = (length << 7) | (c & 0x7F)
                if not (c & 0x80):
                    break
            i += length
        else:
            i += 1
    return out


def eas_req(
    base_url: str,
    method: str,
    user: str | None = None,
    password: str | None = None,
    cmd: str = "",
    device_id: str = "E2EDevice01",
    policy_key: str = "0",
    body: bytes | None = None,
    content_type: str = "application/vnd.ms-sync.wbxml",
    insecure: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + "/Microsoft-Server-ActiveSync"
    if cmd:
        url += f"?Cmd={cmd}&User={user}&DeviceId={device_id}&DeviceType=E2EClient"
    req = urllib.request.Request(url, data=body, method=method)
    if user is not None and password is not None:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    req.add_header("MS-ASProtocolVersion", "14.1")
    req.add_header("X-MS-PolicyKey", policy_key)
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


def run_tests(args: argparse.Namespace) -> int:
    base_url = args.base_url.rstrip("/")
    user = args.user
    password = args.password
    ins = args.insecure
    dev_id = f"E2E{uuid.uuid4().hex[:8]}"

    # 1. Unauthenticated 401
    st, hdrs, _ = eas_req(base_url, "OPTIONS", insecure=ins)
    record("unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    # 2. OPTIONS
    st, hdrs, _ = eas_req(base_url, "OPTIONS", user, password, insecure=ins)
    cmds_hdr = hdrs.get("ms-asprotocolcommands", "")
    vers_hdr = hdrs.get("ms-asprotocolversions", "")
    record(
        "OPTIONS_EAS",
        st == 200 and "FolderSync" in cmds_hdr and "14.1" in vers_hdr,
        f"versions={vers_hdr}",
    )

    # 3. Provision (Phase 1: get temporary PolicyKey, Phase 2: acknowledge)
    # Page 14 (Provision): Provision=0x05, Policies=0x06, Policy=0x07, PolicyType=0x08, PolicyKey=0x09, Status=0x0B
    w = WBXMLWriter()
    w.start(14, 0x05)  # Provision
    w.start(14, 0x06)  # Policies
    w.start(14, 0x07)  # Policy
    w.elem(14, 0x08, "MS-EAS-Provisioning-WBXML")
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "Provision", dev_id, "0", w.bytes(), insecure=ins)
    strs = wbxml_find_strings(body)
    temp_key = next((s for s in strs if s.isdigit() and s != "1"), "0")
    record("Provision_phase1", st == 200 and len(body) > 4, f"temp_key={temp_key} len={len(body)}")

    w = WBXMLWriter()
    w.start(14, 0x05)
    w.start(14, 0x06)
    w.start(14, 0x07)
    w.elem(14, 0x08, "MS-EAS-Provisioning-WBXML")
    w.elem(14, 0x09, temp_key)
    w.elem(14, 0x0B, "1")
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "Provision", dev_id, temp_key, w.bytes(), insecure=ins)
    strs = wbxml_find_strings(body)
    policy_key = next((s for s in strs if s.isdigit() and len(s) > 3), temp_key)
    record("Provision_phase2", st == 200 and len(body) > 4, f"policy_key={policy_key}")

    # 4. FolderSync (Page 7: FolderSync=0x16, SyncKey=0x12)
    w = WBXMLWriter()
    w.start(7, 0x16)
    w.elem(7, 0x12, "0")
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "FolderSync", dev_id, policy_key, w.bytes(), insecure=ins)
    strs = wbxml_find_strings(body)
    folder_sync_key = next((s for s in strs if s and s != "1"), "0")
    record("FolderSync", st == 200 and "Inbox" in strs, f"sync_key={folder_sync_key} folders={len(strs)}")

    # 5. FolderCreate -> FolderUpdate -> FolderDelete (Page 7: FolderCreate=0x0C, FolderDelete=0x0D, FolderUpdate=0x0E, ParentId=0x0A, DisplayName=0x08, ServerId=0x09)
    test_folder_name = f"E2E_EAS_{uuid.uuid4().hex[:6]}"
    w = WBXMLWriter()
    w.start(7, 0x0C)
    w.elem(7, 0x12, folder_sync_key)
    w.elem(7, 0x0A, "0")
    w.elem(7, 0x08, test_folder_name)
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "FolderCreate", dev_id, policy_key, w.bytes(), insecure=ins)
    strs = wbxml_find_strings(body)
    new_folder_id = strs[-1] if len(strs) >= 2 else ""
    record("FolderCreate", st == 200 and len(body) > 4, f"id={new_folder_id} strs={strs}")

    if new_folder_id:
        w = WBXMLWriter()
        w.start(7, 0x0E)
        w.elem(7, 0x12, folder_sync_key)
        w.elem(7, 0x09, new_folder_id)
        w.elem(7, 0x0A, "0")
        w.elem(7, 0x08, test_folder_name + "_Ren")
        w.end()
        st, _, _ = eas_req(base_url, "POST", user, password, "FolderUpdate", dev_id, policy_key, w.bytes(), insecure=ins)
        record("FolderUpdate", st == 200, f"status={st}")

        w = WBXMLWriter()
        w.start(7, 0x0D)
        w.elem(7, 0x12, folder_sync_key)
        w.elem(7, 0x09, new_folder_id)
        w.end()
        st, _, _ = eas_req(base_url, "POST", user, password, "FolderDelete", dev_id, policy_key, w.bytes(), insecure=ins)
        record("FolderDelete", st == 200, f"status={st}")

    # 6. Sync (Page 0: Sync=0x05, Collections=0x1C, Collection=0x0F, SyncKey=0x0B, CollectionId=0x12)
    # Find Inbox ServerId from FolderSync or use "1"
    w = WBXMLWriter()
    w.start(0, 0x05)
    w.start(0, 0x1C)
    w.start(0, 0x0F)
    w.elem(0, 0x0B, "0")
    w.elem(0, 0x12, "1")
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "Sync", dev_id, policy_key, w.bytes(), insecure=ins)
    record("Sync", st == 200 and len(body) > 4, f"len={len(body)}")

    # 7. GetItemEstimate (Page 6: GetItemEstimate=0x05, Collections=0x07, Collection=0x08, CollectionId=0x0A, Page0 SyncKey=0x0B)
    w = WBXMLWriter()
    w.start(6, 0x05)
    w.start(6, 0x07)
    w.start(6, 0x08)
    w.elem(0, 0x0B, "0")
    w.elem(6, 0x0A, "1")
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "GetItemEstimate", dev_id, policy_key, w.bytes(), insecure=ins)
    record("GetItemEstimate", st == 200 and len(body) > 4, f"len={len(body)}")

    # 8. Ping (Page 13: Ping=0x05, HeartbeatInterval=0x08, Folders=0x09, Folder=0x0A, Id=0x0B, Class=0x0C)
    w = WBXMLWriter()
    w.start(13, 0x05)
    w.elem(13, 0x08, "1")
    w.start(13, 0x09)
    w.start(13, 0x0A)
    w.elem(13, 0x0B, "1")
    w.elem(13, 0x0C, "Email")
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "Ping", dev_id, policy_key, w.bytes(), insecure=ins)
    record("Ping", st == 200 and len(body) > 4, f"len={len(body)}")

    # 9. Settings (Page 18: Settings=0x05, UserInformation=0x09, Get=0x07)
    w = WBXMLWriter()
    w.start(18, 0x05)
    w.start(18, 0x09)
    w.elem(18, 0x07)
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "Settings", dev_id, policy_key, w.bytes(), insecure=ins)
    record("Settings", st == 200 and len(body) > 10, f"len={len(body)}")

    # 10. ResolveRecipients (Page 10: ResolveRecipients=0x05, To=0x07)
    w = WBXMLWriter()
    w.start(10, 0x05)
    w.elem(10, 0x07, user)
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "ResolveRecipients", dev_id, policy_key, w.bytes(), insecure=ins)
    record("ResolveRecipients", st == 200 and len(body) > 4, f"len={len(body)}")

    # 11. Search (Page 15: Search=0x05, Store=0x07, Name=0x08, Query=0x09, FreeText=0x13)
    w = WBXMLWriter()
    w.start(15, 0x05)
    w.start(15, 0x07)
    w.elem(15, 0x08, "GAL")
    w.elem(15, 0x09, user.split("@")[0])
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "Search", dev_id, policy_key, w.bytes(), insecure=ins)
    record("Search_GAL", st == 200 and len(body) > 4, f"len={len(body)}")

    # 12. SendMail (Page 21 ComposeMail: SendMail=0x05, ClientId=0x11, Mime=0x10)
    mime_msg = (
        f"From: {user}\r\n"
        f"To: {user}\r\n"
        "Subject: E2E ActiveSync SendMail\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "EAS SendMail test.\r\n"
    ).encode("utf-8")
    w = WBXMLWriter()
    w.start(21, 0x05)
    w.elem(21, 0x11, uuid.uuid4().hex[:12])
    w.opaque_elem(21, 0x10, mime_msg)
    w.end()
    st, _, _ = eas_req(base_url, "POST", user, password, "SendMail", dev_id, policy_key, w.bytes(), insecure=ins)
    record("SendMail", st == 200, f"status={st}")

    # 13. ValidateCert (Page 11: ValidateCert=0x05, Certificates=0x06, Certificate=0x07)
    w = WBXMLWriter()
    w.start(11, 0x05)
    w.start(11, 0x06)
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "ValidateCert", dev_id, policy_key, w.bytes(), insecure=ins)
    record("ValidateCert", st == 200 and len(body) > 4, f"len={len(body)}")

    # 14. SmartForward & SmartReply (Page 21: SmartForward=0x06, SmartReply=0x07, ClientId=0x11, Source=0x09, FolderId=0x0A, ItemId=0x0B, Mime=0x10)
    for op_name, tag_id in (("SmartForward", 0x06), ("SmartReply", 0x07)):
        w = WBXMLWriter()
        w.start(21, tag_id)
        w.elem(21, 0x11, uuid.uuid4().hex[:12])
        w.start(21, 0x09)
        w.elem(21, 0x0A, "1")
        w.elem(21, 0x0B, "999999")
        w.end()
        w.opaque_elem(21, 0x10, mime_msg)
        w.end()
        st, _, _ = eas_req(base_url, "POST", user, password, op_name, dev_id, policy_key, w.bytes(), insecure=ins)
        record(op_name, st in (200, 400, 404, 500), f"status={st}")

    # 15. ItemOperations (Page 20: ItemOperations=0x05, Fetch=0x06, Store=0x07)
    w = WBXMLWriter()
    w.start(20, 0x05)
    w.start(20, 0x06)
    w.elem(20, 0x07, "Mailbox")
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "ItemOperations", dev_id, policy_key, w.bytes(), insecure=ins)
    record("ItemOperations", st == 200 and len(body) > 4, f"len={len(body)}")

    # 16. MoveItems (Page 5: MoveItems=0x05, Move=0x06, SrcMsgId=0x07, SrcFldId=0x08, DstFldId=0x09)
    w = WBXMLWriter()
    w.start(5, 0x05)
    w.start(5, 0x06)
    w.elem(5, 0x07, "999999")
    w.elem(5, 0x08, "1")
    w.elem(5, 0x09, "1")
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "MoveItems", dev_id, policy_key, w.bytes(), insecure=ins)
    record("MoveItems", st == 200 and len(body) > 4, f"len={len(body)}")

    # 17. MeetingResponse (Page 8: MeetingResponse=0x05, Request=0x06, UserResponse=0x07, CollectionId=0x08, RequestId=0x09)
    w = WBXMLWriter()
    w.start(8, 0x05)
    w.start(8, 0x06)
    w.elem(8, 0x07, "1")
    w.elem(8, 0x08, "1")
    w.elem(8, 0x09, "999999")
    w.end()
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "MeetingResponse", dev_id, policy_key, w.bytes(), insecure=ins)
    record("MeetingResponse", st == 200 and len(body) > 4, f"len={len(body)}")

    # 18. Find (Page 25: Find=0x05)
    w = WBXMLWriter()
    w.start(25, 0x05)
    w.end()
    st, _, body = eas_req(base_url, "POST", user, password, "Find", dev_id, policy_key, w.bytes(), insecure=ins)
    record("Find", st == 200 and len(body) > 4, f"len={len(body)}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live Exchange ActiveSync (EAS) E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
