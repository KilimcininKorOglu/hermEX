#!/usr/bin/env python3
"""Comprehensive live Exchange ActiveSync (EAS) E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []

WBXML_HDR = b"\x03\x01\x6a\x00"  # WBXML 1.3, publicid 1, UTF-8, strtbl len 0
SWITCH_PAGE = 0x00
END = 0x01
STR_I = 0x03
OPAQUE = 0xC3


@dataclass(frozen=True)
class EASConfig:
    base_url: str
    user: str
    password: str
    device_id: str
    insecure: bool


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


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
        n = len(data)
        chunks = [n & 0x7F]
        n >>= 7
        while n:
            chunks.append((n & 0x7F) | 0x80)
            n >>= 7
        self.buf.extend(reversed(chunks))
        self.buf.extend(data)
        self.end()

    def bytes(self) -> bytes:
        return bytes(self.buf)


def skip_mb_uint(data: bytes, idx: int) -> int:
    length = 0
    while idx < len(data):
        c = data[idx]
        idx += 1
        length = (length << 7) | (c & 0x7F)
        if not (c & 0x80):
            break
    return idx + length


def wbxml_find_strings(data: bytes) -> list[str]:
    """Extract inline strings from WBXML response for assertions."""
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
            i = skip_mb_uint(data, i + 1)
        else:
            i += 1
    return out


def _read_inline_str(data: bytes, idx: int) -> tuple[str, int]:
    end = data.find(b"\x00", idx)
    if end == -1:
        return "", len(data)
    return data[idx:end].decode("utf-8", errors="replace"), end + 1


def wbxml_tokens(data: bytes) -> list[tuple[int, int, str]]:
    """Return flat list of (page, tag, text) pairs for simple WBXML tag inspection."""
    tokens: list[tuple[int, int, str]] = []
    page = 0
    stack: list[tuple[int, int]] = []
    i = 4
    while i < len(data):
        b = data[i]
        if b == SWITCH_PAGE and i + 1 < len(data):
            page = data[i + 1]
            i += 2
        elif b == END:
            if stack:
                stack.pop()
            i += 1
        elif b == STR_I:
            val, i = _read_inline_str(data, i + 1)
            if stack:
                tokens.append((stack[-1][0], stack[-1][1], val))
        elif b == OPAQUE:
            i = skip_mb_uint(data, i + 1)
        else:
            if b & 0x40:
                stack.append((page, b & 0x3F))
            i += 1
    return tokens


def first_tag_value(tokens: list[tuple[int, int, str]], page: int, tag: int) -> str:
    for p, t, val in tokens:
        if p == page and t == tag:
            return val
    return ""


def _read_opaque(data: bytes, idx: int) -> tuple[bytes, int]:
    length = 0
    while idx < len(data):
        c = data[idx]
        idx += 1
        length = (length << 7) | (c & 0x7F)
        if not (c & 0x80):
            break
    return data[idx : idx + length], idx + length


def wbxml_tokens_raw(data: bytes) -> list[tuple[int, int, str | bytes]]:
    """Return flat list of (page, tag, value) pairs including OPAQUE payloads."""
    tokens: list[tuple[int, int, str | bytes]] = []
    page = 0
    stack: list[tuple[int, int]] = []
    i = 4
    while i < len(data):
        b = data[i]
        if b == SWITCH_PAGE and i + 1 < len(data):
            page = data[i + 1]
            i += 2
        elif b == END:
            if stack:
                stack.pop()
            i += 1
        elif b == STR_I:
            val, i = _read_inline_str(data, i + 1)
            if stack:
                tokens.append((stack[-1][0], stack[-1][1], val))
        elif b == OPAQUE:
            raw, i = _read_opaque(data, i + 1)
            if stack:
                tokens.append((stack[-1][0], stack[-1][1], raw))
        else:
            if b & 0x40:
                stack.append((page, b & 0x3F))
            i += 1
    return tokens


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
    extra_params: dict[str, str] | None = None,
    proto: str = "14.1",
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + "/Microsoft-Server-ActiveSync"
    if cmd:
        url += f"?Cmd={cmd}&User={urllib.parse.quote(user or '')}&DeviceId={device_id}&DeviceType=E2EClient"
        for k, v in (extra_params or {}).items():
            url += f"&{k}={urllib.parse.quote(v)}"
    req = urllib.request.Request(url, data=body, method=method)
    if user is not None and password is not None:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    req.add_header("MS-ASProtocolVersion", proto)
    req.add_header("X-MS-PolicyKey", policy_key)
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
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


def test_auth_and_options(cfg: EASConfig) -> None:
    st, hdrs, _ = eas_req(cfg.base_url, "OPTIONS", insecure=cfg.insecure)
    record("unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    st, hdrs, _ = eas_req(cfg.base_url, "OPTIONS", cfg.user, cfg.password, insecure=cfg.insecure)
    cmds_hdr = hdrs.get("ms-asprotocolcommands", "")
    vers_hdr = hdrs.get("ms-asprotocolversions", "")
    record(
        "OPTIONS_EAS",
        st == 200 and "FolderSync" in cmds_hdr and "Find" in cmds_hdr and "14.1" in vers_hdr and "16.0" in vers_hdr and "16.1" in vers_hdr,
        f"versions={vers_hdr}",
    )


def test_provision(cfg: EASConfig) -> str:
    w = WBXMLWriter()
    w.start(14, 0x05)
    w.start(14, 0x06)
    w.start(14, 0x07)
    w.elem(14, 0x08, "MS-EAS-Provisioning-WBXML")
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Provision", cfg.device_id, "0", w.bytes(), insecure=cfg.insecure)
    tokens = wbxml_tokens(body)
    temp_key = first_tag_value(tokens, 14, 0x09)
    record("Provision_phase1", st == 200 and bool(temp_key), f"temp_key={temp_key}")

    w = WBXMLWriter()
    w.start(14, 0x05)
    w.start(14, 0x06)
    w.start(14, 0x07)
    w.elem(14, 0x08, "MS-EAS-Provisioning-WBXML")
    w.elem(14, 0x09, temp_key or "0")
    w.elem(14, 0x0B, "1")
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Provision", cfg.device_id, temp_key or "0", w.bytes(), insecure=cfg.insecure)
    tokens = wbxml_tokens(body)
    policy_key = first_tag_value(tokens, 14, 0x09) or temp_key
    record("Provision_phase2", st == 200 and bool(policy_key), f"policy_key={policy_key}")
    return policy_key


def find_folder_id_by_type(tokens: list[tuple[int, int, str]], want_type: str, fallback: str = "") -> str:
    cur_server_id = ""
    for p, t, val in tokens:
        if p == 7 and t == 0x08:
            cur_server_id = val
        elif p == 7 and t == 0x0A and val == want_type and cur_server_id:
            return cur_server_id
    return fallback


def find_inbox_id(tokens: list[tuple[int, int, str]]) -> str:
    return find_folder_id_by_type(tokens, "2", "1")


def test_folder_lifecycle(cfg: EASConfig, policy_key: str) -> dict[str, str]:
    w = WBXMLWriter()
    w.start(7, 0x16)
    w.elem(7, 0x12, "0")
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "FolderSync", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    tokens = wbxml_tokens(body)
    strs = wbxml_find_strings(body)
    folder_sync_key = first_tag_value(tokens, 7, 0x12)
    inbox_id = find_inbox_id(tokens)
    drafts_id = find_folder_id_by_type(tokens, "3", "")
    tasks_id = find_folder_id_by_type(tokens, "7", "")
    record("FolderSync", st == 200 and "Inbox" in strs and bool(folder_sync_key), f"sync_key={folder_sync_key} inbox={inbox_id} drafts={drafts_id}")

    test_folder_name = f"E2E_EAS_{uuid.uuid4().hex[:6]}"
    w = WBXMLWriter()
    w.start(7, 0x13)
    w.elem(7, 0x12, folder_sync_key)
    w.elem(7, 0x09, "0")
    w.elem(7, 0x07, test_folder_name)
    w.elem(7, 0x0A, "12")
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "FolderCreate", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    tokens = wbxml_tokens(body)
    fc_status = first_tag_value(tokens, 7, 0x0C)
    new_sync_key = first_tag_value(tokens, 7, 0x12)
    new_folder_id = first_tag_value(tokens, 7, 0x08)
    record("FolderCreate", st == 200 and fc_status == "1" and bool(new_folder_id), f"status={fc_status} id={new_folder_id}")

    if new_folder_id:
        upd_key = test_folder_update(cfg, policy_key, new_sync_key or folder_sync_key, new_folder_id, test_folder_name)
        test_folder_delete(cfg, policy_key, upd_key, new_folder_id)
    return {"inbox": inbox_id, "drafts": drafts_id, "tasks": tasks_id}


def test_folder_update(cfg: EASConfig, policy_key: str, sync_key: str, folder_id: str, name: str) -> str:
    w = WBXMLWriter()
    w.start(7, 0x15)
    w.elem(7, 0x12, sync_key)
    w.elem(7, 0x08, folder_id)
    w.elem(7, 0x09, "0")
    w.elem(7, 0x07, f"{name}_Ren")
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "FolderUpdate", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    tokens = wbxml_tokens(body)
    status = first_tag_value(tokens, 7, 0x0C)
    next_key = first_tag_value(tokens, 7, 0x12) or sync_key
    record("FolderUpdate", st == 200 and status == "1", f"wbxml_status={status}")
    return next_key


def test_folder_delete(cfg: EASConfig, policy_key: str, sync_key: str, folder_id: str) -> None:
    w = WBXMLWriter()
    w.start(7, 0x14)
    w.elem(7, 0x12, sync_key)
    w.elem(7, 0x08, folder_id)
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "FolderDelete", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    tokens = wbxml_tokens(body)
    status = first_tag_value(tokens, 7, 0x0C)
    record("FolderDelete", st == 200 and status == "1", f"wbxml_status={status}")


def build_sync_req(inbox_id: str, sync_key: str) -> bytes:
    w = WBXMLWriter()
    w.start(0, 0x05)
    w.start(0, 0x1C)
    w.start(0, 0x0F)
    w.elem(0, 0x0B, sync_key)
    w.elem(0, 0x12, inbox_id)
    w.end()
    w.end()
    w.end()
    return w.bytes()


def test_sync_and_ping(cfg: EASConfig, policy_key: str, inbox_id: str) -> None:
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Sync", cfg.device_id, policy_key, build_sync_req(inbox_id, "0"), insecure=cfg.insecure)
    tokens = wbxml_tokens(body)
    sync_key = first_tag_value(tokens, 0, 0x0B)
    sync_status = first_tag_value(tokens, 0, 0x0E)
    record("Sync_initial", st == 200 and sync_status == "1" and bool(sync_key), f"sync_key={sync_key}")

    if sync_key:
        st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Sync", cfg.device_id, policy_key, build_sync_req(inbox_id, sync_key), insecure=cfg.insecure)
        tokens2 = wbxml_tokens(body)
        status2 = first_tag_value(tokens2, 0, 0x0E)
        record("Sync_incremental", st == 200 and status2 == "1", f"wbxml_status={status2}")

    w = WBXMLWriter()
    w.start(6, 0x05)
    w.start(6, 0x07)
    w.start(6, 0x08)
    w.elem(0, 0x0B, sync_key or "0")
    w.elem(6, 0x0A, inbox_id)
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "GetItemEstimate", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    record("GetItemEstimate", st == 200 and len(body) > 4, f"len={len(body)}")

    w = WBXMLWriter()
    w.start(13, 0x05)
    w.elem(13, 0x08, "1")
    w.start(13, 0x09)
    w.start(13, 0x0A)
    w.elem(13, 0x0B, inbox_id)
    w.elem(13, 0x0C, "Email")
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Ping", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    record("Ping", st == 200 and len(body) > 4, f"len={len(body)}")


def test_directory_and_settings(cfg: EASConfig, policy_key: str) -> None:
    w = WBXMLWriter()
    w.start(18, 0x05)
    w.start(18, 0x09)
    w.elem(18, 0x07)
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Settings", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    record("Settings", st == 200 and len(body) > 10, f"len={len(body)}")

    w = WBXMLWriter()
    w.start(10, 0x05)
    w.elem(10, 0x07, cfg.user)
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "ResolveRecipients", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    record("ResolveRecipients", st == 200 and len(body) > 4, f"len={len(body)}")

    w = WBXMLWriter()
    w.start(15, 0x05)
    w.start(15, 0x07)
    w.elem(15, 0x08, "GAL")
    w.elem(15, 0x09, cfg.user.split("@")[0])
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Search", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    search_strs = wbxml_find_strings(body)
    record("Search_GAL", st == 200 and len(body) > 4 and cfg.user in search_strs, f"len={len(body)}")

    w = WBXMLWriter()
    w.start(11, 0x05)
    w.start(11, 0x06)
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "ValidateCert", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    record("ValidateCert", st == 200 and len(body) > 4, f"len={len(body)}")

    w = WBXMLWriter()
    w.start(25, 0x05)
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Find", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    record("Find", st == 200 and len(body) > 4, f"len={len(body)}")

    w = WBXMLWriter()
    w.start(25, 0x05)
    w.elem(25, 0x06, "1")
    w.start(25, 0x07)
    w.start(25, 0x19)
    w.elem(25, 0x09, cfg.user.split("@")[0])
    w.end()
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Find", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    gal_status = first_tag_value(wbxml_tokens(body), 25, 0x0A)
    gal_strs = wbxml_find_strings(body)
    record("Find_GAL", st == 200 and gal_status == "1" and cfg.user in gal_strs, f"status={gal_status}")


def test_compose_and_items(cfg: EASConfig, policy_key: str, inbox_id: str, skip_send: bool) -> None:
    mime_msg = (
        f"From: {cfg.user}\r\n"
        f"To: {cfg.user}\r\n"
        f"Subject: E2E ActiveSync {uuid.uuid4().hex[:8]}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "EAS SendMail test.\r\n"
    ).encode("utf-8")

    if not skip_send:
        w = WBXMLWriter()
        w.start(21, 0x05)
        w.elem(21, 0x11, uuid.uuid4().hex[:12])
        w.opaque_elem(21, 0x10, mime_msg)
        w.end()
        st, _, _ = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "SendMail", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
        record("SendMail", st == 200, f"status={st}")

    for op_name, tag_id in (("SmartForward", 0x06), ("SmartReply", 0x07)):
        w = WBXMLWriter()
        w.start(21, tag_id)
        w.elem(21, 0x11, uuid.uuid4().hex[:12])
        w.start(21, 0x09)
        w.elem(21, 0x0A, inbox_id)
        w.elem(21, 0x0B, "999999")
        w.end()
        w.opaque_elem(21, 0x10, mime_msg)
        w.end()
        st, _, _ = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, op_name, cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
        record(f"{op_name}_missing_item", st in (200, 400, 404), f"status={st}")

    w = WBXMLWriter()
    w.start(20, 0x05)
    w.start(20, 0x06)
    w.elem(20, 0x07, "Mailbox")
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "ItemOperations", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    record("ItemOperations", st == 200 and len(body) > 4, f"len={len(body)}")

    w = WBXMLWriter()
    w.start(5, 0x05)
    w.start(5, 0x06)
    w.elem(5, 0x07, "999999")
    w.elem(5, 0x08, inbox_id)
    w.elem(5, 0x09, inbox_id)
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "MoveItems", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    record("MoveItems_missing_item", st == 200 and len(body) > 4, f"len={len(body)}")

    w = WBXMLWriter()
    w.start(8, 0x05)
    w.start(8, 0x06)
    w.elem(8, 0x07, "1")
    w.elem(8, 0x08, inbox_id)
    w.elem(8, 0x09, "999999")
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "MeetingResponse", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    record("MeetingResponse_missing_item", st == 200 and len(body) > 4, f"len={len(body)}")

    st_miss, _, _ = eas_req(
        cfg.base_url,
        "POST",
        cfg.user,
        cfg.password,
        "GetAttachment",
        cfg.device_id,
        policy_key,
        b"",
        insecure=cfg.insecure,
        extra_params={"AttachmentName": "nonexistent:0:0"},
    )
    record("GetAttachment_missing", st_miss == 500, f"status={st_miss}")

    if not skip_send:
        run_attachment_and_move_checks(cfg, policy_key, inbox_id)


def extract_synced_item_meta(tokens: list[tuple[int, int, str | bytes]], subj: str) -> tuple[str, bytes]:
    cur_subj, cur_ref, cur_conv = "", "", b""
    for p, t, v in tokens:
        if p == 0 and t == 0x0D and isinstance(v, str):
            if cur_subj == subj:
                return cur_ref, cur_conv
            cur_subj, cur_ref, cur_conv = "", "", b""
        elif p == 2 and t == 0x14 and isinstance(v, str):
            cur_subj = v
        elif p == 17 and t == 0x11 and isinstance(v, str):
            cur_ref = v
        elif p == 22 and t == 0x09 and isinstance(v, bytes):
            cur_conv = v
    if cur_subj == subj:
        return cur_ref, cur_conv
    return "", b""


def sync_inbox_for_item(cfg: EASConfig, policy_key: str, inbox_id: str, subj: str) -> tuple[str, bytes]:
    _, _, body0 = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Sync", cfg.device_id, policy_key, build_sync_req(inbox_id, "0"), insecure=cfg.insecure)
    sk0 = first_tag_value(wbxml_tokens(body0), 0, 0x0B)
    for _ in range(10):
        cur_sk = sk0
        for _ in range(10):
            w = WBXMLWriter()
            w.start(0, 0x05)
            w.start(0, 0x1C)
            w.start(0, 0x0F)
            w.elem(0, 0x0B, cur_sk)
            w.elem(0, 0x12, inbox_id)
            w.elem(0, 0x15, "512")
            w.end()
            w.end()
            w.end()
            _, _, sb = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Sync", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
            toks = wbxml_tokens_raw(sb)
            ref, conv = extract_synced_item_meta(toks, subj)
            if ref and conv:
                return ref, conv
            next_sk = first_tag_value(wbxml_tokens(sb), 0, 0x0B)
            has_more = any(p == 0 and t == 0x14 for p, t, _ in toks)
            if not has_more or not next_sk:
                break
            cur_sk = next_sk
        time.sleep(0.5)
    return "", b""


def create_temp_move_folder(cfg: EASConfig, policy_key: str) -> tuple[str, str]:
    w = WBXMLWriter()
    w.start(7, 0x16)
    w.elem(7, 0x12, "0")
    w.end()
    _, _, fsb = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "FolderSync", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    fs_key = first_tag_value(wbxml_tokens(fsb), 7, 0x12)
    w = WBXMLWriter()
    w.start(7, 0x13)
    w.elem(7, 0x12, fs_key)
    w.elem(7, 0x09, "0")
    w.elem(7, 0x07, f"E2E_Move_{uuid.uuid4().hex[:6]}")
    w.elem(7, 0x0A, "12")
    w.end()
    _, _, fcb = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "FolderCreate", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    toks = wbxml_tokens(fcb)
    return first_tag_value(toks, 7, 0x12), first_tag_value(toks, 7, 0x08)


def run_attachment_and_move_checks(cfg: EASConfig, policy_key: str, inbox_id: str) -> None:
    payload = b"hermex-e2e-attachment-bytes"
    subj = f"E2E AttMove {uuid.uuid4().hex[:8]}"
    msg = EmailMessage()
    msg["From"] = cfg.user
    msg["To"] = cfg.user
    msg["Subject"] = subj
    msg.set_content("EAS GetAttachment + ItemOperations Move E2E.\r\n")
    msg.add_attachment(payload, maintype="application", subtype="octet-stream", filename="e2e.bin")

    w = WBXMLWriter()
    w.start(21, 0x05)
    w.elem(21, 0x11, uuid.uuid4().hex[:12])
    w.opaque_elem(21, 0x10, msg.as_bytes(policy=policy.SMTP))
    w.end()
    st_send, _, _ = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "SendMail", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure)
    if st_send != 200:
        record("GetAttachment", False, f"send status={st_send}")
        record("ItemOperations_Move", False, "skipped")
        return

    ref, conv = sync_inbox_for_item(cfg, policy_key, inbox_id, subj)
    if not ref or not conv:
        record("GetAttachment", False, "attachment ref not found in Sync")
        record("ItemOperations_Move", False, "conversation id not found in Sync")
        return

    st_att, _, att_bytes = eas_req(
        cfg.base_url,
        "POST",
        cfg.user,
        cfg.password,
        "GetAttachment",
        cfg.device_id,
        policy_key,
        b"",
        insecure=cfg.insecure,
        extra_params={"AttachmentName": ref},
    )
    record("GetAttachment", st_att == 200 and att_bytes == payload, f"status={st_att} bytes={len(att_bytes)}")

    fs_key, dst_id = create_temp_move_folder(cfg, policy_key)
    try:
        wm = WBXMLWriter()
        wm.start(20, 0x05)
        wm.start(20, 0x16)
        wm.opaque_elem(20, 0x18, conv)
        wm.elem(20, 0x17, dst_id)
        wm.start(20, 0x08)
        wm.elem(20, 0x19)
        wm.end()
        wm.end()
        wm.end()
        st_mv, _, mv_body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "ItemOperations", cfg.device_id, policy_key, wm.bytes(), insecure=cfg.insecure)
        statuses = [v for p, t, v in wbxml_tokens(mv_body) if p == 20 and t == 0x0D]
        record("ItemOperations_Move", st_mv == 200 and statuses == ["1", "1"], f"statuses={statuses}")
    finally:
        if fs_key and dst_id:
            wd = WBXMLWriter()
            wd.start(7, 0x14)
            wd.elem(7, 0x12, fs_key)
            wd.elem(7, 0x08, dst_id)
            wd.end()
            eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "FolderDelete", cfg.device_id, policy_key, wd.bytes(), insecure=cfg.insecure)


def eas_post_sync_16(cfg: EASConfig, policy_key: str, w: WBXMLWriter, proto: str = "16.1") -> tuple[int, list[tuple[int, int, str]], list[tuple[int, int, str | bytes]]]:
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Sync", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure, proto=proto)
    return st, wbxml_tokens(body), wbxml_tokens_raw(body)


def test_eas16_filtertype_and_replay(cfg: EASConfig, policy_key: str, inbox_id: str) -> None:
    st0, toks0, _ = eas_post_sync_16(cfg, policy_key, WBXMLWriter_sync_prime(inbox_id))
    sk0 = first_tag_value(toks0, 0, 0x0B)
    w_bad = WBXMLWriter()
    w_bad.start(0, 0x05)
    w_bad.start(0, 0x1C)
    w_bad.start(0, 0x0F)
    w_bad.elem(0, 0x0B, sk0 or "1")
    w_bad.elem(0, 0x12, inbox_id)
    w_bad.start(0, 0x17)
    w_bad.elem(0, 0x18, "8")
    w_bad.end()
    w_bad.end()
    w_bad.end()
    w_bad.end()
    st, toks, _ = eas_post_sync_16(cfg, policy_key, w_bad)
    ft_statuses = [v for p, t, v in toks if p == 0 and t == 0x0E]
    record("EAS16_FilterType8_Email_Status4", st == 200 and "4" in ft_statuses, f"statuses={ft_statuses}")

    w_gie = WBXMLWriter()
    w_gie.start(6, 0x05)
    w_gie.start(6, 0x07)
    w_gie.start(6, 0x08)
    w_gie.elem(0, 0x0B, sk0 or "1")
    w_gie.elem(6, 0x0A, inbox_id)
    w_gie.start(0, 0x17)
    w_gie.elem(0, 0x18, "8")
    w_gie.end()
    w_gie.end()
    w_gie.end()
    w_gie.end()
    st_gie, _, b_gie = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "GetItemEstimate", cfg.device_id, policy_key, w_gie.bytes(), insecure=cfg.insecure, proto="16.1")
    gie_st = first_tag_value(wbxml_tokens(b_gie), 6, 0x0E)
    record("EAS16_GIE_FilterType8_Status110", st_gie == 200 and gie_st == "110", f"status={gie_st}")

    w_win = WBXMLWriter()
    w_win.start(0, 0x05)
    w_win.start(0, 0x1C)
    w_win.start(0, 0x0F)
    w_win.elem(0, 0x0B, sk0)
    w_win.elem(0, 0x12, inbox_id)
    w_win.elem(0, 0x15, "5")
    w_win.start(0, 0x17)
    w_win.elem(0, 0x18, "3")
    w_win.end()
    w_win.end()
    w_win.end()
    w_win.end()
    st1, toks1, _ = eas_post_sync_16(cfg, policy_key, w_win)
    sk1 = first_tag_value(toks1, 0, 0x0B)
    st2, toks2, _ = eas_post_sync_16(cfg, policy_key, w_win)
    sk2 = first_tag_value(toks2, 0, 0x0B)
    record("EAS16_SyncKey_ReplayRecovery", st0 == 200 and st1 == 200 and st2 == 200 and bool(sk1) and sk1 == sk2 and first_tag_value(toks2, 0, 0x0E) == "1", f"sk1={sk1} sk2={sk2}")


def WBXMLWriter_sync_prime(folder_id: str) -> WBXMLWriter:
    w = WBXMLWriter()
    w.start(0, 0x05)
    w.start(0, 0x1C)
    w.start(0, 0x0F)
    w.elem(0, 0x0B, "0")
    w.elem(0, 0x12, folder_id)
    w.end()
    w.end()
    w.end()
    return w


def test_eas16_drafts_flags_and_search(cfg: EASConfig, policy_key: str, folders: dict[str, str]) -> None:
    drafts_id = folders.get("drafts", "")
    inbox_id = folders["inbox"]
    if not drafts_id:
        record("EAS16_Drafts_Suite", False, "Drafts folder not present in FolderSync")
        return

    # Inbox Add must fail with Status 6.
    _, toks_inb, _ = eas_post_sync_16(cfg, policy_key, WBXMLWriter_sync_prime(inbox_id))
    sk_inb = first_tag_value(toks_inb, 0, 0x0B)
    w_inb = WBXMLWriter()
    w_inb.start(0, 0x05)
    w_inb.start(0, 0x1C)
    w_inb.start(0, 0x0F)
    w_inb.elem(0, 0x0B, sk_inb)
    w_inb.elem(0, 0x12, inbox_id)
    w_inb.start(0, 0x16)
    w_inb.start(0, 0x07)
    w_inb.elem(0, 0x0C, "badinbox1")
    w_inb.start(0, 0x1D)
    w_inb.elem(2, 0x14, "Disallowed")
    w_inb.end()
    w_inb.end()
    w_inb.end()
    w_inb.end()
    w_inb.end()
    w_inb.end()
    _, t_inb_add, _ = eas_post_sync_16(cfg, policy_key, w_inb)
    inb_statuses = [v for p, t, v in t_inb_add if p == 0 and t == 0x0E]
    record("EAS16_Draft_Add_Outside_Drafts_Status6", "6" in inb_statuses, f"statuses={inb_statuses}")

    _, t_d0, _ = eas_post_sync_16(cfg, policy_key, WBXMLWriter_sync_prime(drafts_id))
    sk_d = first_tag_value(t_d0, 0, 0x0B)
    token_marker = f"E2EEAS16Draft_{uuid.uuid4().hex[:8]}"
    draft_sid = ""
    try:
        # 1) Add draft with body, categories, flag, importance and attachment.
        w_add = WBXMLWriter()
        w_add.start(0, 0x05)
        w_add.start(0, 0x1C)
        w_add.start(0, 0x0F)
        w_add.elem(0, 0x0B, sk_d)
        w_add.elem(0, 0x12, drafts_id)
        w_add.start(0, 0x16)
        w_add.start(0, 0x07)
        w_add.elem(0, 0x0C, "dr1")
        w_add.start(0, 0x1D)
        w_add.elem(2, 0x14, token_marker)
        w_add.elem(2, 0x12, "2")
        w_add.start(2, 0x1B)
        w_add.elem(2, 0x1C, "Urgent")
        w_add.end()
        w_add.start(2, 0x3A)
        w_add.elem(2, 0x3B, "2")
        w_add.elem(2, 0x3D, "Follow up")
        w_add.end()
        w_add.start(17, 0x0A)
        w_add.elem(17, 0x06, "1")
        w_add.elem(17, 0x0B, f"Body {token_marker}")
        w_add.end()
        w_add.start(17, 0x0E)
        w_add.start(17, 0x1C)
        w_add.elem(17, 0x1E, "attc1")
        w_add.elem(17, 0x10, "note.txt")
        w_add.opaque_elem(17, 0x1F, b"hermex-eas16-draft-att")
        w_add.end()
        w_add.end()
        w_add.end()
        w_add.end()
        w_add.end()
        w_add.end()
        w_add.end()
        w_add.end()
        st_add, t_add, _ = eas_post_sync_16(cfg, policy_key, w_add)
        sk_d = first_tag_value(t_add, 0, 0x0B)
        draft_sid = first_tag_value(t_add, 0, 0x0D)
        att_ref = first_tag_value(t_add, 17, 0x11)
        record("EAS16_Draft_Add", st_add == 200 and bool(draft_sid) and bool(att_ref), f"sid={draft_sid} ref={att_ref}")

        if draft_sid:
            # 2) Change draft in place: update subject + trigger <email2:Send/> without To -> Status 183.
            w_chg = WBXMLWriter()
            w_chg.start(0, 0x05)
            w_chg.start(0, 0x1C)
            w_chg.start(0, 0x0F)
            w_chg.elem(0, 0x0B, sk_d)
            w_chg.elem(0, 0x12, drafts_id)
            w_chg.start(0, 0x16)
            w_chg.start(0, 0x08)
            w_chg.elem(0, 0x0D, draft_sid)
            w_chg.elem(22, 0x17)
            w_chg.start(0, 0x1D)
            w_chg.elem(2, 0x14, f"{token_marker}_Upd")
            w_chg.end()
            w_chg.end()
            w_chg.end()
            w_chg.end()
            w_chg.end()
            w_chg.end()
            st_chg, t_chg, _ = eas_post_sync_16(cfg, policy_key, w_chg)
            sk_d = first_tag_value(t_chg, 0, 0x0B)
            resp_statuses = [v for p, t, v in t_chg if p == 0 and t == 0x0E]
            record("EAS16_Draft_Send_NoRecip_Status183", st_chg == 200 and "183" in resp_statuses, f"statuses={resp_statuses}")

            # 3) Search with RebuildResults + Or + DeepTraversal across Mailbox & invalid date Status 2.
            w_sr = WBXMLWriter()
            w_sr.start(15, 0x05)
            w_sr.start(15, 0x07)
            w_sr.elem(15, 0x08, "Mailbox")
            w_sr.start(15, 0x09)
            w_sr.start(15, 0x13)
            w_sr.elem(0, 0x12, drafts_id)
            w_sr.start(15, 0x14)
            w_sr.elem(15, 0x15, token_marker)
            w_sr.elem(15, 0x15, "nonexistent_term_xyz")
            w_sr.end()
            w_sr.end()
            w_sr.end()
            w_sr.start(15, 0x0A)
            w_sr.elem(15, 0x17)
            w_sr.elem(15, 0x19)
            w_sr.start(17, 0x05)
            w_sr.elem(17, 0x06, "1")
            w_sr.elem(17, 0x07, "50")
            w_sr.elem(17, 0x18, "12")
            w_sr.end()
            w_sr.end()
            w_sr.end()
            w_sr.end()
            st_sr, _, b_sr = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Search", cfg.device_id, policy_key, w_sr.bytes(), insecure=cfg.insecure, proto="16.1")
            t_sr = wbxml_tokens(b_sr)
            long_id = first_tag_value(t_sr, 15, 0x18)
            sr_total = first_tag_value(t_sr, 15, 0x10)
            record("EAS16_Search_Or_Deep_Preview", st_sr == 200 and sr_total == "1" and bool(long_id), f"total={sr_total} long_id={long_id}")

            # Invalid Search date format -> Status 2.
            w_baddt = WBXMLWriter()
            w_baddt.start(15, 0x05)
            w_baddt.start(15, 0x07)
            w_baddt.elem(15, 0x08, "Mailbox")
            w_baddt.start(15, 0x09)
            w_baddt.start(15, 0x13)
            w_baddt.start(15, 0x1B)
            w_baddt.elem(2, 0x0F)
            w_baddt.elem(15, 0x12, "invalid-eas-date")
            w_baddt.end()
            w_baddt.end()
            w_baddt.end()
            w_baddt.end()
            w_baddt.end()
            _, _, b_bd = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Search", cfg.device_id, policy_key, w_baddt.bytes(), insecure=cfg.insecure, proto="16.1")
            bd_statuses = [v for p, t, v in wbxml_tokens(b_bd) if p == 15 and t == 0x0C]
            record("EAS16_Search_InvalidDate_Status2", len(bd_statuses) >= 2 and bd_statuses[-1] == "2", f"statuses={bd_statuses}")

            # Find 16.1 extra props on the draft.
            w_fnd = WBXMLWriter()
            w_fnd.start(25, 0x05)
            w_fnd.elem(25, 0x06, "1")
            w_fnd.start(25, 0x07)
            w_fnd.start(25, 0x08)
            w_fnd.start(25, 0x09)
            w_fnd.elem(25, 0x0B, token_marker)
            w_fnd.end()
            w_fnd.end()
            w_fnd.end()
            w_fnd.end()
            st_fnd, _, b_fnd = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Find", cfg.device_id, policy_key, w_fnd.bytes(), insecure=cfg.insecure, proto="16.1")
            t_fnd = wbxml_tokens(b_fnd)
            has_att_val = first_tag_value(t_fnd, 25, 0x15)
            prev_val = first_tag_value(t_fnd, 25, 0x14)
            record("EAS16_Find_Preview_HasAtt", st_fnd == 200 and has_att_val == "1" and bool(prev_val), f"has_att={has_att_val} preview={prev_val!r}")

            if long_id:
                # ItemOperations Fetch by LongId + BodyPreference + Range + MultiPart header.
                w_io = WBXMLWriter()
                w_io.start(20, 0x05)
                w_io.start(20, 0x06)
                w_io.elem(20, 0x07, "Mailbox")
                w_io.elem(15, 0x18, long_id)
                w_io.start(20, 0x08)
                w_io.elem(20, 0x09, "0-7")
                w_io.start(17, 0x05)
                w_io.elem(17, 0x06, "1")
                w_io.end()
                w_io.end()
                w_io.end()
                w_io.end()
                st_io, h_io, b_io = eas_req(
                    cfg.base_url, "POST", cfg.user, cfg.password, "ItemOperations",
                    cfg.device_id, policy_key, w_io.bytes(), insecure=cfg.insecure,
                    proto="16.1", extra_headers={"MS-ASAcceptMultiPart": "T"},
                )
                is_mp = h_io.get("content-type", "").startswith("application/vnd.ms-sync.multipart")
                part_count = int.from_bytes(b_io[:4], "little") if len(b_io) >= 4 else 0
                record("EAS16_ItemOps_Fetch_LongId_Range_MultiPart", st_io == 200 and is_mp and part_count >= 2, f"ct={h_io.get('content-type')} parts={part_count}")
    finally:
        if draft_sid and sk_d:
            w_del = WBXMLWriter()
            w_del.start(0, 0x05)
            w_del.start(0, 0x1C)
            w_del.start(0, 0x0F)
            w_del.elem(0, 0x0B, sk_d)
            w_del.elem(0, 0x12, drafts_id)
            w_del.elem(0, 0x1E, "0")
            w_del.start(0, 0x16)
            w_del.start(0, 0x09)
            w_del.elem(0, 0x0D, draft_sid)
            w_del.end()
            w_del.end()
            w_del.end()
            w_del.end()
            w_del.end()
            eas_post_sync_16(cfg, policy_key, w_del)


def test_eas16_settings_device_and_irm(cfg: EASConfig, policy_key: str) -> None:
    w = WBXMLWriter()
    w.start(18, 0x05)
    w.start(18, 0x16)
    w.start(18, 0x08)
    w.elem(18, 0x17, "E2E-Pixel-9")
    w.elem(18, 0x19, "Kerem Test Phone")
    w.elem(18, 0x1A, "Android 15")
    w.elem(18, 0x20, "hermex-e2e-ua/16.1")
    w.elem(18, 0x21, "1")
    w.elem(18, 0x22, "Turkcell")
    w.end()
    w.end()
    w.start(18, 0x2B)
    w.elem(18, 0x07)
    w.end()
    w.end()
    st, _, body = eas_req(cfg.base_url, "POST", cfg.user, cfg.password, "Settings", cfg.device_id, policy_key, w.bytes(), insecure=cfg.insecure, proto="16.1")
    toks = wbxml_tokens(body)
    rm_statuses = [v for p, t, v in toks if p == 18 and t == 0x06]
    record("EAS16_Settings_DeviceInfo_And_IRM", st == 200 and any(s in ("1", "169") for s in rm_statuses), f"statuses={rm_statuses}")


def run_tests(args: argparse.Namespace) -> int:
    cfg = EASConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        device_id=f"E2E{uuid.uuid4().hex[:8]}",
        insecure=args.insecure,
    )
    test_auth_and_options(cfg)
    policy_key = test_provision(cfg)
    folders = test_folder_lifecycle(cfg, policy_key)
    inbox_id = folders["inbox"]
    test_sync_and_ping(cfg, policy_key, inbox_id)
    test_directory_and_settings(cfg, policy_key)
    test_compose_and_items(cfg, policy_key, inbox_id, args.skip_send)
    test_eas16_filtertype_and_replay(cfg, policy_key, inbox_id)
    test_eas16_drafts_flags_and_search(cfg, policy_key, folders)
    test_eas16_settings_device_and_irm(cfg, policy_key)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live Exchange ActiveSync (EAS) E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--skip-send", action="store_true", help="Skip SendMail delivery to keep Inbox untouched")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
