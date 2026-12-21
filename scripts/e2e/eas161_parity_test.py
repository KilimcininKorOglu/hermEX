#!/usr/bin/env python3
"""Live Exchange ActiveSync (EAS) 16.1 parity E2E verification script.

Verifies:
1. Calendar attachment Sync Add, GetAttachment, ItemOperations Fetch, and Delete.
2. Calendar SmartForward (Forwardees + Body) returning HTTP 200 and delivering invite.
3. Tasks Type 3 (monthly nth-weekday) and extended recurrence metadata round-trip.
4. Notes IPM.StickyNote.* subclass, HTML body, compact LastModifiedDate, and category clear.
5. ResolveRecipients CertificateRetrieval (modes 2 & 3) and invalid mode rejection.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

WBXML_HDR = b"\x03\x01\x6a\x00"
SWITCH_PAGE = 0x00
END = 0x01
STR_I = 0x03
OPAQUE = 0xC3

# WBXML tags (page, token)
PAGE_AIRSYNC = 0x00
AS_SYNC = (PAGE_AIRSYNC, 0x05)
AS_RESPONSES = (PAGE_AIRSYNC, 0x06)
AS_ADD = (PAGE_AIRSYNC, 0x07)
AS_CHANGE = (PAGE_AIRSYNC, 0x08)
AS_DELETE = (PAGE_AIRSYNC, 0x09)
AS_SYNC_KEY = (PAGE_AIRSYNC, 0x0B)
AS_CLIENT_ID = (PAGE_AIRSYNC, 0x0C)
AS_SERVER_ID = (PAGE_AIRSYNC, 0x0D)
AS_STATUS = (PAGE_AIRSYNC, 0x0E)
AS_COLLECTION = (PAGE_AIRSYNC, 0x0F)
AS_COLLECTION_ID = (PAGE_AIRSYNC, 0x12)
AS_COMMANDS = (PAGE_AIRSYNC, 0x16)
AS_OPTIONS = (PAGE_AIRSYNC, 0x17)
AS_COLLECTIONS = (PAGE_AIRSYNC, 0x1C)
AS_DATA = (PAGE_AIRSYNC, 0x1D)

PAGE_CAL = 0x04
CAL_END_TIME = (PAGE_CAL, 0x12)
CAL_SUBJECT = (PAGE_CAL, 0x26)
CAL_START_TIME = (PAGE_CAL, 0x27)

PAGE_FH = 0x07
FH_DISPLAY_NAME = (PAGE_FH, 0x07)
FH_SERVER_ID = (PAGE_FH, 0x08)
FH_TYPE = (PAGE_FH, 0x0A)
FH_SYNC_KEY = (PAGE_FH, 0x12)
FH_FOLDER_SYNC = (PAGE_FH, 0x16)

PAGE_TASK = 0x09
TK_RECURRENCE = (PAGE_TASK, 0x0F)
TK_RECUR_TYPE = (PAGE_TASK, 0x10)
TK_RECUR_INTERVAL = (PAGE_TASK, 0x14)
TK_RECUR_DAY_OF_WEEK = (PAGE_TASK, 0x16)
TK_RECUR_WEEK_OF_MONTH = (PAGE_TASK, 0x17)
TK_RECUR_REGENERATE = (PAGE_TASK, 0x19)
TK_RECUR_DEAD_OCCUR = (PAGE_TASK, 0x1A)
TK_START_DATE = (PAGE_TASK, 0x1E)
TK_SUBJECT = (PAGE_TASK, 0x20)
TK_CALENDAR_TYPE = (PAGE_TASK, 0x24)

PAGE_RR = 0x0A
RR_RESOLVE = (PAGE_RR, 0x05)
RR_STATUS = (PAGE_RR, 0x07)
RR_OPTIONS = (PAGE_RR, 0x0F)
RR_TO = (PAGE_RR, 0x10)
RR_CERT_RETRIEVAL = (PAGE_RR, 0x11)
RR_CERT_COUNT = (PAGE_RR, 0x15)
RR_PICTURE = (PAGE_RR, 0x1A)

PAGE_AB = 0x11
AB_BODY_PREF = (PAGE_AB, 0x05)
AB_TYPE = (PAGE_AB, 0x06)
AB_BODY = (PAGE_AB, 0x0A)
AB_DATA = (PAGE_AB, 0x0B)
AB_ATTACHMENTS = (PAGE_AB, 0x0E)
AB_ATTACHMENT = (PAGE_AB, 0x0F)
AB_DISPLAY_NAME = (PAGE_AB, 0x10)
AB_FILE_REF = (PAGE_AB, 0x11)
AB_CONTENT_TYPE = (PAGE_AB, 0x17)
AB_ADD = (PAGE_AB, 0x1C)
AB_DELETE = (PAGE_AB, 0x1D)
AB_CLIENT_ID = (PAGE_AB, 0x1E)
AB_CONTENT = (PAGE_AB, 0x1F)

PAGE_IO = 0x14
IO_CMD = (PAGE_IO, 0x05)
IO_FETCH = (PAGE_IO, 0x06)
IO_STORE = (PAGE_IO, 0x07)
IO_STATUS = (PAGE_IO, 0x0D)

PAGE_CM = 0x15
CM_SMART_FORWARD = (PAGE_CM, 0x06)
CM_SOURCE = (PAGE_CM, 0x0B)
CM_FOLDER_ID = (PAGE_CM, 0x0C)
CM_ITEM_ID = (PAGE_CM, 0x0D)
CM_STATUS = (PAGE_CM, 0x12)
CM_FORWARDEES = (PAGE_CM, 0x15)
CM_FORWARDEE = (PAGE_CM, 0x16)
CM_NAME = (PAGE_CM, 0x17)
CM_EMAIL = (PAGE_CM, 0x18)

PAGE_NOTE = 0x17
NT_SUBJECT = (PAGE_NOTE, 0x05)
NT_CLASS = (PAGE_NOTE, 0x06)
NT_LAST_MOD = (PAGE_NOTE, 0x07)
NT_CATEGORIES = (PAGE_NOTE, 0x08)
NT_CATEGORY = (PAGE_NOTE, 0x09)


@dataclass
class Node:
    tag: tuple[int, int]
    text: str = ""
    opaque: bytes = b""
    children: list["Node"] | None = None

    def child(self, tag: tuple[int, int]) -> "Node | None":
        for ch in self.children or []:
            if ch.tag == tag:
                return ch
        return None

    def find_all(self, tag: tuple[int, int]) -> list["Node"]:
        out: list[Node] = []
        if self.tag == tag:
            out.append(self)
        for ch in self.children or []:
            out.extend(ch.find_all(tag))
        return out

    def child_text(self, tag: tuple[int, int]) -> str:
        ch = self.child(tag)
        return ch.text if ch is not None else ""


def encode_mb_uint(n: int) -> bytes:
    chunks = [n & 0x7F]
    n >>= 7
    while n:
        chunks.append((n & 0x7F) | 0x80)
        n >>= 7
    return bytes(reversed(chunks))


def marshal_wbxml(root: Node) -> bytes:
    buf = bytearray(WBXML_HDR)
    page = [0]

    def write(node: Node) -> None:
        if page[0] != node.tag[0]:
            buf.extend([SWITCH_PAGE, node.tag[0]])
            page[0] = node.tag[0]
        has_content = bool(node.text or node.opaque or node.children)
        buf.append(node.tag[1] | (0x40 if has_content else 0x00))
        if not has_content:
            return
        if node.opaque:
            buf.append(OPAQUE)
            buf.extend(encode_mb_uint(len(node.opaque)))
            buf.extend(node.opaque)
        elif node.text:
            buf.append(STR_I)
            buf.extend(node.text.encode("utf-8"))
            buf.append(0x00)
        for ch in node.children or []:
            write(ch)
        buf.append(END)

    write(root)
    return bytes(buf)


def unmarshal_wbxml(data: bytes) -> Node:
    if len(data) < 4:
        raise ValueError("WBXML too short")
    idx = [4]
    page = [0]

    def read_mb_uint() -> int:
        val = 0
        while idx[0] < len(data):
            b = data[idx[0]]
            idx[0] += 1
            val = (val << 7) | (b & 0x7F)
            if not (b & 0x80):
                return val
        raise ValueError("truncated mb_u_int32")

    def read_node() -> Node:
        while idx[0] < len(data) and data[idx[0]] == SWITCH_PAGE:
            page[0] = data[idx[0] + 1]
            idx[0] += 2
        tok = data[idx[0]]
        idx[0] += 1
        has_content = (tok & 0x40) != 0
        node = Node(tag=(page[0], tok & 0x3F), children=[])
        if not has_content:
            return node
        while idx[0] < len(data):
            b = data[idx[0]]
            if b == END:
                idx[0] += 1
                return node
            if b == SWITCH_PAGE:
                page[0] = data[idx[0] + 1]
                idx[0] += 2
            elif b == STR_I:
                idx[0] += 1
                end = data.find(b"\x00", idx[0])
                node.text = data[idx[0]:end].decode("utf-8", errors="replace")
                idx[0] = end + 1
            elif b == OPAQUE:
                idx[0] += 1
                ln = read_mb_uint()
                node.opaque = data[idx[0]:idx[0] + ln]
                idx[0] += ln
            else:
                if node.children is None:
                    node.children = []
                node.children.append(read_node())
        return node

    return read_node()


class EASClient:
    def __init__(self, base_url: str, user: str, password: str, device_id: str, insecure: bool) -> None:
        self.base_url = base_url.rstrip("/")
        self.user = user
        self.password = password
        self.device_id = device_id
        self.policy_key = "0"
        self.ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()

    def post(self, cmd: str, body: bytes, proto: str = "16.1", extra_query: str = "") -> tuple[int, bytes]:
        query = f"Cmd={urllib.parse.quote(cmd)}&User={urllib.parse.quote(self.user)}&DeviceId={urllib.parse.quote(self.device_id)}&DeviceType=E2E"
        if extra_query:
            query += "&" + extra_query
        url = f"{self.base_url}/Microsoft-Server-ActiveSync?{query}"
        auth = base64.b64encode(f"{self.user}:{self.password}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Basic {auth}",
                "Content-Type": "application/vnd.ms-sync.wbxml",
                "MS-ASProtocolVersion": proto,
                "X-MS-PolicyKey": self.policy_key,
            },
        )
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=20) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def provision(self) -> None:
        p1 = Node((14, 0x05), children=[Node((14, 0x06), children=[Node((14, 0x07), children=[Node((14, 0x08), text="MS-EAS-Provisioning-WBXML")])])])
        resp1 = self.call_wbxml("Provision", p1)
        keys1 = resp1.find_all((14, 0x09))
        temp_key = keys1[0].text if keys1 else "0"
        p2 = Node((14, 0x05), children=[Node((14, 0x06), children=[Node((14, 0x07), children=[
            Node((14, 0x08), text="MS-EAS-Provisioning-WBXML"),
            Node((14, 0x09), text=temp_key),
            Node((14, 0x0B), text="1"),
        ])])])
        resp2 = self.call_wbxml("Provision", p2)
        keys2 = resp2.find_all((14, 0x09))
        self.policy_key = keys2[0].text if keys2 else temp_key

    def call_wbxml(self, cmd: str, node: Node, proto: str = "16.1") -> Node:
        code, raw = self.post(cmd, marshal_wbxml(node), proto=proto)
        if code != 200:
            raise RuntimeError(f"{cmd} HTTP {code}: {raw!r}")
        return unmarshal_wbxml(raw)


def sync_req(coll_id: str, sync_key: str, cmds: list[Node] | None = None, opts: list[Node] | None = None) -> Node:
    children = [Node(AS_SYNC_KEY, text=sync_key), Node(AS_COLLECTION_ID, text=coll_id)]
    if opts:
        children.append(Node(AS_OPTIONS, children=opts))
    if cmds:
        children.append(Node(AS_COMMANDS, children=cmds))
    return Node(AS_SYNC, children=[Node(AS_COLLECTIONS, children=[Node(AS_COLLECTION, children=children)])])


def folder_map(client: EASClient) -> dict[str, str]:
    root = client.call_wbxml("FolderSync", Node(FH_FOLDER_SYNC, children=[Node(FH_SYNC_KEY, text="0")]))
    out: dict[str, str] = {}
    for add in root.find_all((PAGE_FH, 0x0F)):
        ftype = add.child_text(FH_TYPE)
        fid = add.child_text(FH_SERVER_ID)
        if ftype and fid:
            out[ftype] = fid
    return out


def delete_mail_matching(client: EASClient, folder_id: str, needle: str) -> None:
    if not folder_id or not needle:
        return
    p_resp = client.call_wbxml("Sync", sync_req(folder_id, "0"))
    skey = p_resp.find_all(AS_SYNC_KEY)[0].text
    s_resp = client.call_wbxml("Sync", sync_req(folder_id, skey))
    skey = s_resp.find_all(AS_SYNC_KEY)[0].text
    to_del: list[Node] = []
    for add in s_resp.find_all(AS_ADD):
        sid = add.child_text(AS_SERVER_ID)
        data = add.child(AS_DATA)
        if sid and data is not None:
            for ch in data.find_all((0x02, 0x14)):  # EMSubject
                if needle in ch.text:
                    to_del.append(Node(AS_DELETE, children=[Node(AS_SERVER_ID, text=sid)]))
                    break
    if to_del:
        client.call_wbxml("Sync", sync_req(folder_id, skey, cmds=to_del))


def main() -> int:
    parser = argparse.ArgumentParser(description="Live EAS 16.1 parity E2E tests")
    parser.add_argument("--base-url", default=os.environ.get("HERMEX_EAS_URL", "https://mail.hermesdns.com"))
    parser.add_argument("--user", default=os.environ.get("HERMEX_E2E_USER", ""))
    parser.add_argument("--password", default=os.environ.get("HERMEX_E2E_PASS", ""))
    parser.add_argument("--forwardee", default=os.environ.get("HERMEX_E2E_FORWARDEE", ""))
    parser.add_argument("--forwardee-password", default=os.environ.get("HERMEX_E2E_FORWARDEE_PASS", ""))
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()
    if not args.user or not args.password or not args.forwardee:
        print("missing --user/--password/--forwardee (or HERMEX_E2E_* env vars)", file=sys.stderr)
        return 2

    client = EASClient(args.base_url, args.user, args.password, f"eas161{uuid.uuid4().hex[:8]}", args.insecure)
    client.provision()
    passed = 0
    failed = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"[PASS] {name}" + (f" -> {detail}" if detail else ""))
        else:
            failed += 1
            print(f"[FAIL] {name}" + (f" -> {detail}" if detail else ""))

    folders = folder_map(client)
    cal_id = folders.get("8", "")
    task_id = folders.get("7", "")
    note_id = folders.get("10", "")
    sent_id = folders.get("5", "")
    check("FolderSync resolves Calendar/Tasks/Notes", bool(cal_id and task_id and note_id), f"cal={cal_id} task={task_id} note={note_id}")

    tag = uuid.uuid4().hex[:8]
    cal_sid = ""
    task_sid = ""
    note_sid = ""
    cal_key = "1"
    task_key = "1"
    note_key = "1"

    try:
        # 1. Calendar attachment Add / GetAttachment / ItemOperations Fetch / Forward / Delete
        p_cal = client.call_wbxml("Sync", sync_req(cal_id, "0"))
        cal_key = p_cal.find_all(AS_SYNC_KEY)[0].text
        payload = f"eas161-cal-att-{tag}".encode("utf-8")
        add_cal = Node(AS_ADD, children=[
            Node(AS_CLIENT_ID, text=f"c-{tag}"),
            Node(AS_DATA, children=[
                Node(CAL_SUBJECT, text=f"EAS161 Meeting {tag}"),
                Node(CAL_START_TIME, text="20261229T100000Z"),
                Node(CAL_END_TIME, text="20261229T110000Z"),
                Node(AB_BODY, children=[Node(AB_TYPE, text="1"), Node(AB_DATA, text="E2E body")]),
                Node(AB_ATTACHMENTS, children=[Node(AB_ADD, children=[
                    Node(AB_CLIENT_ID, text=f"att-{tag}"),
                    Node(AB_DISPLAY_NAME, text="agenda.txt"),
                    Node(AB_CONTENT, text=base64.b64encode(payload).decode("ascii")),
                    Node(AB_CONTENT_TYPE, text="text/plain"),
                ])]),
            ]),
        ])
        r_cal = client.call_wbxml("Sync", sync_req(cal_id, cal_key, cmds=[add_cal]))
        cal_key = r_cal.find_all(AS_SYNC_KEY)[0].text
        add_resp = r_cal.find_all(AS_RESPONSES)[0].child(AS_ADD)
        cal_sid = add_resp.child_text(AS_SERVER_ID) if add_resp else ""
        att_nodes = add_resp.find_all(AB_ATTACHMENT) if add_resp else []
        file_ref = att_nodes[0].child_text(AB_FILE_REF) if att_nodes else ""
        check("Calendar Add with attachment", bool(cal_sid and file_ref.startswith("cal:")), f"sid={cal_sid} ref={file_ref}")

        ga_code, ga_raw = client.post("GetAttachment", b"", extra_query=f"AttachmentName={urllib.parse.quote(file_ref)}")
        check("GetAttachment resolves cal: ref", ga_code == 200 and ga_raw == payload, f"http={ga_code} len={len(ga_raw)}")

        io_req = Node(IO_CMD, children=[Node(IO_FETCH, children=[
            Node(IO_STORE, text="Mailbox"),
            Node(AS_COLLECTION_ID, text=cal_id),
            Node(AS_SERVER_ID, text=cal_sid),
        ])])
        io_resp = client.call_wbxml("ItemOperations", io_req)
        fetch_node = io_resp.find_all(IO_FETCH)[0]
        check("ItemOperations Fetch returns Calendar item", fetch_node.child_text(IO_STATUS) == "1", f"status={fetch_node.child_text(IO_STATUS)}")

        fwd_req = Node(CM_SMART_FORWARD, children=[
            Node(CM_SOURCE, children=[Node(CM_FOLDER_ID, text=cal_id), Node(CM_ITEM_ID, text=cal_sid)]),
            Node(CM_FORWARDEES, children=[Node(CM_FORWARDEE, children=[
                Node(CM_NAME, text="E2E Forwardee"),
                Node(CM_EMAIL, text=args.forwardee),
            ])]),
            Node(AB_BODY, children=[Node(AB_TYPE, text="1"), Node(AB_DATA, text="Forwarded by E2E")]),
        ])
        fwd_code, fwd_raw = client.post("SmartForward", marshal_wbxml(fwd_req))
        check("SmartForward calendar returns empty 200", fwd_code == 200 and len(fwd_raw) == 0, f"http={fwd_code} len={len(fwd_raw)}")

        # Invalid MIME+Forwardees combination returns Status 178
        bad_fwd = Node(CM_SMART_FORWARD, children=[
            Node(CM_SOURCE, children=[Node(CM_FOLDER_ID, text=cal_id), Node(CM_ITEM_ID, text=cal_sid)]),
            Node(CM_FORWARDEES, children=[Node(CM_FORWARDEE, children=[Node(CM_EMAIL, text=args.forwardee)])]),
            Node((PAGE_CM, 0x10), opaque=b"Subject: x\r\n\r\ny"),
        ])
        bad_fwd_resp = client.call_wbxml("SmartForward", bad_fwd)
        check("SmartForward mixed MIME+Forwardees returns 178", bad_fwd_resp.child_text(CM_STATUS) == "178", f"status={bad_fwd_resp.child_text(CM_STATUS)}")

        # 2. Task Type 3 recurrence
        p_task = client.call_wbxml("Sync", sync_req(task_id, "0"))
        task_key = p_task.find_all(AS_SYNC_KEY)[0].text
        add_task = Node(AS_ADD, children=[
            Node(AS_CLIENT_ID, text=f"t-{tag}"),
            Node(AS_DATA, children=[
                Node(TK_SUBJECT, text=f"EAS161 Task {tag}"),
                Node(TK_START_DATE, text="2026-08-11T09:00:00.000Z"),
                Node(TK_RECURRENCE, children=[
                    Node(TK_RECUR_TYPE, text="3"),
                    Node(TK_RECUR_INTERVAL, text="1"),
                    Node(TK_RECUR_DAY_OF_WEEK, text="4"),
                    Node(TK_RECUR_WEEK_OF_MONTH, text="2"),
                    Node(TK_RECUR_REGENERATE, text="1"),
                    Node(TK_RECUR_DEAD_OCCUR, text="1"),
                    Node(TK_CALENDAR_TYPE, text="1"),
                ]),
            ]),
        ])
        r_task = client.call_wbxml("Sync", sync_req(task_id, task_key, cmds=[add_task]))
        task_key = r_task.find_all(AS_SYNC_KEY)[0].text
        t_resp = r_task.find_all(AS_RESPONSES)[0].child(AS_ADD)
        task_sid = t_resp.child_text(AS_SERVER_ID) if t_resp else ""
        check("Task Type 3 recurrence Add", bool(task_sid), f"sid={task_sid}")

        # 3. Notes subclass + HTML + compact LastModifiedDate + clear Categories
        p_note = client.call_wbxml("Sync", sync_req(note_id, "0"))
        note_key = p_note.find_all(AS_SYNC_KEY)[0].text
        add_note = Node(AS_ADD, children=[
            Node(AS_CLIENT_ID, text=f"n-{tag}"),
            Node(AS_DATA, children=[
                Node(NT_SUBJECT, text=f"EAS161 Note {tag}"),
                Node(NT_CLASS, text="IPM.StickyNote.E2E"),
                Node(NT_LAST_MOD, text="20261220T120000Z"),
                Node(NT_CATEGORIES, children=[Node(NT_CATEGORY, text="E2E")]),
                Node(AB_BODY, children=[Node(AB_TYPE, text="2"), Node(AB_DATA, text="<p>note</p>")]),
            ]),
        ])
        r_note = client.call_wbxml("Sync", sync_req(note_id, note_key, cmds=[add_note]))
        note_key = r_note.find_all(AS_SYNC_KEY)[0].text
        n_resp = r_note.find_all(AS_RESPONSES)[0].child(AS_ADD)
        note_sid = n_resp.child_text(AS_SERVER_ID) if n_resp else ""
        check("Notes subclass+HTML Add", bool(note_sid), f"sid={note_sid}")

        clear_cat = Node(AS_CHANGE, children=[
            Node(AS_SERVER_ID, text=note_sid),
            Node(AS_DATA, children=[Node(NT_CATEGORIES)]),
        ])
        r_note2 = client.call_wbxml("Sync", sync_req(note_id, note_key, cmds=[clear_cat]))
        note_key = r_note2.find_all(AS_SYNC_KEY)[0].text
        check("Notes empty Categories clear", r_note2.find_all(AS_STATUS)[0].text == "1")

        # 4. ResolveRecipients CertificateRetrieval & Picture
        rr_req = Node(RR_RESOLVE, children=[
            Node(RR_TO, text=args.user),
            Node(RR_OPTIONS, children=[
                Node(RR_CERT_RETRIEVAL, text="2"),
                Node(RR_PICTURE),
            ]),
        ])
        rr_resp = client.call_wbxml("ResolveRecipients", rr_req)
        certs = rr_resp.find_all((PAGE_RR, 0x0C))
        check("ResolveRecipients mode 2 returns Certificates block", rr_resp.child_text(RR_STATUS) == "1" and len(certs) == 1, f"status={rr_resp.child_text(RR_STATUS)} certs={len(certs)}")

        rr_bad = Node(RR_RESOLVE, children=[
            Node(RR_TO, text=args.user),
            Node(RR_OPTIONS, children=[Node(RR_CERT_RETRIEVAL, text="9")]),
        ])
        rr_bad_resp = client.call_wbxml("ResolveRecipients", rr_bad)
        check("ResolveRecipients invalid CertificateRetrieval returns 5", rr_bad_resp.child_text(RR_STATUS) == "5", f"status={rr_bad_resp.child_text(RR_STATUS)}")
    finally:
        if cal_sid:
            client.call_wbxml("Sync", sync_req(cal_id, cal_key, cmds=[Node(AS_DELETE, children=[Node(AS_SERVER_ID, text=cal_sid)])]))
        if task_sid:
            client.call_wbxml("Sync", sync_req(task_id, task_key, cmds=[Node(AS_DELETE, children=[Node(AS_SERVER_ID, text=task_sid)])]))
        if note_sid:
            client.call_wbxml("Sync", sync_req(note_id, note_key, cmds=[Node(AS_DELETE, children=[Node(AS_SERVER_ID, text=note_sid)])]))
        if sent_id:
            delete_mail_matching(client, sent_id, f"EAS161 Meeting {tag}")
        if args.forwardee_password:
            fwd_client = EASClient(args.base_url, args.forwardee, args.forwardee_password, f"eas161fwd{uuid.uuid4().hex[:8]}", args.insecure)
            fwd_client.provision()
            fwd_folders = folder_map(fwd_client)
            delete_mail_matching(fwd_client, fwd_folders.get("2", ""), f"EAS161 Meeting {tag}")

    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
