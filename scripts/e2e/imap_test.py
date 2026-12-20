#!/usr/bin/env python3
"""Comprehensive live IMAP4rev1 + extensions E2E test suite."""

from __future__ import annotations

import argparse
import base64
import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
import re
import socket
import ssl
import sys
import uuid
import zlib

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class IMAPConfig:
    host: str
    port_imap: int
    port_imaps: int
    user: str
    password: str
    peer_user: str
    delegate_user: str
    delegate_password: str
    sni: str
    insecure: bool


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


class RawIMAP:
    def __init__(
        self,
        host: str,
        port: int,
        use_tls: bool = True,
        tls_server_name: str | None = None,
        insecure: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.tls_server_name = tls_server_name or host
        self.insecure = insecure
        self.sock: socket.socket | ssl.SSLSocket = socket.create_connection((host, port), timeout=15)
        if use_tls:
            self.sock = self._wrap_tls(self.sock)
        self.buf = b""
        self.tag_num = 0
        self.compressed = False
        self.decomp: zlib.Decompress | None = None
        self.comp: zlib.Compress | None = None
        self.greeting = self._readline()

    def _wrap_tls(self, sock: socket.socket) -> ssl.SSLSocket:
        ctx = ssl.create_default_context()
        if self.insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx.wrap_socket(sock, server_hostname=self.tls_server_name)

    def _recv_raw(self) -> bytes:
        data = self.sock.recv(65536)
        if not data:
            raise EOFError("Connection closed")
        if self.compressed and self.decomp is not None:
            data = self.decomp.decompress(data)
        return data

    def _readline(self) -> str:
        while b"\r\n" not in self.buf:
            self.buf += self._recv_raw()
        idx = self.buf.index(b"\r\n")
        line = self.buf[:idx]
        self.buf = self.buf[idx + 2 :]
        return line.decode("utf-8", errors="replace")

    def _readbytes(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += self._recv_raw()
        out = self.buf[:n]
        self.buf = self.buf[n:]
        return out

    def send_raw(self, data: bytes) -> None:
        if self.compressed and self.comp is not None:
            data = self.comp.compress(data) + self.comp.flush(zlib.Z_SYNC_FLUSH)
        self.sock.sendall(data)

    def next_tag(self) -> str:
        self.tag_num += 1
        return f"T{self.tag_num:04d}"

    def cmd(self, command: str) -> tuple[str, str, list[str]]:
        tag = self.next_tag()
        self.send_raw(f"{tag} {command}\r\n".encode("utf-8"))
        return self.read_until_tag(tag)

    def read_until_tag(self, tag: str) -> tuple[str, str, list[str]]:
        untagged: list[str] = []
        while True:
            line = self._readline()
            if line.endswith("}") and "{" in line:
                n_str = line[line.rfind("{") + 1 : -1]
                if n_str.isdigit():
                    lit = self._readbytes(int(n_str))
                    rest = self._readline()
                    line = line + "\n" + lit.decode("utf-8", errors="replace") + rest
            if line.startswith(tag + " "):
                parts = line.split(" ", 2)
                status = parts[1] if len(parts) > 1 else ""
                text = parts[2] if len(parts) > 2 else ""
                return status, text, untagged
            untagged.append(line)

    def starttls(self) -> tuple[bool, str]:
        st, txt, _ = self.cmd("STARTTLS")
        if st != "OK":
            return False, txt
        self.sock = self._wrap_tls(self.sock)
        return True, txt

    def enable_compress(self) -> tuple[bool, str]:
        st, txt, _ = self.cmd("COMPRESS DEFLATE")
        if st != "OK":
            return False, txt
        self.comp = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
        self.decomp = zlib.decompressobj(-15)
        self.compressed = True
        return True, txt

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


def status_messages(c: RawIMAP, box: str) -> int:
    st, _, un = c.cmd(f'STATUS "{box}" (MESSAGES)')
    if st != "OK":
        return -1
    joined = " ".join(un)
    m = re.search(r"MESSAGES\s+(\d+)", joined)
    return int(m.group(1)) if m else -1


def test_starttls_and_auth(cfg: IMAPConfig) -> None:
    c143 = RawIMAP(cfg.host, cfg.port_imap, use_tls=False, tls_server_name=cfg.sni, insecure=cfg.insecure)
    record("143_greeting", "IMAP4rev1" in c143.greeting, c143.greeting[:80])
    st, _, un = c143.cmd("CAPABILITY")
    cap_line = " ".join(un)
    record("143_plaintext_capability", st == "OK" and "STARTTLS" in cap_line and "LOGINDISABLED" in cap_line, cap_line[:100])
    st_bad, txt_bad, _ = c143.cmd(f'LOGIN "{cfg.user}" "{cfg.password}"')
    record("143_plaintext_login_disabled", st_bad == "NO", f"{st_bad} {txt_bad}")

    ok_tls, txt_tls = c143.starttls()
    record("143_starttls_upgrade", ok_tls, txt_tls)
    st, _, un = c143.cmd("CAPABILITY")
    tls_caps = " ".join(un)
    record("143_tls_capability", st == "OK" and "AUTH=PLAIN" in tls_caps and "LOGINDISABLED" not in tls_caps, tls_caps[:100])
    c143.cmd("LOGOUT")
    c143.close()

    c = RawIMAP(cfg.host, cfg.port_imaps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    record("993_imaps_greeting", "IMAP4rev1" in c.greeting, c.greeting[:80])
    st, txt, un = c.cmd('ID ("name" "hermex-e2e" "version" "1.0")')
    record("ID_command", st == "OK" and any("ID " in u for u in un), txt)
    st, txt, _ = c.cmd("NOOP")
    record("NOOP_command", st == "OK", txt)
    st, txt, _ = c.cmd(f'LOGIN "{cfg.user}" "WrongPassword123!"')
    record("LOGIN_bad_password", st == "NO", txt)

    ir = base64.b64encode(f"\x00{cfg.user}\x00{cfg.password}".encode()).decode()
    st, txt, _ = c.cmd(f"AUTHENTICATE PLAIN {ir}")
    record("AUTHENTICATE_PLAIN_IR", st == "OK", txt)
    c.cmd("LOGOUT")
    c.close()

    c_login = RawIMAP(cfg.host, cfg.port_imaps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    tag = c_login.next_tag()
    c_login.send_raw(f"{tag} AUTHENTICATE LOGIN\r\n".encode())
    l1 = c_login._readline()
    c_login.send_raw(base64.b64encode(cfg.user.encode()) + b"\r\n")
    l2 = c_login._readline()
    c_login.send_raw(base64.b64encode(cfg.password.encode()) + b"\r\n")
    st, txt, _ = c_login.read_until_tag(tag)
    record("AUTHENTICATE_LOGIN", st == "OK" and l1.startswith("+ ") and l2.startswith("+ "), txt)
    c_login.cmd("LOGOUT")
    c_login.close()


def build_test_messages(cfg: IMAPConfig) -> tuple[bytes, bytes]:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "localhost"
    date_hdr = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    msg1 = (
        f"From: {cfg.user}\r\nTo: {cfg.user}\r\nSubject: E2E IMAP Test 1\r\n"
        f"Date: {date_hdr}\r\nMessage-ID: <e2e-1@{domain}>\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\nHello hermEX IMAP E2E body 1.\r\n"
    ).encode()
    msg2 = (
        f"From: {cfg.peer_user or cfg.user}\r\nTo: {cfg.user}\r\nSubject: E2E IMAP Test 2\r\n"
        f"Date: {date_hdr}\r\nMessage-ID: <e2e-2@{domain}>\r\n"
        f"In-Reply-To: <e2e-1@{domain}>\r\nReferences: <e2e-1@{domain}>\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\nReply body 2.\r\n"
    ).encode()
    return msg1, msg2


def test_folders_and_append(c: RawIMAP, test_box: str, test_box2: str, msg1: bytes, msg2: bytes) -> None:
    st, txt, un = c.cmd("NAMESPACE")
    record("NAMESPACE", st == "OK" and any("NAMESPACE" in u for u in un), txt)
    st, txt, un = c.cmd('LIST "" "*"')
    record("LIST_all", st == "OK" and len(un) >= 1, f"{len(un)} folders")
    st, txt, un = c.cmd('LIST (SPECIAL-USE) "" "*"')
    record("LIST_special_use", st == "OK", f"{len(un)} special-use")
    has_snoozed = any("\\snoozed" in u.lower() for u in un)
    record("LIST_special_use_snoozed", st == "OK" and has_snoozed, f"{len(un)} special-use")

    c.cmd(f'DELETE "{test_box}"')
    c.cmd(f'DELETE "{test_box2}"')
    st, txt, _ = c.cmd(f'CREATE "{test_box}"')
    record("CREATE", st == "OK", txt)
    st, txt, _ = c.cmd(f'SUBSCRIBE "{test_box}"')
    record("SUBSCRIBE", st == "OK", txt)
    st, txt, un = c.cmd('LSUB "" "*"')
    record("LSUB", st == "OK" and any(test_box in u for u in un), f"{len(un)} subscribed")
    st, txt, _ = c.cmd(f'UNSUBSCRIBE "{test_box}"')
    record("UNSUBSCRIBE", st == "OK", txt)
    st, txt, _ = c.cmd(f'RENAME "{test_box}" "{test_box2}"')
    record("RENAME", st == "OK", txt)
    st, txt, un = c.cmd(f'STATUS "{test_box2}" (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN HIGHESTMODSEQ)')
    record("STATUS", st == "OK" and any("STATUS" in u for u in un), txt)

    tag = c.next_tag()
    c.send_raw(f'{tag} APPEND "{test_box2}" (\\Seen) {{{len(msg1)}+}}\r\n'.encode() + msg1 + b"\r\n")
    st, txt, _ = c.read_until_tag(tag)
    record("APPEND_LITERAL_PLUS_UIDPLUS", st == "OK" and "APPENDUID" in txt, txt)

    tag = c.next_tag()
    c.send_raw(
        f'{tag} APPEND "{test_box2}" {{{len(msg2)}+}}\r\n'.encode()
        + msg2
        + f' {{{len(msg1)}+}}\r\n'.encode()
        + msg1
        + b"\r\n"
    )
    st, txt, _ = c.read_until_tag(tag)
    record("MULTIAPPEND", st == "OK" and "APPENDUID" in txt, txt)


def _check_untagged_cmd(c: RawIMAP, label: str, command: str, needle: str) -> None:
    st, _, un = c.cmd(command)
    record(label, st == "OK" and any(needle in u for u in un), str(un)[:120])


def test_fetch_search_sort_thread(c: RawIMAP, test_box2: str) -> None:
    st, txt, _ = c.cmd(f'EXAMINE "{test_box2}"')
    record("EXAMINE", st == "OK" and "READ-ONLY" in txt, txt)
    st, txt, _ = c.cmd("UNSELECT")
    record("UNSELECT", st == "OK", txt)
    _check_untagged_cmd(c, "SELECT_CONDSTORE", f'SELECT "{test_box2}" (CONDSTORE)', "HIGHESTMODSEQ")
    st, txt, _ = c.cmd("CHECK")
    record("CHECK", st == "OK", txt)

    st, _, un = c.cmd("FETCH 1:* (UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (SUBJECT)] BODY.PEEK[TEXT])")
    record("FETCH_all_items", st == "OK" and len(un) >= 3, f"{len(un)} responses")
    st, txt, un = c.cmd("UID FETCH 1:* (FLAGS MODSEQ)")
    record("UID_FETCH_MODSEQ", st == "OK" and len(un) >= 3, txt)
    st, txt, _ = c.cmd("FETCH 1 (BINARY.PEEK[1])")
    record("BINARY_FETCH", st == "OK", txt)

    st, txt, _ = c.cmd("STORE 2 +FLAGS (\\Flagged)")
    record("STORE_FLAGS", st == "OK", txt)
    st, txt, _ = c.cmd("UID STORE 2 -FLAGS (\\Flagged)")
    record("UID_STORE_FLAGS", st == "OK", txt)

    for label, cmd_str, needle in (
        ("SEARCH", 'SEARCH SUBJECT "Test 2"', "SEARCH 2"),
        ("UID_SEARCH", 'UID SEARCH SUBJECT "Test 2"', "SEARCH 2"),
        ("ESEARCH", "SEARCH RETURN (MIN MAX COUNT ALL) ALL", "ESEARCH"),
        ("SORT", "SORT (DATE) UTF-8 ALL", "SORT"),
        ("UID_SORT", "UID SORT (DATE) UTF-8 ALL", "SORT"),
        ("THREAD_REFERENCES", "THREAD REFERENCES UTF-8 ALL", "THREAD"),
        ("UID_THREAD_REFERENCES", "UID THREAD REFERENCES UTF-8 ALL", "THREAD"),
        ("THREAD_ORDEREDSUBJECT", "THREAD ORDEREDSUBJECT UTF-8 ALL", "THREAD"),
    ):
        _check_untagged_cmd(c, label, cmd_str, needle)


def test_qresync_and_quota(c: RawIMAP, copy_box: str) -> None:
    _check_untagged_cmd(c, "ENABLE_CONDSTORE_QRESYNC", "ENABLE CONDSTORE QRESYNC", "ENABLED")
    _, _, un_sel = c.cmd(f'SELECT "{copy_box}" (CONDSTORE)')
    uidvalidity = next((u.split("UIDVALIDITY ")[1].split("]")[0].strip() for u in un_sel if "UIDVALIDITY" in u), "")
    st, txt, _ = c.cmd("FETCH 1:* (FLAGS) (CHANGEDSINCE 0)")
    record("FETCH_CHANGEDSINCE", st == "OK", txt)
    st, txt, _ = c.cmd("STORE 1 (UNCHANGEDSINCE 999999999) +FLAGS.SILENT (\\Flagged)")
    record("STORE_UNCHANGEDSINCE", st == "OK", txt)
    c.cmd("UNSELECT")
    if uidvalidity:
        st, txt, _ = c.cmd(f'SELECT "{copy_box}" (QRESYNC ({uidvalidity} 1))')
        record("SELECT_QRESYNC", st == "OK", txt)

    _check_untagged_cmd(c, "GETQUOTAROOT", "GETQUOTAROOT INBOX", "QUOTA")
    st, txt, _ = c.cmd('GETQUOTA ""')
    record("GETQUOTA", st == "OK", txt)
    st, txt, _ = c.cmd('SETQUOTA "" (STORAGE 102400)')
    record("SETQUOTA_rejected_for_user", st in ("NO", "BAD"), f"{st} {txt}")


def test_namespace_and_archive(c: RawIMAP) -> None:
    st, txt, un = c.cmd("NAMESPACE")
    ns_line = " ".join(un)
    ns_ok = st == "OK" and '""' in ns_line and '"Public Folders/"' in ns_line
    record("IMAP_NAMESPACE", ns_ok, ns_line[:140])
    if '"Online Archive/"' in ns_line:
        st_ls, _, un_ls = c.cmd('LIST "" "Online Archive/%"')
        record("IMAP_OnlineArchive_LIST", st_ls == "OK" and len(un_ls) > 0, str(un_ls)[:120])
        st_q, _, un_q = c.cmd('GETQUOTAROOT "Online Archive/INBOX"')
        record("IMAP_OnlineArchive_GETQUOTAROOT", st_q == "OK" and any("QUOTA" in u for u in un_q), str(un_q)[:120])
    else:
        st_dis, txt_dis, _ = c.cmd('STATUS "Online Archive/INBOX" (MESSAGES)')
        record("IMAP_OnlineArchive_disabled_rejected", st_dis == "NO", f"{st_dis} {txt_dis}")


def test_copy_move_qresync_acl(c: RawIMAP, cfg: IMAPConfig, test_box2: str, copy_box: str) -> None:
    c.cmd(f'DELETE "{copy_box}"')
    c.cmd(f'CREATE "{copy_box}"')

    st, txt, _ = c.cmd(f'COPY 1 "{copy_box}"')
    record("COPY", st == "OK" and "COPYUID" in txt, txt)
    st, txt, _ = c.cmd(f'UID COPY 1 "{copy_box}"')
    record("UID_COPY", st == "OK" and "COPYUID" in txt, txt)
    st, txt, _ = c.cmd(f'MOVE 3 "{copy_box}"')
    record("MOVE", st == "OK", txt)
    st, txt, _ = c.cmd(f'UID MOVE 2 "{copy_box}"')
    record("UID_MOVE", st == "OK", txt)
    st, txt, _ = c.cmd("STORE 1 +FLAGS.SILENT (\\Deleted)")
    record("STORE_SILENT_DELETED", st == "OK", txt)
    st, txt, _ = c.cmd("UID EXPUNGE 1")
    record("UID_EXPUNGE", st == "OK", txt)
    st, txt, _ = c.cmd("EXPUNGE")
    record("EXPUNGE", st == "OK", txt)

    src_count = status_messages(c, test_box2)
    dst_count = status_messages(c, copy_box)
    record("COPY_MOVE_EXPUNGE_counts", src_count == 0 and dst_count == 4, f"src={src_count} dst={dst_count}")

    test_qresync_and_quota(c, copy_box)

    _check_untagged_cmd(c, "MYRIGHTS", f'MYRIGHTS "{copy_box}"', "MYRIGHTS")
    _check_untagged_cmd(c, "GETACL", f'GETACL "{copy_box}"', "ACL")
    if cfg.peer_user:
        _check_untagged_cmd(c, "LISTRIGHTS", f'LISTRIGHTS "{copy_box}" "{cfg.peer_user}"', "LISTRIGHTS")
        st, txt, _ = c.cmd(f'SETACL "{copy_box}" "{cfg.peer_user}" lr')
        record("SETACL", st == "OK", txt)
        st, txt, _ = c.cmd(f'DELETEACL "{copy_box}" "{cfg.peer_user}"')
        record("DELETEACL", st == "OK", txt)


def test_idle_close_compress(c: RawIMAP, cfg: IMAPConfig, test_box2: str, copy_box: str, msg1: bytes) -> None:
    c.cmd(f'SELECT "{test_box2}"')
    idle_tag = c.next_tag()
    c.send_raw(f"{idle_tag} IDLE\r\n".encode())
    cont = c._readline()

    c2 = RawIMAP(cfg.host, cfg.port_imaps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    c2.cmd(f'LOGIN "{cfg.user}" "{cfg.password}"')
    tag2 = c2.next_tag()
    c2.send_raw(f'{tag2} APPEND "{test_box2}" {{{len(msg1)}+}}\r\n'.encode() + msg1 + b"\r\n")
    c2.read_until_tag(tag2)
    c2.cmd("LOGOUT")
    c2.close()

    c.sock.settimeout(5)
    push_line = ""
    try:
        push_line = c._readline()
    except TimeoutError:
        push_line = ""
    c.sock.settimeout(15)
    c.send_raw(b"DONE\r\n")
    st, _, un_idle = c.read_until_tag(idle_tag)
    got_exists = "EXISTS" in push_line or any("EXISTS" in u for u in un_idle)
    record("IDLE_PUSH_EXISTS", st == "OK" and cont.startswith("+ ") and got_exists, f"push={push_line!r}")

    c.cmd("STORE 1 +FLAGS.SILENT (\\Deleted)")
    st_close, _, _ = c.cmd("CLOSE")
    cnt = status_messages(c, test_box2)
    record("CLOSE_expunges_deleted", st_close == "OK" and cnt == 0, f"messages={cnt}")

    ok_comp, txt_comp = c.enable_compress()
    st_comp, txt_after, _ = c.cmd("NOOP")
    record("COMPRESS_DEFLATE", ok_comp and st_comp == "OK", f"{txt_comp} / {txt_after}")

    st_d1, _, _ = c.cmd(f'DELETE "{test_box2}"')
    st_d2, _, _ = c.cmd(f'DELETE "{copy_box}"')
    record("CLEANUP_folders", st_d1 == "OK" and st_d2 == "OK", f"d1={st_d1} d2={st_d2}")


def test_modern_rfc_extensions(cfg: IMAPConfig) -> None:
    c = RawIMAP(cfg.host, cfg.port_imaps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    st, _, un = c.cmd("CAPABILITY")
    caps = " ".join(un)
    want_caps = (
        "IMAP4rev2", "UTF8=ACCEPT", "OBJECTID", "SAVEDATE", "PREVIEW",
        "STATUS=SIZE", "LIST-EXTENDED", "LIST-STATUS", "APPENDLIMIT=", "PARTIAL", "SEARCHRES",
    )
    record("CAPABILITY_modern_extensions", st == "OK" and all(w in caps for w in want_caps), caps[:140])

    c.cmd(f'LOGIN "{cfg.user}" "{cfg.password}"')
    st_su, _, un_su = c.cmd('LIST (SPECIAL-USE) "" "*"')
    su_joined = " ".join(un_su)
    record("SPECIAL_USE_Archive", st_su == "OK" and "\\Archive" in su_joined, su_joined[:140])

    suffix = uuid.uuid4().hex[:6]
    utf8_box = f"E2E_Arşiv_{suffix}"
    mutf7_box = f"E2E_Ar&AV8-iv_{suffix}"
    ext_box1 = f"E2E_Obj_{suffix}"
    ext_box2 = f"E2E_ObjCopy_{suffix}"
    try:
        st_cr, txt_cr, _ = c.cmd(f'CREATE "{mutf7_box}"')
        record("CREATE_MAILBOXID", st_cr == "OK" and "[MAILBOXID (F" in txt_cr, txt_cr)
        _, _, un_l1 = c.cmd(f'LIST "" "{mutf7_box}"')
        record("mUTF7_before_ENABLE", any(mutf7_box in u for u in un_l1), str(un_l1)[:120])

        st_en, _, un_en = c.cmd("ENABLE IMAP4rev2")
        record("ENABLE_IMAP4rev2", st_en == "OK" and any("IMAP4rev2" in u for u in un_en), str(un_en)[:100])

        _, _, un_l2 = c.cmd(f'LIST "" "{utf8_box}"')
        record("UTF8_LIST_after_rev2", any(utf8_box in u for u in un_l2), str(un_l2)[:120])

        _, _, un_sel = c.cmd("SELECT INBOX")
        sel_txt = " ".join(un_sel)
        record(
            "rev2_SELECT_LIST_MAILBOXID_no_RECENT",
            "* LIST (" in sel_txt and "[MAILBOXID (F" in sel_txt and "RECENT" not in sel_txt,
            sel_txt[:140],
        )

        st_es, _, un_es = c.cmd("SEARCH ALL")
        record("rev2_SEARCH_returns_ESEARCH", st_es == "OK" and any("ESEARCH" in u for u in un_es), str(un_es)[:120])

        c.cmd(f'CREATE "{ext_box1}"')
        c.cmd(f'CREATE "{ext_box2}"')
        sample = (
            f"From: {cfg.user}\r\nTo: {cfg.user}\r\n"
            f"Subject: E2E Ext {suffix}\r\nMessage-ID: <e2e-{suffix}@hermesdns.com>\r\n\r\n"
            f"E2E modern preview body {suffix}\r\n"
        ).encode("utf-8")
        tag = c.next_tag()
        c.send_raw(f'{tag} APPEND "{ext_box1}" (\\Seen) {{{len(sample)}+}}\r\n'.encode() + sample + b"\r\n")
        c.read_until_tag(tag)

        c.cmd(f'SELECT "{ext_box1}"')
        st_f, _, un_f = c.cmd("UID FETCH 1 (EMAILID THREADID SAVEDATE PREVIEW)")
        f_txt = " ".join(un_f)
        m_eid = re.search(r"EMAILID \(([A-Za-z0-9_-]+)\)", f_txt)
        eid = m_eid.group(1) if m_eid else ""
        record(
            "FETCH_OBJECTID_SAVEDATE_PREVIEW",
            st_f == "OK" and bool(eid) and "SAVEDATE \"" in f_txt and f"E2E modern preview body {suffix}" in f_txt,
            f_txt[:140],
        )

        c.cmd(f'UID COPY 1 "{ext_box2}"')
        c.cmd(f'SELECT "{ext_box2}"')
        st_c, _, un_c = c.cmd("UID FETCH 1 (EMAILID)")
        c_txt = " ".join(un_c)
        record("COPY_preserves_EMAILID", st_c == "OK" and eid != "" and f"EMAILID ({eid})" in c_txt, c_txt[:120])

        st_se, _, un_se = c.cmd(f"UID SEARCH EMAILID {eid}")
        st_sd, _, un_sd = c.cmd("UID SEARCH SAVEDATESUPPORTED")
        record(
            "SEARCH_EMAILID_SAVEDATESUPPORTED",
            st_se == "OK" and any("ESEARCH" in u and "1" in u for u in un_se) and st_sd == "OK" and any("1" in u for u in un_sd),
            f"{un_se} / {un_sd}",
        )

        st_st, _, un_st = c.cmd(f'STATUS "{ext_box2}" (MESSAGES SIZE DELETED MAILBOXID APPENDLIMIT)')
        st_txt = " ".join(un_st)
        record(
            "STATUS_SIZE_DELETED_MAILBOXID_APPENDLIMIT",
            st_st == "OK" and all(k in st_txt for k in ("SIZE ", "DELETED ", "MAILBOXID (F", "APPENDLIMIT ")),
            st_txt[:140],
        )

        st_le, _, un_le = c.cmd('LIST "" ("INBOX" "Archive") RETURN (STATUS (MESSAGES SIZE))')
        le_txt = " ".join(un_le)
        record(
            "LIST_EXTENDED_LIST_STATUS",
            st_le == "OK" and '"Archive"' in le_txt and '* STATUS "INBOX"' in le_txt,
            le_txt[:140],
        )

        st_ps, _, un_ps = c.cmd("UID SEARCH RETURN (PARTIAL -1:-1 SAVE) ALL")
        st_pf, _, un_pf = c.cmd("UID FETCH $ (UID) (PARTIAL -1:-1)")
        record(
            "PARTIAL_and_SEARCHRES",
            st_ps == "OK" and any("PARTIAL (-1:-1 1)" in u for u in un_ps) and st_pf == "OK" and any("UID 1" in u for u in un_pf),
            f"{un_ps} / {un_pf}",
        )
    finally:
        for b in (utf8_box, ext_box1, ext_box2):
            c.cmd(f'DELETE "{b}"')
        c.cmd("LOGOUT")
        c.close()


def test_metadata_and_imapsieve(cfg: IMAPConfig) -> None:
    c = RawIMAP(cfg.host, cfg.port_imaps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    meta_box = f"E2E_Meta_{uuid.uuid4().hex[:6]}"
    try:
        st_l, txt_l, _ = c.cmd(f'LOGIN "{cfg.user}" "{cfg.password}"')
        if st_l != "OK":
            record("METADATA_login", False, txt_l)
            return
        st_cap, _, un_cap = c.cmd("CAPABILITY")
        cap_txt = " ".join(un_cap)
        record(
            "CAPABILITY_METADATA_IMAPSIEVE",
            st_cap == "OK" and "METADATA" in cap_txt and "IMAPSIEVE=sieve:" in cap_txt,
            cap_txt[:140],
        )

        st_srv, _, _ = c.cmd('GETMETADATA "" ("/shared")')
        record("GETMETADATA_server", st_srv == "OK", f"status={st_srv}")

        c.cmd(f'CREATE "{meta_box}"')
        st_set, _, _ = c.cmd(f'SETMETADATA "{meta_box}" ("/private/comment" "e2e-meta-value")')
        st_get, _, un_get = c.cmd(f'GETMETADATA (DEPTH infinity) "{meta_box}" ("/private")')
        get_txt = " ".join(un_get)
        record(
            "METADATA_mailbox_SET_GET",
            st_set == "OK" and st_get == "OK" and "e2e-meta-value" in get_txt,
            get_txt[:120],
        )

        st_clr, _, _ = c.cmd(f'SETMETADATA "{meta_box}" ("/private/comment" NIL)')
        _, _, un_after = c.cmd(f'GETMETADATA "{meta_box}" ("/private/comment")')
        record(
            "METADATA_mailbox_NIL_delete",
            st_clr == "OK" and all("e2e-meta-value" not in line for line in un_after),
            str(un_after)[:120],
        )
    finally:
        c.cmd(f'DELETE "{meta_box}"')
        c.cmd("LOGOUT")
        c.close()


def test_notify_multisearch_replace(cfg: IMAPConfig) -> None:
    suffix = uuid.uuid4().hex[:6]
    box_rep = f"E2E_Rep_{suffix}"
    box_sent = f"E2E_Sent_{suffix}"
    box_ms = f"E2E_MS_{suffix}"
    box_ms_sub = f"{box_ms}/Sub"
    box_ms_deep = f"{box_ms_sub}/Deep"
    box_ntf = f"E2E_Ntf_{suffix}"
    box_ntf_ren = f"E2E_NtfRen_{suffix}"

    c1 = RawIMAP(cfg.host, cfg.port_imaps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    c2 = RawIMAP(cfg.host, cfg.port_imaps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    try:
        st1, txt1, _ = c1.cmd(f'LOGIN "{cfg.user}" "{cfg.password}"')
        st2, txt2, _ = c2.cmd(f'LOGIN "{cfg.user}" "{cfg.password}"')
        if st1 != "OK" or st2 != "OK":
            record("NMR_login", False, f"c1={st1} {txt1} / c2={st2} {txt2}")
            return

        st_cap, _, un_cap = c1.cmd("CAPABILITY")
        caps = " ".join(un_cap)
        record(
            "CAPABILITY_NOTIFY_MULTISEARCH_REPLACE",
            st_cap == "OK" and all(w in caps for w in ("NOTIFY", "MULTISEARCH", "REPLACE")),
            caps[:140],
        )

        # REPLACE (RFC 8508): same-folder draft replacement + cross-folder QRESYNC UID REPLACE.
        c1.cmd(f'CREATE "{box_rep}"')
        c1.cmd(f'CREATE "{box_sent}"')
        draft1 = (
            f"From: {cfg.user}\r\nTo: {cfg.user}\r\nSubject: Draft V1 {suffix}\r\n"
            f"Message-ID: <rep1-{suffix}@hermesdns.com>\r\n\r\nDraft body v1 {suffix}\r\n"
        ).encode("utf-8")
        draft2 = (
            f"From: {cfg.user}\r\nTo: {cfg.user}\r\nSubject: Draft V2 {suffix}\r\n"
            f"Message-ID: <rep2-{suffix}@hermesdns.com>\r\n\r\nDraft body v2 {suffix}\r\n"
        ).encode("utf-8")
        draft3 = (
            f"From: {cfg.user}\r\nTo: {cfg.user}\r\nSubject: Final Sent {suffix}\r\n"
            f"Message-ID: <rep3-{suffix}@hermesdns.com>\r\n\r\nFinal sent body {suffix}\r\n"
        ).encode("utf-8")
        tag = c1.next_tag()
        c1.send_raw(f'{tag} APPEND "{box_rep}" (\\Draft) {{{len(draft1)}+}}\r\n'.encode() + draft1 + b"\r\n")
        c1.read_until_tag(tag)
        c1.cmd(f'SELECT "{box_rep}"')

        tag_rep = c1.next_tag()
        c1.send_raw(f'{tag_rep} REPLACE 1 "{box_rep}" (\\Seen \\Draft) {{{len(draft2)}+}}\r\n'.encode() + draft2 + b"\r\n")
        st_rep, txt_rep, un_rep = c1.read_until_tag(tag_rep)
        rep_txt = " ".join(un_rep)
        record(
            "REPLACE_same_folder",
            st_rep == "OK" and "OK [APPENDUID " in rep_txt and "2 EXISTS" in rep_txt and "1 EXPUNGE" in rep_txt and "FETCH" not in rep_txt,
            f"{st_rep} {txt_rep} / {rep_txt}",
        )

        c1.cmd("ENABLE QRESYNC")
        tag_xr = c1.next_tag()
        c1.send_raw(f'{tag_xr} UID REPLACE 2 "{box_sent}" (\\Seen) {{{len(draft3)}+}}\r\n'.encode() + draft3 + b"\r\n")
        st_xr, txt_xr, un_xr = c1.read_until_tag(tag_xr)
        xr_txt = " ".join(un_xr)
        cnt_rep = status_messages(c1, box_rep)
        cnt_sent = status_messages(c1, box_sent)
        record(
            "UID_REPLACE_cross_folder_QRESYNC",
            st_xr == "OK" and "VANISHED 2" in xr_txt and cnt_rep == 0 and cnt_sent == 1,
            f"src={cnt_rep} dst={cnt_sent} / {xr_txt}",
        )

        # MULTISEARCH (RFC 7377): personal, subtree, subtree-one, mailboxes, PARTIAL, BAD checks.
        c1.cmd(f'CREATE "{box_ms}"')
        c1.cmd(f'CREATE "{box_ms_sub}"')
        c1.cmd(f'CREATE "{box_ms_deep}"')
        needle = f"msneedle{suffix}"
        for idx, mbox in enumerate((box_ms, box_ms_sub, box_ms_deep), start=1):
            msg = (
                f"From: {cfg.user}\r\nTo: {cfg.user}\r\nSubject: MS {idx} {suffix}\r\n"
                f"Message-ID: <ms{idx}-{suffix}@hermesdns.com>\r\n\r\n{needle} level {idx}\r\n"
            ).encode("utf-8")
            t_app = c1.next_tag()
            c1.send_raw(f'{t_app} APPEND "{mbox}" {{{len(msg)}+}}\r\n'.encode() + msg + b"\r\n")
            c1.read_until_tag(t_app)

        st_sub, _, un_sub = c1.cmd(f'ESEARCH IN (subtree "{box_ms}") TEXT "{needle}"')
        sub_txt = " ".join(un_sub)
        st_one, _, un_one = c1.cmd(f'ESEARCH IN (subtree-one "{box_ms}") TEXT "{needle}"')
        one_txt = " ".join(un_one)
        st_mb, _, un_mb = c1.cmd(f'ESEARCH IN (mailboxes ("{box_ms}" "{box_ms_deep}")) RETURN (COUNT PARTIAL -1:-1) TEXT "{needle}"')
        mb_txt = " ".join(un_mb)
        st_zero, _, un_zero = c1.cmd(f'ESEARCH IN (mailboxes "{box_ms}") TEXT "no-such-token-{suffix}"')
        st_bad_sd, _, _ = c1.cmd("ESEARCH IN (selected-delayed) ALL")
        record(
            "MULTISEARCH_ESEARCH",
            (
                st_sub == "OK"
                and box_ms_deep in sub_txt
                and st_one == "OK"
                and box_ms_sub in one_txt
                and box_ms_deep not in one_txt
                and st_mb == "OK"
                and "COUNT 1" in mb_txt
                and "PARTIAL (-1:-1 1)" in mb_txt
                and st_zero == "OK"
                and len(un_zero) == 0
                and st_bad_sd == "BAD"
            ),
            f"sub={len(un_sub)} one={len(un_one)} mb={mb_txt[:100]}",
        )

        # NOTIFY (RFC 5465): BADEVENT, SET STATUS, live push on non-selected folder, rename OLDNAME, metadata, NONE.
        st_be, txt_be, _ = c1.cmd("NOTIFY SET (personal (AnnotationChange))")
        record("NOTIFY_BADEVENT", st_be == "NO" and "[BADEVENT (" in txt_be, f"{st_be} {txt_be}")

        st_ns, txt_ns, un_ns = c1.cmd("NOTIFY SET STATUS (personal (MessageNew MessageExpunge FlagChange MailboxName SubscriptionChange MailboxMetadataChange))")
        ns_ok = st_ns == "OK" and any(f'* STATUS "{box_ms}"' in u for u in un_ns)
        record("NOTIFY_SET_STATUS", ns_ok, f"{st_ns} {txt_ns} ({len(un_ns)} untagged)")

        def _wait_untagged(needle_str: str) -> str:
            c1.sock.settimeout(5)
            seen: list[str] = []
            try:
                while True:
                    line = c1._readline()
                    seen.append(line)
                    if needle_str in line:
                        return "\n".join(seen)
            except TimeoutError:
                return "\n".join(seen)
            finally:
                c1.sock.settimeout(15)

        t_push = c2.next_tag()
        push_msg = (
            f"From: {cfg.user}\r\nTo: {cfg.user}\r\nSubject: NotifyPush {suffix}\r\n"
            f"Message-ID: <np-{suffix}@hermesdns.com>\r\n\r\nnotify push {suffix}\r\n"
        ).encode("utf-8")
        c2.send_raw(f'{t_push} APPEND "{box_ms}" {{{len(push_msg)}+}}\r\n'.encode() + push_msg + b"\r\n")
        c2.read_until_tag(t_push)
        got_status = _wait_untagged(f'STATUS "{box_ms}"')
        record("NOTIFY_push_MessageNew_STATUS", "MESSAGES 2" in got_status, got_status[:140])

        c2.cmd(f'CREATE "{box_ntf}"')
        got_create = _wait_untagged(f'"{box_ntf}"')
        c2.cmd(f'RENAME "{box_ntf}" "{box_ntf_ren}"')
        got_rename = _wait_untagged("OLDNAME")
        c2.cmd(f'UNSUBSCRIBE "{box_ntf_ren}"')
        got_unsub = _wait_untagged(f'"{box_ntf_ren}"')
        c2.cmd(f'SUBSCRIBE "{box_ntf_ren}"')
        got_sub = _wait_untagged("\\Subscribed")
        c2.cmd(f'SETMETADATA "{box_ntf_ren}" ("/private/comment" "e2e-ntf")')
        got_meta = _wait_untagged("METADATA")
        record(
            "NOTIFY_push_Mailbox_Sub_Metadata",
            (
                box_ntf in got_create
                and box_ntf_ren in got_rename
                and f'("OLDNAME" ("{box_ntf}"))' in got_rename
                and box_ntf_ren in got_unsub
                and "\\Subscribed" not in got_unsub
                and box_ntf_ren in got_sub
                and "/private/comment" in got_meta
            ),
            f"cr={bool(got_create)} ren={bool(got_rename)} unsub={bool(got_unsub)} sub={bool(got_sub)} meta={bool(got_meta)}",
        )

        st_none, txt_none, _ = c1.cmd("NOTIFY NONE")
        record("NOTIFY_NONE", st_none == "OK", txt_none)
    finally:
        c1.cmd("NOTIFY NONE")
        for b in (box_ntf_ren, box_ntf, box_ms_deep, box_ms_sub, box_ms, box_sent, box_rep):
            c2.cmd(f'DELETE "{b}"')
        c1.cmd("LOGOUT")
        c2.cmd("LOGOUT")
        c1.close()
        c2.close()


def test_other_users_namespace(cfg: IMAPConfig) -> None:
    if not cfg.delegate_user or not cfg.delegate_password:
        return
    c = RawIMAP(cfg.host, cfg.port_imaps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    try:
        st_l, txt_l, _ = c.cmd(f'LOGIN "{cfg.delegate_user}" "{cfg.delegate_password}"')
        if st_l != "OK":
            record("OtherUsers_delegate_login", False, txt_l)
            return
        st_ns, _, un_ns = c.cmd("NAMESPACE")
        ns_txt = " ".join(un_ns)
        record("OtherUsers_NAMESPACE", st_ns == "OK" and '"Other Users/"' in ns_txt, ns_txt[:140])

        st_ls, _, un_ls = c.cmd('LIST "" "Other Users/*"')
        ls_txt = " ".join(un_ls)
        record("OtherUsers_LIST", st_ls == "OK" and "Other Users/" in ls_txt, ls_txt[:140])

        for cand in (f"Other Users/{cfg.user}/INBOX", "Other Users/team@hermesdns.com/INBOX"):
            if cand in ls_txt:
                st_ex, txt_ex, _ = c.cmd(f'EXAMINE "{cand}"')
                st_mr, _, un_mr = c.cmd(f'MYRIGHTS "{cand}"')
                record(f"OtherUsers_EXAMINE_{cand.split('/')[1]}", st_ex == "OK" and st_mr == "OK", f"{txt_ex} / {un_mr}")
    finally:
        c.cmd("LOGOUT")
        c.close()


def run_tests(args: argparse.Namespace) -> int:
    cfg = IMAPConfig(
        host=args.host,
        port_imap=args.port_imap,
        port_imaps=args.port_imaps,
        user=args.user,
        password=args.password,
        peer_user=args.peer_user,
        delegate_user=args.delegate_user,
        delegate_password=args.delegate_password,
        sni=args.tls_server_name or args.host,
        insecure=args.insecure,
    )
    test_starttls_and_auth(cfg)

    c = RawIMAP(cfg.host, cfg.port_imaps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    st, txt, _ = c.cmd(f'LOGIN "{cfg.user}" "{cfg.password}"')
    record("LOGIN_valid", st == "OK", txt)
    if st != "OK":
        c.close()
        failed = [r for r in RESULTS if not r[1]]
        print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
        return 1

    test_box = "E2E_TestBox"
    test_box2 = "E2E_TestBox_Renamed"
    copy_box = "E2E_CopyBox"
    msg1, msg2 = build_test_messages(cfg)

    test_folders_and_append(c, test_box, test_box2, msg1, msg2)
    test_fetch_search_sort_thread(c, test_box2)
    test_copy_move_qresync_acl(c, cfg, test_box2, copy_box)
    test_namespace_and_archive(c)
    test_idle_close_compress(c, cfg, test_box2, copy_box, msg1)

    st, txt, _ = c.cmd("LOGOUT")
    record("LOGOUT", st == "OK", txt)
    c.close()

    test_modern_rfc_extensions(cfg)
    test_metadata_and_imapsieve(cfg)
    test_notify_multisearch_replace(cfg)
    test_other_users_namespace(cfg)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live IMAP4rev1 + extensions E2E test suite")
    parser.add_argument("--host", required=True, help="IMAP server host or IP")
    parser.add_argument("--port-imap", type=int, default=143, help="IMAP/STARTTLS port (default: 143)")
    parser.add_argument("--port-imaps", type=int, default=993, help="IMAPS port (default: 993)")
    parser.add_argument("--user", required=True, help="Primary test user email")
    parser.add_argument("--password", required=True, help="Primary test user password")
    parser.add_argument("--peer-user", default="", help="Optional peer user email for ACL tests")
    parser.add_argument("--delegate-user", default="", help="Optional delegate user email for Other Users tests")
    parser.add_argument("--delegate-password", default="", help="Optional delegate user password")
    parser.add_argument("--tls-server-name", default="", help="Optional TLS SNI / hostname override")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
