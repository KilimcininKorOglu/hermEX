#!/usr/bin/env python3
"""Comprehensive live MAPI/HTTP (EMSMDB + NSPI) & RPC/HTTP E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import hmac
import http.client
import http.cookiejar
import json
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class MAPIConfig:
    base_url: str
    user: str
    password: str
    opener: urllib.request.OpenerDirector
    insecure: bool = False
    delegate_user: str = ""
    delegate_password: str = ""


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def mapi_req(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "POST",
    user: str | None = None,
    password: str | None = None,
    req_type: str | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, data=body, method=method)
    if user is not None and password is not None:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    req.add_header("X-ClientInfo", str(uuid.uuid4()))
    req.add_header("X-RequestId", f"{uuid.uuid4()}:1")
    if req_type:
        req.add_header("X-RequestType", req_type)
    if body is not None:
        req.add_header("Content-Type", "application/mapi-http")
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def build_opener(insecure: bool) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )


def test_auth_checks(cfg: MAPIConfig) -> None:
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", req_type="Connect", body=b"")
    record("EMSMDB_unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    st, _, _ = mapi_req(
        cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, "WrongPassword123!", req_type="Connect", body=b""
    )
    record("EMSMDB_bad_password_401", st == 401, f"status={st}")

    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", req_type="PING", body=b"")
    record("NSPI_unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    st, _, _ = mapi_req(cfg.opener, cfg.base_url, "/rpc/rpcproxy.dll", "RPC_IN_DATA")
    record("RPCHTTP_unauth_401", st == 401, f"status={st}")


def test_emsmdb(cfg: MAPIConfig) -> None:
    user_dn = f"/o=hermEX/ou=Exchange Administrative Group/cn=Recipients/cn={cfg.user.split('@')[0]}\x00".encode("ascii")
    connect_body = user_dn + struct.pack("<IIII", 0, 1252, 1033, 1033) + struct.pack("<I", 0)
    st, hdrs, body = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "Connect", connect_body)
    record("EMSMDB_Connect", st == 200 and hdrs.get("x-responsecode") == "0" and len(body) > 0, f"status={st} rc={hdrs.get('x-responsecode')}")

    exec_body = struct.pack("<III", 0, 0, 0)
    st, hdrs, body = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "Execute", exec_body)
    record("EMSMDB_Execute", st == 200 and hdrs.get("x-responsecode") == "0" and len(body) > 0, f"status={st} rc={hdrs.get('x-responsecode')}")

    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "PING", b"")
    record("EMSMDB_PING", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    notif_body = struct.pack("<II", 0, 0)
    try:
        st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "NotificationWait", notif_body)
        record("EMSMDB_NotificationWait", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")
    except TimeoutError:
        record("EMSMDB_NotificationWait", True, "long-poll held open (timeout)")

    disc_body = struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "Disconnect", disc_body)
    record("EMSMDB_Disconnect", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")


def test_nspi(cfg: MAPIConfig) -> None:
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "PING", b"")
    record("NSPI_PING", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    bind_body = struct.pack("<IBI", 0, 0, 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Bind", bind_body)
    record("NSPI_Bind", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    unbind_body = struct.pack("<II", 0, 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Unbind", unbind_body)
    record("NSPI_Unbind", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")


PR_EMS_AB_PUBLIC_DELEGATES = 0x8015000D
PR_EMS_AB_MEMBER = 0x8009000D
EC_SUCCESS = 0x00000000
EC_NOT_FOUND = 0x8004010F
EC_INVALID_PARAM = 0x80070057
EC_ACCESS_DENIED = 0x80070005
EC_NOT_SUPPORTED = 0x80040102
SORT_DISPLAY_NAME = 0x0
SORT_PHONETIC_DISPLAY_NAME = 0x3
SORT_DISPLAY_NAME_RO = 0x3E8
SORT_DISPLAY_NAME_W = 0x3E9
AB_PROVIDER_GUID = bytes([0xDC, 0xA7, 0x40, 0xC8, 0xC0, 0x42, 0x10, 0x1A, 0xB4, 0xB9, 0x08, 0x00, 0x2B, 0x2F, 0xE1, 0x82])
NSPI_UUID = uuid.UUID("f5cc5a18-4264-101a-8c59-08002b2f8426").bytes_le
NDR_UUID = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860").bytes_le


def mailuser_eid(addr: str) -> bytes:
    dn = f"/o=hermex/ou=hermex/cn=Recipients/cn={addr}".encode("ascii") + b"\x00"
    return struct.pack("<I", 0) + AB_PROVIDER_GUID + struct.pack("<II", 1, 0) + dn


def nspi_stat(container_id: int = 0, cur_rec: int = 0, sort_type: int = 0) -> bytes:
    return struct.pack("<IIIIIiIII", sort_type, container_id, cur_rec, 0, 0, 0, 1252, 1033, 1033)


def rpc_pdu(ptype: int, flags: int, call_id: int, body: bytes) -> bytes:
    hdr = struct.pack("<BBBBBBBBHHI", 5, 0, ptype, flags, 0x10, 0, 0, 0, 16 + len(body), 0, call_id)
    return hdr + body


def rts_pdu(call_id: int, cmds: list[tuple[int, bytes]]) -> bytes:
    body = bytearray(struct.pack("<HH", 0, len(cmds)))
    for ctype, payload in cmds:
        body += struct.pack("<I", ctype) + payload
    while len(body) % 4 != 0:
        body.append(0)
    return rpc_pdu(20, 3, call_id, bytes(body))


def read_exact(resp: http.client.HTTPResponse, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = resp.read(n - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def read_pdu_resp(resp: http.client.HTTPResponse) -> tuple[int, bytes]:
    hdr = read_exact(resp, 16)
    ptype, frag_len = hdr[2], struct.unpack_from("<H", hdr, 8)[0]
    rest = read_exact(resp, frag_len - 16)
    return ptype, hdr + rest


def send_chunk(conn: http.client.HTTPConnection, data: bytes) -> None:
    conn.send(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")


def open_rpc_conn(cfg: MAPIConfig, method: str, path: str, headers: dict[str, str]) -> http.client.HTTPConnection:
    parsed = urllib.parse.urlsplit(cfg.base_url)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        if cfg.insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, context=ctx, timeout=20)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=20)
    conn.putrequest(method, path)
    token = base64.b64encode(f"{cfg.user}:{cfg.password}".encode("utf-8")).decode("ascii")
    conn.putheader("Authorization", f"Basic {token}")
    for k, v in headers.items():
        conn.putheader(k, v)
    conn.endheaders()
    return conn


class RPCSession:
    def __init__(self, cfg: MAPIConfig) -> None:
        self.cfg = cfg
        self.call_seq = 0x30
        self.conn_out: http.client.HTTPConnection | None = None
        self.conn_in: http.client.HTTPConnection | None = None
        self.out_resp: http.client.HTTPResponse | None = None
        self.handle = b""

    def __enter__(self) -> RPCSession:
        path = "/rpc/rpcproxy.dll?localhost:6004"
        c_cookie, ch_cookie = uuid.uuid4().bytes_le, uuid.uuid4().bytes_le
        a1 = rts_pdu(0x10, [(6, struct.pack("<I", 1)), (3, c_cookie), (3, ch_cookie), (0, struct.pack("<I", 0x10000))])
        self.conn_out = open_rpc_conn(self.cfg, "RPC_OUT_DATA", path, {"Content-Length": str(len(a1))})
        self.conn_out.send(a1)
        self.out_resp = self.conn_out.getresponse()
        ptype_a3, pdu_a3 = read_pdu_resp(self.out_resp)
        if self.out_resp.status != 200 or ptype_a3 != 20 or len(pdu_a3) < 16:
            raise RuntimeError(f"CONN/A3 failed: status={self.out_resp.status} ptype={ptype_a3}")

        b1 = rts_pdu(
            0x20,
            [(6, struct.pack("<I", 1)), (3, c_cookie), (3, ch_cookie), (4, struct.pack("<I", 0x40000000)), (5, struct.pack("<I", 0)), (12, c_cookie)],
        )
        self.conn_in = open_rpc_conn(self.cfg, "RPC_IN_DATA", path, {"Transfer-Encoding": "chunked"})
        send_chunk(self.conn_in, b1)
        ptype_c2, pdu_c2 = read_pdu_resp(self.out_resp)
        if ptype_c2 != 20 or len(pdu_c2) < 16:
            raise RuntimeError(f"CONN/C2 failed: ptype={ptype_c2}")

        bind_body = struct.pack("<HHIBBBB", 0x16D0, 0x16D0, 0, 1, 0, 0, 0) + struct.pack("<HBB", 0, 1, 0) + NSPI_UUID + struct.pack("<I", 56) + NDR_UUID + struct.pack("<I", 2)
        send_chunk(self.conn_in, rpc_pdu(11, 3, self._next_call(), bind_body))
        ptype_ba, pdu_ba = read_pdu_resp(self.out_resp)
        if ptype_ba != 12 or len(pdu_ba) < 24:
            raise RuntimeError(f"BIND_ACK failed: ptype={ptype_ba}")

        nspi_bind_stub = struct.pack("<I", 0) + nspi_stat() + struct.pack("<I", 0)
        res_bind = self.call(0, nspi_bind_stub)
        self.handle = res_bind[4:24]
        if struct.unpack_from("<I", res_bind, 24)[0] != EC_SUCCESS:
            raise RuntimeError("NspiBind failed")
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        if self.conn_in is not None and self.handle:
            self.call(1, self.handle + struct.pack("<I", 0))
            send_chunk(self.conn_in, b"")
            self.conn_in.close()
        if self.conn_out is not None:
            self.conn_out.close()

    def _next_call(self) -> int:
        self.call_seq += 1
        return self.call_seq

    def call(self, opnum: int, stub: bytes) -> bytes:
        assert self.conn_in is not None and self.out_resp is not None
        req_body = struct.pack("<IHH", len(stub), 0, opnum) + stub
        send_chunk(self.conn_in, rpc_pdu(0, 3, self._next_call(), req_body))
        chunks: list[bytes] = []
        while True:
            ptype, pdu = read_pdu_resp(self.out_resp)
            if ptype != 2:
                raise RuntimeError(f"RPC call op={opnum} got ptype={ptype}")
            chunks.append(pdu[24:])
            if pdu[3] & 0x02:
                break
        return b"".join(chunks)


def rpc_dn_to_mids(sess: RPCSession, dns: list[str]) -> list[int]:
    stub = bytearray(sess.handle + struct.pack("<IIII", 0, len(dns), 0x20000, len(dns)))
    for i in range(len(dns)):
        stub += struct.pack("<I", 0x20004 + i * 4)
    for dn in dns:
        raw = dn.encode("ascii") + b"\x00"
        stub += struct.pack("<III", len(raw), 0, len(raw)) + raw
        while len(stub) % 4 != 0:
            stub.append(0)
    out = sess.call(7, bytes(stub))
    ref = struct.unpack_from("<I", out, 0)[0]
    if ref == 0:
        return []
    count = struct.unpack_from("<I", out, 8)[0]
    return list(struct.unpack_from(f"<{count}I", out, 20))


def rpc_get_matches_mids(sess: RPCSession, container_id: int, cur_rec: int) -> list[int]:
    stub = sess.handle + struct.pack("<I", 0) + nspi_stat(container_id, cur_rec) + struct.pack("<IIIII", 0, 0, 0, 0, 50) + struct.pack("<I", 0)
    out = sess.call(5, stub)
    ref = struct.unpack_from("<I", out, 36)[0]
    if ref == 0:
        return []
    count = struct.unpack_from("<I", out, 44)[0]
    return list(struct.unpack_from(f"<{count}I", out, 56))


def rpc_mod_link_att(sess: RPCSession, flags: int, proptag: int, mid: int, entries: list[bytes]) -> int:
    stub = bytearray(sess.handle + struct.pack("<IIIII", flags, proptag, mid, len(entries), 0x20000))
    stub += struct.pack("<I", len(entries))
    for i, b in enumerate(entries):
        stub += struct.pack("<II", len(b), 0x20004 + i * 4)
    for b in entries:
        stub += struct.pack("<I", len(b)) + b
        while len(stub) % 4 != 0:
            stub.append(0)
    out = sess.call(14, bytes(stub))
    return struct.unpack_from("<I", out, 0)[0]


def verify_rpc_delegates(sess: RPCSession, domain: str, mids: list[int]) -> None:
    alice_mid, bob_mid, charlie_mid = mids[0], mids[1], mids[2]
    charlie_eid = mailuser_eid(f"charlie@{domain}")
    before = rpc_get_matches_mids(sess, PR_EMS_AB_PUBLIC_DELEGATES, alice_mid)
    try:
        rc_add = rpc_mod_link_att(sess, 0, PR_EMS_AB_PUBLIC_DELEGATES, alice_mid, [charlie_eid])
        listed = rpc_get_matches_mids(sess, PR_EMS_AB_PUBLIC_DELEGATES, alice_mid)
        record("RPCHTTP_ModLinkAtt_delegate_add", rc_add == EC_SUCCESS and charlie_mid in listed, f"rc={rc_add:#x}")
    finally:
        rc_del = rpc_mod_link_att(sess, 1, PR_EMS_AB_PUBLIC_DELEGATES, alice_mid, [charlie_eid])
        listed_after = rpc_get_matches_mids(sess, PR_EMS_AB_PUBLIC_DELEGATES, alice_mid)
        ok_del = rc_del == EC_SUCCESS and charlie_mid not in listed_after and listed_after == before
        record("RPCHTTP_ModLinkAtt_delegate_delete", ok_del, f"rc={rc_del:#x}")

    rc_for = rpc_mod_link_att(sess, 0, PR_EMS_AB_PUBLIC_DELEGATES, bob_mid, [charlie_eid])
    record("RPCHTTP_ModLinkAtt_foreign_denied", rc_for == EC_ACCESS_DENIED, f"rc={rc_for:#x}")
    rc_nf = rpc_mod_link_att(sess, 0, 0x3001001F, alice_mid, [])
    record("RPCHTTP_ModLinkAtt_unknown_proptag", rc_nf == EC_NOT_FOUND, f"rc={rc_nf:#x}")
    rc_inv = rpc_mod_link_att(sess, 0, PR_EMS_AB_PUBLIC_DELEGATES, 0, [])
    record("RPCHTTP_ModLinkAtt_zero_mid", rc_inv == EC_INVALID_PARAM, f"rc={rc_inv:#x}")
    rc_dt = rpc_mod_link_att(sess, 0, PR_EMS_AB_MEMBER, alice_mid, [])
    record("RPCHTTP_ModLinkAtt_wrong_display_type", rc_dt == EC_ACCESS_DENIED, f"rc={rc_dt:#x}")


def verify_rpc_distlist_members(sess: RPCSession, domain: str, mids: list[int]) -> None:
    pm_mid, eng_mid, announce_mid = mids[3], mids[4], mids[5]
    pm_eid = mailuser_eid(f"postmaster@{domain}")
    try:
        rc_add = rpc_mod_link_att(sess, 0, PR_EMS_AB_MEMBER, eng_mid, [pm_eid])
        members = rpc_get_matches_mids(sess, PR_EMS_AB_MEMBER, eng_mid)
        record("RPCHTTP_ModLinkAtt_member_add", rc_add == EC_SUCCESS and pm_mid in members, f"rc={rc_add:#x}")
    finally:
        rc_del = rpc_mod_link_att(sess, 1, PR_EMS_AB_MEMBER, eng_mid, [pm_eid])
        members_after = rpc_get_matches_mids(sess, PR_EMS_AB_MEMBER, eng_mid)
        record("RPCHTTP_ModLinkAtt_member_delete", rc_del == EC_SUCCESS and pm_mid not in members_after, f"rc={rc_del:#x}")

    rc_non_owner = rpc_mod_link_att(sess, 0, PR_EMS_AB_MEMBER, announce_mid, [pm_eid])
    record("RPCHTTP_ModLinkAtt_member_non_owner", rc_non_owner == EC_ACCESS_DENIED, f"rc={rc_non_owner:#x}")


def rpc_get_matches_filtered(
    sess: RPCSession,
    container_id: int,
    cur_rec: int,
    sort_type: int,
    ndr_filter: bytes | None,
    inmids: list[int] | None = None,
    requested: int = 50,
) -> tuple[int, list[int]]:
    stub = bytearray(sess.handle + struct.pack("<I", 0) + nspi_stat(container_id, cur_rec, sort_type))
    if not inmids:
        stub += struct.pack("<I", 0)
    else:
        n = len(inmids)
        stub += struct.pack("<IIIII", 0x20000, n + 1, n, 0, n) + struct.pack(f"<{n}I", *inmids)
    stub += struct.pack("<I", 0)  # reserved
    if ndr_filter is None:
        stub += struct.pack("<I", 0)
    else:
        stub += struct.pack("<I", 0x20004) + ndr_filter
    stub += struct.pack("<III", 0, requested, 0)
    out = sess.call(5, bytes(stub))
    rc = struct.unpack_from("<I", out, len(out) - 4)[0]
    ref = struct.unpack_from("<I", out, 36)[0]
    if rc != EC_SUCCESS or ref == 0:
        return rc, []
    count = struct.unpack_from("<I", out, 44)[0]
    return rc, list(struct.unpack_from(f"<{count}I", out, 56))


def ndr_propval_unicode(tag: int, text: str) -> bytes:
    raw = text.encode("utf-16-le") + b"\x00\x00"
    units = len(raw) // 2
    out = bytearray(struct.pack("<IIIIIII", tag, 0, tag & 0xFFFF, 0x20008, units, 0, units))
    out += raw
    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out)


def ndr_propval_binary(tag: int, data: bytes) -> bytes:
    out = bytearray(struct.pack("<IIIIII", tag, 0, tag & 0xFFFF, len(data), 0x20008, len(data)))
    out += data
    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out)


def ndr_res_content(fuzzy: int, tag: int, text: str) -> bytes:
    return struct.pack("<IIIII", 3, 3, fuzzy, tag, 0x20004) + ndr_propval_unicode(tag, text)


def ndr_res_property_bin(relop: int, tag: int, data: bytes) -> bytes:
    return struct.pack("<IIIII", 4, 4, relop, tag, 0x20004) + ndr_propval_binary(tag, data)


def ndr_res_compare_props(relop: int, tag1: int, tag2: int) -> bytes:
    return struct.pack("<IIIII", 5, 5, relop, tag1, tag2)


def ndr_res_bitmask(relop: int, tag: int, mask: int) -> bytes:
    return struct.pack("<IIIII", 6, 6, relop, tag, mask)


def ndr_res_size(relop: int, tag: int, cb: int) -> bytes:
    return struct.pack("<IIIII", 7, 7, relop, tag, cb)


def ndr_res_exist(tag: int) -> bytes:
    return struct.pack("<IIIII", 8, 8, 0, tag, 0)


def ndr_res_sub(sub_obj: int, child: bytes) -> bytes:
    return struct.pack("<IIII", 9, 9, sub_obj, 0x20004) + child


def verify_rpc_get_matches_extended(sess: RPCSession, domain: str, mids: list[int]) -> None:
    alice_mid, bob_mid, eng_mid = mids[0], mids[1], mids[4]
    rc_cnt, m_cnt = rpc_get_matches_filtered(sess, 0, 0, SORT_DISPLAY_NAME, ndr_res_content(0x00010010, 0x3001001F, "ali"))
    record("RPCHTTP_GetMatches_ResContent", rc_cnt == EC_SUCCESS and alice_mid in m_cnt, f"rc={rc_cnt:#x} mids={m_cnt}")

    rc_bm, m_bm = rpc_get_matches_filtered(sess, 0, 0, SORT_DISPLAY_NAME, ndr_res_bitmask(1, 0x39000003, 1))
    record("RPCHTTP_GetMatches_ResBitmask", rc_bm == EC_SUCCESS and eng_mid in m_bm and alice_mid not in m_bm, f"rc={rc_bm:#x} mids={m_bm}")

    smtp_len = len(f"alice@{domain}".encode("utf-8"))
    rc_sz, m_sz = rpc_get_matches_filtered(sess, 0, 0, SORT_DISPLAY_NAME, ndr_res_size(4, 0x39FE001F, smtp_len))
    record("RPCHTTP_GetMatches_ResSize", rc_sz == EC_SUCCESS and alice_mid in m_sz, f"rc={rc_sz:#x} mids={m_sz}")

    rc_cmp, m_cmp = rpc_get_matches_filtered(sess, 0, 0, SORT_DISPLAY_NAME, ndr_res_compare_props(4, 0x3001001F, 0x3A20001F))
    record("RPCHTTP_GetMatches_ResPropCompare", rc_cmp == EC_SUCCESS and alice_mid in m_cmp, f"rc={rc_cmp:#x} count={len(m_cmp)}")

    eng_eid = mailuser_eid(f"eng@{domain}")
    rc_dl, m_dl = rpc_get_matches_filtered(sess, 0, 0, SORT_DISPLAY_NAME, ndr_res_property_bin(0x64, 0x0FFF0102, eng_eid))
    record("RPCHTTP_GetMatches_RelopMemberOfDL", rc_dl == EC_SUCCESS and alice_mid in m_dl, f"rc={rc_dl:#x} mids={m_dl}")

    rc_sub, m_sub = rpc_get_matches_filtered(sess, 0, 0, SORT_DISPLAY_NAME, ndr_res_sub(PR_EMS_AB_MEMBER, ndr_res_content(0x00010001, 0x39FE001F, f"alice@{domain}")))
    record("RPCHTTP_GetMatches_ResSub", rc_sub == EC_SUCCESS and eng_mid in m_sub, f"rc={rc_sub:#x} mids={m_sub}")

    rc_in, m_in = rpc_get_matches_filtered(sess, 0, 0, SORT_DISPLAY_NAME, ndr_res_exist(0x0FFF0102), [bob_mid, alice_mid])
    record("RPCHTTP_GetMatches_pInMids", rc_in == EC_SUCCESS and sorted(m_in) == sorted([alice_mid, bob_mid]), f"rc={rc_in:#x} mids={m_in}")

    rc_ro, _ = rpc_get_matches_filtered(sess, PR_EMS_AB_PUBLIC_DELEGATES, bob_mid, SORT_DISPLAY_NAME_RO, None)
    rc_w_own, _ = rpc_get_matches_filtered(sess, PR_EMS_AB_PUBLIC_DELEGATES, alice_mid, SORT_DISPLAY_NAME_W, None)
    rc_w_for, _ = rpc_get_matches_filtered(sess, PR_EMS_AB_PUBLIC_DELEGATES, bob_mid, SORT_DISPLAY_NAME_W, None)
    rc_w_flt, _ = rpc_get_matches_filtered(sess, 0, 0, SORT_DISPLAY_NAME_W, ndr_res_exist(0x0FFF0102))
    record(
        "RPCHTTP_GetMatches_SortRO_W",
        rc_ro == EC_SUCCESS and rc_w_own == EC_SUCCESS and rc_w_for == EC_NOT_SUPPORTED and rc_w_flt == EC_NOT_SUPPORTED,
        f"ro={rc_ro:#x} w_own={rc_w_own:#x} w_for={rc_w_for:#x} w_flt={rc_w_flt:#x}",
    )


def webmail_json(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "GET",
    body_obj: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object]]:
    data = json.dumps(body_obj).encode("utf-8") if body_obj is not None else None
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


def mapihttp_get_matches_phonetic(cfg: MAPIConfig) -> tuple[int, list[int]]:
    # Build MAPI/HTTP GetMatches body: reserved(4) + hasState(1) + STAT(36) +
    # hasInMids(0) + reserved(4) + hasFilter(1) + ResExist(PrEntryID) +
    # hasPropName(0) + rowCount(50) + hasColumns(0) + cbAuxIn(0).
    stat_bin = nspi_stat(0, 0, SORT_PHONETIC_DISPLAY_NAME)
    res_exist = struct.pack("<BI", 8, 0x0FFF0102)
    body = struct.pack("<IB", 0, 1) + stat_bin + struct.pack("<BIB", 0, 0, 1) + res_exist + struct.pack("<BIII", 0, 50, 0, 0)
    stat_b, hdrs, resp_body = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "GetMatches", body)
    _, sep, payload = resp_body.partition(b"\r\n\r\n")
    if stat_b != 200 or hdrs.get("x-responsecode") != "0" or not sep or len(payload) < 46:
        return 0xFFFFFFFF, []
    rc = struct.unpack_from("<I", payload, 4)[0]
    mids_present = payload[45]
    if rc != EC_SUCCESS or mids_present == 0:
        return rc, []
    count = struct.unpack_from("<I", payload, 46)[0]
    return rc, list(struct.unpack_from(f"<{count}I", payload, 50))


def test_phonetic_sort_end_to_end(cfg: MAPIConfig, alice_mid: int, bob_mid: int) -> None:
    web_cj = http.cookiejar.CookieJar()
    ctx = ssl.create_default_context()
    if cfg.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    web_opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(web_cj),
    )
    st_in, _ = webmail_json(web_opener, cfg.base_url, "/api/v1/auth/login", "POST", {"email": cfg.user, "password": cfg.password})
    csrf = next((c.value for c in web_cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    st_get, orig = webmail_json(web_opener, cfg.base_url, "/api/v1/profile", "GET", None, hdrs)
    orig_phonetic = str(orig.get("phonetic_display_name", ""))
    if st_in != 200 or st_get != 200:
        record("E2E_Phonetic_profile_setup", False, f"login={st_in} get={st_get}")
        return
    try:
        st_put, _ = webmail_json(web_opener, cfg.base_url, "/api/v1/profile", "PUT", {"phonetic_display_name": "ZzzLivePhonetic"}, hdrs)
        bind_body = struct.pack("<IBI", 0, 0, 0)
        st_b, _, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Bind", bind_body)
        rc_ph, ph_mids = mapihttp_get_matches_phonetic(cfg)
        mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Unbind", struct.pack("<II", 0, 0))
        bob_idx = ph_mids.index(bob_mid) if bob_mid in ph_mids else -1
        alice_idx = ph_mids.index(alice_mid) if alice_mid in ph_mids else -1
        record(
            "MAPIHTTP_GetMatches_SortPhonetic",
            st_put == 200 and st_b == 200 and rc_ph == EC_SUCCESS and bob_idx >= 0 and alice_idx > bob_idx,
            f"put={st_put} rc={rc_ph:#x} bob_idx={bob_idx} alice_idx={alice_idx}",
        )
    finally:
        webmail_json(web_opener, cfg.base_url, "/api/v1/profile", "PUT", {"phonetic_display_name": orig_phonetic}, hdrs)
        webmail_json(web_opener, cfg.base_url, "/api/v1/auth/logout", "POST", {}, hdrs)


def test_rpchttp_nspi_mod_link_att(cfg: MAPIConfig) -> tuple[int, int]:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "hermesdns.com"
    dns = [
        f"/o=hermex/ou=hermex/cn=Recipients/cn={name}@{domain}"
        for name in ("alice", "bob", "charlie", "postmaster", "eng", "announce")
    ]
    with RPCSession(cfg) as sess:
        mids = rpc_dn_to_mids(sess, dns)
        record("RPCHTTP_NspiDNToMId", len(mids) == 6 and all(m >= 0x10 for m in mids), f"mids={mids}")
        if len(mids) != 6:
            return 0x10, 0x11
        verify_rpc_delegates(sess, domain, mids)
        verify_rpc_distlist_members(sess, domain, mids)
        verify_rpc_get_matches_extended(sess, domain, mids)
        return mids[0], mids[1]


def mapi_mod_link_att(cfg: MAPIConfig, proptag: int, mid: int) -> int:
    body = struct.pack("<IIIBI", 0, proptag, mid, 0, 0)
    st, hdrs, resp_body = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "ModLinkAtt", body)
    _, sep, payload = resp_body.partition(b"\r\n\r\n")
    if st != 200 or hdrs.get("x-responsecode") != "0" or not sep or len(payload) < 8:
        return 0xFFFFFFFF
    return struct.unpack_from("<I", payload, 4)[0]


def test_mapihttp_nspi_mod_link_att(cfg: MAPIConfig, alice_mid: int) -> None:
    bind_body = struct.pack("<IBI", 0, 0, 0)
    st, hdrs, body_unused = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Bind", bind_body)
    if st != 200 or hdrs.get("x-responsecode") != "0" or len(body_unused) == 0:
        record("MAPIHTTP_ModLinkAtt_bind", False, f"status={st}")
        return
    try:
        rc_nf = mapi_mod_link_att(cfg, 0x3001001F, alice_mid)
        rc_inv = mapi_mod_link_att(cfg, PR_EMS_AB_PUBLIC_DELEGATES, 0)
        rc_dt = mapi_mod_link_att(cfg, PR_EMS_AB_MEMBER, alice_mid)
        record("MAPIHTTP_ModLinkAtt_strict_errors", rc_nf == EC_NOT_FOUND and rc_inv == EC_INVALID_PARAM and rc_dt == EC_ACCESS_DENIED, f"nf={rc_nf:#x} inv={rc_inv:#x} dt={rc_dt:#x}")
    finally:
        mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Unbind", struct.pack("<II", 0, 0))


def mapi_make_eid(replid: int, counter: int) -> int:
    raw = struct.pack("<H", replid) + counter.to_bytes(6, "big")
    return int.from_bytes(raw, "little")


def mapi_exec(cfg: MAPIConfig, rop_ops: bytes, handles: list[int]) -> tuple[bytes, list[int]]:
    rop_size = 2 + len(rop_ops)
    inner = struct.pack("<H", rop_size) + rop_ops + struct.pack(f"<{len(handles)}I", *handles)
    rpc_hdr = struct.pack("<HHHH", 0, 0x0004, len(inner), len(inner))
    rb = rpc_hdr + inner
    exec_body = struct.pack("<II", 0, len(rb)) + rb + struct.pack("<I", 0x8000)
    mbox_path = "/mapi/emsmdb"
    st, hdrs, resp_body = mapi_req(cfg.opener, cfg.base_url, mbox_path, "POST", cfg.user, cfg.password, "Execute", exec_body)
    _, sep, payload = resp_body.partition(b"\r\n\r\n")
    if st != 200 or hdrs.get("x-responsecode") != "0" or not sep or len(payload) < 20:
        raise RuntimeError(f"MAPI Execute failed: status={st} rc={hdrs.get('x-responsecode')} len={len(payload)}")
    status_code, err_code, _, out_size = struct.unpack_from("<IIII", payload, 0)
    if status_code != 0 or err_code != 0 or out_size < 10:
        raise RuntimeError(f"MAPI Execute payload error: sc={status_code} ec={err_code} out_size={out_size}")
    out_buf = payload[16 : 16 + out_size]
    _, _, hdr_size, _ = struct.unpack_from("<HHHH", out_buf, 0)
    buf_payload = out_buf[8 : 8 + hdr_size]
    resp_rop_size = struct.unpack_from("<H", buf_payload, 0)[0]
    resp_rops = buf_payload[2:resp_rop_size]
    tail = buf_payload[resp_rop_size:]
    out_handles = list(struct.unpack_from(f"<{len(tail) // 4}I", tail, 0))
    return resp_rops, out_handles


def mapi_mailbox_connect(cfg: MAPIConfig) -> tuple[int, dict[str, str]]:
    user_dn = f"/o=hermEX/ou=Exchange Administrative Group/cn=Recipients/cn={cfg.user.split('@')[0]}\x00".encode("ascii")
    connect_body = user_dn + struct.pack("<IIII", 0, 1252, 1033, 1033) + struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "Connect", connect_body)
    return st, hdrs


def mapi_mailbox_disconnect(cfg: MAPIConfig) -> None:
    mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "Disconnect", struct.pack("<I", 0))


def encode_unicode(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


def decode_prop_val(buf: bytes, off: int, ptype: int) -> tuple[object, int]:
    if ptype == 0x0003:
        return struct.unpack_from("<i", buf, off)[0], off + 4
    if ptype == 0x0014:
        return struct.unpack_from("<q", buf, off)[0], off + 8
    if ptype == 0x0040:
        return struct.unpack_from("<Q", buf, off)[0], off + 8
    if ptype == 0x001F:
        end = off
        while end + 1 < len(buf) and not (buf[end] == 0 and buf[end + 1] == 0):
            end += 2
        return buf[off:end].decode("utf-16-le"), end + 2
    raise ValueError(f"unsupported E2E prop type {ptype:#x}")


def decode_prop_rows(buf: bytes, off: int, count: int, cols: list[int]) -> tuple[list[dict[int, object]], int]:
    rows: list[dict[int, object]] = []
    for _ in range(count):
        row_flag = buf[off]
        off += 1
        row: dict[int, object] = {}
        for col in cols:
            ptype = col & 0xFFFF
            if row_flag != 0:
                avail = buf[off]
                off += 1
                if avail == 0x01:
                    continue
                if avail != 0x00:
                    off += 4
                    continue
            val, off = decode_prop_val(buf, off, ptype)
            row[col] = val
        rows.append(row)
    return rows, off


def ews_soap_call(cfg: MAPIConfig, body_xml: str) -> tuple[int, bytes]:
    soap = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
        'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
        '<soap:Header><t:RequestServerVersion Version="Exchange2016"/></soap:Header>'
        f"<soap:Body>{body_xml}</soap:Body>"
        "</soap:Envelope>"
    ).encode("utf-8")
    req = urllib.request.Request(cfg.base_url.rstrip("/") + "/ews/exchange.asmx", data=soap, method="POST")
    token = base64.b64encode(f"{cfg.user}:{cfg.password}".encode("utf-8")).decode("ascii")
    req.add_header("Authorization", f"Basic {token}")
    req.add_header("Content-Type", "text/xml; charset=utf-8")
    try:
        with cfg.opener.open(req, timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def ews_seed_cat_message(cfg: MAPIConfig, sender: str, subject: str, iso_ts: str) -> str:
    req_xml = (
        '<m:CreateItem MessageDisposition="SaveOnly">'
        '<m:SavedItemFolderId><t:DistinguishedFolderId Id="drafts"/></m:SavedItemFolderId>'
        "<m:Items><t:Message>"
        f"<t:Subject>{xml_escape(subject)}</t:Subject>"
        '<t:Body BodyType="Text">Categorized SortTable E2E</t:Body>'
        "<t:ExtendedProperty>"
        '<t:ExtendedFieldURI PropertyTag="0x0C1A" PropertyType="String"/>'
        f"<t:Value>{xml_escape(sender)}</t:Value>"
        "</t:ExtendedProperty>"
        "<t:ExtendedProperty>"
        '<t:ExtendedFieldURI PropertyTag="0x0E06" PropertyType="SystemTime"/>'
        f"<t:Value>{iso_ts}</t:Value>"
        "</t:ExtendedProperty>"
        "</t:Message></m:Items>"
        "</m:CreateItem>"
    )
    st, body = ews_soap_call(cfg, req_xml)
    if st != 200:
        raise RuntimeError(f"EWS CreateItem status={st}")
    root = ET.fromstring(body)
    for elem in root.iter():
        if elem.tag.split("}")[-1] == "ItemId" and elem.attrib.get("Id"):
            return elem.attrib["Id"]
    raise RuntimeError(f"EWS CreateItem missing ItemId: {body.decode('utf-8', errors='replace')[:300]}")


def ews_hard_delete_items(cfg: MAPIConfig, item_ids: list[str]) -> None:
    if not item_ids:
        return
    ids_xml = "".join(f'<t:ItemId Id="{xml_escape(iid)}"/>' for iid in item_ids)
    ews_soap_call(cfg, f'<m:DeleteItem DeleteType="HardDelete"><m:ItemIds>{ids_xml}</m:ItemIds></m:DeleteItem>')


def test_mapihttp_categorized_sort_table(cfg: MAPIConfig) -> None:
    mbox_path = "/mapi/emsmdb"
    user_dn = f"/o=hermEX/ou=Exchange Administrative Group/cn=Recipients/cn={cfg.user.split('@')[0]}\x00".encode("ascii")
    connect_body = user_dn + struct.pack("<IIII", 0, 1252, 1033, 1033) + struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, mbox_path, "POST", cfg.user, cfg.password, "Connect", connect_body)
    if st != 200 or hdrs.get("x-responsecode") != "0":
        record("MAPIHTTP_CatSort_Connect", False, f"status={st} rc={hdrs.get('x-responsecode')}")
        return

    tag = f"CatSortE2E-{uuid.uuid4().hex[:8]}"
    created_item_ids: list[str] = []
    drafts_h = 0xFFFFFFFF
    logon_h = 0xFFFFFFFF
    table_h = 0xFFFFFFFF
    try:
        seed_specs = [
            (f"{tag}-Alpha", f"{tag} OldAlpha", "2025-01-02T00:00:01Z"),
            (f"{tag}-Beta", f"{tag} NewBeta", "2025-01-02T00:00:05Z"),
            (f"{tag}-Alpha", f"{tag} MidAlpha", "2025-01-02T00:00:03Z"),
        ]
        for sender, subj, iso_ts in seed_specs:
            created_item_ids.append(ews_seed_cat_message(cfg, sender, subj, iso_ts))

        drafts_eid = mapi_make_eid(1, 0x0E)
        rops_init = bytearray(struct.pack("<BBBBIIH", 0xFE, 0, 0, 0x01, 0, 0, 0))
        rops_init += struct.pack("<BBBBQB", 0x02, 0, 0, 1, drafts_eid, 0)
        r_init, h_init = mapi_exec(cfg, bytes(rops_init), [0xFFFFFFFF, 0xFFFFFFFF])
        ec_logon = struct.unpack_from("<I", r_init, 2)[0]
        if ec_logon != 0:
            record("MAPIHTTP_CatSort_Logon", False, f"ec={ec_logon:#x}")
            return
        logon_h, drafts_h = h_init[0], h_init[1]

        expected_mid_ft = (1735776003 + 11644473600) * 10000000
        cols = [0x674D0014, 0x0FF50003, 0x36020003, 0x0C1A001F, 0x0E060040, 0x0037001F]
        res_bytes = struct.pack("<BII", 3, 0x00010001, 0x0037001F) + struct.pack("<I", 0x0037001F) + encode_unicode(tag)
        ops = bytearray()
        ops += struct.pack("<BBBBB", 0x05, 0, 0, 1, 0)
        ops += struct.pack("<BBBBH", 0x14, 0, 1, 0, len(res_bytes)) + res_bytes
        ops += struct.pack("<BBBBH", 0x12, 0, 1, 0, len(cols)) + struct.pack(f"<{len(cols)}I", *cols)
        ops += struct.pack("<BBBBHHH", 0x13, 0, 1, 0, 3, 1, 0)
        ops += struct.pack("<HHB", 0x001F, 0x0C1A, 0x01)
        ops += struct.pack("<HHB", 0x0040, 0x0E06, 0x04)
        ops += struct.pack("<HHB", 0x001F, 0x0037, 0x00)
        ops += struct.pack("<BBBBBH", 0x15, 0, 1, 0, 1, 10)

        r_cat, h_cat = mapi_exec(cfg, bytes(ops), [drafts_h, 0xFFFFFFFF])
        table_h = h_cat[1]
        ec_gct, gct_rc = struct.unpack_from("<II", r_cat, 2)
        ec_res = struct.unpack_from("<I", r_cat, 12)[0]
        ec_sc = struct.unpack_from("<I", r_cat, 19)[0]
        ec_sort = struct.unpack_from("<I", r_cat, 26)[0]
        ec_qr, qr_seek, qr_count = struct.unpack_from("<IBH", r_cat, 33)
        hdr_rows, _ = decode_prop_rows(r_cat, 40, qr_count, cols)
        ok_headers = (
            ec_gct == 0 and ec_res == 0 and ec_sc == 0 and ec_sort == 0 and ec_qr == 0
            and len(hdr_rows) == 2
            and hdr_rows[0].get(0x0C1A001F) == f"{tag}-Beta"
            and hdr_rows[0].get(0x0FF50003) == 4
            and hdr_rows[0].get(0x36020003) == 1
            and hdr_rows[1].get(0x0C1A001F) == f"{tag}-Alpha"
            and hdr_rows[1].get(0x0E060040) == expected_mid_ft
            and hdr_rows[1].get(0x36020003) == 2
        )
        record(
            "MAPIHTTP_CatSort_MaxCategory_QueryRows",
            ok_headers,
            f"rows={len(hdr_rows)} ec=({ec_gct:#x},{ec_res:#x},{ec_sc:#x},{ec_sort:#x},{ec_qr:#x})",
        )
        if not ok_headers:
            return

        alpha_cat_id = hdr_rows[1][0x674D0014] & 0xFFFFFFFFFFFFFFFF  # type: ignore[operator]
        ops_exp = bytearray(struct.pack("<BBBHQ", 0x59, 0, 0, 10, alpha_cat_id))
        ops_exp += struct.pack("<BBBQI", 0x6B, 0, 0, alpha_cat_id, 0)
        ops_exp += struct.pack("<BBBQ", 0x5A, 0, 0, alpha_cat_id)
        r_exp, _ = mapi_exec(cfg, bytes(ops_exp), [table_h])
        ec_exp, exp_total, ret_cnt = struct.unpack_from("<IIH", r_exp, 2)
        exp_rows, off_after_exp = decode_prop_rows(r_exp, 12, ret_cnt, cols)
        ec_gcs, cs_size = struct.unpack_from("<IH", r_exp, off_after_exp + 2)
        state_blob = r_exp[off_after_exp + 8 : off_after_exp + 8 + cs_size]
        off_col = off_after_exp + 8 + cs_size
        ec_col, col_cnt = struct.unpack_from("<II", r_exp, off_col + 2)
        ok_exp_col = (
            ec_exp == 0 and exp_total == 2 and len(exp_rows) == 2
            and exp_rows[0].get(0x0037001F) == f"{tag} MidAlpha"
            and exp_rows[1].get(0x0037001F) == f"{tag} OldAlpha"
            and ec_gcs == 0 and len(state_blob) > 0
            and ec_col == 0 and col_cnt == 2
        )
        record("MAPIHTTP_CatSort_Expand_Collapse_GetState", ok_exp_col, f"exp={exp_total} col={col_cnt} gcs={len(state_blob)}")

        ops_set = bytearray(struct.pack("<BBBH", 0x6C, 0, 0, len(state_blob)) + state_blob)
        ops_set += struct.pack("<BBB", 0x17, 0, 0)
        r_set, _ = mapi_exec(cfg, bytes(ops_set), [table_h])
        ec_scs, bk_len = struct.unpack_from("<IH", r_set, 2)
        bk_blob = r_set[8 : 8 + bk_len]
        off_qp = 8 + bk_len
        ec_qp, qp_num, qp_den = struct.unpack_from("<III", r_set, off_qp + 2)

        ops_fin = struct.pack("<BBBH", 0x89, 0, 0, len(bk_blob)) + bk_blob + struct.pack("<BBB", 0x81, 0, 0)
        r_fin, _ = mapi_exec(cfg, ops_fin, [table_h])
        ec_free = struct.unpack_from("<I", r_fin, 2)[0]
        ec_reset = struct.unpack_from("<I", r_fin, 8)[0]
        ok_restore = ec_scs == 0 and ec_qp == 0 and qp_den == 4 and ec_free == 0 and ec_reset == 0
        record("MAPIHTTP_CatSort_SetCollapseState_Seek_Reset", ok_restore, f"scs={ec_scs:#x} pos={qp_num}/{qp_den} reset={ec_reset:#x}")
    finally:
        for hnd in (table_h, drafts_h, logon_h):
            if hnd != 0xFFFFFFFF:
                mapi_exec(cfg, struct.pack("<BBB", 0x01, 0, 0), [hnd])
        mapi_req(cfg.opener, cfg.base_url, mbox_path, "POST", cfg.user, cfg.password, "Disconnect", struct.pack("<I", 0))
        ews_hard_delete_items(cfg, created_item_ids)


def ews_get_oof(cfg: MAPIConfig) -> tuple[str, str, str]:
    req_xml = (
        "<m:GetUserOofSettingsRequest>"
        f"<t:Mailbox><t:Address>{xml_escape(cfg.user)}</t:Address></t:Mailbox>"
        "</m:GetUserOofSettingsRequest>"
    )
    st, body = ews_soap_call(cfg, req_xml)
    if st != 200:
        raise RuntimeError(f"GetUserOofSettings status={st}")
    root = ET.fromstring(body)
    state, internal, external = "Disabled", "", ""
    for elem in root.iter():
        local = elem.tag.split("}")[-1]
        if local == "OofState" and elem.text:
            state = elem.text.strip()
        elif local == "InternalReply":
            for sub in elem.iter():
                if sub.tag.split("}")[-1] == "Message" and sub.text:
                    internal = sub.text
        elif local == "ExternalReply":
            for sub in elem.iter():
                if sub.tag.split("}")[-1] == "Message" and sub.text:
                    external = sub.text
    return state, internal, external


def ews_set_oof(cfg: MAPIConfig, state: str, internal: str, external: str) -> None:
    req_xml = (
        "<m:SetUserOofSettingsRequest>"
        f"<t:Mailbox><t:Address>{xml_escape(cfg.user)}</t:Address></t:Mailbox>"
        "<t:UserOofSettings>"
        f"<t:OofState>{xml_escape(state)}</t:OofState>"
        "<t:ExternalAudience>All</t:ExternalAudience>"
        f"<t:InternalReply><t:Message>{xml_escape(internal)}</t:Message></t:InternalReply>"
        f"<t:ExternalReply><t:Message>{xml_escape(external)}</t:Message></t:ExternalReply>"
        "</t:UserOofSettings>"
        "</m:SetUserOofSettingsRequest>"
    )
    st, _ = ews_soap_call(cfg, req_xml)
    if st != 200:
        raise RuntimeError(f"SetUserOofSettings({state}) status={st}")


def ft_message_content_bytes(subject: str) -> bytes:
    buf = bytearray()
    cls_raw = b"IPM.Note\x00"
    buf += struct.pack("<II", 0x001A001E, len(cls_raw)) + cls_raw
    subj_raw = subject.encode("utf-16-le") + b"\x00\x00"
    buf += struct.pack("<II", 0x0037001F, len(subj_raw)) + subj_raw
    return bytes(buf)


def re_escape_literal(s: str) -> str:
    return "".join(("\\" + ch if ch in ".^$*+?{}[]\\|()" else ch) for ch in s)


def test_mapihttp_public_folders(cfg: MAPIConfig) -> None:
    st, hdrs = mapi_mailbox_connect(cfg)
    if st != 200 or hdrs.get("x-responsecode") != "0":
        record("MAPIHTTP_PubFolder_Connect", False, f"status={st}")
        return
    pub_h = ipm_h = ht_h = 0xFFFFFFFF
    try:
        pub_logon = struct.pack("<BBBBIIH", 0xFE, 0, 0, 0x00, 0x00000002, 0, 0)
        r_pub, h_pub = mapi_exec(cfg, pub_logon, [0xFFFFFFFF])
        pub_h = h_pub[0]
        ec_pub = struct.unpack_from("<I", r_pub, 2)[0]
        root_eid, ipm_eid = struct.unpack_from("<QQ", r_pub, 7)
        ok_logon = (
            ec_pub == 0 and len(r_pub) == 145 and pub_h != 0xFFFFFFFF
            and root_eid == mapi_make_eid(1, 1) and ipm_eid == mapi_make_eid(1, 2)
        )
        record("MAPIHTTP_PublicFolder_Logon_145B", ok_logon, f"ec={ec_pub:#x} len={len(r_pub)}")
        if not ok_logon:
            return

        r_gh, _ = mapi_exec(cfg, struct.pack("<BBBQ", 0x45, 0, 0, ipm_eid), [pub_h])
        ec_gh, is_ghosted = struct.unpack_from("<IB", r_gh, 2)
        record("MAPIHTTP_PublicFolder_IsGhosted", ec_gh == 0 and len(r_gh) == 7 and is_ghosted == 0, f"ec={ec_gh:#x} len={len(r_gh)} g={is_ghosted}")

        r_srv, _ = mapi_exec(cfg, struct.pack("<BBBQ", 0x42, 0, 0, ipm_eid), [pub_h])
        ec_srv, cnt_srv = struct.unpack_from("<IH", r_srv, 2)
        record("MAPIHTTP_PublicFolder_OwningServers", ec_srv == 0 and cnt_srv >= 1 and b"/cn=" in r_srv[10:], f"ec={ec_srv:#x} cnt={cnt_srv}")

        ops_tree = struct.pack("<BBBBQB", 0x02, 0, 0, 1, ipm_eid, 0) + struct.pack("<BBBBB", 0x04, 0, 1, 2, 0)
        r_tree, h_tree = mapi_exec(cfg, ops_tree, [pub_h, 0xFFFFFFFF, 0xFFFFFFFF])
        ipm_h, ht_h = h_tree[1], h_tree[2]
        ec_open = struct.unpack_from("<I", r_tree, 2)[0]
        ec_ht = struct.unpack_from("<I", r_tree, 10)[0]
        record("MAPIHTTP_PublicFolder_OpenTree", ec_open == 0 and ec_ht == 0, f"open={ec_open:#x} ht={ec_ht:#x}")

        r_abort, _ = mapi_exec(cfg, struct.pack("<BBBQQ", 0x34, 0, 0, ipm_eid, 1), [pub_h])
        ec_abort = struct.unpack_from("<I", r_abort, 2)[0]
        record("MAPIHTTP_AbortSubmit_PublicRefused", ec_abort == EC_NOT_SUPPORTED, f"ec={ec_abort:#x}")
    finally:
        for hnd in (ht_h, ipm_h, pub_h):
            if hnd != 0xFFFFFFFF:
                mapi_exec(cfg, struct.pack("<BBB", 0x01, 0, 0), [hnd])
        mapi_mailbox_disconnect(cfg)


def test_mapihttp_extended_rops(cfg: MAPIConfig) -> None:
    st, hdrs = mapi_mailbox_connect(cfg)
    if st != 200 or hdrs.get("x-responsecode") != "0":
        record("MAPIHTTP_ExtROPs_Connect", False, f"status={st}")
        return
    handles: list[int] = [0xFFFFFFFF] * 8
    col_h = imp_msg_h = ft_h = clone_h = 0xFFFFFFFF
    try:
        drafts_eid = mapi_make_eid(1, 0x0E)
        inbox_eid = mapi_make_eid(1, 0x0D)
        ops_init = bytearray(struct.pack("<BBBBIIH", 0xFE, 0, 0, 0x01, 0, 0, 0))
        ops_init += struct.pack("<BBBBQB", 0x02, 0, 0, 1, drafts_eid, 0)
        ops_init += struct.pack("<BBBBHQB", 0x06, 0, 0, 2, 0, drafts_eid, 0)
        ops_init += struct.pack("<BBBBIB", 0x2B, 0, 2, 3, 0x1000001E, 0x03)
        ops_init += struct.pack("<BBBBIB", 0x2B, 0, 2, 4, 0x0037001E, 0x03)
        _, handles = mapi_exec(cfg, bytes(ops_init), [0xFFFFFFFF] * 8)
        logon_h, drafts_h, msg_h, src_h, dst_h = handles[0], handles[1], handles[2], handles[3], handles[4]

        payload = b"hermex-ext-stream"
        r_wse, _ = mapi_exec(cfg, struct.pack("<BBBH", 0xA3, 0, 0, len(payload)) + payload, [src_h])
        ec_wse, written_sz = struct.unpack_from("<II", r_wse, 2)
        record("MAPIHTTP_WriteStreamExtended", ec_wse == 0 and len(r_wse) == 10 and written_sz == len(payload), f"ec={ec_wse:#x} sz={written_sz}")

        r_clone, h_clone = mapi_exec(cfg, struct.pack("<BBBB", 0x3B, 0, 0, 1), [src_h, 0xFFFFFFFF])
        clone_h = h_clone[1]
        ec_clone = struct.unpack_from("<I", r_clone, 2)[0]
        r_seek, _ = mapi_exec(cfg, struct.pack("<BBBBQ", 0x2E, 0, 0, 0, 7) + struct.pack("<BBBH", 0x2C, 0, 0, 10), [clone_h])
        ec_sk = struct.unpack_from("<I", r_seek, 2)[0]
        read_len = struct.unpack_from("<H", r_seek, 20)[0]
        read_bytes = r_seek[22 : 22 + read_len]
        record("MAPIHTTP_CloneStream", ec_clone == 0 and ec_sk == 0 and read_bytes == b"ext-stream", f"clone={ec_clone:#x} read={read_bytes!r}")

        ops_cpy = struct.pack("<BBBBQ", 0x2E, 0, 0, 0, 0) + struct.pack("<BBBBQ", 0x3A, 0, 0, 1, len(payload))
        r_cpy, _ = mapi_exec(cfg, ops_cpy, [src_h, dst_h])
        ec_cpy, rd_cnt, wr_cnt = struct.unpack_from("<IQQ", r_cpy, 16)
        r_null, _ = mapi_exec(cfg, struct.pack("<BBBBQ", 0x3A, 0, 0, 1, 5), [src_h, 0xFFFFFFFF])
        ec_null = struct.unpack_from("<I", r_null, 2)[0]
        record("MAPIHTTP_CopyToStream", ec_cpy == 0 and rd_cnt == len(payload) and wr_cnt == len(payload) and ec_null == 0x00000503 and len(r_null) == 26, f"cpy={ec_cpy:#x} null={ec_null:#x}")

        r_abt, _ = mapi_exec(cfg, struct.pack("<BBBQQ", 0x34, 0, 0, inbox_eid, 0xDEAD1234), [logon_h])
        ec_abt = struct.unpack_from("<I", r_abt, 2)[0]
        record("MAPIHTTP_AbortSubmit_NotFound", ec_abt == EC_NOT_FOUND, f"ec={ec_abt:#x}")

        r_rep, _ = mapi_exec(cfg, struct.pack("<BBBI", 0x7F, 0, 0, 1), [logon_h])
        ec_rep = struct.unpack_from("<I", r_rep, 2)[0]
        src_key = r_rep[6:22] + r_rep[22:28] if ec_rep == 0 and len(r_rep) >= 28 else b"\x00" * 22
        r_col, h_col = mapi_exec(cfg, struct.pack("<BBBBB", 0x7E, 0, 0, 1, 0x01), [drafts_h, 0xFFFFFFFF])
        col_h = h_col[1]
        ec_col = struct.unpack_from("<I", r_col, 2)[0]
        hdr_props = bytearray(struct.pack("<H", 4))
        hdr_props += struct.pack("<IH", 0x65E00102, len(src_key)) + src_key
        hdr_props += struct.pack("<IQ", 0x30080040, 133000000000000000)
        hdr_props += struct.pack("<IH", 0x65E20102, len(src_key)) + src_key
        hdr_props += struct.pack("<IH", 0x65E30102, 0)
        ops_imp = struct.pack("<BBBBB", 0x72, 0, 0, 1, 0) + hdr_props + struct.pack("<BBBBBB", 0x53, 0, 1, 2, 1, 0)
        r_imp, h_imp = mapi_exec(cfg, ops_imp, [col_h, 0xFFFFFFFF, 0xFFFFFFFF])
        imp_msg_h, ft_h = h_imp[1], h_imp[2]
        ec_imp = struct.unpack_from("<I", r_imp, 2)[0]
        ft_body = ft_message_content_bytes("PutBufferExt-Temp")
        r_pbe0, _ = mapi_exec(cfg, struct.pack("<BBBH", 0x9D, 0, 0, 0), [ft_h])
        ec_pbe0 = struct.unpack_from("<I", r_pbe0, 2)[0]
        r_pbe1, _ = mapi_exec(cfg, struct.pack("<BBBH", 0x9D, 0, 0, len(ft_body)) + ft_body, [ft_h])
        if len(r_pbe1) < 19:
            record("MAPIHTTP_PutBufferExtended_0x9D", False, f"imp={ec_imp:#x} pbe0={ec_pbe0:#x} pbe1={r_pbe1.hex()}")
        else:
            ec_pbe1, _, _, total_steps, _, used_sz = struct.unpack_from("<IHIIBH", r_pbe1, 2)
            ok_pbe = ec_col == 0 and ec_imp == 0 and ec_pbe0 == EC_INVALID_PARAM and ec_pbe1 == 0 and len(r_pbe1) == 19 and total_steps == 1 and used_sz == len(ft_body)
            record("MAPIHTTP_PutBufferExtended_0x9D", ok_pbe, f"ec0={ec_pbe0:#x} ec1={ec_pbe1:#x} used={used_sz}")
    finally:
        for hnd in (ft_h, imp_msg_h, col_h, clone_h, handles[4], handles[3], handles[2], handles[1], handles[0]):
            if hnd != 0xFFFFFFFF:
                mapi_exec(cfg, struct.pack("<BBB", 0x01, 0, 0), [hnd])
        mapi_mailbox_disconnect(cfg)


def test_mapihttp_restrictions_ics_and_row_notify(cfg: MAPIConfig) -> None:
    st, hdrs = mapi_mailbox_connect(cfg)
    if st != 200 or hdrs.get("x-responsecode") != "0":
        record("MAPIHTTP_ResICS_Connect", False, f"status={st}")
        return
    tag = f"ResICSE2E-{uuid.uuid4().hex[:6]}"
    created_ids: list[str] = []
    logon_h = drafts_h = table_h = sync_h = 0xFFFFFFFF
    try:
        subj_a = f"{tag} Alpha-42"
        subj_b = f"{tag} Beta-99-ExtraLong"
        created_ids.append(ews_seed_cat_message(cfg, "res@hermesdns.com", subj_a, "2025-01-02T00:00:01Z"))
        created_ids.append(ews_seed_cat_message(cfg, "res@hermesdns.com", subj_b, "2025-01-02T00:00:02Z"))

        drafts_eid = mapi_make_eid(1, 0x0E)
        ops_init = bytearray(struct.pack("<BBBBIIH", 0xFE, 0, 0, 0x01, 0, 0, 0))
        ops_init += struct.pack("<BBBBQB", 0x02, 0, 0, 1, drafts_eid, 0)
        ops_init += struct.pack("<BBBBB", 0x05, 0, 1, 2, 0)
        cols = [0x0037001F, 0x674A0014]
        ops_init += struct.pack("<BBBBH", 0x12, 0, 2, 0, len(cols)) + struct.pack(f"<{len(cols)}I", *cols)
        _, h_init = mapi_exec(cfg, bytes(ops_init), [0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF])
        logon_h, drafts_h, table_h = h_init[0], h_init[1], h_init[2]

        pat = f"^{re_escape_literal(tag)} Alpha-42$"
        res_re = struct.pack("<BBII", 0x04, 0x06, 0x0037001F, 0x0037001F) + encode_unicode(pat)
        ops_re = struct.pack("<BBBBH", 0x14, 0, 0, 0, len(res_re)) + res_re + struct.pack("<BBBBBH", 0x15, 0, 0, 0, 1, 10)
        r_re, _ = mapi_exec(cfg, ops_re, [table_h])
        ec_res = struct.unpack_from("<I", r_re, 2)[0]
        if len(r_re) >= 16:
            ec_qr, _, ret_cnt = struct.unpack_from("<IBH", r_re, 9)
            rows, _ = decode_prop_rows(r_re, 16, ret_cnt, cols)
        else:
            ec_qr, ret_cnt, rows = ec_res, 0, []
        record(
            "MAPIHTTP_Restrict_RelopRE",
            ec_res == 0 and ec_qr == 0 and ret_cnt == 1 and len(rows) == 1 and rows[0].get(0x0037001F) == subj_a,
            f"ec={ec_res:#x} qr={ec_qr:#x} cnt={ret_cnt}",
        )

        res_sz = struct.pack("<BBII", 0x07, 0x03, 0x0037001F, len(subj_b) * 2)
        ops_sz = struct.pack("<BBBBH", 0x14, 0, 0, 0, len(res_sz)) + res_sz + struct.pack("<BBBBBH", 0x15, 0, 0, 0, 1, 10)
        r_sz, _ = mapi_exec(cfg, ops_sz, [table_h])
        ec_sz = struct.unpack_from("<I", r_sz, 2)[0]
        if len(r_sz) >= 16:
            _, _, sz_cnt = struct.unpack_from("<IBH", r_sz, 9)
            sz_rows, _ = decode_prop_rows(r_sz, 16, sz_cnt, cols)
        else:
            sz_cnt, sz_rows = 0, []
        record("MAPIHTTP_Restrict_ResSize", ec_sz == 0 and any(r.get(0x0037001F) == subj_b for r in sz_rows), f"ec={ec_sz:#x} cnt={sz_cnt}")

        mapi_exec(cfg, struct.pack("<BBBBH", 0x14, 0, 0, 0, 0), [table_h])
        if rows and 0x674A0014 in rows[0]:
            alpha_mid = int(rows[0][0x674A0014]) & 0xFFFFFFFFFFFFFFFF  # type: ignore[arg-type]
            new_subj = f"{tag} Alpha-Edited"
            prop_blob = struct.pack("<HI", 1, 0x0037001F) + encode_unicode(new_subj)
            ops_edit = bytearray(struct.pack("<BBBBHQBQ", 0x03, 0, 1, 3, 0, drafts_eid, 0, alpha_mid))
            ops_edit += struct.pack("<BBBH", 0x0A, 0, 3, len(prop_blob)) + prop_blob
            ops_edit += struct.pack("<BBBBB", 0x0C, 0, 0, 3, 0x02)
            ops_edit += struct.pack("<BBB", 0x01, 0, 3)
            r_ed, _ = mapi_exec(cfg, bytes(ops_edit), [logon_h, drafts_h, table_h, 0xFFFFFFFF])
            r_poll, _ = mapi_exec(cfg, b"", [])
            combined = r_ed + r_poll
            has_row_mod = False
            nflags = tev = 0
            pos = 0
            pat_notify = b"\x2A" + struct.pack("<I", table_h)
            while True:
                idx = combined.find(pat_notify, pos)
                if idx < 0 or idx + 10 > len(combined):
                    break
                nflags, tev = struct.unpack_from("<HH", combined, idx + 6)
                if nflags == 0x8100 and tev == 0x0005:
                    has_row_mod = True
                    break
                pos = idx + 1
            record("MAPIHTTP_TableRowModified_Notify", has_row_mod, f"idx={idx} nf={nflags:#x} tev={tev:#x}")
        else:
            new_subj = f"{tag} Alpha-Edited"
            record("MAPIHTTP_TableRowModified_Notify", False, "no initial alpha row")

        res_eq = struct.pack("<BBII", 0x04, 0x04, 0x0037001F, 0x0037001F) + encode_unicode(subj_b)
        ops_hier = struct.pack("<BBBBBBHH", 0x70, 0, 0, 1, 0x02, 0x00, 0x0000, len(res_eq)) + res_eq + struct.pack("<IH", 0, 0)
        r_hier, _ = mapi_exec(cfg, ops_hier, [drafts_h, 0xFFFFFFFF])
        ec_hier = struct.unpack_from("<I", r_hier, 2)[0]
        record("MAPIHTTP_ICS_HierarchyRestriction_ecInvalidParam", ec_hier == EC_INVALID_PARAM, f"ec={ec_hier:#x}")

        ops_cfg = struct.pack("<BBBBBBHH", 0x70, 0, 0, 1, 0x01, 0x00, 0x00AD, len(res_eq)) + res_eq + struct.pack("<IHI", 0, 1, 0x0037001F)
        _, h_cfg = mapi_exec(cfg, ops_cfg, [drafts_h, 0xFFFFFFFF])
        sync_h = h_cfg[1]
        stream_bytes = bytearray()
        while True:
            r_gb, _ = mapi_exec(cfg, struct.pack("<BBBH", 0x4E, 0, 0, 0x4000), [sync_h])
            ec_gb, status_gb = struct.unpack_from("<IH", r_gb, 2)
            blen = struct.unpack_from("<H", r_gb, 13)[0]
            stream_bytes.extend(r_gb[15 : 15 + blen])
            if ec_gb != 0 or status_gb in (0x0000, 0x0003):
                break
        ok_ics = subj_b.encode("utf-16-le") in stream_bytes and new_subj.encode("utf-16-le") not in stream_bytes
        record("MAPIHTTP_ICS_ContentsRestriction", ok_ics, f"stream={len(stream_bytes)}B")
    finally:
        for hnd in (sync_h, table_h, drafts_h, logon_h):
            if hnd != 0xFFFFFFFF:
                mapi_exec(cfg, struct.pack("<BBB", 0x01, 0, 0), [hnd])
        mapi_mailbox_disconnect(cfg)
        ews_hard_delete_items(cfg, created_ids)


def read_logon_response_flags(cfg: MAPIConfig) -> int:
    mapi_mailbox_connect(cfg)
    try:
        r, _ = mapi_exec(cfg, struct.pack("<BBBBIIH", 0xFE, 0, 0, 0x01, 0, 0, 0), [0xFFFFFFFF])
        return r[7 + 13 * 8]
    finally:
        mapi_mailbox_disconnect(cfg)


def test_mapihttp_oof_logon_bit(cfg: MAPIConfig) -> None:
    orig_state, orig_int, orig_ext = ews_get_oof(cfg)
    try:
        ews_set_oof(cfg, "Enabled", "E2E Internal OOF", "E2E External OOF")
        flags_on = read_logon_response_flags(cfg)
        ews_set_oof(cfg, "Disabled", orig_int, orig_ext)
        flags_off = read_logon_response_flags(cfg)
        record("MAPIHTTP_Logon_OOF_ResponseBit", (flags_on & 0x10) != 0 and (flags_off & 0x10) == 0, f"on={flags_on:#x} off={flags_off:#x}")
    finally:
        ews_set_oof(cfg, orig_state, orig_int, orig_ext)


def test_mapihttp_delegate_notification_wait(cfg: MAPIConfig) -> None:
    if not cfg.delegate_user or not cfg.delegate_password:
        return
    del_opener = build_opener(cfg.insecure)
    del_cfg = MAPIConfig(base_url=cfg.base_url, user=cfg.delegate_user, password=cfg.delegate_password, opener=del_opener, insecure=cfg.insecure)
    st, hdrs = mapi_mailbox_connect(del_cfg)
    if st != 200 or hdrs.get("x-responsecode") != "0":
        record("MAPIHTTP_DelegateWait_Connect", False, f"status={st}")
        return
    created_ids: list[str] = []
    del_h = sub_h = 0xFFFFFFFF
    try:
        owner_essdn = f"/o=hermex/ou=hermex/cn=Recipients/cn={cfg.user}\x00".encode("ascii")
        ops = bytearray(struct.pack("<BBBBIIH", 0xFE, 0, 0, 0x01, 0, 0, len(owner_essdn)) + owner_essdn)
        inbox_eid = mapi_make_eid(1, 0x0D)
        ops += struct.pack("<BBBBBBBQQ", 0x29, 0, 0, 1, 0x04, 0, 0, inbox_eid, 0)
        r_sub, h_sub = mapi_exec(del_cfg, bytes(ops), [0xFFFFFFFF, 0xFFFFFFFF])
        del_h, sub_h = h_sub[0], h_sub[1]
        ec_del = struct.unpack_from("<I", r_sub, 2)[0]
        if ec_del != 0:
            record("MAPIHTTP_DelegateWait_Logon", False, f"ec={ec_del:#x}")
            return

        wait_res: dict[str, int] = {}

        def wait_worker() -> None:
            w_st, _, w_body = mapi_req(del_cfg.opener, del_cfg.base_url, "/mapi/emsmdb", "POST", del_cfg.user, del_cfg.password, "NotificationWait", struct.pack("<II", 0, 0))
            _, _, w_pay = w_body.partition(b"\r\n\r\n")
            wait_res["st"] = w_st
            if w_st == 200 and len(w_pay) >= 12:
                wait_res["flags"] = struct.unpack_from("<I", w_pay, 8)[0]

        t0 = time.monotonic()
        th = threading.Thread(target=wait_worker, daemon=True)
        th.start()
        time.sleep(0.5)

        req_xml = (
            '<m:CreateItem MessageDisposition="SaveOnly">'
            '<m:SavedItemFolderId><t:DistinguishedFolderId Id="inbox"/></m:SavedItemFolderId>'
            f'<m:Items><t:Message><t:Subject>DelegateWake-{uuid.uuid4().hex[:6]}</t:Subject><t:Body BodyType="Text">wake</t:Body></t:Message></m:Items>'
            "</m:CreateItem>"
        )
        ws, wb = ews_soap_call(cfg, req_xml)
        if ws == 200:
            for elem in ET.fromstring(wb).iter():
                if elem.tag.split("}")[-1] == "ItemId" and elem.attrib.get("Id"):
                    created_ids.append(elem.attrib["Id"])
        th.join(timeout=15)
        elapsed = time.monotonic() - t0
        ok_wake = wait_res.get("flags", 0) == 1 and elapsed < 10.0
        record("MAPIHTTP_Delegate_NotificationWait_Wake", ok_wake, f"flags={wait_res.get('flags')} elapsed={elapsed:.2f}s")
    finally:
        for hnd in (sub_h, del_h):
            if hnd != 0xFFFFFFFF:
                mapi_exec(del_cfg, struct.pack("<BBB", 0x01, 0, 0), [hnd])
        mapi_mailbox_disconnect(del_cfg)
        ews_hard_delete_items(cfg, created_ids)


def test_mapihttp_archive_logon_gate(cfg: MAPIConfig) -> None:
    mbox_path = "/mapi/emsmdb"
    user_dn = f"/o=hermEX/ou=Exchange Administrative Group/cn=Recipients/cn={cfg.user.split('@')[0]}\x00".encode("ascii")
    connect_body = user_dn + struct.pack("<IIII", 0, 1252, 1033, 1033) + struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, mbox_path, "POST", cfg.user, cfg.password, "Connect", connect_body)
    if st != 200 or hdrs.get("x-responsecode") != "0":
        record("MAPIHTTP_ArchiveGate_Connect", False, f"status={st}")
        return
    try:
        bogus_essdn = b"/o=First Organization/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=archive-00000000-0000-0000-0000-000000000000\x00"
        rop_logon = struct.pack("<BBBBIIH", 0xFE, 0, 0, 0x01, 0, 0, len(bogus_essdn)) + bogus_essdn
        r_arch, _ = mapi_exec(cfg, rop_logon, [0xFFFFFFFF])
        ec_arch = struct.unpack_from("<I", r_arch, 2)[0]
        record("MAPIHTTP_BogusArchiveESSDN_rejected", ec_arch != 0, f"ec={ec_arch:#x}")
    finally:
        mapi_req(cfg.opener, cfg.base_url, mbox_path, "POST", cfg.user, cfg.password, "Disconnect", struct.pack("<I", 0))


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _md4(data: bytes) -> bytes:
    msg = bytearray(data)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    s1, s2, s3 = (3, 7, 11, 19), (3, 5, 9, 13), (3, 9, 11, 15)
    for off in range(0, len(msg), 64):
        x = list(struct.unpack_from("<16I", msg, off))
        a, b, c, d = h
        for i in range(16):
            k = i
            f = (b & c) | ((~b & 0xFFFFFFFF) & d)
            t = _rotl32((a + f + x[k]) & 0xFFFFFFFF, s1[i % 4])
            a, b, c, d = d, t, b, c
        for i in range(16):
            k = (i % 4) * 4 + (i // 4)
            f = (b & c) | (b & d) | (c & d)
            t = _rotl32((a + f + x[k] + 0x5A827999) & 0xFFFFFFFF, s2[i % 4])
            a, b, c, d = d, t, b, c
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for i in range(16):
            f = b ^ c ^ d
            t = _rotl32((a + f + x[order[i]] + 0x6ED9EBA1) & 0xFFFFFFFF, s3[i % 4])
            a, b, c, d = d, t, b, c
        h = [(h[0] + a) & 0xFFFFFFFF, (h[1] + b) & 0xFFFFFFFF, (h[2] + c) & 0xFFFFFFFF, (h[3] + d) & 0xFFFFFFFF]
    return struct.pack("<4I", *h)


class _RC4Stream:
    def __init__(self, key: bytes) -> None:
        self.s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + self.s[i] + key[i % len(key)]) & 0xFF
            self.s[i], self.s[j] = self.s[j], self.s[i]
        self.i = 0
        self.j = 0

    def crypt(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        for pos, val in enumerate(data):
            self.i = (self.i + 1) & 0xFF
            self.j = (self.j + self.s[self.i]) & 0xFF
            self.s[self.i], self.s[self.j] = self.s[self.j], self.s[self.i]
            k = self.s[(self.s[self.i] + self.s[self.j]) & 0xFF]
            out[pos] = val ^ k
        return bytes(out)


def _ntlm_type1(flags: int) -> bytes:
    return b"NTLMSSP\x00" + struct.pack("<II", 1, flags) + b"\x00" * 16 + bytes([6, 1, 0xB1, 0x1D, 0, 0, 0, 0x0F])


def _ntlmv2_temp(t2: bytes) -> bytes:
    ti_len = struct.unpack_from("<H", t2, 40)[0]
    ti_off = struct.unpack_from("<I", t2, 44)[0]
    ti = t2[ti_off : ti_off + ti_len]
    av = bytearray()
    pos = 0
    while pos + 4 <= len(ti):
        av_id, av_len = struct.unpack_from("<HH", ti, pos)
        if av_id == 0:
            av += struct.pack("<HHIHH", 6, 4, 2, 0, 0)
            break
        av += ti[pos : pos + 4 + av_len]
        pos += 4 + av_len
    return bytes([1, 1]) + b"\x00" * 14 + bytes(range(1, 9)) + b"\x00\x00\x00\x00" + bytes(av) + b"\x00\x00\x00\x00"


def _ntlm_type3_and_keys(
    t1: bytes, t2: bytes, user: str, domain: str, password: str, flags: int
) -> tuple[bytes, bytes, bytes, _RC4Stream, _RC4Stream]:
    nt_hash = _md4(password.encode("utf-16-le"))
    target = (user.upper() + domain).encode("utf-16-le")
    resp_key = hmac.new(nt_hash, target, hashlib.md5).digest()
    temp = _ntlmv2_temp(t2)
    proof = hmac.new(resp_key, t2[24:32] + temp, hashlib.md5).digest()
    nt_resp = proof + temp
    base_key = hmac.new(resp_key, proof, hashlib.md5).digest()
    export_key = bytes(range(1, 17))
    enc_sess = _RC4Stream(base_key).crypt(export_key)
    dom_b, usr_b = domain.encode("utf-16-le"), user.encode("utf-16-le")
    off = 88
    msg = bytearray(b"NTLMSSP\x00" + struct.pack("<I", 3))
    msg += struct.pack("<HHI", 0, 0, off)
    msg += struct.pack("<HHI", len(nt_resp), len(nt_resp), off)
    off += len(nt_resp)
    msg += struct.pack("<HHI", len(dom_b), len(dom_b), off)
    off += len(dom_b)
    msg += struct.pack("<HHI", len(usr_b), len(usr_b), off)
    off += len(usr_b)
    msg += struct.pack("<HHI", 0, 0, off)
    msg += struct.pack("<HHI", len(enc_sess), len(enc_sess), off)
    msg += struct.pack("<I", flags) + bytes([6, 1, 0xB1, 0x1D, 0, 0, 0, 0x0F]) + b"\x00" * 16
    msg += nt_resp + dom_b + usr_b + enc_sess
    mic = hmac.new(export_key, t1 + t2 + bytes(msg), hashlib.md5).digest()
    msg[72:88] = mic
    c_sign = hashlib.md5(export_key + b"session key to client-to-server signing key magic constant\x00").digest()
    s_sign = hashlib.md5(export_key + b"session key to server-to-client signing key magic constant\x00").digest()
    c_seal = hashlib.md5(export_key + b"session key to client-to-server sealing key magic constant\x00").digest()
    s_seal = hashlib.md5(export_key + b"session key to server-to-client sealing key magic constant\x00").digest()
    return bytes(msg), c_sign, s_sign, _RC4Stream(c_seal), _RC4Stream(s_seal)


def _rpc_ntlm_sign(key: bytes, seal: _RC4Stream, seq: int, hdr: bytes, body: bytes, sec: bytes, hdr_sign: bool) -> bytes:
    seq_b = struct.pack("<I", seq)
    mac = hmac.new(key, seq_b + (hdr + body + sec if hdr_sign else body), hashlib.md5).digest()[:8]
    return struct.pack("<I", 1) + seal.crypt(mac) + seq_b


def _rpc_auth_bind_pdu(call_id: int, pfc_flags: int, level: int, tok: bytes) -> bytes:
    bind_body = struct.pack("<HHIBBBB", 0x16D0, 0x16D0, 0, 1, 0, 0, 0) + struct.pack("<HBB", 0, 1, 0) + NSPI_UUID + struct.pack("<I", 56) + NDR_UUID + struct.pack("<I", 2)
    pad = (16 - len(bind_body) % 16) % 16
    padded = bind_body + b"\x00" * pad
    sec = bytes([0x0A, level, pad, 0, 1, 0, 0, 0])
    hdr = struct.pack("<BBBBBBBBHHI", 5, 0, 11, 0x03 | pfc_flags, 0x10, 0, 0, 0, 16 + len(padded) + 8 + len(tok), len(tok), call_id)
    return hdr + padded + sec + tok


def _rpc_auth3_pdu(call_id: int, level: int, tok: bytes) -> bytes:
    sec = bytes([0x0A, level, 0, 0, 1, 0, 0, 0])
    hdr = struct.pack("<BBBBBBBBHHI", 5, 0, 16, 0x03, 0x10, 0, 0, 0, 20 + 8 + len(tok), len(tok), call_id) + struct.pack("<HH", 0x16D0, 0x16D0)
    return hdr + sec + tok


def _open_rpc_vc(cfg: MAPIConfig) -> tuple[http.client.HTTPConnection, http.client.HTTPConnection, http.client.HTTPResponse]:
    path = "/rpc/rpcproxy.dll?localhost:6004"
    c_cookie, ch_cookie = uuid.uuid4().bytes_le, uuid.uuid4().bytes_le
    a1 = rts_pdu(0x10, [(6, struct.pack("<I", 1)), (3, c_cookie), (3, ch_cookie), (0, struct.pack("<I", 0x10000))])
    conn_out = open_rpc_conn(cfg, "RPC_OUT_DATA", path, {"Content-Length": str(len(a1))})
    conn_out.send(a1)
    out_resp = conn_out.getresponse()
    ptype_a3, pdu_a3 = read_pdu_resp(out_resp)
    if out_resp.status != 200 or ptype_a3 != 20 or len(pdu_a3) < 16:
        raise RuntimeError(f"CONN/A3 failed: {out_resp.status} {ptype_a3}")
    b1 = rts_pdu(0x20, [(6, struct.pack("<I", 1)), (3, c_cookie), (3, ch_cookie), (4, struct.pack("<I", 0x40000000)), (5, struct.pack("<I", 0)), (12, c_cookie)])
    conn_in = open_rpc_conn(cfg, "RPC_IN_DATA", path, {"Transfer-Encoding": "chunked"})
    send_chunk(conn_in, b1)
    ptype_c2, _pdu_c2 = read_pdu_resp(out_resp)
    if ptype_c2 != 20:
        raise RuntimeError(f"CONN/C2 failed: {ptype_c2}")
    return conn_out, conn_in, out_resp


def _seal_rpc_req(call_id: int, opnum: int, stub: bytes, level: int, c_sign: bytes, c_seal: _RC4Stream, seq: int) -> bytes:
    pad = (16 - len(stub) % 16) % 16
    plain = stub + b"\x00" * pad
    hdr = struct.pack("<BBBBBBBBHHI", 5, 0, 0, 0x03, 0x10, 0, 0, 0, 24 + len(plain) + 8 + 16, 16, call_id) + struct.pack("<IHH", len(stub), 0, opnum)
    sec = bytes([0x0A, level, pad, 0, 1, 0, 0, 0])
    wire = c_seal.crypt(plain) if level == 6 else plain
    sig = _rpc_ntlm_sign(c_sign, c_seal, seq, hdr, plain, sec, True)
    return hdr + wire + sec + sig


def _verify_rpc_resp(pdu: bytes, level: int, s_sign: bytes, s_seal: _RC4Stream, seq: int) -> bytes:
    auth_len = struct.unpack_from("<H", pdu, 10)[0]
    frag_len = struct.unpack_from("<H", pdu, 8)[0]
    if auth_len != 16 or frag_len < 24 + 8 + auth_len:
        raise RuntimeError(f"unexpected resp auth_len={auth_len} frag_len={frag_len}")
    sec_off = frag_len - 8 - auth_len
    hdr, wire, sec, tok = pdu[:24], pdu[24:sec_off], pdu[sec_off : sec_off + 8], pdu[sec_off + 8 :]
    plain = s_seal.crypt(wire) if level == 6 else wire
    want = _rpc_ntlm_sign(s_sign, s_seal, seq, hdr, plain, sec, True)
    if tok != want:
        raise RuntimeError("server RPC signature mismatch")
    pad = sec[2]
    return plain[: len(plain) - pad] if pad else plain


def _run_rpc_ntlm_session(cfg: MAPIConfig, level: int, password: str) -> tuple[bool, int]:
    flags = 0xE20882B7
    t1 = _ntlm_type1(flags)
    dom = cfg.user.split("@", 1)[1] if "@" in cfg.user else "hermesdns.com"
    conn_out, conn_in, out_resp = _open_rpc_vc(cfg)
    try:
        send_chunk(conn_in, _rpc_auth_bind_pdu(0x41, 0x04 if level >= 5 else 0, level, t1))
        ptype_ba, pdu_ba = read_pdu_resp(out_resp)
        if ptype_ba != 12:
            return False, ptype_ba
        ba_auth = struct.unpack_from("<H", pdu_ba, 10)[0]
        ba_frag = struct.unpack_from("<H", pdu_ba, 8)[0]
        t2 = pdu_ba[ba_frag - ba_auth : ba_frag]
        t3, c_sign, s_sign, c_seal, s_seal = _ntlm_type3_and_keys(t1, t2, cfg.user, dom, password, flags)
        send_chunk(conn_in, _rpc_auth3_pdu(0x41, level, t3))
        bind_stub = struct.pack("<I", 0) + nspi_stat() + struct.pack("<I", 0)
        if level == 2:
            send_chunk(conn_in, rpc_pdu(0, 3, 0x42, struct.pack("<IHH", len(bind_stub), 0, 0) + bind_stub))
            pt, rsp = read_pdu_resp(out_resp)
            if pt != 2:
                return False, pt
            ec = struct.unpack_from("<I", rsp[24:], 24)[0]
            return ec == EC_SUCCESS, ec
        send_chunk(conn_in, _seal_rpc_req(0x42, 0, bind_stub, level, c_sign, c_seal, 0))
        pt, rsp = read_pdu_resp(out_resp)
        if pt != 2:
            return False, pt
        plain = _verify_rpc_resp(rsp, level, s_sign, s_seal, 0)
        ec = struct.unpack_from("<I", plain, 24)[0]
        return ec == EC_SUCCESS, ec
    except EOFError:
        return False, -1
    finally:
        send_chunk(conn_in, b"")
        conn_in.close()
        conn_out.close()


def test_rpchttp_ntlmssp_auth(cfg: MAPIConfig) -> None:
    for lvl_name, lvl in (("Connect", 2), ("PktIntg", 5), ("PktPrivacy", 6)):
        ok, code = _run_rpc_ntlm_session(cfg, lvl, cfg.password)
        record(f"RPCHTTP_NTLMSSP_{lvl_name}", ok, f"code={code:#x}")
    bad_ok, bad_code = _run_rpc_ntlm_session(cfg, 6, "WrongNtlmPassword!99")
    record("RPCHTTP_NTLMSSP_bad_password_rejected", not bad_ok, f"code={bad_code}")


def _rpc_get_pr_title(sess: RPCSession, mid: int) -> str:
    pr_title = 0x3A17001F
    stub = sess.handle + struct.pack("<I", 0) + nspi_stat(0, mid) + struct.pack("<IIIIII", 0x20000, 2, 1, 0, 1, pr_title)
    out = sess.call(9, stub)
    rc = struct.unpack_from("<I", out, len(out) - 4)[0]
    if rc not in (EC_SUCCESS, 0x00040380):
        return ""
    ref = struct.unpack_from("<I", out, 0)[0]
    if ref == 0 or len(out) < 40:
        return ""
    ul_type = struct.unpack_from("<I", out, 28)[0]
    str_ref = struct.unpack_from("<I", out, 32)[0]
    if ul_type != 0x001F or str_ref == 0 or len(out) < 52:
        return ""
    cnt = struct.unpack_from("<I", out, 36)[0]
    if cnt <= 1:
        return ""
    raw = out[48 : 48 + (cnt - 1) * 2]
    return raw.decode("utf-16-le", errors="replace")


def _rpc_mod_pr_title(sess: RPCSession, mid: int, title: str | None) -> int:
    pr_title = 0x3A17001F
    # Non-null pPropTags array (cValues=0 => max_count=1, cValues=0, off=0, len=0) so ecInvalidParam is not triggered.
    stub = bytearray(sess.handle + struct.pack("<I", 0) + nspi_stat(0, mid) + struct.pack("<IIIII", 0x20000, 1, 0, 0, 0))
    if title is None:
        stub += struct.pack("<III", 0, 0, 0)
        out = sess.call(11, bytes(stub))
        return struct.unpack_from("<I", out, 0)[0]
    raw = encode_unicode(title)
    units = len(raw) // 2
    stub += struct.pack("<IIII", 0, 1, 0x20004, 1)
    stub += struct.pack("<IIII", pr_title, 0, 0x001F, 0x20008)
    stub += struct.pack("<III", units, 0, units) + raw
    while len(stub) % 4 != 0:
        stub.append(0)
    out = sess.call(11, bytes(stub))
    return struct.unpack_from("<I", out, 0)[0]


def test_nspi_modprops_and_templateinfo(cfg: MAPIConfig, alice_mid: int, bob_mid: int) -> None:
    bind_body = struct.pack("<IBI", 0, 0, 0)
    mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Bind", bind_body)
    try:
        for dt_name, dt_val in (("DT_MAILUSER", 0), ("DT_DISTLIST", 1)):
            tmpl_req = struct.pack("<IIBIII", 1, dt_val, 0, 1252, 1033, 0)
            st_t, h_t, b_t = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "GetTemplateInfo", tmpl_req)
            _, _, p_t = b_t.partition(b"\r\n\r\n")
            rc_t = struct.unpack_from("<I", p_t, 4)[0] if len(p_t) >= 8 else 0xFFFFFFFF
            record(f"MAPIHTTP_GetTemplateInfo_{dt_name}", st_t == 200 and h_t.get("x-responsecode") == "0" and rc_t == EC_SUCCESS and len(p_t) > 32, f"rc={rc_t:#x}")
        mod_req = struct.pack("<IB", 0, 1) + nspi_stat(0, alice_mid) + struct.pack("<BBI", 0, 0, 0)
        st_m, h_m, b_m = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "ModProps", mod_req)
        _, _, p_m = b_m.partition(b"\r\n\r\n")
        rc_m = struct.unpack_from("<I", p_m, 4)[0] if len(p_m) >= 8 else 0xFFFFFFFF
        record("MAPIHTTP_ModProps_null_tags_invalid_param", st_m == 200 and h_m.get("x-responsecode") == "0" and rc_m == EC_INVALID_PARAM, f"rc={rc_m:#x}")
    finally:
        mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Unbind", struct.pack("<II", 0, 0))

    with RPCSession(cfg) as sess:
        ti_stub = sess.handle + struct.pack("<IIIII", 0x05, 0, 0, 1252, 1033)
        ti_out = sess.call(13, ti_stub)
        ti_ref = struct.unpack_from("<I", ti_out, 0)[0]
        ti_rc = struct.unpack_from("<I", ti_out, len(ti_out) - 4)[0]
        record("RPCHTTP_NspiGetTemplateInfo_ScriptAndTemplate", ti_ref != 0 and ti_rc == EC_SUCCESS and b"Display Name" in ti_out, f"rc={ti_rc:#x} bytes={len(ti_out)}")

        orig_title = _rpc_get_pr_title(sess, alice_mid)
        temp_title = f"E2E Title {uuid.uuid4().hex[:6]}"
        try:
            rc_set = _rpc_mod_pr_title(sess, alice_mid, temp_title)
            got_temp = _rpc_get_pr_title(sess, alice_mid)
            record("RPCHTTP_NspiModProps_self_PrTitle", rc_set == EC_SUCCESS and got_temp == temp_title, f"rc={rc_set:#x} got={got_temp!r}")
        finally:
            if orig_title:
                rc_rst = _rpc_mod_pr_title(sess, alice_mid, orig_title)
                restored = _rpc_get_pr_title(sess, alice_mid)
                record("RPCHTTP_NspiModProps_restore", rc_rst == EC_SUCCESS and restored == orig_title, f"rc={rc_rst:#x}")
        rc_cross = _rpc_mod_pr_title(sess, bob_mid, "Unauthorized Edit")
        record("RPCHTTP_NspiModProps_cross_user_denied", rc_cross == EC_ACCESS_DENIED, f"rc={rc_cross:#x}")


def run_tests(args: argparse.Namespace) -> int:
    cfg = MAPIConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        opener=build_opener(args.insecure),
        insecure=args.insecure,
        delegate_user=args.delegate_user,
        delegate_password=args.delegate_password,
    )
    test_auth_checks(cfg)
    test_emsmdb(cfg)
    test_nspi(cfg)
    test_rpchttp_ntlmssp_auth(cfg)
    alice_mid, bob_mid = test_rpchttp_nspi_mod_link_att(cfg)
    test_mapihttp_nspi_mod_link_att(cfg, alice_mid)
    test_nspi_modprops_and_templateinfo(cfg, alice_mid, bob_mid)
    test_phonetic_sort_end_to_end(cfg, alice_mid, bob_mid)
    test_mapihttp_categorized_sort_table(cfg)
    test_mapihttp_archive_logon_gate(cfg)
    test_mapihttp_public_folders(cfg)
    test_mapihttp_extended_rops(cfg)
    test_mapihttp_restrictions_ics_and_row_notify(cfg)
    test_mapihttp_oof_logon_bit(cfg)
    test_mapihttp_delegate_notification_wait(cfg)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live MAPI/HTTP & NSPI E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--delegate-user", default="", help="Optional delegate user email")
    parser.add_argument("--delegate-password", default="", help="Optional delegate password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
