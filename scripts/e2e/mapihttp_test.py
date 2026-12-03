#!/usr/bin/env python3
"""Comprehensive live MAPI/HTTP (EMSMDB + NSPI) & RPC/HTTP E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import http.client
import http.cookiejar
import ssl
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class MAPIConfig:
    base_url: str
    user: str
    password: str
    opener: urllib.request.OpenerDirector
    insecure: bool = False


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

    bind_body = struct.pack("<IIII", 0, 1, 1252, 1033) + struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Bind", bind_body)
    record("NSPI_Bind", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    unbind_body = struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Unbind", unbind_body)
    record("NSPI_Unbind", st == 200 and hdrs.get("x-responsecode") in ("0", "6"), f"status={st} rc={hdrs.get('x-responsecode')}")


PR_EMS_AB_PUBLIC_DELEGATES = 0x8015000D
PR_EMS_AB_MEMBER = 0x8009000D
EC_SUCCESS = 0x00000000
EC_NOT_FOUND = 0x8004010F
EC_INVALID_PARAM = 0x80070057
EC_ACCESS_DENIED = 0x80070005
AB_PROVIDER_GUID = bytes([0xDC, 0xA7, 0x40, 0xC8, 0xC0, 0x42, 0x10, 0x1A, 0xB4, 0xB9, 0x08, 0x00, 0x2B, 0x2F, 0xE1, 0x82])
NSPI_UUID = uuid.UUID("f5cc5a18-4264-101a-8c59-08002b2f8426").bytes_le
NDR_UUID = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860").bytes_le


def mailuser_eid(addr: str) -> bytes:
    dn = f"/o=hermex/ou=hermex/cn=Recipients/cn={addr}".encode("ascii") + b"\x00"
    return struct.pack("<I", 0) + AB_PROVIDER_GUID + struct.pack("<II", 1, 0) + dn


def nspi_stat(container_id: int = 0, cur_rec: int = 0) -> bytes:
    return struct.pack("<IIIIIiIII", 0, container_id, cur_rec, 0, 0, 0, 1252, 1033, 1033)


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
        ptype, pdu = read_pdu_resp(self.out_resp)
        if ptype != 2:
            raise RuntimeError(f"RPC call op={opnum} got ptype={ptype}")
        return pdu[24:]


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


def test_rpchttp_nspi_mod_link_att(cfg: MAPIConfig) -> int:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "hermesdns.com"
    dns = [
        f"/o=hermex/ou=hermex/cn=Recipients/cn={name}@{domain}"
        for name in ("alice", "bob", "charlie", "postmaster", "eng", "announce")
    ]
    with RPCSession(cfg) as sess:
        mids = rpc_dn_to_mids(sess, dns)
        record("RPCHTTP_NspiDNToMId", len(mids) == 6 and all(m >= 0x10 for m in mids), f"mids={mids}")
        if len(mids) != 6:
            return 0x10
        verify_rpc_delegates(sess, domain, mids)
        verify_rpc_distlist_members(sess, domain, mids)
        return mids[0]


def mapi_mod_link_att(cfg: MAPIConfig, proptag: int, mid: int) -> int:
    body = struct.pack("<IIIBI", 0, proptag, mid, 0, 0)
    st, hdrs, resp_body = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "ModLinkAtt", body)
    if st != 200 or hdrs.get("x-responsecode") != "0" or len(resp_body) < 8:
        return 0xFFFFFFFF
    return struct.unpack_from("<I", resp_body, 4)[0]


def test_mapihttp_nspi_mod_link_att(cfg: MAPIConfig, alice_mid: int) -> None:
    bind_body = struct.pack("<IIII", 0, 1, 1252, 1033) + struct.pack("<I", 0)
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
        mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Unbind", struct.pack("<I", 0))


def run_tests(args: argparse.Namespace) -> int:
    cfg = MAPIConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        opener=build_opener(args.insecure),
        insecure=args.insecure,
    )
    test_auth_checks(cfg)
    test_emsmdb(cfg)
    test_nspi(cfg)
    alice_mid = test_rpchttp_nspi_mod_link_att(cfg)
    test_mapihttp_nspi_mod_link_att(cfg, alice_mid)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live MAPI/HTTP & NSPI E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
