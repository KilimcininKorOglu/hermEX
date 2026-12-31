#!/usr/bin/env python3
"""Live E2E verification for read-only RFC 4511 LDAPv3 / LDAPS GAL export server."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import socket
import ssl
import sys
import urllib.error
import urllib.request
import uuid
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


def ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def ber_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + ber_len(len(body)) + body


def ber_int(val: int) -> bytes:
    return ber_tlv(0x02, val.to_bytes(max(1, (val.bit_length() + 8) // 8), "big", signed=True))


def ber_enum(val: int) -> bytes:
    return ber_tlv(0x0A, bytes([val]))


def ber_str(val: str) -> bytes:
    return ber_tlv(0x04, val.encode("utf-8"))


def ber_msg(msg_id: int, body: bytes) -> bytes:
    return ber_tlv(0x30, ber_int(msg_id) + body)


def read_ber(sock: socket.socket) -> tuple[int, bytes]:
    tag_b = sock.recv(1)
    if not tag_b:
        raise RuntimeError("EOF reading BER tag")
    first = sock.recv(1)
    if not first:
        raise RuntimeError("EOF reading BER len")
    ln = first[0]
    if ln & 0x80:
        n = ln & 0x7F
        ln_bytes = b""
        while len(ln_bytes) < n:
            chunk = sock.recv(n - len(ln_bytes))
            if not chunk:
                raise RuntimeError("EOF reading BER long len")
            ln_bytes += chunk
        ln = int.from_bytes(ln_bytes, "big")
    body = b""
    while len(body) < ln:
        chunk = sock.recv(ln - len(body))
        if not chunk:
            raise RuntimeError("EOF reading BER body")
        body += chunk
    return tag_b[0], body


def parse_tlv_seq(data: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        tag = data[pos]
        pos += 1
        first = data[pos]
        pos += 1
        if first & 0x80:
            n = first & 0x7F
            ln = int.from_bytes(data[pos : pos + n], "big")
            pos += n
        else:
            ln = first
        out.append((tag, data[pos : pos + ln]))
        pos += ln
    return out


def ldap_result_code(body: bytes) -> int:
    items = parse_tlv_seq(body)
    op_items = parse_tlv_seq(items[1][1])
    return int.from_bytes(op_items[0][1], "big", signed=True)


def admin_req(
    op: urllib.request.OpenerDirector,
    base: str,
    path: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (hdrs or {}).items():
        req.add_header(k, v)
    try:
        with op.open(req, timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )
    return op, jar


def cookie_val(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    return ""


def search_req(msg_id: int, base_dn: str, scope: int, flt: bytes | None = None, attrs: list[str] | None = None, controls: bytes = b"") -> bytes:
    if flt is None:
        flt = ber_tlv(0x87, b"objectClass")
    attr_seq = b"".join(ber_str(a) for a in (attrs or []))
    inner = (
        ber_str(base_dn)
        + ber_enum(scope)
        + ber_enum(0)
        + ber_int(0)
        + ber_int(10)
        + ber_tlv(0x01, b"\x00")
        + flt
        + ber_tlv(0x30, attr_seq)
    )
    body = ber_tlv(0x63, inner)
    if controls:
        return ber_tlv(0x30, ber_int(msg_id) + body + ber_tlv(0xA0, controls))
    return ber_msg(msg_id, body)


def paged_control(page_size: int, cookie: bytes) -> bytes:
    val = ber_tlv(0x30, ber_int(page_size) + ber_tlv(0x04, cookie))
    return ber_tlv(0x30, ber_str("1.2.840.113556.1.4.319") + ber_tlv(0x01, b"\xFF") + ber_tlv(0x04, val))


def parse_paged_response_cookie(body: bytes) -> tuple[int, bytes]:
    items = parse_tlv_seq(body)
    if len(items) < 3 or items[2][0] != 0xA0:
        return -1, b""
    for tag, cbody in parse_tlv_seq(items[2][1]):
        if tag != 0x30:
            continue
        citems = parse_tlv_seq(cbody)
        if citems[0][1] == b"1.2.840.113556.1.4.319":
            val_items = parse_tlv_seq(citems[-1][1])
            seq_items = parse_tlv_seq(val_items[0][1])
            sz = int.from_bytes(seq_items[0][1], "big", signed=True)
            return sz, seq_items[1][1]
    return -1, b""


def test_paged_and_memberof(tls_sock: socket.socket) -> None:
    cookie = b""
    seen = 0
    pages = 0
    first_cookie = b""
    msg_id = 10
    while True:
        tls_sock.sendall(search_req(msg_id, "dc=hermesdns,dc=com", 2, controls=paged_control(2, cookie)))
        msg_id += 1
        pages += 1
        while True:
            _, body = read_ber(tls_sock)
            op_tag = parse_tlv_seq(body)[1][0]
            if op_tag == 0x64:
                seen += 1
            elif op_tag == 0x65:
                rc = ldap_result_code(body)
                if rc != 0:
                    record("paged_results_traversal", False, f"page={pages} rc={rc}")
                    return
                _, cookie = parse_paged_response_cookie(body)
                if pages == 1:
                    first_cookie = cookie
                break
        if not cookie or pages > 50:
            break
    record("paged_results_traversal", pages >= 2 and seen >= 3 and cookie == b"", f"pages={pages} seen={seen}")

    if first_cookie:
        tls_sock.sendall(search_req(msg_id, "dc=hermesdns,dc=com", 2, controls=paged_control(2, first_cookie)))
        msg_id += 1
        _, body = read_ber(tls_sock)
        rc = ldap_result_code(body)
        record("paged_cookie_replay_refused", rc == 53, f"rc={rc}")

    unk_crit = ber_tlv(0x30, ber_str("1.2.3.4.5.6.7.8") + ber_tlv(0x01, b"\xFF") + ber_str("x"))
    tls_sock.sendall(search_req(msg_id, "dc=hermesdns,dc=com", 2, controls=unk_crit))
    msg_id += 1
    _, body = read_ber(tls_sock)
    rc = ldap_result_code(body)
    record("unknown_critical_control_refused", rc == 12, f"rc={rc}")

    eq_member = ber_tlv(0xA3, ber_str("memberOf") + ber_str("cn=all,ou=groups,dc=hermesdns,dc=com"))
    tls_sock.sendall(search_req(msg_id, "dc=hermesdns,dc=com", 2, flt=eq_member, attrs=["mail", "memberOf"]))
    found_alice = False
    has_memberof = False
    while True:
        _, body = read_ber(tls_sock)
        op_tag = parse_tlv_seq(body)[1][0]
        if op_tag == 0x64:
            text = body.decode("utf-8", "ignore").lower()
            if "alice@hermesdns.com" in text:
                found_alice = True
            if "cn=all,ou=groups,dc=hermesdns,dc=com" in text:
                has_memberof = True
        elif op_tag == 0x65:
            rc = ldap_result_code(body)
            record("memberof_filter_and_attr", rc == 0 and found_alice and has_memberof, f"rc={rc} alice={found_alice} memberof={has_memberof}")
            break


def test_ldap_wire(host: str, bind_dn: str, password: str, insecure: bool) -> None:
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    with socket.create_connection((host, 389), timeout=10) as raw:
        raw.sendall(search_req(1, "", 0))
        entries = 0
        supported_paged = False
        while True:
            _, body = read_ber(raw)
            op_tag = parse_tlv_seq(body)[1][0]
            if op_tag == 0x64:
                entries += 1
                if b"1.2.840.113556.1.4.319" in body:
                    supported_paged = True
            elif op_tag == 0x65:
                rc = ldap_result_code(body)
                record("rootdse_anonymous", rc == 0 and entries == 1 and supported_paged, f"rc={rc} entries={entries} paged_oid={supported_paged}")
                break

        raw.sendall(ber_msg(2, ber_tlv(0x60, ber_int(3) + ber_str(bind_dn) + ber_tlv(0x80, password.encode()))))
        _, body = read_ber(raw)
        rc = ldap_result_code(body)
        record("plaintext_bind_refused", rc == 13, f"rc={rc}")

        raw.sendall(ber_msg(3, ber_tlv(0x77, ber_tlv(0x80, b"1.3.6.1.4.1.1466.20037"))))
        _, body = read_ber(raw)
        rc = ldap_result_code(body)
        record("starttls_negotiated", rc == 0, f"rc={rc}")
        with ctx.wrap_socket(raw, server_hostname=host) as tls_sock:
            tls_sock.sendall(ber_msg(4, ber_tlv(0x60, ber_int(3) + ber_str(bind_dn) + ber_tlv(0x80, password.encode()))))
            _, body = read_ber(tls_sock)
            rc = ldap_result_code(body)
            record("starttls_service_bind", rc == 0, f"rc={rc}")

            tls_sock.sendall(search_req(5, "dc=hermesdns,dc=com", 2))
            seen_alice = False
            seen_other = False
            while True:
                _, body = read_ber(tls_sock)
                op_tag = parse_tlv_seq(body)[1][0]
                if op_tag == 0x64:
                    text = body.decode("utf-8", "ignore").lower()
                    if "alice@hermesdns.com" in text:
                        seen_alice = True
                    if "sanalofis.com.tr" in text:
                        seen_other = True
                elif op_tag == 0x65:
                    rc = ldap_result_code(body)
                    record("starttls_scoped_search", rc == 0 and seen_alice and not seen_other, f"rc={rc} alice={seen_alice} leak={seen_other}")
                    break

            test_paged_and_memberof(tls_sock)

            add_body = ber_tlv(0x68, ber_str("uid=bad,dc=hermesdns,dc=com") + ber_tlv(0x30, b""))
            tls_sock.sendall(ber_msg(6, add_body))
            _, body = read_ber(tls_sock)
            rc = ldap_result_code(body)
            record("write_refused_unwilling", rc == 53, f"rc={rc}")

    with socket.create_connection((host, 636), timeout=10) as raw636:
        with ctx.wrap_socket(raw636, server_hostname=host) as ldaps_sock:
            ldaps_sock.sendall(ber_msg(1, ber_tlv(0x60, ber_int(3) + ber_str(bind_dn) + ber_tlv(0x80, password.encode()))))
            _, body = read_ber(ldaps_sock)
            rc = ldap_result_code(body)
            record("ldaps_636_bind", rc == 0, f"rc={rc}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-base", required=True)
    ap.add_argument("--ldap-host", required=True)
    ap.add_argument("--admin-user", required=True)
    ap.add_argument("--admin-pass", required=True)
    ap.add_argument("--domain-id", type=int, default=1)
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    op, jar = make_opener(args.insecure)
    st, raw = admin_req(op, args.admin_base, "/admin/login", "POST", {"login": args.admin_user, "password": args.admin_pass})
    csrf = cookie_val(jar, "hermex_admin_csrf") if st == 200 else ""
    record("admin_login", st == 200 and bool(csrf), f"HTTP {st}")
    if not csrf:
        return 1
    hdrs = {"X-CSRF-Token": csrf}

    st, orig_raw = admin_req(op, args.admin_base, "/admin/ldap-server/settings", hdrs=hdrs)
    orig = json.loads(orig_raw) if st == 200 else {}
    record("get_orig_settings", st == 200, f"HTTP {st}")

    st, list_raw = admin_req(op, args.admin_base, "/admin/ldap-server/binds", hdrs=hdrs)
    binds_ok = st == 200 and isinstance(json.loads(list_raw).get("binds"), list)
    record("list_binds_non_null", binds_ok, f"HTTP {st}")

    bind_id = 0
    try:
        st, _ = admin_req(op, args.admin_base, "/admin/ldap-server/settings", "PUT", {
            "enabled": True, "require_tls": True, "allow_user_bind": False,
            "allow_anonymous": False, "max_results": 200, "max_search_seconds": 15,
        }, hdrs=hdrs)
        record("enable_ldap_server", st == 200, f"HTTP {st}")

        name = f"e2e-{uuid.uuid4().hex[:8]}"
        st, c_raw = admin_req(op, args.admin_base, "/admin/ldap-server/binds", "POST", {
            "name": name, "domain_id": args.domain_id, "enabled": True,
            "include_contacts": True, "include_rooms": True, "include_groups": True,
        }, hdrs=hdrs)
        created = json.loads(c_raw) if st == 200 else {}
        bind_info = created.get("bind", {})
        bind_id = int(bind_info.get("id", 0) or 0)
        bind_dn = str(bind_info.get("bind_dn", ""))
        secret = str(created.get("password", ""))
        record("create_service_bind", st == 200 and bind_id > 0 and bool(secret), f"HTTP {st} dn={bind_dn}")
        if bind_id > 0 and secret:
            test_ldap_wire(args.ldap_host, bind_dn, secret, args.insecure)
    finally:
        if bind_id > 0:
            st, _ = admin_req(op, args.admin_base, f"/admin/ldap-server/binds/{bind_id}", "DELETE", hdrs=hdrs)
            record("cleanup_bind", st == 204, f"HTTP {st}")
        if orig:
            st, _ = admin_req(op, args.admin_base, "/admin/ldap-server/settings", "PUT", orig, hdrs=hdrs)
            record("restore_settings", st == 200, f"HTTP {st}")

    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
