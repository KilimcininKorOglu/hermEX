#!/usr/bin/env python3
"""Live E2E verification for IMAP UIDONLY, INPROGRESS, LIST-MYRIGHTS, and LITERAL-."""
from __future__ import annotations

import argparse
import socket
import ssl
import sys


def read_line(sock: ssl.SSLSocket) -> str:
    data = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            break
        data.extend(ch)
        if ch == b"\n":
            break
    return data.decode("utf-8", "replace").rstrip("\r\n")


def send_cmd(sock: ssl.SSLSocket, tag: str, cmd: str) -> tuple[list[str], str]:
    sock.sendall(f"{tag} {cmd}\r\n".encode("utf-8"))
    untagged: list[str] = []
    while True:
        line = read_line(sock)
        if not line:
            raise AssertionError(f"unexpected EOF waiting for {tag}")
        if line.startswith(f"{tag} "):
            return untagged, line
        untagged.append(line)


def open_imaps(host: str, port: int) -> tuple[ssl.SSLSocket, str]:
    raw = socket.create_connection((host, port), timeout=15)
    ctx = ssl.create_default_context()
    sock = ctx.wrap_socket(raw, server_hostname=host)
    greeting = read_line(sock)
    return sock, greeting


def main() -> int:
    parser = argparse.ArgumentParser(description="IMAP modern extensions live E2E")
    parser.add_argument("--host", default="mail.hermesdns.com")
    parser.add_argument("--port", type=int, default=993)
    parser.add_argument("--user", default="alice@hermesdns.com")
    parser.add_argument("--password", required=True)
    args = parser.parse_args()

    sock, greeting = open_imaps(args.host, args.port)
    try:
        assert "OK" in greeting, f"bad greeting: {greeting}"
        untagged, tagged = send_cmd(sock, "a0", "CAPABILITY")
        assert tagged.startswith("a0 OK"), f"CAPABILITY failed: {tagged}"
        caps = " ".join(untagged)
        for cap in ("UIDONLY", "INPROGRESS", "LIST-MYRIGHTS", "LITERAL-"):
            assert cap in caps, f"missing {cap} in {caps}"
        assert "LITERAL+" not in caps, f"LITERAL+ must not coexist with LITERAL-: {caps}"
        print("[PASS] 1. CAPABILITY advertises UIDONLY, INPROGRESS, LIST-MYRIGHTS, LITERAL- (no LITERAL+)")

        _, tagged = send_cmd(sock, "a1", f'LOGIN "{args.user}" "{args.password}"')
        assert tagged.startswith("a1 OK"), f"LOGIN failed: {tagged}"

        untagged, tagged = send_cmd(sock, "a2", 'LIST "" "%" RETURN (MYRIGHTS)')
        assert tagged.startswith("a2 OK"), f"LIST RETURN (MYRIGHTS) failed: {tagged}"
        list_idx = next((i for i, l in enumerate(untagged) if l.startswith("* LIST ") and '"INBOX"' in l), -1)
        rights_idx = next((i for i, l in enumerate(untagged) if l.startswith("* MYRIGHTS ") and '"INBOX"' in l), -1)
        assert list_idx >= 0 and rights_idx > list_idx, f"MYRIGHTS ordering invalid: {untagged}"
        print("[PASS] 2. LIST RETURN (MYRIGHTS) emits MYRIGHTS after LIST for INBOX")

        untagged, tagged = send_cmd(sock, "a3", "ENABLE UIDONLY")
        assert tagged.startswith("a3 OK") and any("UIDONLY" in l for l in untagged), f"ENABLE UIDONLY failed: {untagged} {tagged}"
        _, tagged = send_cmd(sock, "a4", "FETCH 1:* (UID)")
        assert tagged.startswith("a4 BAD") and "[UIDREQUIRED]" in tagged, f"FETCH under UIDONLY = {tagged}"
        _, tagged = send_cmd(sock, "a5", "SELECT INBOX")
        assert tagged.startswith("a5 OK"), f"SELECT INBOX failed: {tagged}"
        _, tagged = send_cmd(sock, "a6", "UID SEARCH 1")
        assert tagged.startswith("a6 BAD") and "[UIDREQUIRED]" in tagged, f"UID SEARCH 1 under UIDONLY = {tagged}"
        untagged, tagged = send_cmd(sock, "a7", "UID SEARCH ALL")
        assert tagged.startswith("a7 OK"), f"UID SEARCH ALL failed: {tagged}"
        untagged, tagged = send_cmd(sock, "a8", "UID FETCH 1:* (FLAGS)")
        assert tagged.startswith("a8 OK"), f"UID FETCH failed: {tagged}"
        assert not any(" FETCH (" in l for l in untagged), f"unexpected FETCH response under UIDONLY: {untagged}"
        print("[PASS] 3. UIDONLY enforces BAD [UIDREQUIRED] and avoids FETCH responses")

        payload = b"x" * 4097
        sock.sendall(b"a9 APPEND Drafts {4097+}\r\n" + payload + b"\r\n")
        resp = read_line(sock)
        assert resp.startswith("a9 BAD") and "[TOOBIG]" in resp, f"oversized APPEND = {resp}"
        _, tagged = send_cmd(sock, "a10", "NOOP")
        assert tagged.startswith("a10 OK"), f"connection dropped after APPEND BAD [TOOBIG]: {tagged}"
        send_cmd(sock, "a11", "LOGOUT")
        print("[PASS] 4. LITERAL- rejects 4097-byte non-sync APPEND with BAD [TOOBIG] and stays alive")
    finally:
        sock.close()

    sock2, _ = open_imaps(args.host, args.port)
    try:
        _, tagged = send_cmd(sock2, "b1", f'LOGIN "{args.user}" "{args.password}"')
        assert tagged.startswith("b1 OK"), f"second LOGIN failed: {tagged}"
        sock2.sendall(b"b2 NOOP {4097+}\r\n")
        bye = read_line(sock2)
        assert bye.startswith("* BYE [TOOBIG]"), f"non-APPEND oversized literal = {bye}"
        print("[PASS] 5. LITERAL- rejects oversized non-APPEND non-sync literal with BYE [TOOBIG]")
    finally:
        sock2.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
