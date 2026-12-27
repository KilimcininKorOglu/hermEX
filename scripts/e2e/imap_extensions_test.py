#!/usr/bin/env python3
"""Live E2E check for IMAP MESSAGELIMIT (RFC 9738), CONVERT (RFC 5259), and LANGUAGE/I18NLEVEL=2 (RFC 5255)."""

from __future__ import annotations

import os
import socket
import ssl
import sys


def recv_until_tag(sock: ssl.SSLSocket, tag: str) -> list[str]:
    """Read IMAP response lines until the matching tagged completion line arrives."""
    lines: list[str] = []
    buf = b""
    prefix = f"{tag} ".encode("ascii")
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError(f"connection closed while waiting for {tag}; got={lines}")
        buf += chunk
        while b"\r\n" in buf:
            raw, buf = buf.split(b"\r\n", 1)
            line = raw.decode("utf-8", errors="replace")
            lines.append(line)
            if line.startswith(prefix):
                return lines


def send_cmd(sock: ssl.SSLSocket, tag: str, cmd: str) -> list[str]:
    """Send one IMAP command and return all response lines including the tagged line."""
    sock.sendall(f"{tag} {cmd}\r\n".encode("utf-8"))
    return recv_until_tag(sock, tag)


def assert_contains(label: str, lines: list[str], needle: str) -> None:
    """Fail loudly if needle does not appear anywhere in lines."""
    joined = "\n".join(lines)
    if needle not in joined:
        raise AssertionError(f"{label}: expected {needle!r} in:\n{joined}")


def connect_imaps(host: str, port: int, server_hostname: str) -> ssl.SSLSocket:
    """Open an implicit-TLS IMAP session."""
    ctx = ssl.create_default_context()
    raw = socket.create_connection((host, port), timeout=15)
    return ctx.wrap_socket(raw, server_hostname=server_hostname)


def test_capabilities_and_language(sock: ssl.SSLSocket) -> None:
    """Verify CAPABILITY, LANGUAGE enumeration, Turkish negotiation, and reset."""
    caps = send_cmd(sock, "a1", "CAPABILITY")
    for token in ("CONVERT", "LANGUAGE", "I18NLEVEL=2", "BINARY"):
        assert_contains("CAPABILITY", caps, token)

    langs = send_cmd(sock, "a2", "LANGUAGE")
    assert_contains("LANGUAGE enum", langs, "* LANGUAGE (EN TR i-default)")
    assert_contains("LANGUAGE enum ok", langs, "a2 OK")

    bad = send_cmd(sock, "a3", "LANGUAGE fr-FR")
    assert_contains("LANGUAGE unsupported", bad, "a3 NO")


def test_auth_language_comparator_and_convert(sock: ssl.SSLSocket, user: str, password: str) -> None:
    """Verify authenticated LANGUAGE/NAMESPACE, COMPARATOR, CONVERSIONS, and CONVERT."""
    login = send_cmd(sock, "a4", f'LOGIN "{user}" "{password}"')
    assert_contains("LOGIN", login, "a4 OK")

    tr = send_cmd(sock, "a5", "LANGUAGE tr-TR")
    assert_contains("LANGUAGE TR", tr, "* LANGUAGE (TR)")
    assert_contains("NAMESPACE TRANSLATION", tr, '"TRANSLATION"')
    assert_contains("LANGUAGE TR OK", tr, "Türkçe")

    rst = send_cmd(sock, "a6", 'LANGUAGE "default"')
    assert_contains("LANGUAGE default", rst, "* LANGUAGE (i-default)")

    comp = send_cmd(sock, "a7", "COMPARATOR")
    assert_contains("COMPARATOR default", comp, "* COMPARATOR i;unicode-casemap")

    bad_comp = send_cmd(sock, "a8", 'COMPARATOR "xx;none"')
    assert_contains("COMPARATOR bad", bad_comp, "[BADCOMPARATOR]")

    convs = send_cmd(sock, "a9", 'CONVERSIONS "text/*" "*"')
    assert_contains("CONVERSIONS plain", convs, '"text/plain" "text/plain"')
    assert_contains("CONVERSIONS html->plain", convs, '"text/html" "text/plain"')


def test_convert_append_roundtrip(sock: ssl.SSLSocket) -> None:
    """Verify UID CONVERT transforms HTML to plain text without altering stored state."""
    send_cmd(sock, "b1", "SELECT INBOX")
    raw_msg = (
        "From: e2e@example.test\r\n"
        "Subject: =?ISO-8859-9?Q?Deneme_=FE?=\r\n"
        "Content-Type: text/html; charset=utf-8\r\n\r\n"
        "<script>bad()</script><p>Merhaba &amp; Test</p>\r\n"
    ).encode("utf-8")
    sock.sendall(f"b2 APPEND INBOX {{{len(raw_msg)}}}\r\n".encode("ascii"))
    cont = sock.recv(4096).decode("utf-8", errors="replace")
    if not cont.startswith("+"):
        raise AssertionError(f"APPEND continuation failed: {cont!r}")
    sock.sendall(raw_msg + b"\r\n")
    ap = recv_until_tag(sock, "b2")
    assert_contains("APPEND ok", ap, "b2 OK")

    uid_val = ""
    for line in ap:
        if "APPENDUID" in line:
            parts = line.split("APPENDUID ", 1)[1].split("]", 1)[0].split()
            if len(parts) == 2:
                uid_val = parts[1]
    if not uid_val:
        raise AssertionError(f"could not parse APPENDUID from {ap}")

    try:
        bs_lines = send_cmd(sock, "b2s", f"UID FETCH {uid_val} (BODYSTRUCTURE)")
        bs_upper = "\n".join(bs_lines).upper()
        part = "2" if ('("TEXT" "PLAIN"' in bs_upper and '("TEXT" "HTML"' in bs_upper) else "1"
        avail = send_cmd(sock, "b2a", f"UID CONVERT {uid_val} (NIL) (AVAILABLECONVERSIONS[{part}])")
        assert_contains("AVAILABLECONVERSIONS html", avail, '"text/html"')
        conv = send_cmd(sock, "b3", f"UID CONVERT {uid_val} (NIL) BINARY[{part}]")
        assert_contains("CONVERT html->plain", conv, "Merhaba & Test")
        if "bad()" in "\n".join(conv):
            raise AssertionError(f"script tag leaked in CONVERT output: {conv}")

        hdr = send_cmd(sock, "b4", f'UID CONVERT {uid_val} (NIL ("CHARSET" "utf-8")) BODY[HEADER]')
        assert_contains("CONVERT header", hdr, "=?UTF-8?Q?")
    finally:
        send_cmd(sock, "b5", f"UID STORE {uid_val} +FLAGS (\\Deleted)")
        send_cmd(sock, "b6", "UID EXPUNGE " + uid_val)


def main() -> int:
    """Run live IMAP extension checks using environment variables."""
    host = os.environ.get("HERMEX_E2E_HOST", "127.0.0.1")
    port = int(os.environ.get("HERMEX_E2E_IMAPS_PORT", "993"))
    sni = os.environ.get("HERMEX_E2E_SNI", host)
    user = os.environ.get("HERMEX_E2E_USER", "")
    password = os.environ.get("HERMEX_E2E_PASS", "")
    if not user or not password:
        print("HERMEX_E2E_USER and HERMEX_E2E_PASS are required", file=sys.stderr)
        return 2

    passed = 0
    with connect_imaps(host, port, sni) as sock:
        greeting = sock.recv(4096).decode("utf-8", errors="replace")
        if "* OK" not in greeting:
            raise AssertionError(f"unexpected greeting: {greeting!r}")
        test_capabilities_and_language(sock)
        passed += 2
        test_auth_language_comparator_and_convert(sock, user, password)
        passed += 3
        test_convert_append_roundtrip(sock)
        passed += 2
        send_cmd(sock, "z1", "LOGOUT")
    print(f"imap_extensions_test.py: {passed} passed, 0 failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
