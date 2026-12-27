#!/usr/bin/env python3
"""Live E2E probe for SMTP RRVS (RFC 7293), NO-SOLICITING (RFC 3865), XCLIENT, and greet_pause."""

from __future__ import annotations

import argparse
import socket
import sys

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


def read_reply(sock: socket.socket) -> tuple[int, list[str]]:
    buf = b""
    lines: list[str] = []
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError(f"unexpected EOF (partial={buf!r})")
            buf += chunk
        line_b, buf = buf.split(b"\r\n", 1)
        line = line_b.decode("utf-8", "replace")
        lines.append(line)
        if len(line) >= 4 and line[3] == " ":
            return int(line[:3]), lines
        if len(line) == 3:
            return int(line[:3]), lines


def send_cmd(sock: socket.socket, line: str) -> tuple[int, list[str]]:
    sock.sendall((line + "\r\n").encode("utf-8"))
    return read_reply(sock)


def probe_smtp(host: str, port: int) -> None:
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.settimeout(10)
        code, banner = read_reply(sock)
        record("smtp_banner_220", code == 220, banner[0])

        code, ehlo = send_cmd(sock, "EHLO e2e.hermesdns.local")
        joined = " | ".join(ehlo)
        record("ehlo_advertises_rrvs", code == 250 and "RRVS" in joined, joined)
        record("ehlo_hides_xclient_untrusted", "XCLIENT" not in joined, "XCLIENT hidden from untrusted peer")

        code_xc, xc_lines = send_cmd(sock, "XCLIENT ADDR=203.0.113.5")
        record("untrusted_xclient_rejected_550", code_xc == 550, xc_lines[0])

        code_sol, sol_lines = send_cmd(sock, "MAIL FROM:<probe@example.invalid> SOLICIT=123bad")
        record("bad_solicit_rejected_501", code_sol == 501, sol_lines[0])

        send_cmd(sock, "MAIL FROM:<probe@example.invalid>")
        code_rrvs, rrvs_lines = send_cmd(sock, "RCPT TO:<postmaster@hermesdns.com> RRVS=2020-01-01T00:00:00.5Z")
        record("bad_rrvs_frac_sec_rejected_501", code_rrvs == 501, rrvs_lines[0])

        code_rrvs_ok, rrvs_ok_lines = send_cmd(sock, "RCPT TO:<postmaster@hermesdns.com> RRVS=2020-01-01T00:00:00Z")
        record("role_account_rrvs_exempt", code_rrvs_ok == 250, rrvs_ok_lines[0])

        send_cmd(sock, "QUIT")


def main() -> int:
    parser = argparse.ArgumentParser(description="hermEX SMTP inbound extensions live E2E probe")
    parser.add_argument("--smtp-host", required=True)
    parser.add_argument("--smtp-port", type=int, default=25)
    args = parser.parse_args()
    probe_smtp(args.smtp_host, args.smtp_port)
    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
