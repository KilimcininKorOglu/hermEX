#!/usr/bin/env python3
"""Comprehensive live SMTP / Submission / SMTPS E2E test suite."""

from __future__ import annotations

import argparse
import base64
import contextlib
from dataclasses import dataclass
import socket
import ssl
import sys
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class SMTPConfig:
    host: str
    port_smtp: int
    port_submission: int
    port_smtps: int
    user: str
    password: str
    recipient: str
    sni: str
    insecure: bool


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


class RawSMTP:
    def __init__(
        self,
        host: str,
        port: int,
        use_tls: bool = False,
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
        self.greeting_code, self.greeting_lines = self.read_reply()

    def _wrap_tls(self, sock: socket.socket) -> ssl.SSLSocket:
        ctx = ssl.create_default_context()
        if self.insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx.wrap_socket(sock, server_hostname=self.tls_server_name)

    def _readline(self) -> str:
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("Connection closed")
            self.buf += chunk
        idx = self.buf.index(b"\r\n")
        line = self.buf[:idx]
        self.buf = self.buf[idx + 2 :]
        return line.decode("utf-8", errors="replace")

    def read_reply(self) -> tuple[int, list[str]]:
        lines: list[str] = []
        code = 0
        while True:
            line = self._readline()
            lines.append(line)
            if len(line) >= 3 and line[:3].isdigit():
                code = int(line[:3])
                if len(line) == 3 or line[3] == " ":
                    break
        return code, lines

    def send_raw(self, data: bytes) -> None:
        self.sock.sendall(data)

    def cmd(self, command: str) -> tuple[int, list[str]]:
        self.send_raw(f"{command}\r\n".encode("utf-8"))
        return self.read_reply()

    def starttls(self) -> tuple[int, list[str]]:
        code, lines = self.cmd("STARTTLS")
        if code == 220:
            self.sock = self._wrap_tls(self.sock)
        return code, lines

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


def test_port_25(cfg: SMTPConfig) -> None:
    c25 = RawSMTP(cfg.host, cfg.port_smtp, use_tls=False, tls_server_name=cfg.sni, insecure=cfg.insecure)
    record("25_greeting", c25.greeting_code == 220, c25.greeting_lines[0][:80])

    code, lines = c25.cmd("HELO e2e-client.example")
    record("25_HELO", code == 250, lines[0])

    code, lines = c25.cmd("EHLO e2e-client.example")
    ehlo_text = " ".join(lines)
    record("25_EHLO", code == 250 and "STARTTLS" in ehlo_text and "PIPELINING" in ehlo_text, ehlo_text[:100])
    record("25_EHLO_no_REQUIRETLS_plaintext", "REQUIRETLS" not in ehlo_text.upper(), ehlo_text[:100])

    code, lines = c25.cmd("MAIL FROM:<external-sender@example.org> REQUIRETLS")
    record("25_plaintext_REQUIRETLS_rejected", code >= 500, lines[0])

    code, lines = c25.starttls()
    record("25_STARTTLS", code == 220, lines[0])

    code, lines = c25.cmd("EHLO e2e-client.example")
    ehlo_tls = " ".join(lines)
    record("25_EHLO_after_TLS", code == 250 and "REQUIRETLS" in ehlo_tls.upper(), ehlo_tls[:120])

    code, lines = c25.cmd("NOOP")
    record("25_NOOP", code == 250, lines[0])

    code, lines = c25.cmd("HELP")
    record("25_HELP", code in (214, 250), lines[0])

    code, lines = c25.cmd(f"VRFY {cfg.user}")
    record("25_VRFY", code in (250, 252, 502), lines[0])

    code, lines = c25.cmd("EXPN testlist")
    record("25_EXPN", code in (250, 252, 502, 550), lines[0])

    c25.cmd("MAIL FROM:<external-sender@example.org>")
    code, lines = c25.cmd("RCPT TO:<external-target@example.net>")
    record("25_open_relay_rejected", code in (550, 551, 553, 554, 530), lines[0])

    code, lines = c25.cmd("RSET")
    record("25_RSET", code == 250, lines[0])

    code, lines = c25.cmd("QUIT")
    record("25_QUIT", code == 221, lines[0])
    c25.close()


def test_port_587(cfg: SMTPConfig) -> None:
    c587 = RawSMTP(cfg.host, cfg.port_submission, use_tls=False, tls_server_name=cfg.sni, insecure=cfg.insecure)
    record("587_greeting", c587.greeting_code == 220, c587.greeting_lines[0][:80])
    c587.cmd("EHLO e2e-sub.example")

    ir = base64.b64encode(f"\x00{cfg.user}\x00{cfg.password}".encode()).decode()
    code, lines = c587.cmd(f"AUTH PLAIN {ir}")
    record("587_plaintext_AUTH_rejected", code in (503, 530, 538), lines[0])

    code, lines = c587.starttls()
    record("587_STARTTLS", code == 220, lines[0])
    code, lines = c587.cmd("EHLO e2e-sub.example")
    ehlo587 = " ".join(lines)
    record("587_EHLO_AUTH_advertised", code == 250 and "AUTH" in ehlo587 and "REQUIRETLS" in ehlo587 and "DSN" in ehlo587, ehlo587[:120])

    code, lines = c587.cmd(f"MAIL FROM:<{cfg.user}>")
    record("587_MAIL_without_AUTH_rejected", code == 530, lines[0])

    code, lines = c587.cmd(f"AUTH PLAIN {ir}")
    record("587_AUTH_PLAIN", code == 235, lines[0])

    code, lines = c587.cmd(f"MAIL FROM:<{cfg.user}> REQUIRETLS RET=HDRS")
    record("587_MAIL_REQUIRETLS_accepted", code == 250, lines[0])
    c587.cmd("RSET")
    c587.cmd("QUIT")
    c587.close()

    c587_bad = RawSMTP(cfg.host, cfg.port_submission, use_tls=False, tls_server_name=cfg.sni, insecure=cfg.insecure)
    c587_bad.cmd("EHLO e2e-sub.example")
    c587_bad.starttls()
    c587_bad.cmd("EHLO e2e-sub.example")
    bad_ir = base64.b64encode(f"\x00{cfg.user}\x00WrongPassword123!".encode()).decode()
    code, lines = c587_bad.cmd(f"AUTH PLAIN {bad_ir}")
    record("587_AUTH_bad_password", code == 535, lines[0])

    code, lines = c587_bad.cmd("AUTH LOGIN")
    if code == 334:
        code, lines = c587_bad.cmd(base64.b64encode(cfg.user.encode()).decode())
        if code == 334:
            code, lines = c587_bad.cmd(base64.b64encode(cfg.password.encode()).decode())
    record("587_AUTH_LOGIN", code == 235, lines[0])
    c587_bad.cmd("QUIT")
    c587_bad.close()


def test_port_465(cfg: SMTPConfig) -> None:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "localhost"
    ir = base64.b64encode(f"\x00{cfg.user}\x00{cfg.password}".encode()).decode()

    c465 = RawSMTP(cfg.host, cfg.port_smtps, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    record("465_greeting", c465.greeting_code == 220, c465.greeting_lines[0][:80])
    code, lines = c465.cmd("EHLO e2e-smtps.example")
    ehlo465 = " ".join(lines)
    record("465_EHLO_extensions", code == 250 and "CHUNKING" in ehlo465 and "DSN" in ehlo465 and "SMTPUTF8" in ehlo465, ehlo465[:120])

    code, lines = c465.cmd(f"AUTH PLAIN {ir}")
    record("465_AUTH_PLAIN", code == 235, lines[0])

    msg_id = f"<{uuid.uuid4()}@{domain}>"
    body_data = (
        f"From: {cfg.user}\r\nTo: {cfg.recipient}\r\n"
        "Subject: E2E SMTP DATA Test (Türkçe UTF-8)\r\n"
        f"Message-ID: {msg_id}\r\nMIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
        "Merhaba hermEX SMTP DATA testi.\r\n.Dot-stuffing satırı.\r\n"
    ).encode("utf-8")

    envid = uuid.uuid4().hex[:12]
    code, lines = c465.cmd(f"MAIL FROM:<{cfg.user}> SIZE={len(body_data)} BODY=8BITMIME SMTPUTF8 RET=HDRS ENVID={envid}")
    record("465_MAIL_FROM_extensions", code == 250, lines[0])

    code, lines = c465.cmd(f"RCPT TO:<{cfg.recipient}> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;{cfg.recipient}")
    record("465_RCPT_TO_DSN", code == 250, lines[0])

    code, lines = c465.cmd("DATA")
    record("465_DATA_ready", code == 354, lines[0])

    stuffed = body_data.replace(b"\r\n.", b"\r\n..")
    c465.send_raw(stuffed + b"\r\n.\r\n")
    code, lines = c465.read_reply()
    record("465_DATA_accepted", code == 250, lines[0])

    send_bdat_and_pipeline(c465, cfg, domain)

    code, lines = c465.cmd("QUIT")
    record("465_QUIT", code == 221, lines[0])
    c465.close()


def send_bdat_and_pipeline(c465: RawSMTP, cfg: SMTPConfig, domain: str) -> None:
    chunk_msg = (
        f"From: {cfg.user}\r\nTo: {cfg.recipient}\r\n"
        f"Subject: E2E SMTP BDAT CHUNKING Test\r\nMessage-ID: <{uuid.uuid4()}@{domain}>\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\nChunk 1 body.\r\n"
    ).encode("utf-8")
    part1 = chunk_msg[: len(chunk_msg) // 2]
    part2 = chunk_msg[len(chunk_msg) // 2 :]

    cm, lm = c465.cmd(f"MAIL FROM:<{cfg.user}>")
    cr, lr = c465.cmd(f"RCPT TO:<{cfg.recipient}>")
    record("465_BDAT_envelope", cm == 250 and cr == 250, f"mail={lm[0]} rcpt={lr[0]}")

    c465.send_raw(f"BDAT {len(part1)}\r\n".encode() + part1)
    code1, lines1 = c465.read_reply()
    c465.send_raw(f"BDAT {len(part2)} LAST\r\n".encode() + part2)
    code2, lines2 = c465.read_reply()
    record("465_BDAT_CHUNKING", code1 == 250 and code2 == 250, f"{lines1[0]} / {lines2[0]}")

    c465.send_raw(f"MAIL FROM:<{cfg.user}>\r\nRCPT TO:<{cfg.recipient}>\r\nRSET\r\n".encode("utf-8"))
    p1, _ = c465.read_reply()
    p2, _ = c465.read_reply()
    p3, _ = c465.read_reply()
    record("465_PIPELINING", p1 == 250 and p2 == 250 and p3 == 250, f"{p1}/{p2}/{p3}")


def run_tests(args: argparse.Namespace) -> int:
    cfg = SMTPConfig(
        host=args.host,
        port_smtp=args.port_smtp,
        port_submission=args.port_submission,
        port_smtps=args.port_smtps,
        user=args.user,
        password=args.password,
        recipient=args.recipient or args.user,
        sni=args.tls_server_name or args.host,
        insecure=args.insecure,
    )
    test_port_25(cfg)
    test_port_587(cfg)
    test_port_465(cfg)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live SMTP / Submission / SMTPS E2E test suite")
    parser.add_argument("--host", required=True, help="SMTP server host or IP")
    parser.add_argument("--port-smtp", type=int, default=25, help="SMTP/STARTTLS port (default: 25)")
    parser.add_argument("--port-submission", type=int, default=587, help="Submission port (default: 587)")
    parser.add_argument("--port-smtps", type=int, default=465, help="SMTPS implicit TLS port (default: 465)")
    parser.add_argument("--user", required=True, help="Authenticated sender email")
    parser.add_argument("--password", required=True, help="Authenticated sender password")
    parser.add_argument("--recipient", default="", help="Recipient email (default: same as --user)")
    parser.add_argument("--tls-server-name", default="", help="Optional TLS SNI / hostname override")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
