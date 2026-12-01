#!/usr/bin/env python3
"""Comprehensive live POP3 / POP3S E2E test suite."""

from __future__ import annotations

import argparse
import base64
import contextlib
from dataclasses import dataclass
import socket
import ssl
import sys

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class POP3Config:
    host: str
    port_pop3: int
    port_pop3s: int
    user: str
    password: str
    sni: str
    insecure: bool


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


class RawPOP3:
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
        self.greeting = self._readline()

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

    def cmd(self, command: str) -> str:
        self.sock.sendall(f"{command}\r\n".encode("utf-8"))
        return self._readline()

    def cmd_multiline(self, command: str) -> tuple[str, list[str]]:
        first = self.cmd(command)
        lines: list[str] = []
        if first.startswith("+OK"):
            while True:
                line = self._readline()
                if line == ".":
                    break
                if line.startswith(".."):
                    line = line[1:]
                lines.append(line)
        return first, lines

    def stls(self) -> str:
        resp = self.cmd("STLS")
        if resp.startswith("+OK"):
            self.sock = self._wrap_tls(self.sock)
        return resp

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


def parse_stat_count(stat_resp: str) -> int:
    if not stat_resp.startswith("+OK"):
        return -1
    parts = stat_resp.split()
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else -1


def test_port_110_stls(cfg: POP3Config) -> None:
    c110 = RawPOP3(cfg.host, cfg.port_pop3, use_tls=False, tls_server_name=cfg.sni, insecure=cfg.insecure)
    record("110_greeting", c110.greeting.startswith("+OK"), c110.greeting[:80])

    first, capa_lines = c110.cmd_multiline("CAPA")
    capa_text = " ".join(capa_lines)
    record("110_CAPA_plaintext", first.startswith("+OK") and "STLS" in capa_text, capa_text[:100])

    resp = c110.cmd(f"USER {cfg.user}")
    record("110_plaintext_USER_rejected", resp.startswith("-ERR"), resp)

    resp = c110.stls()
    record("110_STLS_upgrade", resp.startswith("+OK"), resp)

    first, capa_tls = c110.cmd_multiline("CAPA")
    record("110_CAPA_after_TLS", first.startswith("+OK") and "USER" in " ".join(capa_tls), " ".join(capa_tls)[:100])

    resp = c110.cmd("QUIT")
    record("110_QUIT", resp.startswith("+OK"), resp)
    c110.close()


def test_pop3s_auth(cfg: POP3Config) -> None:
    c995 = RawPOP3(cfg.host, cfg.port_pop3s, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    record("995_greeting", c995.greeting.startswith("+OK"), c995.greeting[:80])

    first, lang_lines = c995.cmd_multiline("LANG")
    record("995_LANG_list", first.startswith("+OK"), f"{len(lang_lines)} langs")

    resp = c995.cmd("UTF8")
    record("995_UTF8", resp.startswith("+OK"), resp)

    c995.cmd(f"USER {cfg.user}")
    resp = c995.cmd("PASS WrongPassword123!")
    record("995_bad_password", resp.startswith("-ERR"), resp)

    ir = base64.b64encode(f"\x00{cfg.user}\x00{cfg.password}".encode()).decode()
    resp = c995.cmd(f"AUTH PLAIN {ir}")
    record("995_AUTH_PLAIN", resp.startswith("+OK"), resp)
    c995.cmd("QUIT")
    c995.close()

    c_login = RawPOP3(cfg.host, cfg.port_pop3s, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    resp = c_login.cmd("AUTH LOGIN")
    if resp.startswith("+ "):
        resp = c_login.cmd(base64.b64encode(cfg.user.encode()).decode())
        if resp.startswith("+ "):
            resp = c_login.cmd(base64.b64encode(cfg.password.encode()).decode())
    record("995_AUTH_LOGIN", resp.startswith("+OK"), resp)
    c_login.cmd("QUIT")
    c_login.close()


def test_transaction_state(cfg: POP3Config) -> None:
    c = RawPOP3(cfg.host, cfg.port_pop3s, use_tls=True, tls_server_name=cfg.sni, insecure=cfg.insecure)
    resp_u = c.cmd(f"USER {cfg.user}")
    resp_p = c.cmd(f"PASS {cfg.password}")
    record("995_USER_PASS", resp_u.startswith("+OK") and resp_p.startswith("+OK"), resp_p)

    stat_resp = c.cmd("STAT")
    msg_count = parse_stat_count(stat_resp)
    record("STAT", stat_resp.startswith("+OK") and msg_count >= 0, stat_resp)

    first_l, list_lines = c.cmd_multiline("LIST")
    record("LIST_all", first_l.startswith("+OK") and len(list_lines) == msg_count, f"{len(list_lines)} messages")

    first_u, uidl_lines = c.cmd_multiline("UIDL")
    record("UIDL_all", first_u.startswith("+OK") and len(uidl_lines) == msg_count, f"{len(uidl_lines)} uidls")

    if msg_count >= 1:
        test_message_ops(c, msg_count)

    r_bad_retr = c.cmd("RETR 999999")
    r_bad_dele = c.cmd("DELE 999999")
    record("negative_missing_msg", r_bad_retr.startswith("-ERR") and r_bad_dele.startswith("-ERR"), f"retr={r_bad_retr} dele={r_bad_dele}")

    r_noop = c.cmd("NOOP")
    record("NOOP", r_noop.startswith("+OK"), r_noop)

    r_quit = c.cmd("QUIT")
    record("QUIT", r_quit.startswith("+OK"), r_quit)
    c.close()


def test_message_ops(c: RawPOP3, msg_count: int) -> None:
    r_list1 = c.cmd("LIST 1")
    record("LIST_1", r_list1.startswith("+OK"), r_list1)

    r_uidl1 = c.cmd("UIDL 1")
    record("UIDL_1", r_uidl1.startswith("+OK"), r_uidl1)

    first_top, top_lines = c.cmd_multiline("TOP 1 2")
    record("TOP_1_2", first_top.startswith("+OK") and len(top_lines) > 0, f"{len(top_lines)} lines")

    first_retr, retr_lines = c.cmd_multiline("RETR 1")
    record("RETR_1", first_retr.startswith("+OK") and len(retr_lines) > 0, f"{len(retr_lines)} lines")

    r_dele = c.cmd("DELE 1")
    after_dele = parse_stat_count(c.cmd("STAT"))
    record("DELE_1", r_dele.startswith("+OK") and after_dele == msg_count - 1, f"after={after_dele}")

    r_rset = c.cmd("RSET")
    after_rset = parse_stat_count(c.cmd("STAT"))
    record("RSET", r_rset.startswith("+OK") and after_rset == msg_count, f"after={after_rset}")


def run_tests(args: argparse.Namespace) -> int:
    cfg = POP3Config(
        host=args.host,
        port_pop3=args.port_pop3,
        port_pop3s=args.port_pop3s,
        user=args.user,
        password=args.password,
        sni=args.tls_server_name or args.host,
        insecure=args.insecure,
    )
    test_port_110_stls(cfg)
    test_pop3s_auth(cfg)
    test_transaction_state(cfg)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live POP3 / POP3S E2E test suite")
    parser.add_argument("--host", required=True, help="POP3 server host or IP")
    parser.add_argument("--port-pop3", type=int, default=110, help="POP3/STLS port (default: 110)")
    parser.add_argument("--port-pop3s", type=int, default=995, help="POP3S implicit TLS port (default: 995)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--tls-server-name", default="", help="Optional TLS SNI / hostname override")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
