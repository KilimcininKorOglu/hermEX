#!/usr/bin/env python3
"""Comprehensive live RFC 5804 ManageSieve & RFC 5228 Sieve delivery E2E suite."""

from __future__ import annotations

import argparse
import base64
import contextlib
from dataclasses import dataclass
import imaplib
import re
import smtplib
import socket
import ssl
import sys
import time
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class SieveConfig:
    host: str
    port_sieve: int
    port_submission: int
    port_imaps: int
    user: str
    password: str
    sni: str
    insecure: bool


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def build_ssl_context(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class RawManageSieve:
    def __init__(self, host: str, port: int, sni: str, insecure: bool) -> None:
        self.host = host
        self.port = port
        self.sni = sni or host
        self.insecure = insecure
        self.buf = b""
        self.sock: socket.socket | ssl.SSLSocket = socket.create_connection((host, port), timeout=15)
        self.greeting_code, self.greeting_lines = self._read_response()

    def _recv_more(self) -> None:
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError("Connection closed")
        self.buf += chunk

    def _readline(self) -> str:
        while b"\r\n" not in self.buf:
            self._recv_more()
        idx = self.buf.index(b"\r\n")
        line = self.buf[:idx]
        self.buf = self.buf[idx + 2 :]
        return line.decode("utf-8", errors="replace")

    def _readbytes(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._recv_more()
        out = self.buf[:n]
        self.buf = self.buf[n:]
        return out

    def _read_literal_if_any(self, line: str) -> str | None:
        m = re.fullmatch(r"\{(\d+)\+?\}", line.strip())
        if not m:
            return None
        data = self._readbytes(int(m.group(1)))
        self._readline()
        return data.decode("utf-8", errors="replace")

    def _read_response(self) -> tuple[str, list[str]]:
        lines: list[str] = []
        while True:
            line = self._readline()
            lit = self._read_literal_if_any(line)
            if lit is not None:
                lines.append(lit)
                continue
            lines.append(line)
            upper = line.upper()
            if upper.startswith(("OK", "NO", "BYE")) and (len(line) == 2 or line[2:3] in (" ", "(")):
                return upper.split(" ", 1)[0], lines

    def send_cmd(self, cmd: str) -> tuple[str, list[str]]:
        self.sock.sendall((cmd + "\r\n").encode("utf-8"))
        return self._read_response()

    def send_script_cmd(self, cmd: str, script: str) -> tuple[str, list[str]]:
        raw = script.encode("utf-8")
        payload = f"{cmd} {{{len(raw)}+}}\r\n".encode("utf-8") + raw + b"\r\n"
        self.sock.sendall(payload)
        return self._read_response()

    def starttls(self) -> tuple[str, list[str]]:
        status, lines = self.send_cmd("STARTTLS")
        if status != "OK":
            return status, lines
        ctx = build_ssl_context(self.insecure)
        self.sock = ctx.wrap_socket(self.sock, server_hostname=self.sni)
        return self._read_response()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


def quote_ms(val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def parse_script_list(lines: list[str]) -> dict[str, bool]:
    out: dict[str, bool] = {}
    for line in lines[:-1]:
        m = re.match(r'^"((?:[^"\\]|\\.)*)"(\s+ACTIVE)?\s*$', line.strip())
        if m:
            name = m.group(1).replace('\\"', '"').replace("\\\\", "\\")
            out[name] = bool(m.group(2))
    return out


def authenticate_client(cfg: SieveConfig) -> RawManageSieve:
    ms = RawManageSieve(cfg.host, cfg.port_sieve, cfg.sni, cfg.insecure)
    caps = "\n".join(ms.greeting_lines)
    has_caps = all(tok in caps for tok in ('"IMPLEMENTATION"', '"SIEVE"', '"STARTTLS"', '"VERSION"'))
    record("ManageSieve_greeting", ms.greeting_code == "OK" and has_caps, ms.greeting_lines[-1][:80])

    ir = base64.b64encode(f"\x00{cfg.user}\x00{cfg.password}".encode()).decode()
    st_plain, ln_plain = ms.send_cmd(f'AUTHENTICATE "PLAIN" "{ir}"')
    record("ManageSieve_plaintext_auth_refused", st_plain == "NO" and "ENCRYPT-NEEDED" in ln_plain[-1], ln_plain[-1])

    st_unauth, _ = ms.send_cmd("LISTSCRIPTS")
    record("ManageSieve_unauth_list_refused", st_unauth == "NO", f"status={st_unauth}")

    st_tls, tls_caps = ms.starttls()
    record("ManageSieve_STARTTLS", st_tls == "OK" and '"SASL"' in "\n".join(tls_caps), tls_caps[-1])

    bad_ir = base64.b64encode(f"\x00{cfg.user}\x00WrongPassword123!".encode()).decode()
    st_bad, _ = ms.send_cmd(f'AUTHENTICATE "PLAIN" "{bad_ir}"')
    record("ManageSieve_bad_password_refused", st_bad == "NO", f"status={st_bad}")

    st_auth, ln_auth = ms.send_cmd(f'AUTHENTICATE "PLAIN" "{ir}"')
    record("ManageSieve_AUTH_PLAIN", st_auth == "OK", ln_auth[-1])
    return ms


def test_basic_commands(ms: RawManageSieve) -> None:
    st_noop, ln_noop = ms.send_cmd('NOOP "e2e-tag"')
    record("ManageSieve_NOOP_tag", st_noop == "OK" and 'TAG "e2e-tag"' in ln_noop[-1], ln_noop[-1])

    st_hs, _ = ms.send_cmd('HAVESPACE "e2e_probe" 128')
    record("ManageSieve_HAVESPACE", st_hs == "OK", f"status={st_hs}")

    st_bad, _ = ms.send_script_cmd("CHECKSCRIPT", "invalid_sieve_command;\r\n")
    st_ok, _ = ms.send_script_cmd("CHECKSCRIPT", 'require "fileinto";\r\nkeep;\r\n')
    record("ManageSieve_CHECKSCRIPT", st_bad == "NO" and st_ok == "OK", f"bad={st_bad} ok={st_ok}")


def test_script_crud(ms: RawManageSieve) -> None:
    test_basic_commands(ms)
    name1 = f"e2e_crud_{uuid.uuid4().hex[:6]}"
    name2 = f"e2e_renamed_{uuid.uuid4().hex[:6]}"
    src = 'require "fileinto";\n# e2e probe\nkeep;\n'
    try:
        st_put, _ = ms.send_script_cmd(f"PUTSCRIPT {quote_ms(name1)}", src)
        st_list, ln_list = ms.send_cmd("LISTSCRIPTS")
        listed = parse_script_list(ln_list)
        st_get, ln_get = ms.send_cmd(f"GETSCRIPT {quote_ms(name1)}")
        got = ln_get[0] if len(ln_get) >= 2 else ""
        put_ok = st_put == "OK" and st_list == "OK" and name1 in listed
        get_ok = st_get == "OK" and got == src
        record("ManageSieve_PUT_LIST_GET", put_ok and get_ok, f"put={st_put} get={st_get}")

        st_ren, _ = ms.send_cmd(f"RENAMESCRIPT {quote_ms(name1)} {quote_ms(name2)}")
        st_act, _ = ms.send_cmd(f"SETACTIVE {quote_ms(name2)}")
        st_del_act, ln_del_act = ms.send_cmd(f"DELETESCRIPT {quote_ms(name2)}")
        ren_ok = st_ren == "OK" and st_act == "OK"
        guard_ok = st_del_act == "NO" and "ACTIVE" in ln_del_act[-1]
        record("ManageSieve_RENAME_ACTIVATE", ren_ok and guard_ok, ln_del_act[-1])
    finally:
        ms.send_cmd('SETACTIVE ""')
        ms.send_cmd(f"DELETESCRIPT {quote_ms(name1)}")
        st_del, _ = ms.send_cmd(f"DELETESCRIPT {quote_ms(name2)}")
        record("ManageSieve_DELETESCRIPT", st_del in ("OK", "NO"), f"status={st_del}")


def open_imaps(cfg: SieveConfig) -> imaplib.IMAP4_SSL:
    ctx = build_ssl_context(cfg.insecure)
    imap = imaplib.IMAP4_SSL(cfg.host, cfg.port_imaps, ssl_context=ctx, timeout=15)
    imap.login(cfg.user, cfg.password)
    return imap


def count_folder_messages(imap: imaplib.IMAP4_SSL, folder: str) -> int:
    typ, data = imap.status(f'"{folder}"', "(MESSAGES)")
    if typ != "OK" or not data:
        return 0
    raw = data[0].decode("utf-8", errors="replace") if isinstance(data[0], bytes) else str(data[0])
    m = re.search(r"MESSAGES\s+(\d+)", raw)
    return int(m.group(1)) if m else 0


def send_submission_probe(
    cfg: SieveConfig,
    token: str,
    msg_id: str | None = None,
    subject: str | None = None,
    body_text: str = "Sieve live routing probe.",
) -> None:
    ctx = build_ssl_context(cfg.insecure)
    domain = cfg.user.split("@", 1)[1]
    mid = msg_id or f"<sieve-{token}@{domain}>"
    subj = subject or f"E2E Sieve Delivery {token}"
    msg = (
        f"From: {cfg.user}\r\nTo: {cfg.user}\r\n"
        f"Subject: {subj}\r\n"
        f"X-E2E-Sieve: {token}\r\n"
        f"Message-ID: {mid}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\n"
        f"{body_text}\r\n"
    )
    with smtplib.SMTP(cfg.host, cfg.port_submission, timeout=15) as smtp:
        smtp.ehlo("e2e-sieve.local")
        smtp.starttls(context=ctx)
        smtp.ehlo("e2e-sieve.local")
        smtp.login(cfg.user, cfg.password)
        smtp.sendmail(cfg.user, [cfg.user], msg.encode("utf-8"))


def poll_folder_arrival(imap: imaplib.IMAP4_SSL, folder: str, timeout_sec: int = 15) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if count_folder_messages(imap, folder) >= 1:
            return True
        time.sleep(0.5)
    return False


def cleanup_imap_folder(imap: imaplib.IMAP4_SSL | None, folder: str) -> None:
    if imap is None:
        return
    with contextlib.suppress(Exception):
        typ, _ = imap.select(f'"{folder}"')
        if typ == "OK":
            imap.store("1:*", "+FLAGS", "\\Deleted")
            imap.expunge()
            imap.close()
        imap.delete(f'"{folder}"')
    with contextlib.suppress(Exception):
        imap.logout()


def test_live_delivery_routing(cfg: SieveConfig, ms: RawManageSieve) -> None:
    token = uuid.uuid4().hex[:10]
    folder = f"E2E_Sieve_{token}"
    script_name = f"e2e_delivery_{token}"
    script_src = (
        'require ["fileinto"];\n'
        f'if header :is "X-E2E-Sieve" "{token}" {{\n'
        f'  fileinto "{folder}";\n'
        "  stop;\n"
        "}\n"
    )
    imap: imaplib.IMAP4_SSL | None = None
    try:
        imap = open_imaps(cfg)
        typ, _ = imap.create(f'"{folder}"')
        record("Sieve_IMAP_temp_folder", typ == "OK", folder)
        st_put, _ = ms.send_script_cmd(f"PUTSCRIPT {quote_ms(script_name)}", script_src)
        st_act, _ = ms.send_cmd(f"SETACTIVE {quote_ms(script_name)}")
        record("Sieve_activate_delivery_script", st_put == "OK" and st_act == "OK", f"put={st_put} act={st_act}")

        send_submission_probe(cfg, token)
        delivered = poll_folder_arrival(imap, folder)
        record("Sieve_live_fileinto_delivery", delivered, f"folder={folder}")
    finally:
        ms.send_cmd('SETACTIVE ""')
        ms.send_cmd(f"DELETESCRIPT {quote_ms(script_name)}")
        cleanup_imap_folder(imap, folder)


def test_sieve_extensions(cfg: SieveConfig, ms: RawManageSieve) -> None:
    caps_joined = " ".join(ms.greeting_lines).lower()
    req_caps = ("body", "regex", "vacation-seconds", "duplicate", "include", "imapsieve", "spamtestplus", "virustest")
    missing = [c for c in req_caps if c not in caps_joined]
    record("ManageSieve_extension_capabilities", len(missing) == 0, f"missing={missing}" if missing else "all-present")

    ext_check = (
        'require ["fileinto", "body", "regex", "duplicate", "vacation-seconds"];\r\n'
        'if duplicate { discard; stop; }\r\n'
        'if header :regex "Subject" "^Alert [0-9]+$" { vacation :seconds 120 "Away"; }\r\n'
        'if body :text :contains "hermex" { keep; }\r\n'
    )
    st_chk, ln_chk = ms.send_script_cmd("CHECKSCRIPT", ext_check)
    record("ManageSieve_CHECKSCRIPT_extensions", st_chk == "OK", ln_chk[-1] if ln_chk else st_chk)

    token = uuid.uuid4().hex[:10]
    folder = f"E2E_SieveExt_{token}"
    script_name = f"e2e_ext_{token}"
    script_src = (
        'require ["fileinto", "body", "regex", "duplicate"];\n'
        "if duplicate {\n  discard;\n  stop;\n}\n"
        f'if allof(body :text :contains "hermex-body-{token}", header :regex "Subject" "^E2E Regex {token}$") {{\n'
        f'  fileinto "{folder}";\n'
        "  stop;\n"
        "}\n"
    )
    imap: imaplib.IMAP4_SSL | None = None
    try:
        imap = open_imaps(cfg)
        imap.create(f'"{folder}"')
        st_put, _ = ms.send_script_cmd(f"PUTSCRIPT {quote_ms(script_name)}", script_src)
        st_act, _ = ms.send_cmd(f"SETACTIVE {quote_ms(script_name)}")
        record("Sieve_activate_ext_script", st_put == "OK" and st_act == "OK", f"put={st_put} act={st_act}")

        dup_mid = f"<sieve-dup-{token}@{cfg.user.split('@', 1)[1]}>"
        subj = f"E2E Regex {token}"
        body = f"Probe text hermex-body-{token} end."
        send_submission_probe(cfg, token, msg_id=dup_mid, subject=subj, body_text=body)
        arrived = poll_folder_arrival(imap, folder)
        send_submission_probe(cfg, token, msg_id=dup_mid, subject=subj, body_text=body)
        time.sleep(2.0)
        count = count_folder_messages(imap, folder)
        record("Sieve_live_body_regex_duplicate", arrived and count == 1, f"arrived={arrived} count={count}")
    finally:
        ms.send_cmd('SETACTIVE ""')
        ms.send_cmd(f"DELETESCRIPT {quote_ms(script_name)}")
        cleanup_imap_folder(imap, folder)


def restore_active_script(ms: RawManageSieve, prev_active: str) -> None:
    if prev_active:
        st_r, _ = ms.send_cmd(f"SETACTIVE {quote_ms(prev_active)}")
        record("ManageSieve_restore_active", st_r == "OK", prev_active)
        return
    ms.send_cmd('SETACTIVE ""')


def run_tests(args: argparse.Namespace) -> int:
    cfg = SieveConfig(
        host=args.host,
        port_sieve=args.port_sieve,
        port_submission=args.port_submission,
        port_imaps=args.port_imaps,
        user=args.user,
        password=args.password,
        sni=args.tls_server_name or args.host,
        insecure=args.insecure,
    )
    ms = authenticate_client(cfg)
    prev_active = ""
    try:
        _, ln_init = ms.send_cmd("LISTSCRIPTS")
        listed = parse_script_list(ln_init)
        prev_active = next((k for k, active in listed.items() if active), "")
        test_script_crud(ms)
        test_live_delivery_routing(cfg, ms)
        test_sieve_extensions(cfg, ms)
    finally:
        restore_active_script(ms, prev_active)
        st_out, _ = ms.send_cmd("LOGOUT")
        record("ManageSieve_LOGOUT", st_out in ("OK", "BYE"), f"status={st_out}")
        ms.close()

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Live RFC 5804 ManageSieve & RFC 5228 Sieve E2E test suite")
    parser.add_argument("--host", required=True, help="Mail server host or IP")
    parser.add_argument("--port-sieve", type=int, default=4190, help="ManageSieve port (default: 4190)")
    parser.add_argument("--port-submission", type=int, default=587, help="Submission port (default: 587)")
    parser.add_argument("--port-imaps", type=int, default=993, help="IMAPS port (default: 993)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--tls-server-name", default="", help="Optional TLS SNI / hostname override")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
