#!/usr/bin/env python3
"""Live E2E suite for Visual Rule Builder operators and dry-run previews (Inbox + Sieve)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import email.message
import email.utils
import http.cookiejar
import imaplib
import json
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    body: bytes


def record(name: str, ok: bool, detail: str = "") -> None:
    label = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{label}] {name}" + (f" -> {detail}" if detail else ""))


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


def api_req(opener: urllib.request.OpenerDirector, method: str, url: str, body: object | None = None) -> HTTPResp:
    data: bytes | None = None
    headers: dict[str, str] = {}
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with opener.open(req, timeout=25) as resp:
            return HTTPResp(resp.status, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, err.read())


def webmail_login(opener: urllib.request.OpenerDirector, base_url: str, user: str, password: str) -> None:
    resp = api_req(opener, "POST", base_url + "/api/v1/auth/login", {"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed: status={resp.status}")


def append_test_message(host: str, user: str, password: str, subject: str, body_text: str, insecure: bool) -> None:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    msg = email.message.EmailMessage()
    msg["From"] = "e2e-sender@example.org"
    msg["To"] = user
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate(usegmt=True)
    msg.set_content(body_text)
    with imaplib.IMAP4_SSL(host, 993, ssl_context=ctx) as box:
        box.login(user, password)
        box.append("INBOX", "", imaplib.Time2Internaldate(time.time()), msg.as_bytes())


def cleanup_test_messages(host: str, user: str, password: str, token: str, insecure: bool) -> None:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with imaplib.IMAP4_SSL(host, 993, ssl_context=ctx) as box:
        box.login(user, password)
        box.select("INBOX")
        typ, data = box.search(None, f'SUBJECT "{token}"')
        if typ == "OK" and data and data[0]:
            for num in data[0].split():
                box.store(num, "+FLAGS", "\\Deleted")
            box.expunge()


def message_flags_of(host: str, user: str, password: str, token: str, insecure: bool) -> str:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with imaplib.IMAP4_SSL(host, 993, ssl_context=ctx) as box:
        box.login(user, password)
        box.select("INBOX", readonly=True)
        typ, data = box.search(None, f'SUBJECT "{token}"')
        if typ != "OK" or not data or not data[0]:
            return ""
        num = data[0].split()[-1]
        _, fdata = box.fetch(num, "(FLAGS)")
        return str(fdata)


def run_negative_checks(unauth: urllib.request.OpenerDirector, opener: urllib.request.OpenerDirector, base_url: str) -> None:
    r_unauth = api_req(unauth, "POST", base_url + "/api/v1/filters/test", {"filter": {"name": "x"}})
    record("unauth_filter_test_401", r_unauth.status == 401, f"status={r_unauth.status}")

    r_sieve_unauth = api_req(unauth, "POST", base_url + "/api/v1/sieve/test", {"script": "keep;"})
    record("unauth_sieve_test_401", r_sieve_unauth.status == 401, f"status={r_sieve_unauth.status}")

    r_bad_folder = api_req(
        opener, "POST", base_url + "/api/v1/filters/test",
        {"folder": "nonexistent-folder-xyz", "filter": {"name": "f", "conditions": [{"field": "subject", "operator": "contains", "value": "x"}]}},
    )
    record("unknown_folder_404", r_bad_folder.status == 404, f"status={r_bad_folder.status}")

    r_bad_regex = api_req(
        opener, "POST", base_url + "/api/v1/filters/test",
        {"filter": {"name": "f", "conditions": [{"field": "subject", "operator": "matches", "value": "[unclosed"}]}},
    )
    record("bad_regex_400", r_bad_regex.status == 400, f"status={r_bad_regex.status}")

    r_bad_sieve = api_req(opener, "POST", base_url + "/api/v1/sieve/test", {"script": "invalid_cmd;"})
    record("invalid_sieve_400", r_bad_sieve.status == 400, f"status={r_bad_sieve.status}")


def run_positive_checks(opener: urllib.request.OpenerDirector, base_url: str, token: str, subj_match: str) -> None:
    for op, val in [
        ("equals", subj_match),
        ("startsWith", f"RULEE2E-{token}"),
        ("endsWith", "ENDMARK"),
        ("matches", f"^RULEE2E-{token}-[0-9]+-ENDMARK$"),
    ]:
        payload = {
            "folder": "inbox",
            "limit": 100,
            "filter": {
                "name": f"op-{op}",
                "matchAll": True,
                "conditions": [{"field": "subject", "operator": op, "value": val}],
                "actions": [{"type": "markRead"}, {"type": "moveToFolder", "target": "archive"}],
            },
        }
        r = api_req(opener, "POST", base_url + "/api/v1/filters/test", payload)
        data = json.loads(r.body) if r.status == 200 else {}
        matched_subjs = [str(m.get("subject", "")) for m in data.get("matches", [])]
        ok = r.status == 200 and data.get("matched") == 1 and subj_match in matched_subjs
        record(f"filter_test_{op}", ok, f"status={r.status} matched={data.get('matched')}")

    sieve_src = f'require ["fileinto"];\nif header :contains "Subject" "{token}" {{\n  fileinto "Archive";\n  stop;\n}}\n'
    sr = api_req(opener, "POST", base_url + "/api/v1/sieve/test", {"folder": "inbox", "limit": 100, "script": sieve_src})
    sdata = json.loads(sr.body) if sr.status == 200 else {}
    s_subjs = [str(m.get("subject", "")) for m in sdata.get("matches", [])]
    s_ok = sr.status == 200 and sdata.get("matched") == 1 and subj_match in s_subjs
    record("sieve_test_dry_run", s_ok, f"status={sr.status} matched={sdata.get('matched')}")


def main() -> int:
    parser = argparse.ArgumentParser(description="hermEX Visual Rule Builder Live E2E")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    token = secrets.token_hex(4)
    other_token = secrets.token_hex(4)
    subj_match = f"RULEE2E-{token}-42-ENDMARK"
    unauth = build_opener(args.insecure)
    opener = build_opener(args.insecure)
    webmail_login(opener, base_url, args.user, args.password)

    try:
        append_test_message(args.host, args.user, args.password, subj_match, "rule dry run body", args.insecure)
        append_test_message(args.host, args.user, args.password, f"OTHER-{other_token}", "unrelated body", args.insecure)
        run_negative_checks(unauth, opener, base_url)
        run_positive_checks(opener, base_url, token, subj_match)
        flags_after = message_flags_of(args.host, args.user, args.password, token, args.insecure)
        record("dry_run_read_only_flags", "\\Seen" not in flags_after, f"flags={flags_after}")
    finally:
        cleanup_test_messages(args.host, args.user, args.password, token, args.insecure)
        cleanup_test_messages(args.host, args.user, args.password, other_token, args.insecure)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nRULE BUILDER E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
