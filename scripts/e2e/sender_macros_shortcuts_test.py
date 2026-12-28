#!/usr/bin/env python3
"""Live E2E suite for keyboard shortcut profiles and sender quick action macros."""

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
import urllib.parse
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


def make_ssl_ctx(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_opener(insecure: bool) -> urllib.request.OpenerDirector:
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=make_ssl_ctx(insecure)),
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


def append_msg(host: str, user: str, password: str, folder: str, sender: str, subject: str, insecure: bool) -> None:
    msg = email.message.EmailMessage()
    msg["From"] = f"E2E Promo <{sender}>"
    msg["To"] = user
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate(usegmt=True)
    msg.set_content("sender macro e2e body")
    with imaplib.IMAP4_SSL(host, 993, ssl_context=make_ssl_ctx(insecure)) as box:
        box.login(user, password)
        box.append(folder, "", imaplib.Time2Internaldate(time.time()), msg.as_bytes())


def cleanup_imap(host: str, user: str, password: str, token: str, custom_folder: str, insecure: bool) -> None:
    with imaplib.IMAP4_SSL(host, 993, ssl_context=make_ssl_ctx(insecure)) as box:
        box.login(user, password)
        for folder in ("INBOX", "Archive", "Sent", custom_folder):
            typ, _ = box.select(folder)
            if typ != "OK":
                continue
            styp, data = box.search(None, f'SUBJECT "{token}"')
            if styp == "OK" and data and data[0]:
                for num in data[0].split():
                    box.store(num, "+FLAGS", "\\Deleted")
                box.expunge()
        box.close()
        box.delete(custom_folder)


def run_profile_checks(opener: urllib.request.OpenerDirector, base_url: str) -> dict[str, object]:
    orig = json.loads(api_req(opener, "GET", base_url + "/api/v1/settings/appearance").body)
    put_vim = dict(orig)
    put_vim["shortcutProfile"] = "vim"
    r_put = api_req(opener, "PUT", base_url + "/api/v1/settings/appearance", put_vim)
    got_vim = json.loads(api_req(opener, "GET", base_url + "/api/v1/settings/appearance").body)
    record("shortcut_profile_roundtrip_vim", r_put.status == 200 and got_vim.get("shortcutProfile") == "vim", f"got={got_vim.get('shortcutProfile')}")

    put_bad = dict(orig)
    put_bad["shortcutProfile"] = "emacs"
    api_req(opener, "PUT", base_url + "/api/v1/settings/appearance", put_bad)
    got_clamp = json.loads(api_req(opener, "GET", base_url + "/api/v1/settings/appearance").body)
    record("shortcut_profile_clamp_hermex", got_clamp.get("shortcutProfile") == "hermex", f"got={got_clamp.get('shortcutProfile')}")
    return orig


def run_macro_checks(unauth: urllib.request.OpenerDirector, opener: urllib.request.OpenerDirector, base_url: str, sender: str) -> None:
    r_unauth = api_req(unauth, "POST", base_url + "/api/v1/mail/sender-macro", {"senderEmail": sender, "action": "archive_all"})
    record("sender_macro_unauth_401", r_unauth.status == 401, f"status={r_unauth.status}")

    r_bad = api_req(opener, "POST", base_url + "/api/v1/mail/sender-macro", {"senderEmail": "*@vendor.test", "action": "archive_all"})
    record("sender_macro_wildcard_400", r_bad.status == 400, f"status={r_bad.status}")

    r_act = api_req(opener, "POST", base_url + "/api/v1/mail/sender-macro", {"senderEmail": sender, "action": "invalid"})
    record("sender_macro_bad_action_400", r_act.status == 400, f"status={r_act.status}")

    r_dry = api_req(opener, "POST", base_url + "/api/v1/mail/sender-macro", {"senderEmail": sender, "action": "archive_block", "dryRun": True})
    dry = json.loads(r_dry.body) if r_dry.status == 200 else {}
    record("sender_macro_dry_run_count", r_dry.status == 200 and dry.get("matchedCount") == 2, f"status={r_dry.status} matched={dry.get('matchedCount')} folders={dry.get('affectedFolders')}")

    r_run = api_req(opener, "POST", base_url + "/api/v1/mail/sender-macro", {"senderEmail": sender, "action": "archive_block"})
    done = json.loads(r_run.body) if r_run.status == 200 else {}
    ok_run = r_run.status == 200 and done.get("archivedCount") == 2 and bool(done.get("senderBlocked"))
    record("sender_macro_archive_block", ok_run, f"status={r_run.status} archived={done.get('archivedCount')} blocked={done.get('senderBlocked')}")

    rules_resp = api_req(opener, "GET", base_url + "/api/v1/recipient-rules")
    rules_data = json.loads(rules_resp.body) if rules_resp.status == 200 else {}
    has_rule = any(r.get("pattern") == sender and r.get("action") == "block" for r in rules_data.get("rules", []))
    record("sender_macro_rule_persisted", has_rule, f"status={rules_resp.status}")


def main() -> int:
    parser = argparse.ArgumentParser(description="hermEX Sender Macros & Shortcut Profiles Live E2E")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    token = secrets.token_hex(4)
    sender = f"macro-e2e-{token}@example.org"
    custom_folder = f"MacroE2E-{token}"
    unauth = build_opener(args.insecure)
    opener = build_opener(args.insecure)
    webmail_login(opener, base_url, args.user, args.password)

    orig_appearance: dict[str, object] | None = None
    try:
        orig_appearance = run_profile_checks(opener, base_url)
        with imaplib.IMAP4_SSL(args.host, 993, ssl_context=make_ssl_ctx(args.insecure)) as box:
            box.login(args.user, args.password)
            box.create(custom_folder)
        append_msg(args.host, args.user, args.password, "INBOX", sender, f"MACROE2E-{token}-1", args.insecure)
        append_msg(args.host, args.user, args.password, custom_folder, sender, f"MACROE2E-{token}-2", args.insecure)
        append_msg(args.host, args.user, args.password, "Sent", sender, f"MACROE2E-{token}-SENT", args.insecure)
        run_macro_checks(unauth, opener, base_url, sender)
    finally:
        api_req(opener, "DELETE", f"{base_url}/api/v1/recipient-rules?pattern={urllib.parse.quote(sender, safe='')}")
        if orig_appearance is not None:
            api_req(opener, "PUT", base_url + "/api/v1/settings/appearance", orig_appearance)
        cleanup_imap(args.host, args.user, args.password, token, custom_folder, args.insecure)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSENDER MACROS & SHORTCUTS E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
