#!/usr/bin/env python3
"""Live E2E verification for Outlook .msg (MS-OXMSG) import and export across Webmail and Admin."""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

CFBF_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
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


def http_req(
    op: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    data: bytes | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, bytes, str]:
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (hdrs or {}).items():
        req.add_header(k, v)
    try:
        with op.open(req, timeout=20) as resp:
            return resp.status, resp.read(), resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), exc.headers.get("Content-Type", "")


def http_json(
    op: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_hdrs = dict(hdrs or {})
    if data is not None:
        req_hdrs["Content-Type"] = "application/json"
    st, raw, _ = http_req(op, url, method, data, req_hdrs)
    return st, raw


def build_multipart(fields: dict[str, str], filename: str, payload: bytes) -> tuple[bytes, str]:
    bnd = f"hermexmsg{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(
            f"--{bnd}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8")
        )
    chunks.append(
        (
            f"--{bnd}\r\n"
            f"Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
            "Content-Type: application/vnd.ms-outlook\r\n\r\n"
        ).encode("utf-8")
        + payload
        + f"\r\n--{bnd}--\r\n".encode("utf-8")
    )
    return b"".join(chunks), f"multipart/form-data; boundary={bnd}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-base", required=True)
    ap.add_argument("--webmail-base", required=True)
    ap.add_argument("--admin-user", required=True)
    ap.add_argument("--admin-pass", required=True)
    ap.add_argument("--mail-user", required=True)
    ap.add_argument("--mail-pass", required=True)
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    aop, ajar = make_opener(args.insecure)
    st, _ = http_json(aop, f"{args.admin_base}/admin/login", "POST", {"login": args.admin_user, "password": args.admin_pass})
    csrf = cookie_val(ajar, "hermex_admin_csrf") if st == 200 else ""
    record("admin_login", st == 200 and bool(csrf), f"HTTP {st}")
    if not csrf:
        return 1
    ahdr = {"X-CSRF-Token": csrf}

    wop, _ = make_opener(args.insecure)
    st, _, _ = http_req(wop, f"{args.webmail_base}/api/v1/mail/export?id=inbox:1&format=tar")
    record("webmail_export_unauth_bad_format_401", st == 401, f"HTTP {st}")
    st, _ = http_json(wop, f"{args.webmail_base}/api/v1/auth/login", "POST", {"email": args.mail_user, "password": args.mail_pass})
    record("webmail_login", st == 200, f"HTTP {st}")
    if st != 200:
        return 1

    tok = uuid.uuid4().hex[:10]
    seed_uid = 0
    imp_uid = 0
    try:
        eml = (
            f"From: sender@hermesdns.com\r\n"
            f"To: {args.mail_user}\r\n"
            f"Subject: E2E MSG {tok}\r\n"
            f"Message-ID: <e2e-msg-{tok}@hermesdns.com>\r\n"
            f"Date: Sun, 27 Dec 2026 10:00:00 +0000\r\n\r\n"
            f"Live round-trip body {tok}\r\n"
        ).encode("utf-8")
        st, raw = http_json(wop, f"{args.webmail_base}/api/v1/mail/import", "POST", {
            "file": base64.b64encode(eml).decode("ascii"),
            "folder": "inbox",
        })
        seed_uid = int((json.loads(raw) if st == 200 else {}).get("uid", 0) or 0)
        record("webmail_seed_eml", st == 200 and seed_uid > 0, f"HTTP {st} uid={seed_uid}")
        if seed_uid == 0:
            return 1

        st, bad_raw, _ = http_req(wop, f"{args.webmail_base}/api/v1/mail/export?id=inbox:{seed_uid}&format=tar")
        record("webmail_export_reject_bad_format", st == 400, f"HTTP {st} len={len(bad_raw)}")

        st, msg_bytes, ct = http_req(wop, f"{args.webmail_base}/api/v1/mail/export?id=inbox:{seed_uid}&format=msg")
        record(
            "webmail_export_msg",
            st == 200 and ct.startswith("application/vnd.ms-outlook") and msg_bytes.startswith(CFBF_MAGIC),
            f"HTTP {st} ct={ct} bytes={len(msg_bytes)}",
        )
        if not msg_bytes.startswith(CFBF_MAGIC):
            return 1

        st, iraw = http_json(wop, f"{args.webmail_base}/api/v1/mail/import", "POST", {
            "file": base64.b64encode(msg_bytes).decode("ascii"),
            "folder": "inbox",
        })
        ires = json.loads(iraw) if st == 200 else {}
        imp_uid = int(ires.get("uid", 0) or 0)
        record("webmail_import_msg_autodetect", st == 200 and ires.get("format") == "msg" and imp_uid > 0, f"HTTP {st} uid={imp_uid}")

        st, _ = http_json(wop, f"{args.webmail_base}/api/v1/mail/import", "POST", {
            "file": base64.b64encode(b"not-a-cfbf").decode("ascii"),
            "folder": "inbox",
            "format": "msg",
        })
        record("webmail_import_msg_reject_corrupt", st == 400, f"HTTP {st}")

        user_esc = urllib.parse.quote(args.mail_user, safe="")
        st, _, _ = http_req(aop, f"{args.admin_base}/admin/users/{user_esc}/export-msg?folder=Inbox&uid=0", hdrs=ahdr)
        record("admin_export_msg_reject_zero_uid", st == 400, f"HTTP {st}")

        st, amsg, act = http_req(aop, f"{args.admin_base}/admin/users/{user_esc}/export-msg?folder=Inbox&uid={seed_uid}", hdrs=ahdr)
        record(
            "admin_export_msg",
            st == 200 and act.startswith("application/vnd.ms-outlook") and amsg.startswith(CFBF_MAGIC),
            f"HTTP {st} ct={act} bytes={len(amsg)}",
        )

        body, mct = build_multipart({"email": args.mail_user, "dry_run": "1", "skip_dedup": "1"}, "e2e.msg", amsg)
        st, draw, _ = http_req(aop, f"{args.admin_base}/admin/migrations/import-msg", "POST", body, {**ahdr, "Content-Type": mct})
        dres = (json.loads(draw) if st == 200 else {}).get("stats") or {}
        record("admin_import_msg_dry_run", st == 200 and dres.get("copied") == 1, f"HTTP {st} stats={dres}")

        body_dup, mct_dup = build_multipart({"email": args.mail_user}, "e2e.msg", amsg)
        st, sraw, _ = http_req(aop, f"{args.admin_base}/admin/migrations/import-msg", "POST", body_dup, {**ahdr, "Content-Type": mct_dup})
        sres = (json.loads(sraw) if st == 200 else {}).get("stats") or {}
        record("admin_import_msg_dedup_skip", st == 200 and sres.get("skipped") == 1, f"HTTP {st} stats={sres}")

        body_bad, mct_bad = build_multipart({"email": args.mail_user}, "bad.msg", b"not-cfbf")
        st, _, _ = http_req(aop, f"{args.admin_base}/admin/migrations/import-msg", "POST", body_bad, {**ahdr, "Content-Type": mct_bad})
        record("admin_import_msg_reject_corrupt", st == 400, f"HTTP {st}")
    finally:
        for uid in (imp_uid, seed_uid):
            if uid > 0:
                st, _, _ = http_req(wop, f"{args.webmail_base}/api/v1/mail/delete?id=inbox:{uid}", "DELETE")
                record(f"cleanup_inbox_{uid}", st in (200, 204), f"HTTP {st}")

    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
