#!/usr/bin/env python3
"""Live E2E verification for Sensitivity Label Auto-Labeling rules, dry-run, and Webmail classify/draft."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request
import uuid
from typing import Any

PASSED = 0
FAILED = 0
CONF_UUID = "11111111-1111-4111-8111-000000000003"
STRICT_UUID = "11111111-1111-4111-8111-000000000004"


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


def http_json(
    op: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (hdrs or {}).items():
        req.add_header(k, v)
    try:
        with op.open(req, timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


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

    st, lraw = http_json(aop, f"{args.admin_base}/admin/sensitivity-labels/auto-rules", hdrs=ahdr)
    record("list_non_null", st == 200 and isinstance(json.loads(lraw).get("rules"), list), f"HTTP {st}")

    st, _ = http_json(aop, f"{args.admin_base}/admin/sensitivity-labels/auto-rules", "POST", {
        "name": f"bad-{uuid.uuid4().hex[:6]}", "direction": "any", "mode": "apply",
        "label_uuid": CONF_UUID, "detectors": {},
    }, ahdr)
    record("reject_empty_detectors", st == 400, f"HTTP {st}")

    rid = 0
    draft_id = ""
    wop, _ = make_opener(args.insecure)
    try:
        tok = uuid.uuid4().hex[:10]
        rname = f"e2e-autolbl-{tok}"
        st, craw = http_json(aop, f"{args.admin_base}/admin/sensitivity-labels/auto-rules", "POST", {
            "name": rname, "scope_type": "global", "priority": 10, "enabled": True,
            "direction": "any", "mode": "apply", "label_uuid": CONF_UUID,
            "detectors": {"builtin": ["iban"], "keywords": [f"e2e-key-{tok}"], "scan_attachments": True},
            "policy_tip": "E2E auto label rule",
        }, ahdr)
        rid = int((json.loads(craw) if st == 201 else {}).get("id", 0) or 0)
        record("create_auto_rule", st == 201 and rid > 0, f"HTTP {st} id={rid}")

        st, traw = http_json(aop, f"{args.admin_base}/admin/sensitivity-labels/auto-rules/test", "POST", {
            "sender": args.mail_user, "recipients": ["ext@example.org"],
            "subject": "Wire", "body": f"TR330006100519786457841326 e2e-key-{tok}",
        }, ahdr)
        tres = json.loads(traw) if st == 200 else {}
        record("dry_run_apply_conf", st == 200 and tres.get("action") == "apply" and (tres.get("applied_label") or {}).get("labelId") == CONF_UUID, f"HTTP {st} action={tres.get('action')}")

        st, draw = http_json(aop, f"{args.admin_base}/admin/sensitivity-labels/auto-rules/test", "POST", {
            "sender": args.mail_user, "recipients": ["ext@example.org"],
            "subject": "Wire", "body": "TR330006100519786457841326",
            "manual_label_id": STRICT_UUID,
        }, ahdr)
        dres = json.loads(draw) if st == 200 else {}
        record("dry_run_no_downgrade", st == 200 and not dres.get("applied_label"), f"HTTP {st} applied={dres.get('applied_label')}")

        st, _ = http_json(wop, f"{args.webmail_base}/api/v1/auth/login", "POST", {"email": args.mail_user, "password": args.mail_pass})
        record("webmail_login", st == 200, f"HTTP {st}")
        if st == 200:
            st, wraw = http_json(wop, f"{args.webmail_base}/api/v1/sensitivity-labels/classify", "POST", {
                "to": [], "subject": "Draft Check", "body": "TR330006100519786457841326",
            })
            wres = json.loads(wraw) if st == 200 else {}
            record("webmail_classify_draft", st == 200 and wres.get("action") == "apply", f"HTTP {st} action={wres.get('action')}")

            st, sraw = http_json(wop, f"{args.webmail_base}/api/v1/mail/draft", "POST", {
                "to": [], "subject": f"E2E Draft {tok}", "body": "TR330006100519786457841326",
            })
            sres = json.loads(sraw) if st == 200 else {}
            draft_id = str(sres.get("id", ""))
            record("webmail_draft_auto_label", st == 200 and bool(draft_id) and (sres.get("autoLabel") or {}).get("action") == "apply", f"HTTP {st} id={draft_id}")
    finally:
        if draft_id:
            st, _ = http_json(wop, f"{args.webmail_base}/api/v1/mail/delete?id={draft_id}", "DELETE")
            record("cleanup_draft", st in (200, 204), f"HTTP {st}")
        if rid > 0:
            st, _ = http_json(aop, f"{args.admin_base}/admin/sensitivity-labels/auto-rules/{rid}", "DELETE", hdrs=ahdr)
            record("cleanup_auto_rule", st == 204, f"HTTP {st}")

    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
