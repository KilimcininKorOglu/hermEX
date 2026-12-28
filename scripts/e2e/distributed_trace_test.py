#!/usr/bin/env python3
"""Live E2E checks for W3C traceparent trust boundary, correlation, and Admin waterfall graph."""

from __future__ import annotations

import http.cookiejar
import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.parse
import urllib.request
from typing import Any

FORGED_TRACE_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
FORGED_TRACEPARENT = f"00-{FORGED_TRACE_ID}-bbbbbbbbbbbbbbbb-01"


def make_opener() -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    """Create a cookie-aware HTTP opener and cookie jar."""
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)), jar


def admin_login(
    opener: urllib.request.OpenerDirector,
    jar: http.cookiejar.CookieJar,
    base_url: str,
    user: str,
    password: str,
) -> str:
    """Authenticate to Admin API and return the CSRF cookie token."""
    payload = json.dumps({"login": user, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/admin/login",
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    with opener.open(req, timeout=20) as resp:
        if resp.status not in (200, 204):
            raise AssertionError(f"admin login HTTP {resp.status}")
    csrf = next((c.value for c in jar if c.name == "hermex_admin_csrf"), "")
    if not csrf:
        raise AssertionError("missing hermex_admin_csrf cookie")
    return csrf


def fetch_json(opener: urllib.request.OpenerDirector, url: str) -> Any:
    """GET a JSON endpoint."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with opener.open(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_text(opener: urllib.request.OpenerDirector, url: str) -> str:
    """GET an HTML/text endpoint."""
    with opener.open(url, timeout=20) as resp:
        return resp.read().decode("utf-8")


def send_submission_probe(smtp_host: str, smtp_port: int, user: str, password: str, recipient: str, msg_id: str) -> None:
    """Send an authenticated SMTP message carrying a synthetic external-style header."""
    body = (
        f"From: {user}\r\n"
        f"To: {recipient}\r\n"
        f"Subject: E2E Traceparent Check\r\n"
        f"Message-ID: {msg_id}\r\n"
        f"Traceparent: {FORGED_TRACEPARENT}\r\n"
        f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())}\r\n"
        "\r\n"
        "Distributed trace verification message.\r\n"
    )
    ctx = ssl.create_default_context()
    with smtplib.SMTP_SSL(smtp_host, smtp_port, context=ctx, timeout=20) as client:
        client.login(user, password)
        client.sendmail(user, [recipient], body.encode("utf-8"))


def wait_for_trace(opener: urllib.request.OpenerDirector, base_url: str, msg_id: str) -> dict[str, Any]:
    """Poll Admin message trace API until msg_id is recorded."""
    q = urllib.parse.urlencode({"message_id": msg_id, "limit": "5"})
    deadline = time.time() + 25
    while time.time() < deadline:
        data = fetch_json(opener, f"{base_url}/admin/message-trace?{q}")
        traces = data.get("traces") or []
        if traces:
            return traces[0]
        time.sleep(1.0)
    raise AssertionError(f"trace for {msg_id} did not appear in /admin/message-trace")


def verify_trace_graph_and_filters(opener: urllib.request.OpenerDirector, base_url: str, trace_summary: dict[str, Any]) -> None:
    """Confirm OTel trace_id, span IDs, malformed filter fail-closed behavior, and waterfall HTML."""
    tid = trace_summary["trace_id"]
    otel_id = trace_summary.get("otel_trace_id", "")
    if not re.fullmatch(r"[0-9a-f]{32}", otel_id):
        raise AssertionError(f"expected valid 32-hex otel_trace_id, got {otel_id!r}")

    det = fetch_json(opener, f"{base_url}/admin/message-trace/{urllib.parse.quote(tid)}")
    events = det.get("events") or []
    if not events or not any(ev.get("span_id") for ev in events):
        raise AssertionError(f"expected timeline events with span_id, got {events}")

    matched = fetch_json(opener, f"{base_url}/admin/message-trace?otel_trace_id={otel_id}")
    if not any(t["trace_id"] == tid for t in (matched.get("traces") or [])):
        raise AssertionError(f"otel_trace_id filter did not return trace {tid}")

    bad = fetch_json(opener, f"{base_url}/admin/message-trace?traceparent=not-a-valid-header")
    if bad.get("traces"):
        raise AssertionError(f"malformed traceparent filter must fail closed, got {bad}")

    html = fetch_text(opener, f"{base_url}/admin/ui/message-trace/{urllib.parse.quote(tid)}")
    if "trace-graph" not in html or otel_id not in html:
        raise AssertionError("Admin UI detail page missing waterfall trace-graph or otel_trace_id")


def main() -> int:
    """Execute live distributed trace checks."""
    base_url = os.environ.get("HERMEX_E2E_ADMIN_URL", "").rstrip("/")
    admin_user = os.environ.get("HERMEX_E2E_ADMIN_USER", "")
    admin_pass = os.environ.get("HERMEX_E2E_ADMIN_PASS", "")
    smtp_host = os.environ.get("HERMEX_E2E_SMTP_HOST", "mail.hermesdns.com")
    smtp_port = int(os.environ.get("HERMEX_E2E_SMTP_PORT", "465"))
    rcpt = os.environ.get("HERMEX_E2E_TRACE_RCPT", "zeynep@sanalofis.com.tr")
    if not base_url or not admin_user or not admin_pass:
        print("HERMEX_E2E_ADMIN_URL, HERMEX_E2E_ADMIN_USER, and HERMEX_E2E_ADMIN_PASS are required", file=sys.stderr)
        return 2

    opener, jar = make_opener()
    admin_login(opener, jar, base_url, admin_user, admin_pass)
    msg_id = f"<e2e-trace-{int(time.time() * 1000)}@hermesdns.com>"
    send_submission_probe(smtp_host, smtp_port, admin_user, admin_pass, rcpt, msg_id)
    summary = wait_for_trace(opener, base_url, msg_id)
    verify_trace_graph_and_filters(opener, base_url, summary)
    print(f"distributed_trace_test.py: passed (otel_trace_id={summary['otel_trace_id']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
