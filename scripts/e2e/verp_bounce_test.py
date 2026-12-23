#!/usr/bin/env python3
"""Live E2E verification for VERP Bounce Hygiene."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

RESULTS: list[tuple[str, bool, str]] = []


@dataclass
class HttpResp:
    status: int
    body: str


@dataclass
class Session:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPCookieProcessor(jar)]
    if insecure:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers), jar


def http_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
) -> HttpResp:
    hdrs: dict[str, str] = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=25) as resp:
            return HttpResp(resp.status, resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return HttpResp(exc.code, exc.read().decode("utf-8", errors="replace"))


def parse_obj(resp: HttpResp) -> dict[str, object]:
    if not resp.body:
        return {}
    try:
        obj = json.loads(resp.body)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def cookie_val(jar: http.cookiejar.CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return c.value
    return ""


def login_admin(base: str, user: str, password: str, insecure: bool) -> Session:
    op, jar = make_opener(insecure)
    resp = http_json(op, "POST", f"{base}/admin/login", payload={"login": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"admin login failed: {resp.status} {resp.body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError("missing admin csrf cookie")
    return Session(op, csrf)


def run_checks(base: str, user: str, password: str, insecure: bool) -> None:
    anon, _ = make_opener(insecure)
    r_unauth = http_json(anon, "GET", f"{base}/admin/verp-bounce/settings")
    record("unauth GET settings returns 401", r_unauth.status == 401, f"status={r_unauth.status}")

    sess = login_admin(base, user, password, insecure)
    hdrs = {"X-CSRF-Token": sess.csrf}

    r_ui = http_json(sess.opener, "GET", f"{base}/admin/ui/verp-bounce")
    record("admin UI renders 200", r_ui.status == 200 and "verp-settings-panel" in r_ui.body, f"status={r_ui.status}")

    r_set = http_json(sess.opener, "GET", f"{base}/admin/verp-bounce/settings")
    cfg = parse_obj(r_set)
    ok_defaults = (
        r_set.status == 200
        and cfg.get("hard_bounce_threshold") == 3
        and cfg.get("window_days") == 30
        and cfg.get("default_action") == "mute"
        and cfg.get("suppress_mail_merge") is True
    )
    record("default VERP settings returned", ok_defaults, r_set.body)

    r_ev = http_json(sess.opener, "GET", f"{base}/admin/verp-bounce/events?limit=10")
    ev_obj = parse_obj(r_ev)
    record("events endpoint returns list", r_ev.status == 200 and isinstance(ev_obj.get("events"), list), r_ev.body)

    r_mem = http_json(sess.opener, "GET", f"{base}/admin/verp-bounce/members?limit=10")
    mem_obj = parse_obj(r_mem)
    record("members endpoint returns list", r_mem.status == 200 and isinstance(mem_obj.get("members"), list), r_mem.body)

    rcpt = "verp-e2e-check@invalid.example"
    src = "e2e-check@hermesdns.com"
    r_mute = http_json(
        sess.opener,
        "POST",
        f"{base}/admin/verp-bounce/members/mute",
        headers=hdrs,
        payload={"source_type": "mlist", "source_addr": src, "recipient": rcpt, "muted": True},
    )
    record("mute synthetic member", r_mute.status == 200 and parse_obj(r_mute).get("muted") is True, r_mute.body)

    r_muted_list = http_json(sess.opener, "GET", f"{base}/admin/verp-bounce/members?source_type=mlist&source_addr={src}&muted_only=true")
    record("muted filter returns synthetic member", r_muted_list.status == 200 and rcpt in r_muted_list.body, r_muted_list.body)

    r_unmute = http_json(
        sess.opener,
        "POST",
        f"{base}/admin/verp-bounce/members/mute",
        headers=hdrs,
        payload={"source_type": "mlist", "source_addr": src, "recipient": rcpt, "muted": False},
    )
    record("unmute synthetic member", r_unmute.status == 200 and parse_obj(r_unmute).get("muted") is False, r_unmute.body)

    r_reset = http_json(
        sess.opener,
        "POST",
        f"{base}/admin/verp-bounce/members/reset",
        headers=hdrs,
        payload={"source_type": "mlist", "source_addr": src, "recipient": rcpt},
    )
    record("reset synthetic member", r_reset.status == 200 and parse_obj(r_reset).get("reset") is True, r_reset.body)

    r_prune = http_json(sess.opener, "POST", f"{base}/admin/verp-bounce/prune", headers=hdrs)
    record("prune endpoint succeeds", r_prune.status == 200 and "pruned_envelopes" in r_prune.body, r_prune.body)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify VERP bounce hygiene live endpoints.")
    parser.add_argument("--admin-base", default="https://admin.hermesdns.com")
    parser.add_argument("--user", default="postmaster@hermesdns.com")
    parser.add_argument("--password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()
    run_checks(args.admin_base.rstrip("/"), args.user, args.password, args.insecure)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
