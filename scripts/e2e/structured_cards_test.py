#!/usr/bin/env python3
"""Live E2E suite for schema.org structured email cards."""
from __future__ import annotations

import argparse
import base64
import email.policy
import http.cookiejar
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from email.message import EmailMessage

RESULTS: list[tuple[str, bool, str]] = []


@dataclass
class HttpResp:
    status: int
    body: str


@dataclass
class AdminSess:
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
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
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


def login_admin(url: str, user: str, password: str, insecure: bool) -> AdminSess:
    opener, jar = make_opener(insecure)
    resp = http_json(opener, "POST", f"{url}/admin/login", payload={"login": user, "password": password})
    record("admin_login", resp.status == 200, f"status={resp.status}")
    return AdminSess(opener=opener, csrf=cookie_val(jar, "hermex_admin_csrf"))


def login_webmail(url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _jar = make_opener(insecure)
    resp = http_json(opener, "POST", f"{url}/api/v1/auth/login", payload={"email": user, "password": password})
    record("webmail_login", resp.status == 200, f"status={resp.status}")
    return opener


def adm_hdrs(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def mcp_call(opener: urllib.request.OpenerDirector, admin_url: str, tok: str, name: str, args: dict[str, object]) -> tuple[bool, str]:
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
    hdrs = {"Authorization": f"Bearer {tok}", "Accept": "application/json, text/event-stream"}
    resp = http_json(opener, "POST", f"{admin_url}/admin/mcp", headers=hdrs, payload=payload)
    if resp.status != 200:
        return False, f"http={resp.status}"
    txt = resp.body
    if "data:" in txt:
        txt = "\n".join(line[5:].strip() for line in txt.splitlines() if line.startswith("data:"))
    try:
        parsed = json.loads(txt)
    except ValueError:
        return False, "bad_json"
    result = parsed.get("result")
    if not isinstance(result, dict) or result.get("isError"):
        return False, str(parsed)[:120]
    content = result.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        return True, str(content[0].get("text", ""))
    return True, txt[:120]


def verify_admin_and_mcp(admin_url: str, sess: AdminSess) -> dict[str, object]:
    hdrs = adm_hdrs(sess)
    get_r = http_json(sess.opener, "GET", f"{admin_url}/admin/structured-card-settings", headers=hdrs)
    orig = parse_obj(get_r)
    record("admin_get_structured_card_settings", get_r.status == 200 and "max_cards_per_message" in orig, f"status={get_r.status}")

    put_r = http_json(sess.opener, "PUT", f"{admin_url}/admin/structured-card-settings", headers=hdrs, payload={"max_cards_per_message": 6})
    record("admin_put_structured_card_settings", put_r.status == 200 and parse_obj(put_r).get("max_cards_per_message") == 6, f"status={put_r.status}")

    bad_r = http_json(sess.opener, "PUT", f"{admin_url}/admin/structured-card-settings", headers=hdrs, payload={"bogus": True})
    record("admin_put_rejects_unknown_field", bad_r.status == 400, f"status={bad_r.status}")

    tok_r = http_json(sess.opener, "POST", f"{admin_url}/admin/mcp-tokens", headers=hdrs, payload={
        "name": f"e2e-cards-mcp-{int(time.time())}", "scope": "read", "expires_days": 1,
    })
    tok_obj = parse_obj(tok_r)
    info = tok_obj.get("info")
    tok_id = int(str(info.get("id", "0"))) if isinstance(info, dict) else 0
    tok = str(tok_obj.get("token", ""))
    record("create_mcp_token", tok_r.status in (200, 201) and bool(tok), f"status={tok_r.status}")
    try:
        ok1, txt1 = mcp_call(sess.opener, admin_url, tok, "show_structured_card_settings", {})
        record("mcp_show_structured_card_settings", ok1 and "max_cards_per_message" in txt1, txt1[:80])
        ok2, txt2 = mcp_call(sess.opener, admin_url, tok, "show_system_settings", {})
        record("mcp_show_system_settings", ok2 and "structured_card_settings" in txt2, "checked")
    finally:
        if tok_id > 0:
            del_r = http_json(sess.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=hdrs)
            record("cleanup_mcp_token", del_r.status in (200, 204), f"id={tok_id}")
    return orig


def restore_settings(admin_url: str, sess: AdminSess, orig: dict[str, object]) -> None:
    if not orig:
        return
    http_json(sess.opener, "PUT", f"{admin_url}/admin/structured-card-settings", headers=adm_hdrs(sess), payload={
        "enabled": bool(orig.get("enabled", True)),
        "allow_jsonld": bool(orig.get("allow_jsonld", True)),
        "allow_microdata": bool(orig.get("allow_microdata", True)),
        "require_auth_pass": bool(orig.get("require_auth_pass", False)),
        "allow_external_actions": bool(orig.get("allow_external_actions", True)),
        "max_cards_per_message": int(str(orig.get("max_cards_per_message", 4))),
        "max_html_bytes": int(str(orig.get("max_html_bytes", 524288))),
    })


def build_flight_eml(user: str, tag: str) -> bytes:
    msg = EmailMessage(policy=email.policy.SMTP)
    msg["From"] = user
    msg["To"] = user
    msg["Subject"] = f"Structured Card E2E {tag}"
    html = (
        '<html><head><script type="application/ld+json">'
        '{"@context":"https://schema.org","@type":"FlightReservation",'
        f'"reservationNumber":"PNR-{tag}",'
        '"checkinUrl":"https://airline.example/checkin",'
        '"reservationFor":{"@type":"Flight","flightNumber":"TK1983",'
        '"airline":{"@type":"Airline","name":"Turkish Airlines"},'
        '"departureAirport":{"@type":"Airport","name":"Istanbul","iataCode":"IST"},'
        '"arrivalAirport":{"@type":"Airport","name":"London","iataCode":"LHR"},'
        '"departureTime":"2026-12-28T08:15:00Z"}}'
        '</script></head><body><p>Flight booking summary</p></body></html>'
    )
    msg.set_content(html, subtype="html")
    return msg.as_bytes()


def import_eml_json(wm: urllib.request.OpenerDirector, base_url: str, raw: bytes) -> HttpResp:
    encoded = base64.b64encode(raw).decode("ascii")
    return http_json(wm, "POST", f"{base_url}/api/v1/mail/import", payload={"file": encoded, "folder": "inbox"})


def find_msg_id(wm: urllib.request.OpenerDirector, base_url: str, tag: str) -> str:
    resp = http_json(wm, "GET", f"{base_url}/api/v1/mail/inbox")
    emails = parse_obj(resp).get("emails")
    if not isinstance(emails, list):
        return ""
    for em in emails:
        if isinstance(em, dict) and tag in str(em.get("subject", "")) and isinstance(em.get("id"), str):
            return str(em["id"])
    return ""


def verify_card_extraction(base_url: str, wm: urllib.request.OpenerDirector, user: str) -> None:
    tag = str(int(time.time()))
    imp_r = import_eml_json(wm, base_url, build_flight_eml(user, tag))
    record("import_flight_eml", imp_r.status in (200, 201), f"status={imp_r.status}")
    msg_id = find_msg_id(wm, base_url, tag)
    record("find_imported_flight_msg", bool(msg_id), f"id={msg_id}")
    if not msg_id:
        return
    try:
        q = urllib.parse.urlencode({"id": msg_id})
        det_r = http_json(wm, "GET", f"{base_url}/api/v1/mail/message?{q}")
        det = parse_obj(det_r)
        sc = det.get("structuredCards")
        cards = sc.get("cards") if isinstance(sc, dict) else None
        ok = (
            det_r.status == 200
            and isinstance(cards, list)
            and len(cards) == 1
            and isinstance(cards[0], dict)
            and cards[0].get("code") == f"PNR-{tag}"
        )
        record("extract_flight_card_on_read", ok, f"status={det_r.status}")
    finally:
        q_del = urllib.parse.urlencode({"id": msg_id})
        del_r = http_json(wm, "DELETE", f"{base_url}/api/v1/mail/delete?{q_del}")
        record("cleanup_flight_msg", del_r.status in (200, 204), f"status={del_r.status}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Live E2E test for schema.org structured email cards")
    p.add_argument("--admin-url", required=True)
    p.add_argument("--base-url", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    sess = login_admin(admin_url, args.admin_user, args.admin_password, args.insecure)
    wm = login_webmail(base_url, args.user, args.password, args.insecure)
    orig: dict[str, object] = {}
    try:
        orig = verify_admin_and_mcp(admin_url, sess)
        verify_card_extraction(base_url, wm, args.user)
    finally:
        restore_settings(admin_url, sess, orig)
    failed = [name for name, ok, _detail in RESULTS if not ok]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
