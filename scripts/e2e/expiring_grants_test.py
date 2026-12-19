#!/usr/bin/env python3
"""Live E2E suite for Expiring Forwards & Temporary Delegate/Send-As Grants."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
import http.cookiejar
import json
import ssl
import sys
import time
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass
class Session:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    status = "PASS" if ok else "FAIL"
    suffix = f" -> {detail}" if detail else ""
    print(f"[{status}] {name}{suffix}")


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )
    return opener, cj


def request(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
) -> HTTPResp:
    data: bytes | None = None
    hdrs = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=30) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def parse_obj(resp: HTTPResp) -> dict[str, object]:
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def parse_list(resp: HTTPResp) -> list[dict[str, object]]:
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    return [item for item in obj if isinstance(item, dict)] if isinstance(obj, list) else []


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, cj = build_opener(insecure)
    resp = request(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    return Session(opener, cookie_val(cj, "hermex_admin_csrf"))


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> Session:
    opener, _cj = build_opener(insecure)
    resp = request(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"webmail login failed: HTTP {resp.status}")
    return Session(opener, "")


def adm_hdrs(sess: Session) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def check_ui_and_policy(adm: Session, admin_url: str) -> dict[str, object]:
    ui = request(adm.opener, "GET", f"{admin_url}/admin/ui/expiring-grants")
    record("admin_ui_200", ui.status == 200, f"HTTP {ui.status}")
    no_csrf = request(
        adm.opener, "PUT", f"{admin_url}/admin/expiring-grants/settings",
        payload={"notifications_enabled": True, "pre_expiry_warning_hours": 24},
    )
    record("csrf_enforced", no_csrf.status == 403, f"HTTP {no_csrf.status}")
    get_resp = request(adm.opener, "GET", f"{admin_url}/admin/expiring-grants/settings")
    record("settings_get", get_resp.status == 200, f"HTTP {get_resp.status}")
    return parse_obj(get_resp)


def check_policy_guardrails(adm: Session, admin_url: str, owner: str, target: str) -> None:
    pol = {
        "notifications_enabled": True,
        "pre_expiry_warning_hours": 24,
        "max_forward_days": 7,
        "max_delegate_days": 7,
        "require_expiry_external_forward": True,
        "allow_user_self_forward": True,
        "allow_user_external_forward": False,
    }
    upd = request(adm.opener, "PUT", f"{admin_url}/admin/expiring-grants/settings", headers=adm_hdrs(adm), payload=pol)
    record("settings_update_guardrails", upd.status == 200, f"HTTP {upd.status}")
    ext_no_exp = request(
        adm.opener, "PUT", f"{admin_url}/admin/users/{owner}/forward", headers=adm_hdrs(adm),
        payload={"forwardType": 0, "destination": "ext@outside.invalid"},
    )
    record("external_forward_requires_expiry", ext_no_exp.status == 400, f"HTTP {ext_no_exp.status}")
    too_long = request(
        adm.opener, "POST", f"{admin_url}/admin/expiring-grants", headers=adm_hdrs(adm),
        payload={
            "owner_username": owner, "grant_type": "forward", "target": target,
            "forward_type": 0, "expires_at": int(time.time()) + 30 * 86400, "reason": "e2e too long",
        },
    )
    record("max_forward_days_enforced", too_long.status == 400, f"HTTP {too_long.status}")


def check_forward_and_webmail(adm: Session, wm: Session, admin_url: str, base_url: str, owner: str, target: str) -> int:
    exp = int(time.time()) + 3600
    cr = request(
        adm.opener, "POST", f"{admin_url}/admin/expiring-grants", headers=adm_hdrs(adm),
        payload={
            "owner_username": owner, "grant_type": "forward", "target": target,
            "forward_type": 0, "expires_at": exp, "reason": "e2e vacation",
        },
    )
    obj = parse_obj(cr)
    gid = int(obj.get("id") or 0)
    record("create_expiring_forward", cr.status == 201 and gid > 0, f"HTTP {cr.status} id={gid}")
    ext = request(
        adm.opener, "POST", f"{admin_url}/admin/expiring-grants/{gid}/extend",
        headers=adm_hdrs(adm), payload={"expires_at": exp + 3600},
    )
    record("extend_expiring_forward", ext.status == 200, f"HTTP {ext.status}")
    wm_get = request(wm.opener, "GET", f"{base_url}/api/v1/settings/forward")
    wm_obj = parse_obj(wm_get)
    record(
        "webmail_forward_visible",
        wm_get.status == 200 and str(wm_obj.get("destination") or "") == target,
        f"HTTP {wm_get.status} dest={wm_obj.get('destination')}",
    )
    wm_ext = request(
        wm.opener, "PUT", f"{base_url}/api/v1/settings/forward",
        payload={"forwardType": 0, "destination": "ext@outside.invalid", "expiresAt": exp},
    )
    record("webmail_external_forward_blocked", wm_ext.status == 403, f"HTTP {wm_ext.status}")
    return gid


def server_now(adm: Session, admin_url: str) -> int:
    resp = request(adm.opener, "GET", f"{admin_url}/admin/expiring-grants/settings")
    hdr = resp.headers.get("date", "")
    if hdr:
        try:
            return int(parsedate_to_datetime(hdr).timestamp())
        except (TypeError, ValueError):
            pass
    return int(time.time())


def check_short_lived_expiry_sweep(adm: Session, admin_url: str, owner: str, target: str) -> list[int]:
    exp = server_now(adm, admin_url) + 2
    created_ids: list[int] = []
    for gt in ("delegate", "send_as"):
        resp = request(
            adm.opener, "POST", f"{admin_url}/admin/expiring-grants", headers=adm_hdrs(adm),
            payload={"owner_username": owner, "grant_type": gt, "target": target, "expires_at": exp, "reason": "e2e short"},
        )
        gid = int(parse_obj(resp).get("id") or 0)
        record(f"create_short_{gt}", resp.status == 201 and gid > 0, f"HTTP {resp.status} id={gid}")
        if gid > 0:
            created_ids.append(gid)
    time.sleep(4)
    sw = request(adm.opener, "POST", f"{admin_url}/admin/expiring-grants/sweep", headers=adm_hdrs(adm), payload={})
    sw_obj = parse_obj(sw)
    expired_n = int(sw_obj.get("expired") or 0)
    record("sweep_expires_grants", sw.status == 200 and expired_n >= 2, f"HTTP {sw.status} {sw_obj}")
    for gid in created_ids:
        chk = request(adm.opener, "GET", f"{admin_url}/admin/expiring-grants/{gid}")
        st = str(parse_obj(chk).get("status") or "")
        record(f"grant_{gid}_marked_expired", chk.status == 200 and st == "expired", f"status={st}")
    return created_ids


def cleanup(adm: Session, admin_url: str, owner: str, orig_pol: dict[str, object], fwd_id: int, short_ids: list[int]) -> None:
    for gid in [fwd_id] + short_ids:
        if gid > 0:
            request(adm.opener, "POST", f"{admin_url}/admin/expiring-grants/{gid}/revoke", headers=adm_hdrs(adm), payload={})
    request(adm.opener, "PUT", f"{admin_url}/admin/users/{owner}/forward", headers=adm_hdrs(adm), payload={"forwardType": 0, "destination": ""})
    if orig_pol:
        request(adm.opener, "PUT", f"{admin_url}/admin/expiring-grants/settings", headers=adm_hdrs(adm), payload=orig_pol)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    owner = args.user
    domain = owner.split("@", 1)[1] if "@" in owner else "hermesdns.com"
    target = f"charlie@{domain}"

    adm = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    wm = webmail_login(base_url, args.user, args.password, args.insecure)
    orig_pol: dict[str, object] = {}
    fwd_id = 0
    short_ids: list[int] = []
    try:
        orig_pol = check_ui_and_policy(adm, admin_url)
        check_policy_guardrails(adm, admin_url, owner, target)
        fwd_id = check_forward_and_webmail(adm, wm, admin_url, base_url, owner, target)
        short_ids = check_short_lived_expiry_sweep(adm, admin_url, owner, target)
    finally:
        cleanup(adm, admin_url, owner, orig_pol, fwd_id, short_ids)

    failed = [name for name, ok, _detail in RESULTS if not ok]
    print(f"Summary: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
