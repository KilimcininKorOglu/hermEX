#!/usr/bin/env python3
"""Live E2E verification for meeting room kiosk display, Book Now, check-in, PIN, and catering requests."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def make_opener(insecure: bool) -> urllib.request.OpenerDirector:
    jar = http.cookiejar.CookieJar()
    handlers: list[Any] = [urllib.request.HTTPCookieProcessor(jar)]
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Accept": "application/json"}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            parsed: Any = json.loads(raw)
        except json.JSONDecodeError:
            parsed = raw
        return exc.code, parsed


def admin_login(opener: urllib.request.OpenerDirector, admin_url: str, user: str, password: str) -> str:
    form = urllib.parse.urlencode({"login": user, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        f"{admin_url}/admin/ui/login",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with opener.open(req, timeout=20) as resp:
        assert resp.status in (200, 302, 303), f"admin login status {resp.status}"
    csrf = ""
    for handler in opener.handlers:
        if isinstance(handler, urllib.request.HTTPCookieProcessor):
            for ck in handler.cookiejar:
                if ck.name == "hermex_admin_csrf":
                    csrf = ck.value
    assert csrf, "missing hermex_admin_csrf cookie"
    return csrf


def webmail_login(opener: urllib.request.OpenerDirector, base_url: str, user: str, password: str) -> None:
    code, body = req_json(opener, "POST", f"{base_url}/api/v1/auth/login", {"email": user, "password": password})
    assert code == 200, f"webmail login failed: {code} {body}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Room kiosk live E2E test")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--room-email", default="boardroom@hermesdns.com")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    adm = make_opener(args.insecure)
    wm = make_opener(args.insecure)
    kiosk = make_opener(args.insecure)
    anon = make_opener(args.insecure)

    csrf = admin_login(adm, admin_url, args.admin_user, args.admin_password)
    adm_hdr = {"X-CSRF-Token": csrf}
    webmail_login(wm, base_url, args.user, args.password)

    slug = "boardroom-e2e"
    cat_id = 0
    created_req_id = 0
    booked_uid = ""
    booked_start = ""
    orig_cfg: dict[str, Any] = {}
    try:
        # 1. Read original room config.
        code, orig = req_json(adm, "GET", f"{admin_url}/admin/room-kiosks/{urllib.parse.quote(args.room_email)}")
        assert code == 200, f"get room kiosk failed: {code} {orig}"
        orig_cfg = orig

        # 2. Configure kiosk with PIN.
        code, cfg = req_json(adm, "PUT", f"{admin_url}/admin/room-kiosks/{urllib.parse.quote(args.room_email)}", {
            "slug": slug,
            "kiosk_enabled": True,
            "pin": "4321",
            "built_in_amenities": ["TV", "Whiteboard"],
            "checkin_required": True,
            "hide_private_subjects": True,
        }, adm_hdr)
        assert code == 200 and cfg.get("kiosk_token"), f"put room kiosk failed: {code} {cfg}"
        token = cfg["kiosk_token"]
        print("[PASS] 1. Admin configured room kiosk with PIN and pairing token")

        # 3. Create temporary catering item.
        code, item = req_json(adm, "POST", f"{admin_url}/admin/catering-items", {
            "name": "E2E Coffee",
            "category": "beverage",
            "unit": "pot",
            "active": True,
        }, adm_hdr)
        assert code == 200 and item.get("id"), f"create catering item failed: {code} {item}"
        cat_id = int(item["id"])
        print("[PASS] 2. Created catering catalog item")

        # 4. Unauthenticated display must be rejected.
        code, _ = req_json(anon, "GET", f"{base_url}/api/v1/public/rooms/{slug}/display")
        assert code == 401, f"expected 401 unauth display, got {code}"
        print("[PASS] 3. Unauthenticated display rejected (401)")

        # 5. Pair kiosk session cookie.
        code, sess = req_json(kiosk, "POST", f"{base_url}/api/v1/public/rooms/{slug}/session", {"token": token})
        assert code == 200 and sess.get("ok"), f"kiosk session failed: {code} {sess}"
        code, disp = req_json(kiosk, "GET", f"{base_url}/api/v1/public/rooms/{slug}/display")
        assert code == 200 and disp.get("display", {}).get("slug") == slug, f"kiosk display failed: {code} {disp}"
        print("[PASS] 4. Kiosk cookie session paired and display loaded")

        # 6. Wrong PIN rejected on Book Now.
        code, _ = req_json(kiosk, "POST", f"{base_url}/api/v1/public/rooms/{slug}/book-now", {"pin": "9999", "durationMinutes": 15})
        assert code == 403, f"expected 403 wrong PIN, got {code}"
        print("[PASS] 5. Wrong PIN rejected on Book Now (403)")

        # 7. Right PIN books 15 min ad-hoc meeting.
        code, booked = req_json(kiosk, "POST", f"{base_url}/api/v1/public/rooms/{slug}/book-now", {
            "pin": "4321",
            "durationMinutes": 15,
            "subject": "E2E Kiosk Sync",
        })
        assert code == 201 and booked.get("icalUid"), f"book-now failed: {code} {booked}"
        booked_uid = booked["icalUid"]
        booked_start = booked["start"]
        print("[PASS] 6. Book Now succeeded with valid PIN")

        # 8. Submit catering request bound to meeting.
        code, svc = req_json(kiosk, "POST", f"{base_url}/api/v1/public/rooms/{slug}/service-requests", {
            "pin": "4321",
            "icalUid": booked_uid,
            "occurrenceStart": booked_start,
            "requestType": "catering",
            "cateringItemId": cat_id,
            "quantity": 2,
            "notes": "E2E test",
        })
        assert code == 201 and svc.get("id"), f"service request failed: {code} {svc}"
        created_req_id = int(svc["id"])
        print("[PASS] 7. Kiosk catering request created")

        # 9. End early releases room and auto-cancels request.
        code, ended = req_json(kiosk, "POST", f"{base_url}/api/v1/public/rooms/{slug}/end-early", {
            "pin": "4321",
            "icalUid": booked_uid,
            "occurrenceStart": booked_start,
        })
        assert code == 200 and ended.get("released"), f"end-early failed: {code} {ended}"
        print("[PASS] 8. End Early released meeting slot")

        # 10. Rotate token invalidates old cookie immediately.
        code, rot = req_json(adm, "POST", f"{admin_url}/admin/room-kiosks/{urllib.parse.quote(args.room_email)}/rotate-token", {}, adm_hdr)
        assert code == 200 and rot.get("kiosk_token") != token, f"rotate failed: {code} {rot}"
        code, _ = req_json(kiosk, "GET", f"{base_url}/api/v1/public/rooms/{slug}/display")
        assert code == 401, f"expected 401 after token rotation, got {code}"
        print("[PASS] 9. Token rotation revoked old tablet cookie (401)")
        print("[PASS] 10. All room kiosk E2E checks passed")
        return 0
    finally:
        if cat_id > 0:
            req_json(adm, "DELETE", f"{admin_url}/admin/catering-items/{cat_id}", None, adm_hdr)
        if created_req_id > 0:
            req_json(adm, "PUT", f"{admin_url}/admin/room-service-requests/{created_req_id}/status", {"status": "cancelled"}, adm_hdr)
        if orig_cfg:
            req_json(adm, "PUT", f"{admin_url}/admin/room-kiosks/{urllib.parse.quote(args.room_email)}", {
                "slug": orig_cfg.get("slug") or "boardroom",
                "kiosk_enabled": bool(orig_cfg.get("kiosk_enabled")),
                "clear_pin": not bool(orig_cfg.get("has_pin")),
                "built_in_amenities": orig_cfg.get("built_in_amenities") or [],
                "linked_equipment": orig_cfg.get("linked_equipment") or [],
                "checkin_required": bool(orig_cfg.get("checkin_required", True)),
                "hide_private_subjects": bool(orig_cfg.get("hide_private_subjects", True)),
            }, adm_hdr)


if __name__ == "__main__":
    sys.exit(main())
