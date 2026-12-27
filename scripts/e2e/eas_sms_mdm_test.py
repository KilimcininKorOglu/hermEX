#!/usr/bin/env python3
"""Live E2E check for Exchange ActiveSync SMS sync and MDM device inventory export."""

import argparse
import base64
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple


# WBXML 1.3 helpers matching internal/wbxml code pages and tokens.
STR_I = 0x03
END = 0x01
SWITCH_PAGE = 0x00

CP_AIRSYNC = 0
CP_EMAIL = 2
CP_PROVISION = 14
CP_SETTINGS = 18
CP_AIRSYNCBASE = 17
CP_GETITEMESTIMATE = 6
CP_ITEMOPERATIONS = 20
CP_SEARCH = 15
CP_EMAIL2 = 22

# (code_page, token_id)
T_SYNC = (CP_AIRSYNC, 0x05)
T_RESPONSES = (CP_AIRSYNC, 0x06)
T_ADD = (CP_AIRSYNC, 0x07)
T_CHANGE = (CP_AIRSYNC, 0x08)
T_DELETE = (CP_AIRSYNC, 0x09)
T_SYNC_KEY = (CP_AIRSYNC, 0x0B)
T_CLIENT_ID = (CP_AIRSYNC, 0x0C)
T_SERVER_ID = (CP_AIRSYNC, 0x0D)
T_STATUS = (CP_AIRSYNC, 0x0E)
T_COLLECTION = (CP_AIRSYNC, 0x0F)
T_CLASS = (CP_AIRSYNC, 0x10)
T_COLLECTION_ID = (CP_AIRSYNC, 0x12)
T_OPTIONS = (CP_AIRSYNC, 0x17)
T_FILTER_TYPE = (CP_AIRSYNC, 0x18)
T_COMMANDS = (CP_AIRSYNC, 0x16)
T_COLLECTIONS = (CP_AIRSYNC, 0x1C)
T_DATA = (CP_AIRSYNC, 0x1D)

T_EM_DATE_RECV = (CP_EMAIL, 0x0F)
T_EM_IMPORTANCE = (CP_EMAIL, 0x12)
T_EM_READ = (CP_EMAIL, 0x15)
T_EM_TO = (CP_EMAIL, 0x16)
T_EM_FROM = (CP_EMAIL, 0x18)
T_EM_CPID = (CP_EMAIL, 0x39)

T_AB_BODY_PREF = (CP_AIRSYNCBASE, 0x05)
T_AB_TYPE = (CP_AIRSYNCBASE, 0x06)
T_AB_BODY = (CP_AIRSYNCBASE, 0x0A)
T_AB_DATA = (CP_AIRSYNCBASE, 0x0B)

T_PV_PROVISION = (CP_PROVISION, 0x05)
T_PV_POLICIES = (CP_PROVISION, 0x06)
T_PV_POLICY = (CP_PROVISION, 0x07)
T_PV_POLICY_TYPE = (CP_PROVISION, 0x08)
T_PV_POLICY_KEY = (CP_PROVISION, 0x09)
T_PV_STATUS = (CP_PROVISION, 0x0B)

T_ST_SETTINGS = (CP_SETTINGS, 0x05)
T_ST_STATUS = (CP_SETTINGS, 0x06)
T_ST_SET = (CP_SETTINGS, 0x08)
T_ST_DEVINFO = (CP_SETTINGS, 0x16)
T_ST_MODEL = (CP_SETTINGS, 0x17)
T_ST_OS = (CP_SETTINGS, 0x1A)
T_ST_OS_LANG = (CP_SETTINGS, 0x1B)
T_ST_PHONE = (CP_SETTINGS, 0x1C)
T_ST_ENABLE_SMS = (CP_SETTINGS, 0x21)
T_ST_FRIENDLY = (CP_SETTINGS, 0x19)

T_GIE = (CP_GETITEMESTIMATE, 0x05)
T_GIE_COLLS = (CP_GETITEMESTIMATE, 0x07)
T_GIE_COLL = (CP_GETITEMESTIMATE, 0x08)
T_GIE_COLL_ID = (CP_GETITEMESTIMATE, 0x0A)
T_GIE_RESP = (CP_GETITEMESTIMATE, 0x0D)
T_GIE_STATUS = (CP_GETITEMESTIMATE, 0x0E)

T_IO = (CP_ITEMOPERATIONS, 0x05)
T_IO_FETCH = (CP_ITEMOPERATIONS, 0x06)
T_IO_STORE = (CP_ITEMOPERATIONS, 0x07)
T_IO_STATUS = (CP_ITEMOPERATIONS, 0x0D)
T_IO_RESP = (CP_ITEMOPERATIONS, 0x0E)

T_SR = (CP_SEARCH, 0x05)
T_SR_STORE = (CP_SEARCH, 0x07)
T_SR_NAME = (CP_SEARCH, 0x08)
T_SR_QUERY = (CP_SEARCH, 0x09)
T_SR_RESP = (CP_SEARCH, 0x0D)
T_SR_RESULT = (CP_SEARCH, 0x0E)
T_SR_AND = (CP_SEARCH, 0x13)
T_SR_FREETEXT = (CP_SEARCH, 0x15)


def build_wbxml(tree: Tuple[Tuple[int, int], object]) -> bytes:
    buf = bytearray([0x03, 0x01, 0x6A, 0x00])
    state = [0]  # current code page

    def switch(page: int) -> None:
        if page != state[0]:
            buf.extend([SWITCH_PAGE, page])
            state[0] = page

    def walk(node: Tuple[Tuple[int, int], object]) -> None:
        (page, tok), payload = node
        switch(page)
        if isinstance(payload, str):
            buf.append(tok | 0x40)
            buf.append(STR_I)
            buf.extend(payload.encode("utf-8"))
            buf.append(0x00)
            buf.append(END)
            return
        assert isinstance(payload, list)
        if not payload:
            buf.append(tok)
            return
        buf.append(tok | 0x40)
        for ch in payload:
            walk(ch)
        buf.append(END)

    walk(tree)
    return bytes(buf)


def parse_wbxml_texts(data: bytes) -> Dict[Tuple[int, int], List[str]]:
    """Extract inline string values keyed by (code_page, token) for quick checks."""
    found: Dict[Tuple[int, int], List[str]] = {}
    stack: List[Tuple[int, int]] = []
    page = 0
    i = 4  # version, publicid, charset, strtbl len(0)
    while i < len(data):
        b = data[i]
        i += 1
        if b == SWITCH_PAGE:
            page = data[i]
            i += 1
        elif b == END:
            if stack:
                stack.pop()
        elif b == STR_I:
            end = data.index(0x00, i)
            val = data[i:end].decode("utf-8", errors="replace")
            i = end + 1
            if stack:
                found.setdefault(stack[-1], []).append(val)
        elif b == 0xC3:  # OPAQUE
            length = 0
            while True:
                cb = data[i]
                i += 1
                length = (length << 7) | (cb & 0x7F)
                if cb & 0x80 == 0:
                    break
            i += length
        else:
            has_content = (b & 0x40) != 0
            tok = b & 0x3F
            if has_content:
                stack.append((page, tok))
    return found


def eas_post(
    eas_base: str,
    cmd: str,
    user: str,
    password: str,
    device_id: str,
    payload: bytes,
    proto: str = "16.1",
    policy_key: str = "",
) -> Tuple[int, bytes]:
    url = (
        f"{eas_base.rstrip('/')}/Microsoft-Server-ActiveSync"
        f"?Cmd={urllib.parse.quote(cmd)}&User={urllib.parse.quote(user)}"
        f"&DeviceId={urllib.parse.quote(device_id)}&DeviceType=iPhone"
    )
    auth = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(url, data=payload, method="POST")
    req.add_header("Authorization", f"Basic {auth}")
    req.add_header("Content-Type", "application/vnd.ms-sync.wbxml")
    req.add_header("MS-ASProtocolVersion", proto)
    if policy_key:
        req.add_header("X-MS-PolicyKey", policy_key)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def provision_device(eas_base: str, user: str, password: str, device_id: str) -> str:
    p1 = build_wbxml((T_PV_PROVISION, [
        (T_PV_POLICIES, [(T_PV_POLICY, [(T_PV_POLICY_TYPE, "MS-EAS-Provisioning-WBXML")])]),
    ]))
    st1, raw1 = eas_post(eas_base, "Provision", user, password, device_id, p1)
    if st1 != 200:
        raise RuntimeError(f"Provision phase 1 failed: HTTP {st1}")
    temp_key = parse_wbxml_texts(raw1).get(T_PV_POLICY_KEY, [""])[0]
    if not temp_key or temp_key == "1":
        return temp_key
    p2 = build_wbxml((T_PV_PROVISION, [
        (T_PV_POLICIES, [(T_PV_POLICY, [
            (T_PV_POLICY_TYPE, "MS-EAS-Provisioning-WBXML"),
            (T_PV_POLICY_KEY, temp_key),
            (T_PV_STATUS, "1"),
        ])]),
    ]))
    st2, raw2 = eas_post(eas_base, "Provision", user, password, device_id, p2)
    if st2 != 200:
        raise RuntimeError(f"Provision phase 2 failed: HTTP {st2}")
    return parse_wbxml_texts(raw2).get(T_PV_POLICY_KEY, [""])[0]


def admin_login(admin_base: str, user: str, password: str) -> Tuple[str, str]:
    url = f"{admin_base.rstrip('/')}/admin/login"
    body = json.dumps({"login": user, "password": password}).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    session_ck = ""
    csrf_tok = ""
    with urllib.request.urlopen(req, timeout=20) as resp:
        cookies = resp.headers.get_all("Set-Cookie") or []
        for ck in cookies:
            part = ck.split(";", 1)[0]
            if part.startswith("hermex_admin="):
                session_ck = part
            elif part.startswith("hermex_admin_csrf="):
                csrf_tok = part.split("=", 1)[1]
        if session_ck:
            return session_ck, csrf_tok
        raw = json.loads(resp.read().decode("utf-8"))
        if "token" in raw:
            return f"hermex_admin={raw['token']}", csrf_tok
    raise RuntimeError("admin login did not return session cookie")


def admin_get(admin_base: str, path: str, cookie: str) -> Tuple[int, str, str]:
    req = urllib.request.Request(f"{admin_base.rstrip('/')}{path}", method="GET")
    req.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", ""), exc.read().decode("utf-8", errors="replace")


def admin_delete_device(admin_base: str, cookie: str, csrf: str, mail_user: str, device_id: str) -> int:
    url = f"{admin_base.rstrip('/')}/admin/users/{urllib.parse.quote(mail_user)}/devices/action"
    body = json.dumps({"deviceId": device_id, "action": "delete"}).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Cookie", f"{cookie}; hermex_admin_csrf={csrf}" if csrf else cookie)
    if csrf:
        req.add_header("X-CSRF-Token", csrf)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def check(results: List[bool], name: str, ok: bool, detail: str) -> None:
    tag = "PASS" if ok else "FAIL"
    print(f"[{tag}] {name} -> {detail}")
    results.append(ok)


def run_sms_and_mdm_checks(args: argparse.Namespace) -> int:
    results: List[bool] = []
    dev_id = "e2esmsmdm01"
    inbox_id = "13"  # PrivateFIDInbox (0x0d)
    cookie: Optional[str] = None
    created_sid = ""

    # 0. Two-phase Provision handshake (required when a default EAS policy is active)
    policy_key = provision_device(args.eas_base, args.mail_user, args.mail_pass, dev_id)
    check(results, "eas_provision", policy_key != "", f"policyKey={policy_key}")

    # 1. Settings DeviceInformation + OutboundSMS
    set_body = build_wbxml((T_ST_SETTINGS, [
        (T_ST_DEVINFO, [(T_ST_SET, [
            (T_ST_MODEL, "E2E-Pixel"),
            (T_ST_FRIENDLY, "E2E SMS Phone"),
            (T_ST_OS, "Android 15"),
            (T_ST_OS_LANG, "tr-TR"),
            (T_ST_PHONE, "+905551112233"),
            (T_ST_ENABLE_SMS, "1"),
        ])]),
    ]))
    st, raw = eas_post(args.eas_base, "Settings", args.mail_user, args.mail_pass, dev_id, set_body, policy_key=policy_key)
    st_texts = parse_wbxml_texts(raw)
    check(results, "eas_settings_devinfo", st == 200 and st_texts.get(T_ST_STATUS, [""])[0] == "1", f"HTTP {st}")

    # 2. Prime Inbox sync key 0 -> 1
    p_body = build_wbxml((T_SYNC, [(T_COLLECTIONS, [(T_COLLECTION, [(T_SYNC_KEY, "0"), (T_COLLECTION_ID, inbox_id)])])]))
    st, raw = eas_post(args.eas_base, "Sync", args.mail_user, args.mail_pass, dev_id, p_body, policy_key=policy_key)
    p_texts = parse_wbxml_texts(raw)
    sync_key = p_texts.get(T_SYNC_KEY, [""])[0]
    check(results, "eas_sync_prime", st == 200 and sync_key == "1", f"HTTP {st} key={sync_key}")

    # 3. Sync Add SMS
    add_body = build_wbxml((T_SYNC, [(T_COLLECTIONS, [(T_COLLECTION, [
        (T_SYNC_KEY, sync_key),
        (T_COLLECTION_ID, inbox_id),
        (T_OPTIONS, [(T_CLASS, "SMS"), (T_FILTER_TYPE, "0"), (T_AB_BODY_PREF, [(T_AB_TYPE, "1")])]),
        (T_COMMANDS, [(T_ADD, [
            (T_CLIENT_ID, "e2e-sms-1"),
            (T_CLASS, "SMS"),
            (T_DATA, [
                (T_EM_FROM, '"Alice" [MOBILE:+905551112233]'),
                (T_EM_TO, '"Bob" [MOBILE:+905559998877]'),
                (T_EM_DATE_RECV, "2026-12-27T12:00:00.000Z"),
                (T_EM_IMPORTANCE, "1"),
                (T_EM_READ, "0"),
                (T_EM_CPID, "65001"),
                (T_AB_BODY, [(T_AB_TYPE, "1"), (T_AB_DATA, "e2esmsunique42")]),
            ]),
        ])]),
    ])])]))
    st, raw = eas_post(args.eas_base, "Sync", args.mail_user, args.mail_pass, dev_id, add_body, policy_key=policy_key)
    a_texts = parse_wbxml_texts(raw)
    created_sid = a_texts.get(T_SERVER_ID, [""])[0]
    sync_key = a_texts.get(T_SYNC_KEY, [sync_key])[0]
    check(results, "eas_sms_add", st == 200 and created_sid != "", f"HTTP {st} sid={created_sid}")

    # 4. Change disallowed field rejected (Status 6)
    bad_chg = build_wbxml((T_SYNC, [(T_COLLECTIONS, [(T_COLLECTION, [
        (T_SYNC_KEY, sync_key),
        (T_COLLECTION_ID, inbox_id),
        (T_COMMANDS, [(T_CHANGE, [
            (T_SERVER_ID, created_sid),
            (T_DATA, [(T_EM_FROM, '"Evil" [MOBILE:0]')]),
        ])]),
    ])])]))
    st, raw = eas_post(args.eas_base, "Sync", args.mail_user, args.mail_pass, dev_id, bad_chg, policy_key=policy_key)
    b_texts = parse_wbxml_texts(raw)
    sync_key = b_texts.get(T_SYNC_KEY, [sync_key])[0]
    check(results, "eas_sms_bad_change_refused", st == 200 and "6" in b_texts.get(T_STATUS, []), f"HTTP {st} statuses={b_texts.get(T_STATUS)}")

    # 5. GetItemEstimate with SMS
    est_body = build_wbxml((T_GIE, [(T_GIE_COLLS, [(T_GIE_COLL, [
        (T_SYNC_KEY, sync_key),
        (T_GIE_COLL_ID, inbox_id),
        (T_OPTIONS, [(T_CLASS, "SMS"), (T_FILTER_TYPE, "0")]),
    ])])]))
    st, raw = eas_post(args.eas_base, "GetItemEstimate", args.mail_user, args.mail_pass, dev_id, est_body, policy_key=policy_key)
    e_texts = parse_wbxml_texts(raw)
    check(results, "eas_sms_estimate", st == 200 and "1" in e_texts.get(T_GIE_STATUS, []), f"HTTP {st}")

    # 6. ItemOperations Fetch returns Class=SMS
    fetch_body = build_wbxml((T_IO, [(T_IO_FETCH, [
        (T_IO_STORE, "Mailbox"),
        (T_COLLECTION_ID, inbox_id),
        (T_SERVER_ID, created_sid),
    ])]))
    st, raw = eas_post(args.eas_base, "ItemOperations", args.mail_user, args.mail_pass, dev_id, fetch_body, policy_key=policy_key)
    f_texts = parse_wbxml_texts(raw)
    check(results, "eas_sms_fetch", st == 200 and "SMS" in f_texts.get(T_CLASS, []), f"HTTP {st} classes={f_texts.get(T_CLASS)}")

    # 7. Search with Class=SMS
    sr_body = build_wbxml((T_SR, [(T_SR_STORE, [
        (T_SR_NAME, "Mailbox"),
        (T_SR_QUERY, [(T_SR_AND, [(T_CLASS, "SMS"), (T_SR_FREETEXT, "e2esmsunique42")])]),
    ])]))
    st, raw = eas_post(args.eas_base, "Search", args.mail_user, args.mail_pass, dev_id, sr_body, policy_key=policy_key)
    s_texts = parse_wbxml_texts(raw)
    check(results, "eas_sms_search", st == 200 and "SMS" in s_texts.get(T_CLASS, []), f"HTTP {st} classes={s_texts.get(T_CLASS)}")

    # 8. Admin MDM inventory JSON & CSV
    cookie, csrf = admin_login(args.admin_base, args.admin_user, args.admin_pass)
    st, ct, body = admin_get(args.admin_base, f"/admin/mobile-devices/inventory?user={urllib.parse.quote(args.mail_user)}", cookie)
    parsed = json.loads(body) if st == 200 else {}
    found_dev = any(d.get("deviceId") == dev_id and d.get("os") == "Android 15" and d.get("enableOutboundSMS") == "1" for d in parsed.get("devices", []))
    check(results, "admin_inventory_json", st == 200 and found_dev, f"HTTP {st} found={found_dev}")

    st, ct, csv_body = admin_get(args.admin_base, f"/admin/mobile-devices/export?format=csv&user={urllib.parse.quote(args.mail_user)}", cookie)
    csv_ok = st == 200 and "text/csv" in ct and dev_id in csv_body and "'+905551112233" in csv_body and "policy_compliance" in csv_body
    check(results, "admin_inventory_csv", csv_ok, f"HTTP {st} ct={ct}")

    # 9. Cleanup SMS item and test device
    if created_sid:
        del_body = build_wbxml((T_SYNC, [(T_COLLECTIONS, [(T_COLLECTION, [
            (T_SYNC_KEY, sync_key),
            (T_COLLECTION_ID, inbox_id),
            (T_COMMANDS, [(T_DELETE, [(T_SERVER_ID, created_sid)])]),
        ])])]))
        st, _ = eas_post(args.eas_base, "Sync", args.mail_user, args.mail_pass, dev_id, del_body, policy_key=policy_key)
        check(results, "cleanup_sms", st == 200, f"HTTP {st}")
    if cookie:
        del_st = admin_delete_device(args.admin_base, cookie, csrf, args.mail_user, dev_id)
        check(results, "cleanup_device", del_st == 204, f"HTTP {del_st}")

    passed = sum(1 for ok in results if ok)
    failed = len(results) - passed
    print(f"Summary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--eas-base", required=True)
    parser.add_argument("--admin-base", required=True)
    parser.add_argument("--mail-user", required=True)
    parser.add_argument("--mail-pass", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-pass", required=True)
    return run_sms_and_mdm_checks(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
