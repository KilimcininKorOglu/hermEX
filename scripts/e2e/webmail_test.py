#!/usr/bin/env python3
"""Comprehensive live Webmail SPA & API E2E test suite covering server.go routes."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class WebmailConfig:
    base_url: str
    user: str
    password: str
    opener: urllib.request.OpenerDirector
    cj: http.cookiejar.CookieJar


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def web_req(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "GET",
    json_body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def parse_json_obj(body: bytes) -> dict | None:
    try:
        val = json.loads(body)
        return val if isinstance(val, dict) else None
    except json.JSONDecodeError:
        return None


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPRedirectHandler(),
        urllib.request.HTTPCookieProcessor(cj),
    )
    return opener, cj


def test_public_and_auth(cfg: WebmailConfig) -> dict[str, str]:
    st, _, body = web_req(cfg.opener, cfg.base_url, "/")
    record("Webmail_SPA_index", st == 200 and b"<html" in body.lower(), f"status={st}")

    st, h, body = web_req(cfg.opener, cfg.base_url, "/api/v1/branding")
    brand = parse_json_obj(body)
    record(
        "Webmail_branding",
        st == 200 and "application/json" in h.get("content-type", "") and brand is not None and "version" in brand,
        f"status={st}",
    )

    st, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/contacts")
    record("Webmail_unauth_401", st == 401, f"status={st}")

    st, _, _ = web_req(
        cfg.opener, cfg.base_url, "/api/v1/auth/login", "POST", json_body={"email": cfg.user, "password": "WrongPassword123!"}
    )
    record("Webmail_bad_password_401", st == 401, f"status={st}")

    st, _, _ = web_req(
        cfg.opener, cfg.base_url, "/api/v1/auth/login", "POST", json_body={"email": cfg.user, "password": cfg.password}
    )
    record("Webmail_login", st == 200, f"status={st}")

    csrf = next((c.value for c in cfg.cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}

    st_empty, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/folders", "POST", json_body={"name": ""}, headers=hdrs)
    record("Webmail_empty_folder_name_400", st_empty == 400, f"status={st_empty}")
    return hdrs


def test_get_endpoints(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    now = datetime.now(timezone.utc)
    fb_start = now.strftime("%Y-%m-%dT00:00:00Z")
    fb_end = (now + timedelta(days=1)).strftime("%Y-%m-%dT00:00:00Z")

    get_endpoints = [
        ("auth_me", "/api/v1/auth/me"),
        ("account_2fa", "/api/v1/account/2fa"),
        ("account_app_passwords", "/api/v1/account/app-passwords"),
        ("account_sent_copy", "/api/v1/account/sent-copy"),
        ("groups", "/api/v1/groups"),
        ("mail_inbox", "/api/v1/mail/inbox"),
        ("mail_sent", "/api/v1/mail/sent"),
        ("mail_drafts", "/api/v1/mail/drafts"),
        ("mail_recoverable", "/api/v1/mail/recoverable"),
        ("mail_diagnostics", "/api/v1/mail/diagnostics"),
        ("search", "/api/v1/search?q=hermex"),
        ("threads", "/api/v1/threads?folder=inbox"),
        ("profile", "/api/v1/profile"),
        ("preferences", "/api/v1/preferences"),
        ("settings_meeting", "/api/v1/settings/meeting"),
        ("settings_read_receipts", "/api/v1/settings/read-receipts"),
        ("settings_appearance", "/api/v1/settings/appearance"),
        ("categories", "/api/v1/categories"),
        ("safe_senders", "/api/v1/safe-senders"),
        ("recipient_rules", "/api/v1/recipient-rules"),
        ("signatures", "/api/v1/signatures"),
        ("signature", "/api/v1/signature"),
        ("templates", "/api/v1/templates"),
        ("mailboxes", "/api/v1/mailboxes"),
        ("mailboxes_shared", "/api/v1/mailboxes/shared"),
        ("mailboxes_shared_as_owner", "/api/v1/mailboxes/shared-as-owner"),
        ("identities", "/api/v1/identities"),
        ("vacation", "/api/v1/vacation"),
        ("directory", f"/api/v1/directory?q={cfg.user.split('@')[0]}"),
        ("favorites", "/api/v1/favorites"),
        ("contacts", "/api/v1/contacts"),
        ("calendar_events", "/api/v1/calendar/events"),
        ("calendar_calendars", "/api/v1/calendar/calendars"),
        ("calendar_freebusy", f"/api/v1/calendar/freebusy?users={cfg.user}&start={fb_start}&end={fb_end}"),
        ("calendar_settings", "/api/v1/calendar/settings"),
        ("rooms", "/api/v1/rooms"),
        ("push_vapid", "/api/v1/push/vapid-public-key"),
        ("push_subscriptions", "/api/v1/push/subscriptions"),
        ("tasks", "/api/v1/tasks"),
        ("reminders", "/api/v1/reminders"),
        ("today", "/api/v1/today"),
        ("notes", "/api/v1/notes"),
        ("sessions", "/api/v1/sessions"),
        ("delegations", "/api/v1/delegations"),
        ("scheduled", "/api/v1/scheduled"),
        ("snoozed", "/api/v1/snoozed"),
        ("search_folders", "/api/v1/search-folders"),
        ("public_folders", "/api/v1/public-folders"),
        ("filters", "/api/v1/filters"),
        ("smime_cert", "/api/v1/smime/certificate"),
    ]
    for name, path in get_endpoints:
        st, h, _ = web_req(cfg.opener, cfg.base_url, path, headers=hdrs)
        ct = h.get("content-type", "")
        record(f"GET_{name}", st == 200 and "application/json" in ct, f"status={st} ct={ct}")

    st, h, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/smime/vault", headers=hdrs)
    record("GET_smime_vault", st in (200, 404) and "application/json" in h.get("content-type", ""), f"status={st}")

    st_inb, _, body_inb = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/inbox", headers=hdrs)
    inb_data = parse_json_obj(body_inb) or {}
    msgs = inb_data.get("messages", []) if st_inb == 200 else []
    mid = msgs[0].get("id", "") if msgs else "inbox:1"
    st, h, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/notes?id={urllib.parse.quote(mid)}", headers=hdrs)
    expected = (200,) if msgs else (200, 404)
    record("GET_mail_notes", st in expected and "application/json" in h.get("content-type", ""), f"status={st}")


def test_folder_and_draft_crud(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    fld_name = f"E2E_Web_{uuid.uuid4().hex[:6]}"
    st, _, body = web_req(cfg.opener, cfg.base_url, "/api/v1/folders", "POST", json_body={"name": fld_name}, headers=hdrs)
    data = parse_json_obj(body)
    fld_id = str((data or {}).get("id") or "")
    record("POST_create_folder", st in (200, 201) and bool(fld_id), f"status={st} id={fld_id}")

    if fld_id:
        st, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/folders/{urllib.parse.quote(fld_id)}", "DELETE", headers=hdrs)
        record("DELETE_folder", st in (200, 204), f"status={st}")

    st, _, body = web_req(
        cfg.opener, cfg.base_url, "/api/v1/mail/draft", "POST",
        json_body={"to": [cfg.user], "subject": f"E2E Webmail Draft {uuid.uuid4().hex[:6]}", "body": "Draft body"},
        headers=hdrs,
    )
    draft_data = parse_json_obj(body)
    draft_id = str((draft_data or {}).get("id") or "")
    record("POST_mail_draft", st in (200, 201) and bool(draft_id), f"status={st} id={draft_id}")

    if draft_id:
        st, _, _ = web_req(
            cfg.opener, cfg.base_url, f"/api/v1/mail/delete?id={urllib.parse.quote(draft_id)}", "DELETE", headers=hdrs
        )
        record("DELETE_mail_draft", st in (200, 204), f"status={st}")


def test_contact_crud(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "localhost"
    st, _, body = web_req(
        cfg.opener, cfg.base_url, "/api/v1/contacts", "POST",
        json_body={"name": "E2E Webmail Contact", "email": f"e2e-web@{domain}"}, headers=hdrs,
    )
    cdata = parse_json_obj(body)
    cid = str((cdata or {}).get("contact", {}).get("id") or "")
    record("POST_create_contact", st in (200, 201) and bool(cid), f"status={st}")
    if not cid:
        return
    st, _, _ = web_req(
        cfg.opener, cfg.base_url, f"/api/v1/contacts/{cid}", "PUT",
        json_body={"name": "E2E Webmail Contact Updated", "email": f"e2e-web@{domain}"}, headers=hdrs,
    )
    record("PUT_update_contact", st == 200, f"status={st}")
    st, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/contacts/{cid}", "DELETE", headers=hdrs)
    record("DELETE_contact", st in (200, 204), f"status={st}")


def test_task_crud(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st, _, body = web_req(
        cfg.opener, cfg.base_url, "/api/v1/tasks", "POST",
        json_body={"title": "E2E Task", "status": 0}, headers=hdrs,
    )
    tdata = parse_json_obj(body)
    tid = str((tdata or {}).get("task", {}).get("uid") or (tdata or {}).get("uid") or "")
    record("POST_create_task", st in (200, 201) and bool(tid), f"status={st}")
    if not tid:
        return
    st, _, _ = web_req(
        cfg.opener, cfg.base_url, f"/api/v1/tasks/{urllib.parse.quote(tid)}", "PUT",
        json_body={"summary": "E2E Task Updated", "priority": 2}, headers=hdrs,
    )
    record("PUT_update_task", st == 200, f"status={st}")
    st, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/tasks/{urllib.parse.quote(tid)}", "DELETE", headers=hdrs)
    record("DELETE_task", st in (200, 204), f"status={st}")


def test_contact_and_task_crud(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    test_contact_crud(cfg, hdrs)
    test_task_crud(cfg, hdrs)


def validate_sieve_syntax(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st_bad, _, body_bad = web_req(
        cfg.opener, cfg.base_url, "/api/v1/sieve/validate", "POST", json_body={"script": "invalid_cmd;"}, headers=hdrs
    )
    st_good, _, body_good = web_req(
        cfg.opener, cfg.base_url, "/api/v1/sieve/validate", "POST", json_body={"script": 'require "fileinto";\nkeep;\n'}, headers=hdrs
    )
    bad_valid = (parse_json_obj(body_bad) or {}).get("valid")
    good_valid = (parse_json_obj(body_good) or {}).get("valid")
    ok = st_bad == 200 and st_good == 200 and bad_valid is False and good_valid is True
    record("POST_sieve_validate", ok, f"bad={bad_valid} good={good_valid}")


def exercise_sieve_crud(cfg: WebmailConfig, hdrs: dict[str, str], name: str) -> None:
    script_src = 'require "fileinto";\nkeep;\n'
    st_put, _, _ = web_req(
        cfg.opener, cfg.base_url, f"/api/v1/sieve/scripts/{name}", "PUT", json_body={"script": script_src}, headers=hdrs
    )
    st_get, _, body_get = web_req(cfg.opener, cfg.base_url, f"/api/v1/sieve/scripts/{name}", headers=hdrs)
    got_src = str((parse_json_obj(body_get) or {}).get("script") or "")
    record("Webmail_sieve_PUT_GET", st_put == 200 and st_get == 200 and got_src == script_src, f"put={st_put} get={st_get}")

    st_act, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/sieve/scripts/{name}/activate", "POST", json_body={}, headers=hdrs)
    st_del_act, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/sieve/scripts/{name}", "DELETE", headers=hdrs)
    record("Webmail_sieve_activate_and_guard", st_act == 200 and st_del_act == 409, f"act={st_act} del_active={st_del_act}")


def test_sieve_scripts(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st, _, body = web_req(cfg.opener, cfg.base_url, "/api/v1/sieve/scripts", headers=hdrs)
    data = parse_json_obj(body) or {}
    ok_list = st == 200 and isinstance(data.get("scripts"), list) and "ruleMode" in data and "capabilities" in data
    record("GET_sieve_scripts", ok_list, f"status={st}")
    prev_active = str(data.get("active") or "")
    validate_sieve_syntax(cfg, hdrs)

    name = f"e2e_web_{uuid.uuid4().hex[:6]}"
    try:
        exercise_sieve_crud(cfg, hdrs, name)
    finally:
        web_req(cfg.opener, cfg.base_url, "/api/v1/sieve/deactivate", "POST", json_body={}, headers=hdrs)
        st_del, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/sieve/scripts/{name}", "DELETE", headers=hdrs)
        record("DELETE_sieve_script", st_del in (200, 404), f"status={st_del}")
        if prev_active:
            web_req(
                cfg.opener, cfg.base_url, f"/api/v1/sieve/scripts/{urllib.parse.quote(prev_active)}/activate", "POST", json_body={}, headers=hdrs
            )


def test_archive_export(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st_empty, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/export-archive?format=mbox", headers=hdrs)
    record("Webmail_export_archive_mbox", st_empty == 200, f"status={st_empty}")
    st_pst, _, pst_bytes = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/export-archive?format=pst", headers=hdrs)
    record("Webmail_export_archive_pst", st_pst == 200 and pst_bytes[:4] == b"!BDN", f"status={st_pst}")
    st_shared, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/export-archive?format=mbox&owner=bob@example.com", headers=hdrs)
    record("Webmail_export_archive_shared_403", st_shared == 403, f"status={st_shared}")


def _undo_send_restore(cfg: WebmailConfig, hdrs: dict[str, str], orig_delay: int, draft_id: str) -> None:
    if draft_id:
        web_req(
            cfg.opener, cfg.base_url,
            f"/api/v1/mail/delete?id={urllib.parse.quote(draft_id)}", "DELETE", headers=hdrs,
        )
    web_req(
        cfg.opener, cfg.base_url, "/api/v1/settings/undo-send", "PUT",
        json_body={"delaySeconds": orig_delay}, headers=hdrs,
    )


def _pick_or_seed_inbox_msg(cfg: WebmailConfig, hdrs: dict[str, str]) -> tuple[str, bool]:
    _, _, body = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/inbox?limit=5", headers=hdrs)
    msgs = (parse_json_obj(body) or {}).get("emails") or []
    if msgs and isinstance(msgs[0], dict) and msgs[0].get("id"):
        return str(msgs[0]["id"]), False
    subj = f"E2E Snooze {uuid.uuid4().hex[:6]}"
    st_s, _, _ = web_req(
        cfg.opener, cfg.base_url, "/api/v1/mail/send", "POST",
        json_body={"to": [cfg.user], "subject": subj, "body": "snooze seed"}, headers=hdrs,
    )
    if st_s != 200:
        return "", False
    import time as _t
    for _i in range(12):
        _t.sleep(0.5)
        _, _, b2 = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/inbox?limit=10", headers=hdrs)
        for m in (parse_json_obj(b2) or {}).get("emails") or []:
            if isinstance(m, dict) and m.get("subject") == subj and m.get("id"):
                return str(m["id"]), True
    return "", False


def _exercise_personal_templates(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    tpl_name = f"E2E Tpl {uuid.uuid4().hex[:6]}"
    shortcut = f"e2e{uuid.uuid4().hex[:5]}"
    try:
        st_bad, _, _ = web_req(
            cfg.opener, cfg.base_url, "/api/v1/templates", "POST",
            json_body={"name": tpl_name, "shortcut": "bad space", "body": "hello"}, headers=hdrs,
        )
        record("POST_template_bad_shortcut_400", st_bad == 400, f"status={st_bad}")

        st_ok, _, _ = web_req(
            cfg.opener, cfg.base_url, "/api/v1/templates", "POST",
            json_body={
                "name": tpl_name,
                "category": "E2E",
                "shortcut": shortcut,
                "subject": "Re: {{subject}}",
                "body": "Hi {{sender_name}}",
                "is_html": False,
            },
            headers=hdrs,
        )
        _, _, get_b = web_req(cfg.opener, cfg.base_url, "/api/v1/templates", headers=hdrs)
        gdata = parse_json_obj(get_b) or {}
        found = any(isinstance(x, dict) and x.get("name") == tpl_name and x.get("shortcut") == shortcut for x in (gdata.get("templates") or []))
        has_shared_key = "sharedTemplates" in gdata
        record("Webmail_canned_response_crud", st_ok == 200 and found and has_shared_key, f"st={st_ok} found={found}")
    finally:
        web_req(cfg.opener, cfg.base_url, f"/api/v1/templates?name={urllib.parse.quote(tpl_name)}", "DELETE", headers=hdrs)


def _verify_snoozed_listed(cfg: WebmailConfig, hdrs: dict[str, str], snoozed_id: str) -> str:
    st_ls, _, b_ls = web_req(cfg.opener, cfg.base_url, "/api/v1/snoozed", headers=hdrs)
    listed = (parse_json_obj(b_ls) or {}).get("snoozed") or []
    in_list = any(isinstance(x, dict) and x.get("id") == snoozed_id for x in listed)
    record("GET_snoozed_contains_item", st_ls == 200 and in_list, f"st={st_ls} count={len(listed)}")

    u2 = (datetime.now(timezone.utc) + timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
    st_re, _, b_re = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/snooze", "POST", json_body={"id": snoozed_id, "until": u2}, headers=hdrs)
    re_id = str((parse_json_obj(b_re) or {}).get("id") or snoozed_id)
    record("POST_mail_snooze_reschedule", st_re == 200 and re_id.startswith("snoozed:"), f"st={st_re}")
    return re_id


def _cleanup_snooze_seed(cfg: WebmailConfig, hdrs: dict[str, str], snoozed_id: str, restored_id: str, seeded: bool) -> None:
    if snoozed_id:
        st_f, _, b_f = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/unsnooze", "POST", json_body={"id": snoozed_id}, headers=hdrs)
        if st_f == 200:
            restored_id = str((parse_json_obj(b_f) or {}).get("id") or restored_id)
    if seeded and restored_id:
        web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/delete?id={urllib.parse.quote(restored_id)}", "DELETE", headers=hdrs)


def test_snooze_and_canned_responses(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    _exercise_personal_templates(cfg, hdrs)
    msg_id, seeded = _pick_or_seed_inbox_msg(cfg, hdrs)
    record("Snooze_inbox_candidate", bool(msg_id), f"id={msg_id}")
    if not msg_id:
        return
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    u1 = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    snoozed_id = ""
    restored_id = msg_id
    try:
        st_past, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/snooze", "POST", json_body={"id": msg_id, "until": past}, headers=hdrs)
        record("POST_mail_snooze_past_400", st_past == 400, f"status={st_past}")

        st_sn, _, b_sn = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/snooze", "POST", json_body={"id": msg_id, "until": u1}, headers=hdrs)
        snoozed_id = str((parse_json_obj(b_sn) or {}).get("id") or "")
        record("POST_mail_snooze", st_sn == 200 and snoozed_id.startswith("snoozed:"), f"st={st_sn} id={snoozed_id}")
        if not snoozed_id:
            return
        snoozed_id = _verify_snoozed_listed(cfg, hdrs, snoozed_id)
        st_un, _, b_un = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/unsnooze", "POST", json_body={"id": snoozed_id}, headers=hdrs)
        restored_id = str((parse_json_obj(b_un) or {}).get("id") or restored_id)
        record("POST_mail_unsnooze", st_un == 200 and restored_id.startswith("inbox:"), f"st={st_un} restored={restored_id}")
        if st_un == 200:
            snoozed_id = ""
    finally:
        _cleanup_snooze_seed(cfg, hdrs, snoozed_id, restored_id, seeded)


def test_profile_office_roundtrip(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st_get, _, b_get = web_req(cfg.opener, cfg.base_url, "/api/v1/profile", headers=hdrs)
    orig = parse_json_obj(b_get) or {}
    orig_office = str(orig.get("office") or "")
    test_office = f"E2E Office {uuid.uuid4().hex[:6]}"
    local_part = cfg.user.split("@")[0]
    try:
        st_put, _, b_put = web_req(
            cfg.opener, cfg.base_url, "/api/v1/profile", "PUT",
            json_body={"office": test_office}, headers=hdrs,
        )
        put_ok = st_put == 200 and (parse_json_obj(b_put) or {}).get("office") == test_office
        _, _, b_dir = web_req(cfg.opener, cfg.base_url, f"/api/v1/directory?q={urllib.parse.quote(local_part)}", headers=hdrs)
        entries = (parse_json_obj(b_dir) or {}).get("entries") or []
        dir_ok = any(isinstance(e, dict) and e.get("email") == cfg.user and e.get("office") == test_office for e in entries)
        record("Profile_and_directory_office_roundtrip", st_get == 200 and put_ok and dir_ok, f"put={st_put} dir={dir_ok}")
    finally:
        web_req(cfg.opener, cfg.base_url, "/api/v1/profile", "PUT", json_body={"office": orig_office}, headers=hdrs)


def test_undo_send(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st_get, _, body_get = web_req(cfg.opener, cfg.base_url, "/api/v1/settings/undo-send", headers=hdrs)
    cur = parse_json_obj(body_get) or {}
    orig_delay = int(cur.get("delaySeconds") or 0)
    record("GET_settings_undo_send", st_get == 200 and "delaySeconds" in cur, f"status={st_get}")

    st_bad, _, _ = web_req(
        cfg.opener, cfg.base_url, "/api/v1/settings/undo-send", "PUT",
        json_body={"delaySeconds": 15}, headers=hdrs,
    )
    record("PUT_settings_undo_send_invalid_400", st_bad == 400, f"status={st_bad}")

    draft_id = ""
    try:
        st_put, _, body_put = web_req(
            cfg.opener, cfg.base_url, "/api/v1/settings/undo-send", "PUT",
            json_body={"delaySeconds": 5}, headers=hdrs,
        )
        put_ok = st_put == 200 and (parse_json_obj(body_put) or {}).get("delaySeconds") == 5
        record("PUT_settings_undo_send_5", put_ok, f"status={st_put}")

        st_send, _, body_send = web_req(
            cfg.opener, cfg.base_url, "/api/v1/mail/send", "POST",
            json_body={"to": [cfg.user], "subject": f"E2E Undo {uuid.uuid4().hex[:6]}", "body": "Undo test"},
            headers=hdrs,
        )
        sdata = parse_json_obj(body_send) or {}
        undo_id = str(sdata.get("undoId") or "")
        record(
            "POST_mail_send_undo_pending",
            st_send == 200 and sdata.get("undoPending") is True and bool(undo_id),
            f"status={st_send} undoPending={sdata.get('undoPending')}",
        )
        if undo_id:
            st_undo, _, body_undo = web_req(
                cfg.opener, cfg.base_url, "/api/v1/mail/undo-send", "POST",
                json_body={"id": undo_id}, headers=hdrs,
            )
            udata = parse_json_obj(body_undo) or {}
            draft_id = str(udata.get("draftId") or "")
            record("POST_mail_undo_send", st_undo == 200 and draft_id.startswith("drafts:"), f"status={st_undo} draftId={draft_id}")

            st_dup, _, _ = web_req(
                cfg.opener, cfg.base_url, "/api/v1/mail/undo-send", "POST",
                json_body={"id": undo_id}, headers=hdrs,
            )
            record("POST_mail_undo_send_dup_404", st_dup == 404, f"status={st_dup}")
    finally:
        _undo_send_restore(cfg, hdrs, orig_delay, draft_id)


def _find_mail_by_subject(cfg: WebmailConfig, hdrs: dict[str, str], folder: str, subj: str, tries: int = 16) -> str:
    import time as _t
    for _ in range(tries):
        _, _, body = web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/{folder}?limit=10", headers=hdrs)
        for m in (parse_json_obj(body) or {}).get("emails") or []:
            if isinstance(m, dict) and m.get("subject") == subj and m.get("id"):
                return str(m["id"])
        _t.sleep(0.5)
    return ""


def _delete_mail_if_present(cfg: WebmailConfig, hdrs: dict[str, str], msg_id: str) -> None:
    if msg_id:
        web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/delete?id={urllib.parse.quote(msg_id)}", "DELETE", headers=hdrs)


def test_openpgp_lifecycle(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st_init, _, b_init = web_req(cfg.opener, cfg.base_url, "/api/v1/openpgp/key", headers=hdrs)
    init_obj = parse_json_obj(b_init) or {}
    had_existing = st_init == 200 and init_obj.get("hasKeys") is not False
    record("OpenPGP_GET_initial", st_init == 200, f"status={st_init} existing={had_existing}")
    if had_existing:
        return

    subj = f"E2E OpenPGP {uuid.uuid4().hex[:6]}"
    inbox_id = ""
    sent_id = ""
    try:
        st_bad, _, _ = web_req(
            cfg.opener, cfg.base_url, "/api/v1/openpgp/key", "POST",
            json_body={"mode": "browser", "publicKey": "invalid", "privateKey": "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----"},
            headers=hdrs,
        )
        record("OpenPGP_reject_browser_privateKey_400", st_bad == 400, f"status={st_bad}")

        st_gen, _, b_gen = web_req(
            cfg.opener, cfg.base_url, "/api/v1/openpgp/generate", "POST",
            json_body={"name": "E2E OpenPGP", "algorithm": "curve25519", "expiryDays": 30},
            headers=hdrs,
        )
        gen_obj = parse_json_obj(b_gen) or {}
        key_obj = gen_obj.get("key") if isinstance(gen_obj.get("key"), dict) else {}
        pub_armor = str(key_obj.get("publicKey") or "")
        rev_armor = str(gen_obj.get("revocationCertificate") or "")
        record(
            "OpenPGP_generate_curve25519",
            st_gen == 200 and len(str(key_obj.get("fingerprint") or "")) == 40 and "BEGIN PGP PUBLIC KEY BLOCK" in pub_armor and bool(rev_armor),
            f"status={st_gen} mode={key_obj.get('mode')}",
        )

        st_rev, _, b_rev = web_req(cfg.opener, cfg.base_url, "/api/v1/openpgp/revocation", headers=hdrs)
        record("OpenPGP_get_revocation", st_rev == 200 and bool((parse_json_obj(b_rev) or {}).get("revocation")), f"status={st_rev}")

        st_rcp, _, b_rcp = web_req(cfg.opener, cfg.base_url, f"/api/v1/openpgp/recipient?address={urllib.parse.quote(cfg.user)}", headers=hdrs)
        record("OpenPGP_recipient_lookup", st_rcp == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in str((parse_json_obj(b_rcp) or {}).get("publicKey") or ""), f"status={st_rcp}")

        kr_addr = f"peer-{uuid.uuid4().hex[:5]}@hermesdns.com"
        st_kput, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/openpgp/keyring", "POST", json_body={"address": kr_addr, "publicKey": pub_armor}, headers=hdrs)
        _, _, b_klist = web_req(cfg.opener, cfg.base_url, "/api/v1/openpgp/keyring", headers=hdrs)
        k_listed = any(isinstance(k, dict) and k.get("address") == kr_addr for k in ((parse_json_obj(b_klist) or {}).get("keys") or []))
        st_kdel, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/openpgp/keyring?address={urllib.parse.quote(kr_addr)}", "DELETE", headers=hdrs)
        record("OpenPGP_keyring_crud", st_kput == 200 and k_listed and st_kdel == 200, f"put={st_kput} listed={k_listed} del={st_kdel}")

        st_send, _, _ = web_req(
            cfg.opener, cfg.base_url, "/api/v1/mail/send", "POST",
            json_body={
                "to": [cfg.user],
                "subject": subj,
                "body": "E2E OpenPGP signed and encrypted body",
                "signMessage": True,
                "encryptMessage": True,
                "cryptoProtocol": "openpgp",
                "attachPublicKey": True,
            },
            headers=hdrs,
        )
        inbox_id = _find_mail_by_subject(cfg, hdrs, "inbox", subj) if st_send == 200 else ""
        sent_id = _find_mail_by_subject(cfg, hdrs, "sent", subj, tries=4) if st_send == 200 else ""
        pgp_ok = False
        detail_info = f"send={st_send} inbox={inbox_id}"
        if inbox_id:
            st_msg, _, b_msg = web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/message?id={urllib.parse.quote(inbox_id)}", headers=hdrs)
            mdata = parse_json_obj(b_msg) or {}
            pgp_ok = (
                st_msg == 200
                and mdata.get("pgpSigned") is True
                and mdata.get("pgpEncrypted") is True
                and mdata.get("pgpVerified") is True
                and "E2E OpenPGP signed and encrypted body" in str(mdata.get("body") or "")
            )
            detail_info = f"st={st_msg} signed={mdata.get('pgpSigned')} enc={mdata.get('pgpEncrypted')} ver={mdata.get('pgpVerified')}"
        record("OpenPGP_send_receive_sign_encrypt", st_send == 200 and pgp_ok, detail_info)
    finally:
        _delete_mail_if_present(cfg, hdrs, inbox_id)
        _delete_mail_if_present(cfg, hdrs, sent_id)
        st_del, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/openpgp/key", "DELETE", headers=hdrs)
        record("OpenPGP_delete_cleanup", st_del == 200, f"status={st_del}")


def run_tests(args: argparse.Namespace) -> int:
    opener, cj = build_opener(args.insecure)
    cfg = WebmailConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        opener=opener,
        cj=cj,
    )
    hdrs = test_public_and_auth(cfg)
    test_get_endpoints(cfg, hdrs)
    test_folder_and_draft_crud(cfg, hdrs)
    test_contact_and_task_crud(cfg, hdrs)
    test_sieve_scripts(cfg, hdrs)
    test_archive_export(cfg, hdrs)
    test_undo_send(cfg, hdrs)
    test_snooze_and_canned_responses(cfg, hdrs)
    test_profile_office_roundtrip(cfg, hdrs)
    test_openpgp_lifecycle(cfg, hdrs)

    st, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/auth/logout", "POST", json_body={}, headers=hdrs)
    record("Webmail_logout", st in (200, 204), f"status={st}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live Webmail SPA & API E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
