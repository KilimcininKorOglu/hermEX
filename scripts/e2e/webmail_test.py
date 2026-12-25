#!/usr/bin/env python3
"""Comprehensive live Webmail SPA & API E2E test suite covering server.go routes."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import http.cookiejar
import json
import os
import ssl
import struct
import subprocess
import sys
import tempfile
import time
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


def test_pwa_endpoints(cfg: WebmailConfig) -> None:
    st_idx, _, b_idx = web_req(cfg.opener, cfg.base_url, "/")
    idx_txt = b_idx.decode("utf-8", "replace")
    record(
        "Webmail_PWA_index_links",
        st_idx == 200 and 'rel="manifest"' in idx_txt and 'name="theme-color"' in idx_txt,
        f"status={st_idx}",
    )

    host = urllib.parse.urlparse(cfg.base_url).hostname or ""
    st_br, h_br, b_br = web_req(cfg.opener, cfg.base_url, f"/api/v1/branding?domain={urllib.parse.quote(host)}")
    brand = parse_json_obj(b_br) or {}
    record(
        "Webmail_PWA_branding_no_store",
        st_br == 200 and "no-store" in h_br.get("cache-control", ""),
        f"cc={h_br.get('cache-control', '')}",
    )

    st_mf, h_mf, b_mf = web_req(cfg.opener, cfg.base_url, "/manifest.webmanifest")
    mf = parse_json_obj(b_mf) or {}
    icons = {i.get("src") for i in mf.get("icons", []) if isinstance(i, dict)}
    want_icons = {"/favicon.svg", "/pwa-192.png", "/pwa-512.png", "/pwa-maskable-512.png"}
    want_name = brand.get("app_name") or "hermEX Webmail"
    record(
        "Webmail_PWA_manifest",
        st_mf == 200
        and "application/manifest+json" in h_mf.get("content-type", "")
        and h_mf.get("cache-control") == "no-cache"
        and "host" in h_mf.get("vary", "").lower()
        and mf.get("display") == "standalone"
        and mf.get("start_url") == "/"
        and mf.get("scope") == "/"
        and mf.get("name") == want_name
        and want_icons.issubset(icons),
        f"status={st_mf} name={mf.get('name')} icons={len(icons)}",
    )

    st_sw, h_sw, b_sw = web_req(cfg.opener, cfg.base_url, "/sw.js")
    sw_txt = b_sw.decode("utf-8", "replace")
    record(
        "Webmail_PWA_service_worker",
        st_sw == 200
        and h_sw.get("cache-control") == "no-cache"
        and h_sw.get("service-worker-allowed") == "/"
        and "/vite.svg" not in sw_txt
        and "/favicon.svg" in sw_txt
        and '"/api/"' in sw_txt,
        f"status={st_sw} sw_allowed={h_sw.get('service-worker-allowed', '')}",
    )

    st_off, h_off, b_off = web_req(cfg.opener, cfg.base_url, "/offline.html")
    record(
        "Webmail_PWA_offline_page",
        st_off == 200 and "text/html" in h_off.get("content-type", "") and b"offline" in b_off.lower(),
        f"status={st_off}",
    )

    for icon_path in ("/pwa-192.png", "/pwa-512.png", "/pwa-maskable-512.png"):
        st_ic, h_ic, b_ic = web_req(cfg.opener, cfg.base_url, icon_path)
        record(
            f"Webmail_PWA_icon_{icon_path.strip('/')}",
            st_ic == 200 and "image/png" in h_ic.get("content-type", "") and b_ic.startswith(b"\x89PNG\r\n\x1a\n"),
            f"status={st_ic} bytes={len(b_ic)}",
        )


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
    test_contact_bulk_export_import(cfg, hdrs)
    test_task_crud(cfg, hdrs)


def _post_contacts_import(
    cfg: WebmailConfig, hdrs: dict[str, str], query: str, ctype: str, payload: bytes
) -> tuple[int, dict | None]:
    url = cfg.base_url.rstrip("/") + "/api/v1/contacts/import?" + query
    req = urllib.request.Request(url, data=payload, method="POST")
    req.add_header("Content-Type", ctype)
    for k, v in hdrs.items():
        req.add_header(k, v)
    try:
        with cfg.opener.open(req, timeout=20) as resp:
            return resp.status, parse_json_obj(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, parse_json_obj(e.read())


def test_contact_bulk_export_import(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    domain = cfg.user.split("@", 1)[1] if "@" in cfg.user else "localhost"
    tag = uuid.uuid4().hex[:6]
    email_base = f"e2e-bulk-{tag}@{domain}"
    email_imp = f"e2e-bulk-imp-{tag}@{domain}"
    group_name = f"E2E Bulk Group {tag}"
    created_ids: list[str] = []
    try:
        st_c, _, body_c = web_req(
            cfg.opener, cfg.base_url, "/api/v1/contacts", "POST",
            json_body={
                "name": f"Çağrı Şğüöç İ {tag}",
                "email": email_base,
                "mobilePhone": "+90 532 100 0001",
                "company": "Hermes Test Şti. " + ("Ü" * 40),
            },
            headers=hdrs,
        )
        cid = str((parse_json_obj(body_c) or {}).get("contact", {}).get("id") or "")
        if cid:
            created_ids.append(cid)
        st_g, _, body_g = web_req(
            cfg.opener, cfg.base_url, "/api/v1/contacts", "POST",
            json_body={"name": group_name, "is_group": True, "members": [email_base]},
            headers=hdrs,
        )
        gid = str((parse_json_obj(body_g) or {}).get("contact", {}).get("id") or "")
        if gid:
            created_ids.append(gid)

        st_v4, h_v4, b_v4 = web_req(cfg.opener, cfg.base_url, "/api/v1/contacts/export?format=vcf&version=4.0", headers=hdrs)
        txt_v4 = b_v4.decode("utf-8")
        v4_ok = (
            st_c == 200 and st_g == 200 and st_v4 == 200
            and "text/vcard" in h_v4.get("content-type", "")
            and h_v4.get("cache-control", "") == "no-store"
            and email_base in txt_v4
            and "KIND:group" in txt_v4
            and f"MEMBER:mailto:{email_base}" in txt_v4
        )
        record("Contacts_bulk_export_v4_and_group", v4_ok, f"st={st_v4} len={len(b_v4)}")

        st_v3, _, b_v3 = web_req(cfg.opener, cfg.base_url, "/api/v1/contacts/export?format=vcf&version=3.0", headers=hdrs)
        txt_v3 = b_v3.decode("utf-8")
        record("Contacts_bulk_export_v3", st_v3 == 200 and "VERSION:3.0" in txt_v3, f"st={st_v3}")

        st_csv, h_csv, b_csv = web_req(cfg.opener, cfg.base_url, "/api/v1/contacts/export?format=csv", headers=hdrs)
        txt_csv = b_csv.decode("utf-8")
        csv_ok = (
            st_csv == 200
            and "text/csv" in h_csv.get("content-type", "")
            and b_csv.startswith(b"\xef\xbb\xbf")
            and "'+90 532 100 0001" in txt_csv
            and group_name not in txt_csv
        )
        record("Contacts_bulk_export_csv", csv_ok, f"st={st_csv}")

        st_bad, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/contacts/export?format=xml", headers=hdrs)
        record("Contacts_bulk_export_bad_format_400", st_bad == 400, f"st={st_bad}")

        csv_in = f"Display Name,E-mail Address,Mobile Phone\r\nE2E CSV {tag},{email_imp},+90 533 000 0002\r\n".encode("utf-8")
        st_dry, sum_dry = _post_contacts_import(cfg, hdrs, "format=csv&duplicate_policy=skip&dry_run=1", "text/csv", csv_in)
        st_imp, sum_imp = _post_contacts_import(cfg, hdrs, "format=csv&duplicate_policy=skip", "text/csv", csv_in)
        st_skp, sum_skp = _post_contacts_import(cfg, hdrs, "format=csv&duplicate_policy=skip", "text/csv", csv_in)
        upd_vcf = f"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:E2E CSV Updated {tag}\r\nEMAIL:{email_imp}\r\nEND:VCARD\r\n".encode("utf-8")
        st_upd, sum_upd = _post_contacts_import(cfg, hdrs, "format=vcf&duplicate_policy=update", "text/vcard", upd_vcf)
        imp_ok = (
            st_dry == 200 and (sum_dry or {}).get("dry_run") is True and (sum_dry or {}).get("created") == 1
            and st_imp == 200 and (sum_imp or {}).get("created") == 1
            and st_skp == 200 and (sum_skp or {}).get("skipped") == 1
            and st_upd == 200 and (sum_upd or {}).get("updated") == 1
        )
        record("Contacts_bulk_import_csv_vcf_policies", imp_ok, f"dry={sum_dry} imp={sum_imp} skp={sum_skp} upd={sum_upd}")
    finally:
        st_l, _, body_l = web_req(cfg.opener, cfg.base_url, "/api/v1/contacts", headers=hdrs)
        if st_l == 200:
            listed = parse_json_obj(body_l) or {}
            for c in listed.get("contacts", []) or []:
                c_id = str(c.get("id") or "")
                c_em = str(c.get("email") or "")
                c_nm = str(c.get("name") or "")
                if c_id in created_ids or email_imp == c_em or c_nm == group_name:
                    web_req(cfg.opener, cfg.base_url, f"/api/v1/contacts/{c_id}", "DELETE", headers=hdrs)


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


def _upload_multipart_template_att(cfg: WebmailConfig, hdrs: dict[str, str], tpl_id: int, filename: str, payload: bytes) -> tuple[int, dict[str, Any] | None]:
    boundary = f"----hermex{uuid.uuid4().hex}"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: text/plain\r\n\r\n"
    ).encode() + payload + f"\r\n--{boundary}--\r\n".encode()
    up_hdrs = dict(hdrs)
    up_hdrs["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    req = urllib.request.Request(f"{cfg.base_url}/api/v1/templates/{tpl_id}/attachments", data=body, method="POST", headers=up_hdrs)
    try:
        with cfg.opener.open(req, timeout=20) as resp:
            return resp.status, parse_json_obj(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        return exc.code, parse_json_obj(exc.read().decode("utf-8", "replace"))


def _exercise_personal_templates(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    tpl_name = f"E2E Tpl {uuid.uuid4().hex[:6]}"
    shortcut = f"e2e{uuid.uuid4().hex[:5]}"
    tpl_id = 0
    try:
        st_bad, _, _ = web_req(
            cfg.opener, cfg.base_url, "/api/v1/templates", "POST",
            json_body={"name": tpl_name, "shortcut": "bad space", "body": "hello"}, headers=hdrs,
        )
        record("POST_template_bad_shortcut_400", st_bad == 400, f"status={st_bad}")

        st_dom, _, _ = web_req(
            cfg.opener, cfg.base_url, "/api/v1/templates", "POST",
            json_body={"name": tpl_name + " Dom", "scope": "domain", "body": "nope"}, headers=hdrs,
        )
        record("POST_template_domain_scope_403", st_dom == 403, f"status={st_dom}")

        st_ok, _, cr_b = web_req(
            cfg.opener, cfg.base_url, "/api/v1/templates", "POST",
            json_body={
                "name": tpl_name,
                "category": "E2E",
                "shortcut": shortcut,
                "subject": "Re: {subject}",
                "body": "Hi {first_name} from {company} on {date}",
                "default_to": ["alice@hermesdns.com"],
                "default_cc": ["bob@hermesdns.com"],
                "is_html": False,
            },
            headers=hdrs,
        )
        cr_tpl = (parse_json_obj(cr_b) or {}).get("template") or {}
        tpl_id = int(cr_tpl.get("id") or 0)
        _, _, get_b = web_req(cfg.opener, cfg.base_url, "/api/v1/templates", headers=hdrs)
        gdata = parse_json_obj(get_b) or {}
        found_item = next(
            (x for x in (gdata.get("templates") or []) if isinstance(x, dict) and x.get("name") == tpl_name and x.get("shortcut") == shortcut),
            None,
        )
        has_defaults = bool(found_item and found_item.get("default_to") == ["alice@hermesdns.com"] and found_item.get("default_cc") == ["bob@hermesdns.com"])
        has_keys = "sharedTemplates" in gdata and "teamTemplates" in gdata
        record("Webmail_canned_response_crud", st_ok == 200 and bool(found_item) and has_keys and has_defaults, f"st={st_ok} id={tpl_id} defaults={has_defaults}")

        if tpl_id > 0:
            st_up, att_obj = _upload_multipart_template_att(cfg, hdrs, tpl_id, "guide.txt", b"template attachment e2e")
            att_id = int((att_obj or {}).get("id") or 0)
            st_dl, dl_hdrs, dl_body = web_req(cfg.opener, cfg.base_url, f"/api/v1/templates/{tpl_id}/attachments/{att_id}", headers=hdrs)
            nosniff = str(dl_hdrs.get("x-content-type-options", "")).lower() == "nosniff"
            st_da, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/templates/{tpl_id}/attachments/{att_id}", "DELETE", headers=hdrs)
            record(
                "Webmail_canned_attachment_roundtrip",
                st_up == 201 and att_id > 0 and st_dl == 200 and dl_body == b"template attachment e2e" and nosniff and st_da == 200,
                f"up={st_up} dl={st_dl} nosniff={nosniff} del={st_da}",
            )
    finally:
        if tpl_id > 0:
            web_req(cfg.opener, cfg.base_url, f"/api/v1/templates?id={tpl_id}", "DELETE", headers=hdrs)
        else:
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


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _cbor_hdr(major: int, n: int) -> bytes:
    prefix = major << 5
    if n < 24:
        return bytes([prefix | n])
    if n < 256:
        return bytes([prefix | 24, n])
    if n < 65536:
        return struct.pack(">BH", prefix | 25, n)
    return struct.pack(">BI", prefix | 26, n)


def _cbor_enc(val: object) -> bytes:
    if isinstance(val, bool):
        return b"\xf5" if val else b"\xf4"
    if isinstance(val, int):
        if val >= 0:
            return _cbor_hdr(0, val)
        return _cbor_hdr(1, -1 - val)
    if isinstance(val, bytes):
        return _cbor_hdr(2, len(val)) + val
    if isinstance(val, str):
        raw = val.encode("utf-8")
        return _cbor_hdr(3, len(raw)) + raw
    if isinstance(val, dict):
        items = sorted(val.items(), key=lambda kv: _cbor_enc(kv[0]))
        out = [_cbor_hdr(5, len(items))]
        for k, v in items:
            out.append(_cbor_enc(k))
            out.append(_cbor_enc(v))
        return b"".join(out)
    raise TypeError(f"unsupported CBOR type: {type(val)}")


class _E2EPasskeyDevice:
    def __init__(self, workdir: str) -> None:
        self.key_path = os.path.join(workdir, "p256.pem")
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.key_path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        spki = subprocess.check_output(
            ["openssl", "ec", "-in", self.key_path, "-pubout", "-outform", "DER"],
            stderr=subprocess.DEVNULL,
        )
        if len(spki) < 65 or spki[-65] != 0x04:
            raise RuntimeError("unexpected SPKI DER layout for P-256")
        self.x = spki[-64:-32]
        self.y = spki[-32:]
        self.cred_id = b"e2e-cred-" + os.urandom(8)
        self.user_handle = b""
        self.sign_count = 0

    def attest(self, rp_id: str, origin: str, challenge: str, user_handle_b64: str) -> dict:
        if user_handle_b64:
            pad = "=" * ((4 - len(user_handle_b64) % 4) % 4)
            self.user_handle = base64.urlsafe_b64decode(user_handle_b64 + pad)
        cose = _cbor_enc({1: 2, 3: -7, -1: 1, -2: self.x, -3: self.y})
        rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        ad = (
            rp_hash
            + bytes([0x01 | 0x04 | 0x08 | 0x10 | 0x40])
            + struct.pack(">I", self.sign_count)
            + (b"\x00" * 16)
            + struct.pack(">H", len(self.cred_id))
            + self.cred_id
            + cose
        )
        att_obj = _cbor_enc({"fmt": "none", "attStmt": {}, "authData": ad})
        cd = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": origin}).encode("utf-8")
        cid = _b64u(self.cred_id)
        return {
            "id": cid,
            "rawId": cid,
            "type": "public-key",
            "transports": ["internal"],
            "response": {"clientDataJSON": _b64u(cd), "attestationObject": _b64u(att_obj)},
        }

    def assertion(self, rp_id: str, origin: str, challenge: str, uv: bool, count: int) -> dict:
        self.sign_count = count
        rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        flags = 0x01 | (0x04 if uv else 0x00)
        ad = rp_hash + bytes([flags]) + struct.pack(">I", count)
        cd = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}).encode("utf-8")
        signed = ad + hashlib.sha256(cd).digest()
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", self.key_path],
            input=signed,
            capture_output=True,
            check=True,
        ).stdout
        cid = _b64u(self.cred_id)
        resp = {
            "clientDataJSON": _b64u(cd),
            "authenticatorData": _b64u(ad),
            "signature": _b64u(sig),
        }
        if self.user_handle:
            resp["userHandle"] = _b64u(self.user_handle)
        return {"id": cid, "rawId": cid, "type": "public-key", "response": resp}


def test_webauthn_lifecycle(cfg: WebmailConfig, hdrs: dict[str, str], insecure: bool) -> None:
    cred_db_id = 0
    try:
        with tempfile.TemporaryDirectory() as td:
            dev = _E2EPasskeyDevice(td)
            st_bad, _, _ = web_req(
                cfg.opener, cfg.base_url, "/api/v1/account/webauthn/register/begin", "POST",
                json_body={"password": "WrongPassword!"}, headers=hdrs,
            )
            st_beg, _, b_beg = web_req(
                cfg.opener, cfg.base_url, "/api/v1/account/webauthn/register/begin", "POST",
                json_body={"password": cfg.password}, headers=hdrs,
            )
            beg = parse_json_obj(b_beg) or {}
            pk = beg.get("publicKey") or {}
            rp_id = str((pk.get("rp") or {}).get("id", ""))
            host = urllib.parse.urlparse(cfg.base_url).hostname or ""
            rp_matches = bool(rp_id) and (host == rp_id or host.endswith("." + rp_id))
            record("WebAuthn_register_begin", st_bad == 401 and st_beg == 200 and rp_matches, f"bad={st_bad} beg={st_beg} rpId={rp_id}")
            if st_beg != 200:
                return

            att = dev.attest(rp_id, cfg.base_url, str(pk.get("challenge", "")), str((pk.get("user") or {}).get("id", "")))
            st_fin, _, b_fin = web_req(
                cfg.opener, cfg.base_url, "/api/v1/account/webauthn/register/finish", "POST",
                json_body={"challengeId": beg.get("challengeId"), "name": "E2E Passkey", "credential": att}, headers=hdrs,
            )
            fin = parse_json_obj(b_fin) or {}
            cred_db_id = int((fin.get("credential") or {}).get("id") or 0)
            rec_codes = fin.get("recoveryCodes") or []
            record("WebAuthn_register_finish_recovery", st_fin == 200 and cred_db_id > 0 and len(rec_codes) > 0, f"id={cred_db_id} codes={len(rec_codes)}")

            st_ren, _, _ = web_req(
                cfg.opener, cfg.base_url, f"/api/v1/account/webauthn/{cred_db_id}", "PATCH",
                json_body={"name": "E2E Passkey Renamed"}, headers=hdrs,
            )
            st_lst, _, b_lst = web_req(cfg.opener, cfg.base_url, "/api/v1/account/webauthn", headers=hdrs)
            record("WebAuthn_list_and_rename", st_ren == 200 and st_lst == 200 and b"E2E Passkey Renamed" in b_lst, f"ren={st_ren} lst={st_lst}")

            # 2FA WebAuthn flow after password login in an isolated session.
            op2, _ = build_opener(insecure)
            st_l2, _, b_l2 = web_req(op2, cfg.base_url, "/api/v1/auth/login", "POST", json_body={"email": cfg.user, "password": cfg.password})
            l2 = parse_json_obj(b_l2) or {}
            st_gate, _, _ = web_req(op2, cfg.base_url, "/api/v1/folders")
            st_2beg, _, b_2beg = web_req(op2, cfg.base_url, "/api/v1/auth/webauthn/2fa/begin", "POST", json_body={})
            d2beg = parse_json_obj(b_2beg) or {}
            pk2 = d2beg.get("publicKey") or {}
            ass2 = dev.assertion(str(pk2.get("rpId", "")), cfg.base_url, str(pk2.get("challenge", "")), False, 1)
            st_2fin, _, _ = web_req(op2, cfg.base_url, "/api/v1/auth/webauthn/2fa/finish", "POST", json_body={"challengeId": d2beg.get("challengeId"), "credential": ass2})
            st_ok2, _, _ = web_req(op2, cfg.base_url, "/api/v1/account/webauthn")
            record(
                "WebAuthn_2fa_flow",
                st_l2 == 200 and l2.get("secondFactorRequired") is True and l2.get("hasWebauthn") is True and st_gate == 403 and st_2beg == 200 and st_2fin == 200 and st_ok2 == 200,
                f"gate={st_gate} 2fa={st_2fin} after={st_ok2}",
            )

            # Passwordless passkey login (UV=0 rejected, UV=1 accepted, rollback rejected).
            op3, _ = build_opener(insecure)
            _, _, b_pb1 = web_req(op3, cfg.base_url, "/api/v1/auth/webauthn/login/begin", "POST", json_body={})
            dpb1 = parse_json_obj(b_pb1) or {}
            ass_no_uv = dev.assertion(str((dpb1.get("publicKey") or {}).get("rpId", "")), cfg.base_url, str((dpb1.get("publicKey") or {}).get("challenge", "")), False, 2)
            st_no_uv, _, _ = web_req(op3, cfg.base_url, "/api/v1/auth/webauthn/login/finish", "POST", json_body={"challengeId": dpb1.get("challengeId"), "credential": ass_no_uv})

            st_pb2, _, b_pb2 = web_req(op3, cfg.base_url, "/api/v1/auth/webauthn/login/begin", "POST", json_body={})
            dpb2 = parse_json_obj(b_pb2) or {}
            ass_uv = dev.assertion(str((dpb2.get("publicKey") or {}).get("rpId", "")), cfg.base_url, str((dpb2.get("publicKey") or {}).get("challenge", "")), True, 3)
            st_uv, _, _ = web_req(op3, cfg.base_url, "/api/v1/auth/webauthn/login/finish", "POST", json_body={"challengeId": dpb2.get("challengeId"), "credential": ass_uv})
            st_me3, _, b_me3 = web_req(op3, cfg.base_url, "/api/v1/auth/me")
            me3 = parse_json_obj(b_me3) or {}

            _, _, b_pb3 = web_req(build_opener(insecure)[0], cfg.base_url, "/api/v1/auth/webauthn/login/begin", "POST", json_body={})
            dpb3 = parse_json_obj(b_pb3) or {}
            ass_clone = dev.assertion(str((dpb3.get("publicKey") or {}).get("rpId", "")), cfg.base_url, str((dpb3.get("publicKey") or {}).get("challenge", "")), True, 2)
            st_clone, _, _ = web_req(build_opener(insecure)[0], cfg.base_url, "/api/v1/auth/webauthn/login/finish", "POST", json_body={"challengeId": dpb3.get("challengeId"), "credential": ass_clone})

            st_regen, _, b_reg = web_req(
                cfg.opener, cfg.base_url, "/api/v1/account/2fa/recovery-codes", "POST",
                json_body={"password": cfg.password}, headers=hdrs,
            )
            d_reg = parse_json_obj(b_reg) or {}
            record(
                "WebAuthn_passwordless_login_and_recovery_regen",
                st_no_uv == 401 and st_pb2 == 200 and st_uv == 200 and st_me3 == 200 and me3.get("authenticated") is True and st_clone == 401 and st_regen == 200 and len(d_reg.get("recoveryCodes") or []) > 0,
                f"no_uv={st_no_uv} uv={st_uv} clone={st_clone} regen={st_regen}",
            )
    finally:
        if cred_db_id > 0:
            st_del, _, _ = web_req(
                cfg.opener, cfg.base_url, f"/api/v1/account/webauthn/{cred_db_id}", "DELETE",
                json_body={"password": cfg.password}, headers=hdrs,
            )
            record("WebAuthn_delete_cleanup", st_del == 200, f"status={st_del}")


def test_shared_and_sendas_audit(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st_sh, _, b_sh = web_req(cfg.opener, cfg.base_url, "/api/v1/mailboxes/shared", headers=hdrs)
    d_sh = parse_json_obj(b_sh) or {}
    record("Webmail_shared_mailboxes_list", st_sh == 200 and isinstance(d_sh.get("shared_mailboxes"), list), f"st={st_sh}")

    st_deny, _, _ = web_req(
        cfg.opener, cfg.base_url, "/api/v1/mail/send", "POST",
        json_body={"to": [cfg.user], "from": "unauth-audit-check@example.com", "subject": "audit check", "body": "no-send"},
        headers=hdrs,
    )
    record("Webmail_unauth_sendas_403_audited", st_deny == 403, f"st={st_deny}")


def _minimal_search_pdf(text: str) -> bytes:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET\n".encode("latin-1")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        b"5 0 obj << /Length " + str(len(stream)).encode("ascii") + b" >> stream\n" + stream + b"endstream endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for o in objs:
        offsets.append(len(out))
        out.extend(o)
    xref = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
    return bytes(out)


def _build_search_test_eml(sender: str, subject: str, body_needle: str, tag: str) -> bytes:
    bnd = f"e2esrch_{tag}"
    pdf_b64 = base64.encodebytes(_minimal_search_pdf(f"PdfAttachSecret_{tag}")).decode("ascii").strip()
    txt_b64 = base64.encodebytes(f"TxtAttachSecret_{tag} inside text attachment.".encode("utf-8")).decode("ascii").strip()
    return (
        f"From: {sender}\r\n"
        f"To: {sender}\r\n"
        f"Subject: {subject}\r\n"
        f"Date: Sun, 05 Jul 2026 10:00:00 +0000\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: multipart/mixed; boundary=\"{bnd}\"\r\n\r\n"
        f"--{bnd}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        f"Body text containing {body_needle} for FTS5 snippet check.\r\n"
        f"--{bnd}\r\n"
        f"Content-Type: text/plain; charset=utf-8; name=\"notes_{tag}.txt\"\r\n"
        f"Content-Disposition: attachment; filename=\"notes_{tag}.txt\"\r\n"
        f"Content-Transfer-Encoding: base64\r\n\r\n"
        f"{txt_b64}\r\n"
        f"--{bnd}\r\n"
        f"Content-Type: application/pdf; name=\"brief_{tag}.pdf\"\r\n"
        f"Content-Disposition: attachment; filename=\"brief_{tag}.pdf\"\r\n"
        f"Content-Transfer-Encoding: base64\r\n\r\n"
        f"{pdf_b64}\r\n"
        f"--{bnd}--\r\n"
    ).encode("utf-8")


def _search_api(cfg: WebmailConfig, hdrs: dict[str, str], q: str, owner: str = "") -> tuple[int, list[dict]]:
    path = f"/api/v1/search?q={urllib.parse.quote(q)}"
    if owner:
        path += f"&owner={urllib.parse.quote(owner)}"
    st, _, body = web_req(cfg.opener, cfg.base_url, path, headers=hdrs)
    data = parse_json_obj(body) or {}
    emails = [x for x in (data.get("emails") or []) if isinstance(x, dict)]
    return st, emails


def _cleanup_search_e2e(cfg: WebmailConfig, hdrs: dict[str, str], fld_id: str, trash_id: str, spam_id: str) -> None:
    if fld_id:
        _, _, b_ls = web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/{urllib.parse.quote(fld_id)}?limit=20", headers=hdrs)
        for m in (parse_json_obj(b_ls) or {}).get("emails") or []:
            if isinstance(m, dict) and m.get("id"):
                web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/delete?id={urllib.parse.quote(str(m['id']))}", "DELETE", headers=hdrs)
        web_req(cfg.opener, cfg.base_url, f"/api/v1/folders/{urllib.parse.quote(fld_id)}", "DELETE", headers=hdrs)
    for folder, mid in (("trash", trash_id), ("spam", spam_id)):
        if mid:
            web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/delete?id={urllib.parse.quote(mid)}", "DELETE", headers=hdrs)
            web_req(cfg.opener, cfg.base_url, "/api/v1/mail/recoverable/purge", "POST", json_body={"folder": folder, "id": mid}, headers=hdrs)


def test_search_fts5_kql(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    tag = uuid.uuid4().hex[:8]
    fld_name = f"E2E_Search_{tag}"
    fld_id = ""
    inbox_msg_id = ""
    spam_msg_id = ""
    trash_msg_id = ""
    body_needle = f"E2EKQLBodyNeedle_{tag}"
    spam_subj = f"E2ESpamNeedle_{tag}"
    trash_subj = f"E2ETrashNeedle_{tag}"
    try:
        st_f, _, b_f = web_req(cfg.opener, cfg.base_url, "/api/v1/folders", "POST", json_body={"name": fld_name}, headers=hdrs)
        fld_id = str((parse_json_obj(b_f) or {}).get("id") or "")
        record("Search_FTS5_create_custom_folder", st_f in (200, 201) and bool(fld_id), f"st={st_f}")

        raw_main = _build_search_test_eml(cfg.user, f"KQL Suite {tag}", body_needle, tag)
        st_i1, _, b_i1 = web_req(
            cfg.opener, cfg.base_url, "/api/v1/mail/import", "POST",
            json_body={"file": base64.b64encode(raw_main).decode("ascii"), "folder": "inbox"}, headers=hdrs,
        )
        uid1 = (parse_json_obj(b_i1) or {}).get("uid")
        if st_i1 == 200 and uid1:
            inbox_msg_id = f"inbox:{uid1}"
            web_req(cfg.opener, cfg.base_url, "/api/v1/mail/labels", "POST", json_body={"id": inbox_msg_id, "labels": ["VIPSearch"]}, headers=hdrs)
            if fld_id:
                web_req(cfg.opener, cfg.base_url, "/api/v1/mail/move", "POST", json_body={"id": inbox_msg_id, "to": fld_id}, headers=hdrs)

        raw_spam = f"From: {cfg.user}\r\nTo: {cfg.user}\r\nSubject: {spam_subj}\r\n\r\nSpam body {tag}.\r\n".encode("utf-8")
        st_is, _, b_is = web_req(
            cfg.opener, cfg.base_url, "/api/v1/mail/import", "POST",
            json_body={"file": base64.b64encode(raw_spam).decode("ascii"), "folder": "spam"}, headers=hdrs,
        )
        if st_is == 200 and (parse_json_obj(b_is) or {}).get("uid"):
            spam_msg_id = f"spam:{parse_json_obj(b_is)['uid']}"

        raw_tr = f"From: {cfg.user}\r\nTo: {cfg.user}\r\nSubject: {trash_subj}\r\n\r\nTrash body {tag}.\r\n".encode("utf-8")
        st_it, _, b_it = web_req(
            cfg.opener, cfg.base_url, "/api/v1/mail/import", "POST",
            json_body={"file": base64.b64encode(raw_tr).decode("ascii"), "folder": "trash"}, headers=hdrs,
        )
        if st_it == 200 and (parse_json_obj(b_it) or {}).get("uid"):
            trash_msg_id = f"trash:{parse_json_obj(b_it)['uid']}"

        st1, e1 = _search_api(cfg, hdrs, body_needle)
        hit1 = e1[0] if e1 else {}
        record(
            "Search_FTS5_custom_folder_snippet_labels",
            st1 == 200 and len(e1) == 1 and "VIPSearch" in (hit1.get("labels") or []) and bool(hit1.get("snippet")) and hit1.get("hasAttachments") is True,
            f"st={st1} count={len(e1)}",
        )
        st_cat, e_cat = _search_api(cfg, hdrs, f"category:VIPSearch {body_needle}")
        record("Search_FTS5_KQL_category", st_cat == 200 and len(e_cat) == 1, f"count={len(e_cat)}")

        st_in, e_in = _search_api(cfg, hdrs, f"in:{fld_name} {body_needle}")
        record("Search_FTS5_KQL_in_custom", st_in == 200 and len(e_in) == 1, f"count={len(e_in)}")

        st_txt, e_txt = _search_api(cfg, hdrs, f"attachment:TxtAttachSecret_{tag}")
        st_pdf, e_pdf = _search_api(cfg, hdrs, f"attachment:PdfAttachSecret_{tag}")
        st_name, e_name = _search_api(cfg, hdrs, f"attachment:notes_{tag}.txt")
        record("Search_FTS5_KQL_attachment_txt_pdf", st_txt == 200 and len(e_txt) == 1 and st_pdf == 200 and len(e_pdf) == 1 and st_name == 200 and len(e_name) == 1, f"txt={len(e_txt)} pdf={len(e_pdf)} name={len(e_name)}")

        st_rng, e_rng = _search_api(cfg, hdrs, f"after:2026-07-01 before:2026-07-10 larger:100B {body_needle}")
        st_neg, e_neg = _search_api(cfg, hdrs, f"{body_needle} -category:VIPSearch")
        record("Search_FTS5_KQL_dates_size_neg", st_rng == 200 and len(e_rng) == 1 and st_neg == 200 and len(e_neg) == 0, f"rng={len(e_rng)} neg={len(e_neg)}")

        _, e_sp0 = _search_api(cfg, hdrs, spam_subj)
        _, e_sp1 = _search_api(cfg, hdrs, f"in:spam {spam_subj}")
        _, e_tr0 = _search_api(cfg, hdrs, trash_subj)
        _, e_tr1 = _search_api(cfg, hdrs, f"in:all {trash_subj}")
        record("Search_FTS5_KQL_spam_trash_scoping", len(e_sp0) == 0 and len(e_sp1) == 1 and len(e_tr0) == 0 and len(e_tr1) == 1, f"sp=({len(e_sp0)},{len(e_sp1)}) tr=({len(e_tr0)},{len(e_tr1)})")

        st_own, _ = _search_api(cfg, hdrs, "test", owner="unauthorized-owner@example.com")
        record("Search_FTS5_shared_owner_failclosed", st_own in (403, 404), f"st={st_own}")
    finally:
        _cleanup_search_e2e(cfg, hdrs, fld_id, trash_msg_id, spam_msg_id)


def test_public_folder_write_and_acl(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st, _, body = web_req(cfg.opener, cfg.base_url, "/api/v1/public-folders", headers=hdrs)
    data = parse_json_obj(body) or {}
    folders = data.get("folders") or []
    owner_parent = next((f for f in folders if f.get("can_manage_acl") and f.get("can_create_subfolder")), None)
    record("Webmail_public_folder_has_owner_root", st == 200 and owner_parent is not None, f"status={st} count={len(folders)}")
    if not owner_parent:
        return
    parent_fid = int(owner_parent["id"])
    tag = uuid.uuid4().hex[:6]
    sub1_fid = 0
    sub2_fid = 0
    copied_draft_id = ""
    try:
        st_c1, _, b_c1 = web_req(cfg.opener, cfg.base_url, "/api/v1/public-folders", "POST", json_body={"parent_id": parent_fid, "name": f"E2E_Pub_{tag}"}, headers=hdrs)
        sub1_fid = int((parse_json_obj(b_c1) or {}).get("id") or 0)
        record("Webmail_public_folder_create_subfolder", st_c1 == 201 and sub1_fid > 0, f"status={st_c1} id={sub1_fid}")

        st_c2, _, b_c2 = web_req(cfg.opener, cfg.base_url, "/api/v1/public-folders", "POST", json_body={"parent_id": parent_fid, "name": f"E2E_Pub2_{tag}"}, headers=hdrs)
        sub2_fid = int((parse_json_obj(b_c2) or {}).get("id") or 0)
        if not sub1_fid or not sub2_fid:
            return

        st_ren, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}", "PATCH", json_body={"name": f"E2E_PubRen_{tag}"}, headers=hdrs)
        record("Webmail_public_folder_rename", st_ren == 200, f"status={st_ren}")

        st_acl, _, b_acl = web_req(cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/acl", headers=hdrs)
        acl_data = parse_json_obj(b_acl) or {}
        record("Webmail_public_folder_get_acl", st_acl == 200 and acl_data.get("is_owner") is True, f"status={st_acl}")

        st_sole, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/acl", "POST", json_body={"grantee": cfg.user, "rights": 0x401}, headers=hdrs)
        record("Webmail_public_folder_sole_owner_409", st_sole == 409, f"status={st_sole}")

        st_any, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/acl", "POST", json_body={"grantee": "anyone", "rights": 0x401, "recursive": True}, headers=hdrs)
        record("Webmail_public_folder_acl_anyone_grant", st_any == 200, f"status={st_any}")
        st_rev, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/acl/anyone", "DELETE", headers=hdrs)
        record("Webmail_public_folder_acl_anyone_revoke", st_rev == 200, f"status={st_rev}")

        att_raw = base64.b64encode(f"attach-{tag}".encode("utf-8")).decode("ascii")
        st_p1, _, b_p1 = web_req(
            cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/posts", "POST",
            json_body={
                "subject": f"E2E Post {tag}",
                "body": f"<p>Post body {tag}</p>",
                "is_html": True,
                "attachments": [{"filename": f"note-{tag}.txt", "contentType": "text/plain", "content": att_raw}],
            },
            headers=hdrs,
        )
        uid1 = int((parse_json_obj(b_p1) or {}).get("uid") or 0)
        record("Webmail_public_folder_create_post", st_p1 == 201 and uid1 > 0, f"status={st_p1} uid={uid1}")
        if not uid1:
            return

        st_att, _, b_att = web_req(cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/messages/{uid1}/attachment/0", headers=hdrs)
        record("Webmail_public_folder_get_attachment", st_att == 200 and f"attach-{tag}".encode("utf-8") == b_att, f"status={st_att}")

        st_rep, _, b_rep = web_req(
            cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/posts", "POST",
            json_body={"subject": f"Re: E2E Post {tag}", "body": "Reply body", "reply_to_uid": uid1},
            headers=hdrs,
        )
        uid2 = int((parse_json_obj(b_rep) or {}).get("uid") or 0)
        record("Webmail_public_folder_reply_post", st_rep == 201 and uid2 > 0, f"status={st_rep} uid={uid2}")

        st_ed, _, b_ed = web_req(
            cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/messages/{uid1}", "PUT",
            json_body={"subject": f"E2E Post Edited {tag}", "body": "Edited body"},
            headers=hdrs,
        )
        uid1_ed = int((parse_json_obj(b_ed) or {}).get("uid") or 0)
        record("Webmail_public_folder_edit_post", st_ed == 200 and uid1_ed > 0, f"status={st_ed} uid={uid1_ed}")

        st_mv, _, b_mv = web_req(
            cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/messages/{uid1_ed}/move", "POST",
            json_body={"target_type": "public", "target_folder_id": sub2_fid, "copy": False},
            headers=hdrs,
        )
        moved_uid = int((parse_json_obj(b_mv) or {}).get("uid") or 0)
        record("Webmail_public_folder_move_to_public", st_mv == 200 and moved_uid > 0, f"status={st_mv} uid={moved_uid}")

        if moved_uid:
            st_mb, _, b_mb = web_req(
                cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub2_fid}/messages/{moved_uid}/move", "POST",
                json_body={"target_type": "mailbox", "target_mailbox_folder": "drafts", "copy": True},
                headers=hdrs,
            )
            copied_draft_id = str((parse_json_obj(b_mb) or {}).get("id") or "")
            record("Webmail_public_folder_copy_to_mailbox", st_mb == 200 and bool(copied_draft_id), f"status={st_mb} id={copied_draft_id}")

        if uid2:
            st_dm, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}/messages/{uid2}", "DELETE", headers=hdrs)
            record("Webmail_public_folder_delete_post", st_dm == 200, f"status={st_dm}")
    finally:
        if copied_draft_id:
            web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/delete?id={urllib.parse.quote(copied_draft_id)}", "DELETE", headers=hdrs)
        if sub1_fid:
            st_d1, _, _ = web_req(cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub1_fid}", "DELETE", headers=hdrs)
            record("Webmail_public_folder_delete_sub1", st_d1 == 200, f"status={st_d1}")
        if sub2_fid:
            web_req(cfg.opener, cfg.base_url, f"/api/v1/public-folders/{sub2_fid}", "DELETE", headers=hdrs)


def test_calendar_scheduling_import_subs_public(cfg: WebmailConfig, hdrs: dict[str, str], insecure: bool) -> None:
    tag = uuid.uuid4().hex[:8]
    day = (datetime.now(timezone.utc) + timedelta(days=7)).replace(hour=10, minute=0, second=0, microsecond=0)
    win_start = day.strftime("%Y-%m-%dT00:00:00Z")
    win_end = (day + timedelta(days=1)).strftime("%Y-%m-%dT23:59:59Z")
    pub_uid = f"e2e-pub-{tag}@hermex.test"
    priv_uid = f"e2e-priv-{tag}@hermex.test"
    dt_pub_s = day.strftime("%Y%m%dT%H%M%SZ")
    dt_pub_e = (day + timedelta(hours=1)).strftime("%Y%m%dT%H%M%SZ")
    dt_prv_s = (day + timedelta(hours=2)).strftime("%Y%m%dT%H%M%SZ")
    dt_prv_e = (day + timedelta(hours=3)).strftime("%Y%m%dT%H%M%SZ")

    st_fb, _, b_fb = web_req(
        cfg.opener, cfg.base_url,
        f"/api/v1/calendar/freebusy?users={urllib.parse.quote(cfg.user)}&start={urllib.parse.quote(win_start)}&end={urllib.parse.quote(win_end)}",
        headers=hdrs,
    )
    fb_rows = (parse_json_obj(b_fb) or {}).get("freeBusy") or []
    fb_ok = st_fb == 200 and len(fb_rows) == 1 and fb_rows[0].get("status") == "ok" and isinstance(fb_rows[0].get("workingHours"), dict)
    record("Webmail_calendar_freebusy_working_hours", fb_ok, f"st={st_fb}")

    st_ft, _, b_ft = web_req(
        cfg.opener, cfg.base_url,
        f"/api/v1/calendar/find-time?users={urllib.parse.quote(cfg.user)}&start={urllib.parse.quote(win_start)}&end={urllib.parse.quote(win_end)}&duration=30",
        headers=hdrs,
    )
    ft_sugg = (parse_json_obj(b_ft) or {}).get("suggestions")
    record("Webmail_calendar_find_time", st_ft == 200 and isinstance(ft_sugg, list) and len(ft_sugg) > 0, f"st={st_ft}")

    ics_initial = "\r\n".join([
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//hermEX//E2E//EN",
        "BEGIN:VEVENT",
        f"UID:{pub_uid}",
        f"DTSTAMP:{dt_pub_s}",
        f"DTSTART:{dt_pub_s}",
        f"DTEND:{dt_pub_e}",
        f"SUMMARY:E2E Public Event {tag}",
        "END:VEVENT",
        "BEGIN:VEVENT",
        f"UID:{priv_uid}",
        f"DTSTAMP:{dt_prv_s}",
        f"DTSTART:{dt_prv_s}",
        f"DTEND:{dt_prv_e}",
        f"SUMMARY:E2E Secret Title {tag}",
        "CLASS:PRIVATE",
        "END:VEVENT",
        "END:VCALENDAR",
        "",
    ])
    link_id = 0
    try:
        st_dry, _, b_dry = web_req(
            cfg.opener, cfg.base_url, "/api/v1/calendar/import", "POST",
            json_body={"ics": ics_initial, "calendarId": "calendar", "mode": "skip", "dryRun": True}, headers=hdrs,
        )
        dry = parse_json_obj(b_dry) or {}
        record("Webmail_calendar_import_dry_run", st_dry == 200 and dry.get("dryRun") is True and dry.get("total") == 2 and dry.get("created") == 2, f"st={st_dry}")

        st_imp, _, b_imp = web_req(
            cfg.opener, cfg.base_url, "/api/v1/calendar/import", "POST",
            json_body={"ics": ics_initial, "calendarId": "calendar", "mode": "skip", "dryRun": False}, headers=hdrs,
        )
        imp = parse_json_obj(b_imp) or {}
        record("Webmail_calendar_import_create", st_imp == 200 and imp.get("created") == 2, f"st={st_imp}")

        st_skip, _, b_skip = web_req(
            cfg.opener, cfg.base_url, "/api/v1/calendar/import", "POST",
            json_body={"ics": ics_initial, "calendarId": "calendar", "mode": "skip", "dryRun": False}, headers=hdrs,
        )
        skip_res = parse_json_obj(b_skip) or {}
        record("Webmail_calendar_import_skip_dup", st_skip == 200 and skip_res.get("skipped") == 2 and skip_res.get("created") == 0, f"st={st_skip}")

        ics_update = "\r\n".join([
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//hermEX//E2E//EN",
            "BEGIN:VEVENT",
            f"UID:{pub_uid}",
            f"DTSTAMP:{dt_prv_s}",
            "SEQUENCE:2",
            f"DTSTART:{dt_pub_s}",
            f"DTEND:{dt_pub_e}",
            f"SUMMARY:E2E Updated Event {tag}",
            "END:VEVENT",
            "END:VCALENDAR",
            "",
        ])
        st_upd, _, b_upd = web_req(
            cfg.opener, cfg.base_url, "/api/v1/calendar/import", "POST",
            json_body={"ics": ics_update, "calendarId": "calendar", "mode": "update", "dryRun": False}, headers=hdrs,
        )
        upd_res = parse_json_obj(b_upd) or {}
        record("Webmail_calendar_import_update_sequence", st_upd == 200 and upd_res.get("updated") == 1, f"st={st_upd}")

        st_exp, _, b_exp = web_req(cfg.opener, cfg.base_url, "/api/v1/calendar/calendars/calendar/ics", headers=hdrs)
        record(
            "Webmail_calendar_export_ics",
            st_exp == 200 and b"BEGIN:VCALENDAR" in b_exp and pub_uid.encode("utf-8") in b_exp and f"E2E Updated Event {tag}".encode("utf-8") in b_exp,
            f"st={st_exp} bytes={len(b_exp)}",
        )

        st_ssrf, _, _ = web_req(
            cfg.opener, cfg.base_url, "/api/v1/calendar/subscriptions", "POST",
            json_body={"name": "SSRF Loopback", "url": "http://127.0.0.1:8080/cal.ics"}, headers=hdrs,
        )
        record("Webmail_calendar_sub_ssrf_400", st_ssrf == 400, f"st={st_ssrf}")

        st_pl, _, b_pl = web_req(
            cfg.opener, cfg.base_url, "/api/v1/calendar/public-links", "POST",
            json_body={"calendarId": "calendar", "label": f"E2E Share {tag}", "detailLevel": "full"}, headers=hdrs,
        )
        pl = parse_json_obj(b_pl) or {}
        link_id = int(pl.get("id") or 0)
        tok = str(pl.get("token") or "")
        record("Webmail_calendar_public_link_create", st_pl == 201 and link_id > 0 and bool(tok), f"st={st_pl} id={link_id}")
        if not tok:
            return

        op_pub, _ = build_opener(insecure)
        st_pj, _, b_pj = web_req(
            op_pub, cfg.base_url,
            f"/api/v1/public/calendar/{urllib.parse.quote(tok)}?start={urllib.parse.quote(win_start)}&end={urllib.parse.quote(win_end)}",
        )
        pj = parse_json_obj(b_pj) or {}
        ev_list = pj.get("events") or []
        pub_ok = (
            st_pj == 200
            and f"E2E Updated Event {tag}".encode("utf-8") in b_pj
            and f"E2E Secret Title {tag}".encode("utf-8") not in b_pj
            and any(isinstance(ev, dict) and ev.get("isPrivate") is True for ev in ev_list)
        )
        record("Webmail_public_calendar_json_masks_private", pub_ok, f"st={st_pj} events={len(ev_list)}")

        st_pi, h_pi, b_pi = web_req(
            op_pub, cfg.base_url,
            f"/cal/public/{urllib.parse.quote(tok)}.ics?start={urllib.parse.quote(win_start)}&end={urllib.parse.quote(win_end)}",
        )
        etag = h_pi.get("etag", "")
        st_304, _, _ = web_req(
            op_pub, cfg.base_url,
            f"/cal/public/{urllib.parse.quote(tok)}.ics?start={urllib.parse.quote(win_start)}&end={urllib.parse.quote(win_end)}",
            headers={"If-None-Match": etag} if etag else None,
        )
        ics_ok = (
            st_pi == 200
            and b"BEGIN:VCALENDAR" in b_pi
            and f"E2E Secret Title {tag}".encode("utf-8") not in b_pi
            and bool(etag)
            and st_304 == 304
        )
        record("Webmail_public_calendar_ics_and_etag_304", ics_ok, f"st={st_pi} 304={st_304}")

        st_rot, _, b_rot = web_req(cfg.opener, cfg.base_url, f"/api/v1/calendar/public-links/{link_id}/rotate", "POST", json_body={}, headers=hdrs)
        new_tok = str((parse_json_obj(b_rot) or {}).get("token") or "")
        st_old, _, _ = web_req(op_pub, cfg.base_url, f"/api/v1/public/calendar/{urllib.parse.quote(tok)}")
        st_new, _, _ = web_req(op_pub, cfg.base_url, f"/api/v1/public/calendar/{urllib.parse.quote(new_tok)}")
        record("Webmail_public_calendar_rotate", st_rot == 200 and st_old == 404 and st_new == 200, f"rot={st_rot} old={st_old} new={st_new}")
    finally:
        if link_id > 0:
            web_req(cfg.opener, cfg.base_url, f"/api/v1/calendar/public-links/{link_id}", "DELETE", headers=hdrs)
        _, _, b_evs = web_req(
            cfg.opener, cfg.base_url,
            f"/api/v1/calendar/events?start={urllib.parse.quote(win_start)}&end={urllib.parse.quote(win_end)}",
            headers=hdrs,
        )
        for ev in (parse_json_obj(b_evs) or {}).get("events") or []:
            if isinstance(ev, dict) and tag in str(ev.get("summary") or "") and ev.get("uid"):
                web_req(cfg.opener, cfg.base_url, f"/api/v1/calendar/events/{urllib.parse.quote(str(ev['uid']))}", "DELETE", headers=hdrs)


def test_mrm_and_online_archive(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st_a, _, body_a = web_req(cfg.opener, cfg.base_url, "/api/v1/archive/status", headers=hdrs)
    arch_obj = parse_json_obj(body_a) or {}
    record("Webmail_archive_status", st_a == 200 and isinstance(arch_obj.get("enabled"), bool), f"st={st_a} enabled={arch_obj.get('enabled')}")

    st_t, _, body_t = web_req(cfg.opener, cfg.base_url, "/api/v1/retention/tags", headers=hdrs)
    ret_obj = parse_json_obj(body_t) or {}
    tags_ok = st_t == 200 and isinstance(ret_obj.get("tags"), list) and isinstance(ret_obj.get("folderRetention"), dict)
    record("Webmail_retention_tags", tags_ok, f"st={st_t}")

    st_idor, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/archive/status?owner=other@invalid.test", headers=hdrs)
    record("Webmail_archive_idor_403", st_idor == 403, f"st={st_idor}")

    if arch_obj.get("enabled"):
        st_inb, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/inbox?mailbox=archive", headers=hdrs)
        record("Webmail_archive_inbox_read", st_inb == 200, f"st={st_inb}")
    else:
        st_dis, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/mail/inbox?mailbox=archive", headers=hdrs)
        record("Webmail_archive_disabled_404", st_dis == 404, f"st={st_dis}")


def _poll_folder_msg_by_subject(
    cfg: WebmailConfig,
    hdrs: dict[str, str],
    endpoint: str,
    list_key: str,
    subject: str,
    attempts: int = 12,
) -> str:
    for _ in range(attempts):
        _, _, b = web_req(cfg.opener, cfg.base_url, endpoint, headers=hdrs)
        for item in (parse_json_obj(b) or {}).get(list_key) or []:
            if isinstance(item, dict) and item.get("subject") == subject and item.get("id"):
                return str(item["id"])
        time.sleep(0.5)
    return ""


def test_quarantine_portal_and_spam_actions(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    st_sum, _, b_sum = web_req(cfg.opener, cfg.base_url, "/api/v1/quarantine/summary", headers=hdrs)
    d_sum = parse_json_obj(b_sum) or {}
    sum_ok = st_sum == 200 and "spam_count" in d_sum and "av_count" in d_sum and "av_policy" in d_sum
    record("Webmail_quarantine_summary", sum_ok, f"st={st_sum} body={d_sum}")

    st_av, _, b_av = web_req(cfg.opener, cfg.base_url, "/api/v1/quarantine/av", headers=hdrs)
    d_av = parse_json_obj(b_av) or {}
    av_ok = st_av == 200 and isinstance(d_av.get("items"), list) and d_av.get("policy") in ("request_release", "admin_only")
    record("Webmail_quarantine_av_list", av_ok, f"st={st_av} policy={d_av.get('policy')}")

    st_bad, _, _ = web_req(
        cfg.opener, cfg.base_url, "/api/v1/quarantine/av/0/request-release", "POST",
        json_body={"reason": "invalid"}, headers=hdrs,
    )
    st_miss, _, _ = web_req(
        cfg.opener, cfg.base_url, "/api/v1/quarantine/av/999999999/request-release", "POST",
        json_body={"reason": "missing"}, headers=hdrs,
    )
    record("Webmail_quarantine_av_request_negatives", st_bad == 400 and st_miss in (403, 404), f"bad={st_bad} miss={st_miss}")

    tag = uuid.uuid4().hex[:8]
    subj = f"E2E Spam Portal {tag}"
    try:
        st_s, _, _ = web_req(
            cfg.opener, cfg.base_url, "/api/v1/mail/send", "POST",
            json_body={"to": [cfg.user], "subject": subj, "body": "quarantine portal e2e seed"},
            headers=hdrs,
        )
        inbox_id = _poll_folder_msg_by_subject(cfg, hdrs, "/api/v1/mail/inbox?limit=15", "emails", subj) if st_s == 200 else ""
        st_mv, _, _ = (
            web_req(cfg.opener, cfg.base_url, "/api/v1/mail/move", "POST", json_body={"id": inbox_id, "to": "spam"}, headers=hdrs)
            if inbox_id else (0, {}, b"")
        )
        spam_id = _poll_folder_msg_by_subject(cfg, hdrs, "/api/v1/quarantine/spam", "items", subj, 6) if st_mv == 200 else ""
        st_rel, _, b_rel = (
            web_req(cfg.opener, cfg.base_url, "/api/v1/quarantine/spam/release", "POST", json_body={"ids": [spam_id], "allow_sender": False}, headers=hdrs)
            if spam_id else (0, {}, b"")
        )
        rel_cnt = int((parse_json_obj(b_rel) or {}).get("released") or 0)
        restored_id = _poll_folder_msg_by_subject(cfg, hdrs, "/api/v1/mail/inbox?limit=15", "emails", subj, 8) if rel_cnt == 1 else ""
        rel_ok = bool(inbox_id and st_mv == 200 and spam_id and st_rel == 200 and rel_cnt == 1 and restored_id)
        record("Webmail_quarantine_spam_release", rel_ok, f"inb={bool(inbox_id)} mv={st_mv} rel={st_rel} cnt={rel_cnt}")

        del_ok = False
        if restored_id:
            st_mv2, _, _ = web_req(
                cfg.opener, cfg.base_url, "/api/v1/mail/move", "POST",
                json_body={"id": restored_id, "to": "spam"}, headers=hdrs,
            )
            spam_id2 = _poll_folder_msg_by_subject(cfg, hdrs, "/api/v1/quarantine/spam", "items", subj, 6) if st_mv2 == 200 else ""
            if spam_id2:
                st_del, _, b_del = web_req(
                    cfg.opener, cfg.base_url, "/api/v1/quarantine/spam/delete", "POST",
                    json_body={"ids": [spam_id2]}, headers=hdrs,
                )
                del_cnt = int((parse_json_obj(b_del) or {}).get("deleted") or 0)
                gone = _poll_folder_msg_by_subject(cfg, hdrs, "/api/v1/quarantine/spam", "items", subj, 1) == ""
                del_ok = st_del == 200 and del_cnt == 1 and gone
        record("Webmail_quarantine_spam_delete", del_ok, f"ok={del_ok}")
    finally:
        for ep, key in (("/api/v1/mail/inbox?limit=25", "emails"), ("/api/v1/quarantine/spam", "items")):
            _, _, b_cl = web_req(cfg.opener, cfg.base_url, ep, headers=hdrs)
            for item in (parse_json_obj(b_cl) or {}).get(key) or []:
                if isinstance(item, dict) and item.get("subject") == subj and item.get("id"):
                    web_req(cfg.opener, cfg.base_url, f"/api/v1/mail/delete?id={urllib.parse.quote(str(item['id']))}", "DELETE", headers=hdrs)


def test_bimi_and_smime_endpoints(cfg: WebmailConfig, hdrs: dict[str, str]) -> None:
    # SSRF / plain-HTTP / missing-url rejection on BIMI SVG proxy.
    st_missing, _, _ = web_req(cfg.opener, cfg.base_url, "/api/v1/bimi/logo", headers=hdrs)
    st_http, _, _ = web_req(
        cfg.opener, cfg.base_url,
        "/api/v1/bimi/logo?url=" + urllib.parse.quote("http://127.0.0.1/logo.svg", safe=""),
        headers=hdrs,
    )
    record("Webmail_bimi_logo_guards", st_missing == 400 and st_http in (400, 502), f"missing={st_missing} http={st_http}")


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
    test_pwa_endpoints(cfg)
    test_get_endpoints(cfg, hdrs)
    test_folder_and_draft_crud(cfg, hdrs)
    test_contact_and_task_crud(cfg, hdrs)
    test_sieve_scripts(cfg, hdrs)
    test_archive_export(cfg, hdrs)
    test_undo_send(cfg, hdrs)
    test_snooze_and_canned_responses(cfg, hdrs)
    test_profile_office_roundtrip(cfg, hdrs)
    test_openpgp_lifecycle(cfg, hdrs)
    test_webauthn_lifecycle(cfg, hdrs, args.insecure)
    test_shared_and_sendas_audit(cfg, hdrs)
    test_search_fts5_kql(cfg, hdrs)
    test_public_folder_write_and_acl(cfg, hdrs)
    test_calendar_scheduling_import_subs_public(cfg, hdrs, args.insecure)
    test_mrm_and_online_archive(cfg, hdrs)
    test_quarantine_portal_and_spam_actions(cfg, hdrs)
    test_bimi_and_smime_endpoints(cfg, hdrs)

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
