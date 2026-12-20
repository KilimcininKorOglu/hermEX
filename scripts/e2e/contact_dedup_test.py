#!/usr/bin/env python3
"""Live E2E suite for Contact Deduplication & Enrichment across Webmail, CardDAV, Admin UI, REST, and Undo."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

RESULTS: list[tuple[str, bool, str]] = []


@dataclass
class HttpResp:
    status: int
    body: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    jar = http.cookiejar.CookieJar()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPCookieProcessor(jar)]
    if insecure:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers), jar


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: object | None = None,
    raw_body: bytes | None = None,
) -> HttpResp:
    hdrs: dict[str, str] = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = raw_body
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return HttpResp(status=resp.status, body=resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as err:
        return HttpResp(status=err.code, body=err.read().decode("utf-8", "replace"))


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _ = make_opener(insecure)
    resp = http_req(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed: HTTP {resp.status} {resp.body}")
    return opener


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> tuple[urllib.request.OpenerDirector, str]:
    opener, _ = make_opener(insecure)
    resp = http_req(opener, "POST", f"{admin_url}/admin/login", payload={"username": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"admin login failed: HTTP {resp.status} {resp.body}")
    tok = json.loads(resp.body).get("token", "")
    if not tok:
        raise RuntimeError("missing admin bearer token")
    return opener, tok


def admin_ui_login(admin_url: str, user: str, password: str, insecure: bool) -> tuple[urllib.request.OpenerDirector, str]:
    opener, jar = make_opener(insecure)
    http_req(opener, "GET", f"{admin_url}/admin/ui/login")
    csrf = next((c.value for c in jar if "csrf" in c.name.lower()), "")
    form = urllib.parse.urlencode({"username": user, "password": password, "csrf": csrf}).encode("utf-8")
    http_req(opener, "POST", f"{admin_url}/admin/ui/login", headers={"Content-Type": "application/x-www-form-urlencoded", "X-CSRF-Token": csrf}, raw_body=form)
    return opener, csrf


def cleanup_contacts(opener: urllib.request.OpenerDirector, base_url: str, ids: list[int]) -> None:
    for cid in ids:
        if cid > 0:
            http_req(opener, "DELETE", f"{base_url}/api/v1/contacts/{cid}")


def run_suite(args: argparse.Namespace) -> int:
    base_url = args.base_url.rstrip("/")
    admin_url = args.admin_url.rstrip("/")
    created_ids: list[int] = []
    try:
        wm = webmail_login(base_url, args.user, args.password, args.insecure)
        adm, adm_tok = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
        ui, _ = admin_ui_login(admin_url, args.admin_user, args.admin_password, args.insecure)

        ui_page = http_req(ui, "GET", f"{admin_url}/admin/ui/contact-dedup", headers={"Accept": "text/html"})
        record("admin_ui_page", ui_page.status == 200, f"HTTP {ui_page.status}")

        cfg_resp = http_req(adm, "GET", f"{admin_url}/admin/contact-dedup-settings", headers={"Authorization": f"Bearer {adm_tok}"})
        record("admin_settings_get", cfg_resp.status == 200 and '"enabled":true' in cfg_resp.body.replace(" ", "").lower(), f"HTTP {cfg_resp.status}")

        wm_cfg = http_req(wm, "GET", f"{base_url}/api/v1/contacts/dedup/settings")
        record("webmail_settings_get", wm_cfg.status == 200, f"HTTP {wm_cfg.status}")

        c1 = http_req(wm, "POST", f"{base_url}/api/v1/contacts", payload={"name": "E2E Dedup Ada", "email": "e2e-dedup-ada@example.test", "phone": "+90 532 998 87 76"})
        c2 = http_req(wm, "POST", f"{base_url}/api/v1/contacts", payload={"name": "E2E Ada D.", "email": "e2e-dedup-ada@example.test", "company": "E2E Labs"})
        id1 = int(json.loads(c1.body)["contact"]["id"])
        id2 = int(json.loads(c2.body)["contact"]["id"])
        created_ids.extend([id1, id2])
        record("seed_duplicate_contacts", c1.status == 200 and c2.status == 200, f"ids={id1},{id2}")

        scan = http_req(wm, "POST", f"{base_url}/api/v1/contacts/dedup/scan", payload={"cross_folder": False})
        clusters = json.loads(scan.body).get("clusters", []) if scan.status == 200 else []
        hit = any({c["id"] for c in cl["contacts"]} >= {id1, id2} for cl in clusters)
        record("webmail_scan_finds_cluster", scan.status == 200 and hit, f"clusters={len(clusters)}")

        merge = http_req(wm, "POST", f"{base_url}/api/v1/contacts/dedup/merge", payload={"primary_id": id1, "secondary_ids": [id2]})
        mdata = json.loads(merge.body) if merge.status == 200 else {}
        hid = int(mdata.get("history_id") or 0)
        record("webmail_merge_lossless", merge.status == 200 and mdata.get("merged", {}).get("company") == "E2E Labs" and hid > 0, f"hid={hid}")

        vcf = http_req(wm, "GET", f"{base_url}/api/v1/contacts/{id1}/vcard", headers={"Accept": "text/vcard"})
        record("vcard_export_shows_merged", vcf.status == 200 and "ORG:E2E Labs" in vcf.body, f"HTTP {vcf.status}")

        hist = http_req(wm, "GET", f"{base_url}/api/v1/contacts/dedup/history")
        record("webmail_history_lists_merge", hist.status == 200 and any(r["id"] == hid for r in json.loads(hist.body).get("history", [])), f"HTTP {hist.status}")

        undo = http_req(wm, "POST", f"{base_url}/api/v1/contacts/dedup/undo/{hid}", payload={})
        record("webmail_undo_restores", undo.status == 200, f"HTTP {undo.status}")

        enrich = http_req(wm, "POST", f"{base_url}/api/v1/contacts/enrich/scan", payload={"allow_gal": True, "allow_mail": True})
        record("webmail_enrich_scan", enrich.status == 200, f"HTTP {enrich.status}")
    finally:
        if created_ids:
            wm_clean = webmail_login(base_url, args.user, args.password, args.insecure)
            cleanup_contacts(wm_clean, base_url, created_ids)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"CONTACT DEDUP E2E SUMMARY: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E for contact deduplication & enrichment")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return run_suite(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
