#!/usr/bin/env python3
"""Live E2E verification for shared mailbox & Public Folder conflict resolution and item versioning."""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

RESULTS: list[tuple[str, bool, str]] = []


@dataclass
class HttpResp:
    status: int
    body: str
    headers: dict[str, str]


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
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResp(resp.status, resp.read().decode("utf-8", errors="replace"), resp_hdrs)
    except urllib.error.HTTPError as exc:
        resp_hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return HttpResp(exc.code, exc.read().decode("utf-8", errors="replace"), resp_hdrs)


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


def login_webmail(url: str, user: str, password: str, insecure: bool, label: str) -> urllib.request.OpenerDirector:
    opener, _jar = make_opener(insecure)
    resp = http_json(opener, "POST", f"{url}/api/v1/auth/login", payload={"email": user, "password": password})
    record(f"webmail_login_{label}", resp.status == 200, f"status={resp.status}")
    return opener


def admin_hdrs(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def verify_admin_settings(admin_url: str, sess: AdminSess) -> dict[str, object]:
    orig_resp = http_json(sess.opener, "GET", f"{admin_url}/admin/item-version-settings")
    orig = parse_obj(orig_resp)
    record("admin_get_settings", orig_resp.status == 200 and "max_revisions_per_item" in orig, f"status={orig_resp.status}")

    upd_resp = http_json(
        sess.opener,
        "PUT",
        f"{admin_url}/admin/item-version-settings",
        headers=admin_hdrs(sess),
        payload={"enabled": True, "require_lock": False, "max_revisions_per_item": 42, "retention_days": 90},
    )
    upd = parse_obj(upd_resp)
    record("admin_put_settings", upd_resp.status == 200 and upd.get("max_revisions_per_item") == 42, f"status={upd_resp.status}")

    bad_resp = http_json(
        sess.opener,
        "PUT",
        f"{admin_url}/admin/item-version-settings",
        headers=admin_hdrs(sess),
        payload={"max_revisions_per_item": 999},
    )
    record("admin_reject_bad_bounds", bad_resp.status == 400, f"status={bad_resp.status}")
    return orig


def restore_admin_settings(admin_url: str, sess: AdminSess, orig: dict[str, object]) -> None:
    if not orig:
        return
    resp = http_json(
        sess.opener,
        "PUT",
        f"{admin_url}/admin/item-version-settings",
        headers=admin_hdrs(sess),
        payload={
            "enabled": orig.get("enabled", True),
            "include_personal": orig.get("include_personal", False),
            "require_lock": orig.get("require_lock", False),
            "max_revisions_per_item": orig.get("max_revisions_per_item", 50),
            "retention_days": orig.get("retention_days", 90),
        },
    )
    record("admin_restore_settings", resp.status == 200, f"status={resp.status}")


def verify_shared_contact_flow(
    webmail_url: str,
    user1: urllib.request.OpenerDirector,
    user2: urllib.request.OpenerDirector,
    shared_owner: str,
) -> None:
    owner_q = urllib.parse.urlencode({"owner": shared_owner})
    name = f"E2E Conflict Contact {int(time.time())}"
    cid = ""
    try:
        c_resp = http_json(
            user1,
            "POST",
            f"{webmail_url}/api/v1/contacts?{owner_q}",
            payload={"name": name, "email": "e2e-conflict@example.com", "phone": "555-0100"},
        )
        c_obj = parse_obj(c_resp).get("contact")
        contact = c_obj if isinstance(c_obj, dict) else {}
        cid = str(contact.get("id", ""))
        v1_etag = str(contact.get("etag", ""))
        record("shared_contact_create", c_resp.status == 200 and bool(cid) and bool(v1_etag), f"status={c_resp.status} etag={v1_etag}")
        if not cid:
            return

        bad_resp = http_json(
            user1,
            "PUT",
            f"{webmail_url}/api/v1/contacts/{cid}?{owner_q}",
            headers={"If-Match": "bad-etag"},
            payload={"name": name, "email": "e2e-conflict@example.com", "phone": "555-9999"},
        )
        record("shared_contact_bad_if_match", bad_resp.status == 400, f"status={bad_resp.status}")

        u1_resp = http_json(
            user1,
            "PUT",
            f"{webmail_url}/api/v1/contacts/{cid}?{owner_q}",
            headers={"If-Match": v1_etag},
            payload={"name": name, "email": "e2e-conflict@example.com", "phone": "555-0101"},
        )
        u1_obj = parse_obj(u1_resp).get("contact")
        u1_contact = u1_obj if isinstance(u1_obj, dict) else {}
        v2_etag = str(u1_contact.get("etag", ""))
        record("shared_contact_edit_v2", u1_resp.status == 200 and bool(v2_etag) and v2_etag != v1_etag, f"status={u1_resp.status} etag={v2_etag}")

        stale_resp = http_json(
            user2,
            "PUT",
            f"{webmail_url}/api/v1/contacts/{cid}?{owner_q}",
            headers={"If-Match": v1_etag},
            payload={"name": name, "email": "e2e-conflict@example.com", "phone": "555-0202"},
        )
        stale_data = parse_obj(stale_resp)
        conflicts = stale_data.get("conflicts", [])
        record(
            "shared_contact_conflict_409",
            stale_resp.status == 409 and stale_data.get("currentEtag") == v2_etag and isinstance(conflicts, list) and len(conflicts) > 0,
            f"status={stale_resp.status} currentEtag={stale_data.get('currentEtag')}",
        )

        revs_resp = http_json(user2, "GET", f"{webmail_url}/api/v1/contacts/{cid}/revisions?{owner_q}")
        revs_data = parse_obj(revs_resp)
        revs = revs_data.get("revisions", [])
        record("shared_contact_list_revisions", revs_resp.status == 200 and isinstance(revs, list) and len(revs) >= 2, f"count={len(revs) if isinstance(revs, list) else 0}")

        if isinstance(revs, list) and len(revs) >= 2 and isinstance(revs[-1], dict):
            base_rev_id = str(revs[-1].get("revisionId", ""))
            detail_resp = http_json(user2, "GET", f"{webmail_url}/api/v1/contacts/{cid}/revisions/{base_rev_id}?{owner_q}")
            detail = parse_obj(detail_resp)
            record("shared_contact_get_revision_diff", detail_resp.status == 200 and isinstance(detail.get("diffs"), list), f"status={detail_resp.status}")

            rest_resp = http_json(
                user2,
                "POST",
                f"{webmail_url}/api/v1/contacts/{cid}/revisions/{base_rev_id}/restore?{owner_q}",
                headers={"If-Match": v2_etag},
                payload={"expectedEtag": v2_etag},
            )
            revs_after_resp = http_json(user1, "GET", f"{webmail_url}/api/v1/contacts/{cid}/revisions?{owner_q}")
            revs_after = parse_obj(revs_after_resp).get("revisions", [])
            top_source = revs_after[0].get("source") if isinstance(revs_after, list) and revs_after and isinstance(revs_after[0], dict) else ""
            record(
                "shared_contact_append_only_restore",
                rest_resp.status == 200 and isinstance(revs_after, list) and len(revs_after) == len(revs) + 1 and top_source == "restore",
                f"status={rest_resp.status} count={len(revs_after) if isinstance(revs_after, list) else 0} source={top_source}",
            )
    finally:
        if cid:
            http_json(user1, "DELETE", f"{webmail_url}/api/v1/contacts/{cid}?{owner_q}")


def verify_public_folder_flow(
    webmail_url: str,
    poster: urllib.request.OpenerDirector,
    editor: urllib.request.OpenerDirector,
    folder_name: str,
) -> None:
    fl_resp = http_json(poster, "GET", f"{webmail_url}/api/v1/public-folders")
    folders = parse_obj(fl_resp).get("folders", [])
    fid = 0
    if isinstance(folders, list):
        for f in folders:
            if isinstance(f, dict) and str(f.get("name", "")).lower() == folder_name.lower():
                fid = int(f.get("id", 0))
                break
    record("public_folder_locate", fid > 0, f"folder={folder_name} fid={fid}")
    if fid <= 0:
        return

    subj = f"E2E Versioned Post {int(time.time())}"
    cur_uid = ""
    try:
        cr = http_json(
            editor,
            "POST",
            f"{webmail_url}/api/v1/public-folders/{fid}/posts",
            payload={"subject": subj, "body": "<p>V1 body</p>", "is_html": True, "body_type": "html"},
        )
        cr_obj = parse_obj(cr)
        uid1 = str(cr_obj.get("uid", ""))
        cur_uid = uid1
        record("public_post_create", cr.status in (200, 201) and bool(uid1), f"status={cr.status} uid={uid1}")
        if not uid1:
            return

        det1 = http_json(poster, "GET", f"{webmail_url}/api/v1/public-message?fid={fid}&uid={uid1}")
        v1_etag = det1.headers.get("etag") or str(parse_obj(det1).get("etag", ""))
        record("public_post_etag", det1.status == 200 and bool(v1_etag), f"etag={v1_etag}")

        ed1 = http_json(
            poster,
            "PUT",
            f"{webmail_url}/api/v1/public-folders/{fid}/messages/{uid1}",
            headers={"If-Match": v1_etag},
            payload={"subject": subj, "body": "<p>V2 body</p>", "is_html": True, "body_type": "html"},
        )
        ed1_obj = parse_obj(ed1)
        uid2 = str(ed1_obj.get("uid", ""))
        v2_etag = str(ed1_obj.get("etag", ""))
        if uid2:
            cur_uid = uid2
        record("public_post_edit_v2", ed1.status == 200 and bool(uid2) and v2_etag != v1_etag, f"status={ed1.status} uid2={uid2} etag={v2_etag}")

        stale = http_json(
            editor,
            "PUT",
            f"{webmail_url}/api/v1/public-folders/{fid}/messages/{uid1}",
            headers={"If-Match": v1_etag},
            payload={"subject": subj, "body": "<p>Stale edit</p>", "is_html": True, "body_type": "html"},
        )
        stale_data = parse_obj(stale)
        record(
            "public_post_conflict_409_superseded_uid",
            stale.status == 409 and stale_data.get("currentEtag") == v2_etag,
            f"status={stale.status} currentEtag={stale_data.get('currentEtag')}",
        )

        revs_resp = http_json(editor, "GET", f"{webmail_url}/api/v1/public-folders/{fid}/messages/{cur_uid}/revisions")
        revs = parse_obj(revs_resp).get("revisions", [])
        record("public_post_list_revisions", revs_resp.status == 200 and isinstance(revs, list) and len(revs) >= 2, f"count={len(revs) if isinstance(revs, list) else 0}")
    finally:
        if cur_uid:
            http_json(poster, "DELETE", f"{webmail_url}/api/v1/public-folders/{fid}/messages/{cur_uid}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--webmail-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--shared-user1", required=True)
    parser.add_argument("--shared-pass1", required=True)
    parser.add_argument("--shared-user2", required=True)
    parser.add_argument("--shared-pass2", required=True)
    parser.add_argument("--shared-owner", required=True)
    parser.add_argument("--pf-user1", required=True)
    parser.add_argument("--pf-pass1", required=True)
    parser.add_argument("--pf-user2", required=True)
    parser.add_argument("--pf-pass2", required=True)
    parser.add_argument("--pf-folder", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_sess = login_admin(args.admin_url.rstrip("/"), args.admin_user, args.admin_pass, args.insecure)
    orig = verify_admin_settings(args.admin_url.rstrip("/"), admin_sess)
    try:
        u1 = login_webmail(args.webmail_url.rstrip("/"), args.shared_user1, args.shared_pass1, args.insecure, "shared1")
        u2 = login_webmail(args.webmail_url.rstrip("/"), args.shared_user2, args.shared_pass2, args.insecure, "shared2")
        verify_shared_contact_flow(args.webmail_url.rstrip("/"), u1, u2, args.shared_owner)

        pf1 = login_webmail(args.webmail_url.rstrip("/"), args.pf_user1, args.pf_pass1, args.insecure, "pf1")
        pf2 = login_webmail(args.webmail_url.rstrip("/"), args.pf_user2, args.pf_pass2, args.insecure, "pf2")
        verify_public_folder_flow(args.webmail_url.rstrip("/"), pf1, pf2, args.pf_folder)
    finally:
        restore_admin_settings(args.admin_url.rstrip("/"), admin_sess, orig)

    failed = [name for name, ok, _detail in RESULTS if not ok]
    passed = len(RESULTS) - len(failed)
    print(f"Summary: {passed} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
