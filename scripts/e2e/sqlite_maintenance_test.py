#!/usr/bin/env python3
"""Live E2E test for scheduled objectstore SQLite integrity_check and WAL maintenance."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from typing import Any


def build_opener() -> tuple[urllib.request.OpenerDirector, CookieJar]:
    jar = CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)), jar


def cookie_val(jar: CookieJar, name: str) -> str:
    for c in jar:
        if c.name == name:
            return str(c.value)
    return ""


def req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    r = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with opener.open(r, timeout=120) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    csrf: str = "",
) -> tuple[int, Any]:
    hdrs: dict[str, str] = {}
    body = None
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    st, raw = req(opener, method, url, body=body, headers=hdrs)
    if not raw.strip():
        return st, {}
    try:
        return st, json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return st, {"raw": raw.decode("utf-8", errors="replace")}


def login_admin(opener: urllib.request.OpenerDirector, jar: CookieJar, admin_url: str, user: str, pw: str) -> str:
    st, _ = req(opener, "GET", f"{admin_url}/admin/ui/login")
    assert st == 200, f"login GET returned {st}"
    csrf = cookie_val(jar, "hermex_csrf")
    st, _ = req_json(opener, "POST", f"{admin_url}/admin/login", {"username": user, "password": pw}, csrf=csrf)
    assert st == 200, f"login POST returned {st}"
    return cookie_val(jar, "hermex_csrf")


def verify_unauth_refused(admin_url: str) -> None:
    anon, _ = build_opener()
    st, _ = req_json(anon, "GET", f"{admin_url}/admin/sqlite-maintenance/settings")
    assert st == 401, f"unauthenticated settings GET returned {st}, want 401"
    st, _ = req_json(anon, "POST", f"{admin_url}/admin/sqlite-maintenance/run", {})
    assert st == 401, f"unauthenticated run POST returned {st}, want 401"


def verify_invalid_settings_refused(opener: urllib.request.OpenerDirector, admin_url: str, csrf: str) -> None:
    st, _ = req_json(
        opener,
        "PUT",
        f"{admin_url}/admin/sqlite-maintenance/settings",
        {"enabled": True, "interval_minutes": 1, "wal_checkpoint_mode": "invalid", "retention_days": 30},
        csrf=csrf,
    )
    assert st == 400, f"invalid settings PUT returned {st}, want 400"


def verify_ui_page(opener: urllib.request.OpenerDirector, admin_url: str) -> None:
    st, raw = req(opener, "GET", f"{admin_url}/admin/ui/mailbox-failures")
    assert st == 200, f"mailbox-failures UI returned {st}"
    body = raw.decode("utf-8", errors="replace")
    assert "sqlite-maint-panel" in body, "mailbox-failures UI missing sqlite-maint-panel"


def main() -> int:
    admin_url = os.environ.get("HERMEX_ADMIN_URL", "https://admin.hermesdns.com").rstrip("/")
    admin_user = os.environ["HERMEX_ADMIN_USER"]
    admin_pass = os.environ["HERMEX_ADMIN_PASS"]
    expect_pods = int(os.environ.get("HERMEX_EXPECT_PODS", "2"))

    verify_unauth_refused(admin_url)
    opener, jar = build_opener()
    csrf = login_admin(opener, jar, admin_url, admin_user, admin_pass)
    verify_ui_page(opener, admin_url)

    st, orig_settings = req_json(opener, "GET", f"{admin_url}/admin/sqlite-maintenance/settings")
    assert st == 200, f"GET settings returned {st}: {orig_settings}"
    verify_invalid_settings_refused(opener, admin_url, csrf)

    created_ids: list[int] = []
    try:
        updated_payload = {
            "enabled": False,
            "interval_minutes": 120,
            "wal_checkpoint_mode": "passive",
            "auto_repair": False,
            "auto_rebuild_fts": False,
            "fts_optimize": False,
            "check_content_files": True,
            "retention_days": 14,
        }
        st, saved = req_json(opener, "PUT", f"{admin_url}/admin/sqlite-maintenance/settings", updated_payload, csrf=csrf)
        assert st == 200 and saved.get("interval_minutes") == 120, f"PUT settings failed: {st} {saved}"

        st, run_resp = req_json(opener, "POST", f"{admin_url}/admin/sqlite-maintenance/run", {}, csrf=csrf)
        assert st == 200, f"POST run failed: {st} {run_resp}"
        runs = run_resp.get("runs")
        assert isinstance(runs, list) and len(runs) >= expect_pods, f"expected >= {expect_pods} pod runs, got: {runs}"

        seen_nodes = set()
        for r in runs:
            created_ids.append(int(r["id"]))
            seen_nodes.add(int(r["node_id"]))
            assert r["mailboxes_checked"] >= 1, f"node {r['node_id']} checked 0 mailboxes: {r}"
            assert r["wal_checkpoints"] >= 1, f"node {r['node_id']} ran 0 WAL checkpoints: {r}"
            assert r["status"] in ("ok", "findings"), f"unexpected status on node {r['node_id']}: {r}"

        assert len(seen_nodes) >= expect_pods, f"expected >= {expect_pods} distinct node IDs, got {seen_nodes}"

        st, listed = req_json(opener, "GET", f"{admin_url}/admin/sqlite-maintenance/runs?limit=20")
        assert st == 200 and isinstance(listed.get("runs"), list), f"GET runs failed: {st} {listed}"
        listed_ids = {int(r["id"]) for r in listed["runs"]}
        for rid in created_ids:
            assert rid in listed_ids, f"run {rid} missing from list"
            st, detail = req_json(opener, "GET", f"{admin_url}/admin/sqlite-maintenance/runs/{rid}")
            assert st == 200 and int(detail.get("id", 0)) == rid, f"GET run {rid} failed: {st} {detail}"

        st, _ = req_json(opener, "GET", f"{admin_url}/admin/sqlite-maintenance/runs/999999999")
        assert st == 404, f"missing run GET returned {st}, want 404"
    finally:
        for rid in created_ids:
            st, _ = req_json(opener, "DELETE", f"{admin_url}/admin/sqlite-maintenance/runs/{rid}", csrf=csrf)
            assert st == 200, f"DELETE run {rid} returned {st}"
        restore_payload = {
            "enabled": bool(orig_settings.get("enabled", False)),
            "interval_minutes": int(orig_settings.get("interval_minutes", 360)),
            "wal_checkpoint_mode": str(orig_settings.get("wal_checkpoint_mode", "passive")),
            "auto_repair": bool(orig_settings.get("auto_repair", False)),
            "auto_rebuild_fts": bool(orig_settings.get("auto_rebuild_fts", False)),
            "fts_optimize": bool(orig_settings.get("fts_optimize", False)),
            "check_content_files": bool(orig_settings.get("check_content_files", True)),
            "retention_days": int(orig_settings.get("retention_days", 30)),
        }
        st, _ = req_json(opener, "PUT", f"{admin_url}/admin/sqlite-maintenance/settings", restore_payload, csrf=csrf)
        assert st == 200, f"restore settings returned {st}"

    print(f"PASS: sqlite_maintenance_test nodes={sorted(seen_nodes)} runs={len(created_ids)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
