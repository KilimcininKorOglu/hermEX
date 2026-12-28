#!/usr/bin/env python3
"""Live E2E suite for Follow-up Board (Mini Kanban), IMAP flag sync, and admin policy parity."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import email.message
import http.cookiejar
import imaplib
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
    body: bytes


@dataclass
class AdminSession:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    label = "PASS" if ok else "FAIL"
    print(f"[{label}] {name}" + (f" -> {detail}" if detail else ""))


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


def req_json(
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
        with opener.open(req, timeout=25) as resp:
            return HTTPResp(resp.status, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, err.read())


def parse_obj(resp: HTTPResp) -> dict[str, object]:
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def admin_login(admin_url: str, user: str, password: str, insecure: bool) -> AdminSession:
    opener, cj = build_opener(insecure)
    resp = req_json(opener, "POST", f"{admin_url}/admin/login", payload={"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed: HTTP {resp.status}")
    return AdminSession(opener, cookie_val(cj, "hermex_admin_csrf"))


def webmail_login(base_url: str, user: str, password: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _cj = build_opener(insecure)
    resp = req_json(opener, "POST", f"{base_url}/api/v1/auth/login", payload={"email": user, "password": password})
    if resp.status != 200:
        raise RuntimeError(f"webmail login failed: HTTP {resp.status}")
    return opener


def adm_hdrs(sess: AdminSession) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def run_admin_policy_checks(adm: AdminSession, admin_url: str) -> None:
    r_get = req_json(adm.opener, "GET", f"{admin_url}/admin/kanban-settings")
    orig = parse_obj(r_get)
    record("admin_kanban_settings_get", r_get.status == 200 and "max_items" in orig, f"status={r_get.status}")
    if r_get.status != 200 or not orig:
        return
    try:
        next_max = 175 if orig.get("max_items") != 175 else 176
        r_put = req_json(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/kanban-settings",
            headers=adm_hdrs(adm),
            payload={"max_items": next_max},
        )
        updated = parse_obj(r_put)
        record(
            "admin_kanban_settings_roundtrip",
            r_put.status == 200 and updated.get("max_items") == next_max,
            f"status={r_put.status} max_items={updated.get('max_items')}",
        )
        r_bad = req_json(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/kanban-settings",
            headers=adm_hdrs(adm),
            payload={"max_items": 3},
        )
        record("admin_kanban_invalid_rejected", r_bad.status == 400, f"status={r_bad.status}")
        r_unk = req_json(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/kanban-settings",
            headers=adm_hdrs(adm),
            payload={"updated_at": 1},
        )
        record("admin_kanban_unknown_field_rejected", r_unk.status == 400, f"status={r_unk.status}")
    finally:
        restore = {k: v for k, v in orig.items() if k != "updated_at"}
        r_res = req_json(
            adm.opener,
            "PUT",
            f"{admin_url}/admin/kanban-settings",
            headers=adm_hdrs(adm),
            payload=restore,
        )
        restored = parse_obj(r_res)
        record(
            "admin_kanban_settings_restore",
            r_res.status == 200 and restored.get("max_items") == orig.get("max_items"),
            f"status={r_res.status} max_items={restored.get('max_items')}",
        )


def open_imap(host: str, port: int, user: str, password: str, insecure: bool, server_name: str) -> imaplib.IMAP4_SSL:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    target_sni = server_name if (server_name and not insecure) else host
    if target_sni != host:
        class _SNIIMAP(imaplib.IMAP4_SSL):
            def _create_socket(self, timeout: float | None) -> ssl.SSLSocket:
                raw = imaplib.IMAP4._create_socket(self, timeout)
                return self.ssl_context.wrap_socket(raw, server_hostname=target_sni)
        conn: imaplib.IMAP4_SSL = _SNIIMAP(host, port, ssl_context=ctx)
    else:
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ctx)
    conn.login(user, password)
    return conn


def imap_flags_for_uid(conn: imaplib.IMAP4_SSL, uid: str) -> str:
    # RFC 9051: refresh the selected mailbox snapshot before reading external flag changes.
    conn.noop()
    typ, data = conn.uid("FETCH", uid, "(FLAGS)")
    if typ != "OK" or not data:
        return ""
    return " ".join(part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part) for part in data)


def board_column_of(opener: urllib.request.OpenerDirector, base_url: str, msg_id: str) -> str:
    resp = req_json(opener, "GET", f"{base_url}/api/v1/kanban/board")
    obj = parse_obj(resp)
    cols = obj.get("columns")
    if not isinstance(cols, dict):
        return ""
    for col in ("todo", "waiting", "done"):
        items = cols.get(col)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and item.get("id") == msg_id:
                    return col
    return ""


def find_msg_uid_by_subject(conn: imaplib.IMAP4_SSL, subject: str) -> str:
    conn.select("INBOX")
    typ, data = conn.uid("SEARCH", None, "SUBJECT", f'"{subject}"')
    if typ != "OK" or not data or not data[0]:
        return ""
    uids = data[0].decode("utf-8", errors="replace").split()
    return uids[-1] if uids else ""


def run_webmail_and_imap_checks(args: argparse.Namespace) -> None:
    unauth, _cj = build_opener(args.insecure)
    r_unauth = req_json(unauth, "GET", f"{args.base_url}/api/v1/kanban/board")
    record("webmail_kanban_unauth_401", r_unauth.status == 401, f"status={r_unauth.status}")

    wm = webmail_login(args.base_url, args.user, args.password, args.insecure)
    r_set = req_json(wm, "GET", f"{args.base_url}/api/v1/kanban/settings")
    s_obj = parse_obj(r_set)
    record("webmail_kanban_settings_get", r_set.status == 200 and "enabled" in s_obj, f"status={r_set.status}")

    r_board = req_json(wm, "GET", f"{args.base_url}/api/v1/kanban/board")
    b_obj = parse_obj(r_board)
    cols = b_obj.get("columns")
    cols_ok = (
        r_board.status == 200
        and isinstance(cols, dict)
        and isinstance(cols.get("todo"), list)
        and isinstance(cols.get("waiting"), list)
        and isinstance(cols.get("done"), list)
    )
    record("webmail_kanban_board_get", cols_ok, f"status={r_board.status}")

    subject = f"hermEX Kanban E2E {int(time.time())}"
    msg = email.message.EmailMessage()
    msg["From"] = args.user
    msg["To"] = args.user
    msg["Subject"] = subject
    msg.set_content("Temporary follow-up board verification message.")

    conn = open_imap(args.host, args.imap_port, args.user, args.password, args.insecure, args.tls_server_name)
    uid = ""
    try:
        conn.append("INBOX", "", imaplib.Time2Internaldate(time.time()), msg.as_bytes())
        uid = find_msg_uid_by_subject(conn, subject)
        if not uid:
            record("kanban_imap_append_fixture", False, "appended message not found")
            return
        msg_id = f"inbox:{uid}"
        record("kanban_imap_append_fixture", True, f"id={msg_id}")

        r_bad_col = req_json(wm, "POST", f"{args.base_url}/api/v1/kanban/move", payload={"id": msg_id, "column": "bogus"})
        record("kanban_invalid_column_400", r_bad_col.status == 400, f"status={r_bad_col.status}")

        r_todo = req_json(wm, "POST", f"{args.base_url}/api/v1/kanban/move", payload={"id": msg_id, "column": "todo"})
        todo_col = board_column_of(wm, args.base_url, msg_id)
        todo_flags = imap_flags_for_uid(conn, uid)
        record(
            "kanban_move_todo_syncs_flagged",
            r_todo.status == 200 and todo_col == "todo" and "\\Flagged" in todo_flags,
            f"status={r_todo.status} col={todo_col} flags={todo_flags}",
        )

        r_wait = req_json(wm, "POST", f"{args.base_url}/api/v1/kanban/move", payload={"id": msg_id, "column": "waiting"})
        wait_col = board_column_of(wm, args.base_url, msg_id)
        wait_flags = imap_flags_for_uid(conn, uid)
        record(
            "kanban_move_waiting_keeps_flagged",
            r_wait.status == 200 and wait_col == "waiting" and "\\Flagged" in wait_flags,
            f"status={r_wait.status} col={wait_col} flags={wait_flags}",
        )

        r_done = req_json(wm, "POST", f"{args.base_url}/api/v1/kanban/move", payload={"id": msg_id, "column": "done"})
        done_col = board_column_of(wm, args.base_url, msg_id)
        done_flags = imap_flags_for_uid(conn, uid)
        record(
            "kanban_move_done_clears_flagged",
            r_done.status == 200 and done_col == "done" and "\\Flagged" not in done_flags,
            f"status={r_done.status} col={done_col} flags={done_flags}",
        )

        r_none = req_json(wm, "POST", f"{args.base_url}/api/v1/kanban/move", payload={"id": msg_id, "column": "none"})
        none_col = board_column_of(wm, args.base_url, msg_id)
        record(
            "kanban_move_none_removes_card",
            r_none.status == 200 and none_col == "",
            f"status={r_none.status} col={none_col!r}",
        )
    finally:
        if uid:
            conn.select("INBOX")
            conn.uid("STORE", uid, "+FLAGS.SILENT", "(\\Deleted)")
            conn.expunge()
        conn.logout()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--imap-port", type=int, default=993)
    ap.add_argument("--tls-server-name", default="")
    ap.add_argument("--admin-url", required=True)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    adm = admin_login(args.admin_url, args.user, args.password, args.insecure)
    run_admin_policy_checks(adm, args.admin_url)
    run_webmail_and_imap_checks(args)

    failed = [r for r in RESULTS if not r[1]]
    print(f"Summary: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
