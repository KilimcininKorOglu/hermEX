#!/usr/bin/env python3
"""Live E2E verification for the Sendmail/Postfix Milter v6 Admin API and optional wire probe."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import socket
import ssl
import struct
import sys
import urllib.error
import urllib.request
from typing import Any

PASSED = 0
FAILED = 0


def record(name: str, ok: bool, detail: str = "") -> None:
    global PASSED, FAILED
    tag = "PASS" if ok else "FAIL"
    if ok:
        PASSED += 1
    else:
        FAILED += 1
    print(f"[{tag}] {name}" + (f" -> {detail}" if detail else ""))


def admin_req(
    op: urllib.request.OpenerDirector,
    base: str,
    path: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    hdrs: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (hdrs or {}).items():
        req.add_header(k, v)
    try:
        with op.open(req, timeout=15) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def admin_login(base: str, user: str, password: str) -> tuple[urllib.request.OpenerDirector, dict[str, str]]:
    ctx = ssl._create_unverified_context()
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(jar),
    )
    st, raw = admin_req(op, base, "/admin/login", "POST", {"login": user, "password": password})
    if st != 200:
        raise RuntimeError(f"admin login failed: {st} {raw.decode('utf-8', 'replace')}")
    csrf = ""
    for cookie in jar:
        if "csrf" in cookie.name.lower():
            csrf = cookie.value
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    return op, hdrs


def probe_milter_optneg(host: str, port: int) -> None:
    """Send a minimal Milter v6 SMFIC_OPTNEG frame and verify SMFIC_OPTNEG reply."""
    payload = b"O" + struct.pack(">III", 6, 0x1FF, 0)
    frame = struct.pack(">I", len(payload)) + payload
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.settimeout(10)
        sock.sendall(frame)
        hdr = sock.recv(4)
        if len(hdr) != 4:
            record("milter_wire_optneg", False, f"short header len={len(hdr)}")
            return
        resp_len = struct.unpack(">I", hdr)[0]
        data = sock.recv(resp_len)
        ok = len(data) >= 13 and data[0:1] == b"O"
        ver = struct.unpack(">I", data[1:5])[0] if ok else 0
        record("milter_wire_optneg", ok and ver >= 2, f"cmd={data[:1]!r} ver={ver} len={len(data)}")


def test_admin_api(base: str, user: str, password: str) -> None:
    op, hdrs = admin_login(base, user, password)
    original_settings: dict[str, Any] | None = None
    created_id: int | None = None

    try:
        st, raw = admin_req(op, base, "/admin/milter/settings", "GET", hdrs=hdrs)
        data = json.loads(raw.decode("utf-8")) if st == 200 else {}
        if st == 200:
            original_settings = data
        record("admin_get_milter_settings", st == 200 and isinstance(data.get("allowed_cidrs"), list), f"status={st}")

        st_bad, _raw_bad = admin_req(
            op,
            base,
            "/admin/milter/settings",
            "PUT",
            {
                "enabled": True,
                "allowed_cidrs": ["bad-cidr"],
                "run_antispam": True,
                "run_antivirus": True,
                "run_dlp": True,
                "run_antibec": True,
                "run_transport_rules": True,
            },
            hdrs,
        )
        record("admin_rejects_bad_milter_cidr", st_bad == 400, f"status={st_bad}")

        st_list, raw_list = admin_req(op, base, "/admin/milter/filters", "GET", hdrs=hdrs)
        filters_obj = json.loads(raw_list.decode("utf-8")) if st_list == 200 else {}
        record("admin_list_milter_filters_array", st_list == 200 and isinstance(filters_obj.get("filters"), list), f"status={st_list}")

        st_fbad, _raw_fbad = admin_req(
            op,
            base,
            "/admin/milter/filters",
            "POST",
            {"name": "bad name!", "network": "tcp", "address": "127.0.0.1:11332"},
            hdrs,
        )
        record("admin_rejects_bad_filter_name", st_fbad == 400, f"status={st_fbad}")

        st_cr, raw_cr = admin_req(
            op,
            base,
            "/admin/milter/filters",
            "POST",
            {
                "name": "e2e-milter-check",
                "network": "tcp",
                "address": "127.0.0.1:11332",
                "priority": 900,
                "timeout_ms": 3000,
                "fail_mode": "open",
                "apply_inbound": True,
                "apply_submission": False,
                "enabled": False,
                "allowed_actions": ["add_header"],
                "notes": "temporary live E2E probe",
            },
            hdrs,
        )
        created = json.loads(raw_cr.decode("utf-8")) if st_cr == 201 else {}
        created_id = created.get("id") if isinstance(created.get("id"), int) else None
        record("admin_create_milter_filter", st_cr == 201 and created_id is not None, f"status={st_cr} id={created_id}")

        if created_id is not None:
            st_upd, _raw_upd = admin_req(
                op,
                base,
                f"/admin/milter/filters/{created_id}",
                "PUT",
                {
                    "name": "e2e-milter-check",
                    "network": "tcp",
                    "address": "127.0.0.1:11332",
                    "priority": 901,
                    "timeout_ms": 3500,
                    "fail_mode": "tempfail",
                    "apply_inbound": True,
                    "apply_submission": False,
                    "enabled": False,
                    "allowed_actions": ["add_header", "quarantine"],
                },
                hdrs,
            )
            record("admin_update_milter_filter", st_upd == 200, f"status={st_upd}")

            st_del, _raw_del = admin_req(op, base, f"/admin/milter/filters/{created_id}", "DELETE", hdrs=hdrs)
            record("admin_delete_milter_filter", st_del == 204, f"status={st_del}")
            if st_del == 204:
                created_id = None
    finally:
        if created_id is not None:
            admin_req(op, base, f"/admin/milter/filters/{created_id}", "DELETE", hdrs=hdrs)
        if original_settings is not None:
            admin_req(op, base, "/admin/milter/settings", "PUT", original_settings, hdrs)


def main() -> int:
    parser = argparse.ArgumentParser(description="hermEX Milter v6 live E2E verification")
    parser.add_argument("--admin-url", default="")
    parser.add_argument("--admin-user", default="")
    parser.add_argument("--admin-pass", default="")
    parser.add_argument("--milter-host", default="")
    parser.add_argument("--milter-port", type=int, default=7357)
    args = parser.parse_args()

    if args.admin_url:
        test_admin_api(args.admin_url, args.admin_user, args.admin_pass)
    if args.milter_host:
        probe_milter_optneg(args.milter_host, args.milter_port)

    print(f"Summary: {PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
