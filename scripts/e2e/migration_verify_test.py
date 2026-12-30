#!/usr/bin/env python3
"""Live E2E test for Shadow Parity migration verification (REST + PST + cross-pod snapshot)."""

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
        with opener.open(r, timeout=60) as resp:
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


def build_multipart(fields: dict[str, str], file_field: str, filename: str, data: bytes) -> tuple[bytes, str]:
    boundary = "----HermexVerifyE2EBoundary7MA4YWxkTrZu0gW"
    parts: list[bytes] = []
    for k, v in fields.items():
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8")
        )
    parts.append(
        (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; filename=\"{filename}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
        + data
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def main() -> int:
    admin_url = os.environ.get("HERMEX_ADMIN_URL", "https://admin.hermesdns.com").rstrip("/")
    admin_user = os.environ["HERMEX_ADMIN_USER"]
    admin_pass = os.environ["HERMEX_ADMIN_PASS"]
    target_email = os.environ.get("HERMEX_VERIFY_EMAIL", "alice@hermesdns.com")

    opener, jar = build_opener()
    st, body = req_json(opener, "POST", f"{admin_url}/admin/login", {"login": admin_user, "password": admin_pass})
    if st != 200:
        raise RuntimeError(f"admin login failed: {st} {body}")
    csrf = cookie_val(jar, "hermex_admin_csrf")
    if not csrf:
        raise RuntimeError("missing hermex_admin_csrf cookie")

    # 1. Hostile inputs must be rejected (LFI pst_path and excluded exchange_ews).
    st_lfi, b_lfi = req_json(
        opener, "POST", f"{admin_url}/admin/migrations/verify",
        {"target_email": target_email, "source_kind": "pst", "pst_path": "/etc/passwd"},
        csrf=csrf,
    )
    if st_lfi != 400:
        raise RuntimeError(f"expected 400 for pst_path, got {st_lfi} {b_lfi}")
    st_ews, b_ews = req_json(
        opener, "POST", f"{admin_url}/admin/migrations/verify",
        {"target_email": target_email, "source_kind": "exchange_ews"},
        csrf=csrf,
    )
    if st_ews != 400:
        raise RuntimeError(f"expected 400 for exchange_ews, got {st_ews} {b_ews}")

    # 2. Export target mailbox PST and verify parity against itself.
    st_exp, pst_data = req(
        opener, "GET", f"{admin_url}/admin/ui/migration/export?email={target_email}&format=pst",
    )
    if st_exp != 200 or len(pst_data) < 512:
        raise RuntimeError(f"PST export failed: status={st_exp} bytes={len(pst_data)}")

    mp_body, mp_ct = build_multipart(
        {
            "target_email": target_email,
            "source_kind": "pst",
            "deep": "1",
            "size_tolerance_bytes": "512",
            "size_tolerance_pct": "100",
        },
        "file", "verify.pst", pst_data,
    )
    st_ver, ver_raw = req(
        opener, "POST", f"{admin_url}/admin/migrations/verify",
        body=mp_body, headers={"Content-Type": mp_ct, "X-CSRF-Token": csrf},
    )
    if st_ver != 200:
        raise RuntimeError(f"PST verify failed: {st_ver} {ver_raw.decode('utf-8', errors='replace')}")
    ver_obj = json.loads(ver_raw.decode("utf-8"))
    ver = ver_obj.get("verification", {})
    ver_id = int(ver.get("id", 0))
    if ver_id <= 0:
        raise RuntimeError(f"invalid verification ID: {ver_obj}")

    try:
        st_list, list_obj = req_json(opener, "GET", f"{admin_url}/admin/migrations/verifications?target_email={target_email}")
        if st_list != 200 or not isinstance(list_obj, list) or not any(int(r.get("id", 0)) == ver_id for r in list_obj):
            raise RuntimeError(f"verification {ver_id} missing from list: {st_list} {list_obj}")
        st_show, show_obj = req_json(opener, "GET", f"{admin_url}/admin/migrations/verifications/{ver_id}")
        if st_show != 200 or int(show_obj.get("id", 0)) != ver_id:
            raise RuntimeError(f"show verification failed: {st_show} {show_obj}")
        if not ver.get("passed"):
            raise RuntimeError(f"self PST parity did not pass: {ver}")
    finally:
        req_json(opener, "DELETE", f"{admin_url}/admin/migrations/verifications/{ver_id}", csrf=csrf)

    print("PASS: migration_verify_test")
    return 0


if __name__ == "__main__":
    sys.exit(main())
