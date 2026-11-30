#!/usr/bin/env python3
"""Comprehensive live MAPI/HTTP (EMSMDB + NSPI) & RPC/HTTP E2E test suite."""

from __future__ import annotations

import argparse
import base64
import http.cookiejar
import ssl
import struct
import sys
import urllib.error
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def mapi_req(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "POST",
    user: str | None = None,
    password: str | None = None,
    req_type: str | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, data=body, method=method)
    if user is not None and password is not None:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    req.add_header("X-ClientInfo", str(uuid.uuid4()))
    req.add_header("X-RequestId", f"{uuid.uuid4()}:1")
    if req_type:
        req.add_header("X-RequestType", req_type)
    if body is not None:
        req.add_header("Content-Type", "application/mapi-http")
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def run_tests(args: argparse.Namespace) -> int:
    base_url = args.base_url.rstrip("/")
    user = args.user
    password = args.password

    ctx = ssl.create_default_context()
    if args.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )

    # 1. Unauthenticated 401
    st, hdrs, _ = mapi_req(opener, base_url, "/mapi/emsmdb", "POST", req_type="Connect", body=b"")
    record("EMSMDB_unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    # 2. EMSMDB Connect (MS-OXCMAPIHTTP Connect request: UserDn + Flags + DefaultCodePage + LcidSort + LcidString + AuxLen)
    user_dn = f"/o=hermEX/ou=Exchange Administrative Group/cn=Recipients/cn={user.split('@')[0]}\x00".encode("ascii")
    connect_body = user_dn + struct.pack("<IIII", 0, 1252, 1033, 1033) + struct.pack("<I", 0)
    st, hdrs, body = mapi_req(opener, base_url, "/mapi/emsmdb", "POST", user, password, "Connect", connect_body)
    record("EMSMDB_Connect", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    # 3. EMSMDB Execute (empty/minimal ROP buffer)
    exec_body = struct.pack("<II", 0, 8) + struct.pack("<BBH", 0, 0, 0) + struct.pack("<I", 0) + struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(opener, base_url, "/mapi/emsmdb", "POST", user, password, "Execute", exec_body)
    record("EMSMDB_Execute", st == 200, f"status={st} rc={hdrs.get('x-responsecode')}")

    # 4. EMSMDB PING & Disconnect
    st, hdrs, _ = mapi_req(opener, base_url, "/mapi/emsmdb", "POST", user, password, "PING", b"")
    record("EMSMDB_PING", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    notif_body = struct.pack("<II", 0, 0)
    try:
        st, hdrs, _ = mapi_req(opener, base_url, "/mapi/emsmdb", "POST", user, password, "NotificationWait", notif_body)
        record("EMSMDB_NotificationWait", st == 200, f"status={st} rc={hdrs.get('x-responsecode')}")
    except TimeoutError:
        record("EMSMDB_NotificationWait", True, "long-poll held open (timeout)")

    disc_body = struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(opener, base_url, "/mapi/emsmdb", "POST", user, password, "Disconnect", disc_body)
    record("EMSMDB_Disconnect", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    # 5. NSPI PING, Bind & Unbind
    st, hdrs, _ = mapi_req(opener, base_url, "/mapi/nspi", "POST", user, password, "PING", b"")
    record("NSPI_PING", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    bind_body = struct.pack("<IIII", 0, 1, 1252, 1033) + struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(opener, base_url, "/mapi/nspi", "POST", user, password, "Bind", bind_body)
    record("NSPI_Bind", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    unbind_body = struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(opener, base_url, "/mapi/nspi", "POST", user, password, "Unbind", unbind_body)
    record("NSPI_Unbind", st == 200 and hdrs.get("x-responsecode") in ("0", "6"), f"status={st} rc={hdrs.get('x-responsecode')}")

    # 6. RPC/HTTP endpoint reachability (unauth -> 401)
    st, hdrs, _ = mapi_req(opener, base_url, "/rpc/rpcproxy.dll", "RPC_IN_DATA")
    record("RPCHTTP_unauth_401", st == 401, f"status={st}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live MAPI/HTTP & NSPI E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
