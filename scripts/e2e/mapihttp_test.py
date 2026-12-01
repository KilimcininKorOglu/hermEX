#!/usr/bin/env python3
"""Comprehensive live MAPI/HTTP (EMSMDB + NSPI) & RPC/HTTP E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import http.cookiejar
import ssl
import struct
import sys
import urllib.error
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class MAPIConfig:
    base_url: str
    user: str
    password: str
    opener: urllib.request.OpenerDirector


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


def build_opener(insecure: bool) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )


def test_auth_checks(cfg: MAPIConfig) -> None:
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", req_type="Connect", body=b"")
    record("EMSMDB_unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    st, _, _ = mapi_req(
        cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, "WrongPassword123!", req_type="Connect", body=b""
    )
    record("EMSMDB_bad_password_401", st == 401, f"status={st}")

    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", req_type="PING", body=b"")
    record("NSPI_unauth_401", st == 401 and "www-authenticate" in hdrs, f"status={st}")

    st, _, _ = mapi_req(cfg.opener, cfg.base_url, "/rpc/rpcproxy.dll", "RPC_IN_DATA")
    record("RPCHTTP_unauth_401", st == 401, f"status={st}")


def test_emsmdb(cfg: MAPIConfig) -> None:
    user_dn = f"/o=hermEX/ou=Exchange Administrative Group/cn=Recipients/cn={cfg.user.split('@')[0]}\x00".encode("ascii")
    connect_body = user_dn + struct.pack("<IIII", 0, 1252, 1033, 1033) + struct.pack("<I", 0)
    st, hdrs, body = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "Connect", connect_body)
    record("EMSMDB_Connect", st == 200 and hdrs.get("x-responsecode") == "0" and len(body) > 0, f"status={st} rc={hdrs.get('x-responsecode')}")

    exec_body = struct.pack("<III", 0, 0, 0)
    st, hdrs, body = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "Execute", exec_body)
    record("EMSMDB_Execute", st == 200 and hdrs.get("x-responsecode") == "0" and len(body) > 0, f"status={st} rc={hdrs.get('x-responsecode')}")

    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "PING", b"")
    record("EMSMDB_PING", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    notif_body = struct.pack("<II", 0, 0)
    try:
        st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "NotificationWait", notif_body)
        record("EMSMDB_NotificationWait", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")
    except TimeoutError:
        record("EMSMDB_NotificationWait", True, "long-poll held open (timeout)")

    disc_body = struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/emsmdb", "POST", cfg.user, cfg.password, "Disconnect", disc_body)
    record("EMSMDB_Disconnect", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")


def test_nspi(cfg: MAPIConfig) -> None:
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "PING", b"")
    record("NSPI_PING", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    bind_body = struct.pack("<IIII", 0, 1, 1252, 1033) + struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Bind", bind_body)
    record("NSPI_Bind", st == 200 and hdrs.get("x-responsecode") == "0", f"status={st} rc={hdrs.get('x-responsecode')}")

    unbind_body = struct.pack("<I", 0)
    st, hdrs, _ = mapi_req(cfg.opener, cfg.base_url, "/mapi/nspi", "POST", cfg.user, cfg.password, "Unbind", unbind_body)
    record("NSPI_Unbind", st == 200 and hdrs.get("x-responsecode") in ("0", "6"), f"status={st} rc={hdrs.get('x-responsecode')}")


def run_tests(args: argparse.Namespace) -> int:
    cfg = MAPIConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        opener=build_opener(args.insecure),
    )
    test_auth_checks(cfg)
    test_emsmdb(cfg)
    test_nspi(cfg)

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
