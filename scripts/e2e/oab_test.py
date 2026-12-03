#!/usr/bin/env python3
"""Comprehensive live Offline Address Book (OAB / /oab/) E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class OABConfig:
    base_url: str
    user: str
    password: str
    insecure: bool


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


def http_req(
    base_url: str,
    path: str,
    method: str = "GET",
    user: str | None = None,
    password: str | None = None,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    insecure: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, data=body, method=method)
    if user is not None and password is not None:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def discover_oab_path(cfg: OABConfig) -> str:
    pox_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">'
        "<Request>"
        f"<EMailAddress>{cfg.user}</EMailAddress>"
        "<AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>"
        "</Request></Autodiscover>"
    ).encode("utf-8")
    st, _, body = http_req(
        cfg.base_url,
        "/autodiscover/autodiscover.xml",
        method="POST",
        user=cfg.user,
        password=cfg.password,
        body=pox_xml,
        headers={"Content-Type": "text/xml; charset=utf-8"},
        insecure=cfg.insecure,
    )
    oab_url = ""
    if st == 200:
        try:
            root = ET.fromstring(body)
            oab_url = next(
                (el.text.strip() for el in root.iter() if el.tag.endswith("OABUrl") and el.text),
                "",
            )
        except ET.ParseError:
            oab_url = ""
    parsed_path = urllib.parse.urlparse(oab_url).path if oab_url else ""
    ok = st == 200 and parsed_path.startswith("/oab/") and parsed_path.endswith("/")
    record("OAB_autodiscover_url", ok, f"url={oab_url or 'missing'}")
    return parsed_path


def parse_manifest_full_lzx(xml_bytes: bytes) -> str:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return ""
    if not root.tag.endswith("OAB"):
        return ""
    return next(
        (el.text.strip() for el in root.iter() if el.tag.endswith("Full") and el.text and el.text.strip().endswith(".lzx")),
        "",
    )


def test_oab_manifest_and_lzx(cfg: OABConfig, oab_path: str) -> None:
    manifest_path = f"{oab_path}oab.xml"

    st_unauth, _, _ = http_req(cfg.base_url, manifest_path, insecure=cfg.insecure)
    record("OAB_unauth_401", st_unauth == 401, f"status={st_unauth}")

    st_bad, _, _ = http_req(cfg.base_url, manifest_path, user=cfg.user, password="wrong-e2e-password", insecure=cfg.insecure)
    record("OAB_bad_password_401", st_bad == 401, f"status={st_bad}")

    st_ok, hdrs, body = http_req(cfg.base_url, manifest_path, user=cfg.user, password=cfg.password, insecure=cfg.insecure)
    etag = hdrs.get("etag", "")
    full_lzx = parse_manifest_full_lzx(body) if st_ok == 200 else ""
    record("OAB_manifest_xml", st_ok == 200 and bool(etag) and bool(full_lzx), f"etag={etag} full={full_lzx}")

    if etag:
        st_304, _, _ = http_req(
            cfg.base_url,
            manifest_path,
            user=cfg.user,
            password=cfg.password,
            headers={"If-None-Match": etag},
            insecure=cfg.insecure,
        )
        record("OAB_manifest_304_etag", st_304 == 304, f"status={st_304}")
    else:
        record("OAB_manifest_304_etag", False, "missing ETag")

    if full_lzx:
        st_lzx, _, lzx_bytes = http_req(cfg.base_url, f"{oab_path}{full_lzx}", user=cfg.user, password=cfg.password, insecure=cfg.insecure)
        record("OAB_full_lzx_download", st_lzx == 200 and len(lzx_bytes) > 64, f"status={st_lzx} size={len(lzx_bytes)}")
    else:
        record("OAB_full_lzx_download", False, "missing Full lzx filename")


def test_oab_invalid_paths(cfg: OABConfig, oab_path: str) -> None:
    st1, _, _ = http_req(cfg.base_url, "/oab/not-a-guid/oab.xml", user=cfg.user, password=cfg.password, insecure=cfg.insecure)
    st2, _, _ = http_req(cfg.base_url, f"{oab_path}.snap/x.raw", user=cfg.user, password=cfg.password, insecure=cfg.insecure)
    allowed = (400, 403, 404)
    record("OAB_invalid_paths_rejected", st1 in allowed and st2 in allowed, f"bad_guid={st1} snap={st2}")


def run_tests(args: argparse.Namespace) -> int:
    cfg = OABConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        insecure=args.insecure,
    )
    oab_path = discover_oab_path(cfg)
    if oab_path:
        test_oab_manifest_and_lzx(cfg, oab_path)
        test_oab_invalid_paths(cfg, oab_path)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Comprehensive live Offline Address Book (OAB) E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
