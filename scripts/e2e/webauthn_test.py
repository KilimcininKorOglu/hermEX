#!/usr/bin/env python3
"""Live E2E suite for FIDO2/WebAuthn passkeys across Webmail and Admin Panel (multi-RP self-enrollment)."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import http.cookiejar
import json
import os
import ssl
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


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


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    json_body: object | None = None,
    headers: dict[str, str] | None = None,
) -> HTTPResp:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with opener.open(req, timeout=20) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def parse_json(raw: bytes, default: object) -> object:
    if not raw:
        return default
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return default


def parse_json_dict(raw: bytes) -> dict[str, object]:
    val = parse_json(raw, {})
    return val if isinstance(val, dict) else {}


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def cbor_hdr(major: int, n: int) -> bytes:
    prefix = major << 5
    if n < 24:
        return bytes([prefix | n])
    if n < 256:
        return bytes([prefix | 24, n])
    if n < 65536:
        return struct.pack(">BH", prefix | 25, n)
    return struct.pack(">BI", prefix | 26, n)


def cbor_enc(val: object) -> bytes:
    if isinstance(val, bool):
        return b"\xf5" if val else b"\xf4"
    if isinstance(val, int):
        return cbor_hdr(0, val) if val >= 0 else cbor_hdr(1, -1 - val)
    if isinstance(val, bytes):
        return cbor_hdr(2, len(val)) + val
    if isinstance(val, str):
        raw = val.encode("utf-8")
        return cbor_hdr(3, len(raw)) + raw
    if isinstance(val, dict):
        items = sorted(val.items(), key=lambda kv: cbor_enc(kv[0]))
        return b"".join([cbor_hdr(5, len(items))] + [cbor_enc(k) + cbor_enc(v) for k, v in items])
    raise TypeError(f"unsupported CBOR type: {type(val)}")


class PasskeyDevice:
    def __init__(self, workdir: str, prefix: str) -> None:
        self.key_path = os.path.join(workdir, f"{prefix}_p256.pem")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.key_path], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        spki = subprocess.check_output(["openssl", "ec", "-in", self.key_path, "-pubout", "-outform", "DER"], stderr=subprocess.DEVNULL)
        if len(spki) < 65 or spki[-65] != 0x04:
            raise RuntimeError("unexpected P-256 SPKI DER layout")
        self.x = spki[-64:-32]
        self.y = spki[-32:]
        self.cred_id = prefix.encode("ascii") + b"-" + os.urandom(8)
        self.user_handle = b""

    def attest(self, rp_id: str, origin: str, challenge: str, user_handle_b64: str) -> dict[str, object]:
        if user_handle_b64:
            pad = "=" * ((4 - len(user_handle_b64) % 4) % 4)
            self.user_handle = base64.urlsafe_b64decode(user_handle_b64 + pad)
        cose = cbor_enc({1: 2, 3: -7, -1: 1, -2: self.x, -3: self.y})
        ad = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([0x5D]) + struct.pack(">I", 0) + (b"\x00" * 16) + struct.pack(">H", len(self.cred_id)) + self.cred_id + cose
        att_obj = cbor_enc({"fmt": "none", "attStmt": {}, "authData": ad})
        cd = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": origin}).encode("utf-8")
        cid = b64u(self.cred_id)
        return {"id": cid, "rawId": cid, "type": "public-key", "transports": ["internal"], "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(att_obj)}}

    def assertion(self, rp_id: str, origin: str, challenge: str, uv: bool, count: int) -> dict[str, object]:
        flags = 0x01 | (0x04 if uv else 0x00)
        ad = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + struct.pack(">I", count)
        cd = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}).encode("utf-8")
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.key_path], input=ad + hashlib.sha256(cd).digest(), capture_output=True, check=True).stdout
        cid = b64u(self.cred_id)
        resp: dict[str, str] = {"clientDataJSON": b64u(cd), "authenticatorData": b64u(ad), "signature": b64u(sig)}
        if self.user_handle:
            resp["userHandle"] = b64u(self.user_handle)
        return {"id": cid, "rawId": cid, "type": "public-key", "response": resp}


def cookie_hdr(cj: http.cookiejar.CookieJar, needle: str) -> dict[str, str]:
    val = next((c.value for c in cj if needle in c.name.lower()), "")
    return {"X-CSRF-Token": val} if val else {}


def assert_passwordless_replay_guards(
    base_url: str,
    begin_path: str,
    finish_path: str,
    rp_id: str,
    dev: PasskeyDevice,
    insecure: bool,
) -> tuple[bool, urllib.request.OpenerDirector, str]:
    op_uv, cj_uv = build_opener(insecure)
    del cj_uv
    d_nouv = parse_json_dict(http_req(op_uv, "POST", f"{base_url}{begin_path}", {}).body)
    ch1 = str((d_nouv.get("publicKey") or {}).get("challenge") or "") if isinstance(d_nouv.get("publicKey"), dict) else ""
    r_nouv = http_req(op_uv, "POST", f"{base_url}{finish_path}", {"challengeId": d_nouv.get("challengeId"), "credential": dev.assertion(rp_id, base_url, ch1, False, 1)})

    d_uv = parse_json_dict(http_req(op_uv, "POST", f"{base_url}{begin_path}", {}).body)
    ch2 = str((d_uv.get("publicKey") or {}).get("challenge") or "") if isinstance(d_uv.get("publicKey"), dict) else ""
    r_uv = http_req(op_uv, "POST", f"{base_url}{finish_path}", {"challengeId": d_uv.get("challengeId"), "credential": dev.assertion(rp_id, base_url, ch2, True, 2)})

    op_rb, cj_rb = build_opener(insecure)
    del cj_rb
    d_rb = parse_json_dict(http_req(op_rb, "POST", f"{base_url}{begin_path}", {}).body)
    ch3 = str((d_rb.get("publicKey") or {}).get("challenge") or "") if isinstance(d_rb.get("publicKey"), dict) else ""
    r_rb = http_req(op_rb, "POST", f"{base_url}{finish_path}", {"challengeId": d_rb.get("challengeId"), "credential": dev.assertion(rp_id, base_url, ch3, True, 1)})
    detail = f"nouv={r_nouv.status} uv={r_uv.status} rb={r_rb.status}"
    return all([r_nouv.status == 401, r_uv.status == 200, r_rb.status == 401]), op_uv, detail


def verify_webmail_passkey(mail_url: str, email: str, password: str, workdir: str, insecure: bool) -> int:
    anon_op, cj_a = build_opener(insecure)
    del cj_a
    r_unauth = http_req(anon_op, "GET", f"{mail_url}/api/v1/account/webauthn")
    op, cj = build_opener(insecure)
    r_l = http_req(op, "POST", f"{mail_url}/api/v1/auth/login", {"email": email, "password": password})
    hdrs = cookie_hdr(cj, "csrf")
    r_bad = http_req(op, "POST", f"{mail_url}/api/v1/account/webauthn/register/begin", {"password": "Wrong!"}, hdrs)
    r_beg = http_req(op, "POST", f"{mail_url}/api/v1/account/webauthn/register/begin", {"password": password}, hdrs)
    beg = parse_json_dict(r_beg.body)
    pk = beg.get("publicKey") if isinstance(beg.get("publicKey"), dict) else {}
    rp_map = pk.get("rp") if isinstance(pk.get("rp"), dict) else {}
    usr_map = pk.get("user") if isinstance(pk.get("user"), dict) else {}
    rp_id = str(rp_map.get("id") or "")
    dev = PasskeyDevice(workdir, "wm")
    att = dev.attest(rp_id, mail_url, str(pk.get("challenge") or ""), str(usr_map.get("id") or ""))
    r_fin = http_req(op, "POST", f"{mail_url}/api/v1/account/webauthn/register/finish", {"challengeId": beg.get("challengeId"), "name": "WM Key", "credential": att}, hdrs)
    cred_obj = parse_json_dict(r_fin.body).get("credential")
    cred_id = int(cred_obj.get("id") or 0) if isinstance(cred_obj, dict) else 0
    record("WebAuthn_Webmail_register", all([r_unauth.status == 401, r_l.status == 200, r_bad.status == 401, r_fin.status == 200, cred_id > 0]), f"rpId={rp_id} cred={cred_id}")

    ok_pwless, op_uv, detail = assert_passwordless_replay_guards(mail_url, "/api/v1/auth/webauthn/login/begin", "/api/v1/auth/webauthn/login/finish", rp_id, dev, insecure)
    del op_uv
    record("WebAuthn_Webmail_passwordless_UV_and_rollback", ok_pwless, detail)
    return cred_id


def check_admin_rp_metadata(op: urllib.request.OpenerDirector, admin_url: str, hdrs: dict[str, str], cred_id: int, rp_id: str) -> tuple[bool, str]:
    payload = parse_json_dict(http_req(op, "GET", f"{admin_url}/admin/webauthn/credentials", headers=hdrs).body)
    creds = payload.get("credentials")
    rows = creds if isinstance(creds, list) else []
    cur_rp = str(payload.get("currentRpId") or "")
    has_adm = any(isinstance(c, dict) and c.get("id") == cred_id and c.get("matchesCurrentRp") is True for c in rows)
    return cur_rp == rp_id and has_adm, cur_rp


def verify_admin_2fa_and_cleanup(
    admin_url: str,
    op: urllib.request.OpenerDirector,
    hdrs: dict[str, str],
    email: str,
    password: str,
    rp_id: str,
    cred_id: int,
    dev: PasskeyDevice,
    insecure: bool,
) -> None:
    ok_pwless, op2, detail = assert_passwordless_replay_guards(admin_url, "/admin/webauthn/login/begin", "/admin/webauthn/login/finish", rp_id, dev, insecure)
    r_who = http_req(op2, "GET", f"{admin_url}/admin/whoami")

    op3, cj3 = build_opener(insecure)
    r_l3 = http_req(op3, "POST", f"{admin_url}/admin/login", {"login": email, "password": password})
    h3 = cookie_hdr(cj3, "csrf")
    d2 = parse_json_dict(http_req(op3, "POST", f"{admin_url}/admin/webauthn/2fa/begin", {}, h3).body)
    ch2 = str((d2.get("publicKey") or {}).get("challenge") or "") if isinstance(d2.get("publicKey"), dict) else ""
    r_2fin = http_req(op3, "POST", f"{admin_url}/admin/webauthn/2fa/finish", {"challengeId": d2.get("challengeId"), "credential": dev.assertion(rp_id, admin_url, ch2, False, 3)}, h3)

    r_reg = http_req(op, "POST", f"{admin_url}/admin/webauthn/recovery-codes", {"password": password}, hdrs)
    r_ren = http_req(op, "PATCH", f"{admin_url}/admin/webauthn/credentials/{cred_id}", {"name": "Admin Renamed"}, hdrs)
    r_del_bad = http_req(op, "DELETE", f"{admin_url}/admin/webauthn/credentials/{cred_id}", {"password": "Wrong!"}, hdrs)
    r_del_ok = http_req(op, "DELETE", f"{admin_url}/admin/webauthn/credentials/{cred_id}", {"password": password}, hdrs)
    ok_flows = all([
        ok_pwless,
        r_who.status == 200,
        bool(parse_json_dict(r_l3.body).get("secondFactorRequired")),
        r_2fin.status == 200,
        r_reg.status == 200,
        r_ren.status == 200,
        r_del_bad.status == 401,
        r_del_ok.status == 200,
    ])
    record("WebAuthn_Admin_login_2FA_recovery_and_delete", ok_flows, f"{detail} 2fa={r_2fin.status} del={r_del_bad.status}/{r_del_ok.status}")


def as_dict(val: object) -> dict[str, object]:
    return val if isinstance(val, dict) else {}


def verify_admin_passkey(admin_url: str, email: str, password: str, workdir: str, insecure: bool) -> int:
    op, cj = build_opener(insecure)
    r_l = http_req(op, "POST", f"{admin_url}/admin/login", {"login": email, "password": password})
    hdrs = cookie_hdr(cj, "csrf")
    r_ui = http_req(op, "GET", f"{admin_url}/admin/ui/change-password")
    r_nocsrf = http_req(op, "POST", f"{admin_url}/admin/webauthn/register/begin", {"password": password})
    r_badpw = http_req(op, "POST", f"{admin_url}/admin/webauthn/register/begin", {"password": "Wrong!"}, hdrs)
    r_beg = http_req(op, "POST", f"{admin_url}/admin/webauthn/register/begin", {"password": password}, hdrs)
    beg = parse_json_dict(r_beg.body)
    pk = as_dict(beg.get("publicKey"))
    rp_id = str(as_dict(pk.get("rp")).get("id") or "")
    host = urllib.parse.urlparse(admin_url).hostname or ""
    rp_ok = bool(rp_id) and any([host == rp_id, host.endswith("." + rp_id)])

    dev = PasskeyDevice(workdir, "adm")
    att = dev.attest(rp_id, admin_url, str(pk.get("challenge") or ""), str(as_dict(pk.get("user")).get("id") or ""))
    r_fin = http_req(op, "POST", f"{admin_url}/admin/webauthn/register/finish", {"challengeId": beg.get("challengeId"), "name": "Admin E2E Key", "credential": att}, hdrs)
    cred_id = int(as_dict(parse_json_dict(r_fin.body).get("credential")).get("id") or 0)
    rp_meta_ok, cur_rp = check_admin_rp_metadata(op, admin_url, hdrs, cred_id, rp_id)
    record("WebAuthn_Admin_self_enroll_and_RP_metadata", all([r_l.status == 200, b"data-webauthn-account" in r_ui.body, r_nocsrf.status == 403, r_badpw.status == 401, rp_ok, r_fin.status == 200, rp_meta_ok]), f"rp={rp_id} curRp={cur_rp} beg={r_beg.status}")

    if cred_id > 0:
        verify_admin_2fa_and_cleanup(admin_url, op, hdrs, email, password, rp_id, cred_id, dev, insecure)
    return cred_id


def parse_cli() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="hermEX WebAuthn multi-RP Passkey live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def create_temp_user(sys_op: urllib.request.OpenerDirector, admin_url: str, sys_h: dict[str, str], email: str, password: str, is_system: bool) -> bool:
    r_cu = http_req(sys_op, "POST", f"{admin_url}/admin/users", {"email": email, "password": password, "displayname": "E2E Passkey"}, sys_h)
    created = r_cu.status in (200, 201)
    if created and is_system:
        http_req(sys_op, "POST", f"{admin_url}/admin/users/{email}/roles", {"role": "system"}, sys_h)
    return created


def resolve_first_domain(sys_op: urllib.request.OpenerDirector, admin_url: str, sys_h: dict[str, str]) -> str:
    doms = parse_json(http_req(sys_op, "GET", f"{admin_url}/admin/domains", headers=sys_h).body, [])
    first = doms[0] if isinstance(doms, list) and doms and isinstance(doms[0], dict) else {}
    return str(first.get("Name") or "")


def verify_admin_2fa_clear(sys_op: urllib.request.OpenerDirector, admin_url: str, sys_h: dict[str, str], email: str, wm_id: int, adm_id: int) -> None:
    r_view = http_req(sys_op, "GET", f"{admin_url}/admin/users/{email}/webauthn", headers=sys_h)
    r_clr = http_req(sys_op, "DELETE", f"{admin_url}/admin/users/{email}/2fa", headers=sys_h)
    r_after = http_req(sys_op, "GET", f"{admin_url}/admin/users/{email}/webauthn", headers=sys_h)
    after_creds = parse_json_dict(r_after.body).get("credentials")
    cleared_ok = isinstance(after_creds, list) and len(after_creds) == 0
    record("WebAuthn_admin_recovery_inspect_and_clear_2fa", all([wm_id > 0, adm_id > 0, r_view.status == 200, r_clr.status in (200, 204), cleared_ok]), f"view={r_view.status} clr={r_clr.status} after={r_after.status}")


def main() -> int:
    args = parse_cli()
    admin_url = args.admin_url.rstrip("/")
    mail_url = args.base_url.rstrip("/")
    sys_op, sys_cj = build_opener(args.insecure)
    http_req(sys_op, "POST", f"{admin_url}/admin/login", {"login": args.admin_user, "password": args.admin_password})
    sys_h = cookie_hdr(sys_cj, "csrf")
    dom = resolve_first_domain(sys_op, admin_url, sys_h)

    tag = uuid.uuid4().hex[:6]
    tmp_wm = f"e2ewm-{tag}@{dom}"
    tmp_adm = f"e2eadm-{tag}@{dom}"
    tmp_pw = "TempWebAuthn!2345"
    wm_created = False
    adm_created = False
    try:
        wm_created = create_temp_user(sys_op, admin_url, sys_h, tmp_wm, tmp_pw, False)
        adm_created = create_temp_user(sys_op, admin_url, sys_h, tmp_adm, tmp_pw, True)
        with tempfile.TemporaryDirectory() as td:
            wm_id = verify_webmail_passkey(mail_url, tmp_wm, tmp_pw, td, args.insecure)
            adm_id = verify_admin_passkey(admin_url, tmp_adm, tmp_pw, td, args.insecure)
            verify_admin_2fa_clear(sys_op, admin_url, sys_h, tmp_wm, wm_id, adm_id)
    finally:
        if wm_created:
            http_req(sys_op, "DELETE", f"{admin_url}/admin/users/{tmp_wm}?deleteFiles=true", headers=sys_h)
        if adm_created:
            http_req(sys_op, "DELETE", f"{admin_url}/admin/users/{tmp_adm}?deleteFiles=true", headers=sys_h)

    failed = sum(1 for item in RESULTS if not item[1])
    print(f"\nSUMMARY: {len(RESULTS) - failed}/{len(RESULTS)} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
