#!/usr/bin/env python3
"""Comprehensive live OAuth2 / OIDC / XOAUTH2 / OAUTHBEARER E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import http.cookiejar
import json
import secrets
import socket
import ssl
import sys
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


@dataclass(frozen=True)
class OAuthE2EConfig:
    host: str
    base_url: str
    admin_url: str
    user: str
    password: str
    admin_user: str
    admin_password: str
    port_imaps: int
    port_pop3s: int
    port_submission: int
    sni: str
    insecure: bool


@dataclass
class TempAdminState:
    provider_id: int = 0
    created_binding_id: int = 0
    orig_binding: dict[str, object] | None = None
    active_binding_id: int = 0
    client_db_id: int = 0
    client_id: str = ""
    redirect_uri: str = "http://localhost:18492/cb"


def record(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    RESULTS.append((name, ok, detail))
    print(f"[{status}] {name}" + (f" -> {detail}" if detail else ""))


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def make_ssl_context(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_openers(insecure: bool) -> tuple[
    urllib.request.OpenerDirector,
    urllib.request.OpenerDirector,
    http.cookiejar.CookieJar,
]:
    ctx = make_ssl_context(insecure)
    cj = http.cookiejar.CookieJar()
    std_opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    )
    noredir_opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
        NoRedirectHandler(),
    )
    return std_opener, noredir_opener, cj


def http_call(
    opener: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> HTTPResp:
    req = urllib.request.Request(url, data=body, method=method)
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return HTTPResp(
                status=resp.status,
                headers={k.lower(): v for k, v in resp.headers.items()},
                body=resp.read(),
            )
    except urllib.error.HTTPError as err:
        return HTTPResp(
            status=err.code,
            headers={k.lower(): v for k, v in err.headers.items()},
            body=err.read(),
        )


def json_call(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "GET",
    payload: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], object]:
    merged = dict(headers or {})
    body: bytes | None = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        merged.setdefault("Content-Type", "application/json")
    resp = http_call(opener, base_url.rstrip("/") + path, method=method, body=body, headers=merged)
    parsed: object = None
    text = resp.body.decode("utf-8", errors="replace").strip()
    if text.startswith("{") or text.startswith("["):
        parsed = json.loads(text)
    return resp.status, resp.headers, parsed


def b64url_no_pad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def encode_oauthbearer(user: str, host: str, port: int, token: str) -> str:
    raw = f"n,a={user},\x01host={host}\x01port={port}\x01auth=Bearer {token}\x01\x01"
    return base64.b64encode(raw.encode("utf-8")).decode("ascii")


def encode_xoauth2(user: str, token: str) -> str:
    raw = f"user={user}\x01auth=Bearer {token}\x01\x01"
    return base64.b64encode(raw.encode("utf-8")).decode("ascii")


class LineSocket:
    def __init__(
        self,
        host: str,
        port: int,
        implicit_tls: bool,
        sni: str,
        insecure: bool,
    ) -> None:
        self.host = host
        self.port = port
        self.sni = sni or host
        self.insecure = insecure
        self.buf = b""
        raw_sock: socket.socket = socket.create_connection((host, port), timeout=15)
        if implicit_tls:
            ctx = make_ssl_context(insecure)
            self.sock: socket.socket | ssl.SSLSocket = ctx.wrap_socket(raw_sock, server_hostname=self.sni)
        else:
            self.sock = raw_sock

    def upgrade_tls(self) -> None:
        ctx = make_ssl_context(self.insecure)
        self.sock = ctx.wrap_socket(self.sock, server_hostname=self.sni)
        self.buf = b""

    def send_line(self, line: str) -> None:
        self.sock.sendall((line + "\r\n").encode("utf-8"))

    def read_line(self) -> str:
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("connection closed")
            self.buf += chunk
        idx = self.buf.index(b"\r\n")
        raw = self.buf[:idx]
        self.buf = self.buf[idx + 2 :]
        return raw.decode("utf-8", errors="replace")

    def close(self) -> None:
        self.sock.close()


def imap_read_tagged(conn: LineSocket, tag: str, cancel_cont: bool = False) -> tuple[str, list[str]]:
    lines: list[str] = []
    prefix = f"{tag} "
    while True:
        line = conn.read_line()
        lines.append(line)
        if line.startswith("+ "):
            if cancel_cont:
                conn.send_line("*")
            continue
        if line.startswith(prefix):
            rest = line[len(prefix) :]
            status = rest.split(" ", 1)[0].upper()
            return status, lines


def smtp_read_reply(conn: LineSocket) -> tuple[int, list[str]]:
    lines: list[str] = []
    while True:
        line = conn.read_line()
        lines.append(line)
        if len(line) >= 4 and line[3] == "-":
            continue
        code = int(line[:3]) if len(line) >= 3 and line[:3].isdigit() else 0
        return code, lines


def test_discovery(opener: urllib.request.OpenerDirector, base_url: str) -> None:
    st1, _, d1 = json_call(opener, base_url, "/.well-known/oauth-authorization-server")
    ok1 = (
        st1 == 200
        and isinstance(d1, dict)
        and bool(d1.get("issuer"))
        and bool(d1.get("authorization_endpoint"))
        and bool(d1.get("token_endpoint"))
        and "S256" in (d1.get("code_challenge_methods_supported") or [])
    )
    record("OAuth_discovery_rfc8414", ok1, f"status={st1}")

    st2, _, d2 = json_call(opener, base_url, "/.well-known/openid-configuration")
    ok2 = st2 == 200 and isinstance(d2, dict) and bool(d2.get("userinfo_endpoint"))
    record("OIDC_discovery_configuration", ok2, f"status={st2}")

    st3, _, d3 = json_call(opener, base_url, "/.well-known/jwks.json")
    keys = d3.get("keys") if isinstance(d3, dict) else []
    ok3 = (
        st3 == 200
        and isinstance(keys, list)
        and len(keys) > 0
        and keys[0].get("kty") == "RSA"
        and keys[0].get("alg") == "RS256"
    )
    record("JWKS_endpoint_rsa256", ok3, f"status={st3} keys={len(keys or [])}")


def admin_login(
    opener: urllib.request.OpenerDirector,
    cj: http.cookiejar.CookieJar,
    admin_url: str,
    admin_user: str,
    admin_password: str,
) -> dict[str, str] | None:
    st, _, data = json_call(
        opener,
        admin_url,
        "/admin/login",
        method="POST",
        payload={"login": admin_user, "password": admin_password},
    )
    ok = st == 200
    record("Admin_login", ok, f"status={st}")
    if not ok:
        return None
    hdrs: dict[str, str] = {}
    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    if isinstance(data, dict) and data.get("token"):
        hdrs["Authorization"] = f"Bearer {data['token']}"
    return hdrs


def find_domain_id(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    hdrs: dict[str, str],
    domain_name: str,
) -> int:
    st, _, data = json_call(opener, admin_url, "/admin/domains", headers=hdrs)
    if st != 200 or not isinstance(data, list):
        return 0
    for item in data:
        if isinstance(item, dict) and str(item.get("Name", "")).lower() == domain_name.lower():
            return int(item.get("ID") or 0)
    return 0


def setup_temp_oauth_objects(
    opener: urllib.request.OpenerDirector,
    cfg: OAuthE2EConfig,
    admin_hdrs: dict[str, str],
) -> TempAdminState | None:
    state = TempAdminState()
    domain_name = cfg.user.rsplit("@", 1)[-1]
    domain_id = find_domain_id(opener, cfg.admin_url, admin_hdrs, domain_name)
    record("Admin_resolve_domain", domain_id > 0, f"domain={domain_name} id={domain_id}")
    if domain_id <= 0:
        return None

    st_b, _, b_list = json_call(opener, cfg.admin_url, "/admin/oauth/bindings", headers=admin_hdrs)
    if st_b == 200 and isinstance(b_list, list):
        for item in b_list:
            if isinstance(item, dict) and int(item.get("domain_id") or 0) == domain_id:
                state.orig_binding = dict(item)
                break

    prov_name = f"E2E Builtin {uuid.uuid4().hex[:6]}"
    st_p, _, p_res = json_call(
        opener,
        cfg.admin_url,
        "/admin/oauth/providers",
        method="POST",
        payload={
            "name": prov_name,
            "provider_type": "builtin",
            "issuer": cfg.base_url.rstrip("/"),
            "enabled": True,
        },
        headers=admin_hdrs,
    )
    state.provider_id = int(p_res.get("id") or 0) if isinstance(p_res, dict) else 0
    record("Admin_create_oauth_provider", st_p == 201 and state.provider_id > 0, f"status={st_p} id={state.provider_id}")
    if state.provider_id <= 0:
        return state

    if not bind_domain_for_test(opener, cfg, admin_hdrs, domain_id, state):
        return state

    state.client_id = f"e2e-oauth-{uuid.uuid4().hex[:8]}"
    st_c, _, c_res = json_call(
        opener,
        cfg.admin_url,
        "/admin/oauth/clients",
        method="POST",
        payload={
            "client_id": state.client_id,
            "name": "hermEX E2E Client",
            "redirect_uris": state.redirect_uri,
            "scopes": "openid email profile offline_access mail imap pop3 smtp sieve dav jmap ews eas mapi",
            "is_public": True,
            "enabled": True,
        },
        headers=admin_hdrs,
    )
    state.client_db_id = int(c_res.get("id") or 0) if isinstance(c_res, dict) else 0
    record("Admin_create_oauth_client", st_c == 201 and state.client_db_id > 0, f"status={st_c} id={state.client_db_id}")
    return state


def bind_domain_for_test(
    opener: urllib.request.OpenerDirector,
    cfg: OAuthE2EConfig,
    admin_hdrs: dict[str, str],
    domain_id: int,
    state: TempAdminState,
) -> bool:
    if state.orig_binding is None:
        st_bind, _, bind_res = json_call(
            opener,
            cfg.admin_url,
            "/admin/oauth/bindings",
            method="POST",
            payload={
                "domain_id": domain_id,
                "provider_id": state.provider_id,
                "use_builtin": True,
                "require_oauth": False,
                "enabled": True,
            },
            headers=admin_hdrs,
        )
        bid = int(bind_res.get("id") or 0) if isinstance(bind_res, dict) else 0
        state.created_binding_id = bid
        state.active_binding_id = bid
        ok = st_bind == 201 and bid > 0
        record("Admin_create_oauth_binding", ok, f"status={st_bind} id={bid}")
        return ok

    orig_id = int(state.orig_binding.get("id") or 0)
    st_upd, _, _ = json_call(
        opener,
        cfg.admin_url,
        f"/admin/oauth/bindings/{orig_id}",
        method="PUT",
        payload={
            "provider_id": state.provider_id,
            "use_builtin": True,
            "require_oauth": False,
            "enabled": True,
        },
        headers=admin_hdrs,
    )
    state.active_binding_id = orig_id
    ok = st_upd == 204
    record("Admin_update_oauth_binding", ok, f"status={st_upd} id={orig_id}")
    return ok


def obtain_pkce_tokens(
    std_opener: urllib.request.OpenerDirector,
    noredir_opener: urllib.request.OpenerDirector,
    cfg: OAuthE2EConfig,
    state: TempAdminState,
) -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = b64url_no_pad(hashlib.sha256(verifier.encode("ascii")).digest())
    auth_state = secrets.token_urlsafe(16)
    auth_params = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": state.client_id,
            "redirect_uri": state.redirect_uri,
            "scope": "openid email profile offline_access mail imap pop3 smtp sieve dav jmap ews eas mapi",
            "state": auth_state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    auth_resp = http_call(noredir_opener, cfg.base_url.rstrip("/") + "/oauth2/authorize?" + auth_params)
    loc = auth_resp.headers.get("location", "")
    record(
        "OAuth_authorize_redirects_consent",
        auth_resp.status == 302 and "/oauth/consent" in loc,
        f"status={auth_resp.status} loc={loc}",
    )

    st_login, _, _ = json_call(
        std_opener,
        cfg.base_url,
        "/api/v1/auth/login",
        method="POST",
        payload={"email": cfg.user, "password": cfg.password},
    )
    record("Webmail_login_for_consent", st_login == 200, f"status={st_login}")
    if st_login != 200:
        return "", ""

    consent_query = urllib.parse.urlparse(loc).query or auth_params
    st_ci, _, ci_data = json_call(
        std_opener,
        cfg.base_url,
        "/api/v1/oauth/consent?query=" + urllib.parse.quote(consent_query, safe=""),
    )
    ok_ci = st_ci == 200 and isinstance(ci_data, dict) and ci_data.get("client_id") == state.client_id
    record("OAuth_consent_info", ok_ci, f"status={st_ci}")

    st_cs, _, cs_data = json_call(
        std_opener,
        cfg.base_url,
        "/api/v1/oauth/consent",
        method="POST",
        payload={"query": consent_query, "decision": "approve"},
    )
    redir_url = str(cs_data.get("redirect_url") or "") if isinstance(cs_data, dict) else ""
    parsed_cb = urllib.parse.parse_qs(urllib.parse.urlparse(redir_url).query)
    code = (parsed_cb.get("code") or [""])[0]
    got_state = (parsed_cb.get("state") or [""])[0]
    ok_cs = st_cs == 200 and bool(code) and got_state == auth_state
    record("OAuth_consent_approve_code", ok_cs, f"status={st_cs} has_code={bool(code)}")
    if not code:
        return "", ""

    return exchange_and_refresh_tokens(std_opener, cfg, state, code, verifier)


def exchange_and_refresh_tokens(
    std_opener: urllib.request.OpenerDirector,
    cfg: OAuthE2EConfig,
    state: TempAdminState,
    code: str,
    verifier: str,
) -> tuple[str, str]:
    tok_form = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": state.redirect_uri,
            "client_id": state.client_id,
            "code_verifier": verifier,
        }
    ).encode("utf-8")
    tok_resp = http_call(
        std_opener,
        cfg.base_url.rstrip("/") + "/oauth2/token",
        method="POST",
        body=tok_form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    tok_json = json.loads(tok_resp.body) if tok_resp.status == 200 else {}
    access_tok = str(tok_json.get("access_token") or "")
    refresh_tok = str(tok_json.get("refresh_token") or "")
    ok_tok = (
        tok_resp.status == 200
        and bool(access_tok)
        and bool(refresh_tok)
        and tok_json.get("token_type") == "Bearer"
    )
    record("OAuth_token_authorization_code", ok_tok, f"status={tok_resp.status}")
    if not ok_tok:
        return "", ""

    st_ui, _, ui_data = json_call(
        std_opener,
        cfg.base_url,
        "/oauth2/userinfo",
        headers={"Authorization": f"Bearer {access_tok}"},
    )
    ok_ui = st_ui == 200 and isinstance(ui_data, dict) and ui_data.get("email") == cfg.user
    record("OAuth_userinfo", ok_ui, f"status={st_ui}")

    st_gr, _, gr_data = json_call(std_opener, cfg.base_url, "/api/v1/account/oauth-grants")
    grants = gr_data.get("grants") if isinstance(gr_data, dict) else []
    has_grant = isinstance(grants, list) and any(
        isinstance(g, dict) and g.get("client_id") == state.client_id for g in grants
    )
    record("Webmail_list_oauth_grants", st_gr == 200 and has_grant, f"status={st_gr}")

    ref_form = urllib.parse.urlencode(
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_tok,
            "client_id": state.client_id,
        }
    ).encode("utf-8")
    ref_resp = http_call(
        std_opener,
        cfg.base_url.rstrip("/") + "/oauth2/token",
        method="POST",
        body=ref_form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    ref_json = json.loads(ref_resp.body) if ref_resp.status == 200 else {}
    new_access = str(ref_json.get("access_token") or "")
    new_refresh = str(ref_json.get("refresh_token") or "")
    ok_ref = ref_resp.status == 200 and bool(new_access) and bool(new_refresh)
    record("OAuth_token_refresh_rotation", ok_ref, f"status={ref_resp.status}")
    return (new_access or access_tok), (new_refresh or refresh_tok)


def test_imap_sasl(cfg: OAuthE2EConfig, token: str) -> None:
    conn = LineSocket(cfg.host, cfg.port_imaps, True, cfg.sni, cfg.insecure)
    try:
        conn.read_line()
        conn.send_line("A1 CAPABILITY")
        st_cap, cap_lines = imap_read_tagged(conn, "A1")
        joined = " ".join(cap_lines)
        record(
            "IMAPS_capability_oauth_mechs",
            st_cap == "OK" and "AUTH=OAUTHBEARER" in joined and "AUTH=XOAUTH2" in joined,
            f"status={st_cap}",
        )
        b64_ob = encode_oauthbearer(cfg.user, cfg.sni, cfg.port_imaps, token)
        conn.send_line(f"A2 AUTHENTICATE OAUTHBEARER {b64_ob}")
        st_ob, ob_lines = imap_read_tagged(conn, "A2", cancel_cont=True)
        record("IMAPS_AUTH_OAUTHBEARER", st_ob == "OK", ob_lines[-1] if ob_lines else "")
        conn.send_line("A3 NOOP")
        st_noop, _ = imap_read_tagged(conn, "A3")
        record("IMAPS_OAUTHBEARER_NOOP", st_noop == "OK", f"status={st_noop}")
        conn.send_line("A4 LOGOUT")
        imap_read_tagged(conn, "A4")
    finally:
        conn.close()

    conn2 = LineSocket(cfg.host, cfg.port_imaps, True, cfg.sni, cfg.insecure)
    try:
        conn2.read_line()
        b64_xo = encode_xoauth2(cfg.user, token)
        conn2.send_line(f"B1 AUTHENTICATE XOAUTH2 {b64_xo}")
        st_xo, xo_lines = imap_read_tagged(conn2, "B1", cancel_cont=True)
        record("IMAPS_AUTH_XOAUTH2", st_xo == "OK", xo_lines[-1] if xo_lines else "")
        conn2.send_line("B2 LOGOUT")
        imap_read_tagged(conn2, "B2")
    finally:
        conn2.close()


def pop3_read_capa(conn: LineSocket) -> list[str]:
    conn.send_line("CAPA")
    first = conn.read_line()
    lines: list[str] = []
    if not first.startswith("+OK"):
        return lines
    while True:
        line = conn.read_line()
        if line == ".":
            return lines
        lines.append(line)


def test_pop3_sasl(cfg: OAuthE2EConfig, token: str) -> None:
    conn = LineSocket(cfg.host, cfg.port_pop3s, True, cfg.sni, cfg.insecure)
    try:
        conn.read_line()
        capa = " ".join(pop3_read_capa(conn))
        record(
            "POP3S_capa_oauth_mechs",
            "OAUTHBEARER" in capa and "XOAUTH2" in capa,
            f"has_sasl={('OAUTHBEARER' in capa and 'XOAUTH2' in capa)}",
        )
        b64_ob = encode_oauthbearer(cfg.user, cfg.sni, cfg.port_pop3s, token)
        conn.send_line(f"AUTH OAUTHBEARER {b64_ob}")
        resp_ob = conn.read_line()
        if resp_ob.startswith("+ "):
            conn.send_line("")
            resp_ob = conn.read_line()
        record("POP3S_AUTH_OAUTHBEARER", resp_ob.startswith("+OK"), resp_ob)
        conn.send_line("STAT")
        st_line = conn.read_line()
        record("POP3S_OAUTHBEARER_STAT", st_line.startswith("+OK"), st_line)
        conn.send_line("QUIT")
        conn.read_line()
    finally:
        conn.close()

    conn2 = LineSocket(cfg.host, cfg.port_pop3s, True, cfg.sni, cfg.insecure)
    try:
        conn2.read_line()
        b64_xo = encode_xoauth2(cfg.user, token)
        conn2.send_line(f"AUTH XOAUTH2 {b64_xo}")
        resp_xo = conn2.read_line()
        if resp_xo.startswith("+ "):
            conn2.send_line("")
            resp_xo = conn2.read_line()
        record("POP3S_AUTH_XOAUTH2", resp_xo.startswith("+OK"), resp_xo)
        conn2.send_line("QUIT")
        conn2.read_line()
    finally:
        conn2.close()


def smtp_connect_starttls(cfg: OAuthE2EConfig) -> tuple[LineSocket, list[str]]:
    conn = LineSocket(cfg.host, cfg.port_submission, False, cfg.sni, cfg.insecure)
    smtp_read_reply(conn)
    conn.send_line("EHLO oauth-e2e.local")
    smtp_read_reply(conn)
    conn.send_line("STARTTLS")
    code_tls, _ = smtp_read_reply(conn)
    if code_tls != 220:
        raise RuntimeError(f"STARTTLS failed: {code_tls}")
    conn.upgrade_tls()
    conn.send_line("EHLO oauth-e2e.local")
    _, ehlo_lines = smtp_read_reply(conn)
    return conn, ehlo_lines


def test_smtp_sasl(cfg: OAuthE2EConfig, token: str) -> None:
    conn, ehlo_lines = smtp_connect_starttls(cfg)
    try:
        ehlo_text = " ".join(ehlo_lines)
        record(
            "SMTP_587_ehlo_oauth_mechs",
            "OAUTHBEARER" in ehlo_text and "XOAUTH2" in ehlo_text,
            f"auth_ok={('OAUTHBEARER' in ehlo_text and 'XOAUTH2' in ehlo_text)}",
        )
        b64_ob = encode_oauthbearer(cfg.user, cfg.sni, cfg.port_submission, token)
        conn.send_line(f"AUTH OAUTHBEARER {b64_ob}")
        code_ob, lines_ob = smtp_read_reply(conn)
        if code_ob == 334:
            conn.send_line("")
            code_ob, lines_ob = smtp_read_reply(conn)
        record("SMTP_587_AUTH_OAUTHBEARER", code_ob == 235, lines_ob[0] if lines_ob else f"code={code_ob}")
        conn.send_line("QUIT")
        smtp_read_reply(conn)
    finally:
        conn.close()

    conn2, _ = smtp_connect_starttls(cfg)
    try:
        b64_xo = encode_xoauth2(cfg.user, token)
        conn2.send_line(f"AUTH XOAUTH2 {b64_xo}")
        code_xo, lines_xo = smtp_read_reply(conn2)
        if code_xo == 334:
            conn2.send_line("")
            code_xo, lines_xo = smtp_read_reply(conn2)
        record("SMTP_587_AUTH_XOAUTH2", code_xo == 235, lines_xo[0] if lines_xo else f"code={code_xo}")
        conn2.send_line("QUIT")
        smtp_read_reply(conn2)
    finally:
        conn2.close()


def test_http_bearer_protocols(
    opener: urllib.request.OpenerDirector,
    cfg: OAuthE2EConfig,
    token: str,
) -> None:
    base = cfg.base_url.rstrip("/")
    bearer = {"Authorization": f"Bearer {token}"}

    dav = http_call(opener, base + "/dav/", method="PROPFIND", headers={**bearer, "Depth": "0"})
    record(
        "DAV_Bearer_PROPFIND",
        dav.status == 207 and b"current-user-principal" in dav.body,
        f"status={dav.status}",
    )

    jmap = http_call(opener, base + "/jmap/session", method="GET", headers=bearer)
    jmap_data = json.loads(jmap.body) if jmap.status == 200 else {}
    record(
        "JMAP_Bearer_session",
        jmap.status == 200 and jmap_data.get("username") == cfg.user,
        f"status={jmap.status}",
    )

    ews_soap = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
        'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
        '<soap:Header><t:RequestServerVersion Version="Exchange2016"/></soap:Header>'
        "<soap:Body><m:GetFolder><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape>"
        '<m:FolderIds><t:DistinguishedFolderId Id="inbox"/></m:FolderIds>'
        "</m:GetFolder></soap:Body></soap:Envelope>"
    ).encode("utf-8")
    ews = http_call(
        opener,
        base + "/ews/exchange.asmx",
        method="POST",
        body=ews_soap,
        headers={**bearer, "Content-Type": "text/xml; charset=utf-8"},
    )
    record("EWS_Bearer_GetFolder", ews.status == 200 and b"NoError" in ews.body, f"status={ews.status}")

    eas = http_call(opener, base + "/Microsoft-Server-ActiveSync", method="OPTIONS", headers=bearer)
    cmds = eas.headers.get("ms-asprotocolcommands", "")
    record("EAS_Bearer_OPTIONS", eas.status == 200 and "FolderSync" in cmds, f"status={eas.status}")

    mapi = http_call(
        opener,
        base + "/mapi/nspi",
        method="POST",
        body=b"",
        headers={
            **bearer,
            "X-RequestType": "PING",
            "X-ClientInfo": str(uuid.uuid4()),
            "X-RequestId": f"{uuid.uuid4()}:1",
            "Content-Type": "application/mapi-http",
        },
    )
    record(
        "MAPIHTTP_Bearer_NSPI_PING",
        mapi.status == 200 and mapi.headers.get("x-responsecode") == "0",
        f"status={mapi.status} rc={mapi.headers.get('x-responsecode')}",
    )


def test_autoconfig(opener: urllib.request.OpenerDirector, cfg: OAuthE2EConfig) -> None:
    path = "/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=" + urllib.parse.quote(cfg.user)
    resp = http_call(opener, cfg.base_url.rstrip("/") + path)
    ok = resp.status == 200 and b"<authentication>OAuth2</authentication>" in resp.body
    record("Thunderbird_autoconfig_oauth2", ok, f"status={resp.status}")


def test_require_oauth_policy(
    std_opener: urllib.request.OpenerDirector,
    cfg: OAuthE2EConfig,
    admin_hdrs: dict[str, str],
    state: TempAdminState,
) -> None:
    if state.active_binding_id <= 0:
        return
    st_on, _, _ = json_call(
        std_opener,
        cfg.admin_url,
        f"/admin/oauth/bindings/{state.active_binding_id}",
        method="PUT",
        payload={
            "provider_id": state.provider_id,
            "use_builtin": True,
            "require_oauth": True,
            "enabled": True,
        },
        headers=admin_hdrs,
    )
    record("Admin_enable_require_oauth", st_on == 204, f"status={st_on}")
    try:
        conn = LineSocket(cfg.host, cfg.port_imaps, True, cfg.sni, cfg.insecure)
        try:
            conn.read_line()
            conn.send_line(f'C1 LOGIN "{cfg.user}" "{cfg.password}"')
            st_login, lines_login = imap_read_tagged(conn, "C1")
            record("IMAPS_require_oauth_blocks_password", st_login in ("NO", "BAD"), lines_login[-1] if lines_login else "")
        finally:
            conn.close()

        st_wm, _, _ = json_call(
            std_opener,
            cfg.base_url,
            "/api/v1/auth/login",
            method="POST",
            payload={"email": cfg.user, "password": cfg.password},
        )
        record("Webmail_remains_open_under_require_oauth", st_wm == 200, f"status={st_wm}")
    finally:
        json_call(
            std_opener,
            cfg.admin_url,
            f"/admin/oauth/bindings/{state.active_binding_id}",
            method="PUT",
            payload={
                "provider_id": state.provider_id,
                "use_builtin": True,
                "require_oauth": False,
                "enabled": True,
            },
            headers=admin_hdrs,
        )


def test_token_revocation(
    std_opener: urllib.request.OpenerDirector,
    cfg: OAuthE2EConfig,
    access_tok: str,
) -> None:
    form = urllib.parse.urlencode({"token": access_tok}).encode("utf-8")
    rev = http_call(
        std_opener,
        cfg.base_url.rstrip("/") + "/oauth2/revoke",
        method="POST",
        body=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    record("OAuth_revoke_endpoint", rev.status == 200, f"status={rev.status}")

    st_ui, _, _ = json_call(
        std_opener,
        cfg.base_url,
        "/oauth2/userinfo",
        headers={"Authorization": f"Bearer {access_tok}"},
    )
    record("OAuth_revoked_token_rejected_userinfo", st_ui == 401, f"status={st_ui}")

    conn = LineSocket(cfg.host, cfg.port_imaps, True, cfg.sni, cfg.insecure)
    try:
        conn.read_line()
        b64_ob = encode_oauthbearer(cfg.user, cfg.sni, cfg.port_imaps, access_tok)
        conn.send_line(f"R1 AUTHENTICATE OAUTHBEARER {b64_ob}")
        st_im, lines_im = imap_read_tagged(conn, "R1", cancel_cont=True)
        record("OAuth_revoked_token_rejected_imaps", st_im in ("NO", "BAD"), lines_im[-1] if lines_im else "")
    finally:
        conn.close()


def cleanup_temp_state(
    opener: urllib.request.OpenerDirector,
    cfg: OAuthE2EConfig,
    admin_hdrs: dict[str, str],
    state: TempAdminState,
) -> None:
    _, _, gr_data = json_call(opener, cfg.base_url, "/api/v1/account/oauth-grants")
    grants = gr_data.get("grants") if isinstance(gr_data, dict) else []
    if isinstance(grants, list) and state.client_id:
        for item in grants:
            if isinstance(item, dict) and item.get("client_id") == state.client_id:
                gid = int(item.get("id") or 0)
                if gid > 0:
                    json_call(opener, cfg.base_url, f"/api/v1/account/oauth-grants/{gid}", method="DELETE")

    if state.client_db_id > 0:
        st_dc, _, _ = json_call(opener, cfg.admin_url, f"/admin/oauth/clients/{state.client_db_id}", method="DELETE", headers=admin_hdrs)
        record("Cleanup_delete_oauth_client", st_dc in (200, 204, 404), f"status={st_dc}")

    if state.orig_binding is not None:
        orig_id = int(state.orig_binding.get("id") or 0)
        st_rb, _, _ = json_call(
            opener,
            cfg.admin_url,
            f"/admin/oauth/bindings/{orig_id}",
            method="PUT",
            payload={
                "provider_id": int(state.orig_binding.get("provider_id") or 0),
                "use_builtin": bool(state.orig_binding.get("use_builtin")),
                "require_oauth": bool(state.orig_binding.get("require_oauth")),
                "enabled": bool(state.orig_binding.get("enabled")),
            },
            headers=admin_hdrs,
        )
        record("Cleanup_restore_oauth_binding", st_rb == 204, f"status={st_rb}")
    elif state.created_binding_id > 0:
        st_db, _, _ = json_call(opener, cfg.admin_url, f"/admin/oauth/bindings/{state.created_binding_id}", method="DELETE", headers=admin_hdrs)
        record("Cleanup_delete_oauth_binding", st_db in (200, 204, 404), f"status={st_db}")

    if state.provider_id > 0:
        st_dp, _, _ = json_call(opener, cfg.admin_url, f"/admin/oauth/providers/{state.provider_id}", method="DELETE", headers=admin_hdrs)
        record("Cleanup_delete_oauth_provider", st_dp in (200, 204, 404), f"status={st_dp}")


def run_admin_dependent_flows(
    std_opener: urllib.request.OpenerDirector,
    noredir_opener: urllib.request.OpenerDirector,
    cj: http.cookiejar.CookieJar,
    cfg: OAuthE2EConfig,
) -> None:
    admin_hdrs = admin_login(std_opener, cj, cfg.admin_url, cfg.admin_user, cfg.admin_password)
    if admin_hdrs is None:
        return
    state = setup_temp_oauth_objects(std_opener, cfg, admin_hdrs)
    if state is None:
        return
    try:
        if state.provider_id > 0 and state.active_binding_id > 0 and state.client_db_id > 0:
            test_autoconfig(std_opener, cfg)
            access_tok, _ = obtain_pkce_tokens(std_opener, noredir_opener, cfg, state)
            if access_tok:
                test_imap_sasl(cfg, access_tok)
                test_pop3_sasl(cfg, access_tok)
                test_smtp_sasl(cfg, access_tok)
                test_http_bearer_protocols(std_opener, cfg, access_tok)
                test_require_oauth_policy(std_opener, cfg, admin_hdrs, state)
                test_token_revocation(std_opener, cfg, access_tok)
    finally:
        cleanup_temp_state(std_opener, cfg, admin_hdrs, state)


def run_suite(args: argparse.Namespace) -> int:
    cfg = OAuthE2EConfig(
        host=args.host,
        base_url=args.base_url,
        admin_url=args.admin_url,
        user=args.user,
        password=args.password,
        admin_user=args.admin_user,
        admin_password=args.admin_password,
        port_imaps=args.port_imaps,
        port_pop3s=args.port_pop3s,
        port_submission=args.port_submission,
        sni=args.tls_server_name or args.host,
        insecure=args.insecure,
    )
    std_opener, noredir_opener, cj = build_openers(cfg.insecure)
    test_discovery(std_opener, cfg.base_url)

    if cfg.admin_url and cfg.admin_user and cfg.admin_password:
        run_admin_dependent_flows(std_opener, noredir_opener, cj, cfg)
    else:
        print("[SKIP] admin-url / admin credentials omitted; skipping provisioning and token issuance")

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Live OAuth2 / OIDC / XOAUTH2 / OAUTHBEARER E2E test suite")
    parser.add_argument("--host", required=True, help="Mail host for IMAPS/POP3S/SMTP")
    parser.add_argument("--base-url", required=True, help="HTTPS base URL for Webmail/OAuth2/HTTP protocols")
    parser.add_argument("--admin-url", default="", help="HTTPS base URL for Admin API")
    parser.add_argument("--user", required=True, help="Mail user email")
    parser.add_argument("--password", required=True, help="Mail user password")
    parser.add_argument("--admin-user", default="", help="Admin username/email")
    parser.add_argument("--admin-password", default="", help="Admin password")
    parser.add_argument("--port-imaps", type=int, default=993, help="IMAPS port (default: 993)")
    parser.add_argument("--port-pop3s", type=int, default=995, help="POP3S port (default: 995)")
    parser.add_argument("--port-submission", type=int, default=587, help="SMTP Submission port (default: 587)")
    parser.add_argument("--tls-server-name", default="", help="Optional TLS SNI override")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_suite(args)


if __name__ == "__main__":
    sys.exit(main())
