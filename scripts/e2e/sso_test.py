#!/usr/bin/env python3
"""Comprehensive live Web SSO (OIDC PKCE + SAML 2.0 + SLO + RBAC + enforce_sso) E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import http.cookiejar
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timedelta, timezone

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class SSOE2EConfig:
    base_url: str
    admin_url: str
    user: str
    password: str
    admin_user: str
    admin_password: str
    insecure: bool


@dataclass
class TempSSOState:
    saml_prov_id: int = 0
    saml_slug: str = ""
    oidc_prov_id: int = 0
    oidc_slug: str = ""
    oauth_client_db_id: int = 0
    binding_id: int = 0
    orig_binding: dict[str, object] | None = None
    temp_dir: str = ""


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


def build_opener(insecure: bool, follow_redirects: bool = False) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = make_ssl_context(insecure)
    cj = http.cookiejar.CookieJar()
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    ]
    if not follow_redirects:
        handlers.append(NoRedirectHandler())
    return urllib.request.build_opener(*handlers), cj


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> HTTPResp:
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=20) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def api_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    payload: object | None = None,
    csrf: str = "",
) -> HTTPResp:
    hdrs: dict[str, str] = {}
    body: bytes | None = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    return http_req(opener, method, url, body, hdrs)


def generate_idp_keypair(work_dir: str, entity_id: str) -> tuple[str, str, str, str]:
    key_path = os.path.join(work_dir, "idp.key")
    cert_path = os.path.join(work_dir, "idp.crt")
    csr_path = os.path.join(work_dir, "idp.csr")
    cn = (urllib.parse.urlparse(entity_id).hostname or "e2e-idp.test")[:48]
    not_before = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y%m%d%H%M%SZ")
    subprocess.run(
        ["openssl", "genrsa", "-out", key_path, "2048"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "req", "-new", "-key", key_path, "-out", csr_path, "-subj", f"/CN={cn}"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    x509_res = subprocess.run(
        [
            "openssl", "x509", "-req", "-in", csr_path, "-signkey", key_path,
            "-not_before", not_before, "-days", "7", "-out", cert_path,
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if x509_res.returncode != 0:
        import time

        subprocess.run(
            [
                "openssl", "req", "-x509", "-key", key_path, "-out", cert_path,
                "-days", "7", "-subj", f"/CN={cn}",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(8)
    with open(cert_path, "r", encoding="utf-8") as fh:
        cert_pem = fh.read().strip()
    b64_der = "".join(
        line.strip()
        for line in cert_pem.splitlines()
        if line.strip() and not line.startswith("-----")
    )
    return key_path, cert_path, cert_pem, b64_der


def build_idp_metadata_xml(entity_id: str, sso_url: str, slo_url: str, cert_b64: str) -> str:
    return (
        f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
        f'xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{entity_id}">'
        f'<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        f'<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data>'
        f'<ds:X509Certificate>{cert_b64}</ds:X509Certificate>'
        f'</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
        f'<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{slo_url}"/>'
        f'<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{sso_url}"/>'
        f'</md:IDPSSODescriptor></md:EntityDescriptor>'
    )


def sign_sha256_rsa(work_dir: str, key_path: str, payload: bytes) -> str:
    msg_path = os.path.join(work_dir, "tbs.bin")
    sig_path = os.path.join(work_dir, "sig.bin")
    with open(msg_path, "wb") as fh:
        fh.write(payload)
    subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_path, "-out", sig_path, msg_path],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open(sig_path, "rb") as fh:
        return base64.b64encode(fh.read()).decode("ascii")


def attach_xml_signature(work_dir: str, key_path: str, cert_b64: str, unsigned_xml: str, ref_id: str, issuer_tag: str) -> str:
    c14n_target = ET.canonicalize(unsigned_xml).encode("utf-8")
    digest_b64 = base64.b64encode(hashlib.sha256(c14n_target).digest()).decode("ascii")
    signed_info = (
        f'<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">'
        f'<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>'
        f'<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>'
        f'<Reference URI="#{ref_id}">'
        f'<Transforms>'
        f'<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></Transform>'
        f'<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>'
        f'</Transforms>'
        f'<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>'
        f'<DigestValue>{digest_b64}</DigestValue>'
        f'</Reference></SignedInfo>'
    )
    c14n_si = ET.canonicalize(signed_info).encode("utf-8")
    sig_val = sign_sha256_rsa(work_dir, key_path, c14n_si)
    sig_el = (
        f'<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">'
        f'{signed_info.replace(" xmlns=\"http://www.w3.org/2000/09/xmldsig#\"", "")}'
        f'<SignatureValue>{sig_val}</SignatureValue>'
        f'<KeyInfo><X509Data><X509Certificate>{cert_b64}</X509Certificate></X509Data></KeyInfo>'
        f'</Signature>'
    )
    marker = f"</{issuer_tag}>"
    idx = unsigned_xml.index(marker) + len(marker)
    return unsigned_xml[:idx] + sig_el + unsigned_xml[idx:]


def build_signed_saml_response(
    work_dir: str,
    key_path: str,
    cert_b64: str,
    idp_entity: str,
    acs_url: str,
    audience_url: str,
    in_response_to: str,
    email: str,
    sess_index: str,
) -> str:
    now = datetime.now(timezone.utc)
    issue_ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    not_before = (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    not_after = (now + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert_id = "_assert_" + secrets.token_hex(8)
    resp_id = "_resp_" + secrets.token_hex(8)

    unsigned_assertion = (
        f'<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assert_id}" IssueInstant="{issue_ts}" Version="2.0">'
        f'<Issuer>{idp_entity}</Issuer>'
        f'<Subject>'
        f'<NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</NameID>'
        f'<SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<SubjectConfirmationData InResponseTo="{in_response_to}" NotOnOrAfter="{not_after}" Recipient="{acs_url}"/>'
        f'</SubjectConfirmation>'
        f'</Subject>'
        f'<Conditions NotBefore="{not_before}" NotOnOrAfter="{not_after}">'
        f'<AudienceRestriction><Audience>{audience_url}</Audience></AudienceRestriction>'
        f'</Conditions>'
        f'<AuthnStatement AuthnInstant="{issue_ts}" SessionIndex="{sess_index}">'
        f'<AuthnContext><AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</AuthnContextClassRef></AuthnContext>'
        f'</AuthnStatement>'
        f'<AttributeStatement>'
        f'<Attribute Name="email"><AttributeValue>{email}</AttributeValue></Attribute>'
        f'</AttributeStatement>'
        f'</Assertion>'
    )
    signed_assertion = attach_xml_signature(work_dir, key_path, cert_b64, unsigned_assertion, assert_id, "Issuer")
    response_xml = (
        f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        f'Destination="{acs_url}" ID="{resp_id}" InResponseTo="{in_response_to}" IssueInstant="{issue_ts}" Version="2.0">'
        f'<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">{idp_entity}</Issuer>'
        f'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
        f'{signed_assertion}'
        f'</samlp:Response>'
    )
    return base64.b64encode(response_xml.encode("utf-8")).decode("ascii")


def build_signed_logout_request(
    work_dir: str,
    key_path: str,
    cert_b64: str,
    idp_entity: str,
    slo_url: str,
    email: str,
    sess_index: str,
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    req_id = "_slo_" + secrets.token_hex(8)
    unsigned_lr = (
        f'<LogoutRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" '
        f'Destination="{slo_url}" ID="{req_id}" IssueInstant="{now}" Version="2.0">'
        f'<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">{idp_entity}</Issuer>'
        f'<NameID xmlns="urn:oasis:names:tc:SAML:2.0:assertion" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</NameID>'
        f'<SessionIndex>{sess_index}</SessionIndex>'
        f'</LogoutRequest>'
    )
    signed_lr = attach_xml_signature(work_dir, key_path, cert_b64, unsigned_lr, req_id, "Issuer")
    return base64.b64encode(signed_lr.encode("utf-8")).decode("ascii")


def extract_saml_request_id(location: str) -> tuple[str, str]:
    parsed = urllib.parse.urlparse(location)
    q = urllib.parse.parse_qs(parsed.query)
    raw = base64.b64decode(q["SAMLRequest"][0])
    xml_bytes = zlib.decompress(raw, -zlib.MAX_WBITS)
    root = ET.fromstring(xml_bytes)
    return root.attrib["ID"], q.get("RelayState", [""])[0]


def admin_login(opener: urllib.request.OpenerDirector, cj: http.cookiejar.CookieJar, cfg: SSOE2EConfig) -> str:
    resp = api_json(opener, "POST", f"{cfg.admin_url}/admin/login", {"login": cfg.admin_user, "password": cfg.admin_password})
    if resp.status != 200:
        raise RuntimeError(f"Admin login HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")
    csrf = ""
    for c in cj:
        if c.name == "hermex_admin_csrf":
            csrf = c.value
    data = json.loads(resp.body)
    return csrf or str(data.get("csrfToken", ""))


def resolve_user_domain_id(opener: urllib.request.OpenerDirector, cfg: SSOE2EConfig) -> int:
    dom = cfg.user.rsplit("@", 1)[1].lower()
    resp = api_json(opener, "GET", f"{cfg.admin_url}/admin/domains")
    if resp.status != 200:
        raise RuntimeError(f"GET /admin/domains HTTP {resp.status}")
    for row in json.loads(resp.body):
        name = str(row.get("Name") or row.get("name") or "").lower()
        if name == dom:
            return int(row.get("ID") or row.get("id"))
    raise RuntimeError(f"Domain {dom} not found in /admin/domains")


def run_admin_sso_crud(
    adm_op: urllib.request.OpenerDirector,
    cfg: SSOE2EConfig,
    csrf: str,
    state: TempSSOState,
    idp_entity: str,
    idp_sso_url: str,
    idp_slo_url: str,
    cert_b64: str,
) -> None:
    slug = f"e2e-saml-{secrets.token_hex(4)}"
    state.saml_slug = slug
    r_create = api_json(adm_op, "POST", f"{cfg.admin_url}/admin/sso/providers", {
        "slug": slug, "name": "E2E SAML IdP", "provider_type": "saml2",
        "enabled": True, "webmail_enabled": True, "admin_enabled": True,
        "saml_sso_url": f"{idp_entity}/placeholder-sso",
        "saml_email_attribute": "email", "saml_sign_requests": True, "saml_want_assertions_signed": True,
    }, csrf=csrf)
    ok_create = r_create.status == 201 and json.loads(r_create.body).get("id", 0) > 0
    record("Admin CRUD: create SAML provider", ok_create, f"status={r_create.status}")
    if not ok_create:
        raise RuntimeError(f"create provider failed: {r_create.body!r}")
    state.saml_prov_id = int(json.loads(r_create.body)["id"])

    r_get = api_json(adm_op, "GET", f"{cfg.admin_url}/admin/sso/providers/{state.saml_prov_id}")
    prov = json.loads(r_get.body)
    cert1 = str(prov.get("saml_sp_cert_pem", ""))
    no_secret_leak = "PRIVATE KEY" not in r_get.body.decode("utf-8", "replace") and bool(prov.get("saml_sp_key_set"))
    record("Admin CRUD: SP cert auto-gen & private key masked", r_get.status == 200 and "BEGIN CERTIFICATE" in cert1 and no_secret_leak)

    meta_xml = build_idp_metadata_xml(idp_entity, idp_sso_url, idp_slo_url, cert_b64)
    r_imp = api_json(adm_op, "POST", f"{cfg.admin_url}/admin/sso/providers/{state.saml_prov_id}/import-metadata", {"metadata_xml": meta_xml}, csrf=csrf)
    imp = json.loads(r_imp.body) if r_imp.status == 200 else {}
    record("Admin CRUD: import SAML IdP metadata XML", r_imp.status == 200 and imp.get("saml_sso_url") == idp_sso_url)

    r_rot = api_json(adm_op, "POST", f"{cfg.admin_url}/admin/sso/providers/{state.saml_prov_id}/rotate-sp-key", {}, csrf=csrf)
    cert2 = str(json.loads(r_rot.body).get("saml_sp_cert_pem", "")) if r_rot.status == 200 else ""
    record("Admin CRUD: rotate SAML SP keypair", r_rot.status == 200 and cert2 != "" and cert2 != cert1)


def run_saml_flows(
    cfg: SSOE2EConfig,
    state: TempSSOState,
    key_path: str,
    cert_b64: str,
    idp_entity: str,
) -> None:
    pub_op, _ = build_opener(cfg.insecure, follow_redirects=False)
    slug = state.saml_slug

    web_meta = http_req(pub_op, "GET", f"{cfg.base_url}/api/v1/auth/sso/{slug}/metadata")
    adm_meta = http_req(pub_op, "GET", f"{cfg.admin_url}/admin/sso/auth/{slug}/metadata")
    record("SAML SP Metadata XML (Webmail & Admin)", web_meta.status == 200 and b"AssertionConsumerService" in web_meta.body and adm_meta.status == 200 and b"AssertionConsumerService" in adm_meta.body)

    # 1. Webmail SAML login
    w_op, w_cj = build_opener(cfg.insecure, follow_redirects=False)
    w_start = http_req(w_op, "GET", f"{cfg.base_url}/api/v1/auth/sso/{slug}/login?next=/calendar")
    req_id, relay = extract_saml_request_id(w_start.headers["location"])
    web_acs = f"{cfg.base_url}/api/v1/auth/sso/{slug}/acs"
    web_aud = f"{cfg.base_url}/api/v1/auth/sso/{slug}/metadata"
    saml_b64 = build_signed_saml_response(state.temp_dir, key_path, cert_b64, idp_entity, web_acs, web_aud, req_id, cfg.user, "e2e-web-idx-1")
    form = urllib.parse.urlencode({"SAMLResponse": saml_b64, "RelayState": relay}).encode("utf-8")
    r_acs = http_req(w_op, "POST", web_acs, form, {"Content-Type": "application/x-www-form-urlencoded"})
    me_resp = http_req(w_op, "GET", f"{cfg.base_url}/api/v1/auth/me")
    sess_resp = http_req(w_op, "GET", f"{cfg.base_url}/api/v1/sessions")
    ok_web_saml = (
        r_acs.status == 302
        and r_acs.headers.get("location") == "/calendar"
        and me_resp.status == 200
        and sess_resp.status == 200
        and cfg.user.lower() in me_resp.body.decode("utf-8", "replace").lower()
    )
    record("Live Webmail SAML 2.0 login (/auth/me + /sessions HTTP 200)", ok_web_saml, f"acs={r_acs.status} me={me_resp.status} sess={sess_resp.status}")

    # 2. Replay refusal
    r_op, _ = build_opener(cfg.insecure, follow_redirects=False)
    r_rep = http_req(r_op, "POST", web_acs, form, {"Content-Type": "application/x-www-form-urlencoded"})
    record("SAML Assertion replay rejected", r_rep.status == 302 and "sso_error=sso_failed" in r_rep.headers.get("location", ""))

    # 3. Unknown account refusal (no JIT provisioning)
    u_start = http_req(r_op, "GET", f"{cfg.base_url}/api/v1/auth/sso/{slug}/login")
    u_id, u_rel = extract_saml_request_id(u_start.headers["location"])
    u_b64 = build_signed_saml_response(state.temp_dir, key_path, cert_b64, idp_entity, web_acs, web_aud, u_id, f"missing-{secrets.token_hex(4)}@{cfg.user.rsplit('@', 1)[1]}", "e2e-miss")
    u_acs = http_req(r_op, "POST", web_acs, urllib.parse.urlencode({"SAMLResponse": u_b64, "RelayState": u_rel}).encode("utf-8"), {"Content-Type": "application/x-www-form-urlencoded"})
    record("Unknown SSO user rejected (no JIT provisioning)", u_acs.status == 302 and "account_not_found" in u_acs.headers.get("location", ""))

    # 4. Admin fail-closed non-admin refusal
    a_non_op, a_non_cj = build_opener(cfg.insecure, follow_redirects=False)
    a_start = http_req(a_non_op, "GET", f"{cfg.admin_url}/admin/sso/auth/{slug}/login")
    a_id, a_rel = extract_saml_request_id(a_start.headers["location"])
    adm_acs = f"{cfg.admin_url}/admin/sso/auth/{slug}/acs"
    adm_aud = f"{cfg.admin_url}/admin/sso/auth/{slug}/metadata"
    non_b64 = build_signed_saml_response(state.temp_dir, key_path, cert_b64, idp_entity, adm_acs, adm_aud, a_id, cfg.user, "e2e-nonadmin")
    a_non_res = http_req(a_non_op, "POST", adm_acs, urllib.parse.urlencode({"SAMLResponse": non_b64, "RelayState": a_rel}).encode("utf-8"), {"Content-Type": "application/x-www-form-urlencoded"})
    has_adm_cookie = any(c.name == "hermex_admin" and c.value for c in a_non_cj)
    record("Admin SSO fails closed for non-admin user", a_non_res.status == 302 and "not_admin" in a_non_res.headers.get("location", "") and not has_adm_cookie)

    # 5. Admin SAML login
    adm_sso_op, _ = build_opener(cfg.insecure, follow_redirects=False)
    a2_start = http_req(adm_sso_op, "GET", f"{cfg.admin_url}/admin/sso/auth/{slug}/login")
    a2_id, a2_rel = extract_saml_request_id(a2_start.headers["location"])
    adm_b64 = build_signed_saml_response(state.temp_dir, key_path, cert_b64, idp_entity, adm_acs, adm_aud, a2_id, cfg.admin_user, "e2e-adm-1")
    a2_res = http_req(adm_sso_op, "POST", adm_acs, urllib.parse.urlencode({"SAMLResponse": adm_b64, "RelayState": a2_rel}).encode("utf-8"), {"Content-Type": "application/x-www-form-urlencoded"})
    whoami = http_req(adm_sso_op, "GET", f"{cfg.admin_url}/admin/whoami")
    record("Live Admin SAML 2.0 login (/admin/whoami HTTP 200)", a2_res.status == 303 and whoami.status == 200, f"acs={a2_res.status} whoami={whoami.status}")

    # 6. SAML IdP-initiated SLO on Webmail
    lr_b64 = build_signed_logout_request(state.temp_dir, key_path, cert_b64, idp_entity, f"{cfg.base_url}/api/v1/auth/sso/{slug}/slo", cfg.user, "e2e-web-idx-1")
    slo_res = http_req(w_op, "POST", f"{cfg.base_url}/api/v1/auth/sso/{slug}/slo", urllib.parse.urlencode({"SAMLRequest": lr_b64, "RelayState": "slo-1"}).encode("utf-8"), {"Content-Type": "application/x-www-form-urlencoded"})
    after_slo_sess = http_req(w_op, "GET", f"{cfg.base_url}/api/v1/sessions")
    record("Live Webmail SAML Single Logout clears session", slo_res.status == 302 and after_slo_sess.status == 401, f"slo={slo_res.status} sessions={after_slo_sess.status}")


def run_enforcement_and_breakglass(adm_op: urllib.request.OpenerDirector, cfg: SSOE2EConfig, csrf: str, state: TempSSOState) -> None:
    dom_id = resolve_user_domain_id(adm_op, cfg)
    r_list = api_json(adm_op, "GET", f"{cfg.admin_url}/admin/sso/bindings")
    for b in json.loads(r_list.body):
        if int(b["domain_id"]) == dom_id:
            state.orig_binding = b
            api_json(adm_op, "DELETE", f"{cfg.admin_url}/admin/sso/bindings/{b['id']}", csrf=csrf)

    r_bind = api_json(adm_op, "POST", f"{cfg.admin_url}/admin/sso/bindings", {
        "domain_id": dom_id, "provider_id": state.saml_prov_id, "enforce_sso": True, "enabled": True,
    }, csrf=csrf)
    if r_bind.status != 201:
        raise RuntimeError(f"bind domain failed: {r_bind.status} {r_bind.body!r}")
    state.binding_id = int(json.loads(r_bind.body)["id"])

    web_op, _ = build_opener(cfg.insecure, follow_redirects=False)
    r_pw_block = api_json(web_op, "POST", f"{cfg.base_url}/api/v1/auth/login", {"email": cfg.user, "password": cfg.password})
    record("Domain enforce_sso blocks Webmail password login (HTTP 403)", r_pw_block.status == 403, f"status={r_pw_block.status}")

    api_json(adm_op, "PUT", f"{cfg.admin_url}/admin/sso/providers/{state.saml_prov_id}", {"disable_password_login": True}, csrf=csrf)
    ui_op, _ = build_opener(cfg.insecure, follow_redirects=False)
    ui_page = http_req(ui_op, "GET", f"{cfg.admin_url}/admin/ui/login")
    ui_block = http_req(ui_op, "POST", f"{cfg.admin_url}/admin/ui/login", urllib.parse.urlencode({"login": cfg.admin_user, "password": cfg.admin_password}).encode("utf-8"), {"Content-Type": "application/x-www-form-urlencoded"})
    bg_page = http_req(ui_op, "GET", f"{cfg.admin_url}/admin/ui/login?local=1")
    bg_post = http_req(ui_op, "POST", f"{cfg.admin_url}/admin/ui/login?local=1", urllib.parse.urlencode({"login": cfg.admin_user, "password": cfg.admin_password, "local_bypass": "1"}).encode("utf-8"), {"Content-Type": "application/x-www-form-urlencoded"})
    ok_bg = (
        b'name="password"' not in ui_page.body
        and ui_block.status == 403
        and b'name="password"' in bg_page.body
        and bg_post.status == 303
        and bg_post.headers.get("location") == "/admin/ui/"
    )
    record("Admin disable_password_login & ?local=1 break-glass flow", ok_bg, f"block={ui_block.status} breakglass={bg_post.status}")

    api_json(adm_op, "PUT", f"{cfg.admin_url}/admin/sso/providers/{state.saml_prov_id}", {"disable_password_login": False}, csrf=csrf)
    api_json(adm_op, "DELETE", f"{cfg.admin_url}/admin/sso/bindings/{state.binding_id}", csrf=csrf)
    state.binding_id = 0


def run_live_oidc_pkce_flow(adm_op: urllib.request.OpenerDirector, cfg: SSOE2EConfig, csrf: str, state: TempSSOState) -> None:
    slug = f"e2e-oidc-{secrets.token_hex(4)}"
    state.oidc_slug = slug
    client_id = f"hermex-e2e-sso-{secrets.token_hex(4)}"
    redir_uri = f"{cfg.base_url}/api/v1/auth/sso/{slug}/callback"
    r_cli = api_json(adm_op, "POST", f"{cfg.admin_url}/admin/oauth/clients", {
        "client_id": client_id, "name": "E2E SSO PKCE Client", "redirect_uris": redir_uri,
        "scopes": "openid email profile", "is_public": True, "enabled": True,
    }, csrf=csrf)
    if r_cli.status != 201:
        raise RuntimeError(f"create temp OAuth client failed: {r_cli.status} {r_cli.body!r}")
    state.oauth_client_db_id = int(json.loads(r_cli.body)["id"])

    r_prov = api_json(adm_op, "POST", f"{cfg.admin_url}/admin/sso/providers", {
        "slug": slug, "name": "E2E OIDC Builtin", "provider_type": "oidc",
        "enabled": True, "webmail_enabled": True, "admin_enabled": False,
        "issuer": cfg.base_url, "client_id": client_id, "scopes": "openid email profile", "email_claim": "email",
    }, csrf=csrf)
    if r_prov.status != 201:
        raise RuntimeError(f"create temp OIDC SSO provider failed: {r_prov.status} {r_prov.body!r}")
    state.oidc_prov_id = int(json.loads(r_prov.body)["id"])

    user_op, _ = build_opener(cfg.insecure, follow_redirects=False)
    r_login = api_json(user_op, "POST", f"{cfg.base_url}/api/v1/auth/login", {"email": cfg.user, "password": cfg.password})
    if r_login.status != 200:
        raise RuntimeError(f"webmail login failed before OIDC SSO: {r_login.status}")

    r_start = http_req(user_op, "GET", f"{cfg.base_url}/api/v1/auth/sso/{slug}/login?next=/contacts")
    auth_loc = r_start.headers.get("location", "")
    r_authz = http_req(user_op, "GET", auth_loc)
    consent_loc = r_authz.headers.get("location", "")
    consent_query = urllib.parse.urlparse(consent_loc).query
    r_approve = api_json(user_op, "POST", f"{cfg.base_url}/api/v1/oauth/consent", {
        "query": consent_query,
        "decision": "approve",
    })
    if r_approve.status != 200:
        raise RuntimeError(f"oauth consent approve failed: {r_approve.status} {r_approve.body!r}")
    cb_url = json.loads(r_approve.body)["redirect_url"]

    sso_op, _ = build_opener(cfg.insecure, follow_redirects=False)
    r_cb = http_req(sso_op, "GET", cb_url)
    r_sess = http_req(sso_op, "GET", f"{cfg.base_url}/api/v1/sessions")
    ok_oidc = r_cb.status == 302 and r_cb.headers.get("location") == "/contacts" and r_sess.status == 200
    record("Live HTTPS OIDC PKCE S256 Webmail SSO flow", ok_oidc, f"cb={r_cb.status} sessions={r_sess.status}")


def cleanup(adm_op: urllib.request.OpenerDirector, cfg: SSOE2EConfig, csrf: str, state: TempSSOState) -> None:
    if state.binding_id:
        api_json(adm_op, "DELETE", f"{cfg.admin_url}/admin/sso/bindings/{state.binding_id}", csrf=csrf)
    if state.orig_binding:
        api_json(adm_op, "POST", f"{cfg.admin_url}/admin/sso/bindings", {
            "domain_id": state.orig_binding["domain_id"],
            "provider_id": state.orig_binding["provider_id"],
            "enforce_sso": state.orig_binding.get("enforce_sso", False),
            "enabled": state.orig_binding.get("enabled", True),
        }, csrf=csrf)
    if state.saml_prov_id:
        api_json(adm_op, "DELETE", f"{cfg.admin_url}/admin/sso/providers/{state.saml_prov_id}", csrf=csrf)
    if state.oidc_prov_id:
        api_json(adm_op, "DELETE", f"{cfg.admin_url}/admin/sso/providers/{state.oidc_prov_id}", csrf=csrf)
    if state.oauth_client_db_id:
        api_json(adm_op, "DELETE", f"{cfg.admin_url}/admin/oauth/clients/{state.oauth_client_db_id}", csrf=csrf)
    if state.temp_dir:
        shutil.rmtree(state.temp_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live hermEX Web SSO E2E test suite")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    cfg = SSOE2EConfig(
        base_url=args.base_url.rstrip("/"),
        admin_url=args.admin_url.rstrip("/"),
        user=args.user,
        password=args.password,
        admin_user=args.admin_user,
        admin_password=args.admin_password,
        insecure=args.insecure,
    )
    adm_op, adm_cj = build_opener(cfg.insecure, follow_redirects=False)
    state = TempSSOState(temp_dir=tempfile.mkdtemp(prefix="hermex-sso-e2e-"))
    csrf = ""
    try:
        csrf = admin_login(adm_op, adm_cj, cfg)
        idp_entity = f"https://e2e-idp.test/{secrets.token_hex(4)}"
        idp_sso_url = f"{idp_entity}/sso"
        idp_slo_url = f"{idp_entity}/slo"
        key_path, _cert_path, _cert_pem, cert_b64 = generate_idp_keypair(state.temp_dir, idp_entity)

        run_admin_sso_crud(adm_op, cfg, csrf, state, idp_entity, idp_sso_url, idp_slo_url, cert_b64)
        run_saml_flows(cfg, state, key_path, cert_b64, idp_entity)
        run_enforcement_and_breakglass(adm_op, cfg, csrf, state)
        run_live_oidc_pkce_flow(adm_op, cfg, csrf, state)
    finally:
        if csrf:
            cleanup(adm_op, cfg, csrf, state)
        elif state.temp_dir:
            shutil.rmtree(state.temp_dir, ignore_errors=True)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSSO E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
