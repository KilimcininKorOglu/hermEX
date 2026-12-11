#!/usr/bin/env python3
"""Live E2E suite for Transport Rules, Moderation, DLP, Journaling, Hold, eDiscovery, MRM, Audit, and SoD."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import http.cookiejar
import io
import json
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import zipfile

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class ActorSession:
    opener: urllib.request.OpenerDirector
    hdrs: dict[str, str]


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
        with opener.open(req, timeout=25) as resp:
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


def admin_login(base: str, user: str, password: str, insecure: bool) -> ActorSession:
    op, cj = build_opener(insecure)
    r = http_req(op, "POST", f"{base}/admin/login", {"login": user, "password": password})
    if r.status not in (200, 204):
        raise RuntimeError(f"admin login HTTP {r.status} for {user}")
    csrf = next((c.value for c in cj if c.name == "hermex_admin_csrf"), "")
    return ActorSession(op, {"X-CSRF-Token": csrf} if csrf else {})


def ews_post(mail_url: str, email: str, password: str, inner_xml: str, insecure: bool) -> HTTPResp:
    op, cj = build_opener(insecure)
    del cj
    tok = base64.b64encode(f"{email}:{password}".encode("utf-8")).decode("ascii")
    env = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
        'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
        '<soap:Header><t:RequestServerVersion Version="Exchange2016"/></soap:Header>'
        f"<soap:Body>{inner_xml}</soap:Body></soap:Envelope>"
    ).encode("utf-8")
    req = urllib.request.Request(f"{mail_url}/ews/exchange.asmx", data=env, method="POST", headers={"Authorization": f"Basic {tok}", "Content-Type": "text/xml; charset=utf-8"})
    try:
        with op.open(req, timeout=20) as resp:
            return HTTPResp(resp.status, {}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {}, err.read())


def first_domain(sess: ActorSession, base: str) -> str:
    doms = parse_json(http_req(sess.opener, "GET", f"{base}/admin/domains", headers=sess.hdrs).body, [])
    if isinstance(doms, list) and doms and isinstance(doms[0], dict):
        return str(doms[0].get("Name") or "")
    return ""


def setup_user_with_perm(
    sys_sess: ActorSession,
    base: str,
    email: str,
    password: str,
    perm: str,
    created_users: list[str],
    created_roles: list[int],
) -> None:
    r_u = http_req(sys_sess.opener, "POST", f"{base}/admin/users", {"email": email, "password": password, "displayname": f"E2E {perm or 'Custodian'}"}, sys_sess.hdrs)
    if r_u.status not in (200, 201):
        raise RuntimeError(f"create_user {email} HTTP {r_u.status}")
    created_users.append(email)
    if not perm:
        return
    gu_obj = parse_json_dict(http_req(sys_sess.opener, "GET", f"{base}/admin/users/{email}", headers=sys_sess.hdrs).body)
    uid = int(gu_obj.get("id") or gu_obj.get("ID") or 0)
    r_rl = http_req(sys_sess.opener, "POST", f"{base}/admin/roles", {"name": f"E2E_{perm}_{uuid.uuid4().hex[:5]}", "description": "e2e", "permissions": [{"name": perm}], "userIDs": [uid]}, sys_sess.hdrs)
    rid = int(parse_json_dict(r_rl.body).get("id") or 0)
    if rid <= 0:
        raise RuntimeError(f"create_role {perm} HTTP {r_rl.status}")
    created_roles.append(rid)


def verify_transport_rule(base: str, comp: ActorSession, ro: ActorSession) -> int:
    r_tr = http_req(comp.opener, "POST", f"{base}/admin/transport-rules", {"name": f"E2E-TR-{uuid.uuid4().hex[:5]}", "scope_type": "global", "direction": "outbound", "enabled": False, "conditions": {"subject_contains": ["ConfidentialTest"]}, "actions": {"add_headers": [{"name": "X-E2E-Rule", "value": "matched"}]}}, comp.hdrs)
    tr_id = int(parse_json_dict(r_tr.body).get("id") or 0)
    r_tr_ro = http_req(ro.opener, "POST", f"{base}/admin/transport-rules", {"name": "ro-blocked", "scope_type": "global"}, ro.hdrs)
    r_mod = http_req(comp.opener, "GET", f"{base}/admin/moderation/settings", headers=comp.hdrs)
    record("Compliance_TransportRules_Moderation_SoD", all([r_tr.status == 201, tr_id > 0, r_tr_ro.status == 403, r_mod.status == 200]), f"tr={tr_id} ro={r_tr_ro.status} mod={r_mod.status}")
    return tr_id


def verify_dlp_rule(base: str, comp: ActorSession, ro: ActorSession, cust_email: str) -> int:
    r_dlp = http_req(comp.opener, "POST", f"{base}/admin/dlp-rules", {"name": f"E2E-DLP-{uuid.uuid4().hex[:5]}", "scope_type": "global", "direction": "outbound", "enabled": True, "action": "audit", "detectors": {"builtin": ["credit_card"], "min_matches": 1}}, comp.hdrs)
    dlp_id = int(parse_json_dict(r_dlp.body).get("id") or 0)
    r_test = http_req(comp.opener, "POST", f"{base}/admin/dlp-rules/test", {"sender": cust_email, "recipients": ["ext@example.org"], "direction": "outbound", "subject": "Test card", "body": "Charge 4111111111111111 now"}, comp.hdrs)
    matched = bool(parse_json_dict(r_test.body).get("matched"))
    r_inc = http_req(comp.opener, "GET", f"{base}/admin/dlp-incidents?limit=5", headers=comp.hdrs)
    r_ro = http_req(ro.opener, "DELETE", f"{base}/admin/dlp-rules/{dlp_id}", headers=ro.hdrs) if dlp_id > 0 else HTTPResp(403, {}, b"")
    record("Compliance_DLP_test_incidents_SoD", all([r_dlp.status == 201, dlp_id > 0, r_test.status == 200, matched, r_inc.status == 200, r_ro.status == 403]), f"dlp={dlp_id} matched={matched}")
    return dlp_id


def test_transport_dlp_journal(base: str, comp: ActorSession, ro: ActorSession, cust_email: str) -> None:
    tr_id, dlp_id, jr_id = 0, 0, 0
    try:
        tr_id = verify_transport_rule(base, comp, ro)
        dlp_id = verify_dlp_rule(base, comp, ro, cust_email)
        r_jr_bad = http_req(comp.opener, "POST", f"{base}/admin/journal-rules", {"name": "BadJR", "scope_type": "global", "journal_email": cust_email, "recipient_filter": cust_email, "journal_scope": "all"}, comp.hdrs)
        r_jr = http_req(comp.opener, "POST", f"{base}/admin/journal-rules", {"name": f"E2E-JR-{uuid.uuid4().hex[:5]}", "scope_type": "global", "enabled": False, "journal_email": cust_email, "journal_scope": "external"}, comp.hdrs)
        jr_id = int(parse_json_dict(r_jr.body).get("id") or 0)
        record("Compliance_JournalRule_CRUD_and_loop_guard", r_jr_bad.status == 400 and r_jr.status == 201 and jr_id > 0, f"bad={r_jr_bad.status} jr={jr_id}")
    finally:
        if jr_id > 0:
            http_req(comp.opener, "DELETE", f"{base}/admin/journal-rules/{jr_id}", headers=comp.hdrs)
        if dlp_id > 0:
            http_req(comp.opener, "DELETE", f"{base}/admin/dlp-rules/{dlp_id}", headers=comp.hdrs)
        if tr_id > 0:
            http_req(comp.opener, "DELETE", f"{base}/admin/transport-rules/{tr_id}", headers=comp.hdrs)


def verify_zip_custody(name: str, zbytes: bytes, expected_sha: str) -> None:
    actual_sha = hashlib.sha256(zbytes).hexdigest()
    try:
        with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
            names = set(zf.namelist())
            has_core = {"manifest.json", "Manifest.xml", "Results.csv", "SHA256SUMS"}.issubset(names)
            mj = json.loads(zf.read("manifest.json")) if "manifest.json" in names else {}
            sha_ok = not expected_sha or expected_sha == actual_sha
            record(name, has_core and mj.get("schema_version") == "1.0" and sha_ok, f"files={len(names)} sha_match={sha_ok}")
    except (zipfile.BadZipFile, json.JSONDecodeError) as err:
        record(name, False, str(err))


def seed_hold_item_via_ews(mail_url: str, cust_email: str, cust_pass: str, kw: str, insecure: bool) -> bool:
    r_ci = ews_post(mail_url, cust_email, cust_pass, f'<m:CreateItem MessageDisposition="SaveOnly"><m:SavedItemFolderId><t:DistinguishedFolderId Id="inbox"/></m:SavedItemFolderId><m:Items><t:Message><t:Subject>{kw} Agreement</t:Subject><t:Body BodyType="Text">Body {kw}.</t:Body></t:Message></m:Items></m:CreateItem>', insecure)
    if r_ci.status != 200:
        return False
    el = ET.fromstring(r_ci.body).find(".//{http://schemas.microsoft.com/exchange/services/2006/types}ItemId")
    if el is None:
        return False
    iid, ck = el.attrib.get("Id", ""), el.attrib.get("ChangeKey", "")
    ews_post(mail_url, cust_email, cust_pass, f'<m:UpdateItem ConflictResolution="AlwaysOverwrite" MessageDisposition="SaveOnly"><m:ItemChanges><t:ItemChange><t:ItemId Id="{iid}" ChangeKey="{ck}"/><t:Updates><t:SetItemField><t:FieldURI FieldURI="item:Subject"/><t:Message><t:Subject>{kw} V2</t:Subject></t:Message></t:SetItemField></t:Updates></t:ItemChange></m:ItemChanges></m:UpdateItem>', insecure)
    ews_post(mail_url, cust_email, cust_pass, f'<m:DeleteItem DeleteType="HardDelete"><m:ItemIds><t:ItemId Id="{iid}"/></m:ItemIds></m:DeleteItem>', insecure)
    return True


def poll_ediscovery_job(sess: ActorSession, url: str) -> dict[str, object]:
    for attempt in range(30):
        del attempt
        cur = parse_json_dict(http_req(sess.opener, "GET", url, headers=sess.hdrs).body)
        if cur.get("status") in ("done", "failed"):
            return cur
        time.sleep(0.5)
    return {}


def test_ediscovery_and_hold(
    base: str,
    mail_url: str,
    disc: ActorSession,
    comp: ActorSession,
    ro: ActorSession,
    cust_email: str,
    cust_pass: str,
    insecure: bool,
) -> None:
    kw = f"Matter_{uuid.uuid4().hex[:8]}"
    lhold_id, case_id, ehold_id, sr_id, ex_id = 0, 0, 0, 0, 0
    try:
        lhold_id = int(parse_json_dict(http_req(disc.opener, "POST", f"{base}/admin/litigation-holds", {"target_type": "user", "target_label": cust_email, "reason": kw, "enabled": True}, disc.hdrs).body).get("id") or 0)
        r_chk = http_req(disc.opener, "GET", f"{base}/admin/litigation-holds/check?email={cust_email}", headers=disc.hdrs)
        case_id = int(parse_json_dict(http_req(disc.opener, "POST", f"{base}/admin/ediscovery/cases", {"name": f"Case {kw}", "case_number": kw}, disc.hdrs).body).get("id") or 0)
        http_req(disc.opener, "POST", f"{base}/admin/ediscovery/cases/{case_id}/custodians", {"target_type": "user", "target_label": cust_email}, disc.hdrs)
        ehold_id = int(parse_json_dict(http_req(disc.opener, "POST", f"{base}/admin/ediscovery/cases/{case_id}/holds", {"name": f"Hold {kw}", "query": kw, "enabled": True, "targets": [{"target_type": "user", "target_label": cust_email}]}, disc.hdrs).body).get("id") or 0)
        r_vk = http_req(disc.opener, "POST", f"{base}/admin/ediscovery/validate-kql", {"query": f"subject:{kw}"}, disc.hdrs)
        seeded = seed_hold_item_via_ews(mail_url, cust_email, cust_pass, kw, insecure)
        record("Compliance_LitigationHold_Case_KQL_Seed", all([lhold_id > 0, r_chk.status == 200, case_id > 0, ehold_id > 0, r_vk.status == 200, seeded]), f"case={case_id} seeded={seeded}")

        sr_id = int(parse_json_dict(http_req(disc.opener, "POST", f"{base}/admin/ediscovery/cases/{case_id}/searches", {"name": f"Search {kw}", "query": kw, "scope_type": "custodians", "include_primary": True, "include_recoverable": True, "include_versions": True}, disc.hdrs).body).get("id") or 0)
        done_sr = poll_ediscovery_job(disc, f"{base}/admin/ediscovery/searches/{sr_id}")
        ex_id = int(parse_json_dict(http_req(disc.opener, "POST", f"{base}/admin/ediscovery/cases/{case_id}/exports", {"search_id": sr_id, "name": f"Exp_{kw}", "format": "zip_eml"}, disc.hdrs).body).get("id") or 0)
        done_ex = poll_ediscovery_job(disc, f"{base}/admin/ediscovery/exports/{ex_id}")
        r_dl = http_req(disc.opener, "GET", f"{base}/admin/ediscovery/exports/{ex_id}/download", headers=disc.hdrs)
        r_mf = http_req(disc.opener, "GET", f"{base}/admin/ediscovery/exports/{ex_id}/manifest", headers=disc.hdrs)
        export_ok = all([done_sr.get("status") == "done", done_ex.get("status") == "done", r_dl.status == 200, r_mf.status == 200])
        if export_ok:
            verify_zip_custody("Compliance_eDiscovery_Search_Export_Manifest", r_dl.body, str(done_ex.get("package_sha256") or ""))
        else:
            record("Compliance_eDiscovery_Search_Export_Manifest", False, f"sr={done_sr.get('status')} ex={done_ex.get('status')} dl={r_dl.status}")

        r_ro_c = http_req(ro.opener, "GET", f"{base}/admin/ediscovery/cases", headers=ro.hdrs)
        r_ro_dl = http_req(ro.opener, "GET", f"{base}/admin/ediscovery/exports/{ex_id}/download", headers=ro.hdrs)
        r_comp_dl = http_req(comp.opener, "GET", f"{base}/admin/ediscovery/exports/{ex_id}/download", headers=comp.hdrs)
        r_ro_hi = http_req(ro.opener, "GET", f"{base}/admin/ediscovery/{cust_email}/items", headers=ro.hdrs)
        record("Compliance_eDiscovery_SoD_RO_and_Compliance_403", all([r_ro_c.status == 403, r_ro_dl.status == 403, r_comp_dl.status == 403, r_ro_hi.status == 403]), f"ro_c={r_ro_c.status} ro_dl={r_ro_dl.status} comp_dl={r_comp_dl.status}")
    finally:
        cleanup_ediscovery(base, disc, lhold_id, case_id, ehold_id, sr_id, ex_id)


def cleanup_ediscovery(base: str, disc: ActorSession, lhold_id: int, case_id: int, ehold_id: int, sr_id: int, ex_id: int) -> None:
    if ex_id > 0:
        http_req(disc.opener, "DELETE", f"{base}/admin/ediscovery/exports/{ex_id}", headers=disc.hdrs)
    if sr_id > 0:
        http_req(disc.opener, "DELETE", f"{base}/admin/ediscovery/searches/{sr_id}", headers=disc.hdrs)
    if ehold_id > 0:
        http_req(disc.opener, "DELETE", f"{base}/admin/ediscovery/holds/{ehold_id}", headers=disc.hdrs)
    if case_id > 0:
        http_req(disc.opener, "DELETE", f"{base}/admin/ediscovery/cases/{case_id}", headers=disc.hdrs)
    if lhold_id > 0:
        http_req(disc.opener, "DELETE", f"{base}/admin/litigation-holds/{lhold_id}", headers=disc.hdrs)


def test_mrm_and_audit(base: str, comp: ActorSession, aud: ActorSession, cust_email: str) -> None:
    tag_id, pol_id = 0, 0
    try:
        r_t = http_req(comp.opener, "POST", f"{base}/admin/mrm/tags", {"name": f"E2ETag_{uuid.uuid4().hex[:5]}", "tag_type": "Personal", "retention_days": 365, "action": "MoveToArchive", "is_visible": True}, comp.hdrs)
        tag_id = int(parse_json_dict(r_t.body).get("id") or 0)
        r_p = http_req(comp.opener, "POST", f"{base}/admin/mrm/policies", {"name": f"E2EPol_{uuid.uuid4().hex[:5]}", "tag_ids": [tag_id]}, comp.hdrs)
        pol_id = int(parse_json_dict(r_p.body).get("id") or 0)
        r_en = http_req(comp.opener, "POST", f"{base}/admin/users/{cust_email}/archive/enable", {"display_name": "E2E Archive", "quota_kb": 32768}, comp.hdrs)
        r_st = http_req(comp.opener, "GET", f"{base}/admin/users/{cust_email}/archive", headers=comp.hdrs)
        r_ds = http_req(comp.opener, "POST", f"{base}/admin/users/{cust_email}/archive/disable", {}, comp.hdrs)
        r_pg = http_req(comp.opener, "DELETE", f"{base}/admin/users/{cust_email}/archive/purge", headers=comp.hdrs)
        record("Compliance_MRM_and_OnlineArchive_lifecycle", all([tag_id > 0, pol_id > 0, r_en.status == 200, r_st.status == 200, r_ds.status == 200, r_pg.status in (200, 204)]), f"tag={tag_id} pol={pol_id} purge={r_pg.status}")
    finally:
        if pol_id > 0:
            http_req(comp.opener, "DELETE", f"{base}/admin/mrm/policies/{pol_id}", headers=comp.hdrs)
        if tag_id > 0:
            http_req(comp.opener, "DELETE", f"{base}/admin/mrm/tags/{tag_id}", headers=comp.hdrs)

    r_al = http_req(aud.opener, "GET", f"{base}/admin/audit?limit=10", headers=aud.hdrs)
    r_av = http_req(aud.opener, "GET", f"{base}/admin/audit/verify", headers=aud.hdrs)
    r_ax = http_req(aud.opener, "GET", f"{base}/admin/audit/export?format=ndjson&limit=5", headers=aud.hdrs)
    r_set = http_req(aud.opener, "PUT", f"{base}/admin/audit/settings", {"retention_days": 30}, aud.hdrs)
    valid = parse_json_dict(r_av.body).get("valid") is True
    record("Compliance_AuditReader_verify_export_and_403_settings", all([r_al.status == 200, r_av.status == 200, valid, r_ax.status == 200, r_set.status == 403]), f"valid={valid} set={r_set.status}")


def parse_cli() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="hermEX Compliance, DLP, eDiscovery, MRM & Audit live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_cli()
    base = args.admin_url.rstrip("/")
    mail_url = args.base_url.rstrip("/")
    sys_sess = admin_login(base, args.admin_user, args.admin_password, args.insecure)
    dom = first_domain(sys_sess, base)
    if not dom:
        record("Compliance_domain_lookup", False, "no domain configured")
        return 1

    tag = uuid.uuid4().hex[:6]
    pw = "TempComp!2345"
    cust_em, comp_em, disc_em, aud_em, ro_em = (f"e2ecust-{tag}@{dom}", f"e2ecomp-{tag}@{dom}", f"e2edisc-{tag}@{dom}", f"e2eaud-{tag}@{dom}", f"e2ecro-{tag}@{dom}")
    created_users: list[str] = []
    created_roles: list[int] = []
    try:
        for em, perm in ((cust_em, ""), (comp_em, "ComplianceAdmin"), (disc_em, "DiscoveryManagement"), (aud_em, "AuditReader"), (ro_em, "SystemAdminRO")):
            setup_user_with_perm(sys_sess, base, em, pw, perm, created_users, created_roles)
        comp = admin_login(base, comp_em, pw, args.insecure)
        disc = admin_login(base, disc_em, pw, args.insecure)
        aud = admin_login(base, aud_em, pw, args.insecure)
        ro = admin_login(base, ro_em, pw, args.insecure)
        test_transport_dlp_journal(base, comp, ro, cust_em)
        test_ediscovery_and_hold(base, mail_url, disc, comp, ro, cust_em, pw, args.insecure)
        test_mrm_and_audit(base, comp, aud, cust_em)
    finally:
        for rid in created_roles:
            http_req(sys_sess.opener, "DELETE", f"{base}/admin/roles/{rid}", headers=sys_sess.hdrs)
        for em in created_users:
            http_req(sys_sess.opener, "DELETE", f"{base}/admin/users/{em}?deleteFiles=true", headers=sys_sess.hdrs)

    failed = sum(1 for item in RESULTS if not item[1])
    print(f"\nSUMMARY: {len(RESULTS) - failed}/{len(RESULTS)} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
