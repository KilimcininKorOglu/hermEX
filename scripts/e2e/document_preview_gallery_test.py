#!/usr/bin/env python3
"""Live E2E verification for sandboxed document preview and Attachment Gallery."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from email.message import EmailMessage
import email.policy
import http.cookiejar
import io
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    body: bytes


@dataclass
class AdminSess:
    opener: urllib.request.OpenerDirector
    csrf: str


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    label = "PASS" if ok else "FAIL"
    print(f"[{label}] {name}" + (f" -> {detail}" if detail else ""))


def make_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
    ), cj


def cookie_val(cj: http.cookiejar.CookieJar, name: str) -> str:
    for c in cj:
        if c.name == name:
            return c.value
    return ""


def http_json(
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
        with opener.open(req, timeout=30) as resp:
            return HTTPResp(resp.status, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, err.read())


def parse_obj(resp: HTTPResp) -> dict[str, object]:
    try:
        obj = json.loads(resp.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return obj if isinstance(obj, dict) else {}


def adm_hdrs(sess: AdminSess) -> dict[str, str]:
    return {"X-CSRF-Token": sess.csrf} if sess.csrf else {}


def login_admin(admin_url: str, user: str, password: str, insecure: bool) -> AdminSess:
    opener, cj = make_opener(insecure)
    resp = http_json(
        opener,
        "POST",
        f"{admin_url}/admin/login",
        payload={"login": user, "password": password},
    )
    record("admin_login", resp.status in (200, 204), f"status={resp.status}")
    return AdminSess(opener=opener, csrf=cookie_val(cj, "hermex_admin_csrf"))


def login_webmail(base_url: str, user: str, password: str, label: str, insecure: bool) -> urllib.request.OpenerDirector:
    opener, _cj = make_opener(insecure)
    resp = http_json(
        opener,
        "POST",
        f"{base_url}/api/v1/auth/login",
        payload={"email": user, "password": password},
    )
    record(label, resp.status == 200, f"status={resp.status}")
    return opener


def extract_mcp_text(res: dict[str, object]) -> str:
    content = res.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        return str(content[0].get("text", ""))
    return str(res)


def mcp_call(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    token: str,
    tool: str,
    args: dict[str, object],
) -> tuple[bool, str]:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    resp = http_json(opener, "POST", f"{admin_url}/admin/mcp", headers=hdrs, payload=body)
    text = resp.body.decode("utf-8", errors="replace")
    if resp.status != 200:
        return False, f"HTTP {resp.status}: {text[:160]}"
    for line in text.splitlines():
        if line.startswith("data:"):
            text = line[5:].strip()
            break
    parsed = parse_obj(HTTPResp(resp.status, text.encode("utf-8")))
    res = parsed.get("result")
    if not isinstance(res, dict):
        return False, text[:160]
    return not bool(res.get("isError")), extract_mcp_text(res)


def build_zip(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, text in entries.items():
            zf.writestr(name, text.encode("utf-8"))
    return buf.getvalue()


def sample_msg1_bytes(tag: str, user: str) -> bytes:
    docx = build_zip({
        "word/document.xml": (
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body><w:p><w:r><w:t>Hello E2E Docx</w:t></w:r></w:p></w:body></w:document>'
        ),
    })
    xlsx = build_zip({
        "xl/workbook.xml": (
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>'
        ),
        "xl/_rels/workbook.xml.rels": (
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>'
        ),
        "xl/worksheets/sheet1.xml": (
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Revenue</t></is></c></row></sheetData></worksheet>'
        ),
    })
    pptx = build_zip({
        "ppt/slides/slide1.xml": (
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            '<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide One E2E</a:t></a:r></a:p>'
            '</p:txBody></p:sp></p:spTree></p:cSld></p:sld>'
        ),
    })
    msg = EmailMessage(policy=email.policy.SMTP)
    msg["From"] = user
    msg["To"] = user
    msg["Subject"] = f"DocPreview {tag}"
    msg["Message-ID"] = f"<{tag}-1@hermesdns.com>"
    msg.set_content("First message with documents and code.")
    msg.add_attachment(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n", maintype="application", subtype="pdf", filename="spec.pdf")
    msg.add_attachment(docx, maintype="application", subtype="vnd.openxmlformats-officedocument.wordprocessingml.document", filename="plan.docx")
    msg.add_attachment(xlsx, maintype="application", subtype="vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename="budget.xlsx")
    msg.add_attachment(pptx, maintype="application", subtype="vnd.openxmlformats-officedocument.presentationml.presentation", filename="deck.pptx")
    msg.add_attachment(b"package main\nfunc main() {}\n", maintype="text", subtype="plain", filename="app.go")
    return msg.as_bytes()


def sample_msg2_bytes(tag: str, user: str) -> bytes:
    inner = (
        "From: nested@example.com\r\n"
        "To: receiver@example.com\r\n"
        "Subject: Nested Safe Mail\r\n"
        "Content-Type: text/html; charset=utf-8\r\n\r\n"
        "<html><body><p>Safe Body</p><script>alert(1)</script></body></html>\r\n"
    ).encode("utf-8")
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
        f"UID:{tag}-evt\r\nSUMMARY:E2E Review\r\n"
        "DTSTART:20261221T090000Z\r\nDTEND:20261221T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode("utf-8")
    vcf = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:E2E Contact\r\nEMAIL:e2e@example.com\r\nEND:VCARD\r\n".encode("utf-8")
    msg = EmailMessage(policy=email.policy.SMTP)
    msg["From"] = user
    msg["To"] = user
    msg["Subject"] = f"Re: DocPreview {tag}"
    msg["Message-ID"] = f"<{tag}-2@hermesdns.com>"
    msg["In-Reply-To"] = f"<{tag}-1@hermesdns.com>"
    msg["References"] = f"<{tag}-1@hermesdns.com>"
    msg.set_content("Second message with mail and PIM items.")
    msg.add_attachment(inner, maintype="message", subtype="rfc822", filename="nested.eml")
    msg.add_attachment(ics, maintype="text", subtype="calendar", filename="meeting.ics")
    msg.add_attachment(vcf, maintype="text", subtype="vcard", filename="contact.vcf")
    return msg.as_bytes()


def import_and_find(wm: urllib.request.OpenerDirector, base_url: str, raw: bytes, folder: str, marker: str) -> str:
    b64 = base64.b64encode(raw).decode("ascii")
    r_imp = http_json(wm, "POST", f"{base_url}/api/v1/mail/import", payload={"file": b64, "folder": folder})
    if r_imp.status not in (200, 201):
        return ""
    imp_obj = parse_obj(r_imp)
    uid = imp_obj.get("uid")
    if isinstance(uid, int) and uid > 0:
        return f"{folder}:{uid}"
    r_list = http_json(wm, "GET", f"{base_url}/api/v1/mail/{folder}")
    emails = parse_obj(r_list).get("emails")
    if not isinstance(emails, list):
        return ""
    for em in emails:
        if isinstance(em, dict) and marker in str(em.get("subject", "")) and isinstance(em.get("id"), str):
            return str(em["id"])
    return ""


def delete_msg(wm: urllib.request.OpenerDirector, base_url: str, msg_id: str) -> None:
    if msg_id:
        q = urllib.parse.urlencode({"id": msg_id})
        http_json(wm, "DELETE", f"{base_url}/api/v1/mail/delete?{q}")


def verify_admin_and_mcp(admin_url: str, sess: AdminSess) -> None:
    hdrs = adm_hdrs(sess)
    orig_resp = http_json(sess.opener, "GET", f"{admin_url}/admin/document-preview-settings", headers=hdrs)
    orig = parse_obj(orig_resp)
    record("admin_get_doc_preview_settings", orig_resp.status == 200 and "max_code_lines" in orig, f"status={orig_resp.status}")
    secret = f"e2e-oo-secret-{int(time.time())}"
    try:
        put1 = http_json(
            sess.opener,
            "PUT",
            f"{admin_url}/admin/document-preview-settings",
            headers=hdrs,
            payload={
                "enabled": True,
                "max_code_lines": 3500,
                "onlyoffice_enabled": True,
                "onlyoffice_url": "https://docs.example.test",
                "onlyoffice_jwt_secret": secret,
            },
        )
        raw1 = put1.body.decode("utf-8", errors="replace")
        obj1 = parse_obj(put1)
        record(
            "admin_put_secret_masked",
            put1.status == 200 and bool(obj1.get("onlyoffice_jwt_secret_set")) and secret not in raw1,
            f"status={put1.status}",
        )
        put2 = http_json(sess.opener, "PUT", f"{admin_url}/admin/document-preview-settings", headers=hdrs, payload={"max_code_lines": 3600})
        obj2 = parse_obj(put2)
        record("admin_put_secret_preserved", put2.status == 200 and bool(obj2.get("onlyoffice_jwt_secret_set")), f"status={put2.status}")
        run_mcp_checks(admin_url, sess, secret)
    finally:
        restore_admin_settings(admin_url, sess, orig)


def restore_admin_settings(admin_url: str, sess: AdminSess, orig: dict[str, object]) -> None:
    payload: dict[str, object] = {
        "enabled": bool(orig.get("enabled", True)),
        "max_file_bytes": int(str(orig.get("max_file_bytes", 10485760))),
        "allow_pdf": bool(orig.get("allow_pdf", True)),
        "allow_office": bool(orig.get("allow_office", True)),
        "allow_eml": bool(orig.get("allow_eml", True)),
        "allow_calendar_contact": bool(orig.get("allow_calendar_contact", True)),
        "allow_code": bool(orig.get("allow_code", True)),
        "allow_images": bool(orig.get("allow_images", True)),
        "max_code_lines": int(str(orig.get("max_code_lines", 2000))),
        "onlyoffice_enabled": bool(orig.get("onlyoffice_enabled", False)),
        "onlyoffice_url": str(orig.get("onlyoffice_url", "")),
        "onlyoffice_public_base_url": str(orig.get("onlyoffice_public_base_url", "")),
        "onlyoffice_allow_internal": bool(orig.get("onlyoffice_allow_internal", False)),
        "clear_onlyoffice_jwt_secret": True,
    }
    resp = http_json(sess.opener, "PUT", f"{admin_url}/admin/document-preview-settings", headers=adm_hdrs(sess), payload=payload)
    record("restore_doc_preview_settings", resp.status == 200, f"status={resp.status}")


def run_mcp_checks(admin_url: str, sess: AdminSess, secret: str) -> None:
    hdrs = adm_hdrs(sess)
    tok_resp = http_json(
        sess.opener,
        "POST",
        f"{admin_url}/admin/mcp-tokens",
        headers=hdrs,
        payload={"name": f"e2e-docprev-mcp-{int(time.time())}", "scope": "read", "expires_days": 1},
    )
    tok_obj = parse_obj(tok_resp)
    info = tok_obj.get("info")
    tok_id = int(str(info.get("id", "0"))) if isinstance(info, dict) else 0
    tok = str(tok_obj.get("token", ""))
    record("create_mcp_token", tok_resp.status in (200, 201) and bool(tok), f"status={tok_resp.status}")
    try:
        ok1, txt1 = mcp_call(sess.opener, admin_url, tok, "show_document_preview_settings", {})
        record("mcp_show_doc_preview_settings", ok1 and "max_code_lines" in txt1 and secret not in txt1, txt1[:80])
        ok2, txt2 = mcp_call(sess.opener, admin_url, tok, "show_system_settings", {})
        record("mcp_show_system_settings", ok2 and "document_preview_settings" in txt2 and secret not in txt2, "checked")
    finally:
        if tok_id > 0:
            del_r = http_json(sess.opener, "DELETE", f"{admin_url}/admin/mcp-tokens/{tok_id}", headers=hdrs)
            record("cleanup_mcp_token", del_r.status in (200, 204), f"id={tok_id}")


def check_preview_item(wm: urllib.request.OpenerDirector, base_url: str, msg_id: str, idx: int, want_kind: str, marker: str = "") -> None:
    q = urllib.parse.urlencode({"id": msg_id, "index": str(idx)})
    resp = http_json(wm, "GET", f"{base_url}/api/v1/mail/attachment/preview?{q}")
    obj = parse_obj(resp)
    html = str(obj.get("sandboxHtml", ""))
    ok = resp.status == 200 and bool(obj.get("previewable")) and obj.get("kind") == want_kind
    if marker:
        ok = ok and marker in html
    if want_kind == "eml":
        ok = ok and "<script" not in html.lower()
    record(f"preview_{want_kind}", ok, f"status={resp.status} kind={obj.get('kind')}")


def verify_gallery_and_zip(wm: urllib.request.OpenerDirector, base_url: str, id1: str, id2: str) -> None:
    q = urllib.parse.urlencode({"id": id1})
    g_resp = http_json(wm, "GET", f"{base_url}/api/v1/mail/conversation-attachments?{q}")
    g_obj = parse_obj(g_resp)
    total = int(str(g_obj.get("total", "0")))
    record("gallery_collects_conversation", g_resp.status == 200 and total == 8, f"status={g_resp.status} total={total}")
    z_resp = http_json(
        wm,
        "POST",
        f"{base_url}/api/v1/mail/conversation-attachments/zip",
        payload={"items": [{"messageId": id1, "index": 0}, {"messageId": id2, "index": 0}]},
    )
    ok_zip = False
    if z_resp.status == 200:
        with zipfile.ZipFile(io.BytesIO(z_resp.body), "r") as zf:
            ok_zip = sorted(zf.namelist()) == ["nested.eml", "spec.pdf"]
    record("gallery_multi_message_zip", ok_zip, f"status={z_resp.status}")


def run_webmail_flow(base_url: str, wm: urllib.request.OpenerDirector, peer: urllib.request.OpenerDirector | None, user: str) -> None:
    tag = f"docprev-{int(time.time())}"
    id1 = import_and_find(wm, base_url, sample_msg1_bytes(tag, user), "inbox", f"DocPreview {tag}")
    id2 = import_and_find(wm, base_url, sample_msg2_bytes(tag, user), "sent", f"Re: DocPreview {tag}")
    record("seed_conversation_messages", bool(id1) and bool(id2), f"id1={id1} id2={id2}")
    try:
        if id1 and id2:
            check_preview_item(wm, base_url, id1, 0, "pdf")
            check_preview_item(wm, base_url, id1, 1, "docx", "Hello E2E Docx")
            check_preview_item(wm, base_url, id1, 2, "xlsx", "Revenue")
            check_preview_item(wm, base_url, id1, 3, "pptx", "Slide One E2E")
            check_preview_item(wm, base_url, id1, 4, "code", "package")
            check_preview_item(wm, base_url, id2, 0, "eml", "Safe Body")
            check_preview_item(wm, base_url, id2, 1, "ics", "E2E Review")
            check_preview_item(wm, base_url, id2, 2, "vcf", "E2E Contact")
            verify_gallery_and_zip(wm, base_url, id1, id2)
            if peer is not None:
                q = urllib.parse.urlencode({"id": id1, "index": "0"})
                r_idor = http_json(peer, "GET", f"{base_url}/api/v1/mail/attachment/preview?{q}")
                record("cross_user_idor_blocked", r_idor.status in (403, 404), f"status={r_idor.status}")
    finally:
        delete_msg(wm, base_url, id1)
        delete_msg(wm, base_url, id2)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Live E2E test for document preview and Attachment Gallery")
    p.add_argument("--admin-url", required=True)
    p.add_argument("--base-url", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-password", required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--peer-user", default="")
    p.add_argument("--peer-password", default="")
    p.add_argument("--insecure", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    admin_url = args.admin_url.rstrip("/")
    base_url = args.base_url.rstrip("/")
    sess = login_admin(admin_url, args.admin_user, args.admin_password, args.insecure)
    wm = login_webmail(base_url, args.user, args.password, "webmail_login", args.insecure)
    peer: urllib.request.OpenerDirector | None = None
    if args.peer_user and args.peer_password:
        peer = login_webmail(base_url, args.peer_user, args.peer_password, "peer_webmail_login", args.insecure)
    verify_admin_and_mcp(admin_url, sess)
    run_webmail_flow(base_url, wm, peer, args.user)
    failed = [name for name, ok, _detail in RESULTS if not ok]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
