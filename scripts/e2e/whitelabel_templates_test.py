#!/usr/bin/env python3
"""Live E2E verification for multi-tenant white-label branding, uploaded assets, and system email templates."""

from __future__ import annotations

import argparse
import json
import ssl
import sys
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


SAFE_SVG = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" fill="#0f766e"/></svg>'
HOSTILE_SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'


def make_opener(insecure: bool) -> urllib.request.OpenerDirector:
    jar = http.cookiejar.CookieJar()
    handlers: list[Any] = [urllib.request.HTTPCookieProcessor(jar)]
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def req_raw(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    hdrs = {"Accept": "application/json"}
    data = None
    if body is not None:
        hdrs["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if headers:
        hdrs.update(headers)
    code, _, raw = req_raw(opener, method, url, data=data, headers=hdrs)
    text = raw.decode("utf-8", "replace")
    try:
        return code, json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        return code, text


def admin_login(opener: urllib.request.OpenerDirector, admin_url: str, user: str, password: str) -> str:
    form = urllib.parse.urlencode({"login": user, "password": password}).encode("utf-8")
    code, _, _ = req_raw(
        opener, "POST", f"{admin_url}/admin/ui/login",
        data=form, headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert code in (200, 302, 303), f"admin login status {code}"
    for handler in opener.handlers:
        if isinstance(handler, urllib.request.HTTPCookieProcessor):
            for ck in handler.cookiejar:
                if ck.name == "hermex_admin_csrf":
                    return ck.value
    raise AssertionError("missing hermex_admin_csrf cookie")


def main() -> int:
    parser = argparse.ArgumentParser(description="White-label & system email template live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--domain", default="hermesdns.com")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    admin_op = make_opener(args.insecure)
    pub_op = make_opener(args.insecure)
    csrf = admin_login(admin_op, args.admin_url.rstrip("/"), args.admin_user, args.admin_password)
    hdrs = {"X-CSRF-Token": csrf}

    code, doms = req_json(admin_op, "GET", f"{args.admin_url.rstrip('/')}/admin/domains", headers=hdrs)
    assert code == 200, f"list domains failed: {code} {doms}"
    dom_list = doms if isinstance(doms, list) else doms.get("domains", [])
    dom = next(
        (d for d in dom_list if str(d.get("Name") or d.get("name") or d.get("domainname") or "").lower() == args.domain.lower()),
        None,
    )
    assert dom is not None, f"domain {args.domain} not found"
    dom_id = int(dom.get("ID") or dom.get("id") or 0)

    uploaded = False
    tpl_saved = False
    lang_tpls_saved: list[str] = []
    try:
        # 1. Hostile SVG upload must be rejected (400).
        bad_code, _, _ = req_raw(
            admin_op, "POST", f"{args.admin_url.rstrip('/')}/admin/branding/assets/domain/{dom_id}/favicon",
            data=HOSTILE_SVG, headers={"X-CSRF-Token": csrf, "Content-Type": "image/svg+xml"},
        )
        assert bad_code == 400, f"expected 400 for hostile SVG, got {bad_code}"
        print("[PASS] 1. Hostile SVG rejected (400)")

        # 2. Safe SVG favicon upload succeeds and is served with sandbox CSP + ETag/304.
        up_code, _, up_body = req_raw(
            admin_op, "POST", f"{args.admin_url.rstrip('/')}/admin/branding/assets/domain/{dom_id}/favicon",
            data=SAFE_SVG, headers={"X-CSRF-Token": csrf, "Content-Type": "image/svg+xml"},
        )
        assert up_code == 201, f"upload favicon failed: {up_code} {up_body!r}"
        uploaded = True
        asset = json.loads(up_body.decode("utf-8"))
        print("[PASS] 2. Safe SVG favicon uploaded")

        get_code, get_hdrs, _ = req_raw(pub_op, "GET", f"{args.base_url.rstrip('/')}{asset['url']}")
        assert get_code == 200, f"fetch asset failed: {get_code}"
        assert "sandbox" in get_hdrs.get("content-security-policy", ""), f"missing sandbox CSP: {get_hdrs}"
        etag = get_hdrs.get("etag", "")
        nm_code, _, _ = req_raw(pub_op, "GET", f"{args.base_url.rstrip('/')}{asset['url']}", headers={"If-None-Match": etag})
        assert nm_code == 304, f"expected 304 for matching ETag, got {nm_code}"
        print("[PASS] 3. Public asset served with sandbox CSP and ETag 304")

        # 3. /api/v1/branding returns uploaded favicon URL.
        b_code, b_json = req_json(pub_op, "GET", f"{args.base_url.rstrip('/')}/api/v1/branding?domain={urllib.parse.quote(args.domain)}")
        assert b_code == 200 and b_json.get("favicon_url") == asset["url"], f"branding missing favicon: {b_code} {b_json}"
        print("[PASS] 4. Branding endpoint exposes effective favicon URL")

        # 4. Unsafe HTML template rejected (400).
        bad_tpl = {
            "scope_type": "domain", "scope_id": dom_id, "kind": "welcome", "enabled": True,
            "subject_template": "Hi", "html_template": "<script>alert(1)</script>", "text_template": "Hi",
        }
        bt_code, bt_body = req_json(admin_op, "PUT", f"{args.admin_url.rstrip('/')}/admin/email-templates", bad_tpl, hdrs)
        assert bt_code == 400, f"expected 400 for unsafe template, got {bt_code} {bt_body}"
        print("[PASS] 5. Unsafe email template rejected (400)")

        # 5. Safe template save + preview succeed.
        good_tpl = {
            "scope_type": "domain", "scope_id": dom_id, "kind": "welcome", "enabled": True,
            "subject_template": "Welcome E2E {{.UserName}}",
            "html_template": "<p>Hello {{.UserName}} from {{.Branding.AppName}}</p>",
            "text_template": "Hello {{.UserName}}",
        }
        gt_code, gt_body = req_json(admin_op, "PUT", f"{args.admin_url.rstrip('/')}/admin/email-templates", good_tpl, hdrs)
        assert gt_code == 200, f"save template failed: {gt_code} {gt_body}"
        tpl_saved = True
        pv_code, pv_body = req_json(
            admin_op, "POST", f"{args.admin_url.rstrip('/')}/admin/email-templates/preview",
            {"domain": args.domain, "kind": "welcome", "subject_template": good_tpl["subject_template"],
             "html_template": good_tpl["html_template"], "text_template": good_tpl["text_template"]},
            hdrs,
        )
        assert pv_code == 200 and "Alice Kaya" in pv_body.get("Subject", ""), f"preview failed: {pv_code} {pv_body}"
        print("[PASS] 6. System email template saved and previewed")

        # 6. Admin UI page renders cleanly with language controls.
        ui_code, _, ui_body = req_raw(admin_op, "GET", f"{args.admin_url.rstrip('/')}/admin/ui/email-templates")
        assert ui_code == 200 and b"email-templates/settings" in ui_body and b'name="lang"' in ui_body, f"UI page failed: {ui_code}"
        print("[PASS] 7. Admin UI email templates page rendered with lang selector")

        # 7. Per-language security_alert overrides (TR/EN isolation + invalid lang rejection).
        bad_lang_tpl = {
            "scope_type": "domain", "scope_id": dom_id, "kind": "security_alert", "lang": "de", "enabled": True,
            "subject_template": "Bad", "html_template": "<p>Bad</p>", "text_template": "Bad",
        }
        bl_code, _ = req_json(admin_op, "PUT", f"{args.admin_url.rstrip('/')}/admin/email-templates", bad_lang_tpl, hdrs)
        assert bl_code == 400, f"expected 400 for unsupported lang, got {bl_code}"
        for lang, subj in (("tr", "TR E2E Güvenlik {{.Reason}}"), ("en", "EN E2E Security {{.Reason}}")):
            payload = {
                "scope_type": "domain", "scope_id": dom_id, "kind": "security_alert", "lang": lang, "enabled": True,
                "subject_template": subj, "html_template": f"<p>{lang.upper()} {{{{.Reason}}}}</p>", "text_template": f"{lang.upper()} {{{{.Reason}}}}",
            }
            sc, sb = req_json(admin_op, "PUT", f"{args.admin_url.rstrip('/')}/admin/email-templates", payload, hdrs)
            assert sc == 200, f"save {lang} security_alert failed: {sc} {sb}"
            lang_tpls_saved.append(lang)
        lt_code, lt_body = req_json(admin_op, "GET", f"{args.admin_url.rstrip('/')}/admin/email-templates?scope_type=domain&scope_id={dom_id}&kind=security_alert&lang=tr", headers=hdrs)
        assert lt_code == 200 and len(lt_body) == 1 and lt_body[0].get("lang") == "tr", f"list tr failed: {lt_code} {lt_body}"
        pt_code, pt_body = req_json(
            admin_op, "POST", f"{args.admin_url.rstrip('/')}/admin/email-templates/preview",
            {"domain": args.domain, "kind": "security_alert", "lang": "tr"}, hdrs,
        )
        pt_subj = str(pt_body.get("Subject", ""))
        assert pt_code == 200 and "Güvenlik uyarısı:" in pt_subj and "Yeni cihazdan giriş" in pt_subj, f"TR preview failed: {pt_code} {pt_body}"
        req_raw(admin_op, "DELETE", f"{args.admin_url.rstrip('/')}/admin/email-templates/domain/{dom_id}/security_alert?lang=tr", headers=hdrs)
        lang_tpls_saved.remove("tr")
        le_code, le_body = req_json(admin_op, "GET", f"{args.admin_url.rstrip('/')}/admin/email-templates?scope_type=domain&scope_id={dom_id}&kind=security_alert&lang=en", headers=hdrs)
        assert le_code == 200 and len(le_body) == 1 and le_body[0].get("lang") == "en", f"EN should remain after deleting TR: {le_code} {le_body}"
        print("[PASS] 8. Per-language security_alert TR/EN overrides verified")
        print("[PASS] 9. All white-label and template E2E checks passed")
        return 0
    finally:
        for lang in list(lang_tpls_saved):
            req_raw(admin_op, "DELETE", f"{args.admin_url.rstrip('/')}/admin/email-templates/domain/{dom_id}/security_alert?lang={lang}", headers=hdrs)
        if tpl_saved:
            req_raw(admin_op, "DELETE", f"{args.admin_url.rstrip('/')}/admin/email-templates/domain/{dom_id}/welcome", headers=hdrs)
        if uploaded:
            req_raw(admin_op, "DELETE", f"{args.admin_url.rstrip('/')}/admin/branding/assets/domain/{dom_id}/favicon", headers=hdrs)


if __name__ == "__main__":
    sys.exit(main())
