#!/usr/bin/env python3
"""Live E2E suite for Prometheus /admin/metrics, OpenTelemetry settings, alerts, UI, and MCP."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import secrets
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


@dataclass(frozen=True)
class HTTPResp:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass
class TempObsState:
    target_id: int = 0
    rule_id: int = 0
    mcp_token_id: int = 0
    orig_settings: dict[str, object] | None = None
    rotated_token: bool = False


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


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cj),
        NoRedirectHandler(),
    )
    return opener, cj


def http_req(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> HTTPResp:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=15) as resp:
            return HTTPResp(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return HTTPResp(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


def admin_login(opener: urllib.request.OpenerDirector, cj: http.cookiejar.CookieJar, admin_url: str, user: str, password: str) -> str:
    payload = json.dumps({"login": user, "password": password}).encode()
    resp = http_req(opener, "POST", admin_url + "/admin/login", payload, {"Content-Type": "application/json"})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")
    for ck in cj:
        if ck.name == "hermex_admin_csrf":
            return ck.value
    raise RuntimeError("missing hermex_admin_csrf cookie after admin login")


def admin_api(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    method: str,
    path: str,
    body_obj: object | None = None,
) -> HTTPResp:
    hdrs = {"X-CSRF-Token": csrf}
    data: bytes | None = None
    if body_obj is not None:
        hdrs["Content-Type"] = "application/json"
        data = json.dumps(body_obj).encode()
    return http_req(opener, method, admin_url + path, data, hdrs)


def mcp_call(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    token: str,
    method: str,
    params: dict[str, object],
    req_id: int,
) -> dict[str, object]:
    payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode()
    hdrs = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    resp = http_req(opener, "POST", admin_url + "/admin/mcp", payload, hdrs)
    if resp.status != 200:
        raise RuntimeError(f"MCP {method} HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")
    raw = resp.body.decode("utf-8", "replace").strip()
    if raw.startswith("event:") or "\ndata:" in raw:
        for line in raw.splitlines():
            if line.startswith("data:"):
                raw = line[len("data:") :].strip()
                break
    return json.loads(raw)


def test_settings_and_metrics(
    opener: urllib.request.OpenerDirector,
    raw_opener: urllib.request.OpenerDirector,
    admin_url: str,
    csrf: str,
    tmp: TempObsState,
) -> None:
    resp = admin_api(opener, admin_url, csrf, "GET", "/admin/observability/settings")
    if resp.status != 200:
        record("GET observability settings", False, f"HTTP {resp.status}")
        return
    orig = json.loads(resp.body.decode())
    tmp.orig_settings = orig
    record("GET observability settings", "metrics_enabled" in orig and "otel_sample_rate" in orig, "loaded")

    ssrf_resp = admin_api(
        opener,
        admin_url,
        csrf,
        "PUT",
        "/admin/observability/settings",
        {"otel_enabled": True, "otel_endpoint": "http://127.0.0.1:4318/v1/traces", "otel_allow_internal": False},
    )
    record("SSRF refusal on internal OTLP endpoint", ssrf_resp.status == 400, f"HTTP {ssrf_resp.status}")

    upd_resp = admin_api(
        opener,
        admin_url,
        csrf,
        "PUT",
        "/admin/observability/settings",
        {"metrics_enabled": True, "metrics_domain_labels": True},
    )
    record("Enable federated /admin/metrics", upd_resp.status == 200, f"HTTP {upd_resp.status}")

    rot_resp = admin_api(opener, admin_url, csrf, "POST", "/admin/observability/metrics-token/rotate")
    rot_ok = rot_resp.status == 200
    bearer_tok = ""
    if rot_ok:
        tok_obj = json.loads(rot_resp.body.decode())
        bearer_tok = str(tok_obj.get("token", ""))
        rot_ok = bearer_tok.startswith("hxm_")
        tmp.rotated_token = rot_ok
    record("Rotate metrics bearer token", rot_ok, f"HTTP {rot_resp.status}")

    unauth = http_req(raw_opener, "GET", admin_url + "/admin/metrics")
    bad_tok = http_req(raw_opener, "GET", admin_url + "/admin/metrics", headers={"Authorization": "Bearer hxm_invalid"})
    record("/admin/metrics rejects unauth and bad bearer", unauth.status == 401 and bad_tok.status == 401, f"{unauth.status}/{bad_tok.status}")

    if bearer_tok:
        good = http_req(raw_opener, "GET", admin_url + "/admin/metrics", headers={"Authorization": f"Bearer {bearer_tok}"})
        txt = good.body.decode("utf-8", "replace")
        has_prom = (
            good.status == 200
            and "hermex_build_info" in txt
            and "hermex_daemon_up" in txt
            and "hermex_alert_rules_total" in txt
        )
        record("GET /admin/metrics federated scrape", has_prom, f"HTTP {good.status} bytes={len(txt)}")


def test_alerts_and_ui(opener: urllib.request.OpenerDirector, admin_url: str, csrf: str, tmp: TempObsState) -> None:
    ssrf_t = admin_api(
        opener,
        admin_url,
        csrf,
        "POST",
        "/admin/alerts/targets",
        {"name": "E2E SSRF", "kind": "webhook", "url": "http://169.254.169.254/latest", "allow_internal": False},
    )
    record("SSRF refusal on alert target URL", ssrf_t.status == 400, f"HTTP {ssrf_t.status}")

    suffix = secrets.token_hex(4)
    tgt_resp = admin_api(
        opener,
        admin_url,
        csrf,
        "POST",
        "/admin/alerts/targets",
        {"name": f"e2e-target-{suffix}", "kind": "webhook", "url": "https://hooks.example.com/hermex-e2e", "secret": "e2e-secret", "enabled": True},
    )
    tgt_ok = tgt_resp.status == 201
    if tgt_ok:
        tgt_obj = json.loads(tgt_resp.body.decode())
        tmp.target_id = int(tgt_obj["id"])
        tgt_ok = "e2e-secret" not in tgt_resp.body.decode() and tgt_obj.get("secret_set") is True
    record("Alert target create + secret redaction", tgt_ok, f"HTTP {tgt_resp.status}")

    if tmp.target_id:
        rule_resp = admin_api(
            opener,
            admin_url,
            csrf,
            "POST",
            "/admin/alerts/rules",
            {
                "name": f"e2e-rule-{suffix}",
                "metric": "daemon_down",
                "operator": "gt",
                "threshold": 9999,
                "severity": "warning",
                "enabled": True,
                "target_ids": [tmp.target_id],
            },
        )
        rule_ok = rule_resp.status == 201
        if rule_ok:
            tmp.rule_id = int(json.loads(rule_resp.body.decode())["id"])
        record("Alert rule create", rule_ok, f"HTTP {rule_resp.status}")

        eval_resp = admin_api(opener, admin_url, csrf, "POST", "/admin/alerts/evaluate")
        eval_ok = eval_resp.status == 200 and json.loads(eval_resp.body.decode()).get("evaluated", 0) >= 1
        record("Alert evaluation run", eval_ok, f"HTTP {eval_resp.status}")

        ev_resp = admin_api(opener, admin_url, csrf, "GET", "/admin/alerts/events?limit=10")
        record("List alert events", ev_resp.status == 200 and isinstance(json.loads(ev_resp.body.decode()), list), f"HTTP {ev_resp.status}")

    ui_resp = admin_api(opener, admin_url, csrf, "GET", "/admin/ui/observability")
    ui_body = ui_resp.body.decode("utf-8", "replace")
    record("GET /admin/ui/observability renders", ui_resp.status == 200 and "/admin/ui/observability/settings" in ui_body, f"HTTP {ui_resp.status}")


def test_mcp_and_gateway_trace(
    opener: urllib.request.OpenerDirector,
    raw_opener: urllib.request.OpenerDirector,
    admin_url: str,
    base_url: str,
    csrf: str,
    tmp: TempObsState,
) -> None:
    tok_resp = admin_api(
        opener,
        admin_url,
        csrf,
        "POST",
        "/admin/mcp-tokens",
        {"name": f"e2e-obs-{secrets.token_hex(3)}", "scope": "read"},
    )
    if tok_resp.status != 201:
        record("MCP observability tools", False, f"token create HTTP {tok_resp.status}")
        return
    tok_obj = json.loads(tok_resp.body.decode())
    mcp_tok = str(tok_obj["token"])
    tmp.mcp_token_id = int(tok_obj["info"]["id"])

    init_res = mcp_call(raw_opener, admin_url, mcp_tok, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e-obs", "version": "1.0"}}, 1)
    call_res = mcp_call(raw_opener, admin_url, mcp_tok, "tools/call", {"name": "show_observability_settings", "arguments": {}}, 2)
    mcp_ok = "result" in init_res and "result" in call_res and not call_res["result"].get("isError", False)  # type: ignore[union-attr]
    record("MCP show_observability_settings", mcp_ok, "ok")

    if base_url:
        tid = secrets.token_hex(16)
        sid = secrets.token_hex(8)
        gw_resp = http_req(
            raw_opener,
            "GET",
            base_url.rstrip("/") + "/",
            headers={"traceparent": f"00-{tid}-{sid}-01"},
        )
        req_id = gw_resp.headers.get("x-request-id", "")
        record("Gateway W3C traceparent request handling", gw_resp.status in (200, 301, 302, 404) and len(req_id) > 0, f"HTTP {gw_resp.status} req_id={req_id}")


def cleanup(opener: urllib.request.OpenerDirector, admin_url: str, csrf: str, tmp: TempObsState) -> None:
    if tmp.rule_id:
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/alerts/rules/{tmp.rule_id}")
    if tmp.target_id:
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/alerts/targets/{tmp.target_id}")
    if tmp.mcp_token_id:
        admin_api(opener, admin_url, csrf, "DELETE", f"/admin/mcp-tokens/{tmp.mcp_token_id}")
    if tmp.rotated_token:
        admin_api(opener, admin_url, csrf, "POST", "/admin/observability/metrics-token/revoke")
    if tmp.orig_settings is not None:
        restore = {
            "metrics_enabled": tmp.orig_settings.get("metrics_enabled", False),
            "metrics_domain_labels": tmp.orig_settings.get("metrics_domain_labels", False),
            "otel_enabled": tmp.orig_settings.get("otel_enabled", False),
            "otel_endpoint": tmp.orig_settings.get("otel_endpoint", ""),
            "otel_sample_rate": tmp.orig_settings.get("otel_sample_rate", 0.1),
            "otel_service_prefix": tmp.orig_settings.get("otel_service_prefix", "hermex"),
            "otel_insecure": tmp.orig_settings.get("otel_insecure", False),
            "otel_allow_internal": tmp.orig_settings.get("otel_allow_internal", False),
            "alert_eval_interval_sec": tmp.orig_settings.get("alert_eval_interval_sec", 30),
            "alert_history_retention_days": tmp.orig_settings.get("alert_history_retention_days", 30),
        }
        admin_api(opener, admin_url, csrf, "PUT", "/admin/observability/settings", restore)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E suite for hermEX Observability (Metrics, Tracing, Alerts)")
    parser.add_argument("--admin-url", required=True, help="Admin panel base URL (e.g. https://admin.hermesdns.com)")
    parser.add_argument("--admin-user", required=True, help="SystemAdmin email")
    parser.add_argument("--admin-password", required=True, help="SystemAdmin password")
    parser.add_argument("--base-url", default="", help="Optional gateway base URL for W3C traceparent test")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS verification")
    args = parser.parse_args()

    admin_url = args.admin_url.rstrip("/")
    opener, cj = build_opener(args.insecure)
    raw_opener, _ = build_opener(args.insecure)
    tmp = TempObsState()
    csrf = ""
    try:
        csrf = admin_login(opener, cj, admin_url, args.admin_user, args.admin_password)
        test_settings_and_metrics(opener, raw_opener, admin_url, csrf, tmp)
        test_alerts_and_ui(opener, admin_url, csrf, tmp)
        test_mcp_and_gateway_trace(opener, raw_opener, admin_url, args.base_url, csrf, tmp)
    finally:
        if csrf:
            cleanup(opener, admin_url, csrf, tmp)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
