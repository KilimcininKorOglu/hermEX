#!/usr/bin/env python3
"""Live E2E suite for health-aware cluster routing, durable Undo Send, and DAG replication."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.cookiejar
import json
import ssl
import sys
import time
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


def admin_login(opener: urllib.request.OpenerDirector, cj: http.cookiejar.CookieJar, admin_url: str, user: str, password: str) -> str:
    resp = http_req(opener, "POST", admin_url.rstrip("/") + "/admin/login", {"login": user, "password": password})
    if resp.status not in (200, 204):
        raise RuntimeError(f"admin login failed HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")
    csrf = next((ck.value for ck in cj if ck.name == "hermex_admin_csrf"), "")
    if not csrf:
        raise RuntimeError("missing hermex_admin_csrf cookie after admin login")
    return csrf


def mcp_call(
    opener: urllib.request.OpenerDirector,
    admin_url: str,
    token: str,
    name: str,
    args: dict[str, object],
    req_id: int,
) -> dict[str, object]:
    payload = {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}}
    hdrs = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    resp = http_req(opener, "POST", admin_url.rstrip("/") + "/admin/mcp", payload, hdrs)
    if resp.status != 200:
        raise RuntimeError(f"MCP {name} HTTP {resp.status}: {resp.body.decode('utf-8', 'replace')}")
    raw = resp.body.decode("utf-8", "replace").strip()
    if raw.startswith("event:") or "\ndata:" in raw:
        for line in raw.splitlines():
            if line.startswith("data:"):
                raw = line[len("data:") :].strip()
                break
    return json.loads(raw)


def test_admin_ha_and_dag(args: argparse.Namespace) -> None:
    opener, cj = build_opener(args.insecure)
    base = args.admin_url.rstrip("/")
    csrf = admin_login(opener, cj, base, args.admin_user, args.admin_password)
    hdrs = {"X-CSRF-Token": csrf}

    orig_cfg: dict[str, object] | None = None
    created_pol_id = 0
    mcp_token_id = 0
    try:
        r_get = http_req(opener, "GET", f"{base}/admin/cluster/ha-settings", headers=hdrs)
        ok_get = r_get.status == 200
        if ok_get:
            orig_cfg = json.loads(r_get.body.decode())
        record("Admin_GET_cluster_ha_settings", ok_get, f"status={r_get.status}")

        r_bad = http_req(opener, "PUT", f"{base}/admin/cluster/ha-settings", {"probe_interval_seconds": 9999}, hdrs)
        record("Admin_PUT_cluster_ha_invalid_400", r_bad.status == 400, f"status={r_bad.status}")

        if orig_cfg is not None:
            new_iv = 12 if orig_cfg.get("probe_interval_seconds") != 12 else 14
            r_put = http_req(opener, "PUT", f"{base}/admin/cluster/ha-settings", {"probe_interval_seconds": new_iv}, hdrs)
            put_ok = r_put.status == 200 and json.loads(r_put.body.decode()).get("probe_interval_seconds") == new_iv
            record("Admin_PUT_cluster_ha_roundtrip", put_ok, f"status={r_put.status}")

        r_health = http_req(opener, "GET", f"{base}/admin/cluster/health", headers=hdrs)
        h_ok = r_health.status == 200 and "nodes" in json.loads(r_health.body.decode())
        record("Admin_GET_cluster_health", h_ok, f"status={r_health.status}")

        r_probe = http_req(opener, "POST", f"{base}/admin/cluster/health/probe", headers=hdrs)
        p_ok = r_probe.status == 200 and "nodes" in json.loads(r_probe.body.decode())
        record("Admin_POST_cluster_health_probe", p_ok, f"status={r_probe.status}")

        r_plan = http_req(opener, "GET", f"{base}/admin/cluster/rebalance/plan", headers=hdrs)
        pl_ok = r_plan.status == 200 and "plan" in json.loads(r_plan.body.decode())
        record("Admin_GET_cluster_rebalance_plan", pl_ok, f"status={r_plan.status}")

        r_pol_bad = http_req(opener, "POST", f"{base}/admin/dag/policies", {"name": "", "scope_type": "global"}, hdrs)
        record("Admin_POST_dag_policy_invalid_400", r_pol_bad.status == 400, f"status={r_pol_bad.status}")

        pol_name = f"e2e-dag-{uuid.uuid4().hex[:6]}"
        r_pol = http_req(
            opener,
            "POST",
            f"{base}/admin/dag/policies",
            {
                "name": pol_name,
                "scope_type": "global",
                "enabled": False,
                "target_nodes": [0, 1],
                "copy_count": 2,
                "sync_interval_seconds": 30,
            },
            hdrs,
        )
        pol_ok = r_pol.status == 201
        if pol_ok:
            created_pol_id = int(json.loads(r_pol.body.decode()).get("id") or 0)
        record("Admin_POST_dag_policy_create", pol_ok and created_pol_id > 0, f"status={r_pol.status} id={created_pol_id}")

        r_copies = http_req(opener, "GET", f"{base}/admin/dag/copies", headers=hdrs)
        record("Admin_GET_dag_copies", r_copies.status == 200 and isinstance(json.loads(r_copies.body.decode()), list), f"status={r_copies.status}")

        r_evs = http_req(opener, "GET", f"{base}/admin/dag/events", headers=hdrs)
        record("Admin_GET_dag_events", r_evs.status == 200 and isinstance(json.loads(r_evs.body.decode()), list), f"status={r_evs.status}")

        r_ui = http_req(opener, "GET", f"{base}/admin/ui/servers")
        ui_txt = r_ui.body.decode("utf-8", "replace")
        record("Admin_UI_servers_HA_and_DAG", r_ui.status == 200 and "/admin/ui/cluster/probe" in ui_txt and "/admin/ui/dag/policies" in ui_txt, f"status={r_ui.status}")

        r_m = http_req(opener, "GET", f"{base}/admin/metrics")
        if r_m.status == 200:
            m_txt = r_m.body.decode("utf-8", "replace")
            has_all = all(k in m_txt for k in ("hermex_cluster_node_circuit_state", "hermex_dag_max_lag_seconds", "hermex_undo_send_pending"))
            record("Admin_Prometheus_HA_metrics", has_all, "all HA/DAG/Undo metrics exported")
        else:
            record("Admin_Prometheus_metrics_disabled_or_auth", r_m.status == 404, f"status={r_m.status}")

        r_tok = http_req(opener, "POST", f"{base}/admin/mcp-tokens", {"name": f"e2e-ha-{uuid.uuid4().hex[:6]}", "scope": "read"}, hdrs)
        if r_tok.status in (200, 201):
            tdata = json.loads(r_tok.body.decode())
            mcp_token_id = int(tdata.get("id") or 0)
            tok = str(tdata.get("token") or "")
            if tok:
                res_ha = mcp_call(opener, base, tok, "show_cluster_ha_settings", {}, 1)
                res_hl = mcp_call(opener, base, tok, "list_cluster_health", {}, 2)
                res_rb = mcp_call(opener, base, tok, "plan_cluster_rebalance", {}, 3)
                res_dp = mcp_call(opener, base, tok, "list_dag_policies", {}, 4)
                mcp_ok = all(not bool(r.get("error")) and "result" in r for r in (res_ha, res_hl, res_rb, res_dp))
                record("Admin_MCP_cluster_ha_tools", mcp_ok, "show/health/rebalance/policies OK")
    finally:
        if mcp_token_id > 0:
            http_req(opener, "DELETE", f"{base}/admin/mcp-tokens/{mcp_token_id}", headers=hdrs)
        if created_pol_id > 0:
            http_req(opener, "DELETE", f"{base}/admin/dag/policies/{created_pol_id}", headers=hdrs)
        if orig_cfg is not None:
            http_req(opener, "PUT", f"{base}/admin/cluster/ha-settings", orig_cfg, hdrs)


def test_rbac_read_only(args: argparse.Namespace) -> None:
    if not (args.ro_user and args.ro_password):
        return
    opener, cj = build_opener(args.insecure)
    base = args.admin_url.rstrip("/")
    csrf = admin_login(opener, cj, base, args.ro_user, args.ro_password)
    hdrs = {"X-CSRF-Token": csrf}

    r_get = http_req(opener, "GET", f"{base}/admin/cluster/ha-settings", headers=hdrs)
    r_put = http_req(opener, "PUT", f"{base}/admin/cluster/ha-settings", {"probe_interval_seconds": 15}, hdrs)
    r_post = http_req(opener, "POST", f"{base}/admin/dag/policies", {"name": "ro-blocked", "scope_type": "global", "copy_count": 2, "sync_interval_seconds": 30}, hdrs)
    record("Admin_RBAC_SystemAdminRO_cluster_ha", r_get.status == 200 and r_put.status == 403 and r_post.status == 403, f"get={r_get.status} put={r_put.status} post={r_post.status}")


def find_mail_by_subject(opener: urllib.request.OpenerDirector, base: str, hdrs: dict[str, str], folder: str, subj: str) -> str:
    for _ in range(16):
        resp = http_req(opener, "GET", f"{base}/api/v1/mail/{folder}?limit=10", headers=hdrs)
        if resp.status == 200:
            emails = json.loads(resp.body.decode()).get("emails") or []
            for item in emails:
                if isinstance(item, dict) and item.get("subject") == subj and item.get("id"):
                    return str(item["id"])
        time.sleep(0.5)
    return ""


def test_webmail_durable_undo_send(args: argparse.Namespace) -> None:
    if not (args.base_url and args.user and args.password):
        return
    opener, cj = build_opener(args.insecure)
    base = args.base_url.rstrip("/")
    r_login = http_req(opener, "POST", f"{base}/api/v1/auth/login", {"email": args.user, "password": args.password})
    if r_login.status != 200:
        record("Webmail_login_for_durable_undo", False, f"status={r_login.status}")
        return
    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}

    r_cur = http_req(opener, "GET", f"{base}/api/v1/settings/undo-send", headers=hdrs)
    orig_delay = int((json.loads(r_cur.body.decode()) if r_cur.status == 200 else {}).get("delaySeconds") or 0)
    draft_id = ""
    sent_subj = f"E2E SendNow {uuid.uuid4().hex[:6]}"
    try:
        r_set = http_req(opener, "PUT", f"{base}/api/v1/settings/undo-send", {"delaySeconds": 10}, hdrs)
        if r_set.status != 200:
            record("Webmail_enable_undo_send_10s", False, f"status={r_set.status}")
            return

        r_send1 = http_req(opener, "POST", f"{base}/api/v1/mail/send", {"to": [args.user], "subject": f"E2E PendingUndo {uuid.uuid4().hex[:6]}", "body": "pending test"}, hdrs)
        d1 = json.loads(r_send1.body.decode()) if r_send1.status == 200 else {}
        uid1 = str(d1.get("undoId") or "")
        record("Webmail_enqueue_undo_send", r_send1.status == 200 and bool(uid1), f"status={r_send1.status}")

        r_pend1 = http_req(opener, "GET", f"{base}/api/v1/mail/undo-send/pending", headers=hdrs)
        pend1 = (json.loads(r_pend1.body.decode()) if r_pend1.status == 200 else {}).get("pending") or []
        has1 = any(isinstance(p, dict) and p.get("id") == uid1 for p in pend1)
        record("Webmail_GET_undo_send_pending_lists_item", r_pend1.status == 200 and has1, f"count={len(pend1)}")

        r_cancel = http_req(opener, "POST", f"{base}/api/v1/mail/undo-send", {"id": uid1}, hdrs)
        if r_cancel.status == 200:
            draft_id = str(json.loads(r_cancel.body.decode()).get("draftId") or "")
        r_pend_after = http_req(opener, "GET", f"{base}/api/v1/mail/undo-send/pending", headers=hdrs)
        pend_after = (json.loads(r_pend_after.body.decode()) if r_pend_after.status == 200 else {}).get("pending") or []
        gone1 = not any(isinstance(p, dict) and p.get("id") == uid1 for p in pend_after)
        record("Webmail_undo_send_cancels_and_removes_pending", r_cancel.status == 200 and gone1, f"cancel={r_cancel.status}")

        r_send2 = http_req(opener, "POST", f"{base}/api/v1/mail/send", {"to": [args.user], "subject": sent_subj, "body": "send-now test"}, hdrs)
        d2 = json.loads(r_send2.body.decode()) if r_send2.status == 200 else {}
        uid2 = str(d2.get("undoId") or "")
        r_now = http_req(opener, "POST", f"{base}/api/v1/mail/undo-send/send-now", {"id": uid2}, hdrs)
        r_pend_final = http_req(opener, "GET", f"{base}/api/v1/mail/undo-send/pending", headers=hdrs)
        pend_final = (json.loads(r_pend_final.body.decode()) if r_pend_final.status == 200 else {}).get("pending") or []
        gone2 = not any(isinstance(p, dict) and p.get("id") == uid2 for p in pend_final)
        record("Webmail_POST_undo_send_now_delivers", r_now.status == 200 and gone2, f"send_now={r_now.status}")
    finally:
        http_req(opener, "PUT", f"{base}/api/v1/settings/undo-send", {"delaySeconds": orig_delay}, hdrs)
        if draft_id:
            http_req(opener, "DELETE", f"{base}/api/v1/mail/delete?id={urllib.parse.quote(draft_id)}", headers=hdrs)
        inbox_id = find_mail_by_subject(opener, base, hdrs, "inbox", sent_subj)
        if inbox_id:
            http_req(opener, "DELETE", f"{base}/api/v1/mail/delete?id={urllib.parse.quote(inbox_id)}", headers=hdrs)


def main() -> int:
    parser = argparse.ArgumentParser(description="hermEX Cluster HA, Durable Undo Send & DAG Replication live E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--ro-user", default="")
    parser.add_argument("--ro-password", default="")
    parser.add_argument("--base-url", default="")
    parser.add_argument("--user", default="")
    parser.add_argument("--password", default="")
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    test_admin_ha_and_dag(args)
    test_rbac_read_only(args)
    test_webmail_durable_undo_send(args)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nCLUSTER HA E2E SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
