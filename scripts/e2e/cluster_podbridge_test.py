#!/usr/bin/env python3
"""Live E2E suite for signed Pod-Bridge security, cluster health, and live cross-pod pod_move."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import http.cookiejar
import json
import socket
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


def tls_context(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_opener(insecure: bool) -> tuple[urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=tls_context(insecure)),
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


def admin_login(base: str, user: str, password: str, insecure: bool) -> tuple[urllib.request.OpenerDirector, dict[str, str]]:
    op, cj = build_opener(insecure)
    r = http_req(op, "POST", f"{base}/admin/login", {"login": user, "password": password})
    if r.status not in (200, 204):
        raise RuntimeError(f"admin login HTTP {r.status}")
    csrf = next((c.value for c in cj if c.name == "hermex_admin_csrf"), "")
    return op, ({"X-CSRF-Token": csrf} if csrf else {})


def recv_until(sock: socket.socket, markers: tuple[bytes, ...], timeout: float = 10.0) -> str:
    sock.settimeout(timeout)
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        if any(m in buf for m in markers):
            return buf.decode("utf-8", errors="replace")
    return buf.decode("utf-8", errors="replace")


def verify_podbridge_security(mail_url: str, admin_url: str, mail_host: str, sni: str, insecure: bool) -> None:
    anon_op, cj = build_opener(insecure)
    del cj
    forged = {"X-Hermex-Hop": "99", "X-Hermex-Internal-Auth": "0.forgednode.deadbeefdeadbeef"}
    for path in ("/_internal/cluster/deliver", "/_internal/cluster/quota-check", "/_internal/cluster/pod/admin/ops", "/_internal/cluster/pod/admin/health", "/_internal/cluster/pod/admin/mailbox-move-stage"):
        r1 = http_req(anon_op, "POST", f"{mail_url}{path}", {})
        r2 = http_req(anon_op, "POST", f"{mail_url}{path}", {}, forged)
        record(f"PodBridge_mail_guard_403_{path.rsplit('/', 1)[-1]}", r1.status == 403 and r2.status == 403, f"unauth={r1.status} forged={r2.status}")
    for adm_path in ("/_internal/cluster/pod/admin/store", "/_internal/cluster/pod/admin/health", "/_internal/cluster/pod/admin/mailbox-move-stage"):
        r1 = http_req(anon_op, "POST", f"{admin_url}{adm_path}", {})
        r2 = http_req(anon_op, "POST", f"{admin_url}{adm_path}", {}, forged)
        record(f"PodBridge_admin_guard_403_{adm_path.rsplit('/', 1)[-1]}", r1.status == 403 and r2.status == 403, f"unauth={r1.status} forged={r2.status}")

    r_br = http_req(anon_op, "GET", f"{mail_url}/api/v1/branding", headers=forged)
    record("PodBridge_gateway_strips_forged_headers", r_br.status == 200, f"status={r_br.status}")
    if mail_host:
        probe_forged_proxy_sasl(mail_host, sni or mail_host, insecure)


def probe_forged_sieve_proxy(host: str, server_name: str, forged_b64: str, ctx: ssl.SSLContext) -> str:
    with socket.create_connection((host, 4190), timeout=10) as raw:
        recv_until(raw, (b"OK",))
        raw.sendall(b"STARTTLS\r\n")
        stls = recv_until(raw, (b"OK", b"NO", b"BYE"))
        if not stls.strip().splitlines()[-1].startswith("OK"):
            return ""
        with ctx.wrap_socket(raw, server_hostname=server_name) as tls:
            recv_until(tls, (b"OK",))
            tls.sendall(f'AUTHENTICATE "X-HERMEX-PROXY" "{forged_b64}"\r\n'.encode("ascii"))
            reply = recv_until(tls, (b"NO", b"OK", b"BYE"))
            tls.sendall(b"LOGOUT\r\n")
            return reply


def probe_forged_proxy_sasl(host: str, server_name: str, insecure: bool) -> None:
    forged_b64 = base64.b64encode(b"postmaster@hermesdns.com\x000\x00forged-sig").decode("ascii")
    ctx = tls_context(insecure)
    with socket.create_connection((host, 993), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=server_name) as tls:
            recv_until(tls, (b"\r\n",))
            tls.sendall(f"a1 AUTHENTICATE X-HERMEX-PROXY {forged_b64}\r\n".encode("ascii"))
            imap_rep = recv_until(tls, (b"a1 ",))
            tls.sendall(b"a2 LOGOUT\r\n")
    with socket.create_connection((host, 995), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=server_name) as tls:
            recv_until(tls, (b"\r\n",))
            tls.sendall(f"AUTH X-HERMEX-PROXY {forged_b64}\r\n".encode("ascii"))
            pop_rep = recv_until(tls, (b"\r\n",))
            tls.sendall(b"QUIT\r\n")
    sieve_rep = probe_forged_sieve_proxy(host, server_name, forged_b64, ctx)
    ok = ("a1 NO" in imap_rep or "a1 BAD" in imap_rep) and pop_rep.startswith("-ERR") and ("NO" in sieve_rep or "BYE" in sieve_rep)
    record("PodBridge_forged_proxy_sasl_rejected", ok, f"imap={imap_rep.strip()} pop={pop_rep.strip()} sieve={sieve_rep.strip()}")


def webmail_session_and_seed(mail_url: str, email: str, password: str, subj: str, insecure: bool) -> None:
    op, cj = build_opener(insecure)
    r_l = http_req(op, "POST", f"{mail_url}/api/v1/auth/login", {"email": email, "password": password})
    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    r_d = http_req(op, "POST", f"{mail_url}/api/v1/mail/draft", {"to": [email], "subject": subj, "body": "Cross-pod draft persistence check"}, hdrs)
    draft_id = str(parse_json_dict(r_d.body).get("id") or "")
    r_s = http_req(op, "POST", f"{mail_url}/api/v1/mail/send", {"to": [email], "subject": f"{subj} Sent", "body": "Cross-pod initial mail"}, hdrs)
    record("PodMove_seed_user_mailbox", all([r_l.status == 200, r_d.status in (200, 201), draft_id.startswith("drafts:"), r_s.status == 200]), f"draft={r_d.status} id={draft_id} send={r_s.status}")


def wait_pod_move(op: urllib.request.OpenerDirector, admin_url: str, hdrs: dict[str, str], job_id: int) -> dict[str, object]:
    for attempt in range(60):
        del attempt
        obj = parse_json_dict(http_req(op, "GET", f"{admin_url}/admin/migrations/{job_id}", headers=hdrs).body)
        if obj.get("Status", obj.get("status")) in ("done", "completed", "failed", "cancelled"):
            return obj
        time.sleep(0.5)
    return {}


def check_imaps_login(mail_host: str, sni: str, email: str, password: str, insecure: bool) -> bool:
    if not mail_host:
        return False
    with socket.create_connection((mail_host, 993), timeout=10) as raw:
        with tls_context(insecure).wrap_socket(raw, server_hostname=sni or mail_host) as tls:
            recv_until(tls, (b"\r\n",))
            tls.sendall(f'a1 LOGIN "{email}" "{password}"\r\n'.encode("utf-8"))
            rep1 = recv_until(tls, (b"a1 ",))
            tls.sendall(b"a2 SELECT INBOX\r\n")
            rep2 = recv_until(tls, (b"a2 ",))
            tls.sendall(b"a3 LOGOUT\r\n")
            return "a1 OK" in rep1 and "a2 OK" in rep2


def verify_cross_pod_access(mail_url: str, mail_host: str, sni: str, email: str, password: str, subj: str, insecure: bool) -> None:
    op, cj = build_opener(insecure)
    r_l = http_req(op, "POST", f"{mail_url}/api/v1/auth/login", {"email": email, "password": password})
    csrf = next((c.value for c in cj if "csrf" in c.name.lower()), "")
    hdrs = {"X-CSRF-Token": csrf} if csrf else {}
    r_dr = http_req(op, "GET", f"{mail_url}/api/v1/mail/drafts?limit=10", headers=hdrs)
    has_draft = subj.encode("utf-8") in r_dr.body

    ping_subj = f"CrossPodPing {uuid.uuid4().hex[:6]}"
    r_send = http_req(op, "POST", f"{mail_url}/api/v1/mail/send", {"to": [email], "subject": ping_subj, "body": "Cross-pod delivery"}, hdrs)
    delivered = False
    for attempt in range(16):
        del attempt
        if ping_subj.encode("utf-8") in http_req(op, "GET", f"{mail_url}/api/v1/mail/inbox?limit=10", headers=hdrs).body:
            delivered = True
            break
        time.sleep(0.5)
    imap_ok = check_imaps_login(mail_host, sni, email, password, insecure)
    record("PodMove_cross_pod_webmail_smtp_imap", all([r_l.status == 200, has_draft, r_send.status == 200, delivered, imap_ok]), f"draft={has_draft} deliv={delivered} imap={imap_ok}")


def extract_homeserver(obj: dict[str, object], default_val: int) -> int:
    raw = obj.get("Homeserver") if "Homeserver" in obj else obj.get("homeserver")
    if isinstance(raw, (int, float)):
        return int(raw)
    if isinstance(raw, str) and raw.lstrip("-").isdigit():
        return int(raw)
    return default_val


def execute_pod_move(op: urllib.request.OpenerDirector, hdrs: dict[str, str], admin_url: str, email: str, target_node: int) -> tuple[bool, int]:
    r_mv = http_req(op, "POST", f"{admin_url}/admin/migrations/pod-move", {"email": email, "target_node": target_node, "keep_source": False}, hdrs)
    mv_obj = parse_json_dict(r_mv.body)
    job_id = int(mv_obj.get("ID") or mv_obj.get("id") or 0)
    done = wait_pod_move(op, admin_url, hdrs, job_id) if job_id > 0 else {}
    gu_obj = parse_json_dict(http_req(op, "GET", f"{admin_url}/admin/users/{email}", headers=hdrs).body)
    now_node = extract_homeserver(gu_obj, -1)
    ok = r_mv.status in (200, 202) and done.get("Status", done.get("status")) in ("done", "completed") and now_node == target_node
    return ok, now_node


def list_enabled_nodes(op: urllib.request.OpenerDirector, hdrs: dict[str, str], admin_url: str) -> list[int]:
    r_srv = http_req(op, "GET", f"{admin_url}/admin/servers", headers=hdrs)
    servers = parse_json(r_srv.body, [])
    enabled_ids = [int(s.get("ID", s.get("id", -1))) for s in (servers if isinstance(servers, list) else []) if isinstance(s, dict) and s.get("Enabled", s.get("enabled"))]
    r_pr = http_req(op, "POST", f"{admin_url}/admin/cluster/health/probe", {}, hdrs)
    r_pl = http_req(op, "GET", f"{admin_url}/admin/cluster/rebalance/plan", headers=hdrs)
    record("Cluster_servers_probe_and_rebalance_plan", all([r_srv.status == 200, r_pr.status == 200, r_pl.status == 200, len(enabled_ids) >= 1]), f"nodes={enabled_ids}")
    return enabled_ids


def first_domain_name(op: urllib.request.OpenerDirector, hdrs: dict[str, str], admin_url: str) -> str:
    doms = parse_json(http_req(op, "GET", f"{admin_url}/admin/domains", headers=hdrs).body, [])
    rows = [d for d in (doms if isinstance(doms, list) else []) if isinstance(d, dict)]
    return str(rows[0].get("Name") or "") if rows else ""


def test_cluster_and_pod_move(
    op: urllib.request.OpenerDirector,
    hdrs: dict[str, str],
    admin_url: str,
    mail_url: str,
    mail_host: str,
    sni: str,
    insecure: bool,
) -> None:
    enabled_ids = list_enabled_nodes(op, hdrs, admin_url)
    if len(enabled_ids) < 2:
        return
    dom = first_domain_name(op, hdrs, admin_url)
    tmp_em = f"e2epodmove-{uuid.uuid4().hex[:8]}@{dom}"
    tmp_pw = "TempPodMove!2345"
    created = False
    try:
        r_cu = http_req(op, "POST", f"{admin_url}/admin/users", {"email": tmp_em, "password": tmp_pw, "displayname": "E2E PodMove"}, hdrs)
        created = r_cu.status in (200, 201)
        gu_obj = parse_json_dict(http_req(op, "GET", f"{admin_url}/admin/users/{tmp_em}", headers=hdrs).body)
        start_node = extract_homeserver(gu_obj, 0)
        target_node = next((nid for nid in enabled_ids if nid != start_node), start_node)

        subj = f"E2EPodMove {uuid.uuid4().hex[:6]}"
        webmail_session_and_seed(mail_url, tmp_em, tmp_pw, subj, insecure)
        r_nocsrf = http_req(op, "POST", f"{admin_url}/admin/migrations/pod-move", {"email": tmp_em, "target_node": target_node})
        r_same = http_req(op, "POST", f"{admin_url}/admin/migrations/pod-move", {"email": tmp_em, "target_node": start_node}, hdrs)
        r_badn = http_req(op, "POST", f"{admin_url}/admin/migrations/pod-move", {"email": tmp_em, "target_node": 9999}, hdrs)
        record("PodMove_invalid_targets_and_csrf", all([r_nocsrf.status == 403, r_same.status == 400, r_badn.status == 400]), f"csrf={r_nocsrf.status} same={r_same.status} bad={r_badn.status}")

        ok1, now1 = execute_pod_move(op, hdrs, admin_url, tmp_em, target_node)
        record("PodMove_live_forward_move", ok1, f"from={start_node} to={target_node} now={now1}")
        if ok1:
            verify_cross_pod_access(mail_url, mail_host, sni, tmp_em, tmp_pw, subj, insecure)
            ok2, now2 = execute_pod_move(op, hdrs, admin_url, tmp_em, start_node)
            record("PodMove_live_return_move", ok2, f"back_to={start_node} now={now2}")
    finally:
        if created:
            http_req(op, "DELETE", f"{admin_url}/admin/users/{tmp_em}?deleteFiles=true", headers=hdrs)


def parse_cli() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="hermEX Pod-Bridge & Live Pod-Move E2E")
    parser.add_argument("--admin-url", required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--host", default="")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--admin-password", required=True)
    parser.add_argument("--tls-server-name", default="")
    parser.add_argument("--insecure", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_cli()
    admin_url = args.admin_url.rstrip("/")
    mail_url = args.base_url.rstrip("/")
    mail_host = args.host or (urllib.parse.urlparse(mail_url).hostname or "")
    verify_podbridge_security(mail_url, admin_url, mail_host, args.tls_server_name, args.insecure)
    op, hdrs = admin_login(admin_url, args.admin_user, args.admin_password, args.insecure)
    test_cluster_and_pod_move(op, hdrs, admin_url, mail_url, mail_host, args.tls_server_name, args.insecure)

    failed = sum(1 for item in RESULTS if not item[1])
    print(f"\nSUMMARY: {len(RESULTS) - failed}/{len(RESULTS)} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
