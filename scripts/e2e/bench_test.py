#!/usr/bin/env python3
"""Live E2E suite for hermex-bench REST API, Admin UI card, RBAC, and persistence."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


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


def req_raw(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def login_admin(admin_url: str, user: str, password: str, insecure: bool) -> tuple[urllib.request.OpenerDirector, str]:
    opener, cj = make_opener(insecure)
    payload = json.dumps({"login": user, "password": password}).encode("utf-8")
    st, body = req_raw(
        opener, "POST", f"{admin_url}/admin/login",
        {"Content-Type": "application/json"}, payload,
    )
    if st != 200:
        raise RuntimeError(f"admin login failed: status={st} body={body[:200]}")
    csrf = next((c.value for c in cj if c.name == "hermex_admin_csrf"), "")
    return opener, csrf


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-url", required=True)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--admin-user", required=True)
    ap.add_argument("--admin-password", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--smtp-addr", default="")
    ap.add_argument("--imap-addr", default="")
    ap.add_argument("--confirm-target", action="store_true")
    ap.add_argument("--insecure", action="store_true")
    args = ap.parse_args()

    admin_url = args.admin_url.rstrip("/")
    unauth, _ = make_opener(args.insecure)
    st, _ = req_raw(unauth, "GET", f"{admin_url}/admin/bench/runs")
    if st != 401:
        print(f"FAIL: unauth GET /admin/bench/runs = {st}, want 401", file=sys.stderr)
        return 1

    opener, csrf = login_admin(admin_url, args.admin_user, args.admin_password, args.insecure)
    hdrs = {"Content-Type": "application/json", "X-CSRF-Token": csrf}

    st, body = req_raw(opener, "GET", f"{admin_url}/admin/ui/status")
    if st != 200 or 'id="status-bench"' not in body:
        print(f"FAIL: /admin/ui/status missing status-bench card (st={st})", file=sys.stderr)
        return 1

    bad_payload = json.dumps({
        "profile": "custom", "protocols": ["jmap"], "workers": 99, "duration_sec": 1,
        "http_url": args.base_url, "user": args.user, "password": args.password,
    }).encode("utf-8")
    st, _ = req_raw(opener, "POST", f"{admin_url}/admin/bench/run", hdrs, bad_payload)
    if st != 400:
        print(f"FAIL: oversized workers = {st}, want 400", file=sys.stderr)
        return 1

    protos = ["jmap", "eas", "ews", "webmail"]
    if args.smtp_addr:
        protos.append("smtp")
    if args.imap_addr:
        protos.append("imap")
    run_payload = json.dumps({
        "profile": "custom", "protocols": protos, "workers": 1, "duration_sec": 2,
        "http_url": args.base_url, "smtp_addr": args.smtp_addr, "imap_addr": args.imap_addr,
        "user": args.user, "password": args.password,
        "insecure": args.insecure, "confirm_target": args.confirm_target,
    }).encode("utf-8")
    st, body = req_raw(opener, "POST", f"{admin_url}/admin/bench/run", hdrs, run_payload)
    if st != 200 or args.password in body:
        print(f"FAIL: POST /admin/bench/run st={st} leaked_pw={args.password in body} body={body[:300]}", file=sys.stderr)
        return 1
    data = json.loads(body)
    run_id = int(data["id"])
    rep = data["report"]
    if rep.get("total_requests", 0) <= 0:
        print(f"FAIL: zero benchmark requests: {body[:400]}", file=sys.stderr)
        return 1
    if rep.get("total_errors", 0) != 0:
        print(f"FAIL: unexpected benchmark errors: {body[:600]}", file=sys.stderr)
        return 1
    if not rep.get("mariadb", {}).get("available", False):
        print(f"FAIL: mariadb metrics unavailable: {rep.get('mariadb')}", file=sys.stderr)
        return 1

    st, list_body = req_raw(opener, "GET", f"{admin_url}/admin/bench/runs?limit=5")
    if st != 200 or str(rep["run_id"]) not in list_body or args.password in list_body:
        print(f"FAIL: list bench runs st={st}", file=sys.stderr)
        return 1

    st, show_body = req_raw(opener, "GET", f"{admin_url}/admin/bench/runs/{run_id}")
    if st != 200 or args.password in show_body:
        print(f"FAIL: show bench run st={st}", file=sys.stderr)
        return 1

    st, _ = req_raw(opener, "DELETE", f"{admin_url}/admin/bench/runs/{run_id}", {"X-CSRF-Token": csrf})
    if st != 200:
        print(f"FAIL: delete bench run st={st}", file=sys.stderr)
        return 1

    print(
        f"PASS: bench_test protocols={','.join(protos)} reqs={rep['total_requests']} "
        f"errs={rep['total_errors']} rps={rep['total_rps']} verdict={rep['verdict']['status']} "
        f"mariadb_avail={rep['mariadb']['available']} sqlite_targets={rep['sqlite']['targets_sampled']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
