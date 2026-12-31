#!/usr/bin/env python3
"""Live E2E verification for config hot-reload, settings_epoch propagation, and read-replica status."""

import argparse
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request


def make_opener() -> urllib.request.OpenerDirector:
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def login(opener: urllib.request.OpenerDirector, base_url: str, user: str, password: str) -> str:
    data = json.dumps({"login": user, "password": password}).encode()
    req = urllib.request.Request(f"{base_url}/admin/login", data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        resp = opener.open(req, timeout=15)
        body = resp.read().decode("utf-8", errors="replace")
        if resp.status not in (200, 302, 303):
            raise RuntimeError(f"login failed: {resp.status} {body[:200]}")
    except urllib.error.HTTPError as exc:
        if exc.code not in (302, 303):
            raise RuntimeError(f"login error: {exc.code} {exc.read()[:200]!r}") from exc
    csrf = ""
    for handler in opener.handlers:
        if isinstance(handler, urllib.request.HTTPCookieProcessor):
            for c in handler.cookiejar:
                if c.name == "hermex_admin_csrf":
                    csrf = c.value
    return csrf


def req_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    csrf: str = "",
    payload: dict | None = None,
) -> tuple[int, dict]:
    body = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=body, method=method)
    if csrf:
        req.add_header("X-CSRF-Token", csrf)
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with opener.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw": raw[:300]}
        return exc.code, parsed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-url", default="https://admin.hermesdns.com")
    ap.add_argument("--sys-user", default="postmaster@hermesdns.com")
    ap.add_argument("--sys-pass", required=True)
    ap.add_argument("--ro-user", default="charlie@hermesdns.com")
    ap.add_argument("--ro-pass", default="")
    ap.add_argument("--dom-user", default="admin@sanalofis.com.tr")
    ap.add_argument("--dom-pass", default="")
    args = ap.parse_args()

    base = args.admin_url.rstrip("/")
    sys_op = make_opener()
    sys_csrf = login(sys_op, base, args.sys_user, args.sys_pass)

    st, before = req_json(sys_op, "GET", f"{base}/admin/config/epoch", sys_csrf)
    assert st == 200, f"GET epoch failed: {st} {before}"
    start_epoch = int(before["epoch"]["epoch"])
    assert isinstance(before.get("daemons"), list) and len(before["daemons"]) >= 15, f"daemons missing: {before}"

    st, rep = req_json(sys_op, "GET", f"{base}/admin/config/read-replica", sys_csrf)
    assert st == 200 and "enabled" in rep, f"GET read-replica failed: {st} {rep}"
    assert "root:" not in json.dumps(rep), f"replica leaked credentials: {rep}"

    with sys_op.open(urllib.request.Request(f"{base}/admin/ui/status"), timeout=15) as ui_resp:
        ui_html = ui_resp.read().decode("utf-8", errors="replace")
        assert ui_resp.status == 200 and 'id="status-reload"' in ui_html, f"UI card missing: status={ui_resp.status}"

    st, bumped = req_json(sys_op, "POST", f"{base}/admin/config/epoch/bump", sys_csrf, {"reason": "e2e-test"})
    assert st == 200 and int(bumped["epoch"]) == start_epoch + 1, f"bump failed: {st} {bumped}"
    target_epoch = int(bumped["epoch"])

    st, reloaded = req_json(sys_op, "POST", f"{base}/admin/config/reload", sys_csrf, {"reason": "e2e-reload", "no_bump": True})
    assert st == 200 and isinstance(reloaded.get("results"), list) and len(reloaded["results"]) >= 1, f"reload failed: {st} {reloaded}"
    for r in reloaded["results"]:
        assert r["ok"], f"pod reload failed: {r}"

    # Wait up to 15s for all daemons across pods to converge to target_epoch.
    converged = False
    last_daemons: list[dict] = []
    for _ in range(15):
        st, cur = req_json(sys_op, "GET", f"{base}/admin/config/epoch", sys_csrf)
        assert st == 200, f"poll epoch failed: {st} {cur}"
        last_daemons = cur.get("daemons", [])
        if last_daemons and all(int(d.get("epoch", 0)) >= target_epoch for d in last_daemons):
            converged = True
            break
        time.sleep(1.0)
    assert converged, f"daemons did not converge to epoch {target_epoch}: {[(d.get('node_id'), d.get('service'), d.get('epoch')) for d in last_daemons]}"

    if args.ro_pass:
        ro_op = make_opener()
        ro_csrf = login(ro_op, base, args.ro_user, args.ro_pass)
        st, _ = req_json(ro_op, "GET", f"{base}/admin/config/epoch", ro_csrf)
        assert st == 200, f"RO GET epoch failed: {st}"
        st, _ = req_json(ro_op, "POST", f"{base}/admin/config/epoch/bump", ro_csrf, {"reason": "ro"})
        assert st == 403, f"RO POST bump expected 403, got {st}"
        st, _ = req_json(ro_op, "POST", f"{base}/admin/config/reload", ro_csrf, {"reason": "ro"})
        assert st == 403, f"RO POST reload expected 403, got {st}"

    if args.dom_pass:
        dom_op = make_opener()
        dom_csrf = login(dom_op, base, args.dom_user, args.dom_pass)
        st, _ = req_json(dom_op, "GET", f"{base}/admin/config/epoch", dom_csrf)
        assert st == 403, f"DomainAdmin GET epoch expected 403, got {st}"

    print(f"PASS: config_reload_test start_epoch={start_epoch} target_epoch={target_epoch} daemons={len(last_daemons)} nodes={sorted({d.get('node_id') for d in last_daemons})}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
