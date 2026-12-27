#!/usr/bin/env python3
"""Live E2E check for JMAP Sharing & Principals (RFC 9670) and Task sync (draft-ietf-jmap-tasks-07)."""

from __future__ import annotations

import base64
import json
import os
import sys
import urllib.request
from typing import Any

CAP_CORE = "urn:ietf:params:jmap:core"
CAP_PRINCIPALS = "urn:ietf:params:jmap:principals"
CAP_PRINCIPALS_OWNER = "urn:ietf:params:jmap:principals:owner"
CAP_TASKS = "urn:ietf:params:jmap:tasks"
CAP_TASKS_PARSE = "urn:ietf:params:jmap:tasks:parse"


def auth_header(user: str, password: str) -> str:
    """Build an HTTP Basic Authorization header value."""
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def http_json(url: str, hdr: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Perform a GET or POST JSON request against the JMAP endpoint."""
    data = None
    headers = {"Authorization": hdr, "Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def jmap_call(base_url: str, hdr: str, using: list[str], calls: list[list[Any]]) -> list[list[Any]]:
    """Invoke one JMAP batch and return methodResponses."""
    body = http_json(f"{base_url}/jmap/api", hdr, {"using": using, "methodCalls": calls})
    return body["methodResponses"]


def verify_session(base_url: str, hdr: str) -> tuple[str, str]:
    """Assert RFC 9670 and JMAP Tasks capabilities are advertised in /jmap/session."""
    sess = http_json(f"{base_url}/jmap/session", hdr)
    caps = sess["capabilities"]
    for uri in (CAP_PRINCIPALS, CAP_TASKS, CAP_TASKS_PARSE):
        if uri not in caps:
            raise AssertionError(f"session capabilities missing {uri}: {list(caps.keys())}")
    if CAP_PRINCIPALS_OWNER in caps:
        raise AssertionError("principals:owner must not appear in session capabilities")

    acct_id = sess["primaryAccounts"][CAP_TASKS]
    acct_caps = sess["accounts"][acct_id]["accountCapabilities"]
    pid = acct_caps[CAP_PRINCIPALS]["currentUserPrincipalId"]
    if not pid or acct_caps[CAP_PRINCIPALS_OWNER]["principalId"] != pid:
        raise AssertionError(f"principal owner mismatch: {acct_caps}")
    return acct_id, pid


def verify_principals(base_url: str, hdr: str, acct_id: str, self_pid: str) -> None:
    """Verify Principal/get, query, changes, set(forbidden), and ShareNotification/get."""
    using = [CAP_CORE, CAP_PRINCIPALS]
    mr = jmap_call(
        base_url,
        hdr,
        using,
        [
            ["Principal/get", {"accountId": acct_id}, "p0"],
            ["Principal/query", {"accountId": acct_id, "filter": {"type": "individual"}}, "p1"],
            ["Principal/changes", {"accountId": acct_id, "sinceState": "0:0"}, "p2"],
            ["Principal/set", {"accountId": acct_id, "create": {"x": {"name": "Fake"}}}, "p3"],
            ["ShareNotification/get", {"accountId": acct_id}, "sn0"],
        ],
    )
    plist = mr[0][1]["list"]
    if not any(p["id"] == self_pid for p in plist):
        raise AssertionError(f"self principal {self_pid} missing from Principal/get")
    if mr[1][0] != "Principal/query" or not mr[1][1]["ids"]:
        raise AssertionError(f"Principal/query failed: {mr[1]}")
    if mr[2][0] != "error" or mr[2][1]["type"] != "cannotCalculateChanges":
        raise AssertionError(f"Principal/changes unexpected: {mr[2]}")
    if mr[3][1]["notCreated"]["x"]["type"] != "forbidden":
        raise AssertionError(f"Principal/set must return forbidden: {mr[3]}")
    if mr[4][0] != "ShareNotification/get" or not isinstance(mr[4][1]["list"], list):
        raise AssertionError(f"ShareNotification/get failed: {mr[4]}")


def verify_tasks(base_url: str, hdr: str, acct_id: str) -> None:
    """Verify TaskList/Task CRUD, query, parse, and clean up created test objects."""
    using = [CAP_CORE, CAP_PRINCIPALS, CAP_TASKS, CAP_TASKS_PARSE]
    setup = jmap_call(
        base_url,
        hdr,
        using,
        [
            ["TaskList/set", {"accountId": acct_id, "create": {"tl1": {"name": "E2E JMAP Tasks"}}}, "tlc"],
            [
                "Task/set",
                {
                    "accountId": acct_id,
                    "create": {
                        "t1": {
                            "taskListIds": {"#tl1": True},
                            "title": "E2E Synced Task",
                            "due": "2026-12-30T15:00:00",
                            "progress": "in-process",
                            "percentComplete": 50,
                        }
                    },
                },
                "tc",
            ],
        ],
    )
    tl_id = setup[0][1]["created"]["tl1"]["id"]
    task_id = setup[1][1]["created"]["t1"]["id"]
    try:
        check = jmap_call(
            base_url,
            hdr,
            using,
            [
                ["Task/get", {"accountId": acct_id, "ids": [task_id]}, "tg"],
                ["Task/query", {"accountId": acct_id, "filter": {"inTaskList": tl_id, "progress": ["in-process"]}}, "tq"],
                ["TaskList/set", {"accountId": acct_id, "destroy": [tl_id]}, "tlden"],
            ],
        )
        got = check[0][1]["list"][0]
        if got["title"] != "E2E Synced Task" or got["progress"] != "in-process":
            raise AssertionError(f"Task/get mismatch: {got}")
        if task_id not in check[1][1]["ids"]:
            raise AssertionError(f"Task/query missing {task_id}: {check[1]}")
        if check[2][1]["notDestroyed"][tl_id]["type"] != "taskListHasTask":
            raise AssertionError(f"TaskList destroy without flag must return taskListHasTask: {check[2]}")
    finally:
        jmap_call(
            base_url,
            hdr,
            using,
            [["TaskList/set", {"accountId": acct_id, "destroy": [tl_id], "onDestroyRemoveTasks": True}, "cleanup"]],
        )


def main() -> int:
    """Run live JMAP Sharing & Tasks checks using environment variables."""
    base_url = os.environ.get("HERMEX_E2E_JMAP_URL", "").rstrip("/")
    user = os.environ.get("HERMEX_E2E_USER", "")
    password = os.environ.get("HERMEX_E2E_PASS", "")
    if not base_url or not user or not password:
        print("HERMEX_E2E_JMAP_URL, HERMEX_E2E_USER, and HERMEX_E2E_PASS are required", file=sys.stderr)
        return 2

    hdr = auth_header(user, password)
    acct_id, self_pid = verify_session(base_url, hdr)
    verify_principals(base_url, hdr, acct_id, self_pid)
    verify_tasks(base_url, hdr, acct_id)
    print("jmap_sharing_tasks_test.py: 3 passed, 0 failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
