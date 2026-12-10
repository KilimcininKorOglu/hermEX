#!/usr/bin/env python3
"""Comprehensive live RFC 8620/8621/9661/9219 JMAP E2E test suite."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import json
import ssl
import sys
import urllib.error
import urllib.request
import uuid

RESULTS: list[tuple[str, bool, str]] = []
CAP_CORE = "urn:ietf:params:jmap:core"
CAP_MAIL = "urn:ietf:params:jmap:mail"
CAP_SUB = "urn:ietf:params:jmap:submission"
CAP_VAC = "urn:ietf:params:jmap:vacationresponse"
CAP_SIEVE = "urn:ietf:params:jmap:sieve"
CAP_QUOTA = "urn:ietf:params:jmap:quota"
CAP_MDN = "urn:ietf:params:jmap:mdn"
CAP_BLOB = "urn:ietf:params:jmap:blob"
CAP_CONTACTS = "urn:ietf:params:jmap:contacts"
CAP_CALENDARS = "urn:ietf:params:jmap:calendars"
CAP_WS = "urn:ietf:params:jmap:websocket"
ALL_USING = [CAP_CORE, CAP_MAIL, CAP_SUB, CAP_VAC, CAP_SIEVE, CAP_QUOTA, CAP_MDN, CAP_BLOB, CAP_CONTACTS, CAP_CALENDARS]


@dataclass(frozen=True)
class JMAPConfig:
    base_url: str
    user: str
    password: str
    auth_header: str
    opener: urllib.request.OpenerDirector
    noredirect_opener: urllib.request.OpenerDirector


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


def build_openers(insecure: bool) -> tuple[urllib.request.OpenerDirector, urllib.request.OpenerDirector]:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    https_h = urllib.request.HTTPSHandler(context=ctx)
    return urllib.request.build_opener(https_h), urllib.request.build_opener(https_h, NoRedirectHandler())


def http_req(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    path: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(base_url.rstrip("/") + path, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def jmap_call(cfg: JMAPConfig, calls: list[list[object]]) -> dict:
    payload = json.dumps({"using": ALL_USING, "methodCalls": calls}).encode("utf-8")
    st, _, raw = http_req(
        cfg.opener,
        cfg.base_url,
        "/jmap/api",
        "POST",
        body=payload,
        headers={"Authorization": cfg.auth_header, "Content-Type": "application/json"},
    )
    if st != 200:
        return {"status": st, "methodResponses": []}
    return json.loads(raw.decode("utf-8"))


def test_discovery_and_session(cfg: JMAPConfig) -> tuple[str, dict]:
    st_wk, h_wk, _ = http_req(cfg.noredirect_opener, cfg.base_url, "/.well-known/jmap")
    loc = h_wk.get("location", "")
    record("JMAP_well_known_redirect", st_wk in (307, 308) and loc.endswith("/jmap/session"), f"st={st_wk} loc={loc}")

    st_un, h_un, _ = http_req(cfg.opener, cfg.base_url, "/jmap/session")
    record("JMAP_session_unauth_401", st_un == 401 and "www-authenticate" in h_un, f"st={st_un}")

    st_ok, _, raw = http_req(cfg.opener, cfg.base_url, "/jmap/session", headers={"Authorization": cfg.auth_header})
    sess = json.loads(raw.decode("utf-8")) if st_ok == 200 else {}
    prim = sess.get("primaryAccounts") or {}
    acct_id = str(prim.get(CAP_MAIL) or "")
    sess_caps = sess.get("capabilities") or {}
    caps_ok = set(ALL_USING).issubset(prim.keys()) and CAP_WS in sess_caps
    sess_ok = st_ok == 200 and sess.get("username") == cfg.user and sess.get("apiUrl") == "/jmap/api"
    record("JMAP_session_metadata", sess_ok and caps_ok and bool(acct_id), f"st={st_ok} accountId={acct_id} ws={CAP_WS in sess_caps}")
    return acct_id, sess


def test_core_and_blobs(cfg: JMAPConfig, acct_id: str) -> None:
    res = jmap_call(
        cfg,
        [
            ["Core/echo", {"hello": "jmap", "items": [{"id": "k1"}]}, "c0"],
            ["Core/echo", {"#picked": {"resultOf": "c0", "name": "Core/echo", "path": "/items/*/id"}}, "c1"],
        ],
    )
    mr = res.get("methodResponses") or []
    picked = mr[1][1].get("picked") if len(mr) == 2 else None
    record("JMAP_Core_echo_ResultRef", picked == ["k1"], f"picked={picked}")

    content = b'require ["fileinto"];\nkeep;\n'
    st_up, _, raw_up = http_req(
        cfg.opener,
        cfg.base_url,
        f"/jmap/upload/{acct_id}",
        "POST",
        body=content,
        headers={"Authorization": cfg.auth_header, "Content-Type": "application/sieve"},
    )
    blob_id = str(json.loads(raw_up).get("blobId") or "") if st_up in (200, 201) else ""
    st_dl, _, raw_dl = http_req(
        cfg.opener,
        cfg.base_url,
        f"/jmap/download/{acct_id}/{blob_id}/probe.sieve",
        headers={"Authorization": cfg.auth_header},
    )
    record("JMAP_Blob_upload_download", st_up in (200, 201) and st_dl == 200 and raw_dl == content, f"up={st_up} dl={st_dl}")


def pick_draft_mailbox(cfg: JMAPConfig, acct_id: str) -> str:
    mb_res = jmap_call(cfg, [["Mailbox/get", {"accountId": acct_id}, "mb_list"]])
    mr = mb_res.get("methodResponses") or []
    mb_list = mr[0][1].get("list") or [] if mr else []
    for m in mb_list:
        if m.get("role") == "drafts":
            return str(m.get("id") or "")
    return str(mb_list[0].get("id") or "") if mb_list else ""


def has_jmap_error(mr: list) -> bool:
    return any(item[0] == "error" for item in mr)


def verify_mail_list_results(mr: list) -> tuple[bool, str, int]:
    if len(mr) != 5 or has_jmap_error(mr):
        return False, "", 0
    created_map = mr[1][1].get("created", {})
    created_mb = str(created_map.get("m1", {}).get("id", ""))
    identities = mr[3][1].get("list", [])
    quotas = mr[4][1].get("list", [])
    return bool(created_mb and identities and quotas), created_mb, len(identities)


def has_mailbox_role(mr: list, role: str) -> bool:
    if not mr or len(mr[0]) < 2 or not isinstance(mr[0][1], dict):
        return False
    mboxes = mr[0][1].get("list") or []
    return any(isinstance(mb, dict) and mb.get("role") == role for mb in mboxes)


def test_mail_and_submission_guard(cfg: JMAPConfig, acct_id: str) -> None:
    fld_name = f"E2E_JMAP_{uuid.uuid4().hex[:6]}"
    res = jmap_call(
        cfg,
        [
            ["Mailbox/get", {"accountId": acct_id}, "mb0"],
            ["Mailbox/set", {"accountId": acct_id, "create": {"m1": {"name": fld_name}}}, "mb1"],
            ["Email/query", {"accountId": acct_id, "limit": 5}, "eq0"],
            ["Identity/get", {"accountId": acct_id}, "id0"],
            ["Quota/get", {"accountId": acct_id}, "qt0"],
        ],
    )
    mr = res.get("methodResponses") or []
    ok, created_mb, id_count = verify_mail_list_results(mr)
    record("JMAP_Mailbox_Email_Identity_Quota", ok, f"mb={created_mb} ids={id_count}")
    record("JMAP_Mailbox_role_snoozed", has_mailbox_role(mr, "snoozed"), "role=snoozed")
    record("JMAP_Mailbox_role_archive", has_mailbox_role(mr, "archive"), "role=archive")
    if created_mb:
        jmap_call(cfg, [["Mailbox/set", {"accountId": acct_id, "destroy": [created_mb]}, "mb2"]])
    test_forged_submission_guard(cfg, acct_id)


def test_forged_submission_guard(cfg: JMAPConfig, acct_id: str) -> None:
    draft_mb = pick_draft_mailbox(cfg, acct_id)
    mb_map = {draft_mb: True} if draft_mb else {}
    subj = f"E2E JMAP Hold Check {uuid.uuid4().hex[:8]}"
    spoof_res = jmap_call(
        cfg,
        [
            [
                "Email/set",
                {
                    "accountId": acct_id,
                    "create": {
                        "d1": {
                            "mailboxIds": mb_map,
                            "from": [{"email": f"spoofed-{uuid.uuid4().hex[:6]}@hermesdns.com"}],
                            "to": [{"email": cfg.user}],
                            "subject": subj,
                            "bodyValues": {"t1": {"value": "should not send"}},
                            "textBody": [{"partId": "t1"}],
                        }
                    },
                },
                "e0",
            ],
            [
                "EmailSubmission/set",
                {"accountId": acct_id, "create": {"s1": {"identityId": "id-forged", "emailId": "#d1"}}},
                "s0",
            ],
        ],
    )
    smr = spoof_res.get("methodResponses") or []
    draft_id = str(((smr[0][1].get("created") or {}).get("d1") or {}).get("id") or "") if len(smr) >= 1 else ""
    not_created = (smr[1][1].get("notCreated") or {}) if len(smr) >= 2 else {}
    record("JMAP_Submission_forged_sender_refused", "s1" in not_created, f"notCreated={list(not_created.keys())}")
    if draft_id:
        del_res = jmap_call(cfg, [["Email/set", {"accountId": acct_id, "destroy": [draft_id]}, "e1"]])
        umr = del_res.get("methodResponses") or []
        destroyed_ok = len(umr) >= 1 and draft_id in (umr[0][1].get("destroyed") or [])
        ews_env = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
            'xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" '
            'xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">'
            "<soap:Body>"
            '<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>Default</t:BaseShape></m:ItemShape>'
            '<m:ParentFolderIds><t:DistinguishedFolderId Id="recoverableitemsdeletions"/></m:ParentFolderIds>'
            "</m:FindItem></soap:Body></soap:Envelope>"
        ).encode("utf-8")
        st_fi, _, b_fi = http_req(
            cfg.opener, cfg.base_url, "/ews/exchange.asmx", "POST", body=ews_env,
            headers={"Authorization": cfg.auth_header, "Content-Type": "text/xml; charset=utf-8"},
        )
        preserved_ok = bool(destroyed_ok and st_fi == 200 and subj.encode("utf-8") in b_fi)
        record("JMAP_Email_destroy_preserves_recoverable", preserved_ok, f"destroyed={destroyed_ok} ews={st_fi}")


def upload_sieve_blob(cfg: JMAPConfig, acct_id: str, script: str) -> str:
    st, _, raw = http_req(
        cfg.opener,
        cfg.base_url,
        f"/jmap/upload/{acct_id}",
        "POST",
        body=script.encode("utf-8"),
        headers={"Authorization": cfg.auth_header, "Content-Type": "application/sieve"},
    )
    return str(json.loads(raw).get("blobId") or "") if st in (200, 201) else ""


def find_active_sieve_id(cfg: JMAPConfig, acct_id: str) -> str:
    init_res = jmap_call(cfg, [["SieveScript/get", {"accountId": acct_id}, "sg0"]])
    mr = init_res.get("methodResponses") or []
    orig_list = mr[0][1].get("list") or [] if mr else []
    for s in orig_list:
        if s.get("isActive"):
            return str(s["id"])
    return ""


def parse_sieve_set_result(mr: list) -> tuple[bool, str]:
    if len(mr) < 4:
        return False, ""
    bad_err = (mr[0][1].get("error") or {}).get("type")
    good_err = mr[1][1].get("error")
    created_id = str(((mr[2][1].get("created") or {}).get("s1") or {}).get("id") or "")
    qids = mr[3][1].get("ids") or []
    ok = bad_err == "invalidSieve" and good_err is None and bool(created_id) and created_id in qids
    return ok, created_id


def test_sieve_and_vacation(cfg: JMAPConfig, acct_id: str) -> None:
    bad_blob = upload_sieve_blob(cfg, acct_id, "not_valid_sieve;\n")
    good_blob = upload_sieve_blob(cfg, acct_id, 'require "fileinto";\nkeep;\n')
    prev_active = find_active_sieve_id(cfg, acct_id)
    tmp_name = f"e2e_jmap_{uuid.uuid4().hex[:6]}"
    created_id = ""
    try:
        res = jmap_call(
            cfg,
            [
                ["SieveScript/validate", {"accountId": acct_id, "blobId": bad_blob}, "sv_bad"],
                ["SieveScript/validate", {"accountId": acct_id, "blobId": good_blob}, "sv_good"],
                [
                    "SieveScript/set",
                    {
                        "accountId": acct_id,
                        "create": {"s1": {"name": tmp_name, "blobId": good_blob}},
                        "onSuccessActivateScript": "#s1",
                    },
                    "ss0",
                ],
                ["SieveScript/query", {"accountId": acct_id}, "sq0"],
            ],
        )
        ok, created_id = parse_sieve_set_result(res.get("methodResponses") or [])
        record("JMAP_SieveScript_validate_set_query", ok, f"id={created_id}")
    finally:
        if created_id:
            deact: dict[str, object] = {"accountId": acct_id, "onSuccessDeactivateScript": True, "destroy": [created_id]}
            if prev_active:
                deact["onSuccessActivateScript"] = prev_active
            jmap_call(cfg, [["SieveScript/set", deact, "ss_clean"]])

    test_vacation_roundtrip(cfg, acct_id)


def test_vacation_roundtrip(cfg: JMAPConfig, acct_id: str) -> None:
    cur_res = jmap_call(cfg, [["VacationResponse/get", {"accountId": acct_id, "ids": ["singleton"]}, "vg0"]])
    cur_list = (cur_res.get("methodResponses") or [[None, {}]])[0][1].get("list") or [{}]
    orig = cur_list[0] if cur_list else {}
    try:
        res = jmap_call(
            cfg,
            [
                [
                    "VacationResponse/set",
                    {
                        "accountId": acct_id,
                        "update": {"singleton": {"isEnabled": False, "subject": "E2E JMAP OOF", "textBody": "Probe"}},
                    },
                    "vs0",
                ],
                ["VacationResponse/get", {"accountId": acct_id, "ids": ["singleton"]}, "vg1"],
            ],
        )
        mr = res.get("methodResponses") or []
        got = ((mr[1][1].get("list") or [{}])[0]) if len(mr) >= 2 else {}
        record("JMAP_VacationResponse_roundtrip", got.get("subject") == "E2E JMAP OOF", f"subject={got.get('subject')}")
    finally:
        restore = {
            "isEnabled": bool(orig.get("isEnabled", False)),
            "subject": str(orig.get("subject") or ""),
            "textBody": str(orig.get("textBody") or ""),
        }
        jmap_call(cfg, [["VacationResponse/set", {"accountId": acct_id, "update": {"singleton": restore}}, "vs_restore"]])


def test_quota_and_archive_account(cfg: JMAPConfig, acct_id: str, sess: dict) -> None:
    res_q = jmap_call(cfg, [["Quota/get", {"accountId": acct_id}, "q0"]])
    mr_q = res_q.get("methodResponses") or []
    q_ok = len(mr_q) == 1 and mr_q[0][0] == "Quota/get" and isinstance(mr_q[0][1].get("list"), list)
    record("JMAP_Quota_get_primary", q_ok, f"resp={mr_q[:1]}")

    accounts = sess.get("accounts") or {}
    arch_id = next((str(aid) for aid in accounts if aid != acct_id), "")
    if arch_id:
        res_a = jmap_call(
            cfg,
            [
                ["Mailbox/get", {"accountId": arch_id}, "am0"],
                ["Quota/get", {"accountId": arch_id}, "aq0"],
            ],
        )
        mr_a = res_a.get("methodResponses") or []
        arch_ok = len(mr_a) == 2 and mr_a[0][0] == "Mailbox/get" and mr_a[1][0] == "Quota/get"
        record("JMAP_ArchiveAccount_Quota", arch_ok, f"archiveId={arch_id}")


def test_push_ssrf_and_eventsource(cfg: JMAPConfig) -> None:
    res = jmap_call(
        cfg,
        [["PushSubscription/set", {"create": {"p1": {"deviceClientId": "e2e", "url": "http://127.0.0.1:9999/hook"}}}, "p0"]],
    )
    mr = res.get("methodResponses") or [[None, {}]]
    not_created = mr[0][1].get("notCreated") or {}
    record("JMAP_PushSubscription_SSRF_blocked", "p1" in not_created, f"notCreated={list(not_created.keys())}")

    st_sse, _, body_sse = http_req(
        cfg.opener,
        cfg.base_url,
        "/jmap/eventsource?types=*&closeafter=state&ping=0",
        headers={"Authorization": cfg.auth_header},
    )
    txt = body_sse.decode("utf-8", errors="replace")
    record("JMAP_EventSource_state", st_sse == 200 and "event: state" in txt, f"st={st_sse}")


def test_blob_ext_querychanges_and_mdn_parse(cfg: JMAPConfig, acct_id: str) -> None:
    email_sort = [{"property": "from", "isAscending": True}]
    res = jmap_call(
        cfg,
        [
            ["Blob/upload", {"accountId": acct_id, "create": {"b1": {"type": "text/plain", "data": [{"data:asText": "E2EBlob"}]}}}, "bu0"],
            ["Blob/get", {"accountId": acct_id, "ids": ["#b1"], "properties": ["id", "size", "data:asText", "digest:sha-256"]}, "bg0"],
            ["Mailbox/query", {"accountId": acct_id}, "mq0"],
            ["Email/query", {"accountId": acct_id, "sort": email_sort}, "eq0"],
            ["Quota/query", {"accountId": acct_id}, "qq0"],
            ["MDN/parse", {"accountId": acct_id, "blobIds": ["#b1"]}, "mp0"],
        ],
    )
    mr = res.get("methodResponses") or []
    blob_list = mr[1][1].get("list") or [] if len(mr) > 1 else []
    mqs = str(mr[2][1].get("queryState") or "") if len(mr) > 2 else ""
    eqs = str(mr[3][1].get("queryState") or "") if len(mr) > 3 else ""
    qqs = str(mr[4][1].get("queryState") or "") if len(mr) > 4 else ""
    mdn_np = (mr[5][1].get("notParsable") or []) if len(mr) > 5 else []
    qc_res = jmap_call(
        cfg,
        [
            ["Mailbox/queryChanges", {"accountId": acct_id, "sinceQueryState": mqs}, "mqc"],
            ["Email/queryChanges", {"accountId": acct_id, "sort": email_sort, "sinceQueryState": eqs}, "eqc"],
            ["Quota/queryChanges", {"accountId": acct_id, "sinceQueryState": qqs}, "qqc"],
        ],
    )
    qmr = qc_res.get("methodResponses") or []
    blob_ok = len(blob_list) == 1 and blob_list[0].get("data:asText") == "E2EBlob"
    qc_ok = len(qmr) == 3 and all(item[0].endswith("/queryChanges") for item in qmr)
    record("JMAP_Blob_Upload_Get_MDNParse_QueryChanges", blob_ok and qc_ok and len(mdn_np) == 1, f"qc={len(qmr)}")


def test_contacts_and_calendars(cfg: JMAPConfig, acct_id: str) -> None:
    cc_id = ""
    ce_id = ""
    uid = f"e2e-{uuid.uuid4().hex[:8]}"
    try:
        res = jmap_call(
            cfg,
            [
                ["AddressBook/get", {"accountId": acct_id}, "ab0"],
                ["ContactCard/set", {"accountId": acct_id, "create": {"c1": {"uid": uid, "name": {"full": f"E2E {uid}"}}}}, "cs0"],
                ["Calendar/get", {"accountId": acct_id}, "cl0"],
                [
                    "CalendarEvent/set",
                    {
                        "accountId": acct_id,
                        "create": {
                            "e1": {
                                "uid": uid,
                                "title": f"E2E Event {uid}",
                                "start": "2026-07-01T10:00:00",
                                "timeZone": "Etc/UTC",
                                "duration": "PT1H",
                                "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "daily", "count": 2}],
                            }
                        },
                    },
                    "es0",
                ],
                [
                    "CalendarEvent/query",
                    {
                        "accountId": acct_id,
                        "expandRecurrences": True,
                        "filter": {"uid": uid, "after": "2026-07-01T00:00:00Z", "before": "2026-07-05T00:00:00Z"},
                    },
                    "eq0",
                ],
                ["ParticipantIdentity/get", {"accountId": acct_id}, "pi0"],
            ],
        )
        mr = res.get("methodResponses") or []
        cc_id = str((mr[1][1].get("created") or {}).get("c1", {}).get("id") or "") if len(mr) > 1 else ""
        ce_id = str((mr[3][1].get("created") or {}).get("e1", {}).get("id") or "") if len(mr) > 3 else ""
        occ_ids = (mr[4][1].get("ids") or []) if len(mr) > 4 else []
        ok = bool(cc_id and ce_id and len(occ_ids) == 2)
        record("JMAP_Contacts_Calendars_Recurrence", ok, f"cc={cc_id} ce={ce_id} occ={len(occ_ids)}")
    finally:
        cleanup = []
        if cc_id:
            cleanup.append(["ContactCard/set", {"accountId": acct_id, "destroy": [cc_id]}, "cd"])
        if ce_id:
            cleanup.append(["CalendarEvent/set", {"accountId": acct_id, "destroy": [ce_id]}, "ed"])
        if cleanup:
            jmap_call(cfg, cleanup)


def test_websocket_jmap(cfg: JMAPConfig, insecure: bool) -> None:
    import os
    import socket
    import struct
    import urllib.parse

    parsed = urllib.parse.urlparse(cfg.base_url)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    raw_sock = socket.create_connection((host, port), timeout=10)
    sock = raw_sock
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(raw_sock, server_hostname=host)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET /jmap/ws HTTP/1.1\r\n"
            f"Host: {parsed.netloc}\r\n"
            f"Authorization: {cfg.auth_header}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Protocol: jmap\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        hdr = b""
        while b"\r\n\r\n" not in hdr:
            chunk = sock.recv(4096)
            if not chunk:
                break
            hdr += chunk
        if b"101 Switching Protocols" not in hdr:
            record("JMAP_WebSocket_RFC8887", False, hdr[:120].decode("utf-8", errors="replace"))
            return
        payload = json.dumps({"@type": "Request", "id": "e2ews", "using": [CAP_CORE], "methodCalls": [["Core/echo", {"ping": 1}, "c0"]]}).encode("utf-8")
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        frame_hdr = bytearray([0x81])
        if len(payload) < 126:
            frame_hdr.append(0x80 | len(payload))
        else:
            frame_hdr.append(0x80 | 126)
            frame_hdr.extend(struct.pack("!H", len(payload)))
        sock.sendall(bytes(frame_hdr) + mask + masked)
        buf = bytearray()
        while len(buf) < 2:
            buf.extend(sock.recv(4096))
        plen = buf[1] & 0x7F
        off = 2
        if plen == 126:
            while len(buf) < 4:
                buf.extend(sock.recv(4096))
            plen = struct.unpack("!H", bytes(buf[2:4]))[0]
            off = 4
        while len(buf) < off + plen:
            buf.extend(sock.recv(4096))
        data = json.loads(bytes(buf[off : off + plen]).decode("utf-8"))
        record("JMAP_WebSocket_RFC8887", data.get("@type") == "Response" and data.get("requestId") == "e2ews", f"type={data.get('@type')}")
    finally:
        sock.close()


def run_tests(args: argparse.Namespace) -> int:
    opener, noredirect = build_openers(args.insecure)
    raw_cred = f"{args.user}:{args.password}".encode("utf-8")
    cfg = JMAPConfig(
        base_url=args.base_url.rstrip("/"),
        user=args.user,
        password=args.password,
        auth_header="Basic " + base64.b64encode(raw_cred).decode("ascii"),
        opener=opener,
        noredirect_opener=noredirect,
    )
    acct_id, sess = test_discovery_and_session(cfg)
    if acct_id:
        test_core_and_blobs(cfg, acct_id)
        test_mail_and_submission_guard(cfg, acct_id)
        test_sieve_and_vacation(cfg, acct_id)
        test_quota_and_archive_account(cfg, acct_id, sess)
        test_push_ssrf_and_eventsource(cfg)
        test_blob_ext_querychanges_and_mdn_parse(cfg, acct_id)
        test_contacts_and_calendars(cfg, acct_id)
        test_websocket_jmap(cfg, args.insecure)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Live RFC 8620/8621/9661/9219 JMAP E2E test suite")
    parser.add_argument("--base-url", required=True, help="Base HTTPS URL (e.g. https://mail.hermesdns.com)")
    parser.add_argument("--user", required=True, help="Test user email")
    parser.add_argument("--password", required=True, help="Test user password")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    args = parser.parse_args()
    return run_tests(args)


if __name__ == "__main__":
    sys.exit(main())
