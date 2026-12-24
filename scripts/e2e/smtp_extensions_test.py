#!/usr/bin/env python3
"""Live E2E verification for SMTP FUTURERELEASE (RFC 4865), DELIVERBY (RFC 2852), and LIMITS (RFC 9422)."""
from __future__ import annotations

import argparse
import smtplib
import ssl
import sys


def ehlo_lines(host: str, port: int, use_starttls: bool) -> list[str]:
    client = smtplib.SMTP(host, port, timeout=15)
    try:
        code, msg = client.ehlo("e2e.hermesdns.com")
        assert code == 250, f"{host}:{port} EHLO failed: {code} {msg}"
        if use_starttls:
            ctx = ssl.create_default_context()
            client.starttls(context=ctx)
            code, msg = client.ehlo("e2e.hermesdns.com")
            assert code == 250, f"{host}:{port} STARTTLS EHLO failed: {code} {msg}"
        return [line.decode("utf-8", "replace") for line in msg.splitlines()]
    finally:
        client.quit()


def main() -> int:
    parser = argparse.ArgumentParser(description="SMTP FUTURERELEASE/DELIVERBY/LIMITS live E2E")
    parser.add_argument("--host", default="mail.hermesdns.com")
    parser.add_argument("--user", default="alice@hermesdns.com")
    parser.add_argument("--password", required=True)
    args = parser.parse_args()

    # 1. Port 25: DELIVERBY + LIMITS advertised, FUTURERELEASE MUST NOT be advertised.
    p25 = ehlo_lines(args.host, 25, False)
    assert any(l.upper().startswith("DELIVERBY") for l in p25), f"port 25 missing DELIVERBY: {p25}"
    assert any(l.upper().startswith("LIMITS ") for l in p25), f"port 25 missing LIMITS: {p25}"
    assert not any(l.upper().startswith("FUTURERELEASE") for l in p25), f"port 25 leaked FUTURERELEASE: {p25}"
    print("[PASS] 1. Port 25 advertises DELIVERBY and LIMITS and omits FUTURERELEASE")

    # 2. Port 25 rejects HOLDFOR parameter and rejects BY=1;R with 555.
    c25 = smtplib.SMTP(args.host, 25, timeout=15)
    try:
        c25.ehlo("e2e.hermesdns.com")
        code, msg = c25.docmd("MAIL", "FROM:<probe@example.com> HOLDFOR=60")
        assert code == 501, f"port 25 accepted/wrong-coded HOLDFOR: {code} {msg}"
        code, msg = c25.docmd("MAIL", "FROM:<probe@example.com> BY=1;R")
        assert code == 555, f"port 25 expected 555 for BY=1;R, got {code} {msg}"
        code, msg = c25.docmd("MAIL", "FROM:<probe@example.com> BY=0;R")
        assert code == 501, f"port 25 expected 501 for BY=0;R, got {code} {msg}"
        print("[PASS] 2. Port 25 enforces HOLDFOR=501, BY=1;R=555, BY=0;R=501")
    finally:
        c25.quit()

    # 3. Port 587 after STARTTLS advertises FUTURERELEASE, DELIVERBY, and LIMITS.
    c587 = smtplib.SMTP(args.host, 587, timeout=15)
    try:
        c587.ehlo("e2e.hermesdns.com")
        c587.starttls(context=ssl.create_default_context())
        code, msg = c587.ehlo("e2e.hermesdns.com")
        assert code == 250, f"port 587 TLS EHLO failed: {code} {msg}"
        lines = [line.decode("utf-8", "replace") for line in msg.splitlines()]
        assert any(l.upper().startswith("FUTURERELEASE ") for l in lines), f"port 587 missing FUTURERELEASE: {lines}"
        assert any(l.upper().startswith("DELIVERBY") for l in lines), f"port 587 missing DELIVERBY: {lines}"
        assert any(l.upper().startswith("LIMITS ") for l in lines), f"port 587 missing LIMITS: {lines}"
        print("[PASS] 3. Port 587 advertises FUTURERELEASE, DELIVERBY, and LIMITS")

        c587.login(args.user, args.password)
        code, msg = c587.docmd("MAIL", f"FROM:<{args.user}> HOLDFOR=99999999")
        assert code == 501, f"port 587 expected 501 for oversized HOLDFOR, got {code} {msg}"
        code, msg = c587.docmd("MAIL", f"FROM:<{args.user}> HOLDFOR=3600 BY=1800;R")
        assert code == 501, f"port 587 expected 501 for HOLDFOR>BY, got {code} {msg}"
        code, msg = c587.docmd("MAIL", f"FROM:<{args.user}> HOLDFOR=3600 BY=7200;R")
        assert code == 250, f"port 587 expected 250 for valid HOLDFOR+BY, got {code} {msg}"
        c587.rset()
        print("[PASS] 4. Port 587 validates HOLDFOR bounds and RFC 4865 §5.2.2 interaction")
    finally:
        c587.quit()

    print("[PASS] 5. All SMTP FUTURERELEASE/DELIVERBY/LIMITS live E2E checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
