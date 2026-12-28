---
id: antispam-av-dkim-bimi
title: Antispam, Antivirus, DKIM, BIMI, DANE & Outbound Egress
sidebar_label: Antispam, AV, DKIM & BIMI
sidebar_position: 15
description: Configure SPF, RSA/Ed25519 DKIM, DMARC, ARC, SRS0, BIMI VMC, inbound/outbound DANE TLSA, MTA-STS, REQUIRETLS, SpamAssassin/URIBL/Bayes rules, ClamAV quarantine portals, phishing ARF reports, and outbound IP pools with warmup.
keywords: [hermEX DKIM, BIMI VMC, DANE TLSA, DMARC, ARC, REQUIRETLS, URIBL, ClamAV quarantine, phishing ARF, egress IP pool, warmup]
---

# Antispam, Antivirus, DKIM, BIMI, DANE & Outbound Egress

hermEX combines modern SMTP transport authentication, cryptographic brand verification, multi-layer antispam scoring, ClamAV antivirus quarantine workflows, user self-service portals, and dedicated outbound IP pool warmup in one integrated pipeline.

---

## 1. Email Authentication & SMTP Transport Security

### Inbound & Outbound Authentication Stack

| Standard              | Reference               | Behavior in hermEX                                                                                                                                                                                                        |
|-----------------------|-------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **SPF**               | RFC 7208                | Evaluates connecting IP (`PROXY protocol` aware when behind HAProxy/nginx) against `MAIL FROM` and `HELO` domains with bounded DNS lookup deadlines.                                                                      |
| **DKIM**              | RFC 6376, RFC 8463      | Signs outbound authorized mail with per-domain **RSA-2048**, **Ed25519**, or concurrent **dual (RSA + Ed25519)** multi-selector keys (`dkim_keys` encrypted at rest with `key_secret`). Verifies inbound DKIM signatures. |
| **DMARC**             | RFC 7489                | Enforces domain DMARC alignment (`p=none`, `quarantine`, `reject`). `p=reject` overrides allowlists. Parses inbound `rua`/`ruf` reports and optionally emits daily outbound aggregates (`set-dmarc-sending`).             |
| **ARC**               | RFC 8617                | Seals forwarding hops with RSA `ARC-Seal`, `ARC-Message-Signature`, and `ARC-Authentication-Results` (`internal/mta` forwarding engine).                                                                                  |
| **SRS0**              | Sender Rewriting Scheme | Rewrites envelope sender on unauthenticated forwards using HMAC timestamps checked against `srs.MaxAge`.                                                                                                                  |
| **MTA-STS & TLS-RPT** | RFC 8461, RFC 8460      | Serves `/.well-known/mta-sts.txt` (`off`, `testing`, `none`, `enforce`), validates outbound peer MTA-STS policies, and ingests TLS-RPT JSON reports on `POST /tlsrpt` and `postmaster@`.                                  |
| **DANE TLSA**         | RFC 6698, RFC 7672      | Prescribes `_25._tcp.<mx>` (`3 1 1 <sha256>`) DNS records when enabled per domain (`dane_enabled`) and enforces outbound DANE certificate validation on relay connections.                                                |
| **REQUIRETLS**        | RFC 8689                | Honors ESMTP `REQUIRETLS` on submission and outbound relay; refuses downgrade delivery to peers lacking verified TLS (`TLS-Required: No` respected on opt-out).                                                           |
| **PROXY Protocol**    | v1 & v2                 | Preserves real client source IP behind trusted L4 proxies/HAProxy before SPF, rate limiting, and audit checks.                                                                                                            |

```bash
# Generate and activate RSA or Ed25519 DKIM selectors
hermex-admin generate-dkim example.com sel2026 --key-type=ed25519
hermex-admin list-dkim example.com
hermex-admin enable-dkim example.com sel2026
hermex-admin activate-dkim example.com sel2026
hermex-admin export-dkim example.com

# Enable concurrent RFC 8463 dual signing (RSA + Ed25519)
hermex-admin set-dkim-mode example.com dual
hermex-admin show-dkim-mode example.com

# Configure MTA-STS and outbound DMARC reporting
hermex-admin set-mtasts enforce 86400 --confirm-enforce
hermex-admin set-dmarc-sending --enabled=on
```

### Dual DKIM Signing (RFC 8463 Appendix A.3)

Domains migrating from RSA to Ed25519 can sign every outbound message with both algorithms concurrently using distinct selectors:

- **Explicit Signing Mode**: Switch a domain between `single` (default) and `dual` via the Admin Panel DKIM section, REST (`GET`/`PUT /admin/domains/{id}/dkim/mode`), CLI (`show-dkim-mode`, `set-dkim-mode`), or MCP (`show_dkim_mode`, `set_dkim_mode`). In `dual` mode, activation and rotation only deactivate or retire superseded keys of the same algorithm (`rsa` or `ed25519`).
- **Independent Header Order & Fail-Open**: Outbound mail across MTA, Webmail, DAV, JMAP, and IMAP emits `a=ed25519-sha256` above `a=rsa-sha256`, each computed independently over the original headers and body per RFC 8463 Appendix A.3. If one key fails to parse or sign, the error is logged and the other valid signature is still attached.
- **ARC Sealing**: Forwarding hops sealed with ARC (`internal/mta/forward.go`) remain single-key, preferring RSA for receiver compatibility with fallback to Ed25519.
- **DNS Prescription & Check**: `dns-records`, the Admin Panel DNS table, DNS Sync, and `check-dns` list and verify every active selector simultaneously.
- **Scheduled Dual Rotation**: Set `key_type=dual` globally or per domain to stage, verify, promote, and retire separate `<prefix>-rsa-YYYYMM` and `<prefix>-ed25519-YYYYMM` selectors concurrently. Setting `key_type=dual` automatically implies `dual` signing mode unless `signing_mode` is explicitly overridden.

### Scheduled DKIM Key Rotation (RFC 6376 / RFC 5863)

`hermex-admin serve` includes a cluster-locked background scheduler (`LockDKIMRotation`) that manages automated DKIM key lifecycles across hybrid DNS setups:

- **Global Defaults & Per-Domain Policy**: Disabled by default (`enabled=false`, `90` day interval, `14` day grace period, `rsa` key type, `hermex` selector prefix, `delete` retirement mode, `5` minute DNS check cadence). System admins set defaults in **Settings -> Delivery** (`PUT /admin/dkim/rotation-defaults`, CLI `set-dkim-rotation-defaults`, MCP `set_dkim_rotation_defaults`); domain admins can override or reset per domain (`PUT/DELETE /admin/domains/{id}/dkim/rotation`, CLI `set-dkim-rotation`, MCP `set_dkim_rotation`).
- **Staged Key Generation & Selector Uniqueness**: Due domains generate a unique `<prefix>-YYYYMM` selector (`pending_dns`, never reusing retired selectors per RFC 6376 Section 3.1) while the current `active` key keeps signing outbound mail.
- **Hybrid DNS Publication & Propagation Gate**: When `auto_publish_dns=true` and a non-`acme-dns` DNS provider matches (Cloudflare, Route 53, Hetzner, DigitalOcean, PowerDNS, RFC 2136, Webhook), hermEX publishes the TXT record automatically. Without an eligible provider, operators see the `DKIM (Pending)` record in DNS Prescription/Check (`dns-records`, `check-dns`) and publish it manually. Promotion only runs once live DNS TXT `p=` verification succeeds (`VerifyPublishedDKIMTXT`).
- **Safe Switchover & Grace-Period Retirement**: Promoting the new selector atomically switches outbound signing in MariaDB (evaluated dynamically by MTA, relay, webmail, and EAS without restarts) and clears the superseded key's private key immediately while moving it to `retiring` for `grace_period_days`. Once the grace period elapses, the key becomes `retired` and its DNS TXT record is either deleted (`delete`) or replaced with an empty `p=` revocation record (`empty_p`, RFC 6376 Section 3.6.1).

```bash
hermex-admin show-dkim-rotation-defaults
hermex-admin set-dkim-rotation-defaults --enabled=true --interval-days=90 --grace-days=14 --revoke-mode=delete
hermex-admin set-dkim-rotation example.com --enabled=true --key-type=ed25519 --auto-publish-dns=true
hermex-admin show-dkim-rotation example.com
hermex-admin rotate-dkim example.com
hermex-admin retire-dkim example.com hermex-202609
```

---

## 2. BIMI & VMC Cryptographic Verification

When inbound mail passes strict DMARC enforcement (`p=quarantine` or `p=reject`), `cmd/mta` looks up `default._bimi.<domain>` TXT records, fetches the referenced SVG Tiny P/S brand logo and optional VMC (Verified Mark Certificate) X.509 chain, and records `Authentication-Results: ... bimi=pass`.

- **Default & Custom Root CAs**: Operators can register additional trusted VMC Root CA PEM certificates (for DigiCert/Entrust/private test roots) via `/admin/ui/tls`, REST (`/admin/bimi-roots`), CLI (`list-bimi-roots`, `add-bimi-root`, `delete-bimi-root`), or MCP (`list_bimi_roots`, `add_bimi_root`, `delete_bimi_root`).
- **Webmail Logo Display**: Authenticated Webmail sessions display verified BIMI brand avatars safely via `GET /api/v1/bimi/logo`.

---

## 3. DNS Prescription & Live Check

Both CLI and Web UI share the exact same DNS prescription engine (`PrescribeDomainDNSWithOptions`) and live DNS checker (`checkDomainDNS`):

- Automatically outputs required `MX`, `SPF` (including dedicated domain/org egress IPs), `DKIM`, `DMARC`, `BIMI`, `DANE TLSA` (`_25._tcp.<mx>` when `dane_enabled`), `MTA-STS`, `TLSRPT`, OpenPGP `WKD` (`openpgpkey.<domain>`), and `SRV` autoconfig records.

```bash
hermex-admin dns-records example.com
hermex-admin check-dns example.com
```

REST/MCP: `GET /admin/domains/{domainID}/dnscheck`, `dns_records`, `check_dns`.

---

## 4. Antispam Layers (Bayes, SA Rules, URIBL/SURBL & Sender Rules)

Every incoming message receives a composite spam score across independent analyzers (`internal/antispam`):

- **SpamAssassin Rules (`sarules`)**: Header, MIME, structural, and content rules with tunable rule weights.
- **URIBL / SURBL Body Domain Lookup**: Extracts domains from message HTML/text URLs and checks configured RBL zones (`uribl_hit`, `uribl_zones`) with strict DNS timeouts.
- **Bayesian Classifier**: Self-training and operator-triggered (`retrain_bayes`) per-token probability classifier (`antispam-bootstrap`, `antispam-rules`).
- **Greylisting & Rate Limits**: DB-backed live-polled triplet greylisting (`set-greylist`), inbound/outbound rate limits, and connection concurrency limits.
- **Sender Allow/Block Rules**: Evaluated before filtering (`add-sender-rule`, `list-sender-rules`, `delete-sender-rule`). Note that a DMARC `p=reject` policy still overrides sender allowlists to prevent spoofing.
- **Thresholds & Spam History**: Configure per-domain (`/admin/ui/domains/{domainID}`) or per-user spam threshold overrides and audit past spam decisions in `/admin/ui/spam-history`.

---

## 5. ClamAV Antivirus, AV Quarantine & Phishing Reporting

### Scanning Policy & Quarantine Actions

ClamAV (`clamd:3310`) runs in fail-open mode at SMTP `DATA`, `DeliverAndRelay`, and `fetchmail` ingestion so temporary scanner restarts never drop mail silently. Toggle scanning per domain via `hermex-admin set-av-scan <domain> --inbound=on --outbound=on`.

Quarantined payloads are stored safely (isolated from live mailboxes) and can be managed from **Admin -> AV Quarantine** (`/admin/ui/avquarantine`):

| Capability                                    | HTTP Endpoint                                                                                    | CLI (`hermex-admin`)                                                                | MCP Tool                                                                            |
|-----------------------------------------------|--------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------|
| List / Settings / Domain policy               | `GET /admin/av-quarantine`, `/admin/av-quarantine/settings`, `PUT /admin/domains/{id}/av-policy` | `show-av-quarantine-settings`, `set-av-quarantine-settings`, `set-domain-av-policy` | `show_av_quarantine_settings`, `set_av_quarantine_settings`, `set_domain_av_policy` |
| Inspect headers & safe plain-text preview     | `GET /admin/av-quarantine/{id}`                                                                  | `show-av-quarantine <id>`                                                           | `show_av_quarantine`                                                                |
| Download raw `.eml` or password-protected ZIP | `GET /admin/av-quarantine/{id}/download?format=zip\|eml&password=...`                            | `download-av-quarantine <id> <out> [--format=zip\|eml] [--password=P]`              | `download_av_quarantine`                                                            |
| Release with anti-loop headers                | `POST /admin/av-quarantine/{id}/release`                                                         | CLI via API / MCP                                                                   | `release_quarantine`                                                                |
| Deny user release request / Delete item       | `POST /admin/av-quarantine/{id}/deny-request`, `DELETE /admin/av-quarantine/{id}`                | `deny-av-quarantine-request <id>`, `delete-av-quarantine <id>`                      | `deny_av_quarantine_request`, `delete_av_quarantine`                                |

When an item is released, hermEX injects `X-Hermex-Quarantine-Released: id=<id>` and `X-Forefront-Antispam-Report: SFV:SKQ;` anti-loop headers so re-delivery bypasses infinite re-quarantine. Only `SystemAdmin` and `QuarantineOperator` (not `SystemAdminRO`) can inspect, download, release, deny, or delete quarantine items or phishing payloads.

### User Self-Service Quarantine Portal & Report Phishing (`RFC 5965` ARF)

Depending on `user_av_policy` (`admin_only` vs `request_release`), logged-in Webmail users can review their own spam and AV holds under `/api/v1/quarantine/summary`, `/api/v1/quarantine/spam`, and `/api/v1/quarantine/av`:

- Users can release/delete their own spam items or submit a release request (`POST /api/v1/quarantine/av/{id}/request-release`) without ever downloading raw malware bytes.
- From any mailbox view, clicking **Report Phishing** (`POST /api/v1/mail/report-phishing`) or **Not Spam** (`POST /api/v1/mail/report-not-spam`) creates a SecOps triage ticket in `/admin/ui/phishing-reports` and, when `phishing_arf_enabled` and `phishing_reporting_mailbox` are set, dispatches a standards-compliant **RFC 5965 Abuse Reporting Format (`Feedback-Type: fraud`)** message to the security team.
- Operators triage reports with optional one-click global sender blocking and Bayesian retraining (`POST /admin/phishing-reports/{id}/decide`, `hermex-admin decide-phishing-report <id> confirmed_phishing --block-sender --retrain-bayes`, MCP `decide_phishing_report`).

---

## 6. Outbound IP Pools & Gradual IP Warmup

Deliverability-sensitive tenants can isolate outbound relay traffic (`cmd/relay`) onto dedicated source IP addresses bound via `net.Dialer.LocalAddr` with matching per-IP `HELO`/`EHLO` hostnames:

1. **Create a Pool & Assign Domains/Orgs**: Create named pools (`strict_local`, optional `overflow_pool_id`) and attach them to an entire organization (`set-org-egress-pool`) or individual domain (`set-domain-egress-pool`). `dns-records` automatically reflects assigned egress `ip4:`/`ip6:` entries in SPF and prescribes reverse DNS (`in-addr.arpa`) PTR records.
2. **Verify FCrDNS Before Sending**: Run `GET /admin/egress-ips/{ipID}/check-fcrdns` (`check-egress-fcrdns <id>`) to confirm forward `A`/`AAAA` and reverse `PTR` records agree with `helo_name`.
3. **Gradual Warmup Pacing & Auto-Pause**: Enable warmup with `conservative`, `standard`, `aggressive`, or `custom` daily volume schedules, hourly smoothing (`warmup_hourly_pacing`), and automatic pause on delivery error thresholds (`warmup_error_threshold_pct`).

```bash
hermex-admin create-egress-pool --name="transactional-eu" --strict-local=false --enabled=on
hermex-admin add-egress-ip 1 --ip=203.0.113.25 --helo=mta1.example.com --warmup=on --warmup-profile=standard
hermex-admin check-egress-fcrdns 1
hermex-admin set-domain-egress-pool example.com 1
hermex-admin pause-egress-ip 1 --reason="DNS maintenance"
hermex-admin resume-egress-ip 1
hermex-admin reset-egress-warmup 1
```

REST/UI/MCP coverage: `/admin/egress-pools`, `/admin/egress-ips/*`, `/admin/domains/{domainID}/egress-pool`, `/admin/orgs/{orgID}/egress-pool`, `/admin/ui/egress-pools`, and all 14 `*_egress_*` MCP tools (accessible to `SystemAdmin` and `QueueOperator` for pause/resume/FCrDNS checks).
