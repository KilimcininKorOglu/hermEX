---
title: Interactive Mail Flow and Rule Simulator
sidebar_label: Mail Flow Simulator
description: Read-only dry-run mail flow debugger for testing raw .eml files or synthetic messages across routing, antispam, compliance, Sieve, inbox rules, and egress IP pools.
---

# Interactive Mail Flow and Rule Simulator

hermEX provides a read-only dry-run mail flow simulator across the Admin Panel, REST API, CLI (`hermex-admin simulate-mail-flow`), and MCP (`simulate_mail_flow`). It evaluates either a raw RFC 5322 `.eml` message or a synthetic message through the live mail policy pipeline without queuing, delivering, modifying mailbox stores, recording Sieve duplicates, or consuming egress IP warmup quotas.

## Read-Only Guarantees

- The simulator never delivers mail, writes to the relay spool, or mutates message trace history.
- Mailbox inspection uses `objectstore.OpenExisting` and evaluates Exchange Inbox Rules (`MS-OXORULE`) and Out-of-Office state in memory without writing to SQLite.
- Sieve evaluation executes without recording `duplicate` extension hashes.
- Egress IP pool resolution reads active pools, gateway overrides, split-domain hosts, and warmup caps without incrementing daily or hourly counters.
- Input limits cap raw `.eml` payloads at `2 MiB` (`2097152` bytes), recipients at `25`, and synthetic attachments at `10`.

## Evaluated Pipeline Stages

The simulator executes stages in chronological order and reports structured `steps`, per-recipient `outcomes`, `antispam` metrics, `egress` candidates, `added_headers`, `journal_targets`, and `warnings`:

1. **Envelope and Send-As**: Infers message direction (`inbound`, `outbound`, `internal`, or explicit override) and checks Send-As authorization and unauthenticated hosted sender spoofing.
2. **Routing**: Resolves domain aliases, mailing lists and dynamic distribution groups, mailboxes, user aliases, plus-addressing, forwards, catch-all routes, split-domain relays, and external recipients.
3. **Antispam, Bayes, and SpamAssassin Rules**: Runs deterministic offline evaluation by default using the live Bayes model, SpamAssassin ruleset, operator sender access rules, per-recipient allow/block overrides, and per-recipient spam thresholds. Optional simulated overrides cover `SPF`, `DKIM`, `DMARC`, `DMARCPolicy`, `DNSBL`, and `URIBL`. Enable `run_dns_checks` (`--live-dns`) to perform live DNS lookups.
4. **Anti-BEC**: Evaluates external sender banner tagging, VIP display-name spoofing, and lookalike domain detection.
5. **Transport Rules and Moderation**: Evaluates active Transport Rules and domain moderation settings.
6. **DLP**: Evaluates active Data Loss Prevention rules and records matching actions.
7. **Journaling**: Matches active compliance journaling rules and reports target addresses.
8. **Sieve and Inbox Rules**: Evaluates global/user Sieve scripts and Exchange Inbox Rules in accordance with the domain's effective rule mode (`sieve_first`, `sieve_only`, or `rules_first`).
9. **Egress Selection**: Reports split-domain relays, domain/global SMTP gateway overrides, and egress IP pool candidates with `HELO`, `PTR`, pause status, and warmup caps.

## RBAC and Tenant Scope

- **Global access**: `SystemAdmin`, `SystemAdminRO`, and `ComplianceAdmin` can simulate messages for any domain.
- **Scoped access**: `OrgAdmin`, `DomainAdmin`, and `DomainAdminRO` can simulate messages only when every hosted sender and recipient domain is inside their authorized scope and at least one local domain is present. Out-of-scope domains return `403 Forbidden`.
- **Lowest privilege**: Roles without compliance read access (such as `Helpdesk` with `ResetPasswd` only) receive `403 Forbidden`.

## Admin Panel and REST API

- **Admin UI**: Open `/admin/ui/mailflow-simulator` (listed in the navigation menu directly under `Message trace`). Paste raw RFC 5322 content, upload a `.eml` file (up to `2 MiB`), or fill in synthetic headers, body, and authentication overrides. Form submission (`POST /admin/ui/mailflow-simulator/run`) enforces CSRF protection (`_csrf`).
- **REST API**: `POST /admin/mailflow/simulate` accepts a JSON `SimulateRequest` and returns a JSON `SimulateResponse`:

```json
{
  "from": "sender@example.org",
  "recipients": ["alice@hermesdns.com"],
  "subject": "Quarterly invoice",
  "body": "Please review the attached invoice.",
  "direction": "inbound",
  "run_dns_checks": false,
  "simulated_spf": "pass",
  "simulated_dkim": "pass",
  "simulated_dmarc": "fail",
  "simulated_dmarc_policy": "reject",
  "simulated_dnsbl_hit": false,
  "simulated_uribl_hit": false
}
```

Key request fields: `raw`, `from`, `from_header`, `recipients`, `cc`, `subject`, `body`, `headers`, `attachments` (`filename`, `content_type`, `content`), `client_ip`, `helo_name`, `auth_user`, `direction` (`auto`, `inbound`, `outbound`, `internal`), `run_dns_checks`, `simulated_spf`, `simulated_dkim`, `simulated_dmarc`, `simulated_dmarc_policy`, `simulated_dnsbl_hit`, and `simulated_uribl_hit`.

Key response fields: `dry_run` (always `true`), `direction`, `sender`, `auth_user`, `recipients`, `final_action`, `message_size`, `antispam`, `steps`, `outcomes`, `egress`, `added_headers`, `journal_targets`, and `warnings`.

## CLI Usage

Run headless simulations directly on any node with `hermex-admin simulate-mail-flow`:

```bash
hermex-admin -config /etc/hermex/config.json simulate-mail-flow \
  --from=sender@example.org \
  --to=alice@hermesdns.com \
  --subject="DMARC test" \
  --body="Simulated body" \
  --spf=fail \
  --dkim=fail \
  --dmarc=fail \
  --dmarc-policy=reject \
  --json
```

To inspect an existing `.eml` file with live DNS checks enabled:

```bash
hermex-admin -config /etc/hermex/config.json simulate-mail-flow \
  --eml=/path/to/sample.eml \
  --direction=inbound \
  --live-dns
```

Supported flags: `--eml=<file>`, `--from=<addr>`, `--from-header=<val>`, `--to=<a,b>`, `--cc=<a,b>`, `--subject=<text>`, `--body=<text>`, `--auth-user=<addr>`, `--direction=auto|inbound|outbound|internal`, `--client-ip=<ip>`, `--helo=<host>`, `--spf=<res>`, `--dkim=<res>`, `--dmarc=<res>`, `--dmarc-policy=<pol>`, `--dnsbl`, `--uribl`, `--live-dns`, and `--json`.

The CLI loads Bayes models and SpamAssassin rules from MariaDB (`antispam_artifacts`), falling back to `data_dir` and then the embedded baseline ruleset.

## MCP Tool

Automation clients with `tierComplianceRead` access can invoke the read-only `simulate_mail_flow` tool over `/admin/mcp`. It accepts the same JSON schema as `POST /admin/mailflow/simulate` and returns the structured `SimulateResponse`.
