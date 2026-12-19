---
title: Phishing Simulation and Security Awareness
sidebar_label: Phishing Simulation
description: Built-in simulated phishing campaigns with direct mailbox delivery, credential-free training pages, Webmail Report Phishing correlation, and awareness metrics.
---

# Phishing Simulation and Security Awareness

hermEX includes a built-in phishing simulation and security awareness campaign module. Administrators send controlled simulated phishing emails to scoped domains, distribution groups, or explicit user lists, measure click, credential submit, and Report Phishing rates, and present instant awareness training pages.

## Simulation Modes and Privacy

Each template uses one of two modes:

- **`link_click`**: Links straight to an immediate awareness training page listing red flags and reassurance messaging.
- **`credential_harvest`**: Displays a simulated login prompt with `autocomplete="off"`. When submitted, `POST /phishsim/{token}/submit` records only the submission event timestamp (plus client IP and `User-Agent`). **No submitted password or form body is ever read, parsed, logged, or stored.**

Every deployment ships with 4 immutable built-in templates covering both modes in English (`en`) and Turkish (`tr`).

## Direct Delivery and Webmail Correlation

- **Direct-to-Mailbox Delivery (`mta.DeliverDirect`)**: Campaigns bypass Antispam, Anti-BEC, and DLP so authorized simulations reliably reach target Inboxes across single or clustered pods. An empty envelope sender prevents out-of-office auto-replies from bouncing back to simulated sender domains.
- **Scope Enforcement**: Target expansion (`domain`, `group`, or `users`) is strictly intersected with active mailbox users (`display_type = 0`, `address_status = 0`) inside the campaign's `org` or `domain` scope (capped at `5000` recipients).
- **Webmail "Report Phishing" Integration**: Simulated emails carry `X-Hermex-Simulation: <64-hex-token>` and a unique `Message-ID`. When a recipient clicks **Report phishing** in Webmail, hermEX records a `reported` event on the campaign, skips creating fake SOC `phishing_reports` or ARF alerts, avoids adding a block rule for the simulated sender, and returns `simulation: true` so Webmail displays a congratulatory awareness message.

## Landing Page Security Headers

Both `GET /phishsim/{token}` and `POST /phishsim/{token}/submit` require a 64-character lowercase hex opaque token and serve strict headers:

- `Cache-Control: no-store`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'`

Malformed tokens return `404 Not Found`. Cancelled or expired campaigns return `410 Gone` without recording new interactions.

## RBAC and Scope Isolation

- `SystemAdmin` and `ComplianceAdmin` manage global templates and campaigns across all organizations and domains.
- `SystemAdminRO` can list templates, campaigns, and metrics, but cannot create, modify, launch, cancel, or delete (`403 Forbidden`).
- `OrgAdmin` and `DomainAdmin` are restricted to their authorized organizations and domains. Global template writes, cross-domain campaigns, and referencing foreign private templates return `403 Forbidden`.
- Built-in templates cannot be modified or deleted (`409 Conflict`).
- Roles without compliance read permissions (such as `Helpdesk`) receive `403 Forbidden`.

## Admin Panel and REST API

- **Admin UI**: Open `/admin/ui/phishing-sim` (under `Mail flow` directly below `Phishing reports`).
- **REST endpoints**:
  - `GET /admin/phishing-sim/templates`
  - `POST /admin/phishing-sim/templates`
  - `GET /admin/phishing-sim/templates/{id}`
  - `PUT /admin/phishing-sim/templates/{id}`
  - `DELETE /admin/phishing-sim/templates/{id}`
  - `GET /admin/phishing-sim/campaigns`
  - `POST /admin/phishing-sim/campaigns`
  - `GET /admin/phishing-sim/campaigns/{id}`
  - `POST /admin/phishing-sim/campaigns/{id}/launch`
  - `POST /admin/phishing-sim/campaigns/{id}/cancel`
  - `DELETE /admin/phishing-sim/campaigns/{id}`
  - `GET /admin/phishing-sim/campaigns/{id}/metrics`
  - `GET /admin/phishing-sim/campaigns/{id}/targets` (raw tracking tokens omitted)
  - `GET /admin/phishing-sim/campaigns/{id}/events`

## CLI Commands

```bash
hermex-admin -config /etc/hermex/config.json list-phishing-sim-templates --json

hermex-admin -config /etc/hermex/config.json create-phishing-sim-template \
  --name="Internal Share Exercise" \
  --mode=credential_harvest --lang=tr \
  --sender-name="IT Helpdesk" --sender-email="helpdesk@sim-check.example" \
  --subject="Account check" \
  --html=/tmp/template.html --text=/tmp/template.txt \
  --training-title="Simulation" --training-body="No credentials were stored." \
  --red-flags="Unknown domain,Urgency" \
  --scope=domain --scope-id=1 --json

hermex-admin -config /etc/hermex/config.json create-phishing-sim-campaign \
  --name="Q4 Awareness" --template-id=3 \
  --scope=domain --scope-id=1 \
  --target-type=users --targets="alice@hermesdns.com" \
  --base-url="https://mail.hermesdns.com" --lang=tr --json

hermex-admin -config /etc/hermex/config.json launch-phishing-sim-campaign 1 --json
hermex-admin -config /etc/hermex/config.json phishing-sim-metrics 1 --json
hermex-admin -config /etc/hermex/config.json cancel-phishing-sim-campaign 1
hermex-admin -config /etc/hermex/config.json list-phishing-sim-campaigns
hermex-admin -config /etc/hermex/config.json delete-phishing-sim-template 5
```

Scheduled campaigns run automatically via the background scheduler in `cmd/admin` guarded by advisory lock `hermex_phishing_sim`.

## MCP Tools

- **Read-only (`tierComplianceRead`, usable with `read` MCP tokens)**: `list_phishing_sim_templates`, `show_phishing_sim_template`, `list_phishing_sim_campaigns`, `show_phishing_sim_campaign`, `get_phishing_sim_metrics`.
- **Write (`tierComplianceWrite`)**: `create_phishing_sim_template`, `update_phishing_sim_template`, `delete_phishing_sim_template`, `create_phishing_sim_campaign`, `launch_phishing_sim_campaign`, `cancel_phishing_sim_campaign`.
