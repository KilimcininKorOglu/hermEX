---
id: recipient-routing-matrix
title: Wildcard Subdomain & Regex Recipient Routing Matrix
sidebar_label: Routing Matrix
description: Route wildcard subdomains and regex local-part patterns to shared mailboxes, dynamic folders, distribution lists, inbound webhooks, or priority relays.
keywords: [wildcard subdomain, regex routing, recipient routing matrix, inbound webhook, MT-PRIORITY]
---

# Wildcard Subdomain & Regex Recipient Routing Matrix

The recipient routing matrix evaluates inbound and internal submission recipients against domain-scoped rules that match single-level wildcard subdomains (`*.domain.tld`), multi-level wildcard subdomains (`**.domain.tld`), subdomain regular expressions, and local-part patterns (`exact`, `glob`, `regex`).

## Evaluation Order

1. Exact local mailboxes, aliases, distribution lists, and active spam traps resolve first.
2. When an existing mailbox is matched, matrix rules run only if `apply_to_existing` is enabled (`copy` keeps the original mailbox delivery; `override` or `consume` replaces it).
3. When no local mailbox, list, or spam trap matches, active routing matrix rules execute in specificity order: exact domain match first, longest hosted base domain next, then `priority ASC, id ASC`.
4. Existing `inbound_routes` also support `*.domain.tld`, `**.domain.tld`, and `re:` local-part patterns.

## Supported Targets

| Target Type       | Behavior                                                                                                                                      |
|-------------------|-----------------------------------------------------------------------------------------------------------------------------------------------|
| `mailbox`         | Delivers to a mailbox in the same hosted domain with optional `target_folder` template expansion (`${subdomain}`, `${local}`, `$1`..`$9`).    |
| `mlist`           | Expands a distribution list in the same hosted domain.                                                                                        |
| `inbound_webhook` | Enqueues the message into an existing enabled `inbound_routes` webhook in the same hosted domain.                                             |
| `relay`           | Forwards to an external address through the relay spool with optional `MT-PRIORITY` (`-9..9`) and ARC/SRS0 sealing on unauthenticated intake. |
| `reject`          | Rejects the recipient at SMTP `RCPT TO` with `550 5.7.1`.                                                                                     |
| `drop`            | Accepts the recipient silently without storing a copy.                                                                                        |

## DNS Prescription & Check

Whenever a hosted domain has at least one enabled wildcard (`wildcard_single`, `wildcard_multi`, or `regex`) rule, DNS prescription, DNS health checks, and managed DNS sync include:

```text
*.domain.tld  MX  10 <mail-hostname>
```

## Management Surfaces

- **Admin UI**: `/admin/ui/routing-matrix`
- **REST API**: `GET/POST /admin/routing-matrix`, `GET/PUT/DELETE /admin/routing-matrix/{id}`, `POST /admin/routing-matrix/simulate`, `GET /admin/routing-matrix/hits`, `GET /admin/routing-matrix/stats`
- **CLI**: `list-routing-rules`, `create-routing-rule`, `update-routing-rule`, `delete-routing-rule`, `simulate-routing-rule`, `list-routing-hits`, `routing-matrix-stats`
- **MCP**: `list_routing_rules`, `create_routing_rule`, `update_routing_rule`, `delete_routing_rule`, `simulate_routing_rule`, `list_routing_hits`, `routing_matrix_stats`
- **Metrics**: `hermex_routing_matrix_matches_total{target_type,action}`
