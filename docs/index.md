---
id: index
title: hermEX Documentation
sidebar_label: Overview
sidebar_position: 1
slug: /
---

# hermEX Documentation

hermEX is a modular, native Microsoft Exchange Server replacement written in Go. It implements the Exchange wire protocols and open mail standards inside a single self-hosted stack so Outlook, mobile ActiveSync clients, IMAP/POP3/SMTP clients, CalDAV/CardDAV apps, and webmail connect without modification.

## Start Here

- **[Single-Node Installation](./install.md)**: Prepare a standalone Linux server, run `install.sh`, publish DNS records (Cloudflare or any DNS provider), enable DKIM signing, and verify all 14 daemons.
- **[Multi-Node Installation](./multi-node-install.md)**: Deploy a multi-pod cluster sharing MariaDB, configure `node_id` and all six shared secrets, register pods in `servers`, assign `homeserver` routing, and verify cross-pod delivery.
- **[Single-to-Multi Migration](./single-to-multi-node-migration.md)**: Convert an existing single-node server into `Pod 0`, share or migrate MariaDB, join new backend pods, monitor multi-pod health in Live status, and move populated mailboxes live between pods.
- **[Quick Exchange Setup](./quick-exchange-setup.md)**: Configure a complete multi-tenant organization and domain in the Admin Panel, including users, domain administrators, shared mailboxes, delegates, aliases, mailing lists, rooms, external contacts, and public folders.
- **[HA & Rolling Updates](./high-availability-and-rolling-updates.md)**: Architecture and operations guide for multi-pod horizontal scaling, signed inter-pod HTTP routing, Active-Passive failover pods, shared MariaDB outbound relay spool (`relay_database_dsn`), and Expand-and-Contract rolling updates.

## Supported Protocols

| Service                | Protocol / Port                                         | Purpose                                                     |
|------------------------|---------------------------------------------------------|-------------------------------------------------------------|
| Mail transfer          | SMTP `25`, SMTPS `465`, Submission `587`                | Inbound/outbound mail, SPF/DKIM/DMARC/ARC, MTA-STS          |
| Mailbox access         | IMAP `143`, IMAPS `993`, POP3 `110`, POP3S `995`        | Standard mail clients, IDLE, CONDSTORE, ACL                 |
| Sieve filtering        | ManageSieve `4190`                                      | Server-side mail filtering scripts                          |
| Unified HTTPS door     | Gateway HTTPS `443`, HTTP `80` (ACME / redirect)        | Webmail SPA, Admin Panel, Autodiscover, Autoconfig, MTA-STS |
| Exchange protocols     | EWS, ActiveSync, MAPI/HTTP, RPC/HTTP, NSPI, OAB (`443`) | Native Outlook desktop and mobile Exchange clients          |
| Open PIM & modern mail | CalDAV, CardDAV, JMAP (`443`)                           | Calendar, contacts, and JMAP clients                        |

## Adding More Documentation Pages

Place any Markdown file (`.md` or `.mdx`) inside the `docs/` directory at the root of the repository. Docusaurus generates the sidebar automatically from directory structure and front matter (`sidebar_position`), and GitHub Actions rebuilds and publishes the site on every push to `main`.

To maintain bilingual parity, add the matching Turkish translation under `website/i18n/tr/docusaurus-plugin-content-docs/current/`.
