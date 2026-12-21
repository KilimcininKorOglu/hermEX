---
id: index
title: hermEX Documentation
sidebar_label: Overview
sidebar_position: 1
slug: /
description: Official hermEX documentation for deploying and scaling a native Microsoft Exchange Server replacement written in Go with IMAP, ActiveSync, and EWS.
keywords: [hermEX, Exchange replacement, Go mail server, ActiveSync, EWS, MAPI/HTTP, IMAP, JMAP]
---

# hermEX Documentation

hermEX is a modular, native Microsoft Exchange Server replacement written in Go. It implements the Exchange wire protocols and open mail standards inside a single self-hosted stack so Outlook, mobile ActiveSync clients, IMAP/POP3/SMTP clients, CalDAV/CardDAV apps, and webmail connect without modification.

## Start Here

- **[Single-Node Installation](./install.md)**: Prepare a standalone Linux server, run `install.sh`, publish DNS records (Cloudflare or any DNS provider), enable DKIM signing, and verify all 14 daemons.
- **[Multi-Node Installation](./multi-node-install.md)**: Deploy a multi-pod cluster sharing MariaDB, configure `node_id` and all six shared secrets, register pods in `servers`, assign `homeserver` routing, and verify cross-pod delivery.
- **[Single-to-Multi Migration](./single-to-multi-node-migration.md)**: Convert an existing single-node server into `Pod 0`, share or migrate MariaDB, join new backend pods, monitor multi-pod health in Live status, and move populated mailboxes live between pods.
- **[Shared MariaDB 11.8 Cluster](./cluster/shared-mariadb-cluster.md)**: Build a 3-node MariaDB 11.8 Galera cluster behind a Keepalived VIP (`10.0.0.5:3306`) using HAProxy or MaxScale, plus 2-node `garbd` and GTID Read-Only Replica topologies (`promote-mariadb.sh`).
- **Ingress Topologies**: Choose **[DNS Round-Robin](./cluster/ingress-dns-round-robin.md)** (no extra proxy), **[Stateless Edge Proxy Node](./cluster/ingress-edge-proxy.md)** (`cluster_edge_only: true`), or **[L4 TCP Load Balancer](./cluster/ingress-l4-load-balancer.md)** (HAProxy, Envoy, Keepalived VIP, or Cloud NLB).
- **[Quick Exchange Setup](./quick-exchange-setup.md)**: Configure a complete multi-tenant organization and domain in the Admin Panel, including users, domain administrators, shared mailboxes, delegates, aliases, mailing lists, rooms, external contacts, and public folders.
- **[HA & Rolling Updates](./high-availability-and-rolling-updates.md)**: Architecture and operations guide for multi-pod horizontal scaling, signed inter-pod HTTP routing, Active-Passive failover pods, shared MariaDB outbound relay spool (`relay_database_dsn`), and Expand-and-Contract rolling updates.
- **[OpenLDAP & Active Directory Sync](./ldap-and-ad-sync.md)**: Synchronize users, aliases (`proxyAddresses`), profile fields, photos, distribution groups, and GAL contacts from OpenLDAP (`inetorgperson`) or Microsoft Active Directory (`ad`) with live LDAPS/StartTLS bind-to-verify authentication.
- **[OAuth2, OIDC & SASL Modern Auth](./oauth2-modern-auth.md)**: Configure external IdP JWKS/Introspection validation or built-in OAuth2/OIDC PKCE authorization with `OAUTHBEARER`, `XOAUTH2`, HTTP Bearer, `require_oauth`, and Thunderbird Autoconfig.
- **[Web SSO (OIDC, OAuth2 & SAML 2.0)](./sso-oidc-saml.md)**: Enable enterprise browser Single Sign-On for Webmail and Admin Panel with Keycloak, Microsoft Entra ID, and Authentik, including SP/IdP SAML metadata, Single Logout, per-domain enforcement, and `?local=1` break-glass recovery.
- **[Observability (Prometheus, OTel & Alerts)](./observability-metrics-tracing-alerts.md)**: Scrape `/metrics` and federated `/admin/metrics`, export W3C-correlated OTLP/HTTP traces, and fire signed webhook or email threshold alerts.
- **[Scheduled & Off-Site Backups](./scheduled-offsite-backups.md)**: Schedule live-safe MariaDB and mailbox backups to S3, SFTP, or local storage with optional AES-256-GCM encryption, GFS pruning, remote verification, and `REPLGUID`-safe restore.
- **[Compliance, DLP, Journaling, eDiscovery & MRM](./compliance-dlp-ediscovery-audit.md)**: Configure Transport Rules, moderation queues, DLP detectors, `[MS-XJRNL]` journaling, Litigation Hold, multi-mailbox KQL eDiscovery, MRM retention with Online Archive, and SHA-256 hash-chained audit logs.
- **[Mailbox & Cloud Migration Guide](./migration-guide.md)**: Migrate mailboxes and PIM data from Microsoft 365 Graph, Exchange EWS, Google Workspace, IMAP `XOAUTH2`, PST/MBOX/vCard archives, bulk CSV, and live cross-pod `pod_move`.
- **[Antispam, Antivirus, DKIM, BIMI, DANE & Outbound Egress](./antispam-av-dkim-bimi.md)**: Configure SPF, RSA/Ed25519 DKIM, DMARC, ARC, SRS0, BIMI VMC, DANE TLSA, MTA-STS, `REQUIRETLS`, SpamAssassin/URIBL/Bayes rules, ClamAV quarantine portals, ARF phishing reports, and dedicated egress IP warmup.
- **[End-to-End Encryption & Strong Auth](./smime-openpgp-webauthn.md)**: Deploy S/MIME 4.0 with CRL/OCSP checking, OpenPGP RFC 9580 + WKD, TOTP 2FA with protocol app passwords, and FIDO2 WebAuthn passkeys on both Webmail and Admin Panel.
- **[RBAC & MCP Server Guide](./rbac-and-mcp.md)**: Apply Separation-of-Duties roles across all 14 RBAC permissions and connect automation clients safely to `/admin/mcp` with scoped Bearer tokens.
- **[Dynamic Distribution Groups and Domain Aliases](./dynamic-groups-and-domain-aliases.md)**: Create real-time query-based distribution groups and secondary alias domains with DNS, DKIM, Send-As, login, and policy inheritance.
- **[Interactive Mail Flow and Rule Simulator](./mail-flow-simulator.md)**: Run read-only dry-run diagnostics on raw `.eml` files or synthetic messages across routing, antispam, compliance, Sieve, inbox rules, and egress IP pools.
- **[Automated Executive Security Brief](./executive-security-brief.md)**: Schedule weekly HTML and PDF reports covering blocked threats, targeted users, DLP incidents, hybrid SPF/DKIM/DMARC/BIMI scores, and mailbox quota trends.
- **[Phishing Simulation and Security Awareness](./phishing-simulation.md)**: Run controlled phishing exercises with direct mailbox delivery, credential-free training pages, Webmail Report Phishing correlation, and campaign metrics.
- **[Immutable WORM Compliance Archive](./worm-compliance-archive.md)**: Seal journaling and Online Archive `.eml` records with RFC 3161/5816 timestamps, S3 Object Lock (`COMPLIANCE`/`GOVERNANCE`), legal hold, and SHA-256 hash-chained ledgers.
- **[Expiring Forwards & Temporary Grants](./expiring-forwards-and-delegates.md)**: Set automatic expiration timestamps, pre-expiry reminders, revocation notices, and guardrails for forwards, delegates, send-as, and send-on-behalf permissions.
- **[DMARC Forensic Reports (ruf), SPF Flattener & Policy Simulator](./dmarc-ruf-spf-flattener-simulator.md)**: Inspect RFC 6591 failure reports with PII redaction, validate and flatten SPF records under the RFC 7208 10-lookup limit, and simulate DMARC policy transitions using real aggregate reports.
- **[Newsletter & One-Click Unsubscribe Manager (RFC 8058)](./newsletter-unsubscribe-manager.md)**: Group mailing lists by `List-Id` or sender in Webmail, enforce strict RFC 8058 DKIM-verified one-click POST with `mailto:`/web link fallbacks and SSRF guards, bulk archive/delete/block senders, and manage `unsubscribe_settings` across Admin UI, CLI, and MCP.
- **[Privacy Image Proxy & Tracking Pixel Blocker](./privacy-image-proxy-tracker-blocker.md)**: Proxy remote images through HMAC-signed Webmail endpoints to hide recipient IP/device details, block known and `1x1` tracking pixels, strip URL tracking parameters, and manage `privacy_proxy_settings` across Admin UI, CLI, and MCP.
- **[Disposable Masked Emails](./masked-email.md)**: Generate site-specific random aliases, mute (`550 5.1.1`) or permanently tombstone compromised aliases, auto-select them on reply, expose JMAP `MaskedEmail`, and manage `masked_email_settings` across Admin UI, CLI, and MCP.
- **[Central Signatures, Campaign Banners & Mail Merge](./central-signatures-and-mail-merge.md)**: Inject department/group-targeted HTML signatures with dynamic GAL variables and RFC 2392 CID photos, scheduled announcement banners, and queued Mail Merge batch sending inside Webmail.
- **[Sandboxed Document Preview & Attachment Gallery](./document-preview-and-attachment-gallery.md)**: Preview PDF, Office, EML, ICS, VCF, source code, and image attachments inside a strict sandbox with optional ONLYOFFICE Docs viewing and a conversation-wide Attachment Gallery.
- **[Autodiscover Auto-Mapping](./autodiscover-automapping.md)**: Automatically attach delegated and shared mailboxes in Outlook via MS-OXDSCLI `AlternativeMailbox` and MS-OXWSADISC `AlternateMailboxes` with per-grantee opt-out controls.
- **[Recurring Scheduled Emails](./recurring-scheduled-emails.md)**: Automate periodic emails with calendar presets or 5-field cron expressions, IANA timezones, dynamic date variables, and fail-closed draft approval before delivery.
- **[Structured Email Cards (schema.org)](./structured-email-cards.md)**: Dynamically extract flight, hotel, parcel, event, and invoice summary cards from JSON-LD and Microdata in Webmail with authentication warnings, calendar import, and Admin/CLI/MCP policy controls.
- **[Meeting Polls (FindTime)](./meeting-polls.md)**: Send cryptographic per-voter scheduling poll links with optional open voting, tentative calendar holds, auto-scheduling on consensus, and one-click RFC 5546 iTIP invite creation.
- **[Exchange Voting Buttons (PidLidVerbStream)](./voting-buttons.md)**: Send Outlook-compatible voting buttons with TNEF interoperability, fallback MIME headers, automatic Sent Items `PidTagRecipientTrackStatus` tracking, and live Webmail summary tables.
- **[Team Workspace Bundles](./team-workspaces.md)**: Provision and manage a shared mailbox, calendar, contacts book, and tasks list under one group identity with synchronized `owner`, `member`, and `viewer` permissions across protocols.
- **[Inbound Mail-to-API Routing](./inbound-routes.md)**: Convert matching incoming emails (including virtual `consume` addresses like `support+ticket@` and `invoices@`) into signed JSON webhooks for Jira, Linear, GitHub, ERP, or custom HTTP endpoints with quote stripping, hybrid attachment handling, and async outbox retries.

## Supported Protocols

| Service                | Protocol / Port                                         | Purpose                                                                   |
|------------------------|---------------------------------------------------------|---------------------------------------------------------------------------|
| Mail transfer          | SMTP `25`, SMTPS `465`, Submission `587`                | Inbound/outbound mail, SPF/DKIM/DMARC/ARC, MTA-STS                        |
| Mailbox access         | IMAP `143`, IMAPS `993`, POP3 `110`, POP3S `995`        | Standard mail clients, IDLE, CONDSTORE, ACL, NOTIFY, MULTISEARCH, REPLACE |
| Sieve filtering        | ManageSieve `4190`                                      | Server-side mail filtering scripts                                        |
| Unified HTTPS door     | Gateway HTTPS `443`, HTTP `80` (ACME / redirect)        | Webmail SPA, Admin Panel, Autodiscover, Autoconfig, MTA-STS               |
| Exchange protocols     | EWS, ActiveSync, MAPI/HTTP, RPC/HTTP, NSPI, OAB (`443`) | Native Outlook desktop and mobile Exchange clients                        |
| Open PIM & modern mail | CalDAV, CardDAV, JMAP (`443`)                           | Calendar, contacts, and JMAP clients                                      |

See also: [Contact Deduplication & Enrichment](contact-dedup.md), [Managed DNS Sync](managed-dns-sync.md), [Automatic Quota Warnings & Storage Assistant](quota-warnings-and-storage-assistant.md), [Maintenance Mode & Graceful Pod Drain](pod-drain-maintenance.md), [DNSBL / RBL Reputation Monitor](dnsbl-reputation-monitor.md), [Declarative Config (GitOps)](declarative-config-gitops.md), [Deliverability & TLS Observatory](deliverability-tls-observatory.md), [Mobile Push Bridge](mobile-push-bridge.md), [Automated S/MIME Lifecycle & Gateway Encryption](smime-lifecycle-and-gateway-encryption.md), [Priority Relay Lanes (MT-PRIORITY)](priority-relay-lanes.md), [CalDAV Timezone Normalization and Series Partial Conflicts](caldav-timezone-and-series-conflicts.md), [SMTP Honeypot & Spam Traps](spam-traps-honeypot.md), [Wildcard Subdomain & Regex Recipient Routing Matrix](recipient-routing-matrix.md), [MailTips (MS-OXWMT)](mailtips.md), [Cross-Org Free/Busy Federation](freebusy-federation.md), [Address Book Policies (ABP) and Hierarchical Address Book (HAB)](abp-and-hab.md), [ActiveSync (EAS) 16.1 Parity](eas161-parity.md), [MAPI / Outlook SearchFolder, QuickSteps, and Category Sync](mapi-outlook-sync.md).
