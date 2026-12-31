# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-31

### Added
- **RFC 9116 `/.well-known/security.txt` publishing and management:** Added global (`domain_id=0`) and optional per-domain overrides served at `hermex-gateway` (`/.well-known/security.txt`, legacy `/security.txt` `301` redirect, and `/.well-known/security-pgp-key.asc`), with `unsigned`, AES-GCM-wrapped server-managed OpenPGP clearsigning (`curve25519` or `rsa4096`), and offline pre-signed modes, plus Security Center UI, REST, CLI, MCP, live E2E, and EN/TR docs.
- **Scheduled `objectstore` SQLite integrity and WAL maintenance:** Added non-destructive `PRAGMA integrity_check`, FTS5 inverted-index corruption detection and safe virtual-table recreation, and `PASSIVE`/`TRUNCATE` WAL checkpointing with per-node scheduling, multi-pod Pod-Bridge manual runs, Admin Panel UI (outside the central-log guard), REST, CLI, MCP, live E2E, and EN/TR docs.
- **LDAP server `pagedResults` and `memberOf`:** Added RFC 2696 Simple Paged Results control (`1.2.840.113556.1.4.319`) and scoped `memberOf` attribute resolution and filtering in `hermex-ldap`.
- **Shadow Parity migration verifier (`hermex-admin migrate verify`):** Added folder, message count, byte size, and deep body hash parity checks across IMAP, Microsoft Graph, Google Workspace, and PST sources with cross-pod snapshot support.
- **HTTP/3 (QUIC), TLS ECH, and CSP/NEL reporting:** Added HTTP/3 listener, dynamic TLS Encrypted Client Hello key rotation, `Reporting-Endpoints` violation collection, and managed DNS `HTTPS` (type 65) record synchronization.
- **White-label CSS theme editor:** Added side-by-side live preview editing for domain and organization branding colors, logos, and custom CSS tokens in the Admin Panel.

### Changed
- **Security hardening:** Upgraded `node-forge`, `isomorphic-dompurify`, and `jsdom`; added `X-Content-Type-Options: nosniff` headers and documented `#nosec` annotations; clamped archive sizes before `int64` conversion; replaced CLI fallback secrets with random bytes; enforced the `Secure` flag on the public onboarding CSRF cookie; failed closed on empty `podbridge` allowed roots; switched `FixStoreOwnership` to `os.Root` and `Lchown`; and capped backup tar verification and IRM license decompression sizes.
- **Tooling, dependencies, and refactors:** Bumped Go to `1.26.12` and `golang.org/x/net` to `v0.64.0`; added Makefile Go security/quality scan targets and `gosec` exclusions; applied Go modernize updates; and upgraded webmail and website ESLint to v10 with `react-x`, `sw.js` linting, `import.meta.dirname` configs, dependency overrides, and complexity cleanup.

### Fixed
- **Admin `201 Created` double `WriteHeader`:** Switched IP defense ban/allowlist and IRM template creation handlers to `writeJSONStatus(w, http.StatusCreated, ...)` so `Content-Type: application/json` is set before locking headers and `auditStatusWriter` emits no superfluous header warnings.
- **Org-scoped LDAP cross-domain groups:** Resolved cross-domain group members in organization LDAP exports with two-pass principal DN resolution.
- **PST export and Shadow Parity accuracy:** Computed real `PrMessageSize` values including header and MIME framing bytes, compared MS-PST parity in native MAPI mode, decoded RFC 2045 transfer encodings during deep parity body hashing, and raised multipart body limits for PST verification uploads.
- **Gateway and TLS ECH:** Served dynamic ECH keys via `GetEncryptedClientHelloKeys` and prevented duplicate proxied `X-Request-Id` headers.
- **Admin query encoding and E2E scripts:** Replaced unchecked `strings.Builder` writes in `makeQuery` and updated SQLite maintenance and theme editor live E2E scripts to use `login` and `hermex_admin_csrf`.

## [0.4.6] - 2026-12-29

### Added
- **Identity, Auth, and Access Control:**
  - Added full-stack OAuth2/OIDC and SAML 2.0 SSO, built-in OAuth2/OIDC authorization server, consent UI, and SASL `OAUTHBEARER`/`XOAUTH2` and HTTP Bearer authentication across protocols.
  - Added WebAuthn/FIDO2 passkeys with Admin Panel self-enrollment and multi-RP-ID scoping.
  - Added SCIM 2.0 provisioning server (RFC 7643/7644), read-only LDAPv3/LDAPS GAL export server, paged LDAP/AD sync, and GAL user hiding.
  - Added fine-grained separation-of-duties RBAC roles, conditional access policies, four-eyes dual-control admin approvals, just-in-time (JIT) privileged access, automated employee offboarding wizard, and self-service security center with login history.
  - Added scoped transactional mail API keys and SMTP submission keys, built-in IP defense and SMTP/Auth tarpitting, and self-service alias requests with approval flow.
  - Added personal user-scoped MCP server (`/mcp/user`) with cluster pod forwarding and Streamable HTTP admin MCP server with RBAC token management.
- **Compliance, Mail Security, and Mail Flow:**
  - Added transport rules with HTML disclaimers and moderation queues, DLP rule engine and incident logging, MS-XJRNL journaling, litigation holds, multi-mailbox eDiscovery search and legal export, MRM retention policies, and In-Place Online Archive.
  - Added enterprise sensitivity labels with auto-labeling engine, IRM rights management enforcement with dynamic watermarking, S3 Object Lock and RFC 3161 WORM compliance archive, external sender banners and Anti-BEC protection, Zero-Hour Auto Purge (ZAP), phishing simulation campaigns, and automated executive security briefs.
  - Added AV quarantine management actions, user quarantine portal, RFC 5965 Report Phishing ARF flow, encrypted archive and zip-bomb policy (`.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.bz2`, `.zst`), and automated MaxMind GeoIP `.mmdb` updater with SHA-256 verification.
  - Added SMTP spam traps with automatic Bayes training and SIEM alerts, commercial reputation API keys (Spamhaus DQS, AbuseIPDB, VirusTotal), wildcard subdomain and regex recipient routing matrix, inbound mail-to-API webhook routing, and interactive dry-run mail flow simulator.
  - Added DMARC `ruf` forensics, SPF flattener, DMARC policy simulator, RFC 8460 TLS-RPT live toggle parity and `no-policy-found` STARTTLS recording, VERP bounce hygiene and auto-muting, and expiring forwards/temporary delegate grants.
- **Exchange and Open Protocols:**
  - Added Offline Address Book (OAB v4 / `/oab/`), Autodiscover v2 `MapiHttp`, Autodiscover delegated/shared mailbox auto-mapping, full MS-OXWMT `GetMailTips` with compose banner, Address Book Policies (ABP), Hierarchical Address Book (HAB), and cross-org Free/Busy federation.
  - Completed EWS Contact CRUD/Sync/MimeContent, Inbox Rules predicates/exceptions/actions, cross-format `ConvertId`, `UpdateItem`, `FindItem`, `ItemAttachment`, availability, streaming/push events, delegate flags, and SOAP operations.
  - Completed MAPI/ROP Public Folder session, categorized `SortTable`, missing ROPs and row notifications, RPC/HTTP NTLMSSP signing/sealing, `NspiModProps`/`NspiGetTemplateInfo`, all 10 NSPI restrictions, unified `oxcfg` FAI (`WorkHours`, `Autocomplete`, signatures), Outlook `.msg` (MS-OXMSG) import/export, and MAPI `SearchFolder`/`QuickSteps`/category sync.
  - Completed ActiveSync (EAS) 16.0/16.1 `GetAttachment`, `ItemOperations Move`, GAL `Find`, `FilterType`, drafts, `ApprovedApplicationList`/`UnapprovedInROMApplicationList`, calendar attachments/forward, tasks/notes recurrence, `ResolveRecipients` cert parity, SMS sync, and MDM device inventory export.
  - Added Sieve/ManageSieve (RFC 5228/5804) daemon with `body`, `regex`, `vacation-seconds`, `duplicate`, `include`, `spamtest`/`virustest`, `imapsieve`, `enotify`, `extlists`, `foreverypart`/`mime`, `mailboxid`, `fcc`, and bidirectional Sieve/Exchange inbox rule converter.
  - Added JMAP (RFC 8620/8621/9661/9219) service with push worker, `queryChanges`, shared accounts, WebSocket (RFC 8887), MDN (RFC 9007), Blob (RFC 9404), Contacts (RFC 9610), Calendars, Principals/Sharing (RFC 9670), and Task sync.
  - Added IMAP Other Users namespace, `\Archive`, `IMAP4rev2`, `UTF8=ACCEPT`, `OBJECTID`, `SAVEDATE`, `PREVIEW`, `STATUS=SIZE`, `APPENDLIMIT`, `PARTIAL`, `NOTIFY`, `MULTISEARCH`, `REPLACE`, `UIDONLY`, `INPROGRESS`, `LIST-MYRIGHTS`, `LITERAL-`, `MESSAGELIMIT`, `CONVERT`, and `LANGUAGE`/`I18NLEVEL=2`.
  - Added SMTP `REQUIRETLS`, `MT-PRIORITY` priority relay lanes, `FUTURERELEASE` (RFC 4865), `DELIVERBY` (RFC 2852), `LIMITS` (RFC 9422), `RRVS` (RFC 7293), `NO-SOLICITING` (RFC 3865), `XCLIENT`, `greet_pause`, `PROXY` protocol, RFC 2033 LMTP server, Sendmail/Postfix Milter v6 bridge, partner and Direct Send SMTP connectors, and outbound egress IP pools with warmup.
  - Added RFC 8463 dual RSA and Ed25519 DKIM signing, scheduled DKIM key rotation, ACME DNS-01 wildcard TLS, BIMI VMC verification, DANE TLSA, `X25519MLKEM768` hybrid TLS, Deliverability Observatory, S/MIME 4.0 and ACME/EST/SCEP lifecycle with gateway encryption, OpenPGP key management, PGP/MIME, WKD, Autocrypt v1.1, and read-only HKP keyserver.
  - Added CalDAV ACL write, `calendar-availability` (RFC 7953), managed attachments (RFC 8607), `calendar-proxy`, `RSCALE` (RFC 7529), `VTIMEZONE` normalization, partial series conflict reporting, and multi-protocol `IPM.DistList` contact group sync.
  - Added 20 built-in country public holiday packs (2024-2035) with custom `.ics` import/export, domain defaults, user overrides, and read-only virtual CalDAV collections (`/dav/calendars/<user>/holidays-<code>/`).
- **Operations, Clustering, Observability, and Migration:**
  - Added multi-node cluster support with `servers` registry, domain homeserver inheritance, MariaDB shared state and relay spool, transparent HTTP/TCP/MTA proxying, signed internal pod bridge, live pod-to-pod mailbox move, Expand-and-Contract schema migrations, health-aware routing, DAG store replication, and graceful pod drain.
  - Added MariaDB `system_logs` central logging (replacing MongoDB), hash-chained admin and mailbox audit trails, real-time SIEM streaming (Syslog/CEF/LEEF/Splunk HEC), signed event-driven webhooks with DLQ, Prometheus `/metrics`, OpenTelemetry tracing with `traceparent` propagation across SMTP/relay/podbridge, and `hermex-admin doctor` system diagnostics.
  - Added scheduled remote S3/SFTP/local backups with encryption, GFS retention, automated restore drills, item-level restore, managed DNS record sync and drift remediation, DNSBL reputation monitor with auto-pause, declarative GitOps config export/diff/apply, multi-tenant org seat/resource quotas, self-service domain onboarding with DNS TXT verification, public `/status` page, storage analytics/chargeback, and quota warning alerts.
  - Added IMAP sync with `XOAUTH2`, M365/EWS/Google Workspace cloud migration, pure-Go PST and streaming RFC 4155 MBOXRD codecs, bulk CSV import, bulk vCard/CSV contact export/import, and SQLite FTS5 full-text search with KQL parity and backfill tools.
- **Webmail and Collaboration:**
  - Added installable PWA with app-shell offline caching, configurable 5-30s Undo Send with durable queue and draft recovery, snooze, extended canned responses (defaults, placeholders, attachments, team sharing), smart dark-mode email renderer with WCAG 2.2 AA accessibility, signed `.mobileconfig` profiles with setup wizard, and multi-org white-label themes with per-language system email templates.
  - Added RFC 8058 one-click newsletter manager, remote image proxy and tracking pixel blocker, disposable masked email aliases, central GAL signature templates, campaign banners, mail merge, sandboxed document preview and attachment gallery, recurring scheduled emails, `schema.org` summary cards, visual rule builder with dry-run preview, shortcut profiles with sender cleanup macros, RSS/Atom feed folders, Team OOO overlay board with leave approvals, follow-up mini kanban board, meeting polls, room kiosk display with catering, Exchange voting buttons, team workspace bundles, contact deduplication, optimistic locking with item versioning, multi-protocol `IPM.Outlook.Recall` parity, and `PidTagOfficeLocation` (`office`) profile field.
  - Added mobile push bridge (APNs, FCM HTTP v1, UnifiedPush), public folder write/subfolder/move/ACL parity, mail-enabled public folders, and mail-level calendar scheduling assistant with `.ics` import, subscriptions, and public share links.
- **Docs and E2E:**
  - Added bilingual EN/TR Docusaurus v3 documentation site and permanent live E2E suites across all protocols and platform features.

### Changed
- Restricted `install.sh` to lifecycle operations (`install`, `update`, `rollback`) with standalone `hermex-admin` CLI.
- Moved Go development toolchain execution to the host and sped up Docker builds, packaging, CI shards, and dev gate runs.
- Standardized Admin Panel template layouts, tables, and icons.
- Refactored OAuth2 parsers, admin tests, and mail/antispam code to use modern Go iterators and slice/string helpers.

### Fixed
- Resolved `errcheck` findings across Go packages and unchecked buffer writes in quarantine, DSN, MDN, JMAP, MRM, archive, objectstore, and `oxcical` code paths.
- Fixed IMAP `FETCH`/`FLAGS` refresh on seen updates, JMAP `Email/queryChanges` sorting, CalDAV `ScopedMailboxLister` lookup, EWS `FindItem` slice paging, ROP `SortTable` viewID refresh, and ActiveSync `X-MS-PolicyKey` header handling.
- Fixed SMTP `Peek(16)` TLS deadlock with OAuth2 enabled, `migrate` advisory lock scoping by database, `webmailapi` auth ordering before export validation, `mta` safety net initialization ordering, and gateway `Host`, `X-Forwarded-For`, and strict sandbox CSP header preservation.
- Fixed admin `high_contrast` cookie persistence, negative audit ID nil dereference, workspace UI auth/domain scope, empty list JSON serialization (`[]`), `FormatSenderName` empty-name fallback, `user-mcp` pod forwarding, and localized security alerts and webmail date formatters.
- Fixed legacy `webmail2` health target duplicate cleanup, `0147_mailtips` migration idempotency, `0180` test cleanup SQL, CLI archive exports using atomic writes, and npm audit vulnerabilities in webmail.

## [0.4.5] - 2026-11-30

### Added
- Added BIMI DNS lookup, SVG proxy, and webmail avatar badge support.
- Completed `hermex-admin` CLI parity with admin API, UI routes, template-level flags, and directory/store operations.
- Allowed opening webmail message rows in a new tab via link.
- Added live E2E test suites under `scripts/e2e/` for IMAP, SMTP, POP3, CalDAV/CardDAV/WebDAV, ActiveSync, EWS/Autodiscover, MAPI/HTTP/NSPI, and Webmail API.

### Changed
- Introduced shared `PageHeader` component and unified page layouts across webmail views.

### Fixed
- Supported IMAP `LIST (SPECIAL-USE)` selection option per RFC 6154.
- Migrated legacy `webmail2` config keys during `install.sh` update.
- Ensured directory and objectstore files inherit parent directory ownership and close database rows safely.
- Allowed moving messages to custom user folders in webmail API.
- Fixed MTA-STS DNS check, delegate access validation, gateway defaults, and CLI validation in admin.
- Fixed webmail preview pane scroll behavior, compact row date overflow, public folder message creation date display, compose dropdown modal scroll lock, and attachment dialog widths.

## [0.4.0] - 2026-11-29

### Added
- Added comprehensive CLI commands in hermex-admin providing complete functional parity with the web administration panel across domain, user, queue, policy, security, organization, public folder, TLS, and health inspection.
- Added multi-selector DKIM key management and key rotation across the directory, administration UI, and CLI.
- Added operator setting to reject incoming messages failing DMARC with p=reject at the SMTP DATA stage.
- Supported DMARC subdomain policies (sp=) and percentage sampling (pct=) in the antispam engine.
- Allowed domain administrators with delegated permissions to manage DKIM keys for their assigned domains.
- Added per-domain MTA-STS and plus addressing toggles, with gateway policy serving, MTA-STS policy caching in relay, and DNS health diagnostics for MTA-STS and TLS-RPT records.
- Added RFC 5233 subaddressing (plus addressing) across inbound delivery, mailing lists, meeting invitations, forwarding fallback, autoreply, and export headers.

### Changed
- Renamed webmail2 and webmail2api packages, modules, and configurations to webmail and webmailapi.
- Hardened static analysis bounds and integer conversions annotated with MS-OX protocol specifications.
- Modernized Go slice iterations and string operations across admin and gateway packages.
- Added unit tests covering auxiliary test commands and remaining daemons.

### Fixed
- Enabled opportunistic TLS delivery in relay when MTA-STS policy mode is testing.
- Fixed race condition in SMTP connection cap test by synchronizing connection teardown.
- Corrected dropped event counter when log spill file path is unconfigured.

## [0.3.6] - 2026-11-29

### Added
- Sharded the Go test gate into three parallel suites in continuous integration, running MariaDB and MongoDB service containers on tmpfs RAM disks and cutting run times by over 40%.
- Added a fast local pre-push verification hook validating formatting, vet, and webmail lint and typecheck under nine seconds.
- Integrated oxlint and Vitest shared test environments for the webmail client, reducing lint times to 14 milliseconds and test runs to two seconds.

### Changed
- Preserved system journal logs across installation reboots.
- Modernized string slicing across antispam, mail transfer, and webmail APIs to use strings.Cut and strings.SplitSeq with zero discarded values.

### Fixed
- Fixed an unused exception identifier in webmail permanent trash deletion.
- Enforced strict refusal checks across mailbox sync to reject synchronization of folders not present in the store.
- Recorded failures when updating contact picture, category, and flag metadata in webmail.
- Prevented property modifications on nonexistent messages in the mailbox store.

## [0.3.5] - 2026-11-26

### Added
- Redirected plain HTTP requests on port 80 to HTTPS; new installations open port 80 and set `gateway_http_addr`.
- Served mail client autoconfiguration (`config-v1.1.xml`) for hosted domains with IMAP, POP3 and SMTP over TLS.
- Listed IMAP, POP3, SMTP and, for clients that ask for it, MAPI/HTTP in the Outlook Autodiscover reply.
- Answered Autodiscover v2 JSON requests for EWS, ActiveSync and Autodiscover v1.
- Answered ActiveSync devices in the mobilesync Autodiscover schema.
- Laid out the webmail and administrator sign-in pages like Outlook on the web, with a full-height brand panel.

### Fixed
- Let the administration panel content use the full page width.

## [0.3.4] - 2026-11-21

### Added
- Unified the webmail and administrator sign-in pages into a shared badge interface that contains both password entry and two-factor authentication steps.
- Added the original message subject to read receipt notifications.
- Added an organization boundary check that prevents sharing or granting mailbox access to users in other organizations.
- Added the ability to assign the application impersonation role from the administrator role editor.
- Added controls on the user management page to configure delegate folder permissions directly.
- Added a configurable minimum password length setting in the administration panel that enforces password length during user creation and password changes.
- Added an administrative setting to cap on-disk log spill files across all daemons and report dropped log events.
- Added Sender Rewriting Scheme support for forwarded messages, Authenticated Received Chain message sealing for relays, and validation of incoming authentication headers.

### Fixed
- Enforced organization boundaries across all protocols to prevent cross-tenant sharing, delegation, alias creation, send-as permissions, free/busy queries, and mailbox logons.
- Restricted delegate search results, notifications, folder copies, deletions, and shared calendar queries to folders where the delegate holds explicit access rights.
- Routed deleted calendar items, contacts, and emptied folders into Recoverable Items across all sync and access protocols.
- Contained unexpected background worker panics in mail transfer, relay, directory fetch, push notifications, and administrative tasks to prevent service crashes.
- Fixed email address parsing across routing, antispam, relay, and MIME components by splitting domain names at the final at-sign.
- Prohibited plaintext password transmission prior to establishing TLS encryption on IMAP, POP3, and remote mail retrieval connections.
- Enforced rate limits on password verification in webmail and administration endpoints, encrypted stored retrieval passwords at rest, and revoked app passwords during forced password resets.
- Improved IMAP standards compliance for quota lookups, search and sort commands, access control list validation, administrator privilege checks, and nested message rendering.
- Corrected mailbox object store validations to prevent renaming default folders, writing directly into search folders, or moving items onto conflicting identifiers during synchronization.
- Corrected recurring calendar event expansion for weekly series and explicit recurrence dates, and rejected meeting update requests from non-organizers.
- Improved logging reliability during log store outages by spilling directly to disk, replaying in batches with backoff, and isolating log writes to a dedicated background task.
- Corrected interface display values for storage size units and password requirements, sanitized login page branding settings, and recorded detailed failure reasons for quarantine releases.
- Added directory validations to reject unroutable contact and group member addresses, prevent naming collisions between accounts and alternate names, and reject unsupported interface languages.
- Fixed mail transfer handling to apply user forwarding rules on incoming connections, limit out-of-office responses to once per sender, remove pre-existing spam header tags, and sanitize received header lines.
- Corrected TLS wildcard certificate matching, rejected mismatched certificate domain assignments, and enforced policy lifetimes and query deadlines for MTA-STS and DANE TLSA lookups.
- Ensured contact replacements and file copies write new destination data before removing old entries, and prevented duplicate master category names in webmail.
- Hardened binary decoders and remote procedure call parsers against truncated compression streams, buffer misalignments, invalid S/MIME padding, deeply nested rule action lists, and unauthorized context handle reuse.

### Changed
- Restricted release version numbers to single-digit patch values.

## [0.3.3] - 2026-11-19

### Fixed

- The admin panel published under its own host name answered 404 at that name's root; the root and the bare `/admin` prefix now redirect to the panel.

## [0.3.2] - 2026-11-19

### Added

- `install.sh install` sets up the first mail domain: it asks for the domain (or takes `--domain`), creates its `postmaster@` system administrator with a password shown once, turns on antivirus scanning, generates the DKIM key and saves the DNS records to publish to `/root/hermex-dns-<domain>.txt`.
- `install.sh install` offers Let's Encrypt certificates (`--acme-email`, `--agree-tos`) when the host name already resolves to the server, and then an MTA-STS policy in testing mode (`--mtasts`, RFC 8461) when `mta-sts.<domain>` points at the server.
- The admin panel can be published under its own host name (`admin_hostname`): the gateway routes only that name to the panel and obtains its certificate. `install.sh install` asks for it (`--admin-hostname`) and adds its CNAME to the DNS records file; with no name the panel stays reachable only through an SSH tunnel.
- `hermex-admin` commands `generate-dkim`, `enable-dkim`, `dns-records`, `set-av-scan`, `set-tls-acme` and `set-mtasts`, so a domain's mail can be set up without the panel. `generate-dkim` keeps an existing key, and `set-mtasts enforce` needs `--confirm-enforce`, as in the panel.

### Fixed

- A fresh install stopped at the firewall step: firewalld names the 587/tcp service `smtp-submission`, not `submission`.
- The DNS records prescribed for a domain served by `mail.<domain>` no longer include a `mail` CNAME, which RFC 1034 section 3.6.2 forbids beside the server's own address records.
- The CardDAV `path=/dav` TXT record (RFC 6764 section 6) is prescribed as its own record instead of only in a note.

### Changed

- Tests now fail on implementations they passed before: ActiveSync Find, FolderCreate, FolderDelete, FolderUpdate, EmptyFolderContents and MeetingResponse, and the failed-login logging checks of ActiveSync, DAV, EWS and MAPI/HTTP, which now also reject a logged base64 Basic credential.

## [0.3.1] - 2026-11-19

### Added

- The message submission port (RFC 6409, `submission_addr`, `:587` on a new bare-metal install): STARTTLS, and MAIL is refused with 530 until AUTH succeeds. `install.sh` opens it in the firewall.

### Security

- Builds use Go 1.26.11, golang.org/x/net v0.63.0 and klauspost/compress v1.20.4, which close 17 vulnerabilities reachable from the 0.3.0 binaries (net/http, crypto/x509, x/net, compress).
- Webmail uses DOMPurify 3.4.18, which closes five DOM XSS advisories in the sanitizer that every mail-derived HTML sink goes through; the lint and test tools are updated past their advisories.

## [0.3.0] - 2026-11-19

### Added

- Bare-metal installation: `install.sh` installs MariaDB, MongoDB and ClamAV, a service user, one systemd unit per daemon and the firewall rules on RHEL/AlmaLinux/Rocky 9, Debian 12 and Ubuntu 22.04/24.04, then installs the release. `update` takes a database dump, swaps the release and migrates; `rollback` restores the previous release and its dump, and refuses a rollback across a mailbox-store migration. Each tagged release carries `hermex-linux-amd64.tar.gz`, `hermex-linux-arm64.tar.gz` and `SHA256SUMS`.
- Every daemon can take its own health address (`health_addrs`) and its own log spill file, so all of them run on one host.
- EWS calendar support: calendar items are served by FindItem (with CalendarView expansion of recurring series), GetItem and SyncFolderItems, and can be created, edited, moved, copied and deleted, including single occurrences and series a MAPI client wrote. Tasks and sticky notes are created and edited through the shared task model.
- EWS search folders, FindItem and FindFolder restrictions, extended properties on reads and writes, InternetMessageHeaders, CalendarPermissions, and counter proposals from a meeting response.
- MAPI search folders, folder entry ids, rights and counts, the store's size and owner, the replica id map, the connection locale, RopGetPropertiesList and RopReadRecipients past the inline table, and the TNEF form for recipients that take rich information.
- ActiveSync moves calendar, contact, task and note items, answers one occurrence of a series, proposes new meeting times, honors MaxAmbiguousRecipients and sends read receipts.
- Read receipts (RFC 8098) and delivery reports are read and written, and webmail prompts for read receipts by the reader's setting.
- Incoming winmail.dat (TNEF) is read into the message, OpenPGP/MIME messages stay intact, vCard 2.1 is read, and attached contacts travel as vCards.
- Webmail saved searches are store search folders, folders are addressed by id, meeting mail offers Outlook's answer choices, and messages can be viewed as source.
- The exclusive sent-copy setting files the copy only in the represented mailbox.
- The admin panel shares the webmail's design language, manages Directory Sync connections and domain bindings and the Live status targets, and shows times in the operator's chosen zone.
- `hermex-admin add-health-target` registers a Live status target from the command line.

### Changed

- Account creation, LDAP sync and room creation create the mailbox with its standard folders at once; maintenance reads never create one.
- Failed-login, connection and HTTP request limits count an IPv6 client by its /64 and evict the least recently used client when their tables are full.
- Every file the server writes goes through one durable atomic replacement helper.
- Builds target linux/amd64 and linux/arm64 only.

### Fixed

- Two daemons opening a new relay spool or mailbox at once no longer fail with SQLITE_BUSY or read a half-built schema.
- Every protocol refuses writes into a mailbox over its quota with that protocol's quota error.
- Writes stay inside the folder their item id or endpoint names, and requests for a mailbox that does not exist are refused.
- Free/busy windows are bounded on every surface, BusyStatus values outside the defined set are refused, and every occurrence of a series is counted.
- Folder names stay unique among siblings on create, rename and move across all protocols.
- ActiveSync answers each failure with its MS-ASCMD status, keeps a cached Ping heartbeat at the 60-second floor, and updates its shared sync state inside one transaction.
- Meeting replies, cancellations and delegate answers keep the right series, instance and response, and a meeting in another mailbox is answered only under a send grant.
- Out-of-office windows that end before they start are refused on every surface.
- A daily series that began years before the window is expanded.
- Many admin panel, webmail and MAPI fixes for time zones, delegates, attachments and table columns.

### Security

- The SMTP DATA body, IMAP literals and IDLE lines, fetchmail responses, MIME part counts, ICS uploads and relay turns are bounded.
- A submission or transaction past 1000 recipients is refused, and a DMARC report goes to at most 10 destinations.
- The From of every client-built or scheduled message passes the send-as check; a PLAIN login cannot act as another user.
- The SSRF guard refuses every non-global IANA block, zoned and shorthand hosts, and IPv6 addresses that embed a private IPv4 host.
- MAPI/HTTP and RPC/HTTP sessions are bound to the authenticated user.
- The ActiveSync policy key is given only to a compliant device that acknowledges it.
- MTA-STS policies are read only when served as text/plain, and pkcs7 is bumped for BER length bounds.

## [0.2.0] - 2026-09-27

### Added

- Outlook meetings and series export as iTIP iCalendar ([MS-OXCICAL]): the method follows the message class, a series carries its RRULE, excluded days and modified occurrences, and a modified occurrence carries the body of its exception attachment. The full AppointmentRecurrencePattern is decoded for this.
- Organizer-side counter proposals ([MS-OXOCAL] 3.1.4.8.5.3): a COUNTER records the proposed time on the attendee and the proposal count on the meeting, and a later plain response withdraws it.
- A delivered meeting cancellation is applied to the calendar, marking the meeting or the one occurrence as cancelled, behind a new per-mailbox setting that webmail shows. Webmail shows a cancelled meeting as cancelled.
- Webmail sends a moved occurrence and cancels a deleted occurrence for the meeting's attendees.
- iTIP bodies are rendered from the stored calendar object, and scheduling mail is built in one shared package.
- Webmail can move, drag, edit and delete one occurrence of a series.
- The browser S/MIME key is kept in a password-sealed vault on the server instead of browser storage, and an existing browser key moves into it on the next unlock.

### Changed

- Webmail edits calendar events, tasks and contacts in place, and EWS, CalDAV and CardDAV update an item in place, so its id and unmodelled properties survive an edit. EWS derives the change key from the item's stored version.
- An edited mail message gets a new IMAP UID, and a message's recipients can be replaced in place.
- Imported events keep their Outlook time zone, zones are named the Windows way, and a VTIMEZONE is generated for them.
- Large webmail pages and components are split into hooks and view components, and unused SPA code and packages are removed.
- npm packages that ship Go sources stay out of the Go module.
- The SPA test runner moves to vitest 5, and the SPA declares its Node floor.

### Fixed

- A MAPI-submitted message keeps its attachments, and a MAPI-submitted meeting message carries its iCalendar, so a counter proposal leaves as METHOD:COUNTER with the proposed time.
- A COUNTER imports as a counter-proposal response, and a response matches a meeting organized in Outlook through its global object id.
- A recipient-row write advances the message's change number, so synced clients see attendee responses.
- Monthly and yearly recurrences expand their day pins (ordinal BYDAY, BYSETPOS, BYMONTHDAY, BYMONTH), and a zoned series expands on its zone's wall clock.
- Meeting mail is processed in every daemon that delivers it, an invitation carries the stored meeting under the UID attendees hold, and only the organizer of a meeting whose request went out sends a cancellation.
- A read never provisions another user's mailbox.
- Drafts keep their Cc and Bcc recipients, autosave while typing, and are removed once sent.
- Webmail restores a setting and reports the failure when a save fails, and keeps stored settings when the page could not read them.
- Webmail sends one reply, note, meeting answer or calendar per click, and the rich text editor keeps the caret where the user types.
- Contacts keep their details on edit, vCard photos become the contact picture, and optional attendees stay optional.
- Dependency advisories in the SPA development tree are resolved.

## [0.1.0] - 2026-09-25

The first numbered release. It covers the whole history up to this point.

### Added

- Exchange client protocols on the wire: IMAP, POP3, SMTP (inbound, submission and delivery), CalDAV, CardDAV, ActiveSync (WBXML), EWS (SOAP), MAPI/HTTP with RPC/HTTP and ROP, and NSPI for the global address list.
- A per-mailbox SQLite object store with content-addressed property data, ICS synchronization state, public folders, and a Recoverable Items soft-delete shared by every protocol.
- MIME, iCalendar, vCard and task conversion to and from MAPI, S/MIME, recurrence, conversations and the master category list, stored once and read identically by every client.
- Inbound filtering: SPF, DKIM and DMARC checks, a Bayes classifier and rule-based scoring, per-recipient allow and block rules, ClamAV scanning and a quarantine with notifications.
- Outbound delivery through a relay spool with DKIM signing, MTA-STS, DANE and TLS reporting, plus storage of inbound DMARC and TLS reports and optional DMARC aggregate reports to the domains that ask for them.
- A directory in MariaDB with sha512-crypt passwords, TOTP second factor, app passwords for client protocols, send-as and send-on-behalf grants, and AD/LDAP sync.
- A single TLS gateway for every HTTP protocol with per-SNI certificates and ACME issuance.
- The webmail SPA (React) with shared mailboxes, calendar, contacts, tasks, notes and per-user settings.
- The admin panel and the `hermex-admin` CLI for domains, users, aliases, mailing lists, devices, DKIM, DNS checks, the mail queue, quarantine, reports and operator settings, all applied without a restart.
- Failed-login, per-client request and connection limits, a push wake bus for IDLE, Ping and streaming clients, health endpoints and a central log store that spills to disk when MongoDB is down.
- One release number in the `VERSION` file, shown by every daemon, the admin panel and the webmail, and `make release` to set the next one.
