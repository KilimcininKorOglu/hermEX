# External Sender Warning Banner and Anti-BEC Protection

hermEX provides Exchange `Set-ExternalInOutlook`-style external sender labeling and warning banners alongside an Anti-BEC protection engine covering VIP display-name impersonation, embedded protected addresses, IDN/punycode homograph domains, Damerau-Levenshtein typosquatting, and brand-combination lookalike domains.

## Architecture and Policy Precedence

Policies are persisted in MariaDB (`antibec_policies`, `antibec_vips`, `antibec_events`) and evaluated dynamically without daemon restarts across SMTP intake, cross-tenant authenticated submission, and fetchmail retrieval.

Effective resolution follows strict precedence:

1. `domain` override
2. `org` override
3. `global` default (seeded enabled for external tagging and Anti-BEC detection in `tag` mode)

Internal senders belong to the recipient domain or another active domain in the same organization. Cross-organization and foreign senders are classified as external. Unauthenticated SMTP intake strips any client-supplied `X-Hermex-External*` and `X-Hermex-BEC-*` headers before evaluation.

## Detection Rules

- **Allowlist bypass**: exact email (`user@partner.example`), exact domain (`partner.example`), or wildcard subdomain (`*.partner.example`). Allowlisted external mail skips warning stamps and Anti-BEC checks.
- **Display-name email spoofing (`display_email_spoof`)**: detects a protected internal email address embedded inside the `From` display name of an external sender.
- **VIP and directory impersonation (`vip_impersonation`)**: matches folded, NFKD-normalized display names (stripping zero-width/bidi controls, combining marks, and Cyrillic/Greek confusables) against manual entries in `antibec_vips` and, when `auto_protect_directory` is enabled, active directory users in the recipient domain/organization.
- **Homograph and lookalike domains (`homograph_domain`, `lookalike_domain`)**: inspects `From`, envelope `MAIL FROM`, and `Reply-To` domains using IDNA A-label/U-label normalization, confusable skeletons (`rn` -> `m`, `vv` -> `w`, `0` -> `o`, `1/l` -> `i`, `5` -> `s`, `3` -> `e`, `4` -> `a`, `8` -> `b`), Damerau-Levenshtein distance (`1` or `2`, capped to `1` for short labels of length `<= 6`), and brand-combo patterns (`brand-*`, `*-brand`).

## Enforcement Actions

Actions are configured independently for `vip_action` and `lookalike_action`:

- `tag`: stamps `X-Hermex-External: true` and `X-Hermex-BEC-*` headers, optional RFC 2047-encoded subject prefix, and optional HTML/plain-text warning banner.
- `junk`: applies `tag` behavior and files the message into the recipient's Junk folder.
- `quarantine`: stores the raw RFC 5322 message in the central quarantine (`direction='bec'`) and skips mailbox delivery.
- `reject`: refuses delivery with SMTP `550 5.7.1`.

HTML and plain-text body banners use the disclaimer injector with `ignore` fallback so S/MIME and OpenPGP signed or encrypted messages remain byte-intact. Every detection records an `antibec_events` row, emits a `security.bec.detected` webhook event, and appends an `antibec` stage to message trace.

## Preserved Headers and Webmail Badges

`X-Hermex-External`, `X-Hermex-BEC-Alert`, `X-Hermex-BEC-Reason`, `X-Hermex-BEC-Target`, and `X-Hermex-BEC-Action` are preserved through message export across IMAP, POP3, EWS, ActiveSync, JMAP, and Webmail.

The Webmail inbox row API (`GET /api/v1/mail/{folder}`) reads `external`, `becAlert`, and `becReason` in batched queries. The detail endpoint (`GET /api/v1/mail/message`) returns full header fields (`external`, `becAlert`, `becReason`, `becTarget`, `becAction`). The Webmail SPA renders amber External badges/banners and red BEC impersonation warning banners as escaped text.

## RBAC Matrix

| Role | Read Scope | Write Scope |
|---|---|---|
| `SystemAdmin`, `ComplianceAdmin` | All scopes | All scopes (`global`, `org`, `domain`) |
| `OrgAdmin`, `DomainAdmin` | Own org/domain | Own org/domain (`global` returns `403`) |
| `SystemAdminRO`, `DomainAdminRO`, `QuarantineOperator`, `AuditReader` | In scope | Denied (`403`) |
| `ResetPasswd` / Helpdesk | Denied (`403`) | Denied (`403`) |

## REST API, CLI, and MCP Parity

### Admin REST Endpoints

- `GET /admin/antibec/policies`
- `GET /admin/antibec/policy?scope_type=global|org|domain&scope_id=N&effective=1`
- `PUT /admin/antibec/policy`
- `DELETE /admin/antibec/policy?scope_type=org|domain&scope_id=N`
- `GET /admin/antibec/vips`
- `POST /admin/antibec/vips`
- `DELETE /admin/antibec/vips/{id}`
- `GET /admin/antibec/events`
- `POST /admin/antibec/test`

Admin UI is available at `/admin/ui/antibec` with CSRF-protected forms for scope selection, policy overrides, VIP entries, live header simulation, and recent detection events.

### CLI Commands (`hermex-admin`)

- `antibec-policy [--scope=global|org|domain] [--scope-id=N] [--effective] [--json]`
- `set-antibec-policy [options]...`
- `delete-antibec-policy --scope=org|domain --scope-id=N`
- `list-antibec-vips [--scope=global|org|domain] [--scope-id=N] [--json]`
- `add-antibec-vip --name=NAME [--scope=...] [--scope-id=N] [--email=ADDR] [--aliases=A,B]`
- `delete-antibec-vip <id>`
- `list-antibec-events [--match-type=T] [--action=A] [--limit=N] [--offset=N] [--json]`
- `test-antibec --from=HDR [--domain-id=N] [--envelope-from=ADDR] [--reply-to=HDR] [--subject=TEXT] [--json]`

### MCP Tools

- `show_antibec_policy`
- `set_antibec_policy`
- `delete_antibec_policy`
- `list_antibec_vips`
- `create_antibec_vip`
- `delete_antibec_vip`
- `list_antibec_events`
- `test_antibec`
