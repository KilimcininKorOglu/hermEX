---
title: Self-Service Domain Onboarding
description: Verify domain ownership via DNS TXT before activation and automatically configure DKIM, Managed DNS Sync, and ACME certificates.
---

# Self-Service Domain Onboarding

Self-service domain onboarding lets administrators (and optionally external tenants when enabled) register a new domain and organization using a DNS TXT ownership challenge. Unverified domains stay outside the active `domains` table, so SMTP, IMAP, POP3, Webmail, GAL, OAB, and ACME ignore them until ownership is confirmed.

## Ownership Challenge

Each onboarding claim generates:

- A DNS TXT record name under `_hermex-verify.<domain>`.
- A unique 64-character hex token published as `hermex-verification=<token>`.
- A separate opaque `status_token` stored only as a SHA-256 hash (`status_token_hash`) for public status polling.

When an initial admin username and password are supplied, the password is checked against `password_policy_settings` and hashed immediately with `sha512-crypt` plus NT hash before storage. Plaintext passwords are never saved.

## Post-Verification Automation

Once DNS TXT ownership matches (compared in constant time):

1. **Atomic Activation**: Creates the organization (if `create_org` is enabled), inserts the domain with `domain_status = 0`, attaches the domain to the target organization while enforcing tenant `max_domains` quotas, creates the initial admin mailbox and role (`org` for a new organization, `domain` otherwise), and marks competing pending claims for the same domain as `superseded`.
2. **DKIM Key Generation** (`auto_dkim`): Generates an RSA signing key under the `hermex` selector if none exists. Signing stays disabled until the DKIM TXT record resolves in DNS.
3. **Managed DNS Sync** (`auto_dns_sync`): When an explicit or matching enabled DNS provider exists, creates a `DomainDNSSyncPolicy` using `default_dns_sync_mode` (`auto_repair` or `detect_only`) and runs synchronization immediately. After `auto_repair` publishes the DKIM TXT record and DNS lookup confirms it, DKIM signing is enabled automatically.
4. **ACME Reconcile** (`auto_acme`): Signals `TriggerACMEReconcile()` so the gateway obtains certificates for the newly active domain.

Provisioning steps are best-effort: if one step fails or DNS propagation is still pending, the domain remains active and operators can re-run failed or pending steps via **Retry**.

## Settings

Stored in the `domain_onboarding_settings` table and polled dynamically without restart:

| Field                    | Default       | Description                                                                                   |
|--------------------------|---------------|-----------------------------------------------------------------------------------------------|
| `enabled`                | `true`        | Enables periodic background DNS TXT verification (`LockDomainOnboarding`).                    |
| `public_signup_enabled`  | `false`       | Enables unauthenticated signup at `/admin/ui/register-domain` and `/admin/onboarding/public`. |
| `check_interval_minutes` | `5`           | Minimum interval between automatic TXT polls (1 to 1440).                                     |
| `token_ttl_hours`        | `168`         | Expiration window for pending verification tokens (1 to 720).                                 |
| `auto_dkim`              | `true`        | Generates the initial DKIM key on activation and enables it after DNS verification.           |
| `auto_dns_sync`          | `true`        | Configures and runs Managed DNS Sync when a provider matches.                                 |
| `auto_acme`              | `true`        | Triggers ACME certificate reconciliation on activation.                                       |
| `default_dns_sync_mode`  | `auto_repair` | Mode applied to newly onboarded domains (`auto_repair` or `detect_only`).                     |

## Admin UI, REST API, CLI, and MCP

- **Admin UI**: `/admin/ui/onboarding` (SystemAdmin and scoped OrgAdmin); optional public page at `/admin/ui/register-domain` (returns `403` when `public_signup_enabled` is `false`).
- **REST API**:
  - `GET / PUT /admin/onboarding/settings`
  - `GET / POST /admin/onboarding/requests`
  - `GET /admin/onboarding/requests/{id}`
  - `POST /admin/onboarding/requests/{id}/verify`
  - `POST /admin/onboarding/requests/{id}/retry`
  - `POST /admin/onboarding/requests/{id}/cancel`
  - `POST /admin/onboarding/sweep`
  - Public API (gated by `public_signup_enabled` and rate limiting): `POST /admin/onboarding/public`, `GET /admin/onboarding/public/{statusToken}`, `POST /admin/onboarding/public/{statusToken}/verify`.
- **CLI (`hermex-admin`)**:
  - `onboarding-settings`
  - `set-onboarding-settings [options]...`
  - `list-domain-onboarding [--status=S] [--org-id=N] [--limit=N]`
  - `show-domain-onboarding <id>`
  - `create-domain-onboarding <domain> [options]...`
  - `verify-domain-onboarding <id>`
  - `retry-domain-onboarding <id>`
  - `cancel-domain-onboarding <id>`
  - `run-domain-onboarding-sweep`
- **MCP tools**: `show_domain_onboarding_settings`, `set_domain_onboarding_settings`, `list_domain_onboarding`, `show_domain_onboarding`, `create_domain_onboarding`, `verify_domain_onboarding`, `retry_domain_onboarding`, `cancel_domain_onboarding`, `run_domain_onboarding_sweep`.
