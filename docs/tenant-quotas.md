---
title: Multi-Tenant Organization Quotas and Resource Limits
---

# Multi-Tenant Organization Quotas and Resource Limits

hermEX supports per-organization (`org`) seat and resource limits for SaaS, MSP, and reseller deployments. A value of `0` means unlimited (the default for all existing organizations).

## Quota Dimensions

- `max_users`: Counts mailbox user accounts (`DT_MAILUSER`) in Active or Suspended state across all domains assigned to the organization. Shared mailboxes (`status=4`), rooms, equipment, contacts, and distribution lists do not consume user seats.
- `max_domains`: Counts domains attached to the organization.
- `max_shared_mailboxes`: Counts shared mailbox accounts (`DT_MAILUSER` with `status=4`) separately from user seats. Enforced whenever an account is converted to shared via Admin API, Admin UI, CLI, MCP, workspaces, or employee offboarding.
- `max_mlists`: Counts normal, domain, and dynamic distribution lists across the organization.
- `max_storage_mb`: Enforced in two ways:
  - **Allocated quota sum** (`users.allocated_storage_kb` in MariaDB): blocks creating a user with default quota, raising a user's quota, or attaching a domain whose allocated quota would push the organization past `max_storage_mb`. Decreasing an existing user's quota remains allowed even when an organization sits above a lowered cap.
  - **Latest snapshot disk usage** (`storage_usage_snapshots`): blocks IMAP `APPEND`, growing IMAP `REPLACE`, and outbound mailbox submissions when the organization's latest snapshot sum meets or exceeds `max_storage_mb`.
- `max_daily_sends`: Shared MariaDB UTC-day counter (`org_daily_sends`) counting outbound **external** recipients across all daemons and cluster pods for both `DeliverAndRelay` and `POST /api/v1/transactional/send`. Internal recipients do not consume this counter.

## Overflow Responses

- **Admin REST API:** `403 Forbidden` for seat, domain, distribution list, and storage caps; `429 Too Many Requests` for daily send caps.
- **SCIM 2.0 (`/scim/v2/Users`, `/scim/v2/Groups`):** `403 Forbidden`.
- **SMTP / Submission:** `452 4.7.1 organization daily send limit reached` (temporary deferral) and `552 5.2.2 organization storage quota exceeded`.
- **Webmail / Transactional Send API:** `429 Too Many Requests` with `Retry-After` until next UTC midnight for daily send caps; `403 Forbidden` for storage caps.
- **IMAP `APPEND` / growing `REPLACE`:** `NO [OVERQUOTA] organization storage quota exceeded`.

Lowering a quota below current usage is allowed and preserves existing resources; only new allocations beyond the cap are refused. Attaching a domain (`AssignDomainToOrg`) verifies every non-zero quota cap atomically before changing `domains.org_id`.

## Management Surfaces

- **Admin UI:** Organizations -> select an organization -> **Tenant Quotas and Resource Limits** card (displays live usage beside each limit).
- **Admin REST API:**
  - `GET /admin/orgs/{orgID}/quotas`
  - `PUT /admin/orgs/{orgID}/quotas` (partial JSON merge)
- **CLI:**
  - `hermex-admin show-org-quotas <org-id>`
  - `hermex-admin set-org-quotas <org-id> [--max-users=N] [--max-domains=N] [--max-shared=N] [--max-mlists=N] [--max-storage-mb=N] [--max-daily-sends=N]`
- **MCP:**
  - `show_org_quotas`
  - `set_org_quotas`
