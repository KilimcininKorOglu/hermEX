---
id: rbac-and-mcp
title: Role-Based Access Control (RBAC) & MCP Server Guide
sidebar_label: RBAC & MCP
sidebar_position: 17
description: Design least-privilege Separation-of-Duties (SoD) roles across hermEX's 14 RBAC permissions and connect AI/automation clients safely to the Streamable HTTP MCP endpoint (/admin/mcp) with scoped Bearer tokens.
keywords: [hermEX RBAC, separation of duties, DiscoveryManagement, ComplianceAdmin, AuditReader, QueueOperator, QuarantineOperator, BackupOperator, MCP server]
---

# Role-Based Access Control (RBAC) & MCP Server Guide

hermEX combines a fine-grained **14-permission RBAC engine** (`internal/directory/roles.go`) with a native **Streamable HTTP Model Context Protocol (MCP) server** (`/admin/mcp`) so human administrators, compliance officers, operators, and automation agents operate strictly under least-privilege Separation of Duties (SoD).

---

## 1. The 14 RBAC Permissions & Scoping Model

Roles (`roles` + `role_permissions` + `user_roles`) combine with legacy `admin_roles` grants in `(*SQLDirectory).EffectivePermissions(userID)`. Duplicate grants merge cleanly into an effective capability set.

### Core Administrative & Protocol Permissions

| Permission | Scope (`params`) | Intended Role / Capabilities |
|---|---|---|
| `SystemAdmin` | `none` | Full read/write authority over all system settings, domains, clusters, security, and operators |
| `SystemAdminRO` | `none` | Global read-only configuration/status inspector (explicitly excluded from sensitive legal content exports and raw quarantine downloads) |
| `OrgAdmin` | `<org-id>` or `*` | Full user/domain/compliance management within assigned organization(s) |
| `DomainAdmin` | `<domain-id>` or `*` | Manage users, aliases, distribution lists, contacts, holds, and domain settings within scoped domain(s) |
| `DomainAdminRO` | `<domain-id>` or `*` | Read-only view of scoped domain configuration and mailboxes |
| `DomainPurge` | `none` | Explicit destructive authority required for irreversible domain purges (`DELETE /admin/domains/{domainID}`) |
| `ResetPasswd` | `none` | Helpdesk capability to view scoped users and reset passwords (`POST /admin/users/{email}/password`) |
| `ApplicationImpersonation` | `<domain-id>` or `*` | Exchange EWS `ExchangeImpersonation` service-account permission only (grants zero Admin Panel access) |

### Separation-of-Duties (SoD) Operator Permissions

| Permission | Scope | Authorized Operational Surface |
|---|---|---|
| `DiscoveryManagement` | `none` | Manage Litigation Holds, eDiscovery Cases, Custodians, Query Holds, KQL Searches, Item Previews, Held-Item Exports, and Chain-of-Custody PST/ZIP Packages |
| `ComplianceAdmin` | `none` | Manage Transport Rules, Moderation Queue decisions, DLP Rules & Incidents, `[MS-XJRNL]` Journal Rules, Retention Tags/Policies (`MRM`), and user Online Archives |
| `AuditReader` | `none` | Read, filter, export (`json`/`ndjson`/`csv`), and verify SHA-256 hash chain integrity of `audit_events` (cannot alter audit retention settings) |
| `QueueOperator` | `none` | Inspect, flush/retry, and purge outbound relay `mailq`, check `tasq_status`, and pause/resume/check FCrDNS on Outbound Egress IPs |
| `QuarantineOperator` | `none` | Inspect, download encrypted ZIP/raw payloads, release, deny release requests, or delete AV Quarantine items and triage Phishing/Abuse reports |
| `BackupOperator` | `none` | Manage Backup Targets (`test`), Policies (`run`), Objects, and Backup Runs (`verify`) |

:::important Why Legal & Sensitive Content Is Isolated from Read-Only Roles
Holding `SystemAdminRO` or `DomainAdminRO` lets auditors inspect infrastructure configuration without letting them download corporate emails, malware samples, or legal holds. Endpoints like `/admin/ediscovery/*`, `/admin/av-quarantine/{id}`, and `/admin/phishing-reports/{id}` return `403 Forbidden` unless the caller holds `DiscoveryManagement`/`QuarantineOperator` or `SystemAdmin`.
:::

---

## 2. Managing Custom Roles & Assignments

hermEX pre-seeds standard built-in role profiles (`Discovery Management`, `Compliance Admin`, `Audit Reader`, `Queue Operator`, `Quarantine Operator`, `Backup Operator`) and lets system administrators build custom role combinations via UI (`/admin/ui/roles`), REST (`/admin/roles`, `/admin/roles/permissions`), CLI, or MCP:

```bash
# List assignable permission catalog and existing roles
hermex-admin list-role-permissions
hermex-admin list-roles

# Create a combined Tier-2 Security Analyst role
hermex-admin create-role "SecOps Analyst" \
  --desc="Quarantine triage + audit verification" \
  --perm=QuarantineOperator \
  --perm=AuditReader \
  --user=charlie@example.com

# Update or remove a custom role
hermex-admin show-role 2
hermex-admin update-role 2 --perm=QuarantineOperator --perm=AuditReader --perm=QueueOperator
hermex-admin delete-role 2
```

---

## 3. Admin MCP Server (`POST /admin/mcp`)

The Admin Panel exposes an official **Streamable HTTP MCP server** (`github.com/modelcontextprotocol/go-sdk/mcp`) supporting `JSON-RPC 2.0` (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`) on `/admin/mcp`.

### Dual Authorization Intersect (`Token Scope ∩ RBAC`)

Every MCP call requires two conditions simultaneously (`sessionAllows`):

1. **MCP Bearer Token (`mcp_tokens`)**: Created for an admin user with either `read` or `read_write` scope and optional `expires_days`. Plaintext tokens are shown once at creation and stored hashed in MariaDB.
2. **Owner's Effective RBAC Permissions**: Each MCP tool declares an access tier (`tierDomainRead`, `tierDiscovery`, `tierQuarantineSystemWrite`, `tierAuditVerify`, etc.) and `isWrite` flag:
   - Calling with a **`read`** token hides and blocks all mutating (`isWrite=true`) tools, regardless of the user's role.
   - An **`AuditReader`** or **`DiscoveryManagement`** user with a **`read_write`** token sees and executes **only** the tools permitted by their RBAC tier (`tools/list` dynamically filters the tool catalog per caller!).
   - Every `tools/call` invocation is recorded automatically in the SHA-256 `audit_events` log with actor, `auth_token_id`, remote IP, correlation ID, and tool name.

### Creating & Revoking MCP Tokens

```bash
# Create a read-only token for an AuditReader account (valid 30 days)
hermex-admin create-mcp-token auditor@example.com "SIEM Audit Reader" --scope=read --expires-days=30

# List and revoke tokens
hermex-admin list-mcp-tokens
hermex-admin revoke-mcp-token 1
```

Or manage tokens via `/admin/ui/mcp-tokens`, REST (`/admin/mcp-tokens`), or MCP (`list_mcp_tokens`, `create_mcp_token`, `revoke_mcp_token`).

### MCP Client Configuration Example

```json
{
  "mcpServers": {
    "hermex-admin": {
      "type": "http",
      "url": "https://admin.example.com/admin/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_MCP_TOKEN>"
      }
    }
  }
}
```

### MCP Tool Families Reference

- **Directory, Domains & Users**: `list_domains`, `show_domain`, `create_domain`, `update_domain`, `delete_domain`, `dns_records`, `check_dns`, `list_users`, `show_user`, `create_user`, `update_user`, `delete_user`, `set_password`, `clear_user_2fa`, `list_user_webauthn`, `delete_user_webauthn`, `list_ldap_connections`, `bind_ldap_domain`, `ldap_sync`, `list_roles`, `create_role`, `grant_admin`, `revoke_admin`
- **Compliance, DLP & MRM**: `list_transport_rules`, `create_transport_rule`, `approve_moderation`, `reject_moderation`, `list_dlp_rules`, `test_dlp`, `list_dlp_incidents`, `list_journal_rules`, `create_litigation_hold`, `list_ediscovery_cases`, `create_ediscovery_hold`, `validate_kql`, `create_ediscovery_search`, `create_ediscovery_export`, `show_ediscovery_export_manifest`, `list_retention_tags`, `create_retention_policy`, `enable_user_archive`, `run_mrm`
- **Security, AV Quarantine, Phishing & Egress**: `show_antispam`, `set_antispam`, `retrain_bayes`, `list_sender_rules`, `add_bimi_root`, `show_av_quarantine`, `download_av_quarantine`, `release_quarantine`, `list_phishing_reports`, `decide_phishing_report`, `create_egress_pool`, `add_egress_ip`, `pause_egress_ip`, `check_egress_fcrdns`
- **Migration, Cluster HA, Backups & Observability**: `list_migrations`, `create_migration_endpoint`, `test_migration_endpoint`, `create_migration_batch`, `trigger_migration_batch_cutover`, `move_mailbox`, `export_pst`, `import_pst`, `list_cluster_health`, `plan_cluster_rebalance`, `list_dag_policies`, `create_backup_target`, `run_backup_policy`, `verify_backup_run`, `verify_audit_chain`, `export_audit_events`
