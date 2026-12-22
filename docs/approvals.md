# Four-Eyes Admin Approvals

Four-eyes dual control requires a second authorized administrator to approve critical operations before execution.

## Policy Settings

Settings live in MariaDB (`admin_approval_settings`) and take effect dynamically without restarting daemons:

- `enabled` (default `false`): master switch so single-administrator environments are never locked out during bootstrap.
- `ttl_hours` (default `24`, range `1..720`): expiration window for pending requests.
- `min_reason_len` (default `0`, range `0..200`): optional minimum justification length passed via `X-Approval-Reason` header, `approval_reason` query parameter, or `approval_reason` form field.
- `required_actions`: subset of `ediscovery_export`, `system_admin_grant`, `domain_delete`, `archive_purge`, and `litigation_hold_remove`.

## Covered Operations

| Policy Key               | Operations Gated                                                                                                                                                   | Authorized Approvers                                                                                                              |
|--------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------|
| `ediscovery_export`      | Case export creation (REST/UI) and single held-item EML export                                                                                                     | `SystemAdmin`, `DiscoveryManagement`                                                                                              |
| `system_admin_grant`     | Direct `system` admin role grant, creating/updating custom roles with `SystemAdmin`, adding users to a role holding `SystemAdmin`, direct `SystemAdmin` JIT grants | `SystemAdmin`                                                                                                                     |
| `domain_delete`          | Domain purge (REST/UI)                                                                                                                                             | `SystemAdmin`                                                                                                                     |
| `archive_purge`          | Online Archive purge (REST/UI)                                                                                                                                     | `SystemAdmin`, `ComplianceAdmin`                                                                                                  |
| `litigation_hold_remove` | Litigation hold delete/disable/expiry shortening (REST/UI) and eDiscovery in-place hold delete/disable/expiry shortening                                           | `SystemAdmin`, `ComplianceAdmin`, scoped `OrgAdmin`/`DomainAdmin` (litigation holds), or `DiscoveryManagement` (eDiscovery holds) |

Self-approval and self-denial are strictly rejected in SQL (`requested_by_user_id <> approver_user_id`). When dual control queues a request, REST and MCP endpoints return HTTP `202 Accepted` with `status: "pending_approval"` and the created `approval` record. Approving a request executes it immediately in a single atomic claim cycle and records the outcome in the audit chain. For single held-item exports, approval authorizes downloading the item via the returned `download_path` (`?approval_id=<id>`) until `expires_at`.

## Admin UI, REST, CLI, and MCP

- **Admin UI**: `/admin/ui/approvals`
- **REST**: `GET/PUT /admin/approvals/settings`, `GET /admin/approvals`, `GET /admin/approvals/{id}`, `POST /admin/approvals/{id}/approve`, `POST /admin/approvals/{id}/deny`, `POST /admin/approvals/{id}/cancel`
- **CLI**: `show-approval-settings`, `set-approval-settings`, `list-approvals`, `show-approval`, `approve-request`, `deny-request`, `cancel-approval`
- **MCP**: `show_approval_settings`, `set_approval_settings`, `list_approvals`, `show_approval`, `approve_request`, `deny_request`, `cancel_approval`

Direct SSH `hermex-admin` break-glass commands remain unrestricted so operators can recover from administrative lockouts.
