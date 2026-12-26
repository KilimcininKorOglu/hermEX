# Self-Service Alias Requests and Approval Workflow

Users can request permanent or temporary email aliases from Webmail under **Alias Requests** (`/alias-requests`). Requests enter the shared `admin_approval_requests` queue with action `alias_create` and are reviewed by a `DomainAdmin` (for that alias domain), `OrgAdmin` (same organization), or `SystemAdmin`. Self-approval is always rejected in SQL.

## Policy Settings

Settings live in MariaDB (`alias_request_settings`) and default to fail-closed (`enabled = false`):

- `enabled`: enables or disables Webmail submissions (`false` by default).
- `allow_temporary`: allows requesting expiring aliases with a duration in days (`true` by default).
- `max_pending_per_user`: maximum simultaneous pending requests per user (`5`, range `1..50`).
- `max_temporary_days`: maximum lifetime for temporary aliases (`365`, range `1..3650`).
- `request_ttl_hours`: expiration window before an unreviewed request expires (`168`, range `1..720`).

Temporary alias durations start when the request is approved. Expired aliases stop resolving mail and sending identities immediately across all protocols and are deleted periodically by the background worker (and on demand via sweep).

## Interfaces

- **Webmail API**: `GET /api/v1/alias-requests`, `POST /api/v1/alias-requests`, `DELETE /api/v1/alias-requests/{id}`.
- **Admin UI**: Configure policy under **Approvals** (`/admin/ui/approvals`) and approve, deny, or cancel `alias_create` items in the shared queue.
- **Admin REST**: `GET/PUT /admin/alias-requests/settings`, `POST /admin/alias-requests/sweep`, and existing `/admin/approvals/*` endpoints.
- **CLI**: `show-alias-request-settings`, `set-alias-request-settings`, `sweep-expired-aliases`, and `list-approvals --action=alias_create`, `approve-request`, `deny-request`, `cancel-approval`.
- **MCP**: `show_alias_request_settings`, `set_alias_request_settings`, `sweep_expired_aliases`, plus existing approval queue tools.
