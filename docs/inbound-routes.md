# Inbound Mail-to-API Routing

Inbound Mail-to-API Routing transforms matching incoming emails (such as `support+ticket@example.com`, `support+*@example.com`, or `invoices@example.com`) into structured, HMAC-signed JSON webhook deliveries for Jira, Linear, GitHub, ERP systems, or custom HTTP endpoints.

## Key Capabilities

- **Delivery modes:**
  - `copy` (default): delivers the message to the recipient mailbox and enqueues an asynchronous webhook delivery.
  - `consume`: accepts unprovisioned virtual addresses (for example `invoices@` or `support+ticket@`) at SMTP `RCPT TO` and local `DeliverAndRelay`, then routes them solely to the webhook outbox without mailbox storage.
- **Matching filters:** Rules are scoped per domain and evaluated in ascending `priority` order. Filters support exact addresses, RFC 5233 plus-tags (`support+*@domain`), domain wildcards (`*@domain`), bare local parts, sender patterns (glob or `re:` RE2 regex), subject patterns (substring or `re:` RE2 regex), `require_attachment`, `skip_spam` (default `true`), and `stop_processing`.
- **Security gate order:** Evaluation runs after ClamAV antivirus scanning, DMARC reject policy checks, DLP evaluation, and Anti-BEC protection. Spam messages are skipped when `skip_spam` is enabled.
- **Built-in payload templates:**
  - `generic`: full structured envelope with decoded headers, `subaddress_tag`, `clean_text` (quoted reply history and signatures stripped), `text`, `html`, attachment metadata, and spam score.
  - `github_issue`: GitHub REST v3 issue body (`title`, `body`, `labels`, `assignees`).
  - `jira_issue`: Jira REST v3 payload with Atlassian Document Format (`doc` v1) description, `project_key`, `issue_type`, and `labels`.
  - `linear_issue`: Linear GraphQL `issueCreate` mutation payload requiring `team_id`.
  - `erp_invoice`: structured invoice event extracting reference hints (`INV-`, `FAT-`, `FTR-`, `PO-`, `REF-`) alongside attachments.
- **Hybrid attachment handling:**
  - `metadata_only` (default): includes `id`, `filename`, `content_type`, `size_bytes`, `sha256`, `content_id`, and `inline`.
  - `signed_url`: stores AES-GCM encrypted temporary blobs in MariaDB and emits short-lived HMAC-signed URLs served at `GET /inbound-attachments/{uid}?exp=...&sig=...` with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`. Requires `key_secret` to be configured.
  - `inline_base64`: embeds attachment bytes as Base64 up to `inline_max_bytes` (default `2 MiB`, maximum `5 MiB`).
- **Signing and delivery reliability:** Payloads are sent asynchronously from the MariaDB outbox (`inbound_route_deliveries`) with exponential backoff, `Retry-After` handling, Dead-Letter Queue (DLQ) inspection/replay, HTTP 410 / 20-failure auto-pause, secret rotation with grace window, and SSRF validation (`ssrfguard`). Requests carry Standard Webhooks headers (`webhook-id`, `webhook-timestamp`, `webhook-signature`) and `X-Hermex-Signature-256`.

## Management Surfaces

- **Admin Panel:** Navigate to **Inbound Routes** (`/admin/ui/inbound-routes`) to create, test, rotate secrets, pause/resume, inspect deliveries, replay DLQ items, and trigger immediate queue dispatch. Both system administrators and domain administrators (scoped to their assigned domains) have access; `allow_internal` requires a full system administrator.
- **REST API:**
  - `GET/POST /admin/inbound-routes`
  - `GET/PUT/DELETE /admin/inbound-routes/{id}`
  - `POST /admin/inbound-routes/{id}/rotate-secret`
  - `POST /admin/inbound-routes/{id}/pause` and `/resume`
  - `POST /admin/inbound-routes/{id}/test` and `/simulate`
  - `GET /admin/inbound-routes/deliveries`
  - `POST /admin/inbound-routes/deliveries/{id}/replay`
  - `POST /admin/inbound-routes/{id}/replay-dead-letters`
  - `POST /admin/inbound-routes/dispatch`
- **CLI (`hermex-admin`):** `list-inbound-routes`, `show-inbound-route`, `create-inbound-route`, `update-inbound-route`, `delete-inbound-route`, `rotate-inbound-route-secret`, `pause-inbound-route`, `resume-inbound-route`, `test-inbound-route`, `simulate-inbound-route`, `list-inbound-route-deliveries`, `replay-inbound-route-delivery`, `replay-inbound-route-dead-letters`, and `dispatch-inbound-routes`.
- **MCP Tools:** `list_inbound_routes`, `show_inbound_route`, `create_inbound_route`, `update_inbound_route`, `delete_inbound_route`, `rotate_inbound_route_secret`, `pause_inbound_route`, `resume_inbound_route`, `test_inbound_route`, `simulate_inbound_route`, `list_inbound_route_deliveries`, `replay_inbound_route_delivery`, `replay_inbound_route_dead_letters`, and `dispatch_inbound_routes`.
