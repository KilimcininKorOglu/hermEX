# Transactional Mail API Keys & Scoped SMTP Relay

hermEX lets applications and CI/CD pipelines send mail without provisioning a full mailbox. Administrators create scoped `hxtx_...` API keys bound to one domain or one organization, with optional sender restrictions, shared hourly recipient quotas, and default `MT-PRIORITY` values.

## Authentication

Only the SHA-256 hash of each API key is stored in MariaDB. The raw key is shown once when created.

- **HTTP Send API (`POST /api/v1/transactional/send`):** Send `Authorization: Bearer hxtx_...` or `X-API-Key: hxtx_...`. Browser cookies are not accepted.
- **Scoped SMTP Submission (ports `587` / `465` / `25` with STARTTLS):** Use `AUTH PLAIN` or `AUTH LOGIN` over TLS with username `apikey` and password `hxtx_...`.

## Sender Restrictions & Scopes

- `scope_type: "domain"` authorizes sending only from that active domain (`domain_status = 0`).
- `scope_type: "org"` authorizes sending from any active domain attached to that organization. Detaching a domain revokes access immediately without restarting daemons.
- `allowed_senders` accepts exact addresses (`noreply@example.com`) and domain wildcards (`*@alerts.example.com`). Empty means any address inside the key's active scope. Entries outside the key's scope are rejected.

## Shared Hourly Quota & Idempotency

Every recipient (local, external, or expanded mailing-list member) counts against the key's `hourly_quota` in the shared MariaDB `transactional_key_usage` table across HTTP Send API, SMTP submission, and every pod in the cluster.

- HTTP returns `429 Too Many Requests` with `Retry-After` and `X-RateLimit-*` headers when exhausted.
- SMTP returns `452 4.7.4 transactional hourly quota exceeded` when exhausted.
- Optional `idempotency_key` deduplicates HTTP retries for 24 hours without re-sending or double-charging quota.

## HTTP Payload Modes

`POST /api/v1/transactional/send` accepts either structured JSON or a `raw` RFC 5322 message (never both together).

Structured JSON example:

```json
{
  "from": "noreply@example.com",
  "from_name": "CI Alerts",
  "to": ["ops@example.org"],
  "cc": [],
  "bcc": [],
  "reply_to": "support@example.com",
  "subject": "Build #412 succeeded",
  "text": "Deployment finished.",
  "html": "<p>Deployment finished.</p>",
  "headers": { "X-Pipeline": "main" },
  "attachments": [
    { "filename": "report.txt", "contentType": "text/plain", "content": "b2s=" }
  ],
  "priority": 4,
  "idempotency_key": "deploy-412"
}
```

Raw RFC 5322 example:

```json
{
  "raw": "From: noreply@example.com\r\nTo: ops@example.org\r\nSubject: Ping\r\n\r\nHello",
  "idempotency_key": "ping-1"
}
```

In raw mode, `Bcc` headers are stripped before delivery and `from` / `to` / `cc` / `bcc` envelope fields may override header recipients while still enforcing sender allowlist validation on both envelope and `From` header.

## Administration

- **Admin UI:** `/admin/ui/transactional`
- **Admin REST API:** `GET/POST /admin/transactional-keys`, `GET/PATCH/DELETE /admin/transactional-keys/{id}`, `GET /admin/transactional-keys/{id}/usage`, `POST /admin/transactional-keys/prune`
- **CLI (`hermex-admin`):** `list-transactional-keys`, `create-transactional-key`, `show-transactional-key`, `update-transactional-key`, `set-transactional-key-status`, `delete-transactional-key`, `prune-transactional-state`
- **MCP Tools:** `list_transactional_keys`, `create_transactional_key`, `show_transactional_key`, `update_transactional_key`, `set_transactional_key_status`, `get_transactional_key_usage`, `delete_transactional_key`, `prune_transactional_state`
