# Exchange-Style SMTP Connectors (Partner Connectors and Direct Send)

SMTP connectors extend outbound and inbound mail transport policies dynamically without restarting `hermex-mta`.

## Connector Types

- **`outbound_partner`**: Matches recipient domains (`match_domains`, exact or `*.suffix`), takes precedence over sender-based `smtp_gateways`, and routes through an optional custom smarthost or direct MX while enforcing `require_tls` and optional `require_cert` pinning (SHA-256 leaf fingerprint and/or allowed DNS SANs).
- **`inbound_partner`**: Matches remote client `source_cidrs` or sender `match_domains` on inbound SMTP, enforces `require_tls`, optional `require_auth`, and optional client certificate pinning (`require_cert`). The SMTP listener advertises `ClientAuth = RequestClientCert` so regular internet MTAs without client certificates remain unaffected.
- **`direct_send`**: Enables restricted submission for printers, scanners, and LAN appliances on port 25 (or authenticated port 587 with `require_auth=true`). Anonymous `direct_send` requires at least one `source_cidrs` entry. Recipients stay restricted to the connector's local domain scope unless `allow_external_relay=true` is paired with an explicit `allowed_recipients` domain allowlist. Optional `hourly_quota` prevents abuse.

Add any Direct Send device IP to the domain's SPF record if it relays mail externally.

## Certificate Pinning

- `cert_fingerprints`: Lowercase or colon-separated SHA-256 digests of the leaf DER certificate. Fingerprint pinning validates private or self-signed partner certificates strictly against the pinned hash.
- `cert_sans`: Exact or wildcard DNS names (`*.partner.example`). When only `cert_sans` is specified without fingerprints, full CA chain verification remains active alongside the SAN check.

## Interfaces

- **Admin UI**: `/admin/ui/smtp-connectors` (SystemAdmin write, SystemRead view).
- **Admin REST**: `GET /admin/smtp-connectors`, `GET /admin/smtp-connectors/{id}`, `POST /admin/smtp-connectors`, `PUT /admin/smtp-connectors/{id}`, `DELETE /admin/smtp-connectors/{id}`.
- **CLI**: `list-smtp-connectors`, `show-smtp-connector`, `create-smtp-connector`, `update-smtp-connector`, `delete-smtp-connector`.
- **MCP**: `list_smtp_connectors`, `show_smtp_connector`, `create_smtp_connector`, `update_smtp_connector`, `delete_smtp_connector`.
