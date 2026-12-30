# HTTP/3 (QUIC), TLS ECH, and CSP/NEL Reporting

The front-door gateway supports optional **HTTP/3 (QUIC, RFC 9114)**, **TLS Encrypted Client Hello (ECH, RFC 9849)**, and **W3C Reporting API (`Reporting-Endpoints` / `NEL`)** collection for CSP violations and network errors. All toggles are database-backed and polled dynamically every 15 seconds without restarting the gateway.

## HTTP/3 (QUIC)

- Disabled by default (`http3_enabled = false`).
- When enabled, the gateway binds a UDP listener on the same port as `gateway_addr` (`443/udp` on bare-metal installs, `8149:8080/udp` in development Compose) using TLS 1.3 and ALPN `h3`.
- Responses advertise `Alt-Svc: h3=":<port>"; ma=86400` when enabled and `Alt-Svc: clear` when disabled.
- `install.sh` opens `443/udp` in `firewalld` and `ufw`.

## TLS ECH (RFC 9849) and DNS HTTPS (RFC 9460)

- ECH keys use `DHKEM(X25519, HKDF-SHA256)` (`0x0020`) with `HKDF-SHA256` and `AES-128-GCM` / `ChaCha20Poly1305` cipher suites (`ECHConfig` version `0xfe0d`).
- Private keys are stored in `ech_keys` encrypted with `key_secret` (AES-GCM); list/API/CLI/MCP outputs never expose private keys.
- Rotating a key demotes the prior active key to `retiring` (`send_as_retry = false`) so in-flight client handshakes finish cleanly while new clients receive the active key.
- When HTTP/3 or ECH is enabled, `PrescribeDomainDNS`, `CheckDomainDNS`, and `dnssync` include an `HTTPS` (type 65) DNS record: `1 . alpn="h3,h2" ech="<base64>"`.
- Note: real browsers only discover ECH via DNS `HTTPS` records on DNS-only (unproxied) hostnames.

## CSP and NEL Reporting Endpoints

- Endpoints: `POST /_reports/csp` and `POST /_reports/nel` on the gateway.
- Security controls: POST-only (`405`), allowed MIME types only (`application/reports+json`, `application/csp-report`, `application/json`, else `415`), Host allowlist (`403`), `32 KiB` body cap (`413`), front-door rate limiting, and batch cap (`20` entries).
- Privacy controls: query strings, fragments, and userinfo are stripped from URLs; client IP addresses are masked to IPv4 `/24` or IPv6 `/48`; stored rows are pruned hourly using `report_retention_days` (`1..365`, default `30`).
- Direct backend responses (`webmailapi` default CSP, SVG branding asset sandbox CSP, and Admin public `/status` CSP) emit `Reporting-Endpoints: hermex-csp="/_reports/csp"` and `report-to hermex-csp`. When proxied through the gateway, `Reporting-Endpoints`, `NEL`, and `report-to` reflect live database settings.

## Admin Panel, CLI, and MCP Parity

- **Admin Panel**: Manage toggles, ECH keys, and recent reports under **TLS Certificates** (`/admin/ui/tls`).
- **CLI**:
  - `hermex-admin show-transport-security`
  - `hermex-admin set-transport-security --http3=true --ech=true --ech-public-name=mail.example.com --csp-report=true --nel=true`
  - `hermex-admin list-ech-keys` / `rotate-ech-key [--public-name=]` / `delete-ech-key <id>`
  - `hermex-admin list-browser-reports [--kind=csp|nel] [--limit=50]`
  - `hermex-admin summarize-browser-reports [--hours=24]`
  - `hermex-admin prune-browser-reports [--days=30]`
- **MCP**: `show_transport_security`, `set_transport_security`, `list_ech_keys`, `rotate_ech_key`, `delete_ech_key`, `list_browser_reports`, `summarize_browser_reports`, `prune_browser_reports`.