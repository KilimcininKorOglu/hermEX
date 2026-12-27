---
title: Commercial DNSBL, URLBL, and Reputation API Keys
---

# Commercial DNSBL, URLBL, and Reputation API Keys

hermEX supports query-key authenticated commercial reputation feeds for both inbound SMTP anti-spam scoring (`internal/antispam`) and outbound IP reputation monitoring (`internal/dnsblmon`):

- **Spamhaus DQS** (`zen.dq.spamhaus.net`, `dbl.dq.spamhaus.net`, `zrd.dq.spamhaus.net`, or custom zones containing `{key}`)
- **AbuseIPDB v2** (`GET https://api.abuseipdb.com/api/v2/check`)
- **VirusTotal v3** (read-only `GET /api/v3/urls/{id}` and `GET /api/v3/files/{sha256}`)

## At-Rest Encryption and Redaction

- All commercial keys are stored in MariaDB (`antispam_settings` and `dnsbl_providers`) encrypted with AES-256-GCM using `key_secret` from `config.json` (`enc:v1:...` self-describing envelope, domain-separated per column).
- Admin API JSON, HTML forms, CLI output, MCP responses, and GitOps exports never return plaintext keys. Only boolean presence flags (`has_spamhaus_dqs_key`, `has_abuseipdb_api_key`, `has_virustotal_api_key`, `has_query_key`) are exposed.
- Leaving a password field blank during updates preserves the existing stored key; clearing requires an explicit `clear_*` flag or checkbox.
- GitOps declarative config (`export` / `apply`) manages non-secret weights and thresholds only and preserves existing encrypted API keys on apply.
- Spamhaus DQS keys are injected only into DNS lookup queries. `Verdict`, `ProviderHealth`, `DNSBLZoneHit`, scan run JSON, alerts, and logs always record the base zone and redact any key occurrences.

## Runtime Behavior and Safety

- **Spamhaus DQS:** Configured globally via `spamhaus_dqs_key` in anti-spam settings (applied to `*.dq.spamhaus.net` DNSBL/URIBL zones and inherited by `dnsblmon` providers without a per-provider override) or per provider via `query_key` on `dnsbl_providers`.
- **AbuseIPDB v2:** Queries public IPs only with a strict timeout, SSRF-guarded HTTP transport (`ssrfguard.Client(false)`, no redirects), and bounded TTL caching (60 minutes clean, 30 minutes listed). In `antispam`, scores `>= abuseipdb_min_score` (default `75`) add `abuseipdb_hit`; in `dnsblmon`, listed outbound IPs record an `api.abuseipdb.com` hit.
- **VirusTotal v3:** Uses read-only `GET` lookups only. Private message bodies, URLs, and attachments are never uploaded (`POST`) to VirusTotal. Extracts up to 5 unique `http(s)` URLs and up to 5 attachment SHA-256 digests per message (25 MiB cap per attachment). Malicious engine counts `>= virustotal_min_malicious` (default `2`) add `virustotal_hit`.
- All commercial checks fail open on timeouts, HTTP `429`, or upstream errors so mail delivery never stalls.

## Configuration Surfaces

- **Admin Panel:**
  - `Anti-spam -> Scoring`: configure `AbuseIPDB`/`VirusTotal` weights, minimum thresholds, and encrypted keys (`clear_*` checkboxes to remove).
  - `DNSBL Reputation`: provide optional `query_key` when creating a provider, rotate/clear via the provider row key form, and inspect the `Key set` badge.
- **REST API:**
  - `POST /admin/dnsbl/providers` and `PUT /admin/dnsbl/providers/{id}` accept write-only `query_key` and `clear_query_key`. Responses expose `has_query_key` only.
- **CLI (`hermex-admin`):**
  - `set-antispam` supports `--spamhaus-dqs-key=`, `--clear-spamhaus-dqs-key`, `--abuseipdb-key=`, `--clear-abuseipdb-key`, `--abuseipdb-hit=`, `--abuseipdb-min-score=`, `--virustotal-key=`, `--clear-virustotal-key`, `--virustotal-hit=`, and `--virustotal-min-malicious=`.
  - `show-antispam` prints `set`/`unset` state only.
  - `create-dnsbl-provider` and `update-dnsbl-provider` accept `--query-key=` (and `--clear-query-key` on update).
- **MCP:**
  - `show_antispam` / `set_antispam` and `create_dnsbl_provider` / `update_dnsbl_provider` mirror the same write-only key handling and strict unknown-field validation.
- **Mail Flow Simulator:**
  - Evaluates the same `AntispamSettings` keys, weights, and cutoffs dynamically.
