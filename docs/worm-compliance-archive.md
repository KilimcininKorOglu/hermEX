---
title: Immutable WORM Compliance Archive (S3 Object Lock / RFC 3161)
sidebar_label: WORM Compliance Archive
description: Seal journaling and Online Archive .eml records with RFC 3161/5816 timestamps, S3 Object Lock (COMPLIANCE or GOVERNANCE), legal hold, and SHA-256 hash-chained ledgers.
---

# Immutable WORM Compliance Archive

hermEX provides an immutable Write-Once-Read-Many (WORM) compliance archive layer aligned with SEC Rule 17a-4(f), RFC 3161, RFC 5816, and AWS S3 Object Lock. Archived `.eml` records from MTA journaling, MRM Online Archive moves, and Webmail Online Archive moves are durably queued, timestamped, locked against premature deletion or modification, and chained with SHA-256 digests.

## Architecture and Durable Outbox

- **Fail-open asynchronous outbox (`worm_queue`)**: SMTP delivery, MRM retention runs, and Webmail archive moves enqueue raw `.eml` bytes into MariaDB without waiting for S3 or TSA network latency.
- **Background sealer worker**: `cmd/admin` drains due queue rows every 30 seconds under the advisory lock `hermex_worm_archive`, applies exponential backoff on transient failures, and moves exhausted rows to `dead_letter` for manual retry.
- **Horizontal coverage**:
  - **MTA journaling** (`internal/mta/worm.go`): Captures mail matching active policies (`journaling` or `both`) across all daemons. Messages carrying `X-HermEX-Journal-Report` are skipped to prevent report loops.
  - **MRM Online Archive** (`internal/mrm/worm.go`): Enqueues raw message bytes when MRM moves an item to a user's Online Archive (`archive` or `both`).
  - **Webmail Online Archive** (`internal/webmailapi/worm.go`): Enqueues moved items when a user archives mail in Webmail (`archive` or `both`).
- **Auto legal hold**: Policies with `auto_legal_hold: true` mirror active `litigation_holds` matching participating users, domains, or organizations.

## Storage Backends

- **AWS S3 Object Lock (`s3`)**:
  - Validates endpoints through SSRF protections (optional `allow_internal` for private MinIO/Ceph gateways).
  - Signs requests with AWS SigV4 including `Content-MD5`, `x-amz-object-lock-mode` (`COMPLIANCE` or `GOVERNANCE`), `x-amz-object-lock-retain-until-date`, optional `x-amz-object-lock-legal-hold: ON`, and optional SSE-S3 or SSE-KMS headers.
  - Stores S3 credentials and TSA authorization headers AES-256-GCM wrapped at rest (`key_secret`).
  - Pins reads and retention/hold calls to the returned `x-amz-version-id`.
  - Target connectivity test verifies both bucket reachability (`HEAD`) and enabled Object Lock configuration (`GET /?object-lock`).
- **Local read-only WORM (`local_worm`)**:
  - Writes immutable `.eml`, `.manifest.json`, and `.tsr` files atomically with mode `0400` and refuses overwrites.
  - Tracks lock mode, `retain_until`, and `legal_hold` in `.lock.json` sidecar files, rejecting retention shortening.

## RFC 3161 / RFC 5816 Timestamping and Hash Chain

Each target supports one of three TSA modes:

- **`external`**: Sends a SHA-256 `TimeStampReq` (`application/timestamp-query`) with a 64-bit nonce over an SSRF-guarded HTTP client, validates custom CA PEM chains, checks `ExtKeyUsageTimeStamping`, and stores the verified DER `TimeStampResp` (`.tsr`).
- **`self_signed`**: Mints an ECDSA P-256 certificate with `ExtKeyUsageTimeStamping` (private key wrapped at rest) and emits RFC 3161 + RFC 5816 (`SigningCertificateV2`) CMS `SignedData` tokens with `eContentType = id-ct-TSTInfo`.
- **`none`**: Disables RFC 3161 tokens while retaining Object Lock retention, legal hold, and ledger hash chaining.

Each target maintains an independent SHA-256 hash chain over immutable seal attributes (`prev_hash`, `target_id`, `source_type`, `sha256`, `object_key`, `version_id`, `lock_mode`, `tsa_serial`, `sealed_at`). Post-seal SEC 17a-4 forward retention extensions and legal hold toggles remain verified directly against the storage backend without breaking the seal chain.

Deleting a target fails with `409 Conflict` while any record on that target has an active legal hold or an unexpired `COMPLIANCE` retention date. Shortening `retain_until` fails with `400 Bad Request`.

## RBAC Matrix

- `SystemAdmin` and `ComplianceAdmin`: Full access to WORM targets, policies, manual sealing, retention extensions, legal hold toggles, queue flush, verification, and downloads.
- `SystemAdminRO` (`Auditor`): Read-only listing, viewing, and verification across targets, policies, records, and hash chains. Target/policy mutations return `403 Forbidden`.
- `OrgAdmin` and `DomainAdmin`: Cannot create, edit, test, or delete global storage targets (`403 Forbidden`). Scoped policy and record operations are restricted to their authorized organizations and domains.
- Roles without compliance read permissions (such as `Helpdesk`) receive `403 Forbidden`.

## Admin UI and REST API

- **Admin UI**: Open `/admin/ui/worm` (targets, policies, queue status, sealed records, verification, and legal hold controls).
- **REST endpoints**:
  - Targets: `GET /admin/worm/targets`, `POST /admin/worm/targets`, `GET /admin/worm/targets/{id}`, `PUT /admin/worm/targets/{id}`, `DELETE /admin/worm/targets/{id}`, `POST /admin/worm/targets/{id}/test`, `POST /admin/worm/targets/{id}/verify-chain`
  - Policies: `GET /admin/worm/policies`, `POST /admin/worm/policies`, `GET /admin/worm/policies/{id}`, `PUT /admin/worm/policies/{id}`, `DELETE /admin/worm/policies/{id}`
  - Records and sealing: `GET /admin/worm/records`, `GET /admin/worm/records/{id}`, `GET /admin/worm/records/{id}/eml`, `GET /admin/worm/records/{id}/tsr`, `POST /admin/worm/records/{id}/verify`, `POST /admin/worm/records/{id}/extend-retention`, `POST /admin/worm/records/{id}/legal-hold`, `POST /admin/worm/seal`
  - Queue: `GET /admin/worm/queue`, `POST /admin/worm/queue/flush`, `POST /admin/worm/queue/retry-dead-letters`

## CLI Commands

```bash
hermex-admin -config /etc/hermex/config.json list-worm-targets --json
hermex-admin -config /etc/hermex/config.json create-worm-target \
  --name="Primary S3 Vault" --kind=s3 \
  --s3-endpoint="https://s3.example.com" --s3-region="eu-central-1" \
  --s3-bucket="hermex-worm" --s3-access-key="AKIA..." --s3-secret-key="..." \
  --lock-mode=COMPLIANCE --retention-days=2555 \
  --tsa-mode=external --tsa-url="https://tsa.example.com/rfc3161" --json
hermex-admin -config /etc/hermex/config.json test-worm-target 1
hermex-admin -config /etc/hermex/config.json create-worm-policy \
  --name="Domain Journal Lock" --target-id=1 \
  --scope=domain --scope-id=1 --source=both \
  --journal-scope=all --lock-mode=COMPLIANCE --retention-days=2555 --auto-legal-hold --json
hermex-admin -config /etc/hermex/config.json seal-worm-eml --target-id=1 --file=/tmp/sample.eml --source=journaling --json
hermex-admin -config /etc/hermex/config.json verify-worm-record 1 --json
hermex-admin -config /etc/hermex/config.json verify-worm-chain 1 --json
hermex-admin -config /etc/hermex/config.json extend-worm-retention 1 1900000000
hermex-admin -config /etc/hermex/config.json set-worm-legal-hold 1 on
hermex-admin -config /etc/hermex/config.json flush-worm-queue --limit=50 --json
hermex-admin -config /etc/hermex/config.json list-worm-policies --json
hermex-admin -config /etc/hermex/config.json list-worm-records --target-id=1 --limit=50 --json
hermex-admin -config /etc/hermex/config.json delete-worm-policy 1
hermex-admin -config /etc/hermex/config.json delete-worm-target 1
```

## MCP Tools

- **Read-only (`tierComplianceRead`, usable with `read` MCP tokens)**: `list_worm_targets`, `show_worm_target`, `list_worm_policies`, `list_worm_records`, `show_worm_record`, `verify_worm_record`, `verify_worm_chain`.
- **Write (`tierComplianceWrite`)**: `create_worm_target`, `delete_worm_target`, `test_worm_target`, `create_worm_policy`, `delete_worm_policy`, `seal_worm_eml`, `extend_worm_retention`, `set_worm_legal_hold`, `flush_worm_queue`.
