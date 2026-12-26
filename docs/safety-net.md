# Shadow Redundancy and Safety Net

hermEX retains post-delivery recovery copies of both local mailbox deliveries and outbound SMTP relays in the shared relay database (`relay_safety_net` on MariaDB, `safety_net` on SQLite spool). Because the store lives outside any single mailbox disk, operators can replay delivered mail from a surviving pod after sudden pod or disk loss.

## How It Works

1. **Capture (fail-open):**
   - After a local mailbox filing completes (`mta.fileDeliveryWithMeta`), `CaptureLocalSafetyNet` records the message with `kind="local"` and the current node ID.
   - After an outbound SMTP relay succeeds (`relay.Worker`), `CaptureRelaySafetyNet` records the message with `kind="relay"`, `target_host`, and `source_queue_id` (including null-sender messages).
   - Every stored payload includes a SHA-256 digest and an `expires_at` timestamp. Capture failures log `safety_net.capture_failed` without blocking primary mail delivery.
2. **Retention & Auto-Purge:**
   - Default policy (`relay_settings`, live-polled every minute without restart):
     - `safety_net_enabled`: `true`
     - `safety_net_retention_hours`: `48` (range `1..168`)
     - `safety_net_max_message_mb`: `25` (range `1..100`)
     - `safety_net_max_storage_mb`: `2048` (range `64..1048576`)
   - When inserting would exceed `safety_net_max_storage_mb`, expired rows are purged first and oldest entries are evicted to stay inside the cap.
   - `cmd/mta` runs an advisory-locked purge loop (`LockSafetyNetPurge`) every 15 minutes.
3. **Replay (`auto` / `local` / `relay`):**
   - Before replay or `.eml` download, the stored SHA-256 digest is verified. Corrupt records return `409 Conflict` / increment `corrupt` and are never re-delivered.
   - Local replay calls `mta.DeliverSafetyNetReplay` with `skipSafetyNet=true` so replayed mail is not recaptured. When `skip_existing=true` (default), messages whose `Message-ID` already exists in the recipient's Inbox are skipped.
   - Relay replay re-enqueues the verified message into the outbound relay spool.
   - Every replay, single delete, and purge writes an admin audit event.

## Access Control

- **Read / List / Stats / Show:** `SystemAdmin` or `QueueOperator` (metadata only on list endpoints; raw bodies are never returned in bulk lists).
- **Replay:** `SystemAdmin` or `QueueOperator`.
- **Download `.eml` / Delete / Purge:** `SystemAdmin` only (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).

## DAG Lag Warning

If any passive DAG store copy reports a `lag_seconds` greater than `safety_net_retention_hours * 3600`, the Safety Net admin page shows a warning banner so operators can extend retention before replay gaps occur.

## Admin UI, REST, CLI, and MCP

- **Admin UI:** **Mail flow -> Safety Net** (`/admin/ui/safety-net`) and retention controls inside the relay settings panel.
- **REST API:**
  - `GET /admin/safety-net` (supports `kind`, `node_id`, `sender`, `recipient`, `domain`, `message_id`, `since`, `until`, `limit`)
  - `GET /admin/safety-net/stats`
  - `GET /admin/safety-net/{id}` and `GET /admin/safety-net/{id}/download`
  - `POST /admin/safety-net/replay` (`id`, `ids`, filters, `mode`, `skip_existing`, `dry_run`)
  - `DELETE /admin/safety-net/{id}` and `POST /admin/safety-net/purge` (`all`)
- **CLI:** `list-safety-net`, `safety-net-stats`, `show-safety-net`, `replay-safety-net`, `delete-safety-net`, `purge-safety-net`.
- **MCP:** `list_safety_net`, `safety_net_stats`, `show_safety_net`, `replay_safety_net`, `delete_safety_net`, `purge_safety_net`, plus `safety_net_*` fields in `set_relay_settings`.
