---
id: benchmarking
title: Load Testing and Capacity Planning (hermex-bench)
sidebar_label: Benchmarking
description: Run safe-by-default protocol load tests across SMTP, IMAP, JMAP, EAS, EWS, and Webmail while measuring p95 latency, SQLite lock contention, and MariaDB IOPS.
keywords: [hermex-bench, load test, capacity planning, p95, SQLite lock contention, MariaDB IOPS]
---

# Load Testing and Capacity Planning (`hermex-bench`)

`hermex-bench` is a built-in load generator and capacity planner shared across the standalone CLI (`/usr/local/bin/hermex-bench`), `hermex-admin bench`, the Admin Panel (**Live status**), the Admin REST API, and MCP.

It exercises real wire traffic across six protocols (`smtp`, `imap`, `jmap`, `eas`, `ews`, `webmail`) and correlates protocol p50/p95/p99 latency with:

- **MariaDB IOPS and lock waits:** before/after deltas from `SHOW GLOBAL STATUS` (`Innodb_data_reads`, `Innodb_data_writes`, `Innodb_data_fsyncs`, row throughput, `Questions`, `Slow_queries`, `Innodb_row_lock_waits`) plus `information_schema.PROCESSLIST` polling.
- **SQLite and flock contention:** daemon-side deltas scraped from `/metrics` (`hermex_sqlite_busy_total`, `hermex_sqlite_contention_total`, `hermex_sqlite_lock_wait_seconds_total`, `hermex_sqlite_flock_busy_total`, `hermex_sqlite_flock_contention_total`), plus an optional isolated temporary WAL probe.

## Safety Defaults

- Read-only operations run by default (`SMTP NOOP`, `IMAP EXAMINE/STATUS`, `JMAP Mailbox/get + Email/query`, `EAS FolderSync SyncKey=0`, `EWS GetFolder`, `Webmail login + mailboxes + inbox + logout`).
- Mutating operations such as `SMTP DATA` require `--allow-write` (`--from` and `--to` are also required).
- Non-loopback target hosts are refused unless `--confirm-target` is set.
- Local temporary SQLite contention probing (`--sqlite-bench-dir`) requires `--allow-local-io`. It creates and removes an isolated `hermex-bench-*` directory and never touches real user mailboxes.
- Passwords are used in memory only and are never persisted in `bench_runs`, audit events, target summaries, or JSON reports. Prefer `--password-env` over `--password`.

## Profiles and Limits

| Profile  | Default Workers / Protocol | Default Duration | Protocols      |
|----------|----------------------------|------------------|----------------|
| `smoke`  | 2                          | 5s               | all 6          |
| `small`  | 8                          | 30s              | all 6          |
| `medium` | 24                         | 60s              | all 6          |
| `large`  | 64                         | 120s             | all 6          |
| `custom` | caller-defined             | caller-defined   | caller-defined |

Hard bounds are `1..256` workers and `1s..3600s` on CLI. Admin REST, Admin UI, and MCP cap runs at `1..16` workers and `1s..60s`.

## CLI Usage

```bash
export BENCH_PW='...'
hermex-bench \
  -config /etc/hermex/config.json \
  --profile=smoke \
  --http-url=https://127.0.0.1:8149 \
  --smtp-addr=127.0.0.1:8140 \
  --imap-addr=127.0.0.1:8143 \
  --user=bench@example.com \
  --password-env=BENCH_PW \
  --insecure \
  --save
```

Output formats: `--format=text` (default) or `--format=json`. Add `--strict` to exit nonzero on `warn` as well as `saturated` verdicts.

`hermex-admin` provides the same engine and history commands:

```bash
hermex-admin -config /etc/hermex/config.json bench --profile=smoke --protocols=jmap,ews --http-url=https://127.0.0.1:8149 --user=bench@example.com --password-env=BENCH_PW --insecure --save
hermex-admin -config /etc/hermex/config.json list-bench-runs 20
hermex-admin -config /etc/hermex/config.json show-bench-run 1
hermex-admin -config /etc/hermex/config.json delete-bench-run 1
```

## Admin Panel, REST API, and MCP

- **Admin Panel:** **Live status -> Capacity benchmark (`hermex-bench`)** (`POST /admin/ui/status/bench`, delete via `POST /admin/ui/status/bench/runs/{id}/delete`).
- **REST API** (system admins; read-only tier may list and inspect):
  - `GET /admin/bench/runs?limit=50`
  - `GET /admin/bench/runs/{id}`
  - `POST /admin/bench/run`
  - `DELETE /admin/bench/runs/{id}`
- **MCP:** `list_bench_runs`, `show_bench_run`, `run_bench`, `delete_bench_run`.

## Reading Capacity Verdicts

- `ok`: low error rates, p95 latency under `500ms`, no SQLite busy errors, and low MariaDB lock waits.
- `warn`: elevated error rate (`>0.5%`), p95 `>=500ms`, elevated SQLite contention, or MariaDB row lock waits (`>5`).
- `saturated`: protocol error rate `>=5%` or any SQLite `SQLITE_BUSY` / `SQLITE_LOCKED` error. Scale backend pods, move hot mailboxes to faster NVMe storage, or enable `read_replica_dsn` for reporting queries.
