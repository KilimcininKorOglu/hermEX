---
id: doctor
title: System Diagnostics (hermex-admin doctor)
sidebar_label: System Diagnostics
sidebar_position: 41
description: Run read-only pre-flight and live health diagnostics across config permissions, disk and inodes, MariaDB schema and locks, DNS/authentication records, TLS expiry, ClamAV, NTP offset, and inter-pod latency.
keywords: [hermEX doctor, diagnostics, pre-flight, health check, NTP, ClamAV, TLS expiry]
---

# System Diagnostics (`hermex-admin doctor`)

`hermex-admin doctor` executes read-only operational diagnostics from one shared engine (`internal/doctor`) across the CLI, Admin REST API, Admin Panel, and MCP.

## Checks Performed

| Category  | Check                                  | What It Verifies                                                                                                            |
|-----------|----------------------------------------|-----------------------------------------------------------------------------------------------------------------------------|
| `config`  | `config.permissions`, `config.secrets` | Regular file check, refuses world-accessible modes (`0600`/`0640` expected), flags missing secrets without printing values. |
| `disk`    | `disk.space:*`, `disk.inodes:*`        | Usage and free capacity across `data_dir`, `data_partitions`, and `log_spill_dir` (`>=85%` warn, `>=95%` fail).             |
| `mariadb` | `mariadb.ping`, `schema`, `locks`      | Ping latency and server version, `schema_migrations` against embedded version, waiting locks and `Threads_running`.         |
| `tls`     | `tls.file`, `tls.store:*`              | PEM parse, cert/key pair match, and expiry threshold (`<30d` warn, `<7d` or expired fail) across file and DB certs.         |
| `clamav`  | `clamav.ping`                          | `zVERSION` probe and signature revision (`skip` when unset; `warn` when unreachable since the mail path is fail-open).      |
| `ntp`     | `ntp.offset`                           | Pure Go RFC 4330 SNTP offset check (`>1s` warn, `>5s` fail; `warn` when UDP 123 is blocked).                                |
| `dns`     | `dns:<domain>:*`                       | Reuses `CheckDomainDNSWithOptions` for MX, SPF, DKIM (active/pending/retiring), DMARC, MTA-STS, TLS-RPT, DANE, and PTR.     |
| `daemons` | `daemon:<name>`                        | Local `/healthz` probes and latency (`>=500ms` warn, degraded warn, down fail).                                             |
| `pods`    | `pod:<id>:<name>`, `cluster.versions`  | Remote pod `AdminHealth` probes, inter-pod latency (`>=500ms` warn), and cross-pod version drift detection.                 |

## CLI Usage

```bash
hermex-admin -config /etc/hermex/config.json doctor
hermex-admin -config /etc/hermex/config.json doctor --format=json --skip-ntp
hermex-admin -config /etc/hermex/config.json doctor --domain=example.com --strict --timeout=10
```

Flags:

- `--format=text|json`: Output format (default `text`).
- `--domain=DOMAIN`: Limit DNS checks to one domain (defaults to up to 10 configured domains).
- `--skip-dns`: Skip DNS lookups.
- `--skip-ntp`: Skip SNTP clock offset checks.
- `--ntp-server=HOST:PORT`: Override the SNTP server (default `pool.ntp.org:123`).
- `--timeout=SEC`: Per-check timeout in seconds (1 to 60, default 5).
- `--strict`: Exit `1` on warnings as well as failures.

Exit codes: `0` when no check fails (and no check warns under `--strict`), `1` otherwise.

## Admin Panel, REST API, and MCP Parity

- **Admin Panel:** **Live status -> System diagnostics (Doctor)** (`POST /admin/ui/status/doctor`).
- **REST API:** `GET /admin/doctor` (system administrators only; query params: `domain`, `skip_dns=1`, `skip_ntp=1`, `timeout=SEC`, `ntp_server=HOST:PORT`).
- **MCP:** `run_doctor` (read-only system tool returning the same JSON report).
