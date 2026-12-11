---
id: dag-replication-and-ha-routing
title: Health-Aware Routing, Durable Undo Send & DAG Replication
sidebar_label: DAG Replication & HA Routing
sidebar_position: 5
description: Configure active inter-pod health probes, circuit breakers, weighted pod auto-rebalancing, MariaDB-backed Undo Send, and native application-level DAG mail store replication in hermEX.
keywords: [DAG replication, circuit breaker, health-aware routing, weighted pod rebalancing, durable Undo Send, hermEX high availability]
---

# Health-Aware Routing, Durable Undo Send & Application-Level DAG Replication

Multi-pod **hermEX** clusters combine three high-availability mechanisms so mailbox access, delayed webmail sends, and mail store durability remain resilient without requiring block-level shared storage such as DRBD or NFS.

---

## 1. Health-Aware Cluster Routing & Circuit Breakers

Every edge and backend daemon monitors peer pods using both active signed HTTP health probes (`POST /_internal/cluster/pod/health-probe` authenticated with `internal_pod_secret`) and passive proxy feedback from live traffic (HTTP 502/503, SMTP dial/4xx failures, IMAP/POP3/ManageSieve connection failures).

### Circuit States & Protocol Fail-Fast Responses

| State | Trigger | Routing & Failover Behavior |
|---|---|---|
| `healthy` | Active probes and proxied requests succeed | Normal primary placement routing |
| `degraded` | Elevated probe latency (`>= probe_timeout_ms * 0.7`) or transient error below threshold | Routable with telemetry alert (`hermex_cluster_node_circuit_state=1`) |
| `open` | Consecutive failures reach `failure_threshold` | If `auto_failover_enabled` is true and a healthy passive DAG copy exists within `max_failover_lag_seconds`, routes automatically to the promoted pod; otherwise returns protocol fail-fast immediately |
| `half_open` | Elapsed `recovery_cooldown_seconds` after opening | Allows limited recovery probes (`half_open_max_probes`) before closing back to `healthy` |

When no healthy failover copy can serve a store whose pod circuit is `open`, clients receive standards-compliant temporary failure codes rather than hanging on dead TCP sockets:

- **HTTP Gateway / EWS / ActiveSync / DAV / MAPI-HTTP / JMAP**: `503 Service Unavailable` with `Retry-After`
- **SMTP / MTA Local Delivery**: `451 4.3.0 Backend pod temporarily unavailable`
- **IMAP**: `TAG NO [UNAVAILABLE] Backend mailbox pod temporarily unavailable`
- **POP3**: `-ERR [SYS/TEMP] Backend mailbox pod temporarily unavailable`
- **ManageSieve**: `NO "TRYLATER" "Backend pod temporarily unavailable"`

### Operator Settings (`cluster_ha_settings`)

All timing and automation thresholds are stored in MariaDB and reloaded dynamically by all daemons without restart:

| Field | Default | Range | Purpose |
|---|---|---|---|
| `probe_interval_seconds` | `10` | `2..300` | Interval between active pod probes |
| `probe_timeout_ms` | `2500` | `200..30000` | Per-pod active probe timeout (ms) |
| `failure_threshold` | `3` | `1..20` | Consecutive failures before tripping `open` |
| `recovery_cooldown_seconds` | `30` | `5..3600` | Time spent `open` before entering `half_open` |
| `half_open_max_probes` | `2` | `1..10` | Successful probes required to restore `healthy` |
| `auto_failover_enabled` | `false` | boolean | Automatically promote best passive DAG copy on `open` |
| `max_failover_lag_seconds` | `60` | `0..86400` | Maximum allowed passive replication lag for automatic or non-forced failover |
| `auto_rebalance_enabled` | `false` | boolean | Periodically queue `pod_move` migrations when pod skew exceeds threshold |
| `rebalance_threshold_pct` | `20` | `5..100` | Minimum weighted mailbox imbalance percentage before rebalancing |
| `rebalance_cooldown_seconds` | `3600` | `60..604800` | Minimum interval between automatic rebalance batches |
| `rebalance_max_concurrent` | `2` | `1..10` | Maximum concurrent `pod_move` jobs queued per batch |

---

## 2. Weighted Pod Rebalancing

When you register a new backend pod or adjust server `weight` values on **Cluster servers** (`servers` table), existing accounts stay pinned until moved. **Weighted Pod Rebalancing**:

1. Computes expected mailbox shares across all `enabled`, non-`open` nodes with positive weights (`node_weight / total_weight`).
2. Computes minimal deterministic moves (`pod_move`) to bring pod skew below `rebalance_threshold_pct`.
3. Never restarts daemons or drops sessions prematurely; moves execute as tracked migration jobs under an advisory lock (`LockClusterRebalance`).

Operators can inspect dry-run plans at any time via Web UI (**Cluster servers -> Weighted Pod Rebalancing**), `GET /admin/cluster/rebalance/plan`, CLI `hermex-admin cluster-ha rebalance-plan`, or MCP `plan_cluster_rebalance`. Automatic scheduling runs only when `auto_rebalance_enabled` is explicitly enabled.

---

## 3. Durable MariaDB-Backed Undo Send

In single-node or sticky webmail setups, delayed sends held only in process memory are lost if a pod restarts or fails over during the 5 to 30 second undo window.

When MariaDB directory storage is active:

- **Encrypted Persistence**: Queued raw RFC 5322 bytes and optional draft payloads are AES-GCM wrapped with `key_secret` and stored in `undo_send_queue`.
- **Cross-Pod Claiming**: Any running `hermex-webmail` pod polls due items every 250 ms via `SELECT ... FOR UPDATE SKIP LOCKED`, delivering each message cleanly even if the originating pod went offline.
- **Immediate Flush & Pending List**:
  - `GET /api/v1/mail/undo-send/pending` lists active delayed messages for the signed-in user (including remaining seconds).
  - `POST /api/v1/mail/undo-send` cancels the send across any pod before `deliver_after_ms` and restores the encrypted draft.
  - `POST /api/v1/mail/undo-send/send-now` claims and dispatches an active delayed message immediately without waiting for the timer.

---

## 4. Application-Level DAG Mail Store Replication

Instead of Kernel/DRBD block replication, **hermEX** provides native store-aware replication modeled after Exchange Database Availability Groups (DAG):

### Scope & Store Coverage

Policies in `dag_replication_policies` target either `global` or a specific `domain` (`scope_type`) and independently control:

- **Primary Mailboxes** (`user:<email>`)
- **Online Archive Stores** (`archive:<email>`)
- **Per-Domain Public Folders** (`public:<domain>`)

### Incremental Transport (`cid/` Delta + SQLite Snapshots)

For every replicated store, one copy holds the **Active Manager** role (`role = active`) with a monotonically increasing `generation` epoch, while target pods hold `passive` copies:

1. **Incremental Content Sync**: The active pod compares existing `cid/` content hashes (`MissingCIDs`) and streams only newly added MIME blobs over signed `podbridge` HTTP RPCs.
2. **Consistent SQLite Watermarks**: Both `objects.sqlite3` and `imapindex.sqlite3` are snapshotted transactionally with `VACUUM INTO` and applied atomically to a staging directory before swapping into the passive store with an updated replication watermark (`LastSyncedCN`).
3. **Copy Health States**: `healthy`, `seeding`, `syncing`, `lagging`, `failed`, and `fenced`.

### Switchover, Failover & Split-Brain Fencing

- **Switchover** (Planned, Zero Data Loss): Acquires a mailbox cutover lock, revokes live webmail tokens to avoid stale writes, runs a final incremental sync, atomically increments `generation` in MariaDB, and promotes the target passive copy.
- **Failover** (Manual or Automatic): Verifies the passive copy's `lag_seconds <= max_failover_lag_seconds` (unless `force=true` is explicitly requested by an operator), atomically promotes the best eligible passive copy, and sends a best-effort **DAG Fence** RPC to any partitioned former active pod (`CopyStatus = fenced`) so stale writes cannot split-brain the mailbox.
- **Reseed**: Forces a full SQLite + missing `cid/` resynchronization onto a `fenced` or `failed` copy and returns it to `healthy` passive service.

---

## 5. Administration: UI, REST API, CLI, MCP & Prometheus

| Surface | Endpoints / Commands / Tools |
|---|---|
| **Admin UI** | **Cluster servers** (`/admin/ui/servers`) -> HA settings, live circuit states, Probe/Reset Circuit, Rebalance plan/execute, DAG policies, store copies, and failover audit events |
| **REST API** | `/admin/cluster/ha-settings`, `/admin/cluster/health`, `/admin/cluster/health/probe`, `/admin/cluster/nodes/{id}/reset-circuit`, `/admin/cluster/rebalance/plan`, `/admin/cluster/rebalance/execute`, `/admin/dag/policies`, `/admin/dag/copies`, `/admin/dag/copies/{sync,switchover,failover,reseed}`, `/admin/dag/events` |
| **CLI (`hermex-admin`)** | `cluster-ha {show,set,health,reset-circuit,rebalance-plan,rebalance-execute}`, `dag {policies,policy-set,policy-delete,copies,sync,switchover,failover,reseed,events}` |
| **MCP Tools** | `show_cluster_ha_settings`, `set_cluster_ha_settings`, `list_cluster_health`, `probe_cluster_health`, `reset_node_circuit`, `plan_cluster_rebalance`, `execute_cluster_rebalance`, `list_dag_policies`, `set_dag_policy`, `delete_dag_policy`, `list_dag_copies`, `sync_dag_copy`, `switchover_dag_copy`, `failover_dag_copy`, `reseed_dag_copy`, `list_dag_events` |
| **Prometheus Metrics** (`/admin/metrics`) | `hermex_cluster_node_circuit_state`, `hermex_cluster_node_probe_latency_ms`, `hermex_dag_copies_total`, `hermex_dag_max_lag_seconds`, `hermex_undo_send_pending` |

### Quick CLI Examples

```bash
# Inspect live pod health with immediate active probing
hermex-admin -config /etc/hermex/config.json cluster-ha health --probe

# Enable automatic DAG failover (max 30s lag) and rebalance tuning
hermex-admin -config /etc/hermex/config.json cluster-ha set \
  --auto-failover=true --max-failover-lag=30 --rebalance-threshold=20

# Create a global 2-copy DAG policy targeting pods 0 and 1
hermex-admin -config /etc/hermex/config.json dag policy-set \
  --name default-dag --scope global --target-nodes 0,1 --copies 2 --interval 30

# Planned zero-data-loss switchover of one mailbox to pod 1
hermex-admin -config /etc/hermex/config.json dag switchover \
  --store user:alice@example.com --target-node 1
```
