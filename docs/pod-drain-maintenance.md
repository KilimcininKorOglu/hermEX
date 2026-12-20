# Maintenance Mode & Graceful Pod Drain

hermEX supports single-command controlled draining so an operator can take a backend cluster pod offline for upgrades or kernel patches without abruptly dropping traffic or triggering false `daemon_down` alerts.

## Lifecycle States

Every row in `servers` tracks a persisted `drain_state`:

- `active`: Accepts new client connections, DAG passive copy placement, rebalancing, and default gateway routing.
- `draining`: Excluded from `DefaultHomeserver()`, `Router.DefaultServer()`, rebalancing, and new DAG passive copy selection. Load balancer `/readyz` returns HTTP `503` while `/healthz` stays `200 OK` with `"drain_state": "draining"`.
- `maintenance`: Entered after active DAG copies switch over and queues clear (or when `force` is set). Non-replicated local mailboxes answer with temporary protocol responses (`503 Service Unavailable` with `Retry-After: 30` on HTTP/Gateway, SMTP `421`/`451`, IMAP `NO [UNAVAILABLE]`, POP3 `-ERR [SYS/TEMP]`, ManageSieve `TRYLATER`). Signed internal `/_internal/cluster/` endpoints remain open for final DAG sync and mailbox moves.

## Endpoints & Monitoring

- `GET /readyz`: Returns `200 OK` (`{"ready": true, "drain_state": "active"}`) only when readiness checks pass and the pod is `active`; returns `503 Service Unavailable` during `draining` or `maintenance`.
- `GET /healthz`: Reports daemon liveness (`200 OK`) along with `"drain_state"`. `hermex-admin status` displays `Up (draining)` or `Up (maintenance)` while keeping exit code `0`.
- Prometheus metrics: `hermex_cluster_pods_draining`, `hermex_cluster_pods_maintenance`, and `hermex_cluster_pod_drains_total{outcome}`.
- Alert metric: `pod_maintenance_active` (sum of enabled pods in `draining` or `maintenance`).
- Webhook events: `cluster.pod.drain_started`, `cluster.pod.maintenance_entered`, `cluster.pod.drain_failed`, `cluster.pod.resumed`.

## Admin API, CLI, and MCP

### REST API (`requireSystem`)

- `GET /admin/cluster/nodes/{id}/drain`: Returns server state, live queue counts (`relay_pending`, `relay_deferred`, `undo_send`, `migrations`, `admin_tasks`, `dag_active`), active DAG copies, and recent runs.
- `POST /admin/cluster/nodes/{id}/drain`: Executes the drain workflow (`reason`, `timeout_seconds`, `evacuate_mailboxes`, `ignore_deferred_mail`, `force`). Returns `409 Conflict` on timeout unless `force` is enabled.
- `POST /admin/cluster/nodes/{id}/resume`: Restores `drain_state = active`, resets the node circuit breaker, and marks open drain runs `resumed`.
- `GET /admin/cluster/drains?node_id=<id>&limit=<n>`: Lists recent drain history rows.

### CLI

```bash
hermex-admin -config /etc/hermex/config.json cluster-drain status --node 1
hermex-admin -config /etc/hermex/config.json cluster-drain start --node 1 --reason "kernel patch" --timeout 300 --ignore-deferred
hermex-admin -config /etc/hermex/config.json cluster-drain history --node 1 --limit 20
hermex-admin -config /etc/hermex/config.json cluster-drain resume --node 1
```

Optional bare-metal updater flags:

```bash
/root/install.sh update --from /tmp/hermex-linux-amd64.tar.gz --drain --drain-timeout 300
```

### MCP Tools

- `get_pod_drain_status`
- `drain_pod`
- `resume_pod`
- `list_pod_drains`
