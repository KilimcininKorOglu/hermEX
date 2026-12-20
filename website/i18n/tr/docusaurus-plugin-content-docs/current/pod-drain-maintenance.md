# Bakım Modu ve Kontrollü Pod Tahliyesi (Graceful Pod Drain)

hermEX, bir küme pod'unu güncelleme veya bakım öncesinde trafiği keskin biçimde düşürmeden ve yanlış `daemon_down` alarmı üretmeden bakım moduna almak için tek komutlu drain akışı sunar.

## Yaşam Döngüsü Durumları

`servers` tablosundaki her kayıt kalıcı bir `drain_state` alanı tutar:

- `active`: Yeni bağlantıları, pasif DAG kopya yerleşimini, dengelemeyi (rebalance) ve varsayılan gateway yönlendirmesini kabul eder.
- `draining`: `DefaultHomeserver()`, `Router.DefaultServer()`, rebalance ve yeni pasif DAG hedef seçiminden çıkarılır. Yük dengeleyici için `/readyz` HTTP `503` döner; `/healthz` ise `"drain_state": "draining"` ile `200 OK` kalır.
- `maintenance`: Aktif DAG kopyaları diğer pod'a devredilip kuyruklar temizlendiğinde (veya `force` kullanıldığında) geçilir. Replikası olmayan yerel posta kutuları geçici protokol yanıtları döner (HTTP/Gateway `503` + `Retry-After: 30`, SMTP `421`/`451`, IMAP `NO [UNAVAILABLE]`, POP3 `-ERR [SYS/TEMP]`, ManageSieve `TRYLATER`). İmzalı iç `/_internal/cluster/` endpoint'leri final DAG eşitlemesi ve posta kutusu taşıması için açık kalır.

## Endpoint ve İzleme

- `GET /readyz`: Yalnızca tüm readiness kontrolleri geçip pod `active` olduğunda `200 OK` döner; `draining` veya `maintenance` durumunda HTTP `503` döner.
- `GET /healthz`: Daemon canlılığı için `200 OK` kalır ve `drain_state` alanını bildirir. `hermex-admin status` çıktısı çıkış kodu `0` ile `Up (draining)` veya `Up (maintenance)` gösterir.
- Prometheus metrics: `hermex_cluster_pods_draining`, `hermex_cluster_pods_maintenance`, `hermex_cluster_pod_drains_total{outcome}`.
- Alarm metriği: `pod_maintenance_active`.
- Webhook olayları: `cluster.pod.drain_started`, `cluster.pod.maintenance_entered`, `cluster.pod.drain_failed`, `cluster.pod.resumed`.

## Admin API, CLI ve MCP

### REST API (`requireSystem`)

- `GET /admin/cluster/nodes/{id}/drain`: Pod durumunu, kuyruk sayaçlarını (`relay_pending`, `relay_deferred`, `undo_send`, `migrations`, `admin_tasks`, `dag_active`), aktif DAG kopyalarını ve son drain koşularını döndürür.
- `POST /admin/cluster/nodes/{id}/drain`: Drain akışını başlatır (`reason`, `timeout_seconds`, `evacuate_mailboxes`, `ignore_deferred_mail`, `force`). Zaman aşımında `force` kapalıysa HTTP `409` döner.
- `POST /admin/cluster/nodes/{id}/resume`: Pod'u `active` durumuna döndürür, circuit breaker'ı sıfırlar ve açık drain kayıtlarını `resumed` işaretler.
- `GET /admin/cluster/drains?node_id=<id>&limit=<n>`: Drain geçmişini listeler.

### CLI

```bash
hermex-admin -config /etc/hermex/config.json cluster-drain status --node 1
hermex-admin -config /etc/hermex/config.json cluster-drain start --node 1 --reason "kernel patch" --timeout 300 --ignore-deferred
hermex-admin -config /etc/hermex/config.json cluster-drain history --node 1 --limit 20
hermex-admin -config /etc/hermex/config.json cluster-drain resume --node 1
```

Bare-metal güncelleyici isteğe bağlı bayrakları:

```bash
/root/install.sh update --from /tmp/hermex-linux-amd64.tar.gz --drain --drain-timeout 300
```

### MCP Araçları

- `get_pod_drain_status`
- `drain_pod`
- `resume_pod`
- `list_pod_drains`
