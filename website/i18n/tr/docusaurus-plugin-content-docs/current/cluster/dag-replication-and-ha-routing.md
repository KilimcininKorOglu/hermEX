---
id: dag-replication-and-ha-routing
title: Sağlık Farkında Yönlendirme, Kalıcı Undo Send ve DAG Replikasyonu
sidebar_label: DAG Replikasyonu ve HA Yönlendirme
sidebar_position: 5
description: hermEX çoklu pod kümelerinde aktif inter-pod health probe, circuit-breaker, ağırlıklı otomatik pod dengeleme, MariaDB destekli Undo Send ve uygulama seviyesi DAG store replikasyonunu yapılandırın.
keywords: [DAG replikasyonu, circuit-breaker, sağlık farkında yönlendirme, pod dengeleme, kalıcı Undo Send, hermEX yüksek erişilebilirlik]
---

# Sağlık Farkında Yönlendirme, Kalıcı Undo Send ve Uygulama Seviyesi DAG Replikasyonu

Çoklu pod mimarisindeki **hermEX** kümeleri; DRBD veya paylaşımlı blok depolama gerektirmeden posta kutusu erişimini, zamanlanmış webmail gönderilerini ve store dayanıklılığını korumak için üç yüksek erişilebilirlik bileşenini birlikte çalıştırır.

---

## 1. Sağlık Farkında Küme Yönlendirmesi ve Circuit-Breaker

Her edge ve backend daemon, eş pod'ları hem imzalı aktif HTTP health probe (`internal_pod_secret` ile imzalı `POST /_internal/cluster/pod/health-probe`) hem de canlı trafik geri bildirimi (HTTP 502/503, SMTP dial/4xx hataları, IMAP/POP3/ManageSieve bağlantı hataları) ile izler.

### Circuit Durumları ve Protokol Fail-Fast Yanıtları

| Durum | Tetikleyici | Yönlendirme ve Failover Davranışı |
|---|---|---|
| `healthy` | Aktif probe ve yönlendirilen istekler başarılı | Normal birincil pod yönlendirmesi |
| `degraded` | Yüksek probe gecikmesi (`>= probe_timeout_ms * 0.7`) veya eşik altı geçici hata | Yönlendirme sürer; telemetry metriği işaretlenir (`hermex_cluster_node_circuit_state=1`) |
| `open` | Ardışık hata sayısı `failure_threshold` değerine ulaşır | `auto_failover_enabled` açıksa ve `max_failover_lag_seconds` içinde sağlıklı pasif DAG kopyası varsa otomatik olarak o pod'a geçer; aksi durumda bekletmeden fail-fast hata döner |
| `half_open` | `open` sonrası `recovery_cooldown_seconds` süresi dolar | Sınırlı iyileşme probe'u (`half_open_max_probes`) geçirirse devreyi yeniden `healthy` durumuna alır |

`open` durumundaki bir pod için geçerli bir failover kopyası yoksa istemciler askıda kalan TCP bağlantıları yerine standartlara uygun geçici hata yanıtları alır:

- **HTTP Gateway / EWS / ActiveSync / DAV / MAPI-HTTP / JMAP**: `503 Service Unavailable` ve `Retry-After` header
- **SMTP / MTA Yerel Teslimat**: `451 4.3.0 Backend pod temporarily unavailable`
- **IMAP**: `TAG NO [UNAVAILABLE] Backend mailbox pod temporarily unavailable`
- **POP3**: `-ERR [SYS/TEMP] Backend mailbox pod temporarily unavailable`
- **ManageSieve**: `NO "TRYLATER" "Backend pod temporarily unavailable"`

### Operatör Ayarları (`cluster_ha_settings`)

Tüm eşik değerleri MariaDB üzerinde tutulur ve daemon süreçleri tarafından yeniden başlatmaya gerek kalmadan canlı olarak yüklenir:

| Alan | Varsayılan | Aralık | Açıklama |
|---|---|---|---|
| `probe_interval_seconds` | `10` | `2..300` | Aktif pod health probe sıklığı (saniye) |
| `probe_timeout_ms` | `2500` | `200..30000` | Pod başına aktif probe timeout süresi (ms) |
| `failure_threshold` | `3` | `1..20` | Devreyi `open` yapmak için gereken ardışık hata sayısı |
| `recovery_cooldown_seconds` | `30` | `5..3600` | `half_open` geçişi öncesi `open` bekleme süresi (saniye) |
| `half_open_max_probes` | `2` | `1..10` | Tekrar `healthy` olmak için gereken başarılı probe sayısı |
| `auto_failover_enabled` | `false` | boolean | Aktif pod `open` olduğunda otomatik DAG failover çalıştır |
| `max_failover_lag_seconds` | `60` | `0..86400` | Otomatik veya zorunlu olmayan failover için izin verilen en yüksek kopya gecikmesi |
| `auto_rebalance_enabled` | `false` | boolean | Dengesizlik eşiği aşıldığında otomatik `pod_move` işleri kuyruğa al |
| `rebalance_threshold_pct` | `20` | `5..100` | Yeniden dengeleme tetikleyecek ağırlıklı dengesizlik yüzdesi |
| `rebalance_cooldown_seconds` | `3600` | `60..604800` | İki otomatik dengeleme dalgası arasındaki bekleme süresi |
| `rebalance_max_concurrent` | `2` | `1..10` | Tek partide kuyruğa alınacak en fazla `pod_move` sayısı |

---

## 2. Ağırlıklı Pod Dengeleme (Weighted Pod Rebalancing)

Kümeye yeni bir pod eklediğinizde veya **Küme sunucuları** ekranında sunucu `weight` değerlerini değiştirdiğinizde mevcut posta kutuları otomatik olarak taşınmaz. **Ağırlıklı Pod Dengeleme** mekanizması:

1. Etkin ve `open` olmayan pod'lar için hedef dağılımı ağırlığa oranlar (`node_weight / total_weight`).
2. Dengesizliği `rebalance_threshold_pct` altına indirecek en az sayıdaki `pod_move` taşıma planını deterministik olarak hesaplar.
3. Taşımaları merkezi `LockClusterRebalance` kilidi altında arka plan `pod_move` işi olarak yürütür.

Operatörler **Küme sunucuları -> Ağırlıklı Pod Dengeleme** panelinden, `GET /admin/cluster/rebalance/plan` endpoint'inden, `hermex-admin cluster-ha rebalance-plan` CLI komutundan veya `plan_cluster_rebalance` MCP aracından dry-run planını inceleyebilir.

---

## 3. Kalıcı MariaDB Destekli Undo Send

Yalnızca süreç içi bellekte tutulan Undo Send kuyrukları, 5 ile 30 saniyelik geri alma penceresi içinde pod yeniden başlatılırsa veya çökerse kaybolabilir. MariaDB dizini etkin olduğunda **hermEX** bekleyen iletileri küme düzeyinde kalıcı hale getirir:

- **Şifreli Saklama**: Bekleyen RFC 5322 ham iletisi ve taslak baytları `key_secret` ile AES-GCM şifrelenerek `undo_send_queue` tablosuna yazılır.
- **Pod Bağımsız Dağıtım**: Çalışan tüm `hermex-webmail` pod'ları her 250 ms'de bir `SELECT ... FOR UPDATE SKIP LOCKED` sorgusuyla teslimat zamanı gelen kayıtları güvenli biçimde paylaşarak gönderir.
- **Bekleyen Liste ve Anında Gönderim**:
  - `GET /api/v1/mail/undo-send/pending` kullanıcının aktif geciktirilmiş iletilerini kalan saniye bilgisiyle döndürür.
  - `POST /api/v1/mail/undo-send` pencere dolmadan önce herhangi bir pod üzerinden gönderimi iptal edip taslağı geri yükler.
  - `POST /api/v1/mail/undo-send/send-now` bekleme süresini atlayarak iletiyi anında teslim eder.

---

## 4. Uygulama Seviyesi DAG Mail Store Replikasyonu

Blok seviyesi replikasyon yerine **hermEX**, Exchange Database Availability Group (DAG) modeline benzer biçimde doğrudan store seviyesinde artımlı eşitleme uygular:

### Kapsam ve Store Türleri

`dag_replication_policies` tablosundaki kurallar `global` veya belirli bir `domain` (`scope_type`) için şu üç store türünü ayrı ayrı kapsayabilir:

- **Primary Posta Kutuları** (`user:<email>`)
- **Online Archive Store'ları** (`archive:<email>`)
- **Domain Public Folder Store'ları** (`public:<domain>`)

### Artımlı Veri Aktarımı (`cid/` Delta ve SQLite Snapshot)

Her replike edilen store için tek bir pod artan `generation` dönemiyle **Active Manager** (`role = active`) rolünü taşır; diğer hedef pod'larda `passive` kopyalar tutulur:

1. **Artımlı İçerik Aktarımı**: Aktif pod eksik `cid/` hash listesini (`MissingCIDs`) hesaplar ve yalnızca yeni eklenen MIME nesnelerini imzalı `podbridge` RPC kanalı üzerinden pasif pod'a aktarır.
2. **Tutarlı SQLite Snapshot**: `objects.sqlite3` ve `imapindex.sqlite3` dosyaları `VACUUM INTO` ile tutarlı biçimde hazırlanır, staging dizininde doğrulanır ve güncellenmiş replikasyon watermark değeriyle (`LastSyncedCN`) pasif store'a atomik olarak uygulanır.
3. **Kopya Sağlık Durumları**: `healthy`, `seeding`, `syncing`, `lagging`, `failed` ve `fenced`.

### Switchover, Failover ve Split-Brain Fencing

- **Switchover** (Planlı, Sıfır Veri Kaybı): Taşıma kilidi alır, açık webmail oturumlarını kapatır, son artımlı sync çalıştırır, MariaDB içinde `generation` sayacını atomik olarak artırır ve hedef pasif kopyayı aktif yapar.
- **Failover** (Manuel veya Otomatik): `force=true` verilmediği sürece `lag_seconds <= max_failover_lag_seconds` şartını kontrol eder, en güncel sağlıklı pasif kopyayı yükseltir ve erişilebilen eski aktif pod'a **DAG Fence** komutu (`CopyStatus = fenced`) göndererek split-brain yazımlarını önler.
- **Reseed**: `fenced` veya `failed` durumundaki bir kopyayı tam SQLite snapshot ve eksik `cid/` aktarımıyla sıfırdan eşitleyerek yeniden sağlıklı pasif hizmete döndürür.

---

## 5. Yönetim Yüzeyleri: Admin Panel, REST API, CLI, MCP ve Prometheus

| Yüzey | Endpoint / Komut / Araç |
|---|---|
| **Admin Panel** | **Küme sunucuları** (`/admin/ui/servers`) -> HA ayarları, canlı circuit durumları, Probe/Circuit sıfırlama, Dengeleme planı/çalıştırma, DAG politikaları, kopyalar ve failover olayları |
| **REST API** | `/admin/cluster/ha-settings`, `/admin/cluster/health`, `/admin/cluster/health/probe`, `/admin/cluster/nodes/{id}/reset-circuit`, `/admin/cluster/rebalance/plan`, `/admin/cluster/rebalance/execute`, `/admin/dag/policies`, `/admin/dag/copies`, `/admin/dag/copies/{sync,switchover,failover,reseed}`, `/admin/dag/events` |
| **CLI (`hermex-admin`)** | `cluster-ha {show,set,health,reset-circuit,rebalance-plan,rebalance-execute}`, `dag {policies,policy-set,policy-delete,copies,sync,switchover,failover,reseed,events}` |
| **MCP Tools** | `show_cluster_ha_settings`, `set_cluster_ha_settings`, `list_cluster_health`, `probe_cluster_health`, `reset_node_circuit`, `plan_cluster_rebalance`, `execute_cluster_rebalance`, `list_dag_policies`, `set_dag_policy`, `delete_dag_policy`, `list_dag_copies`, `sync_dag_copy`, `switchover_dag_copy`, `failover_dag_copy`, `reseed_dag_copy`, `list_dag_events` |
| **Prometheus Metrics** (`/admin/metrics`) | `hermex_cluster_node_circuit_state`, `hermex_cluster_node_probe_latency_ms`, `hermex_dag_copies_total`, `hermex_dag_max_lag_seconds`, `hermex_undo_send_pending` |

### Hızlı CLI Örnekleri

```bash
# Anlık inter-pod health probe çalıştırıp devre durumlarını listele
hermex-admin -config /etc/hermex/config.json cluster-ha health --probe

# Otomatik DAG failover (en fazla 30 sn gecikme) ve dengeleme eşiğini ayarla
hermex-admin -config /etc/hermex/config.json cluster-ha set \
  --auto-failover=true --max-failover-lag=30 --rebalance-threshold=20

# Pod 0 ve Pod 1 arasında genel 2 kopyalı DAG politikası oluştur
hermex-admin -config /etc/hermex/config.json dag policy-set \
  --name default-dag --scope global --target-nodes 0,1 --copies 2 --interval 30

# Bir posta kutusu için planlı sıfır veri kayıplı switchover başlat
hermex-admin -config /etc/hermex/config.json dag switchover \
  --store user:alice@example.com --target-node 1
```
