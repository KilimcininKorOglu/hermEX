# Shadow Redundancy ve Safety Net

hermEX, hem yerel posta kutusu teslimatlarının hem de giden SMTP aktarımlarının teslimat sonrası kurtarma kopyalarını paylaşılan relay veritabanında (`relay_safety_net` MariaDB tablosu ve SQLite spool üzerinde `safety_net`) saklar. Depo tek bir posta kutusu diskinden bağımsız olduğu için ani pod veya disk kaybında hayatta kalan düğümden `Safety Net Replay` çalıştırılabilir.

## Çalışma Prensibi

1. **Yakalama (fail-open):**
   - Yerel teslimat tamamlandığında (`mta.fileDeliveryWithMeta`), `CaptureLocalSafetyNet` iletiyi `kind="local"` ve kaynak düğüm ID'siyle kaydeder.
   - Giden SMTP aktarımı onaylandığında (`relay.Worker`), `CaptureRelaySafetyNet` iletiyi `kind="relay"`, `target_host` ve `source_queue_id` bilgisiyle kaydeder (boş göndericili DSN/raporlar dahil).
   - Her kayıt SHA-256 bütünlük özeti ve `expires_at` süresi taşır. Yakalama hataları `safety_net.capture_failed` olarak loglanır ve asıl teslimatı durdurmaz.
2. **Saklama ve Otomatik Temizlik:**
   - Varsayılan politika (`relay_settings`, restart gerektirmeden dakikada bir okunur):
     - `safety_net_enabled`: `true`
     - `safety_net_retention_hours`: `48` (`1..168`)
     - `safety_net_max_message_mb`: `25` (`1..100`)
     - `safety_net_max_storage_mb`: `2048` (`64..1048576`)
   - Toplam kota aşılacaksa önce süresi dolan kayıtlar silinir, ardından en eski kayıtlar budanır.
   - `cmd/mta`, `LockSafetyNetPurge` advisory lock altında her 15 dakikada süresi dolan kayıtları temizler.
3. **Replay (`auto` / `local` / `relay`):**
   - Yeniden oynatma veya `.eml` indirme öncesinde SHA-256 özeti doğrulanır. Bozuk kayıtlar `409 Conflict` / `corrupt` sayacıyla reddedilir.
   - Yerel replay `skipSafetyNet=true` ile çalışarak döngüsel yakalamayı önler. `skip_existing=true` (varsayılan) açıkken aynı `Message-ID` alıcının Gelen Kutusu'nda varsa ileti atlanır.
   - Relay replay doğrulanmış iletiyi yeniden giden kuyruğa ekler.
   - Tüm replay, silme ve temizlik işlemleri denetim kaydına yazılır.

## Yetki Denetimi

- **Listeleme / İstatistik / İnceleme:** `SystemAdmin` veya `QueueOperator` (liste yanıtlarında ham ileti gövdesi dönmez).
- **Replay:** `SystemAdmin` veya `QueueOperator`.
- **`.eml` İndirme / Tekli Silme / Purge:** Yalnızca `SystemAdmin` (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).

## DAG Gecikme Uyarısı

Herhangi bir pasif DAG kopyasında `lag_seconds` değeri `safety_net_retention_hours * 3600` sınırını aşarsa Safety Net sayfasında operatör uyarı banner'ı gösterilir.

## Yönetim Paneli, REST, CLI ve MCP

- **Yönetim Paneli:** **Posta akışı -> Güvenlik Ağı** (`/admin/ui/safety-net`) ve relay ayarları panelindeki saklama alanları.
- **REST API:** `GET /admin/safety-net`, `GET /admin/safety-net/stats`, `GET /admin/safety-net/{id}`, `GET /admin/safety-net/{id}/download`, `POST /admin/safety-net/replay`, `DELETE /admin/safety-net/{id}`, `POST /admin/safety-net/purge`.
- **CLI:** `list-safety-net`, `safety-net-stats`, `show-safety-net`, `replay-safety-net`, `delete-safety-net`, `purge-safety-net`.
- **MCP:** `list_safety_net`, `safety_net_stats`, `show_safety_net`, `replay_safety_net`, `delete_safety_net`, `purge_safety_net` ve `set_relay_settings` içindeki `safety_net_*` alanları.
