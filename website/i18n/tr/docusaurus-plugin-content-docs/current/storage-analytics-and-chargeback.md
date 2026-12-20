# Kurum Bazlı Depolama Analitiği, Kullanım Ölçümü ve Chargeback Raporları

Bu kılavuz, hermEX içinde tek sunuculu ve cluster kurulumlarında günlük posta kutusu depolama ve ek istatistiklerinin nasıl toplandığını, pasif hesapların nasıl tespit edildiğini, posta hacminin nasıl hesaplandığını ve kurum bazlı chargeback raporlarının nasıl üretildiğini açıklar.

## Veri Toplama ve Şema

`0134_storage_analytics_chargeback.sql` migration dosyası aşağıdaki tabloları ve sütunu ekler:

- `users.last_login_at`: başarılı kimlik doğrulamalarında (`Authenticate`, app password ve OAuth2/XOAUTH2) 15 dakika throttle ile güncellenir.
- `storage_usage_snapshots`: UTC snapshot tarihine göre posta kutusu başına `used_bytes`, `quota_bytes`, `message_count`, `attachment_bytes`, `attachment_count`, `last_message_at`, `last_login_at` ve `account_kind` (`user`, `shared`, `room`, `equipment`) değerlerini saklar.
- `storage_attachment_stats`: dosya türü ve MIME türü bazında günlük ek boyutlarını ve adetlerini tutar.
- `chargeback_rate_plans`: global varsayılan fiyatlandırmayı (`org_id = 0`) ve kurum bazlı özel tarifeleri saklar.
- `storage_analytics_settings`: günlük snapshot saatini (`snapshot_hour_utc`), varsayılan pasiflik eşiğini (`inactive_days_default`) ve saklama süresini (`retention_days`) saklar.

`cmd/admin` içindeki zamanlayıcı her 10 dakikada bir kontrol yapar ve `directory.LockStorageAnalytics` kilidi altında günde bir UTC snapshot çalıştırır. Uzak pod üzerindeki posta kutuları imzalı ve salt okunur `storage_analytics` pod-bridge RPC çağrısı ile okunur.

## Raporlama ve Chargeback Kuralları

- **Büyüme trendi**: günlük kullanılan bayt, kota, posta kutusu sayısı, net değişim, günlük artış, yüzde büyüme ve doluluğa tahmini gün sayısını hesaplar.
- **En büyük ek türleri**: son snapshot tarihindeki ek istatistiklerini toplam bayta göre azalan sırada listeler.
- **Aktif olmayan posta kutuları**: `last_login_at`, `webmail_sessions.created_at`, `oauth_grants.last_used_at` ve `last_message_at` değerlerinin en güncelini `inactive_days` (varsayılan `90`) eşiği ile karşılaştırır ve `account_kind` filtresi sunar.
- **Posta hacmi**: seçilen gün aralığındaki `message_traces` kayıtlarından kurum bazlı gönderim ve alım sayı/bayt toplamlarını üretir.
- **Chargeback ve CSV güvenliği**: kurum için özel tarife yoksa `org_id = 0` global tarife kullanılır. Oda ve ekipman kutuları `resource_mailboxes` altında ayrı raporlanır. CSV çıktısında formül enjeksiyonunu önlemek için `=`, `+`, `-`, `@`, `\t`, `\r` ile başlayan hücreler tek tırnak ile etkisizleştirilir.

## Yönetim Paneli, REST API, CLI ve MCP

- **Admin UI**: `/admin/ui/storage-analytics` sayfası üzerinden raporlar görüntülenir, CSV dışa aktarılır, snapshot tetiklenir ve tarife/ayar yönetimi yapılır.
- **REST API**: `/admin/storage-analytics/overview`, `/admin/storage-analytics/chargeback`, `/admin/storage-analytics/snapshot`, `/admin/storage-analytics/rates`, `/admin/storage-analytics/rates/{orgID}` ve `/admin/storage-analytics/settings`.
- **CLI**: `storage-analytics-overview`, `storage-analytics-chargeback`, `run-storage-snapshot`, `list-chargeback-rates`, `set-chargeback-rate`, `delete-chargeback-rate`, `show-storage-analytics-settings`, `set-storage-analytics-settings`.
- **MCP**: `storage_analytics_overview`, `storage_analytics_chargeback`, `run_storage_snapshot`, `list_chargeback_rates`, `set_chargeback_rate`, `delete_chargeback_rate`, `show_storage_analytics_settings`, `set_storage_analytics_settings`.
