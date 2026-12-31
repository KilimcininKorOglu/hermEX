---
title: Süreç İçi Hot-Reload (SIGHUP), Ayar Epoch'u ve Read-Replica Yönlendirmesi
sidebar_label: Hot-Reload ve Read-Replica
---

# Süreç İçi Hot-Reload (`SIGHUP`), Ayar Epoch'u ve Read-Replica Yönlendirmesi

15 hermEX daemon'ının tamamı `SIGHUP` ile kesintisiz `config.json` yenilemeyi, monotonik MariaDB `settings_epoch` sayacıyla çoklu pod senkronizasyonunu ve ağır rapor sorguları için isteğe bağlı MariaDB read-replica yönlendirmesini destekler.

## Güvenli Yenilenebilir `config.json` Alanları

`SIGHUP` sinyali (`systemctl reload hermex-<daemon>.service` veya `kill -HUP <pid>`) gönderildiğinde `config.json` yeniden okunur ve yalnızca güvenli alanlar uygulanır:

- `log_level`: Üretilen en düşük log seviyesi (`debug`, `info`, `warn`, `error`; varsayılan `info`). Çalışan `logging.Logger` üzerine atomik olarak uygulanır.
- `tls_cert` ve `tls_key`: `tlscert.Provider` içindeki fallback sertifika çifti (ikisi birlikte dolu veya birlikte boş olmalıdır). Okuma/ayrıştırma hatasında önceki sertifika korunur.
- `read_replica_dsn`: Salt-okunur rapor ve arama havuzu için isteğe bağlı MariaDB DSN. Boş değer okumaları `database_dsn` üzerine döndürür; bağlantı/ping hatasında önceki havuz korunur.

Diğer tüm alanlardaki (`database_dsn`, `log_database_dsn`, `relay_database_dsn`, dinleme adresleri, secret değerleri, `data_dir`, `node_id`) değişiklikler belleğe uygulanmaz. Daemon eski değerleri korur, değişen alan adlarını (secret değerleri olmadan) `/healthz` içindeki `restart_required` alanında raporlar ve `config.reload.restart_required` uyarısı yazar.

## MariaDB Read-Replica Yönlendirmesi

`read_replica_dsn` tanımlandığında `SQLDirectory` ve `logging.Reader` içindeki ağır rapor sorguları replica havuzuna gider:

- Audit kayıt araması (`ListAuditEvents`, `GetAuditEvent`)
- Message Trace araması ve detayı (`ListMessageTraces`, `GetMessageTrace`)
- Depolama analitiği ve posta hacmi raporları (`ListStorageUsageSnapshots`, `ListStorageAttachmentStats`, `ListStorageUserActivity`, `ListDomainMailVolume`)
- eDiscovery dava, custodian, arama, dışa aktarım ve aranabilir posta kutusu listeleri
- Oturum açma geçmişi listeleri (`ListLoginHistory`)
- Merkezi log görüntüleyici sorguları (`log_database_dsn` boşsa `system_logs`)

Kimlik doğrulama, RBAC, kilitler, yazma işlemleri, `VerifyAuditChain` bütünlük doğrulaması ve `settings_epoch` kontrolü her zaman birincil `database_dsn` üzerinde çalışır. Replica sorgusu hata verirse okuyucu otomatik olarak birincil DB'ye döner ve `fallbacks` sayacını artırır. Durum çıktılarında parola veya ham DSN asla gösterilmez.

## Çoklu Pod Ayar Epoch Senkronizasyonu

MariaDB `settings_epoch` tablosu (`0199_settings_epoch.sql` migrasyonu) tek satırlık monotonik bir sayaç tutar. Tüm daemon'lar bu satırı 5 saniyede bir kontrol eder. Epoch arttığında:

- Bağlantı sınırları (`connlimit`), HTTP hız sınırları (`httplimit`) ve hatalı giriş kilit ayarları (`authlimit`) anında yenilenir.
- Kayıtlı TLS sertifikaları ve PQC ayarları `tlscert.Provider.Refresh` ile yenilenir.
- Küme HA yönlendirme ayarları `cluster.Router.RefreshHASettings` ile yenilenir.
- Kayıtlı protokol boyutu ve politika ayarları yenilenir.

Her daemon `/healthz` yanıtında `reload` özeti (`epoch`, `log_level`, `read_replica_enabled`, `last_reload_at`, `last_reason`, `restart_required`, `last_error`) döndürür.

## Yönetim Yüzeyleri (UI, REST, CLI, MCP)

- **Yönetim Paneli**: **Canlı durum** (`/admin/ui/status`) sayfasında küme epoch'u, daemon bazlı uygulanan epoch, read-replica sayaçları ve **Config yenile ve epoch artır** / **Yalnız epoch artır** düğmelerini içeren **Hot-Reload ve Ayar Epoch'u** kartı yer alır (CSRF korumalı, tam `SystemAdmin`).
- **REST API** (`GET` için `SystemAdminRO`, `POST` için tam `SystemAdmin`):
  - `GET /admin/config/epoch`
  - `POST /admin/config/epoch/bump`
  - `POST /admin/config/reload` (isteğe bağlı `{"node_id": N, "no_bump": bool, "reason": "..."}`)
  - `GET /admin/config/read-replica`
- **CLI** (`hermex-admin -config /etc/hermex/config.json`):
  - `show-config-epoch`
  - `bump-config-epoch [--reason=R]`
  - `reload-config [--node=N] [--local] [--no-bump] [--reason=R]`
  - `show-read-replica`
- **MCP**: `show_config_epoch`, `bump_config_epoch`, `reload_config`, `show_read_replica`.
- **Pod Bridge**: `POST /_internal/cluster/pod/admin/reload` (HMAC ve tek kullanımlık nonce doğrulamalı) hedef pod'daki `hermex-admin` daemon'ının `config.json` dosyasını yeniler. Bare-metal sunucularda diğer daemon'lara `config.json` için `SIGHUP` göndermek üzere `systemctl reload 'hermex-*.service'` komutunu çalıştırın (her systemd biriminde `ExecReload=/bin/kill -HUP $MAINPID` tanımlıdır).
