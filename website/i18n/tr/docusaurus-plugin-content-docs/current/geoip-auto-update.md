---
id: geoip-auto-update
title: Otomatik GeoIP MMDB Güncelleme
sidebar_label: GeoIP Güncelleme
sidebar_position: 45
description: Her podda MaxMind GeoLite2/GeoIP2 veya özel URL üzerinden zorunlu SHA-256 doğrulama, şifreli lisans anahtarı saklama, SSRF koruması ve atomik yeniden yükleme ile GeoIP veritabanını güncelleyin.
keywords: [hermEX GeoIP, MMDB, MaxMind, GeoLite2, SHA-256, SSRF, güvenlik merkezi]
---

# Otomatik GeoIP MMDB Güncelleme

hermEX mevcut çevrimdışı MaxMind `.mmdb` okuyucusunu (`internal/geoip/mmdb.go`) korur ve `hermex-admin serve` içine isteğe bağlı, pod bazlı çalışan bir güncelleme işçisi ekler. Varsayılan olarak `enabled: false` geldiği için sistem yöneticisi kaynak tanımlayana kadar dışarıya hiçbir HTTP isteği gönderilmez.

## Kaynak Modları ve Güvenlik Kontrolleri

- **MaxMind modu (`source_mode: "maxmind"`):** `GeoLite2-City`, `GeoLite2-Country`, `GeoIP2-City`, `GeoIP2-Country` ve `GeoLite2-ASN` sürümlerini destekler. `download?suffix=tar.gz.sha256` ve `download?suffix=tar.gz` adresleri HTTP Basic Auth (`account_id:license_key`) ile indirilir. Lisans anahtarı veritabanında `key_secret` ile (AES-GCM, `geoip-license-key` bağlamı) şifrelenir ve API, UI, CLI durum veya MCP yanıtlarında asla açık döndürülmez.
- **Özel URL modu (`source_mode: "custom_url"`):** Doğrudan `.mmdb` veya `.tar.gz` URL'si kabul eder. Fail-closed kuralı gereği kayıt ve indirme için `checksum_url` veya 64 karakterli sabit `expected_sha256` alanlarından en az biri zorunludur.
- **SSRF koruması ve yönlendirmeler:** Tüm indirmeler `ssrfguard.ValidateURL` ve `ssrfguard.GuardedDial` üzerinden yapılır. Varsayılan `allow_internal_url: false` ayarı yalnız HTTPS ve genel IP adreslerine izin verir; iç ağ aynaları için yönetici bu ayarı açıkça etkinleştirebilir. Yönlendirmeler (en fazla 5 adım, MaxMind CDN için) her adımda yeniden doğrulanır ve host değiştiğinde `Authorization` header'ı silinir.
- **Doğrulama ve atomik yeniden yükleme:** İndirme boyutu en fazla 256 MiB ile sınırlandırılır, SHA-256 sabit zamanlı karşılaştırma ile doğrulanır, arşiv güvenle açılır, `geoip.ValidateMMDB` çalıştırılır, dosya geçici dosya + `fsync` + `rename` ile atomik yazılır ve `geoip.Reload` ile bellek içi önbellek yenilenir. Diğer daemon'lar yeni dosyayı bir sonraki sorguda otomatik yükler.

## Çok Podlu Çalışma

Çok podlu kurulumlarda her podun `hermex-admin serve` işçisi 15 dakikada bir kendi yerel hedef yolunu (Güvenlik Merkezi'ndeki `geoip_mmdb_path` veya boşsa `<data_dir>/geoip/<edition>.mmdb`) kontrol eder ve `interval_hours` dolduğunda veya dosya eksikse günceller. Pod bazlı durum kayıtları (`last_attempt_at`, `last_success_at`, `last_sha256`, `last_size_bytes`, `last_error`) `geoip_update_status` tablosunda tutulur.

## Admin Panel, CLI ve MCP Paritesi

Otomatik güncellemeleri **Admin Panel -> Güvenlik Merkezi -> Otomatik GeoIP MMDB Güncelleme** bölümünden yönetin.

| Yüzey    | Komut / Endpoint                              | Amaç                                               |
|----------|-----------------------------------------------|----------------------------------------------------|
| Admin UI | `POST /admin/ui/security-center/geoip`        | Güncelleyici ayarlarını kaydet (sistem yöneticisi) |
| Admin UI | `POST /admin/ui/security-center/geoip/update` | Anlık indirme ve yeniden yükleme başlat            |
| REST API | `GET /admin/security-center/geoip`            | Maskelenmiş ayarları ve pod durumlarını oku        |
| REST API | `PUT /admin/security-center/geoip`            | Ayarları güncelle (boş anahtar mevcudu korur)      |
| REST API | `POST /admin/security-center/geoip/update`    | Bu podda anlık güncelleme çalıştır                 |
| CLI      | `hermex-admin show-geoip-update`              | Maskelenmiş ayarları ve pod durumlarını yazdır     |
| CLI      | `hermex-admin set-geoip-update [flag'ler]`    | GeoIP güncelleyici ayarlarını değiştir             |
| CLI      | `hermex-admin update-geoip-now`               | Yerel olarak indir, doğrula ve yeniden yükle       |
| MCP      | `show_geoip_update` / `set_geoip_update`      | Güncelleyici ayarlarını oku veya değiştir          |
| MCP      | `run_geoip_update`                            | Anlık yerel güncelleme başlat                      |
