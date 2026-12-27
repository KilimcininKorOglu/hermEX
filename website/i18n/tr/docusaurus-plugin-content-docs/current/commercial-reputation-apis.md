---
title: Ticari DNSBL, URLBL ve İtibar API Anahtarları
---

# Ticari DNSBL, URLBL ve İtibar API Anahtarları

hermEX, hem gelen SMTP anti-spam puanlamasında (`internal/antispam`) hem de giden IP itibar izlemesinde (`internal/dnsblmon`) sorgu anahtarı gerektiren ticari beslemeleri destekler:

- **Spamhaus DQS** (`zen.dq.spamhaus.net`, `dbl.dq.spamhaus.net`, `zrd.dq.spamhaus.net` veya `{key}` içeren özel zone kayıtları)
- **AbuseIPDB v2** (`GET https://api.abuseipdb.com/api/v2/check`)
- **VirusTotal v3** (salt-okunur `GET /api/v3/urls/{id}` ve `GET /api/v3/files/{sha256}`)

## Depolama Güvenliği ve Maskeleme

- Tüm ticari anahtarlar MariaDB içinde (`antispam_settings` ve `dnsbl_providers`), `config.json` dosyasındaki `key_secret` kullanılarak AES-256-GCM ile şifreli (`enc:v1:...`) saklanır; her sütun ayrı domain bağlamına bağlıdır.
- Admin API JSON yanıtları, HTML formları, CLI çıktısı, MCP yanıtları ve GitOps çıktıları hiçbir zaman düz metin anahtar döndürmez. Yalnızca `has_spamhaus_dqs_key`, `has_abuseipdb_api_key`, `has_virustotal_api_key` ve `has_query_key` alanları paylaşılır.
- Güncelleme sırasında parola alanını boş bırakmak kayıtlı anahtarı korur; silmek için açıkça `clear_*` seçeneği gönderilmelidir.
- GitOps bildirim dosyaları (`export` / `apply`) yalnızca gizli olmayan ağırlık ve eşik değerlerini taşır; mevcut şifreli anahtarları korur.
- Spamhaus DQS anahtarları yalnızca DNS sorgusuna eklenir. `Verdict`, `ProviderHealth`, `DNSBLZoneHit`, tarama JSON çıktıları, alarmlar ve loglarda her zaman temel zone adı kullanılır ve anahtar metni maskelenir.

## Çalışma Davranışı ve Güvenlik

- **Spamhaus DQS:** Anti-spam ayarlarındaki `spamhaus_dqs_key` alanı `*.dq.spamhaus.net` DNSBL/URIBL zone kayıtlarına otomatik uygulanır ve kendi anahtarı olmayan `dnsblmon` sağlayıcıları tarafından devralınır. Sağlayıcı bazlı `query_key` varsa önceliklidir.
- **AbuseIPDB v2:** Yalnızca genel (public) IP adreslerini kısa timeout, SSRF korumalı HTTP istemcisi (`ssrfguard.Client(false)`, yönlendirme kapalı) ve sınırlı TTL cache (temiz 60 dk, listeli 30 dk) ile sorgular. `antispam` içinde `>= abuseipdb_min_score` (varsayılan `75`) olduğunda `abuseipdb_hit` ekler; `dnsblmon` içinde `api.abuseipdb.com` eşleşmesi kaydeder.
- **VirusTotal v3:** Yalnızca salt-okunur `GET` sorgusu yapar. Özel ileti gövdeleri, URL adresleri veya ek dosyalar asla VirusTotal'a yüklenmez (`POST`). İleti başına en fazla 5 benzersiz `http(s)` URL ve en fazla 5 ek dosya SHA-256 özeti (ek başına 25 MiB sınırı) kontrol edilir. Zararlı motor sayısı `>= virustotal_min_malicious` (varsayılan `2`) ise `virustotal_hit` eklenir.
- Tüm ticari sorgular timeout, HTTP `429` veya servis hatasında fail-open çalışarak posta akışını kesmez.

## Yapılandırma Yüzeyleri

- **Admin Panel:**
  - `Anti-spam -> Scoring`: `AbuseIPDB`/`VirusTotal` ağırlıkları, eşik değerleri ve şifreli anahtarlar (`clear_*` kutuları dahil).
  - `DNSBL Reputation`: sağlayıcı eklerken isteğe bağlı `query_key`, satır üzerindeki anahtar güncelleme/silme formu ve `Anahtar kayıtlı` rozeti.
- **REST API:**
  - `POST /admin/dnsbl/providers` ve `PUT /admin/dnsbl/providers/{id}` yalnızca yazılabilir `query_key` ve `clear_query_key` alanlarını kabul eder; yanıtlarda yalnızca `has_query_key` döner.
- **CLI (`hermex-admin`):**
  - `set-antispam`: `--spamhaus-dqs-key=`, `--clear-spamhaus-dqs-key`, `--abuseipdb-key=`, `--clear-abuseipdb-key`, `--abuseipdb-hit=`, `--abuseipdb-min-score=`, `--virustotal-key=`, `--clear-virustotal-key`, `--virustotal-hit=`, `--virustotal-min-malicious=`.
  - `show-antispam` yalnızca `set`/`unset` durumunu yazdırır.
  - `create-dnsbl-provider` ve `update-dnsbl-provider`: `--query-key=` (güncellemede `--clear-query-key`).
- **MCP:**
  - `show_antispam` / `set_antispam` ve `create_dnsbl_provider` / `update_dnsbl_provider` aynı yazılabilir-only anahtar modelini ve bilinmeyen alan reddini uygular.
- **Mail Flow Simulator:**
  - Aynı `AntispamSettings` anahtar, ağırlık ve eşiklerini dinamik olarak değerlendirir.
