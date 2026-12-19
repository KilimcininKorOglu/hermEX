---
title: Yönetici Haftalık Güvenlik ve Teslimat Özet Raporu
sidebar_label: Yönetici Güvenlik Raporu
description: Kurum ve domain yöneticileri için otomatik haftalık HTML ve PDF güvenlik, DLP, kimlik doğrulama uyumu ve kota trend raporları.
---

# Yönetici Haftalık Güvenlik ve Teslimat Özet Raporu

hermEX; kurum ve domain yöneticilerine haftalık güvenlik ve teslimat özetlerini HTML, plain-text ve isteğe bağlı PDF 1.4 eki olarak otomatik gönderir. Politikalar Admin Panel, REST API, CLI (`hermex-admin`) ve MCP (`/admin/mcp`) üzerinden yönetilir.

## Rapor Bölümleri ve Uyum Puanı

Her rapor, seçili dönemi (varsayılan `7` gün, aralık `1..90`) bir önceki aynı uzunluktaki dönemle karşılaştırır:

1. **Tehdit Özeti**: Toplam mesaj, teslim edilen sayı ve teslimat oranı, bounce/hata, engellenen spam, antivirüs karantina, Anti-BEC, Zero-Hour Auto Purge (ZAP) temizleme, phishing bildirimleri ve önceki döneme göre değişim yüzdesi.
2. **En Çok Hedef Alınan Kullanıcılar**: Spam, Anti-BEC ve ZAP kayıtlarında en sık hedeflenen alıcı sıralaması.
3. **En Sık Tespit Edilen Zararlılar**: Kapsam ve dönem içindeki ClamAV imzaları.
4. **DLP Olay Dağılımı**: `block`, `quarantine`, `warn`, `allow` kırılımı ve en çok tetiklenen kurallar.
5. **Hibrit SPF / DKIM / DMARC / BIMI Uyum Puanı (`0..100`)**:
   - **DNS Duruşu (en fazla `60` puan)**: SPF `v=spf1` (`15`), etkin DKIM anahtarı ve çözümlenen TXT (`15`), DMARC politikası (`p=reject`: `20`, `p=quarantine`: `15`, `p=none`: `8`), BIMI `v=BIMI1` (`10`).
   - **Gözlenen Trafik (en fazla `40` puan)**: DMARC aggregate geçiş oranı (`25`) ve TLS-RPT oturum başarı oranı (`15`). Dönem içinde trafik raporu yoksa puan, DNS duruşu üzerinden `0..100` aralığına orantılı normalize edilir ve rapora açıklama notu eklenir.
   - Canlı DNS kontrolü politika bazında (`live_dns_checks`, domain başına `5` saniye zaman aşımı) açılıp kapatılabilir.
6. **Kota Kullanımı ve Trend**: Tek veya çoklu podlarda canlı depolama kullanımı, `%80` ve üzeri doluluktaki posta kutuları ve `executive_quota_snapshots` tablosunda tutulan günlük trend verileri (en fazla `56` gün).

## Zamanlama, Alıcılar ve Teslimat

- **Politikalar**: `global`, `org` veya `domain` kapsamında UTC `day_of_week` (`0=Pazar..6=Cumartesi`), `hour_utc`, `minute_utc`, dil (`en` veya `tr`), `lookback_days`, `include_pdf` ve `live_dns_checks` tanımlanır.
- **Otomatik Alıcı Çözümleme**: `auto_include_admins` açıkken kapsam yöneticileri otomatik eklenir (`global` için `SystemAdmin`/`ComplianceAdmin`, `org` için `OrgAdmin`, `domain` için `DomainAdmin`/`OrgAdmin`) ve `extra_recipients` (en fazla `50` adres) ile tekrarsız birleştirilir.
- **Teslimat Hattı**: `cmd/admin` içindeki arka plan zamanlayıcı `hermex_executive_brief` advisory lock ile tekil çalışır, her gün domain başına kota anlık görüntüsünü alır ve vadesi gelen politikaları `mta.DeliverAndRelay` ile gönderir.
- **Saf Go PDF 1.4**: PDF çıktısı harici araç veya CGO bağımlılığı olmadan üretilir; Türkçe karakterler (`Ğ`, `ğ`, `İ`, `ı`, `Ş`, `ş`, `Ç`, `ç`, `Ö`, `ö`, `Ü`, `ü`) `/Differences` ve `/ToUnicode` eşlemesiyle doğru görüntülenir.

## RBAC ve Kapsam İzolasyonu

- `SystemAdmin` ve `ComplianceAdmin` tüm kapsamlarda okuma, önizleme, ekleme, güncelleme, silme ve gönderim yapabilir.
- `SystemAdminRO` politikaları listeler, geçmiş HTML/PDF dosyalarını okur ve önizleme alır; değişiklik veya gönderim çağrıları `403 Forbidden` döner.
- `OrgAdmin` ve `DomainAdmin` yalnızca kendi yetkili kurum ve domain'leriyle sınırlıdır. Global veya yabancı domain istekleri `403 Forbidden` döner.
- Uyumluluk okuma yetkisi olmayan roller (örneğin `Helpdesk`) `403 Forbidden` alır.

## Admin Panel ve REST API

- **Admin UI**: Sol menüde `Raporlar` altındaki `/admin/ui/executive-brief` sayfasından politika ekleme, silme, şimdi gönderme, önizleme alma ve HTML/PDF dosyalarını açma işlemleri yapılır.
- **REST endpoint'leri**:
  - `GET /admin/executive-brief/policies`
  - `POST /admin/executive-brief/policies`
  - `GET /admin/executive-brief/policies/{id}`
  - `PUT /admin/executive-brief/policies/{id}`
  - `DELETE /admin/executive-brief/policies/{id}`
  - `POST /admin/executive-brief/policies/{id}/send`
  - `POST /admin/executive-brief/preview`
  - `POST /admin/executive-brief/send`
  - `GET /admin/executive-brief/runs`
  - `GET /admin/executive-brief/runs/{id}`
  - `GET /admin/executive-brief/runs/{id}/html` (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`)
  - `GET /admin/executive-brief/runs/{id}/pdf` (`Content-Type: application/pdf`)

## CLI Komutları

```bash
hermex-admin -config /etc/hermex/config.json create-executive-brief \
  --name="Haftalık HermesDNS Raporu" \
  --scope=domain --scope-id=1 \
  --day=1 --hour=8 --minute=0 \
  --lang=tr --days=7 \
  --extra=ciso@hermesdns.com --json

hermex-admin -config /etc/hermex/config.json preview-executive-brief \
  --scope=domain --scope-id=1 --lang=tr --live-dns \
  --html=/tmp/brief.html --pdf=/tmp/brief.pdf

hermex-admin -config /etc/hermex/config.json list-executive-briefs
hermex-admin -config /etc/hermex/config.json send-executive-brief 1 --json
hermex-admin -config /etc/hermex/config.json list-executive-brief-runs --policy-id=1 --limit=20
hermex-admin -config /etc/hermex/config.json update-executive-brief 1 --enabled=off
hermex-admin -config /etc/hermex/config.json delete-executive-brief 1
```

## MCP Araçları

- **Salt-okunur (`tierComplianceRead`, `read` MCP token ile kullanılabilir)**: `list_executive_briefs`, `show_executive_brief`, `preview_executive_brief`, `list_executive_brief_runs`, `show_executive_brief_run`.
- **Yazma (`tierComplianceWrite`)**: `create_executive_brief`, `update_executive_brief`, `delete_executive_brief`, `send_executive_brief`.
