---
title: Zero-Hour Auto Purge (ZAP)
description: Teslim edilmiş phishing ve zararlı iletileri posta kutuları genelinde geriye dönük karantinaya alın, soft-delete yapın veya Gereksiz klasörüne taşıyın; ClamAV imza güncelleme taramalarını otomatikleştirin.
---

# Zero-Hour Auto Purge (ZAP)

hermEX Zero-Hour Auto Purge (ZAP), teslimattan sonra fark edilen tehditleri yerel ve kümeli posta kutusu pod'ları genelinde temizler. Yöneticiler teslim edilmiş iletileri `Message-ID`, gönderen adresi veya domain'i, URL veya domain'i, ek SHA-256, ham ileti SHA-256 veya anlık ClamAV taraması ile eşleştirebilir ve yapılan işlemleri geri alabilir.

## İşlemler ve Kapsam

ZAP üç geri alınabilir temizleme işlemi destekler:

- `quarantine` (varsayılan): Ham RFC 5322 iletiyi `direction='zap'` ve `virus_name='ZAP:<reason>'` ile merkezi `av_quarantine` deposuna kopyalar, ardından posta kutusu kopyasını soft-delete yapar. Karantina inceleme, indirme, serbest bırakma ve ZAP rollback ile uyumludur.
- `soft_delete`: Eşleşen öğeyi Recoverable Items alanına taşır (`is_deleted=1`).
- `move_to_junk`: Eşleşen öğeyi kullanıcının Gereksiz klasörüne (`PrivateFIDJunk`) taşır ve rollback için özgün klasör kimliğini kaydeder.

Görevler `all`, `org`, `domain` veya `mailbox` kapsamında çalışır. Taramalar hem okunmuş hem okunmamış `IPM.Note*` iletilerini kapsar (Gönderilenler, Taslaklar, Giden Kutusu ve posta dışı PIM klasörleri hariç). `include_deleted` ile Silinmiş Öğeler klasörü de dahil edilir. Temizlenen her ileti ilgili `message_traces` zaman çizelgesine `zap` aşaması ekler ve `security.zap.completed` veya `security.zap.rolled_back` webhook event'i üretir.

## ClamAV İmza Güncelleme Taramaları

`hermex-admin`, küme kilidi (`hermex_zap_clamav_poll`) altında `poll_interval_seconds` (varsayılan `300`, aralık `30` ile `86400`) aralığıyla `clamd` servisine `zVERSION` sorgusu gönderir.

- İlk gözlemde (`last_clamav_version` boşken) toplu tarama başlatılmaz; yalnızca başlangıç sürümü kaydedilir.
- ClamAV imza revizyonu ilerlediğinde ve hem `enabled` hem `auto_clamav_enabled` açık olduğunda `lookback_hours` (varsayılan `48`, aralık `1` ile `720`) penceresinde `default_action` ile küme geneli tarama çalışır.
- Uzak pod'lar tarama ve rollback işlemlerini imzalı iç pod-bridge route'ları üzerinden yürütür (`/_internal/cluster/pod/zap/scan` ve `/_internal/cluster/pod/zap/rollback`).

## Phishing Bildirimleri Entegrasyonu

Doğrulanmamış son kullanıcı phishing bildirimleri ZAP'ı hiçbir zaman otomatik tetiklemez. Güvenlik incelemesi sırasında operatörler iki yolu kullanabilir:

- Karar kaydederken **Eşleşen kopyaları ZAP ile temizle** seçeneğini (`trigger_zap=true`, CLI `--zap`, MCP `trigger_zap: true`) işaretlemek.
- Önce dry-run yapmak için **ZAP ile aç** (`/admin/ui/zap?from_report=<id>`) bağlantısıyla `Message-ID`, gönderen ve ek SHA-256 değerlerini forma otomatik doldurmak.

## Yetki Kontrolü (RBAC)

| Rol / İzin | Görev ve Ayar Görüntüleme | Çalıştırma ve Rollback | Manuel ClamAV Taraması | Global Ayar Güncelleme |
|---|---|---|---|---|
| `SystemAdmin` | Tüm kapsamlar | Tüm kapsamlar | Evet | Evet |
| `QuarantineOperator` | Tüm kapsamlar | Tüm kapsamlar | Evet | Hayır (`403`) |
| `OrgAdmin`, `DomainAdmin` | Kendi kapsamı | Kendi kapsamı (domain/org/mailbox) | Hayır (`403`) | Hayır (`403`) |
| `SystemAdminRO`, `ComplianceAdmin`, `AuditReader` | Tüm kapsamlar | Hayır (`403`) | Hayır (`403`) | Hayır (`403`) |
| `DomainAdminRO` | Kendi kapsamı | Hayır (`403`) | Hayır (`403`) | Hayır (`403`) |
| Diğer roller (örneğin `ResetPasswd` / Helpdesk) | Hayır (`403`) | Hayır (`403`) | Hayır (`403`) | Hayır (`403`) |

## Admin Panel, REST API, CLI ve MCP

- **Admin Panel:** **Posta akışı -> Zero-Hour Auto Purge** (`/admin/ui/zap`) sayfasını açın. Herhangi bir görevde **Aç** bağlantısı eşleşen öğeleri gösterir ve tüm görev ya da tekil öğe rollback sunar.
- **REST API:**
  - `GET /admin/zap/jobs` (filtreler: `status`, `limit`, `offset`)
  - `POST /admin/zap/jobs`
  - `GET /admin/zap/jobs/{id}`
  - `POST /admin/zap/jobs/{id}/rollback` (isteğe bağlı `{"item_id": N}`)
  - `GET /admin/zap/settings`
  - `PUT /admin/zap/settings`
  - `POST /admin/zap/clamav-scan` (`{"lookback_hours": 48, "dry_run": true}`)
- **CLI:**
  ```sh
  hermex-admin -config /etc/hermex/config.json zap-run --action=quarantine --scope=domain --domain-id=1 --url=bad.example --dry-run
  hermex-admin -config /etc/hermex/config.json zap-jobs --limit=20
  hermex-admin -config /etc/hermex/config.json show-zap-job <id> --json
  hermex-admin -config /etc/hermex/config.json zap-rollback <job-id> [--item-id=<id>]
  hermex-admin -config /etc/hermex/config.json zap-settings
  hermex-admin -config /etc/hermex/config.json set-zap-settings --enabled=true --auto-clamav=true --default-action=quarantine --lookback-hours=48 --poll-interval-seconds=300
  hermex-admin -config /etc/hermex/config.json zap-clamav-scan --lookback-hours=24 --dry-run
  hermex-admin -config /etc/hermex/config.json decide-phishing-report <id> confirmed_phishing --zap --zap-action=quarantine --zap-scope=domain
  ```
- **MCP:** `run_zap`, `list_zap_jobs`, `show_zap_job`, `rollback_zap_job`, `show_zap_settings`, `set_zap_settings` ve `trigger_zap_clamav_scan` (`decide_phishing_report` üzerinde `trigger_zap`, `zap_action` ve `zap_scope` ek alanlarıyla).
