---
title: Mesaj İzleme ve Teslimat Zaman Çizelgesi
description: Her iletinin SMTP kabulü, istemci gönderimi, güvenlik taramaları, politika kararları, yerel teslimat, giden relay, TLS ve DSN/bounce adımlarını uçtan uca izleyin.
---

# Mesaj İzleme ve Teslimat Zaman Çizelgesi

hermEX, hem gelen SMTP hem de kimlik doğrulamalı istemci gönderimlerinde her alıcı için yapılandırılmış bir iz kaydı tutar. Yöneticiler teslimat zaman çizelgesini Admin Panel, REST API, CLI ve MCP araçları üzerinden inceleyebilir.

## Mimari ve Depolama

Mesaj izleri birincil MariaDB dizin veritabanındaki üç tabloda tutulur (`message_traces`, `message_trace_events` ve `message_trace_settings`):

- `message_traces`, alıcı başına bir özet satır saklar (`trace_id`, `message_id`, `direction`, `source`, `sender`, `sender_domain_id`, `recipient`, `recipient_domain_id`, RFC 2047 çözümlenmiş en fazla 256 karakterlik `subject`, `size_bytes`, `remote_ip`, `tls_version`, `tls_cipher`, `spam_score`, `spam_verdict`, `av_verdict`, `status`, `status_detail`, `started_at`, `updated_at`).
- `message_trace_events`, `trace_id` anahtarına `ON DELETE CASCADE` ile bağlı sıralı zaman çizelgesi adımlarını saklar (`seq`, `stage`, `status`, `node_id`, `remote_host`, `remote_ip`, `egress_ip`, `tls_version`, `tls_cipher`, `tls_policy`, `smtp_code`, `summary`, `details_json`, `occurred_at`).
- `message_trace_settings`, yeniden başlatma gerektirmeden düzenlenen `enabled` (varsayılan `true`) ve `retention_days` (varsayılan `30`, geçerli aralık `1` ile `3650`) ayarlarını tutar. Daemon'lar bu ayarı her 30 saniyede yeniler.
- `hermex-mta`, küme kilidi (`hermex_message_trace_prune`) altında saatte bir çalışarak `retention_days` süresinden eski kayıtları temizler.

## İzlenen Kaynaklar ve Aşamalar

İz kaydedici `hermex-mta` (gelen SMTP, submission ve asenkron giden relay worker) ile tüm istemci gönderim servislerinde (`webmail`, `ews`, `activesync`, `mapi`, `jmap`, `dav`, `fetchmail`, `admin`) etkindir.

| Aşama | Açıklama |
|---|---|
| `receive` | İletinin SMTP `DATA` veya istemci gönderimi ile kabulü |
| `antispam` | Spam skoru, SPF/DKIM/DMARC sonuçları ve DMARC reddi |
| `antivirus` | ClamAV tarama sonucu (`clean`, karantinaya alınan `infected` veya `error`) |
| `dlp` | Eşleşen DLP kuralları ve karar (`allow`, `warn`, `moderate`, `block`) |
| `transport_rule` | Transport rule engelleme veya düşürme kararları |
| `moderation` | Bekletme, onay, ret ve süre dolumu kararları |
| `delivery` | Yerel posta kutusuna teslimat (`Inbox` veya `Junk`) ya da erteleme |
| `relay_queue` | Giden SMTP relay veya yönlendirme kuyruğuna alma |
| `relay_delivered` | Uzak MX kabulü (`250`); host, uzak/egress IP, TLS sürümü/cipher ve MTA-STS/DANE politikasıyla |
| `relay_deferred` | Geçici uzak sunucu veya bağlantı hatası (`4xx`) |
| `bounce` / `dsn` | Kalıcı ret (`5xx`) veya üretilen DSN bildirimi |

## Yetki Kontrolü (RBAC)

| Rol / İzin | Liste, Detay ve Export | Ayar Okuma | Ayar Güncelleme |
|---|---|---|---|
| `SystemAdmin` | Tüm alan adları | Evet | Evet |
| `SystemAdminRO`, `QueueOperator`, `ComplianceAdmin`, `AuditReader` | Tüm alan adları | Evet | Hayır (`403`) |
| `OrgAdmin`, `DomainAdmin`, `DomainAdminRO` | Gönderen veya alıcı alan adı kapsam içi olanlar | Hayır (`403`) | Hayır (`403`) |
| Diğer roller (örneğin `ResetPasswd` / Helpdesk) | Hayır (`403`) | Hayır (`403`) | Hayır (`403`) |

Export (`message_trace.export`) ve ayar güncelleme (`message_trace_settings.update`) işlemleri audit kaydına yazılır.

## Admin Panel, REST API, CLI ve MCP

- **Admin Panel:** **Posta Akışı -> Mesaj İzleme** (`/admin/ui/message-trace`) sayfasını açın. Herhangi bir satırdaki **Zaman Çizelgesi** bağlantısı `/admin/ui/message-trace/{traceID}` detayını gösterir. SystemAdmin kullanıcıları kayıt durumunu ve saklama süresini aynı sayfadan güncelleyebilir.
- **REST API:**
  - `GET /admin/message-trace` (filtreler: `sender`, `recipient`, `message_id`, `status`, `direction`, `source`, `q`, `since`/`from`, `until`/`to`, `limit`, `offset`)
  - `GET /admin/message-trace/{traceID}`
  - `GET /admin/message-trace/export?format=csv|json` (aynı filtreleri destekler)
  - `GET /admin/message-trace/settings`
  - `PUT /admin/message-trace/settings` (`{"enabled": true, "retention_days": 30}`)
- **CLI:**
  ```sh
  hermex-admin -config /etc/hermex/config.json message-trace --sender=alice@ --limit=20
  hermex-admin -config /etc/hermex/config.json message-trace --message-id='<id@example.com>' --json
  hermex-admin -config /etc/hermex/config.json show-message-trace <trace-id>
  hermex-admin -config /etc/hermex/config.json message-trace-settings
  hermex-admin -config /etc/hermex/config.json set-message-trace-settings --enabled=true --retention-days=30
  hermex-admin -config /etc/hermex/config.json prune-message-trace --older-than-days=30
  ```
- **MCP:** `search_message_traces`, `show_message_trace`, `show_message_trace_settings` ve `set_message_trace_settings`.
