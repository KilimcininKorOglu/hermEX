---
id: outbound-tls-reporting
title: Giden SMTP TLS Raporlaması (RFC 8460)
sidebar_label: Giden TLS-RPT
sidebar_position: 43
description: Giden SMTP, MTA-STS ve DANE oturum sonuçlarını UTC gün bazında toplayıp RFC 8460 JSON raporlarını gönderin ve ayarı Admin Panel, CLI ve MCP üzerinden canlı yönetin.
keywords: [hermEX TLS-RPT, RFC 8460, giden TLS raporlaması, MTA-STS, DANE, _smtp._tls]
---

# Giden SMTP TLS Raporlaması (RFC 8460)

hermEX, relay teslimatı sırasında giden SMTP, MTA-STS ve DANE TLS sonuçlarını toplar ve `_smtp._tls.<domain>` politikası yayınlayan her alıcı alan adına günde bir kez toplu rapor gönderir. Giden raporlama varsayılan olarak açıktır ve MTA yeniden başlatılmadan canlı olarak açılıp kapatılabilir.

## Toplama ve Gönderim Akışı

- **Kaydedilen sonuçlar:** `internal/relay/worker.go`, oturum sonuçlarını MariaDB `relay_tlsrpt_counters` tablosuna `tlsa` (DANE), `sts` (MTA-STS enforce ve testing) veya `no-policy-found` (opportunistic TLS) politika türleriyle yazar. `STARTTLS` sunmayan düz metin teslimatlar `no-policy-found` dahil ilgili politika türü altında `starttls-not-supported` olarak kaydedilir.
- **Günlük UTC turu:** Relay işçisi `directory.LockRelayDrain` küme kilidi altında UTC günde bir kez önceki günün sayaçlarını alan adı bazında birleştirir, `_smtp._tls.<domain>` kaydını çözümler ve en fazla 10 tekil `rua=` hedefine (`maxReportTargets = 10`) gönderim yapar.
- **İletim kanalları:**
  - `https:` hedeflerine `application/tlsrpt+gzip` gövdesi SSRF korumalı HTTP istemcisi (`ssrfguard.Client(false)`) ile POST edilir; özel/loopback adresler ve yönlendirmeler engellenir.
  - `mailto:` hedefleri relay kuyruğu üzerinden `tlsrpt-noreply@<hostname>` adresinden `<submitter>!<policy-domain>!<start>!<end>.json.gz` ek adıyla gönderilir.
- **Tekillik ve temizlik:** Denenen her `(report_day, policy_domain)` çifti `relay_tlsrpt_reports_sent` tablosuna kaydedildiği için yeniden başlatmalarda aynı rapor tekrar gönderilmez. 7 günden eski sayaçlar ve gönderim kayıtları raporlama kapalı olsa bile her gün temizlenir.

## Admin Panel, CLI ve MCP Paritesi

Sistem yöneticileri ayarı **Admin Panel -> Raporlar -> TLS-RPT raporu gönderme** kartından yönetir. MTA `tlsrpt_report_settings` tablosunu her dakika okur ve değişikliği yeniden başlatma olmadan uygular.

| Yüzey    | Komut / Endpoint                            | Amaç                                                                               |
|----------|---------------------------------------------|------------------------------------------------------------------------------------|
| Admin UI | `POST /admin/ui/reports/tlsrpt-sending`     | `enabled` değerini değiştirir (`1` = açık, boş = kapalı; yalnız sistem yöneticisi) |
| CLI      | `hermex-admin set-tlsrpt-sending [on\|off]` | Giden TLS-RPT raporlamasını okur veya değiştirir                                   |
| CLI      | `hermex-admin show-system-settings`         | `tlsrpt_sending` alanını döndürür                                                  |
| MCP      | `set_tlsrpt_sending`                        | `{ "enabled": true\|false }` ayarını günceller                                     |
| MCP      | `show_system_settings`                      | `tlsrpt_sending` alanını döndürür                                                  |

Yeni bir veritabanında `tlsrpt_report_settings` satırı yoktur ve önceki davranışı korumak için varsayılan değer `enabled: true` olarak okunur. Raporlama kapatıldığında yeni giden TLS sonuçları sayılmaz ve günlük gönderim atlanır; süresi dolan eski kayıtların temizliği sürer.
