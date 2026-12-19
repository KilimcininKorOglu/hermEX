---
id: recurring-scheduled-emails
title: Tekrarlayan Zamanlanmış E-postalar
sidebar_label: Tekrarlayan E-postalar
description: Haftalık durum raporları, aylık fatura hatırlatmaları ve ekip duyuruları gibi periyodik e-postaları takvim/cron kuralları, tarih değişkenleri ve fail-closed taslak onayı ile otomatikleştirin.
---

# Tekrarlayan Zamanlanmış E-postalar

hermEX, MariaDB üzerinde saklanan ve çoklu pod ortamında `FOR UPDATE SKIP LOCKED` ile güvenle çalışan tekrarlayan zamanlanmış e-posta motorunu ve isteğe bağlı fail-closed taslak onay akışını sunar.

## Zamanlama Kuralları ve Dinamik Değişkenler

Her kural tek bir kullanıcıya aittir ve şu özellikleri destekler:

- **Takvim şablonları ve özel cron:** `daily` (günlük), `weekdays` (hafta içi), `weekly` (haftalık), `monthly` (aylık), `yearly` (yıllık) veya IANA saat dilimine bağlı 5 alanlı POSIX `cron` ifadesi (`minute hour dom month dow`).
- **Sınırlar:** İsteğe bağlı `starts_at`, `ends_at` ve `max_occurrences` sınırları dolduğunda kural otomatik olarak `completed` durumuna geçer.
- **En kısa aralık politikası:** Yöneticiler `min_interval_minutes` sınırı ile aşırı sık kuralları (örneğin `*/1 * * * *`) reddeder.
- **Dinamik tarih değişkenleri:** `{date}` (`YYYY-MM-DD`), `{week}` (`YYYY-Www`), `{month}` (`YYYY-MM`), `{year}` (`YYYY`) ve `{run_number}`. Konu alanındaki satır sonları temizlenir; HTML gövdede değişken değerleri escape edilir.

## Fail-Closed Taslak Onayı

Bir kuralda `require_approval` etkin olduğunda:

1. Arka plan işçisi `next_run_at` zamanından `approval_lead_minutes` kadar önce çalışır, konu ve gövdeyi oluşturur, kullanıcının `Drafts` klasörüne taslak kaydeder ve çalışmayı `awaiting_approval` ile `approval_expires_at` durumuna alır.
2. **Hiçbir ileti otomatik gönderilmez.** Kullanıcı `/scheduled` sayfasındaki **Tekrarlayanlar** sekmesinden **Onayla ve gönder**, **Taslakta düzenle** veya **Atla** seçeneğini kullanır.
3. Onay süresi dolarsa bakım görevi çalışmayı `expired` yapar ve ileti gönderilmez.
4. Onaylandığında API güncel taslağı `Drafts` klasöründen okur, gönderen yetkisini (`From`, `send-as`, `send-on-behalf`) ve `allow_external` kuralını yeniden doğrular, standart giden teslimat hattından geçirir (Merkezi İmza, Kampanya Banner, DLP, Transport Rule, AV, Journaling, DKIM ve Message Trace) ve kullanılan taslağı siler.

## Yönetim Yüzeyleri

- **Webmail:** `/scheduled` sayfasında **Tek seferlik** ve **Tekrarlayanlar** sekmeleri, onay bekleyen taslak işlemleri, kural yönetimi, çalışma geçmişi ve sonraki 5 tarih önizlemesi yer alır. Compose zamanlama çubuğunda **Tekrarlayan kural olarak kaydet** kısayolu bulunur.
- **Webmail API:** `GET /api/v1/recurring-mail/settings`, `POST /api/v1/recurring-mail/preview`, `/api/v1/recurring-mail/rules` CRUD ve `{pause,resume,run-now}`, `GET /api/v1/recurring-mail/runs` ve `POST /api/v1/recurring-mail/runs/{id}/{approve,skip}`.
- **Admin Panel:** Limitler ve Ayarlar sayfalarındaki `Tekrarlayan zamanlanmış e-postalar` kartı; REST uçları `GET/PUT /admin/recurring-mail-settings` ve `GET /admin/recurring-mail/rules` (yalnızca System Admin).
- **CLI (`hermex-admin`):** `recurring-mail-settings` (`--enabled`, `--allow-external`, `--max-rules`, `--min-interval-min`, `--max-recipients`, `--approval-timeout-min`) ve `list-recurring-mail-rules`. `show-system-settings` çıktısına dahildir.
- **MCP:** `show_recurring_mail_settings`, `set_recurring_mail_settings`, `list_recurring_mail_rules` ve `show_system_settings`.
