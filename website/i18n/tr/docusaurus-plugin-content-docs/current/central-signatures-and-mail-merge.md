---
id: central-signatures-and-mail-merge
title: Merkezi İmzalar, Kampanya Banner'ları ve Mail Merge
sidebar_label: İmzalar ve Mail Merge
description: Dinamik GAL değişkenleri ve CID fotoğraflı sunucu taraflı HTML imza şablonlarını, tarih aralıklı kampanya banner'larını ve Webmail Mail Merge toplu gönderimini yönetin.
---

# Merkezi İmzalar, Kampanya Banner'ları ve Mail Merge

hermEX, dinamik GAL (Global Address List) değişkenli merkezi sunucu taraflı imza şablonlarını, tarih aralıklı kampanya banner'larını ve Webmail içinde kuyruklu Mail Merge gönderimini birlikte sunar.

## Sunucu Taraflı Ekleme Mimarisi

SMTP Submission (`587`/`465`), Webmail, EWS, ActiveSync, MAPI/HTTP ve JMAP üzerinden gönderilen tüm kimlik doğrulanmış iletiler, Transport Rule disclaimer ve DKIM imzalama öncesinde ortak `internal/signature` motorundan geçer. Kimlik doğrulanmamış gelen SMTP iletileri hiçbir zaman değiştirilmez.

### Eşleşme ve Sıralama Kuralları

- **İmza şablonu:** Gönderen ve yön (`internal`, `external` veya `all`) ile eşleşen en yüksek öncelikli tek şablon (en küçük `priority`, eşitlikte küçük `id`) uygulanır.
- **Kampanya banner'ları:** Tarih penceresi aktif olan (`starts_at <= now` ve `ends_at == 0 || ends_at >= now`), kapsam (`global`, `org`, `domain`), yön, departman ve statik/dinamik grup filtresine uyan tüm banner'lar eklenir.
- **Yanıt zinciri tekilleştirme:** Gönderen bazlı HTML marker'lar (`data-hermex-signature="<id>:<hash>"` ve `data-hermex-banner="<id>:<hash>"`) aynı gönderenin yanıtlarında yinelenen eklemeyi engeller; farklı gönderen kendi imzasını alır.
- **Korumalı iletiler:** S/MIME ve `multipart/encrypted` OpenPGP iletilerde en katı `fallback_action` uygulanır (`reject` > `wrap` > `ignore`; varsayılan `ignore`).
- **Sistem iletileri:** Boş gönderen, `multipart/report` ve `Auto-Submitted` otomatik yanıtlar atlanır.

### Desteklenen GAL Değişkenleri

`{name}`, `{givenname}`, `{surname}`, `{title}`, `{company}`, `{department}`, `{office}`, `{phone}` (önce `office_phone`, boşsa `mobile_phone`), `{office_phone}`, `{mobile_phone}`, `{email}`, `{domain}` ve `{photo}`.

`{photo}` yer tutucusu varsa ve gönderenin fotoğrafı (`PrUserPhoto`) mevcutsa, giden MIME iletisi `multipart/related` (RFC 2387) içine alınarak `Content-ID` (RFC 2392) inline ekiyle gömülür. Admin Panel ve Webmail önizlemelerinde `data:` URI kullanılır.

## Webmail Mail Merge

Kullanıcılar aşağıdaki kaynaklardan kişiselleştirilmiş toplu e-posta gönderebilir:

- Yüklenen veya yapıştırılan RFC 4180 CSV dosyaları (`email`/`e-mail`/`mail`/`eposta`/`e-posta` sütunu otomatik algılanır, yinelenen adresler elenir ve başlık enjeksiyonu engellenir).
- Kişisel kişi grupları (`IPM.DistList`).
- Kullanıcının sahibi olduğu statik veya dinamik dağıtım listeleri.

Her alıcı MariaDB üzerinde (`mail_merge_jobs`, `mail_merge_recipients`) saklanır ve `FOR UPDATE SKIP LOCKED` ile çoklu pod güvenli arka plan işçisi tarafından `mail_merge_settings` sınırlarına (`enabled`, `max_recipients_per_job`, `max_jobs_per_day`, `send_delay_ms`, `allow_external`) uygun şekilde gönderilir.

## Yönetim Yüzeyleri

- **Admin Panel:** `/admin/ui/signatures` (şablonlar, banner'lar, canlı önizleme) ve `/admin/ui/limits` (`mail-merge` paneli); REST uçları `/admin/signature-templates`, `/admin/campaign-banners`, `/admin/signatures/preview`, `/admin/mail-merge-settings`, `/admin/mail-merge/jobs`.
- **CLI (`hermex-admin`):** `list/show/create/update/delete-signature-template`, `list/show/create/update/delete-campaign-banner`, `preview-signature`, `mail-merge-settings`, `list-mail-merge-jobs` ve `show-system-settings`.
- **MCP:** `list_signature_templates`, `show_signature_template`, `create_signature_template`, `update_signature_template`, `delete_signature_template`, `list_campaign_banners`, `show_campaign_banner`, `create_campaign_banner`, `update_campaign_banner`, `delete_campaign_banner`, `preview_central_signature`, `show_mail_merge_settings`, `set_mail_merge_settings` ve `list_mail_merge_jobs`.
- **Webmail:** Compose ekranında canlı önizleme (`GET /api/v1/signatures/central-preview`), `suppress_personal` açıkken kişisel imzanın bastırılması ve `/mail-merge` sayfası.
