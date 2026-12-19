---
id: document-preview-and-attachment-gallery
title: Güvenli Sunucu İçi Belge Önizleme ve Ekler Galerisi
sidebar_label: Belge Önizleme ve Galeri
description: PDF, Office, EML, ICS, VCF, kaynak kod ve görsel ekleri indirmeden katı sandbox içinde önizleyin, isteğe bağlı ONLYOFFICE Docs bağlayın ve yazışma eklerini tek galeriden yönetin.
---

# Güvenli Sunucu İçi Belge Önizleme ve Ekler Galerisi

hermEX, harici bir dönüştürücü binary gerektirmeyen saf Go belge önizleme motorunu, isteğe bağlı salt-okunur ONLYOFFICE Docs entegrasyonunu ve yazışma genelindeki Ekler Galerisi görünümünü Webmail içinde sunar.

## Desteklenen Formatlar

| Kategori       | Formatlar                                                | Önizleme Motoru                                                                                                                                                                                                              |
|----------------|----------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Belgeler       | `.pdf`, `.docx`, `.xlsx`, `.pptx`                        | Metin görünümü geçişli PDF görüntüleyici; başlık, liste, tablo, satır içi raster görsel, çoklu çalışma sayfası ve sıralı slayt/not gösteren ZIP bütçeli saf Go OOXML ayrıştırıcısı; isteğe bağlı salt-okunur ONLYOFFICE Docs |
| Görseller      | `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.bmp`, `.ico` | Magic-byte doğrulamalı raster görsel gösterimi (SVG ve SVGZ engellenir)                                                                                                                                                      |
| Kod ve Metin   | 40+ uzantı ile `Dockerfile` ve `Makefile`                | Tek geçişli HTML sözdizimi renklendirme, satır sınırı (`max_code_lines`) ve panoya kopyalama                                                                                                                                 |
| E-posta ve PIM | `.eml`, `.ics`, `.vcf`                                   | Derinlik sınırlı RFC 5322 önizlemesi (aktif etiket temizliği), tek tıkla takvime aktarılabilen iCalendar kartları ve tek tıkla kişilere aktarılabilen vCard kartları                                                         |

## Güvenlik Modeli

- **Katı tarayıcı sandbox:** Sunucunun ürettiği önizleme HTML çıktısı `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';` CSP `<meta>` başlığı taşır ve script, form, yönlendirme ile same-origin erişimi kapalı `<iframe sandbox="">` içinde açılır.
- **Magic-byte doğrulama ve açma bütçeleri:** İçerikler dosya imzasıyla doğrulanır (`%PDF-`, OOXML ZIP işaretçileri, `BEGIN:VCALENDAR`, `BEGIN:VCARD`, raster tespiti, NUL içermeyen UTF-8). Arşiv açma hem dosya hem toplam bayt sınırına tabidir; iç içe `.eml` ayrıştırması en fazla 2 derinliğe iner.
- **HTML ve URI temizliği:** Gömülü `.eml` HTML gövdelerinden `script`, `style`, `iframe`, `object`, `embed`, `form`, `img` etiketleri, `on*` olayları ve `javascript:`/`vbscript:`/`data:` bağlantıları temizlenir.
- **İsteğe bağlı ONLYOFFICE Docs:** Etkinleştirildiğinde sunucu `/api/v1/mail/attachment/signed/{token}` için 5 dakikalık HMAC fetch token imzalar ve salt-okunur (`mode: "view"`, `edit: false`) editor config üretir. ONLYOFFICE URL değeri SSRF doğrulamasından geçer (`onlyoffice_allow_internal` varsayılan olarak `false`). JWT secret değeri veritabanında AES-256-GCM ile şifreli tutulur ve API, CLI veya MCP yanıtlarında asla dönmez. ONLYOFFICE yüklenemezse Webmail otomatik olarak dahili sandbox önizleyicisine döner.
- **Yetkilendirme:** Tüm endpoint'ler oturum, paylaşılan posta kutusu (`?owner=`, `FrightsReadAny`), özel öğe filtresi ve format bazlı politika anahtarlarını dinamik uygular.

## Yazışma Ekler Galerisi

Ekler Galerisi bir iletinin araç çubuğundan, ekler listesi başlığından veya Konuşmalar görünümünden açılır. Aynı yazışmaya ait okunabilir klasörlerdeki (`Inbox`, `Sent`, `Archive`, `Conversation History` ve özel posta klasörleri) tüm ekleri toplar:

- Kategori filtreleri (`Tümü`, `Belgeler`, `Görseller`, `Kod`, `E-posta ve PIM`, `Diğer`) ve dosya adı/konu/gönderen araması.
- Filtrelenen ekler arasında Önceki/Sonraki geçişli lightbox önizleme.
- Tekil indirme ve seçili ya da tüm ekleri tek ZIP arşivinde indirme (`POST /api/v1/mail/conversation-attachments/zip`, en fazla 100 dosya / 100 MB, yinelenen dosya adlarına otomatik numara).

## Yapılandırma ve Yönetim Yüzeyleri

Tüm ayarlar MariaDB `document_preview_settings` tablosunda tutulur ve servis yeniden başlatmadan anında uygulanır.

- **Admin Panel:** Limitler ve Ayarlar sayfalarındaki `Belge önizleme ve Ekler Galerisi` kartı; REST uçları `GET /admin/document-preview-settings` ve `PUT /admin/document-preview-settings` (yalnızca System Admin; bilinmeyen alan ve geçersiz sınır `400` döner).
- **CLI (`hermex-admin`):** `document-preview-settings` komutu (`--enabled`, `--allow-pdf`, `--allow-office`, `--allow-eml`, `--allow-calendar-contact`, `--allow-code`, `--allow-images`, `--max-bytes`, `--max-code-lines`, `--onlyoffice-enabled`, `--onlyoffice-url`, `--onlyoffice-public-base-url`, `--onlyoffice-allow-internal`, `--onlyoffice-jwt-secret`, `--clear-onlyoffice-jwt-secret`). Ayrıca `show-system-settings` çıktısında maskeli olarak yer alır.
- **MCP:** `show_document_preview_settings`, `set_document_preview_settings` ve `show_system_settings`.
- **Webmail API:** `GET /api/v1/mail/attachment/preview`, `GET /api/v1/mail/attachment/signed/{token}`, `GET /api/v1/mail/conversation-attachments` ve `POST /api/v1/mail/conversation-attachments/zip`.
