---
id: structured-email-cards
title: Yapılandırılmış E-posta Kartları (schema.org)
sidebar_label: Yapılandırılmış E-posta Kartları
description: Webmail içinde schema.org JSON-LD ve Microdata verilerinden uçuş, otel, kargo, etkinlik ve fatura özet kartlarını doğrulama uyarıları ve politika kontrolleriyle çıkarın.
keywords: [hermEX, schema.org, JSON-LD, Microdata, Webmail, özet kart, uçuş, kargo, fatura]
---

# Yapılandırılmış E-posta Kartları (`schema.org`)

hermEX, Webmail içinde bir HTML ileti açıldığında `schema.org` JSON-LD (`<script type="application/ld+json">`) ve HTML Microdata (`itemscope` / `itemtype`) verilerini dinamik olarak ayrıştırır. Çıkarılan özetler ileti gövdesinin üstünde etkileşimli kart olarak gösterilir; sunucu tarafında şifresi çözülen S/MIME ve OpenPGP iletileri de kapsanır.

## Desteklenen Kart Tipleri

- **Uçuş (`FlightReservation`)**: Havayolu, uçuş no, PNR kopyalama, kalkış/varış havalimanı ve saatleri, kapı, terminal, koltuk ve tek tıkla Takvime Ekle.
- **Otel Rezervasyonu (`LodgingReservation`)**: Otel adı, rezervasyon no kopyalama, giriş/çıkış tarihi, adres, telefon ve tek tıkla Takvime Ekle.
- **Kargo Takibi (`ParcelDelivery`)**: Kargo firması, takip no kopyalama, durum, tahmini teslim, çıkış/varış ve güvenli takip linki.
- **Etkinlik Bileti (`EventReservation`)**: Etkinlik adı, bilet kodu kopyalama, başlangıç/bitiş, konum, koltuk ve tek tıkla Takvime Ekle.
- **Fatura / Sipariş (`Invoice`, `Order`)**: Sağlayıcı, tutar ve para birimi, son ödeme tarihi, fatura/sipariş no kopyalama ve güvenli görüntüleme/ödeme linki.

## Güvenlik Modeli

- Spam klasöründeki ve BEC uyarısı alan iletilerde kartlar her zaman gizlenir.
- Yalnızca kimlik bilgisi içermeyen `https://` aksiyon linklerine izin verilir; `http://`, `javascript:`, `data:` ve `file:` şemaları reddedilir. Sunucu taraflı otomatik HTTP POST aksiyonu çalıştırılmaz.
- SPF, DKIM veya DMARC doğrulamasından geçmemiş harici iletilerde kartlarda uyarı rozeti ve hedef domain etiketi gösterilir; dış linkler onay diyaloğu ile açılır.
- Sistem yöneticileri katı modu (`require_auth_pass=true`) açarak doğrulanmamış harici iletilerde kartları tamamen gizleyebilir.
- Kart sayısı (`max_cards_per_message`), HTML boyut sınırı (`max_html_bytes`), JSON-LD blok sayısı, derinlik sınırı ve kontrol karakteri temizliği zararlı içeriklere karşı koruma sağlar.

## Yönetim Yüzeyleri

- **Admin Panel**: `Limitler` ve `Ayarlar` sayfalarında **Yapılandırılmış e-posta kartları (schema.org)** kartı (`POST /admin/ui/limits/structured-cards`).
- **Admin REST API**: `GET /admin/structured-card-settings` ve `PUT /admin/structured-card-settings` (yalnızca sistem yöneticisi).
- **CLI**: `hermex-admin structured-card-settings` (ve `show-system-settings` içinde `structured_card_settings`).
- **MCP**: `show_structured_card_settings`, `set_structured_card_settings` ve `show_system_settings` içinde `structured_card_settings`.
- **Webmail Kullanıcı Tercihi**: Kullanıcılar `Ayarlar > Gizlilik` altında **Yapılandırılmış özet kartları göster** ayarını (`PrWebmailSettings`, `showStructuredCards`) yönetebilir.
