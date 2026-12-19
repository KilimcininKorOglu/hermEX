---
id: voting-buttons
title: Exchange Oylama Butonları (PidLidVerbStream)
sidebar_label: Oylama Butonları
description: Webmail, MAPI ve EWS üzerinden TNEF uyumlu, fallback MIME başlıklı ve otomatik Sent Items özet tablolu Exchange oylama butonları gönderin.
keywords: [oylama butonları, voting buttons, PidLidVerbStream, PidLidVerbResponse, TNEF, winmail.dat, Outlook, MS-OXOMSG]
---

# Exchange Oylama Butonları (`PidLidVerbStream`)

hermEX, `[MS-OXOMSG]` oylama butonlarını (`PSETID_Common` altında `PidLidVerbStream` `0x8520`, `PidLidVerbResponse` `0x8524`, `PidLidAutoProcessState` `0x851A` ve `PidLidUseTnef` `0x8582`) uygular. Kullanıcılar Webmail, Outlook (MAPI/HTTP veya RPC/HTTP) ve EWS üzerinden hazır ya da özel seçenekli oylama iletileri gönderebilir ve yanıtları otomatik toplayabilir.

## Wire Format ve Uyumluluk

- **İkili `PidLidVerbStream` (`0x8520`)**: `Version = 0x0102`, `Count`, `VoteOption` kayıtları (`VerbType = 0x00000004`, `SendBehavior` `1` hemen gönder veya `2` not sor, 1 tabanlı `ID`), ardından `Version2 = 0x0104` ve Türkçe/Unicode karakterleri kayıpsız taşıyan UTF-16LE `VoteOptionExtras` yapısını içerir. Bilinmeyen `VerbType` kayıtları atlanır.
- **Dahili ve harici teslimat**: Barındırılan alıcılar `PidLidVerbStream` / `PidLidVerbResponse` taşıyan `application/ms-tnef` (`winmail.dat`) alır. Harici alıcılar `allow_external_tnef` açılmadıkça düz MIME ve `X-Hermex-Voting-Options`, `X-Hermex-Voting-Behavior`, `X-Hermex-Voting-Response` başlıklarını alır.
- **Yanıt formatı**: Oy yanıtları `[MS-OXOMSG]` `3.2.4.6.3` uyarınca `<Seçenek>: ` konu öneki, `In-Reply-To` / `References` bağlantısı ve `PidLidVerbResponse` özelliği ile oluşturulur.

## Otomatik Yanıt Toplama

Gelen posta teslimatında (`runInboxDecorations`) MTA, `PidLidVerbResponse` (veya `X-Hermex-Voting-Response`) değerini okuyup yanıtı gönderenin orijinal iletisiyle eşleştirir:

1. Seçilen etiketin orijinal `PidLidVerbStream` seçeneklerinden biri olduğunu doğrular; geçersiz değerleri yoksayar.
2. Son oyu MariaDB `voting_responses` tablosuna yazar. Aynı alıcı yeniden oy verdiğinde önceki oy güncellenir.
3. Gönderenin Sent Items iletisindeki alıcı satırında `PidTagRecipientTrackStatus` (`0x5FFF0003`, seçenek ID `1..N`) ve `PidTagRecipientTrackStatusTime` (`0x5FFB0040`) alanlarını günceller.

Outlook üzerinden gönderildiği için veritabanında henüz kaydı bulunmayan bir oylama iletisi, ilk yanıt geldiğinde Sent Items kopyasından otomatik içe aktarılır.

## Webmail Kullanımı

- **İleti Oluşturma**: **İleti seçenekleri** penceresinden hazır setleri (`Onayla / Reddet`, `Evet / Hayır`, `Evet / Hayır / Belki`) seçebilir veya noktalı virgül (`;`) ile özel seçenekler girebilirsiniz. Ayrıca tıklama davranışını (not sor veya hemen gönder) belirleyebilirsiniz.
- **Alıcı Görünümü**: İleti gövdesinin üstünde oylama buton çubuğu ve kullanılan oyu gösteren rozet yer alır.
- **Özet Takibi**: Gönderilmiş iletide yanıt sayısı, oran çubukları, alıcı bazlı notlar, zaman damgaları ve henüz yanıtlamayan kişiler görüntülenir.

## Admin API, CLI ve MCP Eşitliği

| Yüzey          | Endpoint / Komut / Araç                                                                                |
|----------------|--------------------------------------------------------------------------------------------------------|
| Admin UI       | Limitler ve Ayarlar (`voting-buttons-panel`, `POST /admin/ui/limits/voting-buttons`)                   |
| Admin REST API | `GET/PUT /admin/voting-button-settings`, `GET /admin/voting-messages`                                  |
| CLI            | `hermex-admin voting-button-settings [flags]`, `hermex-admin list-voting-messages [organizer] [limit]` |
| MCP            | `show_voting_button_settings`, `set_voting_button_settings`, `list_voting_messages`                    |
| Webmail API    | `GET /api/v1/voting/policy`, `POST /api/v1/mail/vote`, `GET /api/v1/mail/voting-summary?id=...`        |
