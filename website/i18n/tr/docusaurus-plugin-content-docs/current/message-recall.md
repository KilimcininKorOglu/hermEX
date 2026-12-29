---
id: message-recall
title: İleti Geri Alma (Webmail, EWS ve MAPI)
sidebar_label: İleti Geri Alma
sidebar_position: 42
description: Aynı kurum içindeki okunmamış iletileri Webmail, EWS ve Outlook MAPI/HTTP IPM.Outlook.Recall istekleriyle ortak yasal saklama ve çapraz pod motoru üzerinden geri alın.
keywords: [hermEX ileti geri alma, IPM.Outlook.Recall, IPM.Recall.Report, EWS recall, MAPI recall]
---

# İleti Geri Alma (Webmail, EWS ve MAPI)

hermEX, ileti geri alma (`Recall`) işlemlerini Webmail, Exchange Web Services (EWS) ve MAPI/HTTP (`RopSubmitMessage` ve `RopTransportSend`) genelinde tek bir ortak sunucu motorunda çalıştırır. Yerel ve çapraz pod geri alma işlemleri aynı yetki, kurum sınırı ve yasal saklama (`Litigation Hold`) kontrollerini uygular.

## Çalışma Akışı

| Yüzey       | Giriş Noktası                                                                                            | Hedef Message-ID Kaynağı                                                                                             | Sonuç                                                                            |
|-------------|----------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------|
| Webmail API | `POST /api/v1/mail/recall?id=<klasör:uid>`                                                               | Gönderilmiş iletinin `PrInternetMessageID` alanı                                                                     | JSON `{recalled, total, results}`                                                |
| EWS         | `ItemClass` değeri `IPM.Outlook.Recall` olan `CreateItem` (`SendOnly` / `SendAndSaveCopy`) ve `SendItem` | `PidTagOriginalMessageId` (`0x1046`), `PidTagInReplyToId` (`0x1042`) veya MIME `Original-Message-ID` / `In-Reply-To` | Sunucu tarafında yakalanır; gönderenin Gelen Kutusu'na `IPM.Recall.Report` düşer |
| MAPI/HTTP   | `PrMessageClass` değeri `IPM.Outlook.Recall` olan `RopSubmitMessage` ve `RopTransportSend`               | `PrOriginalMessageID` (`0x1046`) veya `PrInReplyToID` (`0x1042`)                                                     | Sunucu tarafında yakalanır; gönderenin Gelen Kutusu'na `IPM.Recall.Report` düşer |

`IPM.Outlook.Recall.Report` gibi rapor sınıfları geri alma isteği olarak yakalanmaz ve normal posta akışıyla teslim edilir.

## Yetkilendirme ve Depo Kuralları

- **Gönderen doğrulaması:** Yalnız iletinin gerçek yazarı (veya yetkili `Send As` / `Send on Behalf` vekili) geri alma yapabilir. Sahte `From` veya `PrSentRepresentingSmtpAddress` değerleri reddedilir (Webmail'de `403`, EWS'de `ErrorSendAsDenied`, MAPI'de `ecAccessDenied`).
- **Eksik hedef kimlik:** Hedef `Message-ID` taşımayan `IPM.Outlook.Recall` istekleri EWS'de `ErrorInvalidPropertySet`, MAPI'de `ecInvalidParam` ile reddedilir. Reddedilen istekler taslağı ve alıcı kutularını değiştirmez.
- **Kurum sınırı:** Geri alma yalnızca aynı kurum içinde geçerlidir. Farklı kurumdaki ve harici alıcılar `unavailable` döner.
- **Gelen Kutusu eşleşmesi:** Hedef kopya hem `PrInternetMessageID` hem orijinal gönderen adresiyle eşleşmelidir (büyük/küçük harf duyarsız, boşluklar temizlenmiş tam eşitlik).
- **Okunma durumu:** Okunmamış kopyalar silinir ve `recalled` döner. Okunmuş kopyalara dokunulmaz ve `read` döner.
- **Yasal saklama (`Litigation Hold` / `In-Place Hold`):** Alıcı posta kutusunda veya maildir üzerinde etkin saklama varsa okunmamış kopya kalıcı silinmez, `Recoverable Items` altına yumuşak silinir (`SoftDeleteObject`). Hold sorgusu hata verirse işlem silme yapmadan `unavailable` döner.
- **Kontrol komutu davranışı:** EWS ve MAPI `IPM.Outlook.Recall` istekleri alıcılara teslim edilmez ve `Sent Items` klasörüne kopya yazmaz. Kayıtlı geri alma taslakları işlem sonrası silinir.
- **Çapraz pod yürütme:** Alıcı başka bir pod üzerindeyse geri alma, imzalı dahili `podbridge` `endpoint`'i (`POST /_internal/cluster/pod/recall`) üzerinden yürütülür.

## Sonuç Raporu (`IPM.Recall.Report`)

EWS veya MAPI bir `IPM.Outlook.Recall` isteğini işledikten sonra `oxcmail.Export` ile okunmamış bir rapor üretir ve gönderen posta kutusunun Gelen Kutusu'na şu alanlarla yazar:

- `PrMessageClass`: `IPM.Recall.Report`
- `PrOriginalMessageID`: hedef internet `Message-ID`
- `Subject`: `Message Recall Report: <orijinal konu>`
- Gövde: özet sayı (toplam alıcı içinde `recalled` sayısı) ve her alıcı için durum satırı (`recalled`, `read` veya `unavailable`)
