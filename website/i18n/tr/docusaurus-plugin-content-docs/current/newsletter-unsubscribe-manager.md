---
id: newsletter-unsubscribe-manager
title: Bülten ve Tek Tıkla Abonelik Yöneticisi (RFC 8058)
sidebar_label: Abonelik Yöneticisi
description: Webmail içinde sıkı RFC 8058 tek tıkla HTTPS POST, RFC 2369/6068 mailto fallback, SSRF koruması ve yönetici politikaları ile bülten ve posta listesi yönetimi.
keywords: [RFC 8058, RFC 2369, RFC 2919, List-Unsubscribe, List-Unsubscribe-Post, abonelik yöneticisi, webmail]
---

# Bülten ve Tek Tıkla Abonelik Yöneticisi (RFC 8058)

hermEX; RFC 8058, RFC 2369, RFC 2919 ve RFC 6068 standartlarına tam uyumlu bir bülten ve posta listesi yöneticisi sunar. Kullanıcılar tüm toplu gönderenleri `List-Id` veya gönderen adresine göre gruplanmış biçimde görür, ileti sayısı ile haftalık sıklığı izler, tek tıkla abonelikten çıkar ve eski iletileri Webmail'den ayrılmadan arşivler, siler veya göndereni engeller.

## Nasıl Çalışır?

### Başlık Ayrıştırma ve Gruplama

Tarayıcı, yalnızca kullanıcının Gelen Kutusu ve özel klasörlerindeki (isteğe bağlı olarak Arşiv ve Önemsiz klasörleri dahil) `PR_TRANSPORT_MESSAGE_HEADERS` kayıtlarını okur. Tarama sırasında ham ileti gövdeleri açılmaz.

- **RFC 2369 Bölüm 2:** Virgülle ayrılmış `<...>` URI listesini ayrıştırır, köşeli parantez içindeki boşlukları ve iç içe RFC 5322 yorumlarını temizler, `<` ile başlamayan alanları yok sayar, bozuk alt öğelerden sonrasını atlar ve yalnızca en fazla 4096 byte uzunluğunda `https`, `http` ve `mailto` şemalarını kabul eder.
- **RFC 2919:** İletileri normalize edilmiş `List-Id` değerine (`list:<id>`) göre gruplar. `List-Id` yoksa gönderen adresine (`sender:<email>`) göre gruplar.
- **RFC 6068:** `mailto:` hedeflerinde tek bir geçerli e-posta adresini doğrular; `to`, `subject` ve `body` içinde CR/LF veya null byte içeren enjeksiyon girişimlerini reddeder.

### Sıkı RFC 8058 DKIM Doğrulaması ve Fallback Sırası

Sahte gönderenlerin istenmeyen POST istekleri tetiklemesini önlemek için varsayılan olarak RFC 8058 Bölüm 4 doğrulaması uygulanır:

1. **Tek Tıkla HTTPS POST (`one_click`):** Yalnızca `List-Unsubscribe` alanında `https://` URI bulunduğunda, `List-Unsubscribe-Post` başlığı `List-Unsubscribe=One-Click` olduğunda, sunucunun kendi `Authentication-Results` başlığında (posta sunucusu `authserv-id` eşleşmesiyle) bir `d` alanı için `dkim=pass` yer aldığında ve aynı alana ait `DKIM-Signature` başlığındaki `h=` listesi hem `list-unsubscribe` hem `list-unsubscribe-post` alanlarını kapsadığında etkinleşir. Yabancı `Authentication-Results` başlıkları dikkate alınmaz.
2. **E-posta Fallback (`mailto`):** Tek tıkla POST kullanılamadığında veya politika gereği kapalı olduğunda, hermEX standart giden teslimat hattı üzerinden RFC 2369/6068 abonelikten çıkma e-postası gönderir.
3. **Web Bağlantısı Fallback (`http_link`):** Hem tek tıkla POST hem `mailto:` uygun değilse, Webmail yalnızca `https://` veya `http://` şemalı bağlantıyı `noopener,noreferrer` ile sunar.

### SSRF ve Bağlam İzolasyonu Korumaları

- Sunucu, istemcinin gönderdiği hiçbir URL veya `mailto:` adresini kabul etmez. Her çıkış isteği, hedefi oturum açmış kullanıcının kendi posta kutusundaki gerçek ileti başlığından yeniden ayrıştırır.
- Giden RFC 8058 POST istekleri `Content-Type: application/x-www-form-urlencoded` başlığı ve tam olarak `List-Unsubscribe=One-Click` gövdesiyle gönderilir.
- `Cookie`, `Authorization` ve `Referer` başlıkları temizlenir.
- HTTP yönlendirmeleri (`3xx`) takip edilmez.
- Bağlantı anında (dial-time) yapılan IP kontrolü; loopback, link-local, RFC 1918 özel ağ, RFC 6598 paylaşılan alan, multicast ve global olmayan IP bloklarını `allow_internal_http` açıkça açılmadıkça engeller.
- Paylaşılan posta kutularına (`?owner=other`) erişim HTTP 403 ile reddedilir.

## Webmail Kullanımı

### Abonelikler Sayfası (`/subscriptions`)

Webmail sol menüsünden **Abonelikler** sayfasını açarak şu işlemleri yapabilirsiniz:

- Özet kartlarda toplam gönderen, toplam ileti, tek tıkla hazır liste ve çıkılan abonelik sayılarını görün.
- Gönderen adı, e-posta adresi, `List-Id`, durum (`active`, `unsubscribed`, `manual_required`, `failed`, `blocked`) veya klasör kapsamına (Arşiv ve Önemsiz dahil) göre filtreleyin.
- İleti sayısı, haftalık sıklık, en yeni ileti veya ada göre sıralayın.
- Her satırda **Abonelikten Çık** düğmesine tıklayıp onay penceresinden isteğe bağlı olarak mevcut iletileri arşivleme, Çöp Kutusuna taşıma veya gelecekteki iletileri engelleme seçeneklerini işaretleyin.
- Birden fazla satırı seçerek toplu **İletileri arşivle**, **İletileri sil** veya **Gönderenleri engelle** işlemlerini uygulayın.

### İleti Okuma Ekranı Şeridi

Kendi posta kutunuzda `List-Unsubscribe` başlığı taşıyan bir iletiyi açtığınızda, gövdenin üzerinde kullanılan yöntemi, varsa DKIM doğrulama rozetini ve temizlik seçenekli onay penceresini açan kompakt bir şerit görünür.

Tüm abonelik durum kayıtları (`active`, `unsubscribed`, `manual_required`, `failed`) posta kutusu başına SQLite (`subscription_actions`) içinde saklanır. `localStorage` kullanılmaz.

## Yönetici Politikası (Admin Panel, CLI, MCP)

Sistem yöneticileri küresel politikayı servis yeniden başlatmadan canlı yönetir.

| Ayar                   | Varsayılan | Aralık / Açıklama                                                                              |
|------------------------|------------|------------------------------------------------------------------------------------------------|
| `enabled`              | `true`     | Webmail abonelik `endpoint`'lerini ve şeritlerini açar veya kapatır                            |
| `allow_one_click_http` | `true`     | Giden RFC 8058 HTTPS POST isteklerine izin verir                                               |
| `allow_mailto`         | `true`     | RFC 2369 `mailto:` fallback gönderimine izin verir                                             |
| `require_dkim`         | `true`     | Tek tıkla POST için kendi `Authentication-Results` `dkim=pass` ve `h=` kapsamını zorunlu kılar |
| `http_timeout_sec`     | `10`       | Giden POST başına `2` ile `30` saniye arası zaman aşımı                                        |
| `max_scan_messages`    | `2000`     | Posta kutusu başına taranacak son ileti sayısı (`100` ile `10000`)                             |
| `allow_internal_http`  | `false`    | Özel IP SSRF korumasını kapatır (yalnızca geliştirme/test için)                                |

### Admin Panel ve REST API

- Web arayüzü: **Ayarlar -> Sınırlar** (ve **Sınırlar**) altında **Bülten tek tıkla abonelikten çıkma (RFC 8058)** kartı (CSRF korumalı, yalnızca sistem yöneticileri).
- REST API:
  - `GET /admin/unsubscribe-settings`
  - `PUT /admin/unsubscribe-settings`

### CLI (`hermex-admin`)

```bash
hermex-admin -config /etc/hermex/config.json unsubscribe-settings
hermex-admin -config /etc/hermex/config.json unsubscribe-settings \
  --enabled=on --require-dkim=on --http-timeout=10 --max-scan=2000
```

### MCP Araçları

- `show_unsubscribe_settings` (sistem okuma)
- `set_unsubscribe_settings` (sistem yazma)
- `show_system_settings` yanıtında `unsubscribe_settings` anahtarı altında yer alır.

## Yatay Parite

Toplu arşivleme iletileri Archive klasörüne, toplu silme Deleted Items klasörüne taşır; gönderen engelleme ise kullanıcının dizin alıcı kurallarını günceller. IMAP, JMAP, EWS, ActiveSync, MAPI/HTTP ve SMTP teslimatı bu değişiklikleri yeniden başlatma olmadan anında uygular.

## Sorun Giderme

- **Tek tıkla rozeti görünmüyor:** Gelen iletide hem `List-Unsubscribe: <https://...>` hem `List-Unsubscribe-Post: List-Unsubscribe=One-Click` bulunduğundan ve kendi `Authentication-Results` başlığınızın `dkim=pass` raporlayıp `DKIM-Signature` `h=` listesinin iki başlığı da kapsadığından emin olun.
- **Abonelikten çıkarken HTTP 502:** Hedef sunucu 2xx dışı durum döndürmüş, yönlendirme yapmış, zaman aşımına uğramış veya global olmayan bir IP adresine çözümlenmiş olabilir. `webmail` günlüklerinde `unsubscribe-one-click` kaydını inceleyin ve `mailto:` ya da web bağlantısını kullanın.
- **HTTP 403 hatası:** Yönetici `unsubscribe_settings` içinde `enabled` ayarını kapatmış olabilir veya istek başka bir kullanıcının posta kutusunu hedeflemiştir.
