---
id: privacy-image-proxy-tracker-blocker
title: Gizlilik Odaklı Uzak Görsel Proxy ve İzleme Pikseli Engelleyici
sidebar_label: Görsel Proxy ve İzleyici Engelleyici
description: HMAC imzalı Webmail uzak görsel proxy, otomatik 1x1 izleme pikseli engelleme, URL izleme parametresi temizliği ve yönetici politikalarıyla alıcı IP ve cihaz bilgisini koruma.
keywords: [görsel proxy, izleme pikseli engelleyici, gizlilik, utm temizliği, SSRF, webmail]
---

# Gizlilik Odaklı Uzak Görsel Proxy ve İzleme Pikseli Engelleyici

hermEX, Webmail içinde HTML iletileri görüntülerken alıcının IP adresini ve cihaz bilgisini gizleyen sunucu taraflı bir gizlilik katmanı sunar. Bilinen ve sezgisel izleme piksellerini temizler, bağlantılardaki izleme parametrelerini siler ve meşru uzak görselleri güvenli proxy üzerinden yükler.

## Nasıl Çalışır?

### HTML Yeniden Yazımı ve İzleyici Engelleme

Webmail bir HTML iletiyi açtığında (gerektiğinde S/MIME veya OpenPGP şifre çözme sonrasında) sunucu gövdeyi güvenli biçimde ayrıştırır ve dört işlem uygular:

1. **İzleyici engelleme:** Yerleşik izleyici domain'lerine (`sendgrid.net`, `list-manage.com`, `mailgun.net`, `mandrillapp.com`, `awstrack.me`, `hubspotemail.net`, `mailtrack.io` vb.), operatörün özel engelli domain listesine, izleyici path desenlerine (`/track/open`, `/wf/open`, `/pixel.gif`, `/beacon`, `/collect` vb.), `1x1` boyutlara veya gizli stillere (`display:none`, `visibility:hidden`, `opacity:0`) uyan `src`, `srcset`, `background` ve CSS `url(...)` kaynaklarını kaldırır. Özel izinli domain kayıtları yerleşik izleyici kurallarını geçersiz kılar.
2. **İzleme parametresi temizliği:** İşlevsel parametreleri ve fragment bilgisini koruyarak bilinen izleme anahtarlarını (`utm_*`, `hsa_*`, `trk_*`, `fbclid`, `gclid`, `dclid`, `msclkid`, `yclid`, `twclid`, `ttclid`, `li_fat_id`, `igshid`, `mc_cid`, `mc_eid`, `_hsenc`, `_hsmi`, `mkt_tok`, `oly_anon_id`, `oly_enc_id`, `vero_id`, `rb_clickid`, `s_cid`, `wickedid`, `spm`, `ref_src`, `ref_url`) siler.
3. **HMAC imzalı görsel proxy:** Meşru uzak `http://` ve `https://` görsel adreslerini (`cid:` ve `data:` gömülü görsellerine dokunmadan) `/api/v1/privacy/image-proxy?t=<token>` adresine çevirir. `token` 1 saat geçerlidir ve HMAC-SHA256 ile oturum açmış kullanıcıya bağlanır.
4. **Gizlilik şeridi özeti:** Engellenen izleyici sayısını, temizlenen parametre sayısını, proxy edilen görsel sayısını ve engellenen domain listesini döndürür. Webmail okuma ekranı bu özeti açılır domain detaylarıyla gösterir.

### Proxy Güvenlik Korumaları

`/api/v1/privacy/image-proxy` `endpoint`'i hiçbir zaman ham `?url=` parametresi kabul etmez:

- Etkin bir HttpOnly Webmail oturumu zorunludur (`401`), `token` imzası, süresi ve kullanıcı eşleşmesi doğrulanır (`403`).
- `Cookie`, `Authorization`, `Referer` ve `Accept-Language` başlıkları gönderilmez; nötr `User-Agent` (`hermEX-Image-Proxy/1.0`) kullanılır.
- İlk istek ve en fazla `3` HTTP yönlendirmesi SSRF kontrolünden geçer; loopback, link-local, RFC 1918 özel ağ, RFC 6598 paylaşılan alan, multicast ve global olmayan IP blokları (`allow_internal_http` açık olmadıkça) reddedilir.
- Yalnızca magic byte doğrulaması geçen raster görseller (`image/png`, `image/jpeg`, `image/gif`, `image/webp`, `image/avif`, `image/x-icon`) kabul edilir; HTML, JavaScript, SVG ve boyut sınırını aşan yanıtlar reddedilir.
- `block_1x1_at_fetch` açıkken PNG, JPEG ve GIF boyutları incelenir; `1x1` görseller `204 No Content` ve `X-Hermex-Tracker-Blocked: 1` ile engellenip `cache`'lenir.
- İzin verilen görseller `Content-Security-Policy: sandbox; default-src 'none'`, `X-Content-Type-Options: nosniff` ve `Referrer-Policy: no-referrer` başlıklarıyla sunulur.
- En fazla 256 kayıt ve 32 MiB ile sınırlı bellek içi TTL `cache` kullanılır.

## Webmail Kullanıcı Ayarları

Kullanıcı tercihleri posta kutusunda (`PrWebmailSettings`, asla `localStorage` değil) **Ayarlar -> Gizlilik ve Güvenlik** altında saklanır:

- **İzleme piksellerini ve parametrelerini engelle** (varsayılan: açık): Posta kutunuz için izleyici temizliğini açar veya kapatır.
- **Uzak görselleri her zaman tıklamayla yükle** (varsayılan: kapalı): Açıldığında proxy'li uzak görseller bile **Görselleri göster** tıklanana kadar gizli kalır (güvenli gönderenler hariç).

Hem birincil okuma ekranı hem In-Place Online Archive aynı sunucu taraflı korumayı ve kullanıcı tercihlerini uygular.

## Yönetici Politikası (Admin Panel, CLI, MCP)

Sistem yöneticileri küresel politikayı servis yeniden başlatmadan canlı yönetir.

| Ayar                    | Varsayılan | Aralık / Açıklama                                                         |
|-------------------------|------------|---------------------------------------------------------------------------|
| `enabled`               | `true`     | Webmail gizlilik katmanını açar veya kapatır                              |
| `proxy_remote_images`   | `true`     | Meşru uzak görselleri sunucu proxy üzerinden geçirir                      |
| `block_trackers`        | `true`     | İzleyici domain, path, `1x1` öğe ve gizli görselleri engeller             |
| `block_1x1_at_fetch`    | `true`     | İndirilen PNG/JPEG/GIF boyutlarını kontrol edip `1x1` pikselleri engeller |
| `strip_tracking_params` | `true`     | Bağlantı ve görsel URL'lerindeki izleme parametrelerini siler             |
| `max_image_bytes`       | `5242880`  | `65536` ile `20971520` byte arası (Web UI'de 1-20 MB)                     |
| `http_timeout_sec`      | `10`       | `2` ile `30` saniye arası zaman aşımı                                     |
| `cache_ttl_sec`         | `3600`     | `0` ile `86400` saniye arası (`0` `cache`'i kapatır)                      |
| `allow_internal_http`   | `false`    | Özel IP SSRF engelini kapatır (yalnızca geliştirme/test için)             |
| `custom_block_domains`  | `[]`       | En fazla 200 ek engelli izleyici domain'i (alt domain dahil)              |
| `custom_allow_domains`  | `[]`       | Yerleşik kuralları ezen en fazla 200 izinli domain                        |

### Admin Panel ve REST API

- Web arayüzü: **Ayarlar -> Sınırlar** (ve **Sınırlar**) altında **Gizlilik görsel proxy ve izleyici engelleyici** kartı (CSRF korumalı, yalnızca sistem yöneticileri).
- REST API:
  - `GET /admin/privacy-proxy-settings`
  - `PUT /admin/privacy-proxy-settings`

### CLI (`hermex-admin`)

```bash
hermex-admin -config /etc/hermex/config.json privacy-proxy-settings
hermex-admin -config /etc/hermex/config.json privacy-proxy-settings \
  --enabled=on --proxy-remote=on --block-1x1=on --strip-params=on \
  --http-timeout=10 --cache-ttl=3600 \
  --block-domains=track.partner.example --allow-domains=cdn.trusted.example
```

### MCP Araçları

- `show_privacy_proxy_settings` (sistem okuma)
- `set_privacy_proxy_settings` (sistem yazma)
- `show_system_settings` yanıtında `privacy_proxy_settings` anahtarı altında yer alır.

## Sorun Giderme

- **Uzak görselde HTTP 415:** Hedef sunucu raster görsel yerine HTML, SVG veya desteklenmeyen bir biçim döndürmüştür.
- **HTTP 204 yanıtı:** Görsel `1x1` piksel olarak tespit edilmiş (veya izleyici URL kuralına takılmış) ve `X-Hermex-Tracker-Blocked: 1` başlığıyla engellenmiştir. Yalnızca güvendiğiniz domain'i `custom_allow_domains` listesine ekleyin.
- **HTTP 502 hatası:** Hedef sunucu zaman aşımına uğramış, `max_image_bytes` sınırını aşmış, 3'ten fazla yönlendirme yapmış veya özel/loopback IP'ye çözümlenmiştir. `webmail` günlüklerinde `privacy-image-proxy` kaydını inceleyin.
