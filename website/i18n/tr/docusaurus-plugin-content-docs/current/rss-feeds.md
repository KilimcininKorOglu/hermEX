---
id: rss-feeds
title: RSS ve Atom Haber Akışı Klasörleri
sidebar_label: RSS Akışları
sidebar_position: 38
description: RSS 2.0, RSS 1.0 (RDF) ve Atom 1.0 akışlarını SSRF koruması altında salt-okunur posta kutusu klasörlerinde takip edin.
keywords: [hermEX RSS, Atom akışları, salt-okunur klasör, SSRF koruması, sürüm notları]
---

# RSS ve Atom Haber Akışı Klasörleri

Kullanıcılar Webmail üzerinden RSS 2.0, RSS 1.0 (RDF) ve Atom 1.0 akışlarına abone olabilir. Her abonelik, posta kutusundaki üst düzey **RSS Feeds** klasörü altında gerçek bir salt-okunur alt klasör olarak oluşturulur. Bu sayede içerikler Webmail, IMAP, EWS, MAPI ve JMAP istemcilerinden okunabilir.

## Akış Klasörlerinin Çalışma Şekli

- Abonelikler posta kutusu deposunda diğer klasörlerle birlikte saklanır.
- Üst düzey **RSS Feeds** kök klasörü normal klasör silme çağrılarıyla silinemez.
- Tüm RSS klasörleri `AppendMessage`, `CopyMessage`, `MoveMessage` ve `.eml`/`.mbox` içe aktarma işlemlerini salt-okunur hatasıyla reddeder (Webmail API üzerinde `403 Forbidden`).
- XML parser özel `<!ENTITY` tanımlarını reddeder, `http(s)` dışı bağlantıları temizler ve MIME başlıklarındaki CR/LF/NUL karakterlerini kaldırır.
- HTML ileti gövdeleri Webmail HTML sanitizer katmanından geçirilerek gösterilir.
- Arka plan senkronizasyonu koşullu HTTP istekleri (`If-None-Match` ve `If-Modified-Since`) gönderir ve tanımlı sınırın üzerindeki eski öğeleri temizler.

## SSRF Koruması

Tüm dış akış istekleri ilk URL'yi, her yönlendirme adımını (en fazla 3 yönlendirme) ve çözümlenen DNS adreslerini ortak SSRF koruma katmanıyla doğrular. Varsayılan olarak HTTPS dışı URL'ler, loopback adresleri, RFC 1918 özel ağ aralıkları, link-local, CGNAT, NAT64 ve 6to4 adresleri engellenir.

`allow_internal_http` ayarı yalnızca güvenilir ve izole test ortamları için etkinleştirilmelidir.

## Webmail Endpoint'leri

| Yöntem   | Yol                              | Amaç                                          |
|----------|----------------------------------|-----------------------------------------------|
| `GET`    | `/api/v1/rss/settings`           | Geçerli akış politikası sınırlarını döndürür  |
| `GET`    | `/api/v1/rss/feeds`              | Okunmamış sayılarıyla abone akışları listeler |
| `POST`   | `/api/v1/rss/feeds`              | Akış ekler ve ilk senkronizasyonu çalıştırır  |
| `PUT`    | `/api/v1/rss/feeds/{id}`         | Akış adını veya yenileme aralığını günceller  |
| `DELETE` | `/api/v1/rss/feeds/{id}`         | Aboneliği ve klasörünü siler                  |
| `POST`   | `/api/v1/rss/feeds/{id}/refresh` | Tek bir akışı hemen yeniler                   |
| `POST`   | `/api/v1/rss/refresh-all`        | Posta kutusundaki tüm akışları yeniler        |

`GET /api/v1/mailboxes` yanıtı kök klasörü `readOnly: true, kind: "rss-root"`, her abone akış klasörünü ise `readOnly: true, kind: "rss"` olarak işaretler.

## Yönetim Paneli, CLI ve MCP Paritesi

Sistem yöneticileri genel RSS politikasını **Yönetim Paneli -> Limitler ve Politikalar -> RSS / Atom Akışları** bölümünden yönetir.

### REST API

- `GET /admin/rss-settings`
- `PUT /admin/rss-settings`

### CLI

```bash
hermex-admin -config /etc/hermex/config.json rss-settings show
hermex-admin -config /etc/hermex/config.json rss-settings set \
  --enabled=on \
  --allow-internal-http=off \
  --http-timeout=10 \
  --min-refresh=300 \
  --default-refresh=3600 \
  --max-bytes=5242880 \
  --max-feeds=20 \
  --max-items=50
```

### MCP Araçları

- `show_rss_settings`
- `set_rss_settings`
- `show_system_settings` (`rss_settings` alanını içerir)
