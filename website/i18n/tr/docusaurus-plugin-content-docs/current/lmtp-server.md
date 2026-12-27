---
title: LMTP Sunucusu (RFC 2033)
sidebar_label: LMTP Sunucusu
---

# LMTP Sunucusu (RFC 2033)

`hermex-mta`, Postfix, Exim ve dahili küme pod'larından yerel ve küme içi posta kutularına eşzamanlı teslimat için RFC 2033 LMTP dinleyicisi sunar.

## Protokol Davranışı

- **Port kısıtı**: Başlangıçta RFC 2033 bölüm 5 gereği TCP port `25` reddedilir. `install.sh` varsayılan olarak yalnızca loopback arayüzüne (`127.0.0.1:24`) bağlar.
- **Yalnızca LHLO**: Bağlantılar `220 <hostname> LMTP hermEX` ile karşılanır. `HELO` ve `EHLO` komutları `500 5.5.1 command not allowed in LMTP; use LHLO` yanıtı döndürür.
- **Duyurulan özellikler**: `PIPELINING`, `ENHANCEDSTATUSCODES`, `8BITMIME`, `SMTPUTF8`, `CHUNKING`, `BINARYMIME`, `MT-PRIORITY`, `DSN`, `DELIVERBY`, `LIMITS`, `SIZE`, `STARTTLS`, `REQUIRETLS` ve TLS sonrası `AUTH`. `FUTURERELEASE` LMTP üzerinde duyurulmaz.
- **Alıcı bazlı yanıtlar**: `DATA` `.` veya `BDAT <n> LAST` sonrasında kabul edilen her `RCPT` komutu için aynı sırada (yinelenen alıcılar dahil) bir RFC 3463 yanıtı yazılır ve hemen gönderilir.
- **Harici relay kapalı**: Barındırılan domain'ler dışındaki alıcılar başarılı `AUTH` sonrasında bile `550 5.7.1 relay denied` ile reddedilir.
- **Tam teslimat hattı**: Kabul edilen LMTP iletileri antispam, ClamAV, otomatik etiketleme, DLP, Anti-BEC, transport kuralları, merkezi imzalar, Sieve, kota, genel klasörler, message trace, journaling, VERP/raporlar ve Autocrypt aşamalarından geçer.

## Yapılandırma ve Dinamik İlke

Dinleme adresleri `config.json` içinde tutulur:

- `lmtp_addr`: Düz metin + `STARTTLS` TCP dinleme adresi (`install.sh` varsayılanı `127.0.0.1:24`; boş değer dinleyiciyi kapatır).
- `lmtps_addr`: İsteğe bağlı implicit-TLS dinleme adresi (boş değer kapalı tutar; TLS sertifikası ve anahtarı gerektirir).

Çalışma zamanı ilkesi MariaDB (`lmtp_settings`) içinde saklanır ve `hermex-mta` tarafından yeniden başlatma olmadan dakikada bir okunur. Varsayılanlar fail-closed olarak tanımlıdır:

- `enabled`: `false` (bağlantıda `421 4.3.2 LMTP service disabled` döner).
- `auth_required`: `true` (SMTP yetkili dizin hesabı veya `internal_pod_secret` ile `hermex-lmtp` / `lmtp` kullanıcısı kabul edilir).
- `require_tls`: `true` (`MAIL FROM` öncesi `STARTTLS` veya implicit TLS ister).
- `allowed_cidrs`: `[]` (boş liste bağlı socket'e erişen istemcilere izin verir; dolu liste dışındaki istemcileri `421 4.7.1 client not allowed` ile reddeder).

## Pod'lar Arası Teslimat

Uzak pod alıcılarına teslimatta `hermex-mta`, önce hedef pod'un `servers.internal_lmtp_addr` adresine RFC 2033 LMTP (`STARTTLS` ve `AUTH PLAIN hermex-lmtp`) ile bağlanmayı dener. Adres boşsa veya bağlantı/pre-`DATA` aşaması başarısız olursa `POST /_internal/cluster/deliver` HTTP yoluna geri döner.

## Yönetim (UI, REST, CLI, MCP)

- **Admin Panel**: **Ayarlar** (`/admin/ui/settings`), **Teslimat** sekmesi, **LMTP sunucusu** kartı.
- **REST API**: `GET /admin/lmtp/settings` ve `PUT /admin/lmtp/settings` (yalnızca sistem yöneticisi).
- **CLI**: `show-lmtp-settings` ve `set-lmtp-settings --enabled=on|off --auth-required=on|off --require-tls=on|off --allowed-cidrs=127.0.0.1/32`.
- **MCP**: `show_lmtp_settings` ve `set_lmtp_settings`.

## Postfix ve Exim Örnekleri

Postfix `main.cf`:

```text
virtual_transport = lmtp:inet:127.0.0.1:24
```

Exim router ve transport:

```text
hermex_lmtp:
  driver = smtp
  protocol = lmtp
  hosts = 127.0.0.1
  port = 24
  allow_localhost = true
```
