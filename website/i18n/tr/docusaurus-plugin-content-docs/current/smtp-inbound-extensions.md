# SMTP RRVS, NO-SOLICITING, XCLIENT ve greet_pause

hermEX, `relay_settings` üzerinden (Admin Panel, CLI ve MCP) yönetilen ve `hermex-mta` yeniden başlatılmadan canlı yüklenen dört gelen SMTP kontrolü sunar.

## RRVS (RFC 7293)

`RRVS`, geri dönüştürülmüş posta kutusu veya alias adreslerine hassas iletilerin yanlış teslim edilmesini önler.

- `users.valid_since` ve `aliases.valid_since` sütunları kullanıcı veya alias oluşturulduğunda Unix saniye zaman damgasını saklar. İlgisiz alias ekleme/silme işlemleri korunan alias'ların `valid_since` değerini sıfırlamaz.
- `0182` migration öncesi mevcut satırlarda `valid_since = 0` (bilinmiyor) kalır.
- RFC 2142 rol hesapları (`postmaster`, `abuse`, `hostmaster`, `webmaster`, `noc`, `security`, `usenet`, `news`, `uucp`, `ftp`, `mailer-daemon`) muaftır.
- Hatalı zaman damgası (RFC 7293 §3.1 gereği kesirli saniye dahil) veya geçersiz aksiyon `501 5.5.4` ile reddedilir.
- Gönderenin belirttiği tarihten sonra atanmış adresler `550 5.7.17 mailbox owner has changed` ile reddedilir.
- Bilinmeyen zaman damgaları (`valid_since = 0`) varsayılan olarak kabul edilir; `rrvs_reject_unknown` açılırsa `550 5.7.19` döner.
- Hem `RCPT TO ... RRVS=` parametresi hem `Require-Recipient-Valid-Since:` başlığı değerlendirilir (SMTP uzantısı kullanılan alıcılarda başlık yok sayılır).

## NO-SOLICITING (RFC 3865)

- Varsayılan olarak `no_soliciting_enabled = false` ve `no_soliciting_keywords = []` şeklindedir (RFC 3865 §2.8 uyarınca varsayılan filtre kelimesi yoktur).
- Açıldığında `EHLO` yanıtında `NO-SOLICITING` (keyword tanımlıysa virgülle ayrılmış listeyle) duyurulur.
- `MAIL FROM ... SOLICIT=` RFC 3865 §2.2 ABNF kurallarına (`<= 1000` karakter, boşluksuz) göre doğrulanır.
- Eşleşen `SOLICIT=` parametreleri `RCPT TO` aşamasında, eşleşen `Solicitation:` başlıkları `DATA`/`BDAT` aşamasında `550 5.7.1 SOLICIT=<eşleşen>` ile reddedilir.
- Eşleşmeyen `SOLICIT=` keyword değerleri RFC 3865 §2.6 uyarınca `Received:` yorum alanına yazılır.

## XCLIENT (Postfix Protokolü)

- Varsayılan olarak kapalıdır (`xclient_trusted_cidrs: []`, `xclient_allow_login: false`).
- Yalnız `xclient_trusted_cidrs` içindeki güvenilir proxy'lere `EHLO` yanıtında duyurulur (LMTP'de kapalıdır). Yetkisiz eşlere `550 5.7.1` döner.
- `NAME`, `ADDR` (IPv4 veya `IPV6:<adres>`), `PORT`, `PROTO` (`SMTP`/`ESMTP`), `HELO`, `DESTADDR`, `DESTPORT` ve `LOGIN` niteliklerini RFC 1891 xtext çözümüyle destekler.
- `LOGIN`, `xclient_allow_login = true` olmadıkça `550 5.7.1` ile reddedilir.
- `ADDR` bir kez ayarlandıktan sonra aynı oturumda ikinci `XCLIENT` komutu `550 5.7.1` ile reddedilir.
- Geçerli `XCLIENT` önceki işlem durumunu sıfırlar ve `220 <hostname> ESMTP hermEX` yanıtı döner.

## greet_pause (Sendmail Tarzı)

- Varsayılan olarak kapalıdır (`greet_pause_ms: 0`, geçerli aralık `0..15000`).
- Yalnız plaintext port 25 bağlantılarında çalışır; submission (587), LMTP, örtük TLS ve `greet_pause_exempt_cidrs` adresleri muaftır.
- `220` karşılaması öncesi `greet_pause_ms` kadar bekler; bu sürede veri gönderen botları `554 5.7.1 pre-greeting traffic rejected` ile kesip `ipdefense` kaydına ekler.

## Admin Panel, CLI ve MCP

- **Admin Panel**: Anti-spam ve relay ayarları (`/admin/ui/antispam`, Relay bölümü).
- **CLI**:

```bash
hermex-admin -config /etc/hermex/config.json set-relay-settings \
  --rrvs=on --rrvs-reject-unknown=off \
  --no-soliciting=on --no-soliciting-keywords=com.example:ADV \
  --xclient-trusted-cidrs=127.0.0.1/32 --xclient-allow-login=off \
  --greet-pause-ms=2000 --greet-pause-exempt-cidrs=127.0.0.1/32
```

- **MCP**: `set_relay_settings` (ve `show_system_settings` altında `relay`).
- Webmail ve DNS ayarları bu kontrollerden etkilenmez.
