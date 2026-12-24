---
title: CalDAV Calendar Proxy ve RSCALE
---

# CalDAV Calendar Proxy ve Gregoryen Dışı Yineleme (RSCALE)

hermEX; Apple Calendar ve iOS uyumlu `calendar-proxy-read` / `calendar-proxy-write` yetki keşfi ile RFC 7529 `RSCALE` Gregoryen dışı yinelenen etkinlik desteğini CalDAV, JMAP ve Webmail katmanlarında sunar.

## Calendar Proxy Keşfi

Her kullanıcı principal kaynağı iki sanal proxy grubu yayınlar:

- `/dav/principals/<email>/calendar-proxy-read/` (`FrightsReadAny | FrightsFreeBusySimple | FrightsFreeBusyDetailed`)
- `/dav/principals/<email>/calendar-proxy-write/` (okuma yetkilerine ek olarak `FrightsCreate | FrightsEditOwned | FrightsEditAny | FrightsDeleteOwned | FrightsDeleteAny`)

İstemciler `PROPFIND` ile `calendar-proxy-read-for`, `calendar-proxy-write-for` ve `group-member-set` özelliklerini sorgular; yetkili sahipler `PROPPATCH` ile `group-member-set` üyeliğini günceller.

## Gregoryen Dışı Yineleme (`RSCALE`, RFC 7529)

`CALDAV:supported-rscale-set` aşağıdaki CLDR takvim sistemlerini duyurur:

- `GREGORIAN`
- `ISLAMIC-CIVIL` (`ISLAMICC` alias dahil)
- `ISLAMIC-TBLA`
- `HEBREW`
- `ETHIOPIC`
- `COPTIC`
- `PERSIAN`

`RRULE` tanımları `RSCALE=<sistem>` ve isteğe bağlı `SKIP=OMIT|BACKWARD|FORWARD` parametrelerini destekler. Geçersiz veya desteklenmeyen takvim sistemleri CalDAV, JMAP ve Webmail takvim API'larında reddedilir.

## Doğrulama

- Canlı E2E: `scripts/e2e/caldav_proxy_rscale_test.py` betiği proxy keşfi, üyelik güncelleme/temizleme, `supported-rscale-set` ve `RSCALE` gidiş-dönüşünü doğrular.
