---
id: caldav-timezone-and-series-conflicts
title: CalDAV Zaman Dilimi Normalizasyonu ve Seri Kısmi Çakışma Raporu
sidebar_label: Zaman Dilimleri ve Seri Çakışmaları
description: Kanonik IANA VTIMEZONE normalizasyonu, RFC 4791/7809 zaman dilimi özellikleri, çoklu zaman dilimi DST önizlemesi ve oda/ekipman kısmi çakışma raporu.
keywords: [CalDAV, VTIMEZONE, RFC 7809, RFC 4791, DST, seri toplantı, kısmi çakışma, EXDATE, oda rezervasyonu]
---

# CalDAV Zaman Dilimi Normalizasyonu ve Seri Kısmi Çakışma Raporu

hermEX, gelen iCalendar zaman dilimlerini kanonik IANA tanımlarına çevirir ve oda veya ekipman kaynaklarına gönderilen seri toplantı davetlerini tarih bazında denetleyerek düzenleyene yalnızca çakışan tarihleri raporlar.

## Kanonik `VTIMEZONE` Normalizasyonu

- Windows adları (`W. Europe Standard Time`), istemci önekli kimlikler (`/mozilla.org/.../`, `/freeassociation.sourceforge.net/Tzfile/...`, `/citadel.org/.../`) ve eski IANA alias'ları (`US/Eastern`, `Europe/Kiev`, `Asia/Calcutta`, `Europe/Constantinople`) kanonik IANA adına çevrilir.
- Bilinen `VTIMEZONE` blokları güncel `tzdata` kurallarıyla `X-LIC-LOCATION`, `TZNAME`, `TZOFFSETFROM`, `TZOFFSETTO` ve `RRULE` (kural yıl içinde değişiyorsa açık geçiş bloklarıyla) yeniden üretilir.
- Tanınmayan özel `TZID` değerleri ve gömülü `VTIMEZONE` tanımları silinmeden korunur ve çözülemeyen zaman dilimi loglarında bildirilmeye devam eder.
- Satır içi `VTIMEZONE` kullanan listeli `EXDATE` ve `RDATE` satırlarında her tarih kendi yerel saat ofsetine göre hesaplanır; DST geçişinin iki tarafındaki istisnalar kaymaz.

## RFC 4791 ve RFC 7809 CalDAV Desteği

- Takvim koleksiyonlarında `CALDAV:calendar-timezone` (RFC 4791 §5.2.2) ve `CALDAV:calendar-timezone-id` (RFC 7809 §5.2) için `PROPFIND` ve `PROPPATCH` desteklenir.
- Geçersiz değerler `403 Forbidden` ve `valid-calendar-data` veya `valid-timezone` XML hatasıyla reddedilir.
- `GET` ve `REPORT` yanıtları `CalDAV-Timezones: F` başlığına (RFC 7809 §7.1) uyarak standart IANA `VTIMEZONE` bloklarını çıkarır, özel tanımları korur ve `Vary: CalDAV-Timezones` başlığını döndürür.
- `calendar-query` `REPORT`, floating zamanlar için `<C:timezone>` / `<C:timezone-id>` değerini kullanır ve seri `VEVENT` kayıtlarını `time-range` filtresi içinde genişletir.

## Seri Toplantı Kısmi Çakışma Raporu

Oda ve ekipman posta kutuları için `MeetingConfig` altında dört yeni ayar sunulur:

| Ayar                  | Admin REST / MCP                                           | CLI Bayrağı (`set-meeting-config`) | Varsayılan      | Açıklama                                                                     |
|-----------------------|------------------------------------------------------------|------------------------------------|-----------------|------------------------------------------------------------------------------|
| Kısmi seri kabulü     | `allowPartialSeriesAccept` / `allow_partial_series_accept` | `--allow-partial-series=on\|off`   | `false`         | Boş tarihleri kabul et, yalnızca çakışan tarihleri `EXDATE` ile çıkar.       |
| Maks. çakışan tarih   | `maxConflictInstances` / `max_conflict_instances`          | `--max-conflict-instances=N`       | `0`             | Çakışan tarih sayısı `N` değerini aşarsa tüm seriyi reddet (`0` = sınırsız). |
| Maks. çakışma yüzdesi | `maxConflictPercent` / `max_conflict_percent`              | `--max-conflict-percent=N`         | `0`             | Çakışma oranı `%N` değerini aşarsa tüm seriyi reddet (`0-100`).              |
| Çakışma tarama ufku   | `conflictHorizonDays` / `conflict_horizon_days`            | `--conflict-horizon-days=N`        | `0` (`180` gün) | Seri oluşumlarını tarama günü sayısı (maks. `730`).                          |

- Kısmi kabul kapalıyken (varsayılan) veya eşik aşıldığında tüm seri reddedilir ve iTIP `REPLY` metni ile `COMMENT` alanında **yalnızca** çakışan tarihler bildirilir.
- Kısmi kabul açık ve eşikler içindeyse boş tarihler kaynak takvimine yazılır, çakışan tarihler `EXDATE` ile çıkarılır ve düzenleyene kabul edilen ile reddedilen tarihleri içeren `ACCEPTED` yanıtı gönderilir.

## Webmail Arayüzü

- Etkinlik formunda süreli etkinlikler için açık IANA zaman dilimi seçici bulunur.
- `POST /api/v1/calendar/series-conflicts` seçili oda ve katılımcılardaki çakışan tarihleri (`MayReach` ve `freeBusyPerms` fail-closed kontrolüyle) listeler ve tek tıkla `exDates` içine ekleme imkânı verir.
- `POST /api/v1/calendar/timezone-preview` etkinliği katılımcı zaman dilimlerinde genişletip DST geçiş haftalarındaki saat kaymalarını önceden gösterir.
