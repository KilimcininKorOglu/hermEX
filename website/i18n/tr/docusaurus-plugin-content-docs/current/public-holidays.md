# Resmi Tatil Takvimi Paketleri

hermEX, Webmail ve CalDAV üzerinde ülke bazlı salt-okunur resmi tatil takvimleri sunar. Tatil paketleri Ekip OOO panosundan ve posta kutusu depolamasından bağımsızdır: kayıtlar MariaDB içinde tutulur ve kullanıcı posta kutularına kopyalanmadan dinamik olarak sunulur.

## Gömülü Katalog

Şema kurulumunda `2024` ile `2035` yıllarını kapsayan 20 ülke paketi idempotent olarak eklenir:

`TR`, `US`, `GB`, `DE`, `FR`, `NL`, `ES`, `IT`, `AT`, `CH`, `BE`, `PL`, `SE`, `NO`, `DK`, `CA`, `AU`, `JP`, `AE`, `SA`.

- Tüm gömülü kayıtlar `TRANSP:TRANSPARENT` ve `CLASS:PUBLIC` özellikli tam gün RFC 5545 `VEVENT` girdileridir; bu nedenle Free/Busy sorgularını bloklamazlar.
- `TR` paketi ulusal bayramları, yarım gün arife kayıtlarını (`28 Ekim` ve dini bayram arifeleri) ve 2035 yılına kadar Diyanet takvimine uygun Ramazan ve Kurban Bayramı tarihlerini (2033 yılındaki iki Ramazan Bayramı dahil) içerir.
- `AE` ve `SA` için gelecek hicri bayram tarihleri astronomik tahmine dayanır; hilal gözlemine göre kayma olursa özel `.ics` içe aktarımıyla güncellenebilir.
- Gömülü paketler sistem yöneticisi tarafından devre dışı bırakılabilir ancak silinemez. Kapalı durumu yeniden başlatmalar boyunca korunur.

## Domain Varsayılanları ve Kullanıcı Tercihleri

1. **Sistem kataloğu (`holiday_packs`)**: Yöneticiler paketleri açıp kapatabilir veya özel `.ics` paketleri (`DE-BY`, `US-CA` gibi bölge kodları dahil) yükleyebilir.
2. **Domain varsayılanları (`domain_holiday_packs`)**: Domain yöneticileri domain kullanıcılarında varsayılan olarak görünecek etkin paketleri seçer.
3. **Kullanıcı seçimleri (`user_holiday_subscriptions`)**: Kullanıcılar Webmail üzerinden domain varsayılanını gizleyebilir, ek ülke paketi açabilir veya rengini değiştirebilir.

## CalDAV Erişimi

Etkin paketler kullanıcının takvim kök dizininde (`/dav/calendars/<user>/`) sanal salt-okunur koleksiyon olarak görünür:

```text
/dav/calendars/<user>/holidays-<code>/
/dav/calendars/<user>/holidays-<code>/<uid>.ics
```

- Desteklenen metotlar: `OPTIONS`, `PROPFIND` (`Depth: 0` / `1`), `GET`, `HEAD` ve `REPORT` (`calendar-query`, `calendar-multiget`, `sync-collection`, `free-busy-query`).
- `DAV:current-user-privilege-set` yalnız `DAV:read`, `DAV:read-current-user-privilege-set` ve `CALDAV:read-free-busy` izinlerini duyurur.
- Yazma istekleri (`PUT`, `DELETE`, `PROPPATCH`, `MKCALENDAR`, `MKCOL`, `COPY`, `MOVE`, `POST`, `ACL`) ve `holidays-*` adıyla koleksiyon oluşturma girişimleri `403 Forbidden` (`DAV:need-privileges`) döner.
- `sync-collection`, paket sürüm sayacına bağlı `hermex:holiday:<version>` `token` değerini kullanır; meta veri güncellemesi veya `.ics` içe aktarımında sürüm artar.
- Başka bir kullanıcının `holidays-<code>` yoluna yapılan istekler `403 Forbidden` döner.

## Webmail

**Takvim** ekranındaki **Resmi tatiller** düğmesiyle ülke paketlerini açıp kapatabilir, renk seçebilir, `.ics` indirebilir veya CalDAV bağlantısını kopyalayabilirsiniz.

- `GET /api/v1/calendar/holidays/packs`
- `PUT /api/v1/calendar/holidays/subscriptions` (`{"code":"TR","enabled":true,"color":"#e11d48"}`)
- `GET /api/v1/calendar/holidays/packs/{code}/ics`

`GET /api/v1/calendar/events` yanıtındaki tatil kayıtları `calendarId: "holiday:<code>"`, `holidayCode`, `readOnly: true` ve `busyStatus: 0` alanlarını taşır.

## Admin UI, REST API, CLI ve MCP

- **Admin UI**: Sistem kataloğu ve özel `.ics` yükleme **Sınırlar > Resmi tatil paketleri** (`/admin/ui/limits`) altındadır. Domain varsayılanları **Domainler > [Domain] > Politika > Varsayılan resmi tatiller** altındadır.
- **REST API**:
  - `GET /admin/holiday-packs` (isteğe bağlı `?enabled=1`; domain yöneticileri yalnız etkin paketleri görür)
  - `PUT /admin/holiday-packs/{code}` (sistem yöneticisi)
  - `POST /admin/holiday-packs/import` (sistem yöneticisi; JSON `{code, name, native_name, timezone, default_color, ics}`, en fazla 5 MiB / 2000 kayıt)
  - `GET /admin/holiday-packs/{code}/ics`
  - `DELETE /admin/holiday-packs/{code}` (sistem yöneticisi; yalnız özel paketler)
  - `GET /admin/domains/{domainID}/holiday-packs`
  - `PUT /admin/domains/{domainID}/holiday-packs` (`{"codes":["TR","US"]}` veya `{"packs":[{"pack_code":"TR","color":"#e11d48"}]}`)
- **CLI (`hermex-admin`)**:
  - `holiday-packs list`
  - `holiday-packs enable <code>` / `holiday-packs disable <code>`
  - `holiday-packs export <code>`
  - `holiday-packs import --code=<code> --name=<ad> --file=<dosya> [--native-name=] [--timezone=] [--color=]`
  - `holiday-packs delete <code>`
  - `domain-holiday-packs <domain-veya-id> [--codes=TR,US]`
- **MCP**:
  - `list_holiday_packs`, `set_holiday_pack_status`, `import_holiday_pack`, `export_holiday_pack_ics`, `delete_holiday_pack`, `show_domain_holiday_packs`, `set_domain_holiday_packs`.

## DNS

Resmi tatil paketleri için DNS kaydı gerekmez.
