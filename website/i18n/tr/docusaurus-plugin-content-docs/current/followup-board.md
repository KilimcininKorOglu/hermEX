---
id: followup-board
title: Takip Panosu (Mini Kanban)
sidebar_label: Takip Panosu
sidebar_position: 40
description: Bayraklı ve takip gerektiren e-postaları posta kutusu kategorileri ve takip bayraklarıyla Yapılacak, Beklemede ve Tamamlandı sütunlarında yönetin.
keywords: [hermEX takip panosu, mini kanban, kategori etiketi, takip bayrağı]
---

# Takip Panosu (Mini Kanban)

Takip Panosu, işlem gerektiren e-postaları ayrı bir posta kutusu tablosu açmadan üç sütunda (`Yapılacak`, `Beklemede`, `Tamamlandı`) düzenler. Her pano taşıma işlemi standart posta kutusu kategori etiketlerini (`PidNameKeywords`) ve takip bayraklarını (`MS-OXOFLAG`) günceller; böylece Webmail, IMAP, EWS, MAPI ve ActiveSync aynı veriyi görür.

## Eşitleme Davranışı

- **Pano etiketleri:** Sütunlar yapılandırılabilir üç kategori etiketiyle temsil edilir (varsayılan: `Board: Todo`, `Board: Waiting`, `Board: Done`). Taşıma işlemi yalnız pano etiketlerini değiştirir; diğer kullanıcı etiketleri korunur.
- **Takip bayrakları:** `sync_followup_flag` etkin olduğunda:
  - `Yapılacak` veya `Beklemede` sütununa taşıma işlemi `FlagStatusFlagged` (IMAP `\Flagged`) bayrağını açar ve renk seçili değilse `Yapılacak` için kırmızı, `Beklemede` için sarı rengi atar.
  - `Tamamlandı` sütununa taşıma işlemi `FlagStatusComplete` değerini yazar ve IMAP `\Flagged` bayrağını temizler.
  - Kartı panodan çıkarma (`none`) işlemi pano etiketlerini siler ve takip bayrağını temizler.
- **Bayraklı iletiler:** `include_flagged` etkinse pano etiketi olmayan bayraklı iletiler otomatik olarak `Yapılacak` sütununda görünür.
- **Kapsam ve yetkiler:** Pano; Gelen Kutusu, Arşiv, Gönderilmiş ve özel kullanıcı klasörlerini tarar, salt-okunur RSS klasörlerini hariç tutar. Salt-okunur RSS klasörlerinde taşıma işlemi reddedilir (`403 Forbidden`). Paylaşılan posta kutularında okuma için `FrightsReadAny`, taşıma için yazma yetkisi zorlanır.

## Webmail Endpoint'leri

| Method | Path                      | Amaç                                                                  |
|--------|---------------------------|-----------------------------------------------------------------------|
| `GET`  | `/api/v1/kanban/settings` | Geçerli takip panosu politikasını döndürür                            |
| `GET`  | `/api/v1/kanban/board`    | `todo`, `waiting` ve `done` sütunlarını döndürür (`?owner=` destekli) |
| `POST` | `/api/v1/kanban/move`     | Bir iletiyi `todo`, `waiting`, `done` veya `none` sütununa taşır      |

## Admin Panel, CLI ve MCP Paritesi

Sistem yöneticileri global politikayı **Admin Panel -> Sınırlar ve Politikalar -> Takip panosu (Mini Kanban)** kartından yönetir.

### REST API

- `GET /admin/kanban-settings`
- `PUT /admin/kanban-settings`

Doğrulama; boş olmayan, büyük/küçük harf duyarsız olarak birbirinden farklı etiketleri (her biri en fazla 64 bayt) ve `10` ile `500` arasında `max_items` değerini zorunlu kılar.

### CLI

```bash
hermex-admin -config /etc/hermex/config.json kanban-settings
hermex-admin -config /etc/hermex/config.json kanban-settings \
  --enabled=on --sync-flag=on --include-flagged=on \
  --todo-label="Board: Todo" --waiting-label="Board: Waiting" --done-label="Board: Done" \
  --max-items=200
```

`show-system-settings` çıktısı da `kanban_settings` anahtarını içerir.

### MCP

- `show_kanban_settings`
- `set_kanban_settings`
- `show_system_settings` (`kanban_settings` anahtarını içerir)
