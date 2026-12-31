---
title: Zamanlanmış SQLite Bütünlük ve WAL Bakımı
sidebar_label: SQLite Bakımı
---

# Zamanlanmış SQLite Bütünlük ve WAL Bakımı

hermEX her posta kutusunu iki SQLite WAL veritabanında (`objects.sqlite3` ve `imapindex.sqlite3`) saklar. Yöneticiler tek sunuculu ve çoklu pod kurulumlarda yıkıcı olmayan bütünlük denetimlerini, FTS5 arama indeksi doğrulamasını ve WAL checkpoint bakımını elle veya zamanlanmış olarak çalıştırabilir.

## Güvenli Varsayılanlar ve Yıkıcı Olmayan Politika

- **Önce salt-okunur inceleme**: Her çalıştırma iki SQLite veritabanında `PRAGMA integrity_check` yürütür, çapraz tablo tutarlılığını (`orphan-index-row`, `missing-index-row`) doğrular, isteğe bağlı olarak `cid` içerik dosyalarını denetler ve `message_fts` tablosu varsa FTS5 `integrity-check` çalıştırır.
- **WAL checkpoint modları**:
  - `passive` (varsayılan): etkin okuyucu ve yazıcıları engellemeden çevrimiçi `PRAGMA wal_checkpoint(PASSIVE)` çalıştırır.
  - `truncate`: exclusive kilit alarak `PRAGMA wal_checkpoint(TRUNCATE)` çalıştırır; meşgul posta kutuları atlanır ve `mailboxes_busy` sayacına işlenir.
  - `off`: WAL checkpoint adımını atlar.
- **İsteğe bağlı güvenli onarımlar**: `auto_repair` yetim veya eksik IMAP indeks satırlarını onarır (`RepairMailbox`), `auto_rebuild_fts` bozuk FTS5 indekslerini exclusive kilit altında yeniden oluşturur (`RebuildSearchIndex`) ve `fts_optimize` sağlıklı denetimlerden sonra FTS5 `optimize` çalıştırır. Üçü de varsayılan olarak kapalıdır (`false`).
- **Otomatik yıkıcı onarım yok**: `RecoverMailboxDatabases` zamanlanmış veya UI/API/MCP bakım çalıştırmalarında hiçbir zaman otomatik çağrılmaz. Hasarlı veritabanı dosyaları `corrupt-database` veya `unreadable-database` olarak raporlanır; yönetici gerektiğinde `hermex-admin check-mailbox <email> --recover` komutunu açıkça çalıştırır.

## Çoklu Pod Yürütme

- **Zamanlanmış çalıştırmalar**: Her `hermex-admin` podu kendi döngüsünü çalıştırır (node kimliğine göre `LockSQLiteMaintenance`), kendi yerel posta kutularını tarar (`MaildirsByHomeserver`), `sqlite_maintenance_runs` tablosuna pod başına bir özet satırı yazar ve `retention_days` süresinden eski kayıtları temizler.
- **Elle çalıştırmalar**: Yönetim Paneli, REST API, CLI veya MCP üzerinden `target_email` boş bırakılarak başlatılan çalıştırmalar imzalı Pod-Bridge RPC (`AdminOps` op `sqlite_maintenance`) üzerinden tüm etkin cluster podlarına dağıtılır. `target_email` verilirse yalnızca o posta kutusunun barındırıldığı pod çalışır.

## Yönetim (UI, REST, CLI, MCP)

- **Yönetim Paneli**: **Posta kutusu hataları** (`/admin/ui/mailbox-failures`) sayfasını açın. **SQLite bakımı** kartı merkezi günlük kaydı kapalı olsa bile kullanılabilir. Salt-okunur sistem yöneticileri ayarları ve çalıştırma geçmişini görebilir; tam sistem yöneticileri ayarları güncelleyebilir, denetim başlatabilir ve kayıt silebilir.
- **REST API**:
  - `GET /admin/sqlite-maintenance/settings`, `PUT /admin/sqlite-maintenance/settings`
  - `POST /admin/sqlite-maintenance/run`
  - `GET /admin/sqlite-maintenance/runs`, `GET /admin/sqlite-maintenance/runs/{id}`, `DELETE /admin/sqlite-maintenance/runs/{id}`
- **CLI (`hermex-admin`)**:
  - `sqlite-maintenance-settings`
  - `set-sqlite-maintenance-settings [--enabled=on|off] [--interval-minutes=N] [--wal-mode=off|passive|truncate] [--auto-repair=on|off] [--auto-rebuild-fts=on|off] [--fts-optimize=on|off] [--check-content=on|off] [--retention-days=N]`
  - `run-sqlite-maintenance [--email=<addr>] [--wal-mode=off|passive|truncate] [--auto-repair=on|off] [--auto-rebuild-fts=on|off] [--fts-optimize=on|off] [--check-content=on|off]`
  - `list-sqlite-maintenance-runs [--node-id=<id>] [--status=ok|findings|error] [--limit=N]`
  - `show-sqlite-maintenance-run <id>`
  - `delete-sqlite-maintenance-run <id>`
- **MCP**: `show_sqlite_maintenance_settings`, `set_sqlite_maintenance_settings`, `run_sqlite_maintenance`, `list_sqlite_maintenance_runs`, `show_sqlite_maintenance_run`, `delete_sqlite_maintenance_run`.

## Doğrulama Sınırları

- `interval_minutes`: `15` ile `10080` arası (varsayılan `360`).
- `wal_checkpoint_mode`: `off`, `passive` veya `truncate` (varsayılan `passive`).
- `retention_days`: `1` ile `365` arası (varsayılan `30`).
- `enabled`: varsayılan `false`.
- `check_content_files`: varsayılan `true`.
