---
id: benchmarking
title: Yük Testi ve Kapasite Planlama (hermex-bench)
sidebar_label: Yük Testi (Benchmark)
description: SMTP, IMAP, JMAP, EAS, EWS ve Webmail üzerinde p95 gecikme, SQLite kilit çekişmesi ve MariaDB IOPS ölçen güvenli yük testi aracı.
keywords: [hermex-bench, yük testi, kapasite planlama, p95, SQLite kilit çekişmesi, MariaDB IOPS]
---

# Yük Testi ve Kapasite Planlama (`hermex-bench`)

`hermex-bench`, bağımsız CLI (`/usr/local/bin/hermex-bench`), `hermex-admin bench`, Admin Panel (**Canlı durum**), Admin REST API ve MCP arasında ortak çalışan yerleşik yük üretici ve kapasite planlama aracıdır.

Altı protokol (`smtp`, `imap`, `jmap`, `eas`, `ews`, `webmail`) üzerinde gerçek ağ trafiği çalıştırır ve p50/p95/p99 gecikmelerini şu metriklerle eşleştirir:

- **MariaDB IOPS ve kilit beklemeleri:** Çalışma öncesi ve sonrası `SHOW GLOBAL STATUS` farkları (`Innodb_data_reads`, `Innodb_data_writes`, `Innodb_data_fsyncs`, satır throughput, `Questions`, `Slow_queries`, `Innodb_row_lock_waits`) ve `information_schema.PROCESSLIST` örneklemesi.
- **SQLite ve flock kilit çekişmesi:** Daemon `/metrics` `endpoint`'lerinden okunan farklar (`hermex_sqlite_busy_total`, `hermex_sqlite_contention_total`, `hermex_sqlite_lock_wait_seconds_total`, `hermex_sqlite_flock_busy_total`, `hermex_sqlite_flock_contention_total`) ve isteğe bağlı izole geçici WAL testi.

## Güvenlik Varsayılanları

- Varsayılan olarak salt-okunur işlemler çalışır (`SMTP NOOP`, `IMAP EXAMINE/STATUS`, `JMAP Mailbox/get + Email/query`, `EAS FolderSync SyncKey=0`, `EWS GetFolder`, `Webmail login + mailboxes + inbox + logout`).
- `SMTP DATA` gibi veri yazan işlemler için `--allow-write` (`--from` ve `--to` ile birlikte) zorunludur.
- Loopback dışı hedefler `--confirm-target` verilmeden reddedilir.
- Yerel geçici SQLite testi (`--sqlite-bench-dir`) için `--allow-local-io` gerekir. Gerçek kullanıcı posta kutularına dokunmaz; geçici `hermex-bench-*` dizini oluşturup işlem sonunda siler.
- Parolalar yalnız bellekte kullanılır; `bench_runs`, audit logları, hedef özetleri veya JSON raporlarına yazılmaz. `--password` yerine `--password-env` tercih edin.

## Profiller ve Sınırlar

| Profil   | Protokol Başına Worker | Varsayılan Süre | Protokoller     |
|----------|------------------------|-----------------|-----------------|
| `smoke`  | 2                      | 5s              | Tümü (6)        |
| `small`  | 8                      | 30s             | Tümü (6)        |
| `medium` | 24                     | 60s             | Tümü (6)        |
| `large`  | 64                     | 120s            | Tümü (6)        |
| `custom` | Kullanıcı seçer        | Kullanıcı seçer | Kullanıcı seçer |

CLI sınırları `1..256` worker ve `1s..3600s` şeklindedir. Admin REST, Admin UI ve MCP koşuları `1..16` worker ve `1s..60s` ile sınırlıdır.

## CLI Kullanımı

```bash
export BENCH_PW='...'
hermex-bench \
  -config /etc/hermex/config.json \
  --profile=smoke \
  --http-url=https://127.0.0.1:8149 \
  --smtp-addr=127.0.0.1:8140 \
  --imap-addr=127.0.0.1:8143 \
  --user=bench@example.com \
  --password-env=BENCH_PW \
  --insecure \
  --save
```

Çıktı biçimleri: `--format=text` (varsayılan) veya `--format=json`. `warn` ve `saturated` sonuçlarında sıfır dışı çıkış kodu için `--strict` ekleyin.

`hermex-admin` aynı motoru ve kayıt komutlarını sunar:

```bash
hermex-admin -config /etc/hermex/config.json bench --profile=smoke --protocols=jmap,ews --http-url=https://127.0.0.1:8149 --user=bench@example.com --password-env=BENCH_PW --insecure --save
hermex-admin -config /etc/hermex/config.json list-bench-runs 20
hermex-admin -config /etc/hermex/config.json show-bench-run 1
hermex-admin -config /etc/hermex/config.json delete-bench-run 1
```

## Admin Panel, REST API ve MCP

- **Admin Panel:** **Canlı durum -> Kapasite yük testi (`hermex-bench`)** (`POST /admin/ui/status/bench`, silme: `POST /admin/ui/status/bench/runs/{id}/delete`).
- **REST API** (sistem yöneticileri; salt-okunur rol yalnız liste ve detay okuyabilir):
  - `GET /admin/bench/runs?limit=50`
  - `GET /admin/bench/runs/{id}`
  - `POST /admin/bench/run`
  - `DELETE /admin/bench/runs/{id}`
- **MCP:** `list_bench_runs`, `show_bench_run`, `run_bench`, `delete_bench_run`.

## Kapasite Sonuçlarını Yorumlama

- `ok`: Hata oranı düşük, p95 gecikmesi `500ms` altında, SQLite busy hatası yok ve MariaDB kilit beklemesi düşük.
- `warn`: Hata oranı `%0.5` üstünde, p95 `>=500ms`, SQLite kilit çekişmesi artmış veya MariaDB kilit beklemesi `>5`.
- `saturated`: Protokol hata oranı `>=%5` veya en az bir `SQLITE_BUSY` / `SQLITE_LOCKED` hatası gözlendi. Yeni backend pod ekleyin, yoğun posta kutularını daha hızlı NVMe diske taşıyın veya raporlama sorguları için `read_replica_dsn` etkinleştirin.
