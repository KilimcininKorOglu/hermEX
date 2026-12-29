---
id: doctor
title: Sistem Tanılama (hermex-admin doctor)
sidebar_label: Sistem Tanılama
sidebar_position: 41
description: config.json izinleri, disk/inode, MariaDB şema ve kilit durumu, DNS/kimlik doğrulama kayıtları, TLS süresi, ClamAV, NTP sapması ve pod gecikmesini salt-okunur tek komutta denetleyin.
keywords: [hermEX doctor, tanılama, ön kontrol, sağlık denetimi, NTP, ClamAV, TLS]
---

# Sistem Tanılama (`hermex-admin doctor`)

`hermex-admin doctor`, tek bir ortak motor (`internal/doctor`) üzerinden CLI, Admin REST API, Admin Panel ve MCP genelinde salt-okunur operasyonel tanılama çalıştırır.

## Yapılan Denetimler

| Kategori  | Denetim                                | Ne Doğrular                                                                                                                     |
|-----------|----------------------------------------|---------------------------------------------------------------------------------------------------------------------------------|
| `config`  | `config.permissions`, `config.secrets` | Düzenli dosya kontrolü, dışa açık izinleri reddetme (`0600`/`0640` beklenir) ve değer sızdırmadan eksik secret uyarısı.         |
| `disk`    | `disk.space:*`, `disk.inodes:*`        | `data_dir`, `data_partitions` ve `log_spill_dir` üzerinde doluluk ve inode oranı (`>=%85` warn, `>=%95` fail).                  |
| `mariadb` | `mariadb.ping`, `schema`, `locks`      | Ping gecikmesi ve sürüm, `schema_migrations` sürüm eşleşmesi, bekleyen kilitler ve `Threads_running`.                           |
| `tls`     | `tls.file`, `tls.store:*`              | PEM çözümleme, cert/key eşleşmesi ve dosya/DB sertifikalarında bitiş süresi (`<30` gün warn, `<7` gün veya süresi dolmuş fail). |
| `clamav`  | `clamav.ping`                          | `zVERSION` yoklaması ve imza revizyonu (tanımsızsa `skip`; erişilemezse mail yolu fail-open olduğu için `warn`).                |
| `ntp`     | `ntp.offset`                           | Saf Go RFC 4330 SNTP saat sapması kontrolü (`>1s` warn, `>5s` fail; UDP 123 kapalıysa `warn`).                                  |
| `dns`     | `dns:<domain>:*`                       | `CheckDomainDNSWithOptions` ile MX, SPF, DKIM (active/pending/retiring), DMARC, MTA-STS, TLS-RPT, DANE ve PTR.                  |
| `daemons` | `daemon:<name>`                        | Yerel `/healthz` yoklamaları ve gecikme (`>=500ms` warn, degraded warn, down fail).                                             |
| `pods`    | `pod:<id>:<name>`, `cluster.versions`  | Uzak pod `AdminHealth` yoklamaları, pod-arası gecikme (`>=500ms` warn) ve sürüm sapması kontrolü.                               |

## CLI Kullanımı

```bash
hermex-admin -config /etc/hermex/config.json doctor
hermex-admin -config /etc/hermex/config.json doctor --format=json --skip-ntp
hermex-admin -config /etc/hermex/config.json doctor --domain=example.com --strict --timeout=10
```

Seçenekler:

- `--format=text|json`: Çıktı biçimi (varsayılan `text`).
- `--domain=DOMAIN`: DNS kontrolünü tek bir domain ile sınırlar (varsayılan en fazla 10 domain).
- `--skip-dns`: DNS sorgularını atlar.
- `--skip-ntp`: SNTP saat sapması kontrolünü atlar.
- `--ntp-server=HOST:PORT`: SNTP sunucusunu değiştirir (varsayılan `pool.ntp.org:123`).
- `--timeout=SEC`: Denetim başına zaman aşımı saniye cinsinden (1 ile 60 arası, varsayılan 5).
- `--strict`: Uyarılarda da (`warn`) çıkış kodu `1` döndürür.

Çıkış kodları: `fail` yoksa (ve `--strict` ile `warn` yoksa) `0`, aksi halde `1`.

## Admin Panel, REST API ve MCP Paritesi

- **Admin Panel:** **Canlı durum -> Sistem tanılama (Doctor)** (`POST /admin/ui/status/doctor`).
- **REST API:** `GET /admin/doctor` (yalnız sistem yöneticileri; query parametreleri: `domain`, `skip_dns=1`, `skip_ntp=1`, `timeout=SEC`, `ntp_server=HOST:PORT`).
- **MCP:** `run_doctor` (aynı JSON raporunu döndüren salt-okunur sistem aracı).
