---
id: priority-relay-lanes
title: Öncelikli Giden Kuyruk Şeritleri (MT-PRIORITY)
sidebar_label: Öncelikli Kuyruk Şeritleri
description: RFC 6710 MT-PRIORITY, aktarım kuralları, alan adı varsayılanları, ağırlıklı kota ve şerit bazlı yeniden deneme süreleriyle giden posta kuyruğunu yönetin.
keywords: [MT-PRIORITY, RFC 6710, relay kuyruğu, öncelik şeritleri, SMTP, mailq]
---

# Öncelikli Giden Kuyruk Şeritleri (MT-PRIORITY)

hermEX, parola sıfırlama, 2FA/OTP ve güvenlik uyarıları gibi kritik iletilerin toplu bültenlerin arkasında beklememesi için SMTP kabulü, aktarım kuralları, alan adı ayarları ve giden relay kuyruğu boyunca RFC 6710 `MT-PRIORITY` desteğini uygular.

## Şerit Modeli ve Ağırlıklı Kotalar

Kuyruğa alınan her alıcı ham RFC 6710 `mt_priority` (`-9` ile `9` arası) değerini ve türetilen `priority_lane` şeridini saklar:

| Şerit    | `MT-PRIORITY` Aralığı | Varsayılan Ağırlık | Varsayılan Yeniden Deneme        |
|----------|-----------------------|--------------------|----------------------------------|
| `high`   | `4` ile `9`           | `%60`              | `60s`                            |
| `normal` | `-3` ile `3`          | `%30`              | genel `backoff_seconds` (`300s`) |
| `bulk`   | `-9` ile `-4`         | `%10`              | `900s`                           |

Worker her batch içinde talebi `high`, `normal` ve `bulk` şeritlerine ağırlıklara göre paylaştırır. Böylece toplu trafik aç kalmaz. Boş şeritlerin kullanılmayan kotası doğrudan dolu şeritlere aktarılır.

## Öncelik Sırası ve Yetkilendirme (RFC 6710 §4.1)

Bir giden ileti relay kuyruğuna alınırken öncelik şu sırayla hesaplanır:

1. **Aktarım Kuralı (`set_mt_priority`)**: Alt kaynakların tümünü geçersiz kılar (`-9` ile `9`).
2. **Alan Adı Varsayılanı (`default_relay_priority`)**: Gönderen alan adında tanımlıysa uygulanır.
3. **İstemci `MT-PRIORITY` Parametresi**: `MAIL FROM` komutunda `-9..9` aralığında kabul edilir. Tekrarlanan, sayısal olmayan veya aralık dışı değerler `501 5.5.2` ile reddedilir. Kimliği doğrulanmamış istemciler önceliği `0` üzerine çıkaramaz; negatif değerler korunur.
4. **Otomatik Header Eşlemesi**: `Precedence: bulk` veya `Precedence: list` değeri `-5`, `Importance: high` değeri `4` olarak eşlenir. Mail Merge iletileri `Precedence` başlığı yoksa otomatik olarak `Precedence: bulk` taşır.
5. **Varsayılan**: `0` (`normal` şerit).

`MT-PRIORITY` içeren iletilerin `Received:` izleme başlığına RFC 6710 §7 uyumlu `PRIORITY <n>` eklenir. Uzak MTA `MT-PRIORITY` duyuruyorsa `MAIL FROM` üzerinde `MT-PRIORITY=<n>` iletilir (RFC 6710 §4.2). Desteklemeyen sunuculara bu parametre gönderilmez (RFC 6710 §4.3).

## Yönetim (UI, API, CLI, MCP)

- **Admin Panel**: **Posta kuyruğu** sayfasından şerit özetini (`Yüksek`, `Normal`, `Toplu`, `Toplam`) görün, şerit bazında filtreleyin ve kuyruktaki kayıtların önceliğini canlı değiştirin. Şerit ağırlıklarını ve bekleme sürelerini **Antispam ve Relay -> Giden teslimat yeniden denemesi** bölümünde düzenleyin. Alan adı varsayılanını **Alan adı detayı**, kural atamasını **Aktarım kuralları** ekranında yönetin.
- **REST API**:
  - `GET /admin/mailq?lane=high|normal|bulk|all`
  - `GET /admin/mailq/summary`
  - `POST /admin/mailq/{id}/priority` (`{"priority": 6}`, `-9..9`)
- **CLI (`hermex-admin`)**:
  - `hermex-admin mailq [--lane=high|normal|bulk|all]`
  - `hermex-admin reprioritize-queue-item <recipient-id> <priority>`
  - `hermex-admin set-relay-settings --high-weight=60 --normal-weight=30 --bulk-weight=10 --high-backoff=60 --bulk-backoff=900`
  - `hermex-admin update-domain <domain> --default-relay-priority=<n|inherit>`
- **MCP Araçları**: `mailq` (isteğe bağlı `lane`), `mailq_summary`, `reprioritize_queue_item`, `set_relay_settings`, `update_domain` (`default_relay_priority`, `clear_default_relay_priority`).

## Gözlemlenebilirlik

Prometheus metrikleri:

- `hermex_relay_lane_deliveries_total{lane,result}`
- `hermex_relay_lane_queue_depth{lane}`
