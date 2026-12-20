---
id: deliverability-tls-observatory
title: Post-Quantum Hibrit TLS (X25519MLKEM768) ve Deliverability Gözlemevi
sidebar_label: Teslimat ve TLS Gözlemevi
description: X25519MLKEM768 post-quantum TLS kullanımını, TLS sürümlerini, DANE/MTA-STS başarı durumunu, RFC 3463 bounce sınıflarını ve giden IP warmup sağlığını izleyin.
keywords: [X25519MLKEM768, post-quantum TLS, teslimat, gözlemevi, DANE, MTA-STS, RFC 3463]
---

# Post-Quantum Hibrit TLS ve Deliverability Gözlemevi

hermEX, tüm TLS 1.3 dinleyicilerinde (`config.TLSConfig`, `tlscert.Provider`, `tlscert.ACMEProvider`) ve giden SMTP relay bağlantılarında klasik `X25519` ve `P-256` öncesinde **`X25519MLKEM768`** hibrit anahtar değişimini tercih eder. TLS 1.2 istemcileri sorunsuz biçimde `X25519` veya `P-256` ile bağlanır.

## Canlı PQC Anahtarı

Yöneticiler `pqc_enabled` ayarını (varsayılan `true`) yeniden başlatma olmadan canlı değiştirebilir:

- **Admin UI:** Sistem -> TLS sertifikaları -> **Post-quantum hibrit TLS etkin (X25519MLKEM768)**.
- **REST API:** `PUT /admin/tls/settings` (`{"pqc_enabled": true}` veya `false`).
- **CLI:** `hermex-admin -config /etc/hermex/config.json set-tls-mode manual --pqc=true` (veya `acme`).
- **MCP:** `set_tls_mode` / `set_tls_acme` (`pqc_enabled` parametresi).

## Deliverability ve TLS Gözlemevi

`https`, `smtp`, `submission`, `relay`, `imap`, `pop3` ve `sieve` üzerindeki her TLS el sıkışması `hermex_tls_handshakes_total` Prometheus metriğine yazılır ve 15 saniyede bir MariaDB `tls_observatory_daily` tablosuna (90 gün saklama) toplu kaydedilir.

### Yüzeyler ve RBAC

- **Admin UI:** `/admin/ui/deliverability-observatory`
- **REST API:** `GET /admin/deliverability/observatory?days=7&domain_id=&direction=&protocol=`
  - Sistem yöneticileri tüm küme ve giden IP warmup sağlığını görür.
  - Domain yöneticileri yalnızca yetkili domain'lerini görür; yetkisiz `domain_id` HTTP `403` döner ve warmup IP listesi gizlenir.
- **CLI:** `hermex-admin -config /etc/hermex/config.json deliverability-observatory [--days=1|7|30|90] [--domain-id=ID] [--direction=...] [--protocol=...]`
- **MCP:** `show_deliverability_observatory`

### Metrikler ve Alarm Kuralları

- `hermex_tls_handshakes_total{direction,protocol,version,curve,policy,outcome}`
- `hermex_deliverability_bounces_total{category,kind}`
- `hermex_tls_pqc_share_pct`
- `hermex_tls_policy_failure_rate_pct` (alarm metriği: `tls_policy_failure_rate_pct`)
- `hermex_deliverability_hard_bounce_rate_pct` (alarm metriği: `bounce_hard_rate_pct`)
