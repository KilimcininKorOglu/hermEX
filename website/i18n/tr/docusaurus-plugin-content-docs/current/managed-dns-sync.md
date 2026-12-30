---
title: Otomatik DNS Kayıt Senkronizasyonu
description: Ortak DNS sağlayıcıları üzerinden DNS kayıt senkronizasyonu ve sapma onarımı.
---

# Otomatik DNS Kayıt Senkronizasyonu

Otomatik DNS Sync, ACME DNS-01 ve zamanlanmış DKIM rotasyonunun kullandığı ortak DNS sağlayıcı kayıt defterini (`acme_dns_providers`) genişleterek mail DNS kayıtlarını otomatik senkronize eder ve sapmaları (drift) tespit edip onarır.

## Desteklenen Sağlayıcılar

| Sağlayıcı                  | Kayıt Okuma           | Kayıt Yazma (`MX`, `TXT`, `CNAME`, `SRV`, `A`, `AAAA`) | `TLSA` / `HTTPS` | Notlar                                                                              |
|----------------------------|-----------------------|--------------------------------------------------------|------------------|-------------------------------------------------------------------------------------|
| `cloudflare`               | Sayfalı zone listesi  | Evet (`proxied: false` zorunlu)                        | Evet             | `SRV`, `TLSA` ve `HTTPS` (`priority`/`target`/`value`) için `data` nesnesi kullanır |
| `route53`                  | Sayfalı RRset listesi | Evet (XML `UPSERT`)                                    | Evet             | 255 byte üstü TXT değerlerini RFC 1035 uyumlu böler                                 |
| `hetzner` (Cloud / Legacy) | Tam zone okuma        | Evet                                                   | Yalnız Cloud     | Hem `api.hetzner.cloud/v1` hem eski API desteklenir; eski API `HTTPS` reddeder      |
| `powerdns`                 | Tam zone RRset        | Evet (`PATCH` `REPLACE`)                               | Evet             | 255 byte üstü TXT değerlerini böler                                                 |
| `digitalocean`             | Sayfalı kayıt listesi | Evet                                                   | Hayır            | `TLSA` ve `HTTPS` yazımını açık hata ile reddeder                                   |
| `rfc2136`                  | AXFR ve hedefli sorgu | Evet (TSIG destekli)                                   | Evet             | AXFR kapalıysa authoritative sorgu kullanır                                         |
| `webhook`                  | `action: "list"`      | Evet (`action: "set"`)                                 | Evet             | `X-Hermex-Signature-256` HMAC-SHA256 imzalı                                         |
| `acmedns`                  | Hayır                 | Hayır                                                  | Hayır            | Yalnız `_acme-challenge` TXT desteklediği için reddedilir                           |

## Güvenlik Korumaları

- **Domain bazlı modlar**: `disabled`, `detect_only` ve `auto_repair`.
- **Seçilebilir kayıt grupları**: `mx`, `spf`, `dkim`, `dmarc`, `bimi`, `mtasts`, `autodiscover`, `wkd`, `dane`, `acme` ve `egress`. `bimi`, `dane` ve `egress` varsayılan olarak isteğe bağlıdır.
- **Zararsız TXT birleştirme**: Zone kökünde (`@`) yalnızca `v=spf1*` kayıtları güncellenir; `google-site-verification=...` gibi diğer doğrulama TXT kayıtları korunur.
- **Çakışma koruması**: `CNAME` olarak yazılması gereken bir isimde `A`/`AAAA` kaydı varsa işlem `conflict` olarak işaretlenir ve mevcut web kaydı silinmez.
- **Yer tutucu ve zone dışı atlama**: Üretilmemiş DKIM/TLSA yer tutucuları ve yönetilen zone dışındaki hedefler (örneğin `_25._tcp.mail.otherzone.com`) diğer kayıtları bozmadan atlanır.

## Admin Panel, API, CLI ve MCP

- **Admin Panel**: Genel zamanlayıcı ve geçmiş `/admin/ui/dns-sync` sayfasındadır; domain detayındaki DNS sekmesinden tek tıkla dry-run önizleme ve senkronizasyon çalıştırılır.
- **REST API** (salt sistem yöneticisi): `GET/PUT /admin/dns-sync/settings`, `GET /admin/dns-sync/policies`, `GET/PUT /admin/dns-sync/domains/{domainID}`, `POST /admin/dns-sync/domains/{domainID}/plan`, `POST /admin/dns-sync/domains/{domainID}/apply`, `POST /admin/dns-sync/sweep`, `GET /admin/dns-sync/runs`, `GET /admin/dns-sync/runs/{id}`.
- **CLI** (`hermex-admin`): `show-dns-sync-settings`, `set-dns-sync-settings`, `list-dns-sync-policies`, `show-domain-dns-sync`, `set-domain-dns-sync`, `plan-domain-dns-sync`, `apply-domain-dns-sync`, `run-dns-sync-sweep`, `list-dns-sync-runs`, `show-dns-sync-run`.
- **MCP**: `show_dns_sync_settings`, `set_dns_sync_settings`, `list_dns_sync_policies`, `show_domain_dns_sync`, `set_domain_dns_sync`, `plan_domain_dns_sync`, `apply_domain_dns_sync`, `run_dns_sync_sweep`, `list_dns_sync_runs`, `show_dns_sync_run`.

## Gözlemlenebilirlik ve Webhook Olayları

- Prometheus metrikleri: `hermex_dns_sync_runs_total{trigger,status}`, `hermex_dns_sync_drift_domains` ve `hermex_dns_sync_drift_records`.
- Alert metrikleri: `dns_drift_domains` ve `dns_sync_failures_recent`.
- Webhook olayları: `dns.sync.drift`, `dns.sync.repaired` ve `dns.sync.failed` (`dns.*`, `dns.sync.*`).
- Çoklu pod kilidi: Zamanlayıcı MariaDB `hermex_dns_sync` advisory lock kullanır.
