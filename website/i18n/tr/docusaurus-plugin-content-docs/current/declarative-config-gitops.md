---
id: declarative-config-gitops
title: Bildirimsel Yapılandırma ve Drift Tespiti (GitOps)
sidebar_label: Bildirimsel Yapılandırma
description: Domain, transport rule, DLP, MRM, RBAC, webhook, egress pool ve antispam ayarlarını deterministik YAML veya JSON olarak dışa aktarın, drift farkını görün ve idempotent uygulayın.
keywords: [GitOps, bildirimsel yapılandırma, Config-as-Code, drift, YAML, JSON, CI]
---

# Bildirimsel Yapılandırma ve Drift Tespiti (GitOps)

hermEX sekiz yapılandırma bölümünü (`antispam`, `domains`, `transport_rules`, `dlp_rules`, `mrm`, `rbac_roles`, `webhooks`, `egress_pools`) deterministik YAML ve JSON formatlarında dışa aktarmayı, alan bazlı drift farkı (diff) çıkarmayı ve idempotent uygulamayı destekler. Kaynaklar veritabanı ID'leri yerine doğal anahtarlarıyla eşleşir; aynı manifest ikinci kez uygulandığında sıfır değişiklik üretir.

## Güvenlik ve Prune Modeli

- **Varsayılan Additive Apply ve Güvenli Prune**: Varsayılan `apply` yalnızca ekleme ve güncelleme yapar. `--prune` (`prune: true`) verildiğinde manifest'te bulunmayan `transport_rules`, `dlp_rules`, sistem dışı `mrm.tags`, `mrm.policies`, `rbac_roles`, `webhooks` ve `egress_pools` kayıtları silinir. **Domain kayıtları ve sistem retention tag'ları hiçbir zaman otomatik silinmez** (`unmanaged` olarak raporlanır).
- **Secret-Safe Export**: Webhook `secret` ve `custom_headers` alanları asla düz metin dışa aktarılmaz.
- **CI Ortam Değişkeni Desteği**: CLI `config-apply` sırasında `secret_env` ve `custom_headers_env` (yalnızca `^[A-Z][A-Z0-9_]{0,63}$`) değerleri ortam değişkeninden okunur; belirtilmezse mevcut DB secret'ı korunur ve sahte drift oluşmaz. REST ve MCP üzerinden `secret_env` / `custom_headers_env` HTTP `400` ile reddedilir.
- **Katı Doğrulama**: YAML (`KnownFields`) ve JSON (`DisallowUnknownFields`) bilinmeyen alanları reddeder; azami manifest boyutu 4 MiB'dir.

## CLI / CI Kullanımı (`hermex-admin`)

```bash
hermex-admin -config /etc/hermex/config.json config-export --format=yaml --out=hermex-config.yaml
hermex-admin -config /etc/hermex/config.json config-validate --file=hermex-config.yaml
hermex-admin -config /etc/hermex/config.json config-diff --file=hermex-config.yaml --detailed-exitcode
hermex-admin -config /etc/hermex/config.json config-apply --file=hermex-config.yaml --dry-run=true
hermex-admin -config /etc/hermex/config.json config-apply --file=hermex-config.yaml --prune=true
hermex-admin -config /etc/hermex/config.json config-baseline-set --file=hermex-config.yaml
hermex-admin -config /etc/hermex/config.json config-baseline-show
hermex-admin -config /etc/hermex/config.json config-runs --limit=20
```

`config-diff --detailed-exitcode` çıkış kodları: `0` (senkron), `2` (drift var), `1` (hata).

## Admin Panel, REST ve MCP

**Sistem -> Config-as-Code / GitOps** (`/admin/ui/declarative-config`) sayfasından YAML/JSON indirebilir, diff önizleyebilir, manifest uygulayabilir, drift baseline kaydedebilir ve geçmiş kayıtları inceleyebilirsiniz.

REST `endpoint`'leri: `GET /admin/declarative-config/export`, `POST /admin/declarative-config/validate`, `POST /admin/declarative-config/diff`, `POST /admin/declarative-config/apply`, `GET/PUT/DELETE /admin/declarative-config/baseline`, `POST /admin/declarative-config/baseline/check`, `GET /admin/declarative-config/runs`, `GET /admin/declarative-config/runs/{id}`.

MCP araçları: `export_declarative_config`, `validate_declarative_config`, `diff_declarative_config`, `apply_declarative_config`, `show_declarative_baseline`, `set_declarative_baseline`, `list_declarative_config_runs`, `show_declarative_config_run`.

## Drift İzleme, Webhook ve Metrikler

Baseline kaydedildiğinde arka plan işçisi 15 dakikada bir `hermex_declarative_drift` advisory lock'u alarak drift kontrolü yapar, `config_drift_changes` metriğini günceller ve drift varsa `config.drift.detected` webhook event'ini yayımlar. Uygulama işlemlerinde `config.applied` event'i yayımlanır.

- **Prometheus Metrikleri**: `hermex_config_drift_changes`, `hermex_config_runs_total{action,status}`.
- **Alert Rule Metriği**: `config_drift_changes`.
