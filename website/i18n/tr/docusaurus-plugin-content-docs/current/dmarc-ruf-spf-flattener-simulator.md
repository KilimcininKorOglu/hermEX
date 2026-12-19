---
title: DMARC Adli Raporları (ruf), SPF Flattener ve Politika Simülatörü
sidebar_label: DMARC ruf, SPF ve Simülatör
description: RFC 6591 adli (ruf) hata raporlarını PII maskeleme ile inceleyin, SPF kayıtlarını RFC 7208 10 DNS sorgu sınırı içinde düzleştirin ve gerçek rua verisiyle DMARC politika geçiş simülasyonu yapın.
keywords: [DMARC, ruf, RFC 6591, SPF flattener, RFC 7208, DMARC simülatör, RFC 7489, DNS]
---

# DMARC Adli Raporları (`ruf`), SPF Flattener ve Politika Simülatörü

hermEX üç bağlantılı e-posta kimlik doğrulama akışı için tam yönetim araçları sunar:

- **DMARC Adli (`ruf`) Rapor İnceleme (RFC 6591 / RFC 5965)**: Adli hata raporlarını varsayılan PII header maskelemesiyle filtreleme, özetleme, CSV/JSON dışa aktarma, içe aktarma ve silme.
- **Alan Adı Bazlı DMARC Politika Yönetimi (RFC 7489)**: Her alan adı için `p`, `sp`, `pct`, `adkim`, `aspf`, `rua`, `ruf`, `fo` ve varsayılan PII maskeleme ayarlarını özelleştirme. Önerilen `_dmarc` TXT kayıtları Admin Panel, CLI ve MCP üzerinde otomatik güncellenir.
- **DMARC Politika Geçiş Simülatörü (RFC 7489)**: Kayıtlı `rua` toplu raporlarını sıkı veya esnek hizalama (`adkim`/`aspf`), alt alan adı kuralı (`sp`) ve uygulama yüzdesi (`pct`) ile `none`, `quarantine` ve `reject` seviyelerinde yeniden değerlendirme.
- **SPF Sorgu Doğrulayıcı ve Flattener (RFC 7208)**: SPF mekanizmalarını 10 DNS sorgu ve 2 boş (void) sorgu sınırına göre özyinelemeli denetleme, döngü, çoklu kayıt, `ptr`, `+all` ve makro uyarısı üretme, boyut güvenli `_spfN` TXT parçaları oluşturma ve arka planda kaynak IP değişimini (drift) izleme.

## Güvenlik ve PII Maskeleme

Adli `ruf` raporları başarısız iletilerin özgün header alanlarını taşır. Bu alanlar kişisel veri veya token içerebilir.

- Admin UI, REST API ve MCP yanıtlarında hassas header alanları (`Subject`, `To`, `Cc`, `BCC`, `Reply-To`, `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`) varsayılan olarak maskelenir.
- Maskesiz başlıklar (`?raw=1`) yalnızca `SystemAdmin` veya `ComplianceAdmin` yetkisine sahip kullanıcılara döndürülür. Alan adı yöneticileri bu kısıtlamayı aşamaz.
- Alan adı bazlı maskeleme `redact_ruf_pii` ayarıyla yönetilir ve varsayılan olarak açıktır.
- Başka bir alan adına ait adli raporları okuma veya silme istekleri kimlik sızıntısını önlemek için `404 Not Found` döndürür.

## Admin Panel

- **Raporlar -> DMARC hata (`/admin/ui/reports?kind=failure`)**: Alan adı, tarih aralığı, `source_ip`, `auth_failure`, `dkim_domain` veya metin aramasıyla filtreleyin. Gruplanmış hata özetini görüntüleyin ve CSV/JSON dışa aktarımını indirin. Detay sayfasında `Identity-Alignment`, `User-Agent` ve başlıkları (yetkili roller için `raw=1` geçişiyle) inceleyin.
- **DMARC ve SPF Araçları (`/admin/ui/dmarc-spf`)**:
  - Bir alan adı seçip DMARC/`ruf` politikasını düzenleyin ve üretilen `_dmarc.<domain>` TXT kaydını önizleyin.
  - Gerçek `rua` kayıtları üzerinde simülasyon çalıştırarak `none`, `quarantine` ve `reject` etkilerini ve riskli gönderen listesini görün.
  - SPF kaydını doğrulayın, flattener kaynak kaydını ve yenileme aralığını (en az 300 saniye) kaydedin, üretilen `_spfN` TXT parçalarını inceleyin ve manuel drift kontrolü tetikleyin.

## REST API

- `GET /admin/reports/failures` (`domain_id`, `from`, `to`, `source_ip`, `auth_failure`, `dkim_domain`, `q`, `raw=1`)
- `GET /admin/reports/failures/summary`
- `GET /admin/reports/failures/export?format=csv|json`
- `POST /admin/reports/failures/ingest` (`{"domain_id": 1, "raw_eml": "..."}`)
- `GET /admin/reports/failures/{id}` (`raw=1` yalnızca `SystemAdmin` / `ComplianceAdmin`)
- `DELETE /admin/reports/failures/{id}`
- `GET /admin/domains/{id}/dmarc-policy` / `PUT /admin/domains/{id}/dmarc-policy`
- `POST /admin/domains/{id}/dmarc-simulate` (`{"adkim": "r|s", "aspf": "r|s", "pct": 0..100, "sp": "", "days": 30}`)
- `POST /admin/domains/{id}/spf-validate` (`{"record": "v=spf1 ..."}`)
- `GET /admin/domains/{id}/spf-flattener` / `PUT /admin/domains/{id}/spf-flattener`
- `POST /admin/domains/{id}/spf-flattener/refresh`

## CLI Paritesi (`hermex-admin`)

```bash
hermex-admin -config /etc/hermex/config.json list-mail-reports --kind=failure --summary --source-ip=198.51.100.1
hermex-admin -config /etc/hermex/config.json show-domain-dmarc-policy example.com --json
hermex-admin -config /etc/hermex/config.json set-domain-dmarc-policy example.com --p=quarantine --sp=reject --pct=50 --ruf-enabled=on --ruf=mailto:ruf@example.com
hermex-admin -config /etc/hermex/config.json simulate-dmarc-policy example.com --adkim=s --aspf=r --days=30 --json
hermex-admin -config /etc/hermex/config.json validate-spf example.com --record="v=spf1 include:_spf.example.net -all" --json
hermex-admin -config /etc/hermex/config.json set-spf-flattener example.com --enabled=on --source="v=spf1 include:_spf.example.net -all" --interval=3600
hermex-admin -config /etc/hermex/config.json show-spf-flattener example.com --json
hermex-admin -config /etc/hermex/config.json refresh-spf-flattener example.com --json
hermex-admin -config /etc/hermex/config.json dns-records example.com
```

## MCP Paritesi

- **Okuma araçları**: `list_dmarc_failures`, `summarize_dmarc_failures`, `show_domain_dmarc_policy`, `simulate_dmarc_policy`, `validate_spf`, `show_spf_flattener`
- **Yazma araçları**: `set_domain_dmarc_policy`, `set_spf_flattener`, `refresh_spf_flattener`

## Arka Plan SPF Drift İzleme

Admin servisi çalışırken arka plan worker her 15 dakikada bir dağıtık kilit (`hermex_spf_flattener`) altında etkin SPF flattener profillerini kontrol eder. Düzleştirilmiş CIDR listesinin SHA-256 özeti (`ip_hash`) değiştiğinde hermEX:

1. Düzleştirilmiş kaydı ve `_spfN` TXT parçalarını günceller.
2. `drift_detected=true` ve `drift_detected_at` alanlarını işaretler.
3. `directory.spf.drift` webhook olayını gönderir ve `spf.flattener_drift` audit kaydı yazar.
