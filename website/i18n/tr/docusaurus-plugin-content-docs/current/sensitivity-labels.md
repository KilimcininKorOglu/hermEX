# Kurumsal Duyarlılık Etiketleri (Veri Sınıflandırma)

hermEX; Webmail, EWS, MAPI, DLP kuralları, Transport Rules, dinamik filigran ve otomatik S/MIME veya OpenPGP gateway şifreleme genelinde senkronize edilen kurumsal duyarlılık etiketleri (`Public`, `Internal`, `Confidential`, `Strictly Confidential` ve özel etiketler) sunar.

## Veri Modeli ve Yerleşik Etiketler

- Tablolar: `sensitivity_label_settings` (tekil politika) ve `sensitivity_labels`.
- Yerleşik etiketler (silinemez, güncellenebilir veya kapatılabilir):
  - `Public` (seviye `0`, harici `allow`, otomatik şifreleme `none`)
  - `Internal` (seviye `1`, harici `allow`, otomatik şifreleme `none`)
  - `Confidential` (seviye `2`, harici `warn`, otomatik şifreleme `preferred`, filigran açık)
  - `Strictly Confidential` (seviye `3`, harici `block`, otomatik şifreleme `required`, filigran açık)

## Başlık ve Özellik Senkronizasyonu

- Kanonik MIME başlıkları: `X-Hermex-Sensitivity-Label`, `X-Hermex-Sensitivity-Name`, `X-Hermex-Sensitivity-Level` ve `X-Hermex-Sensitivity-Warning`.
- Standart uyumlu başlıklar: `[MS-OXCMAIL]` `Sensitivity` (`Normal`, `Personal`, `Private`, `Company-Confidential`) ve `MSIP_Label_<guid>_Enabled` / `MSIP_Label_<guid>_Name` / `MSIP_Label_<guid>_SetDate`.
- MAPI adlandırılmış özellikleri (`PS_PUBLIC_STRINGS`): `HermexSensitivityLabelID`, `HermexSensitivityLabelName` ve `HermexSensitivityLevel` posta ve takvim öğelerinde çift yönlü taşınır.
- Kimlik doğrulamasız gelen SMTP bağlantılarında sahte `X-Hermex-Sensitivity-*` ve `MSIP_Label_*` başlıkları temizlenir.
- Ek dosyalar, orijinal baytları bozulmadan `X-Hermex-Sensitivity-*` indirme/önizleme başlıkları ve önizleme filigranı üzerinden üst iletinin etiketini devralır.

## Politika Uygulama

- **DLP ve Transport Rules**: Her iki kural motoru `min_sensitivity_level` ve `sensitivity_labels` koşullarını ile `apply_sensitivity_label` ve `require_encryption` aksiyonlarını destekler.
- **En Yüksek Seviye Önceliği**: İleti, ek, DLP ve transport rule etiketleri birleştirildiğinde her zaman en yüksek sınıflandırma seviyesi uygulanır.
- **Harici Gönderim ve Otomatik Şifreleme**: `external_policy` alanı `allow`, `warn`, `require_encrypt` ve `block` seçeneklerini destekler. `auto_encrypt_mode` alanı mevcut S/MIME ve OpenPGP gateway şifreleme anahtarlarıyla `none`, `preferred` ve `required` modlarını çalıştırır.
- **İsteğe Bağlı Zorunlu Etiketleme**: `require_label` varsayılan olarak `false` gelir ve yönetici tarafından açılabilir.

## Otomatik Etiketleme Sınıflandırma Motoru

Elle etiket seçimine ek olarak yöneticiler `sensitivity_auto_label_rules` tablosunda kapsamlı sınıflandırma kuralları tanımlayabilir:

- **Eşleşme**: Yerleşik DLP detector'ları (`credit_card`, `iban`, `tr_tckn`, `tr_vkn`, `us_ssn`), anahtar kelimeler, regex desenleri ve ek dosya filtreleri (`attachment_extensions`, `attachment_mime_types`). `scan_attachments` açıkken düz metin, HTML, JSON/XML/CSV, OOXML/ODF belgeleri ve PDF ekleri taranır.
- **Modlar**: `recommend` modu Webmail Compose içinde iletiyi değiştirmeden öneri bandı ve politika notu gösterir; `apply` modu kanonik `X-Hermex-Sensitivity-*`, `MSIP_Label_*` ve `X-Hermex-Sensitivity-Auto` başlıklarını otomatik damgalar.
- **Monotonik Yükseltme Önceliği**: Daha yüksek sınıflandırma seviyeleri düşük elle seçimleri yükseltir. Kuralda hem `override_manual` hem `allow_downgrade` açık değilse düşük seviyeli kural daha yüksek elle seçilen etiketi düşürmez.
- **Yön Davranışı**:
  - `outbound` / `internal`: SMTP submission ve tüm istemci daemon'larında `require_label`, DLP, transport rule, bağlı IRM ve gateway şifreleme öncesinde çalışır.
  - `inbound`: Gelen SMTP iletilerinde fail-open çalışır; dış göndereni reddetmeden etiket başlıkları, banner ve filigran uygulanır.
  - `draft`: `POST /api/v1/sensitivity-labels/classify` ve `POST /api/v1/mail/draft` üzerinden çalışır; uygulanan etiketler taslağın MAPI adlandırılmış özelliklerine yazılır.

## Yönetim Yüzeyleri

- **Admin UI**: `/admin/ui/sensitivity-labels` (etiketler ve otomatik etiketleme kuralları)
- **Admin REST API**: `/admin/sensitivity-labels/settings`, `/admin/sensitivity-labels`, `/admin/sensitivity-labels/{id}`, `/admin/sensitivity-labels/auto-rules`, `/admin/sensitivity-labels/auto-rules/{id}`, `/admin/sensitivity-labels/auto-rules/test`
- **Webmail API ve SPA**: `GET /api/v1/sensitivity-labels`, `POST /api/v1/sensitivity-labels/classify`, compose etiket seçicisi ve otomatik etiketleme öneri bandı, taslak otomatik etiketleme, okuma görünümünde sınıflandırma bandı ve filigran, belge önizleme filigranı ve takvim etkinlik etiketi senkronizasyonu.
- **CLI (`hermex-admin`)**: `show-sensitivity-settings`, `set-sensitivity-settings`, `list-sensitivity-labels`, `create-sensitivity-label`, `update-sensitivity-label`, `delete-sensitivity-label`, `list-sensitivity-auto-rules`, `show-sensitivity-auto-rule`, `create-sensitivity-auto-rule`, `update-sensitivity-auto-rule`, `delete-sensitivity-auto-rule`, `test-sensitivity-auto-rules`.
- **MCP Araçları**: `show_sensitivity_settings`, `set_sensitivity_settings`, `list_sensitivity_labels`, `create_sensitivity_label`, `update_sensitivity_label`, `delete_sensitivity_label`, `list_sensitivity_auto_rules`, `show_sensitivity_auto_rule`, `create_sensitivity_auto_rule`, `update_sensitivity_auto_rule`, `delete_sensitivity_auto_rule`, `test_sensitivity_auto_rules`.
