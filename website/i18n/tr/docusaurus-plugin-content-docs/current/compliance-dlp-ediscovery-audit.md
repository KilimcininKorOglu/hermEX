---
id: compliance-dlp-ediscovery-audit
title: Uyumluluk, DLP, Journaling, eDiscovery ve MRM
sidebar_label: Uyumluluk ve eDiscovery
sidebar_position: 13
description: hermEX üzerinde Transport Rules, moderasyon kuyruğu, DLP, MS-XJRNL envelope journaling, Litigation Hold, çoklu posta kutusu KQL eDiscovery, MRM retention ile Online Archive ve hash zincirli audit kayıtlarını yapılandırın.
keywords: [hermEX uyumluluk, DLP, transport rules, moderasyon, MS-XJRNL journaling, litigation hold, eDiscovery, KQL, MRM retention, Online Archive, audit trail]
---

# Uyumluluk, DLP, Journaling, eDiscovery ve MRM

hermEX; posta aktarımı (`cmd/mta`, `cmd/relay`), posta kutusu deposu (`internal/objectstore`), istemci protokolleri (EWS, ActiveSync, IMAP, JMAP, MAPI/HTTP, Webmail), CLI (`hermex-admin`), Admin Panel (`/admin/ui/*`) ve MCP tool'ları (`/admin/mcp`) genelinde eksiksiz bir uyumluluk, veri yönetişimi ve yasal keşif altyapısı sunar. Tüm kural ve politikalar MariaDB üzerinden daemon yeniden başlatmadan dinamik olarak değerlendirilir.

---

## 1. Transport Rules ve İleti Moderasyonu

Transport Rules, `cmd/mta` ve `cmd/relay` üzerinden geçen her iletiyi üç sıralı scope katmanında değerlendirir: `global` -> `org` -> `domain`, her katman içinde ise `priority ASC, id ASC` sırası uygulanır.

### Koşullar, İstisnalar ve Aksiyonlar

- **Koşullar ve İstisnalar (`AND` birleşimli)**: `senders`, `sender_domains`, `recipients`, `recipient_domains`, `subject_contains`, `subject_regex`, `body_regex`, RFC 5322 `headers` (alt dize veya RE2 regex), `attachment_extensions`, `attachment_types`, `attachment_name_regex`, `min_size_bytes`, `max_size_bytes` ve trafik `direction` değeri (`any`, `inbound`, `outbound`, `internal`).
- **Aksiyonlar**:
  - `block`: RFC 3463 enhanced status kodu ve özel `reject_reason` ile teslimatı reddet.
  - `drop`: Teslimatı sessizce düşür.
  - `redirect_to` / `bcc_to`: Alıcıları yönlendir veya uyumluluk kopyası ekle.
  - `add_headers`: RFC 5293 uyumlu üstbilgiler (`X-*`) ekle.
  - `disclaimer`: HTML/metin yasal uyarı metni ekle (`location`: `append` veya `prepend`; imzalı iletiler için `fallback_action`: `ignore`, `wrap` veya `reject`).
  - `moderate`: İletiyi moderasyon kuyruğunda beklet (`POST /admin/moderation/{id}/approve` veya `reject`, isteğe bağlı `8760` saate kadar otomatik sonlanma `expire_hours`).

### REST, CLI ve MCP Eşliği

| İşlem | HTTP Endpoint | CLI (`hermex-admin`) | MCP Tool |
|---|---|---|---|
| Transport rule listeleme / oluşturma | `GET`/`POST /admin/transport-rules` | `list-transport-rules`, `create-transport-rule` | `list_transport_rules`, `create_transport_rule` |
| Kural gösterme / güncelleme / silme | `GET`/`PUT`/`DELETE /admin/transport-rules/{id}` | `show-transport-rule`, `update-transport-rule`, `delete-transport-rule` | `show_transport_rule`, `update_transport_rule`, `delete_transport_rule` |
| Moderasyon kuyruğu | `GET /admin/moderation`, `/admin/moderation/{id}` | `list-moderation [status]`, `show-moderation <id>` | `list_moderation`, `show_moderation` |
| Moderasyon onay / ret | `POST /admin/moderation/{id}/approve`, `/reject` | `approve-moderation <id>`, `reject-moderation <id>` | `approve_moderation`, `reject_moderation` |
| Moderasyon süre sonu ayarı | `GET`/`PUT /admin/moderation/settings` | `set-moderation-settings [hours]` | `show_moderation_settings`, `set_moderation_settings` |

:::note Rol kapsamı
`ComplianceAdmin`, tam `SystemAdmin` yetkisi olmadan sistem genelinde Transport Rule, DLP kuralı, Journal kuralı ve moderasyon kuyruğu yönetebilir. Salt-okunur roller (`SystemAdminRO`, `DomainAdminRO`) kuralları görür ancak yazma işlemlerini gerçekleştiremez.
:::

---

## 2. Data Loss Prevention (DLP)

DLP; giden, gelen ve iç postaların konu, gövde ve isteğe bağlı olarak dosya eklerini (`scan_attachments: true`) yerleşik algılayıcılar, anahtar kelime listeleri (en fazla 100) ve RE2 regex ifadeleri (en fazla 20) ile tarar.

### Yerleşik Algılayıcılar ve Aksiyonlar

- **Algılayıcılar**: `credit_card` (Luhn doğrulamalı), `iban` (MOD-97 doğrulamalı), `tr_tckn` (T.C. kimlik sağlama toplamı), `tr_vkn` (vergi numarası sağlama toplamı), `us_ssn`.
- **Aksiyonlar**: `block`, `warn` (kullanıcı override kaydı `override`), `moderate` (moderatör listesine yönlendirir) veya `audit`.
- **Gizlilik Koruması**: `dlp_incidents` tablosunda yakalanan hassas veriler her zaman maskelenir (`masked_preview`); ham kart veya kimlik numaraları asla loglara ya da veritabanına yazılmaz.

```bash
# Mesaj göndermeden aktif DLP kurallarını kuru test et
hermex-admin test-dlp alice@example.com partner@external.test \
  "Card Details" "Please charge 4111111111111111"

# JSON dosyasından DLP kuralı oluştur
hermex-admin create-dlp-rule @/root/dlp-pci.json

# DLP olaylarını listele ve eski kayıtları temizle
hermex-admin list-dlp-incidents block 50
hermex-admin purge-dlp-incidents 90
```

REST endpoint'leri: `/admin/dlp-rules`, `POST /admin/dlp-rules/test`, `/admin/dlp-incidents`, `DELETE /admin/dlp-incidents` (Admin UI: `/admin/ui/dlp`). MCP tool'ları: `list_dlp_rules`, `show_dlp_rule`, `create_dlp_rule`, `update_dlp_rule`, `delete_dlp_rule`, `test_dlp`, `list_dlp_incidents`, `show_dlp_incident`, `purge_dlp_incidents`.

---

## 3. Envelope Journaling (`[MS-XJRNL]`)

Uyumluluk günlükleme, bir kuralın `scope_type` (`global`, `org`, `domain`), `journal_scope` (`all`, `internal`, `external`) ve isteğe bağlı `recipient_filter` koşullarıyla eşleşen her ileti için `[MS-XJRNL]` standardına uygun zarf raporu üretir (`X-MS-Journal-Report` header'ı ve `message/rfc822` eki).

- Kendi kendine döngü engeli: Kurallar arşiv büyütme döngülerini önlemek için `journal_email` adresinin `recipient_filter` ile aynı olmasına izin vermez.
- Admin UI: `/admin/ui/journaling`.
- REST: `GET`/`POST /admin/journal-rules`, `GET`/`PUT`/`DELETE /admin/journal-rules/{id}`.
- CLI: `list-journal-rules`, `show-journal-rule`, `create-journal-rule`, `update-journal-rule`, `delete-journal-rule`.
- MCP: `list_journal_rules`, `show_journal_rule`, `create_journal_rule`, `update_journal_rule`, `delete_journal_rule`.

---

## 4. Litigation Hold ve Recoverable Items (`[MS-OXWSEDISC]`)

Bir kullanıcı, domain veya organizasyon **Litigation Hold** altına alındığında hermEX posta kutusu öğelerinin kalıcı olarak yok edilmesini engeller:

- **Soft delete ve hard delete koruması**: Öğelerin Deleted Items'dan silinmesi veya EWS `HardDelete` / IMAP `EXPUNGE` çağrıları öğeleri **Recoverable Items** alanına (`Deletions`, `DiscoveryHolds`, `Purges`) taşır.
- **Copy-on-Write (`Versions`)**: Aktif hold altındaki bir öğe düzenlendiğinde (örneğin EWS `UpdateItem`), değişiklik uygulanmadan önce önceki sürüm `Versions` klasörüne kopyalanır.
- **Hesap ve arşiv silme kilidi**: Aktif hold, `purge-user-archive` ve yıkıcı posta kutusu silme işlemlerini engeller (`ErrLitigationHoldActive`).

```bash
# Kullanıcıya yasal saklama uygula ve kontrol et
hermex-admin create-litigation-hold user alice@example.com "Matter #2026-14"
hermex-admin check-litigation-hold alice@example.com

# Tekil posta kutusundaki saklı/silinmiş öğeleri listele ve export et (Discovery yetkisi gerekir)
hermex-admin list-held-items alice@example.com 50
hermex-admin export-held-item alice@example.com 42 /tmp/held-42.eml
```

REST endpoint'leri: `/admin/litigation-holds`, `GET /admin/litigation-holds/check?email=...`, `GET /admin/ediscovery/{email}/items`, `GET /admin/ediscovery/{email}/items/{mid}/export`. MCP tool'ları: `list_litigation_holds`, `show_litigation_hold`, `create_litigation_hold`, `update_litigation_hold`, `delete_litigation_hold`, `check_litigation_hold`, `list_held_items`, `export_held_item`.

:::warning İçerik Export İşlemlerinde Görev Ayrılığı
`SystemAdminRO` ve `DomainAdminRO` gibi salt-okunur rollerin saklı öğeleri listeleme, eDiscovery öğelerini önizleme ve yasal export indirme istekleri kasıtlı olarak `403 Forbidden` ile reddedilir. Yalnızca `SystemAdmin` ve `DiscoveryManagement` rolleri eDiscovery içerik ve export endpoint'lerine erişebilir.
:::

---

## 5. Çoklu Posta Kutusu eDiscovery Davaları, KQL Arama ve Yasal Export

Birincil posta kutularını, In-Place Online Archive depolarını, Public Folder'ları ve Recoverable Items öğelerini kapsayan çoklu custodian incelemeleri için (`/admin/ui/ediscovery`) **eDiscovery Cases** akışı kullanılır (`[MS-OXWSEDISC]`, `[MS-KQL]`, `[MS-PST]`):

1. **Dava ve Custodian Tanımı**: Soruşturma davası oluşturun (`POST /admin/ediscovery/cases`) ve custodian'ları bağlayın (`user`, `domain`, `org`, `public_folder` veya `all`).
2. **Sorgu Tabanlı In-Place Hold**: KQL filtresiyle hold oluşturun (`POST /admin/ediscovery/cases/{id}/holds`) ve `item_hold_period_days` tanımlayın.
3. **KQL Doğrulama (`[MS-KQL]`)**: İş başlatmadan önce KQL ifadesini doğrulayın (`POST /admin/ediscovery/validate-kql`; `subject:`, `from:`, `to:`, `cc:`, `body:`, `sent:`, `received:`, `hasattachment:`, `kind:`, `AND`/`OR`/`NOT` operatörlerini destekler).
4. **Dağıtık Çoklu Pod Arama**: Yerel ve uzak pod'lar genelinde arka plan araması çalıştırın (`POST /admin/ediscovery/cases/{id}/searches`); `include_primary`, `include_archive`, `include_public_folders`, `include_recoverable`, `include_versions`, `estimate_only` ve `deduplicate` seçenekleri bulunur.
5. **Chain-of-Custody Yasal Export**: Sonuçları `zip_eml`, `pst_per_mailbox` veya `pst_merged` biçiminde paketleyin (`POST /admin/ediscovery/cases/{id}/exports`). Her paket RFC 6234 uyumlu `SHA-256` manifest (`GET /admin/ediscovery/exports/{id}/manifest`, `GET /admin/ediscovery/exports/{id}/download`) içerir.

```bash
hermex-admin ediscovery-cases create "Project Helios" HELIOS-2026
hermex-admin ediscovery-custodians add 1 user alice@example.com
hermex-admin ediscovery-validate-kql 'subject:"Acquisition" AND from:alice@example.com'
hermex-admin ediscovery-holds create '{"case_id":1,"name":"Helios Hold","query":"Acquisition","targets":[{"target_type":"user","target_label":"alice@example.com"}]}'
hermex-admin ediscovery-search run 1 "Helios Sweep" "Acquisition"
hermex-admin ediscovery-export create 1 1 "Helios Package" zip_eml
hermex-admin ediscovery-export manifest 1
hermex-admin ediscovery-export download 1 /root/helios-export.zip
```

MCP tool'ları: `list_ediscovery_cases`, `show_ediscovery_case`, `create_ediscovery_case`, `update_ediscovery_case`, `set_ediscovery_case_status`, `delete_ediscovery_case`, `list_ediscovery_custodians`, `add_ediscovery_custodian`, `remove_ediscovery_custodian`, `list_ediscovery_holds`, `create_ediscovery_hold`, `update_ediscovery_hold`, `delete_ediscovery_hold`, `validate_kql`, `list_ediscovery_searches`, `show_ediscovery_search`, `run_ediscovery_search`, `cancel_ediscovery_search`, `delete_ediscovery_search`, `preview_ediscovery_item`, `list_ediscovery_exports`, `show_ediscovery_export`, `show_ediscovery_export_manifest`, `create_ediscovery_export`, `delete_ediscovery_export`, `show_ediscovery_settings`, `set_ediscovery_settings`.

---

## 6. MRM Retention Politikaları ve In-Place Online Archive (`[MS-OXWSURPT]`, `[MS-OXWSARCH]`)

Managed Folder Assistant (`internal/mrm`), Retention Tag kurallarını değerlendirerek süresi dolan öğeleri otomatik olarak Online Archive deposuna taşır veya temizler.

### Tag Türleri ve Aksiyonlar

- **Tag Türleri**: Default Policy Tag (`All`), Retention Policy Tag'ler (`Inbox`, `SentItems`, `DeletedItems`, `Drafts`, `JunkEmail`, `Calendar`, `Contacts`, `Tasks`, `Notes`, `Journal`, `Outbox`, `Archive`, `RecoverableItems`), `Personal` tag'ler ve `Category` tag'leri (`category_name`).
- **Aksiyonlar**: `MoveToArchive`, `MoveToDeletedItems`, `DeleteAndAllowRecovery`, `PermanentlyDelete`, `MarkAsPastRetentionLimit`, `None`.

### Protokoller Genelinde Online Archive

Kullanıcının ikincil In-Place Online Archive deposu açıldığında (`POST /admin/users/{email}/archive/enable`):

- **Autodiscover (POX ve SOAP)**: Outlook'un arşiv deposunu otomatik bağlaması için `<AlternateMailboxes><AlternateMailbox><Type>Archive</Type>` bilgisini yayınlar.
- **EWS**: `GetUserRetentionPolicyTags`, `archivemsgfolderroot` ve `ArchiveItem` işlemlerini destekler.
- **IMAP**: `NAMESPACE`, `LIST`, `GETQUOTAROOT` ve `COPY` komutlarında `"Online Archive/"` alanını sunar.
- **JMAP**: Birincil hesabın yanında ikincil hesap, `Quota/get` ve hesaplar arası `Email/copy` sunar.
- **MAPI/HTTP**: `RopLogon` sırasında arşiv ESSDN (`/cn=archive-<guid>`) adresini açar.
- **Webmail API**: `/api/v1/archive/status`, `/api/v1/mail/move-to-archive`, `/api/v1/mail/restore-from-archive`, `/api/v1/retention/tags`, `PUT /api/v1/folders/{folder}/retention`, `PUT /api/v1/mail/{id}/retention`.

```bash
hermex-admin enable-user-archive alice@example.com --name="Online Archive" --quota-kb=2097152
hermex-admin create-retention-tag '{"name":"Archive 90d","tag_type":"Personal","retention_days":90,"action":"MoveToArchive","is_visible":true}'
hermex-admin create-retention-policy '{"name":"Standard Corporate","tag_ids":[1]}'
hermex-admin set-domain-retention-policy example.com 1
hermex-admin mrm-settings --enabled=on --interval=60 --batch=500 --dry-run=off
hermex-admin mrm-run
```

REST endpoint'leri `/admin/mrm/tags`, `/admin/mrm/policies`, `/admin/mrm/settings`, `/admin/mrm/run`, `/admin/mrm/runs`, `/admin/domains/{domainID}/retention-policy`, `/admin/users/{email}/retention`, `/admin/users/{email}/archive/*` ve `/admin/ui/mrm` altındadır.

---

## 7. Değiştirilemez Audit Trail (SHA-256 Hash Zinciri)

Web UI, REST API, CLI (`audit_events`) ve MCP (`tools/call`) üzerinden yapılan her yönetim işlemi MariaDB'deki **SHA-256 hash zincirine** eklenir. Her kayıt kendi kanonik verisiyle birlikte `prev_hash` değerini özetler; böylece silme veya değiştirme girişimleri doğrulamada hemen yakalanır.

| İşlem | HTTP Endpoint | CLI (`hermex-admin`) | MCP Tool |
|---|---|---|---|
| Audit olaylarını filtrele / incele | `GET /admin/audit`, `GET /admin/audit/{id}` | `audit-list --actor=... --category=...` | `list_audit_events`, `show_audit_event` |
| Kriptografik hash zincirini doğrula | `GET /admin/audit/verify` | `audit-verify` | `verify_audit_chain` |
| JSON / NDJSON / CSV export | `GET /admin/audit/export?format=ndjson` | `audit-export --format=ndjson --output=...` | `export_audit_events` |
| Saklama süresini yapılandır | `GET`/`PUT /admin/audit/settings` | `set-audit-retention <days>` | `set_audit_retention` |

`AuditReader` rolündeki hesaplar `audit_events` kayıtlarını okuyabilir, export edebilir ve zinciri doğrulayabilir; saklama ayarlarını değiştiremez (`PUT /admin/audit/settings` `403 Forbidden` döner).
