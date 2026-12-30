---
id: migration-guide
title: Posta Kutusu ve Bulut Migrasyon Rehberi
sidebar_label: Migrasyon Rehberi
sidebar_position: 14
description: hermEX içinde Microsoft 365 Graph, Exchange Server EWS, Google Workspace, IMAP XOAUTH2, PST, MBOX, vCard, toplu CSV ve küme pod'ları arası canlı taşıma yöntemlerini kullanın.
keywords: [hermEX migrasyon, Microsoft 365 Graph, Exchange EWS, Google Workspace, IMAP XOAUTH2, PST import, MBOX, vCard, delta sync, pod move]
---

# Posta Kutusu ve Bulut Migrasyon Rehberi

hermEX; eski IMAP sunucularından, Microsoft 365'ten, şirket içi Exchange'den, Google Workspace'ten, arşiv dosyalarından (`.pst`, `.mbox`, `.vcf`), toplu CSV dosyalarından ve çoklu pod kümelerindeki pod'lar arasından posta kutularını güvenle taşıyan yerleşik bir migrasyon motoru (`internal/migrateops`) içerir.

---

## 1. Migrasyon Yöntemleri Özeti

| Kaynak / Yöntem                 | Protokoller ve Standartlar                                                   | Taşınan Veriler                                                  | Artımlı Sync ve Cutover                     |
|---------------------------------|------------------------------------------------------------------------------|------------------------------------------------------------------|---------------------------------------------|
| **Microsoft 365 Graph**         | Graph REST API v1.0, OAuth2 Client Credentials (RFC 6749)                    | Posta klasörleri, iletiler, takvimler, kişiler, görevler         | Delta token'lar + planlı/manuel cutover     |
| **Exchange Server EWS**         | `[MS-OXWSSYNC]` (`SyncFolderHierarchy`/`SyncFolderItems`), NTLM/Basic/OAuth2 | Posta, takvim, kişiler, görevler, delegate/klasör ACL'leri       | Watermark `SyncState` + cutover             |
| **Google Workspace**            | Gmail/Calendar/People/Tasks API'leri, Service Account JWT (RFC 7523)         | Etiket/klasörler, posta, takvimler, kişiler, görevler            | History/syncToken delta + cutover           |
| **IMAP (`XOAUTH2` ve Basic)**   | IMAP4rev1/rev2 (`IDLE`/UIDVALIDITY), SASL `XOAUTH2` (RFC 7628)               | Klasörler, iletiler, flag'ler (`\Seen`, `\Flagged`, `\Answered`) | `UIDVALIDITY` + `UIDNEXT` delta sync        |
| **PST / MBOX / vCard**          | Unicode/ANSI `[MS-PST]`, RFC 4155 MBOXRD, RFC 6350 vCard                     | İletiler, takvimler, kişiler, görevler (PST içinden)             | Tek seferlik içe/dışa aktarım (`--dry-run`) |
| **Toplu CSV**                   | RFC 4180 CSV                                                                 | Kullanıcı/kota/maildir oluşturma ve domain alias yükleme         | Satır doğrulamalı (`--dry-run`)             |
| **Canlı Pod Move (`pod_move`)** | İmzalı dahili Pod-Bridge aktarımı                                            | Kullanıcının tüm `objectstore` deposu + `homeserver` geçişi      | Kesintisiz aşamalı cutover                  |

---

## 2. Yeniden Kullanılabilir Migrasyon Endpoint'leri (`migration-endpoints`)

Bulut veya `XOAUTH2` migrasyonu başlatmadan önce yeniden kullanılabilir bir **Migration Endpoint** (`m365_graph`, `exchange_ews`, `google_workspace` veya `imap_xoauth2`) tanımlayın.

- **Güvenlik kontrolleri**: Endpoint URL'leri SSRF doğrulamasından geçer, OAuth secret ve private key değerleri `key_secret` ile AES-GCM şifrelenerek saklanır ve okuma yanıtlarında ham secret maskelenir (`secret_set: true`).
- **Bağlantı testi**: Toplu iş başlatmadan önce `POST /admin/migration-endpoints/{id}/test` (`test-migration-endpoint <id>`) ile token alma ve erişim doğrulaması yapın.

```bash
# Microsoft 365 Graph endpoint'i
hermex-admin create-migration-endpoint \
  --name="Contoso M365" \
  --provider=m365_graph \
  --tenant-id="00000000-0000-0000-0000-000000000000" \
  --client-id="11111111-1111-1111-1111-111111111111" \
  --client-secret="REPLACE-WITH-APP-SECRET"

# Exchange EWS endpoint'i
hermex-admin create-migration-endpoint \
  --name="Legacy Exchange 2019" \
  --provider=exchange_ews \
  --server-url="https://mail.legacy.example/EWS/Exchange.asmx" \
  --username="DOMAIN\\migadmin" \
  --password="REPLACE-WITH-PASSWORD"

# Google Workspace Service Account endpoint'i
hermex-admin create-migration-endpoint \
  --name="GWS Migration" \
  --provider=google_workspace \
  --service-account-json=@/root/gws-service-account.json \
  --subject-admin="admin@legacy.example"

# Endpoint erişimini ve kimlik doğrulamasını test et
hermex-admin test-migration-endpoint 1
```

REST endpoint'leri: `/admin/migration-endpoints`, `/admin/migration-endpoints/{id}`, `POST /admin/migration-endpoints/{id}/test`. MCP tool'ları: `list_migration_endpoints`, `show_migration_endpoint`, `create_migration_endpoint`, `update_migration_endpoint`, `delete_migration_endpoint`, `test_migration_endpoint`.

---

## 3. Tekli İşler ve Çoklu Kullanıcı Batch'leri (Delta Sync + Cutover)

### Tek Seferlik IMAP Migrasyonu (Parola veya `XOAUTH2`)

```bash
hermex-admin start-imap-migration \
  --email=alice@example.com \
  --host=imap.legacy.example --port=993 --tls=ssl \
  --user=alice --password='LegacyPassword!' \
  --skip-dedup=false

hermex-admin list-migrations
hermex-admin show-migration 1
hermex-admin cancel-migration 1
hermex-admin resume-migration 1
```

REST `POST /admin/migrations/imap` endpoint'i `auth_mode: "xoauth2"`, `access_token`, `refresh_token`, `token_url`, `client_id`, `client_secret` ve `sync_interval_minutes` alanlarını destekler.

### Çoklu Kullanıcı Bulut Batch'leri

`/admin/ui/migration` veya CLI/REST/MCP üzerinden koordineli migration batch'leri oluşturabilirsiniz:

1. **Batch Oluşturma**: `--map=source_user:target_email` eşlemeleri ve periyodik delta aralığı (`--sync-interval=<dakika>`) verin.
2. **Anlık Delta Sync Tetikleme**: `trigger-migration-batch-delta <batch-id>` (`POST /admin/migration-batches/{id}/delta`) komutuyla son watermark sonrası yeni öğeleri çekin.
3. **Duraklatma / Devam / İptal**: `pause-migration-batch`, `resume-migration-batch` ve `cancel-migration-batch` mevcut senkronize durumu korur.
4. **Nihai Cutover**: MX kayıtlarını çevirdikten sonra `trigger-migration-batch-cutover <batch-id>` (`POST /admin/migration-batches/{id}/cutover`) ile son delta geçişini tamamlayın.

CLI komutları: `start-cloud-migration`, `list-migration-batches`, `show-migration-batch`, `create-migration-batch`, `trigger-migration-delta`, `trigger-migration-cutover`, `trigger-migration-batch-delta`, `trigger-migration-batch-cutover`, `pause-migration-batch`, `resume-migration-batch`, `cancel-migration-batch`, `delete-migration-batch`.

---

## 4. Arşiv İçe/Dışa Aktarım ve Toplu CSV

### PST, MBOX ve vCard

Yöneticiler REST, CLI, Admin UI (`/admin/ui/migration`) ve MCP üzerinden arşiv aktarımı yapabilir. Kullanıcılar da Webmail üzerinden kendi `.mbox` veya `.pst` arşivlerini export/import edebilir (`GET /api/v1/mail/export-archive?format=mbox|pst` ve `POST /api/v1/mail/import-archive` `dry_run=1` önizleme).

```bash
hermex-admin export-mbox alice@example.com /tmp/alice.mbox --folder=INBOX
hermex-admin import-mbox alice@example.com /tmp/alice.mbox --dry-run
hermex-admin import-mbox alice@example.com /tmp/alice.mbox

hermex-admin export-pst alice@example.com /tmp/alice.pst
hermex-admin import-pst alice@example.com /tmp/alice.pst

hermex-admin export-contacts alice@example.com /tmp/alice-contacts.vcf --format=vcf --version=4.0
hermex-admin import-contacts alice@example.com /tmp/alice-contacts.vcf --duplicate-policy=skip
```

### Toplu Kullanıcı ve Alias Oluşturma (RFC 4180 CSV)

- `bulk_users.csv` sütunları: `email,password,display_name,quota_mb`
- `bulk_aliases.csv` sütunları: `alias,main`

```bash
hermex-admin bulk-create-users /root/bulk_users.csv --dry-run
hermex-admin bulk-create-users /root/bulk_users.csv
hermex-admin bulk-create-aliases /root/bulk_aliases.csv
```

---

## 5. Canlı Pod'lar Arası Posta Kutusu Taşıma (`pod_move`)

Çoklu düğümlü hermEX kümelerinde (`Pod 0`, `Pod 1`, ...) dolu bir posta kutusunu kullanıcı trafiğini kesmeden ve UIDVALIDITY bozmadan etkin pod'lar arasında taşıyabilirsiniz:

```bash
hermex-admin move-mailbox alice@example.com --target-node=1
```

Veya REST (`POST /admin/migrations/pod-move`) / MCP (`move_mailbox`) üzerinden:

```json
{
  "email": "alice@example.com",
  "target_node": 1,
  "keep_source": false
}
```

Çalışma adımları:
1. Hedef pod'un etkin olduğunu ve kullanıcının şu an farklı bir pod'da bulunduğunu doğrular; eşzamanlı taşıma varsa `409 Conflict` döner.
2. SQLite + `cid/` dosyalarını imzalı dahili Pod-Bridge (`/_internal/cluster/pod/admin/mailbox-move-stage`) üzerinden aktarır.
3. Son delta senkronizasyonu sonrası MariaDB üzerindeki `users.homeserver` değerini atomik olarak günceller ve `keep_source: false` ise kaynak dizini temizler. Tüm 14 daemon yeni pod konumunu yeniden başlatma gerektirmeden görür.

---

## 6. Migrasyon Sonrası Shadow Parity Doğrulaması (`hermex-admin migrate verify`)

MX kesimi yapmadan veya eski posta sunucusunu kapatmadan önce hedef hermEX posta kutusunun kaynakla uyuştuğunu klasör yapısı, ileti adedi, boyut (opsiyonel byte veya yüzde toleranslı), `Message-ID` kümesi ve canonical özet hash (`Message-ID`, `Subject`, `From`, UTC `Date`, `--deep` modunda normalize gövde/ek hash'i) üzerinden doğrulayabilirsiniz.

Desteklenen doğrulama kaynakları: `imap` (parola, `XOAUTH2`, `OAUTHBEARER`), `m365_graph`, `google_workspace` ve `pst`. Tüm çalıştırmalar salt-okunurdur ve `migration_verifications` tablosuna kaydedilir.

```bash
# Yerel PST arşivi ile doğrulama (exit 0=pass, 1=drift, 2=error)
hermex-admin migrate verify \
  --email=alice@example.com \
  --pst-file=/tmp/alice.pst \
  --deep \
  --size-tolerance-pct=5

# Kayıtlı migrasyon endpoint'i ile doğrulama (IMAP, Microsoft Graph veya Google Workspace)
hermex-admin migrate verify \
  --email=alice@example.com \
  --endpoint-id=1 \
  --source-user=alice@legacy.example \
  --deep \
  --json
```

- **Admin Panel**: `/admin/ui/migration` sayfasından doğrulama çalıştırabilir, geçmiş raporları inceleyebilir ve silebilirsiniz.
- **REST API**: `POST /admin/migrations/verify` (IMAP/Graph/Google için JSON veya PST için `multipart/form-data` `file` yükleme; HTTP üzerinden `pst_path` reddedilir), `GET /admin/migrations/verifications`, `GET /admin/migrations/verifications/{id}`, `DELETE /admin/migrations/verifications/{id}`.
- **MCP**: `verify_migration`, `list_migration_verifications`, `show_migration_verification`, `delete_migration_verification`.
- **Çoklu Pod**: Hedef posta kutusu başka bir pod üzerindeyse Pod-Bridge (`/_internal/cluster/pod/admin/migration-snapshot`) üzerinden imzalı salt-okunur snapshot okunur.

---

## 7. Küresel Migrasyon Limitleri

Maksimum arşiv yükleme boyutunu (`MaxUploadBytes`), eşzamanlı worker sayısını ve IMAP paket boyutlarını **System -> Limits -> Migration** (`/admin/ui/limits`), `PUT /admin/migration-settings`, `hermex-admin set-migration-settings` veya MCP `set_migration_settings` ile ayarlayın.
