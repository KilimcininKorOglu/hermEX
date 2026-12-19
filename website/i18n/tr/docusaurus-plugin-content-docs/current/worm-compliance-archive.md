---
title: Değiştirilemez WORM Uyumluluk Arşivi (S3 Object Lock / RFC 3161)
sidebar_label: WORM Uyumluluk Arşivi
description: Journaling ve Online Archive .eml kayıtlarını RFC 3161/5816 zaman damgası, S3 Object Lock (COMPLIANCE veya GOVERNANCE), legal hold ve SHA-256 hash zinciri ile mühürleyin.
---

# Değiştirilemez WORM Uyumluluk Arşivi

hermEX, SEC Rule 17a-4(f), RFC 3161, RFC 5816 ve AWS S3 Object Lock uyumlu değiştirilemez bir WORM (Write-Once-Read-Many) uyumluluk arşivi sunar. MTA journaling, MRM Online Archive taşıma ve Webmail Online Archive taşıma akışlarındaki `.eml` kayıtları kalıcı kuyruğa alınır, zaman damgalanır, erken silmeye veya değiştirmeye karşı kilitlenir ve SHA-256 hash zinciriyle deftere kaydedilir.

## Mimari ve Kalıcı Kuyruk

- **Fail-open asenkron outbox (`worm_queue`)**: SMTP teslimatı, MRM çalışma döngüleri ve Webmail arşiv taşımaları S3 veya TSA gecikmesini beklemez; ham `.eml` baytlarını doğrudan MariaDB kuyruğuna yazar.
- **Arka plan mühürleme worker'ı**: `cmd/admin`, `hermex_worm_archive` advisory lock'u altında 30 saniyede bir bekleyen kayıtları mühürler, geçici hatalarda üstel geri çekilme (exponential backoff) uygular ve deneme limitini aşan kayıtları elle tekrar denenmek üzere `dead_letter` durumuna taşır.
- **Yatay kapsama**:
  - **MTA journaling** (`internal/mta/worm.go`): Etkin politikalarla (`journaling` veya `both`) eşleşen trafiği tüm daemon'larda yakalar. Döngü oluşmaması için `X-HermEX-Journal-Report` başlığı taşıyan raporları atlar.
  - **MRM Online Archive** (`internal/mrm/worm.go`): MRM bir iletiyi kullanıcının Online Archive posta kutusuna taşıdığında ham iletiyi kuyruğa ekler (`archive` veya `both`).
  - **Webmail Online Archive** (`internal/webmailapi/worm.go`): Kullanıcı Webmail'den iletiyi arşive taşıdığında aynı politikaları uygular (`archive` veya `both`).
- **Otomatik legal hold**: `auto_legal_hold: true` olan politikalar, gönderen veya alıcılarla eşleşen aktif `litigation_holds` kayıtlarını (kullanıcı, domain veya organizasyon düzeyinde) otomatik yansıtır.

## Depolama Backend'leri

- **AWS S3 Object Lock (`s3`)**:
  - SSRF koruması uygular (özel MinIO/Ceph sunucuları için `allow_internal` seçeneği mevcuttur).
  - İstekleri `Content-MD5`, `x-amz-object-lock-mode` (`COMPLIANCE` veya `GOVERNANCE`), `x-amz-object-lock-retain-until-date`, isteğe bağlı `x-amz-object-lock-legal-hold: ON` ve SSE-S3 / SSE-KMS başlıklarıyla AWS SigV4 olarak imzalar.
  - S3 erişim anahtarlarını ve TSA yetkilendirme başlığını diskte AES-256-GCM ile şifreler (`key_secret`).
  - Okuma, retention ve legal hold çağrılarını dönen `x-amz-version-id` değerine sabitler.
  - Hedef bağlantı testi hem bucket erişimini (`HEAD`) hem de Object Lock etkinliğini (`GET /?object-lock`) doğrular.
- **Yerel salt-okunur WORM (`local_worm`)**:
  - Değiştirilemez `.eml`, `.manifest.json` ve `.tsr` dosyalarını `0400` izniyle atomik olarak yazar ve üzerine yazmayı reddeder.
  - Kilit modu, `retain_until` ve `legal_hold` durumunu `.lock.json` sidecar dosyasında tutar ve saklama süresinin kısaltılmasını reddeder.

## RFC 3161 / RFC 5816 Zaman Damgası ve Hash Zinciri

Her hedef üç TSA modundan birini kullanır:

- **`external`**: SSRF korumalı HTTP istemcisiyle 64-bit nonce içeren SHA-256 `TimeStampReq` (`application/timestamp-query`) gönderir, özel CA PEM zincirini ve `ExtKeyUsageTimeStamping` özelliğini doğrular ve DER `TimeStampResp` (`.tsr`) çıktısını saklar.
- **`self_signed`**: `ExtKeyUsageTimeStamping` içeren ECDSA P-256 sertifikası üretir (özel anahtar şifreli saklanır) ve `eContentType = id-ct-TSTInfo` ile RFC 3161 + RFC 5816 (`SigningCertificateV2`) CMS `SignedData` token'ı imzalar.
- **`none`**: RFC 3161 token üretimini kapatır; Object Lock, legal hold ve defter hash zinciri çalışmaya devam eder.

Her hedef kendi içinde değiştirilemez mühür alanları (`prev_hash`, `target_id`, `source_type`, `sha256`, `object_key`, `version_id`, `lock_mode`, `tsa_serial`, `sealed_at`) üzerinden SHA-256 hash zinciri tutar. Mühür sonrası SEC 17a-4 ileri retention uzatma ve legal hold açma/kapatma işlemleri zinciri bozmaz; bu durumlar doğrudan depolama backend'i üzerinden doğrulanır.

Aktif legal hold veya süresi dolmamış `COMPLIANCE` kaydı bulunan hedefler silinemez (`409 Conflict`). `retain_until` tarihini kısaltma denemeleri `400 Bad Request` ile reddedilir.

## RBAC Matrisi

- `SystemAdmin` ve `ComplianceAdmin`: Hedefler, politikalar, manuel mühürleme, retention uzatma, legal hold değiştirme, kuyruk boşaltma, doğrulama ve indirme işlemlerinin tamamına yetkilidir.
- `SystemAdminRO` (`Auditor`): Hedef, politika, kayıt ve hash zinciri üzerinde salt-okunur görüntüleme ve doğrulama yapabilir. Değişiklik istekleri `403 Forbidden` döner.
- `OrgAdmin` ve `DomainAdmin`: Global depolama hedeflerini oluşturamaz, düzenleyemez, test edemez ve silemez (`403 Forbidden`). Politika ve kayıt erişimleri kendi yetkili organizasyon ve domain'leriyle sınırlıdır.
- Uyumluluk okuma yetkisi olmayan roller (örneğin `Helpdesk`) `403 Forbidden` alır.

## Admin Arayüzü ve REST API

- **Admin UI**: `/admin/ui/worm` adresinde hedefler, politikalar, kuyruk durumu, mühürlü kayıtlar, doğrulama ve legal hold kontrolleri yer alır.
- **REST `endpoint`'leri**:
  - Hedefler: `GET /admin/worm/targets`, `POST /admin/worm/targets`, `GET /admin/worm/targets/{id}`, `PUT /admin/worm/targets/{id}`, `DELETE /admin/worm/targets/{id}`, `POST /admin/worm/targets/{id}/test`, `POST /admin/worm/targets/{id}/verify-chain`
  - Politikalar: `GET /admin/worm/policies`, `POST /admin/worm/policies`, `GET /admin/worm/policies/{id}`, `PUT /admin/worm/policies/{id}`, `DELETE /admin/worm/policies/{id}`
  - Kayıtlar ve mühürleme: `GET /admin/worm/records`, `GET /admin/worm/records/{id}`, `GET /admin/worm/records/{id}/eml`, `GET /admin/worm/records/{id}/tsr`, `POST /admin/worm/records/{id}/verify`, `POST /admin/worm/records/{id}/extend-retention`, `POST /admin/worm/records/{id}/legal-hold`, `POST /admin/worm/seal`
  - Kuyruk: `GET /admin/worm/queue`, `POST /admin/worm/queue/flush`, `POST /admin/worm/queue/retry-dead-letters`

## CLI Komutları

```bash
hermex-admin -config /etc/hermex/config.json list-worm-targets --json
hermex-admin -config /etc/hermex/config.json create-worm-target \
  --name="Primary S3 Vault" --kind=s3 \
  --s3-endpoint="https://s3.example.com" --s3-region="eu-central-1" \
  --s3-bucket="hermex-worm" --s3-access-key="AKIA..." --s3-secret-key="..." \
  --lock-mode=COMPLIANCE --retention-days=2555 \
  --tsa-mode=external --tsa-url="https://tsa.example.com/rfc3161" --json
hermex-admin -config /etc/hermex/config.json test-worm-target 1
hermex-admin -config /etc/hermex/config.json create-worm-policy \
  --name="Domain Journal Lock" --target-id=1 \
  --scope=domain --scope-id=1 --source=both \
  --journal-scope=all --lock-mode=COMPLIANCE --retention-days=2555 --auto-legal-hold --json
hermex-admin -config /etc/hermex/config.json seal-worm-eml --target-id=1 --file=/tmp/sample.eml --source=journaling --json
hermex-admin -config /etc/hermex/config.json verify-worm-record 1 --json
hermex-admin -config /etc/hermex/config.json verify-worm-chain 1 --json
hermex-admin -config /etc/hermex/config.json extend-worm-retention 1 1900000000
hermex-admin -config /etc/hermex/config.json set-worm-legal-hold 1 on
hermex-admin -config /etc/hermex/config.json flush-worm-queue --limit=50 --json
hermex-admin -config /etc/hermex/config.json list-worm-policies --json
hermex-admin -config /etc/hermex/config.json list-worm-records --target-id=1 --limit=50 --json
hermex-admin -config /etc/hermex/config.json delete-worm-policy 1
hermex-admin -config /etc/hermex/config.json delete-worm-target 1
```

## MCP Araçları

- **Salt-okunur (`tierComplianceRead`, `read` MCP token'larıyla kullanılabilir)**: `list_worm_targets`, `show_worm_target`, `list_worm_policies`, `list_worm_records`, `show_worm_record`, `verify_worm_record`, `verify_worm_chain`.
- **Yazma (`tierComplianceWrite`)**: `create_worm_target`, `delete_worm_target`, `test_worm_target`, `create_worm_policy`, `delete_worm_policy`, `seal_worm_eml`, `extend_worm_retention`, `set_worm_legal_hold`, `flush_worm_queue`.
