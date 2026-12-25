---
title: Çok Kiracılı Kurum Kota ve Kaynak Sınırları
---

# Çok Kiracılı Kurum Kota ve Kaynak Sınırları

hermEX; SaaS, MSP ve bayi kurulumları için kurum (`org`) bazında kullanıcı ve kaynak tavanları sunar. `0` değeri sınırsız anlamına gelir (mevcut kurumların varsayılanıdır).

## Kota Boyutları

- `max_users`: Kuruma bağlı tüm alan adlarındaki aktif ve askıya alınmış normal posta kutusu hesaplarını (`DT_MAILUSER`) sayar. Paylaşılan posta kutuları (`status=4`), odalar, ekipmanlar, kişiler ve dağıtım listeleri bu kotadan düşmez.
- `max_domains`: Kuruma bağlı alan adı sayısını sınırlar.
- `max_shared_mailboxes`: Paylaşılan posta kutularını (`status=4`) normal kullanıcı kotasından ayrı sayar. Admin API, Admin UI, CLI, MCP, workspaces ve işten çıkış akışlarında paylaşılan kutuya dönüşüm sırasında zorlanır.
- `max_mlists`: Kurum genelindeki normal, domain ve dinamik dağıtım listelerini sayar.
- `max_storage_mb`: İki aşamada zorlanır:
  - **Tahsis edilen kota toplamı** (MariaDB `users.allocated_storage_kb`): Varsayılan kotalı kullanıcı açmayı, mevcut kota artırımını veya sınırı aşacak domain bağlamayı engeller. Kurum limiti mevcut toplamın altına düşürülse bile mevcut kotayı azaltmaya izin verilir.
  - **Son snapshot disk kullanımı** (`storage_usage_snapshots`): Kurumun son snapshot toplamı `max_storage_mb` değerine ulaştığında IMAP `APPEND`, büyüyen IMAP `REPLACE` ve giden posta gönderimini engeller.
- `max_daily_sends`: Tüm daemon ve pod'larda ortak MariaDB UTC günlük sayacıyla (`org_daily_sends`) hem `DeliverAndRelay` hem `POST /api/v1/transactional/send` üzerinden giden **harici** alıcıları sayar. İç alıcılar bu kotadan düşmez.

## Limit Aşımı Yanıtları

- **Admin REST API:** Kullanıcı, domain, dağıtım listesi ve depolama tavanlarında `403 Forbidden`; günlük gönderim tavanında `429 Too Many Requests`.
- **SCIM 2.0 (`/scim/v2/Users`, `/scim/v2/Groups`):** `403 Forbidden`.
- **SMTP / Submission:** Günlük gönderimde geçici `452 4.7.1 organization daily send limit reached`, depolamada `552 5.2.2 organization storage quota exceeded`.
- **Webmail / Transactional Send API:** Günlük gönderimde bir sonraki UTC gece yarısına kadar `Retry-After` ile `429 Too Many Requests`, depolamada `403 Forbidden`.
- **IMAP `APPEND` / büyüyen `REPLACE`:** `NO [OVERQUOTA] organization storage quota exceeded`.

Bir limiti mevcut kullanımın altına çekmeye izin verilir; mevcut hesaplar silinmez, yalnızca yeni eklemeler reddedilir. Domain bağlama (`AssignDomainToOrg`) tüm sıfırdan büyük tavanları atomik olarak kontrol eder.

## Yönetim Yüzeyleri

- **Admin UI:** Kuruluşlar -> kuruluş detayı -> **Kurum Kota ve Kaynak Sınırları** kartı (her alanın yanında anlık kullanımı gösterir).
- **Admin REST API:**
  - `GET /admin/orgs/{orgID}/quotas`
  - `PUT /admin/orgs/{orgID}/quotas` (kısmi JSON güncelleme)
- **CLI:**
  - `hermex-admin show-org-quotas <org-id>`
  - `hermex-admin set-org-quotas <org-id> [--max-users=N] [--max-domains=N] [--max-shared=N] [--max-mlists=N] [--max-storage-mb=N] [--max-daily-sends=N]`
- **MCP:**
  - `show_org_quotas`
  - `set_org_quotas`
