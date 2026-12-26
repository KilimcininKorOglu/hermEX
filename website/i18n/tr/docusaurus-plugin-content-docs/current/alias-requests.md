# Self-Service Alias Talep ve Onay Akışı

Kullanıcılar Webmail üzerindeki **Alias Talepleri** (`/alias-requests`) sayfasından kalıcı veya geçici e-posta alias'ı talep edebilir. Talepler ortak `admin_approval_requests` kuyruğuna `alias_create` aksiyonuyla düşer ve ilgili domain'in `DomainAdmin` yöneticisi, aynı kurumun `OrgAdmin` yöneticisi veya `SystemAdmin` tarafından onaylanır. Kendi talebini onaylama SQL düzeyinde her zaman engellenir.

## Politika Ayarları

Ayarlar MariaDB içindeki `alias_request_settings` tablosunda tutulur ve varsayılan olarak fail-closed (`enabled = false`) gelir:

- `enabled`: Webmail talep gönderimini açar veya kapatır (varsayılan `false`).
- `allow_temporary`: Gün bazlı süreli geçici alias taleplerine izin verir (varsayılan `true`).
- `max_pending_per_user`: Kullanıcı başına en fazla bekleyen talep sayısı (`5`, aralık `1..50`).
- `max_temporary_days`: Geçici alias için en fazla gün sayısı (`365`, aralık `1..3650`).
- `request_ttl_hours`: İncelenmeyen talebin zaman aşımı süresi (`168`, aralık `1..720`).

Geçici alias süresi talep onaylandığında başlar. Süresi dolan alias'lar tüm protokollerde anında mail alımından ve gönderim kimliklerinden düşer; periyodik arka plan temizliği ve manuel sweep ile fiziksel olarak silinir.

## Arayüzler

- **Webmail API**: `GET /api/v1/alias-requests`, `POST /api/v1/alias-requests`, `DELETE /api/v1/alias-requests/{id}`.
- **Admin UI**: Politika **Onaylar** (`/admin/ui/approvals`) sayfasında yönetilir; `alias_create` talepleri aynı kuyrukta onaylanır, reddedilir veya iptal edilir.
- **Admin REST**: `GET/PUT /admin/alias-requests/settings`, `POST /admin/alias-requests/sweep` ve mevcut `/admin/approvals/*` endpoint'leri.
- **CLI**: `show-alias-request-settings`, `set-alias-request-settings`, `sweep-expired-aliases` ile `list-approvals --action=alias_create`, `approve-request`, `deny-request`, `cancel-approval`.
- **MCP**: `show_alias_request_settings`, `set_alias_request_settings`, `sweep_expired_aliases` ve mevcut onay kuyruğu tool'ları.
