# Posta Kutusu Erişim Denetimi (Mailbox Audit Logging)

Posta Kutusu Erişim Denetimi, paylaşılan, delegate, impersonated veya yönetici erişimli posta kutularındaki okuma, taşıma/kopyalama, silme, dışa aktarma, `Send As` ve `Send on Behalf` işlemlerini mevcut tamper-evident `audit_events` hash chain akışına (`category = "mailbox"`) kaydeder.

## Varsayılan Politika

Ayarlar `mailbox_audit_settings` tablosunda tutulur ve tüm daemon'lar tarafından yeniden başlatma olmadan canlı okunur:

- `enabled`: `true`
- `delegate_read`, `delegate_move`, `delegate_delete`, `delegate_export`, `delegate_send`: `true`
- `admin_access`: `true`
- `owner_access`, `owner_read`, `owner_move`, `owner_delete`, `owner_export`: `false` (yüksek hacmi önlemek için isteğe bağlı)

Reddedilen (`denied`) işlemler ayar ne olursa olsun kaydedilir. İleti gövdeleri, ham MIME içerikleri, parolalar, token'lar ve gizli anahtarlar yazılmadan önce temizlenir; konu alanı 256 byte ile sınırlandırılır.

## Kayıt Üreten Yüzeyler

- **Webmail API:** ileti okuma, taşıma, kopyalama, silme, `.eml` export, toplu ZIP export, ek ZIP export, `Send As` / `Send on Behalf`.
- **IMAP:** paylaşılan / Other Users `FETCH`, `COPY`, `MOVE`, `EXPUNGE`.
- **EWS:** impersonated / delegate `GetItem`, `MoveItem`, `CopyItem`, `DeleteItem`, `ExportItems`.
- **JMAP:** paylaşılan hesap `Email/get`, `Email/set` taşıma/silme, `EmailSubmission/set`.
- **MAPI / ROP:** delegate `RopOpenMessage`, `RopMoveCopyMessages`, `RopDeleteMessages`, `Send As` / `Send on Behalf`.
- **ActiveSync / DAV / MTA:** mevcut `Send As` / `Send on Behalf` ve paylaşılan DAV erişim kayıtları.
- **Admin:** held-item `.eml` export (`REST` ve `UI`).

## Sorgu ve Yönetim Yüzeyleri

- **Admin UI:** `/admin/ui/mailbox-audit` (`AuditReader`, `ComplianceAdmin`, `SystemAdmin` veya kapsamlı `DomainAdmin`).
- **REST API:** `GET /admin/mailbox-audit`, `GET /admin/mailbox-audit/export?format=json|ndjson|csv`, `GET/PUT /admin/mailbox-audit/settings`.
- **CLI:** `search-mailbox-audit`, `show-mailbox-audit-settings`, `set-mailbox-audit-settings`.
- **MCP:** `search_mailbox_audit`, `show_mailbox_audit_settings`, `set_mailbox_audit_settings`.
