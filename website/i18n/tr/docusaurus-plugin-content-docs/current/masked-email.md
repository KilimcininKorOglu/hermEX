# Tek Kullanımlık / Maskelenmiş E-posta Alias'ları

Maskelenmiş e-posta alias'ları, kullanıcıların gerçek adreslerini paylaşmadan site ve servis bazlı rastgele adresler üretmesini sağlar. İstenmeyen ileti almaya başlayan bir adres tek tıkla susturulabilir veya başka kimsenin yeniden alamayacağı şekilde kalıcı olarak silinebilir.

## Yaşam Döngüsü Durumları

| Durum                    | Gelen SMTP                         | Giden Send-As | Oturum Açma | Kota     | Değiştirilebilirlik |
|--------------------------|------------------------------------|---------------|-------------|----------|---------------------|
| `pending`                | Kabul (ilk iletide `enabled` olur) | İzinli        | Yasak       | Sayılır  | Evet                |
| `enabled`                | Kabul                              | İzinli        | Yasak       | Sayılır  | Evet                |
| `disabled` (susturulmuş) | Catch-all öncesi `550 5.1.1` ret   | Yasak         | Yasak       | Sayılır  | Evet                |
| `deleted` (tombstone)    | Catch-all öncesi `550 5.1.1` ret   | Yasak         | Yasak       | Sayılmaz | Değiştirilemez      |

Silinen adresler `masked_emails` tablosunda rezerve kalır; başka bir kullanıcı, alias veya posta kutusu tarafından yeniden oluşturulamaz.

## Formatlar ve Domain Kapsamı

- `words` (varsayılan): `word1.word2.NNNN@domain` (kısa ön-ek açıksa `prefix.word.NNNN@domain`).
- `alnum`: `m-<10-karakter>@domain` (kısa ön-ek açıksa `prefix.<8-karakter>@domain`).
- Üretimde `crypto/rand` kullanılır ve `users`, `altnames`, `aliases`, `mlists`, `masked_emails` çakışma kontrolü uygulanır.
- `allow_domain_aliases` açıksa kullanıcının ana domain'i yanında aktif domain alias'ları da seçilebilir.

## Webmail, JMAP ve Protokol Paritesi

- **Webmail API:** `GET/POST /api/v1/masked-emails`, `PUT/DELETE /api/v1/masked-emails/{id}`.
- **Webmail SPA:** `/masked-emails` sayfasında yönetim, Compose `From` menüsünden hızlı alias üretimi ve yanıtta mesajın geldiği maskelenmiş adresin otomatik `From` olarak seçilmesi desteklenir.
- **JMAP Uzantısı:** `masked_email_settings` etkin olduğunda `https://www.fastmail.com/dev/maskedemail` yeteneği yayınlanır ve `MaskedEmail/get` ile `MaskedEmail/set` (`create`, `update`, `destroy`) çalışır.
- **Kimlik Doğrulama İzolasyonu:** Maskelenmiş adresler login çözümlemesine girmez; Webmail, Admin, IMAP, POP3, SMTP AUTH, EWS, ActiveSync, MAPI, DAV, Sieve ve JMAP üzerinde oturum açamaz.
- **Send-As Paritesi:** `Identities()` yalnızca aktif (`pending`/`enabled`) maskelenmiş adresleri döndürür; susturulmuş veya silinmiş adreslerden gönderim tüm protokollerde reddedilir.

## Admin Panel, CLI ve MCP

Operatör politikası MariaDB `masked_email_settings` tablosunda tutulur ve yeniden başlatma olmadan canlı uygulanır:

- **Admin Panel:** Ayarlar/Limitler kartı (`POST /admin/ui/limits/masked-email`), `GET/PUT /admin/masked-email-settings` (system admin), `GET /admin/masked-emails` ve `PUT /admin/masked-emails/{id}/state` (system veya kendi domain kapsamında domain admin).
- **CLI:**
  - `hermex-admin masked-email-settings [--enabled=on|off] [--max-per-user=N] [--default-format=words|alnum] [--allow-prefix=on|off] [--allow-domain-aliases=on|off]`
  - `hermex-admin list-masked-emails [--domain-id=N] [--state=S] [--q=TEXT]`
  - `hermex-admin set-masked-email-state <public-id> <pending|enabled|disabled|deleted>`
- **MCP:** `show_masked_email_settings`, `set_masked_email_settings`, `list_masked_emails`, `set_masked_email_state` ve `show_system_settings` altında `masked_email_settings`.
